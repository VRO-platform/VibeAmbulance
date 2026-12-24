<#
.SYNOPSIS
    Поиск и очистка результатов сборки в папках проектов.

.DESCRIPTION
    Без ключа -Delete скрипт только показывает, что нашёл, и ничего не удаляет.

    Ищет папки, которые проект создаёт сам, и только если рядом лежит файл этого проекта:
       - bin, obj             рядом с *.csproj, *.fsproj, *.vbproj
       - .vs                  рядом с *.sln, *.slnx или файлом проекта
       - target               рядом с Cargo.toml или pom.xml
       - .next, .turbo, .parcel-cache   рядом с package.json
       - .dart_tool           рядом с pubspec.yaml
       - build                рядом с pubspec.yaml, build.gradle; для CMake нужен build\CMakeCache.txt,
                              для package.json строка build в .gitignore
       - __pycache__, .pytest_cache

    Папки, файлы которых хранятся в Git, не показываются. По ссылкам (junction, symlink) скрипт не ходит.

.PARAMETER Delete
    Удалить найденное. Перед каждой папкой скрипт спрашивает подтверждение ("A" - да для всех).
    Удаление окончательное, без Корзины.

.PARAMETER Force
    Вместе с -Delete: не спрашивать подтверждение. Без -Delete ничего не делает.

.PARAMETER IncludeArchiveNodeModules
    Добавить node_modules в папках archive или archives, если рядом есть package.json и файл с версиями пакетов.

.PARAMETER IncludeHiddenJunk
    Добавить кэши инструментов в профиле пользователя: старые серверы VS Code, скачанные обновления программ,
    кэши uv, Dart, Gradle, Azure Functions. Нужное скачается снова.

.PARAMETER CustomRoots
    Искать только в этих папках. По умолчанию: папки в корне всех дисков и обычные папки проектов в профиле.

.EXAMPLE
    .\Clean-ProjectJunk.ps1
    Только показать найденное.

.EXAMPLE
    .\Clean-ProjectJunk.ps1 -Delete -CustomRoots D:\Work
    Удалить результаты сборки в D:\Work, спрашивая про каждую папку.

.EXAMPLE
    .\Clean-ProjectJunk.ps1 -Delete -WhatIf
    Показать, что было бы удалено.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param (
    [switch]$Delete,
    [switch]$Force,
    [switch]$IncludeArchiveNodeModules,
    [switch]$IncludeHiddenJunk,
    [string[]]$CustomRoots = @()
)

$maxDepth = 4
$user = $env:USERPROFILE
$local = $env:LOCALAPPDATA

# Folders and files without following links: a link may lead to the user's own files.
function Get-RealFolders([string]$Path) {
    Get-ChildItem -LiteralPath $Path -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }
}

function Get-RealFiles([string]$Path) {
    Get-ChildItem -LiteralPath $Path -File -Force -ErrorAction SilentlyContinue
    foreach ($sub in Get-RealFolders $Path) { Get-RealFiles $sub.FullName }
}

# Remove-Item -Recurse of PowerShell 5.1 may enter a link; here the link itself is removed and never what it points to.
function Remove-Tree([string]$Path) {
    foreach ($entry in Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop) {
        if ($entry -is [IO.FileInfo]) {
            if ($entry.IsReadOnly) { $entry.IsReadOnly = $false }
            $entry.Delete()
        } elseif ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            [IO.Directory]::Delete($entry.FullName)
        } else {
            Remove-Tree $entry.FullName
        }
    }
    [IO.Directory]::Delete($Path)
}

function Test-File([string]$Folder, [string[]]$Patterns) {
    foreach ($pattern in $Patterns) {
        if (Get-ChildItem -LiteralPath $Folder -Filter $pattern -File -Force -ErrorAction SilentlyContinue | Select-Object -First 1) { return $true }
    }
    return $false
}

# True when the Git index lists files of the folder, or when the index cannot be read.
function Test-KeptInGit([string]$Folder) {
    $root = Split-Path $Folder -Parent
    while ($root) {
        $git = Join-Path $root '.git'
        if (Test-Path -LiteralPath $git) {
            try {
                if (Test-Path -LiteralPath $git -PathType Leaf) {
                    $line = [IO.File]::ReadAllText($git).Trim()
                    if (-not $line.StartsWith('gitdir:')) { return $true }
                    $git = $line.Substring(7).Trim()
                    if (-not [IO.Path]::IsPathRooted($git)) { $git = Join-Path $root $git }
                }
                $index = Join-Path $git 'index'
                if (-not (Test-Path -LiteralPath $index)) { return $false }
                $bytes = [IO.File]::ReadAllBytes($index)
                # Index version 4 shortens the paths, so they cannot be searched for
                if ($bytes.Length -lt 8 -or $bytes[7] -ge 4) { return $true }
                $relative = $Folder.Substring($root.TrimEnd('\').Length + 1).Replace('\', '/') + '/'
                $latin = [Text.Encoding]::GetEncoding(28591)
                $needle = $latin.GetString([Text.Encoding]::UTF8.GetBytes($relative))
                return $latin.GetString($bytes).IndexOf($needle, [StringComparison]::Ordinal) -ge 0
            } catch {
                return $true
            }
        }
        $root = Split-Path $root -Parent
    }
    return $false
}

function Test-BuildOutput([IO.DirectoryInfo]$Folder) {
    $parent = $Folder.Parent.FullName
    $isOutput = switch ($Folder.Name) {
        { $_ -in 'bin', 'obj' } { Test-File $parent '*.csproj', '*.fsproj', '*.vbproj'; break }
        '.vs' { Test-File $parent '*.sln', '*.slnx', '*.*proj'; break }
        'target' { Test-File $parent 'Cargo.toml', 'pom.xml'; break }
        { $_ -in '.next', '.turbo', '.parcel-cache' } { Test-File $parent 'package.json'; break }
        '.dart_tool' { Test-File $parent 'pubspec.yaml'; break }
        { $_ -in '__pycache__', '.pytest_cache' } { $true; break }
        'build' {
            $ignore = Join-Path $parent '.gitignore'
            (Test-File $parent 'pubspec.yaml', 'build.gradle', 'build.gradle.kts') -or
            ((Test-File $parent 'CMakeLists.txt') -and (Test-File $Folder.FullName 'CMakeCache.txt')) -or
            ((Test-File $parent 'package.json') -and (Test-Path -LiteralPath $ignore) -and
                [bool](Get-Content -LiteralPath $ignore | Where-Object { $_.Trim().Trim('/') -eq 'build' }))
            break
        }
        'node_modules' {
            $IncludeArchiveNodeModules -and ($Folder.FullName -match '\\archives?\\') -and (Test-File $parent 'package.json') -and
            (Test-File $parent 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb')
            break
        }
        default { $false }
    }
    return $isOutput -and -not (Test-KeptInGit $Folder.FullName)
}

$found = New-Object System.Collections.Generic.List[object]

function Add-Found([string]$Category, [string]$Path, [long]$MinBytes = 1MB) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }
    $sum = Get-RealFiles $Path | Measure-Object -Property Length -Sum
    if ($sum.Sum -ge $MinBytes) {
        $found.Add([PSCustomObject]@{
            Category  = $Category
            Path      = $Path
            SizeBytes = [long]$sum.Sum
            SizeMB    = [math]::Round($sum.Sum / 1MB, 2)
            FileCount = $sum.Count
        })
    }
}

function Find-BuildOutput([string]$Path, [int]$Depth) {
    if ($Depth -gt $maxDepth) { return }
    foreach ($folder in Get-RealFolders $Path) {
        if (Test-BuildOutput $folder) {
            Add-Found "Проекты: $($folder.Name)" $folder.FullName 512KB
        } elseif (-not $folder.Name.StartsWith('.') -and $folder.Name -ne 'node_modules') {
            Find-BuildOutput $folder.FullName ($Depth + 1)
        }
    }
}

Write-Host 'VibeAmbulance: очистка результатов сборки' -ForegroundColor Cyan
if ($Delete) {
    Write-Host 'Найденное будет удалено навсегда, без Корзины.' -ForegroundColor Red
} else {
    Write-Host 'Только просмотр: ничего не удаляется. Для удаления добавьте -Delete.' -ForegroundColor Yellow
}

# 1. Where to look
if ($CustomRoots.Count -gt 0) {
    $roots = foreach ($root in $CustomRoots) {
        $resolved = Resolve-Path -LiteralPath $root -ErrorAction SilentlyContinue
        if ($resolved) { $resolved.ProviderPath.TrimEnd('\') + '\' } else { Write-Warning "Папка не найдена: $root" }
    }
} else {
    $skipped = 'Windows', 'Windows.old', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Recovery', 'PerfLogs',
        'Users', 'Documents and Settings', 'Intel', 'inetpub', 'Temp', 'Tmp', 'Games', 'SteamLibrary', 'XboxGames', 'SDK', 'flutter'
    $hiddenOrSystem = [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System
    $roots = @(
        [IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object {
            Get-RealFolders $_.RootDirectory.FullName |
                Where-Object {
                    $skipped -notcontains $_.Name -and -not ($_.Attributes -band $hiddenOrSystem) -and
                    -not (Test-Path -LiteralPath (Join-Path $_.FullName 'python.exe')) # an installed Python, not a project
                } |
                ForEach-Object { $_.FullName }
        }
        Get-RealFolders $user | Where-Object {
            -not $_.Name.StartsWith('.') -and
            ($_.Name -in 'source', 'src', 'repos', 'projects', 'dev', 'code', 'workspace', 'git', 'github' -or
             $_.Name -like '*Projects' -or (Test-Path -LiteralPath (Join-Path $_.FullName '.git')))
        } | ForEach-Object { $_.FullName }
        Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'GitHub'
    )
}

Write-Host "`nПоиск в папках проектов..." -ForegroundColor Green
foreach ($root in $roots | Select-Object -Unique) {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    Write-Host "  $root" -ForegroundColor DarkGray
    Find-BuildOutput $root 0
}

# 2. Caches of tools in the user profile
if ($IncludeHiddenJunk) {
    Write-Host "`nПоиск кэшей инструментов..." -ForegroundColor Green

    # The newest VS Code server stays
    Get-RealFolders (Join-Path $user '.vscode\cli\servers') | Sort-Object LastWriteTime -Descending | Select-Object -Skip 1 |
        ForEach-Object { Add-Found 'VS Code: старый сервер' $_.FullName }

    Get-RealFolders $local | Where-Object { $_.Name -like '*-updater' } |
        ForEach-Object { Add-Found 'Скачанные обновления программ' (Join-Path $_.FullName 'pending') }

    Add-Found 'Кэш uv' (Join-Path $local 'uv\cache')
    Add-Found 'Кэш анализатора Dart' (Join-Path $local '.dartServer')
    Add-Found 'Журналы Gradle' (Join-Path $user '.gradle\daemon')
    Add-Found 'Скачанные версии Gradle' (Join-Path $user '.gradle\wrapper\dists')
    Add-Found 'Скачанные версии Azure Functions' (Join-Path $local 'AzureFunctionsTools\Releases')
    Add-Found 'Кэш AutoClaw' (Join-Path $user '.openclaw-autoclaw\.compile-cache')
}

# 3. Results
$total = ($found | Measure-Object -Property SizeBytes -Sum).Sum
$found | Sort-Object SizeBytes -Descending | Format-Table -AutoSize SizeMB, FileCount, Category, Path | Out-Host
Write-Host ('Найдено папок: {0}, всего {1:N2} ГБ' -f $found.Count, ($total / 1GB)) -ForegroundColor Yellow
if (-not $Delete -or $found.Count -eq 0) { return }

# 4. Deletion
if ($Force) { $ConfirmPreference = 'None' }
$freed = 0
$deleted = 0
$failed = 0
foreach ($item in $found | Sort-Object SizeBytes -Descending) {
    if (-not $PSCmdlet.ShouldProcess("$($item.Path) ($($item.SizeMB) МБ)", 'Удалить навсегда')) { continue }
    try {
        Remove-Tree $item.Path
        $deleted++
    } catch {
        Write-Host ('  Не удалось удалить полностью {0}: {1}' -f $item.Path, $_.Exception.GetBaseException().Message) -ForegroundColor Red
        $failed++
    }
    $left = if (Test-Path -LiteralPath $item.Path) { (Get-RealFiles $item.Path | Measure-Object -Property Length -Sum).Sum } else { 0 }
    $freed += [math]::Max(0, $item.SizeBytes - $left)
}

Write-Host ("`nУдалено папок: {0}, освобождено {1:N2} ГБ, не удалось: {2}" -f $deleted, ($freed / 1GB), $failed) -ForegroundColor Green

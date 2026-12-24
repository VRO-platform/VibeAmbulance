using System.IO;
using System.Security;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.RegistryCleaner.Engine;

/// <summary>
/// Scans Windows Registry for invalid, orphaned, and obsolete entries across various sub-systems.
/// </summary>
public sealed class RegistryScanner
{
    private static readonly RegistryView[] StandardViews = [RegistryView.Registry64, RegistryView.Registry32];
    private static readonly RegistryView[] DefaultViewOnly = [RegistryView.Default];

    private static RegistryView[] GetViewsForHive(RegistryHive hive) =>
        hive == RegistryHive.CurrentUser ? DefaultViewOnly : StandardViews;

    public async Task<IReadOnlyList<RegistryIssue>> ScanAllAsync(
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        var issues = new List<RegistryIssue>();

        await Task.Run(() =>
        {
            progress?.Report(T("Сканирование: Отсутствующие общие DLL..."));
            ScanMissingSharedDlls(issues, ct);

            progress?.Report(T("Сканирование: Неверные пути приложений (App Paths)..."));
            ScanInvalidAppPaths(issues, ct);

            progress?.Report(T("Сканирование: Устаревшие записи удаления программ..."));
            ScanDeadUninstallEntries(issues, ct);

            progress?.Report(T("Сканирование: Недействительные записи автозагрузки..."));
            ScanObsoleteStartupRun(issues, ct);

            progress?.Report(T("Сканирование: Неверные ассоциации файлов..."));
            ScanObsoleteFileAssociations(issues, ct);

            progress?.Report(T("Сканирование: Недействительные записи MUI Cache..."));
            ScanInvalidMuiCache(issues, ct);

            progress?.Report(T($"Сканирование завершено. Найдено проблем: {issues.Count}"));
        }, ct);

        return issues;
    }

    /// <summary>1. Missing Shared DLLs: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs</summary>
    public void ScanMissingSharedDlls(List<RegistryIssue> issues, CancellationToken ct = default)
    {
        const string subKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs";

        foreach (var view in StandardViews)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
                if (key == null) continue;

                foreach (var valName in key.GetValueNames())
                {
                    ct.ThrowIfCancellationRequested();
                    if (string.IsNullOrWhiteSpace(valName)) continue;

                    string expandedPath = Environment.ExpandEnvironmentVariables(valName.Trim('\"', ' '));

                    if (IsCertainlyMissing(expandedPath))
                    {
                        issues.Add(new RegistryIssue(
                            Guid.NewGuid(),
                            RegistryIssueCategory.MissingSharedDll,
                            T("Отсутствующие общие DLL"),
                            RegistryHive.LocalMachine,
                            view,
                            subKeyPath,
                            valName,
                            RegistryTargetType.Value,
                            T($"Файл библиотеки не существует: {expandedPath}"),
                            $"{key.GetValue(valName)}"));
                    }
                }
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
            {
                FileLogger.Default.Warning($"RegistryScanner.ScanMissingSharedDlls ({view}) warning: {ex.Message}");
            }
        }
    }

    /// <summary>2. Invalid Application Paths: HKLM & HKCU ...\App Paths</summary>
    public void ScanInvalidAppPaths(List<RegistryIssue> issues, CancellationToken ct = default)
    {
        const string subKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
        var hives = new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser };

        foreach (var hive in hives)
        {
            // Windows shares App Paths between the 32- and 64-bit views; reading both would list every entry twice.
            foreach (var view in DefaultViewOnly)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                    using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
                    if (key == null) continue;

                    foreach (var appSubKeyName in key.GetSubKeyNames())
                    {
                        ct.ThrowIfCancellationRequested();
                        try
                        {
                            using var appKey = key.OpenSubKey(appSubKeyName, writable: false);
                            if (appKey == null) continue;

                            if (appKey.GetValue(null) is string targetPath && !string.IsNullOrWhiteSpace(targetPath))
                            {
                                // Normally the value is only a path, but some programs write a command line with arguments.
                                string cleanPath = Environment.ExpandEnvironmentVariables(targetPath.Trim('\"', ' '));
                                if (IsCertainlyMissing(cleanPath) && IsCertainlyMissing(ExtractExecutablePath(targetPath)))
                                {
                                    issues.Add(new RegistryIssue(
                                        Guid.NewGuid(),
                                        RegistryIssueCategory.InvalidAppPath,
                                        T("Неверные пути приложений"),
                                        hive,
                                        view,
                                        $"{subKeyPath}\\{appSubKeyName}",
                                        null,
                                        RegistryTargetType.Key,
                                        T($"Приложение отсутствует на диске: {cleanPath}"),
                                        targetPath));
                                }
                            }
                        }
                        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
                        {
                            // Ignore inaccessible subkey
                        }
                    }
                }
                catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
                {
                    FileLogger.Default.Warning($"RegistryScanner.ScanInvalidAppPaths ({hive}, {view}) warning: {ex.Message}");
                }
            }
        }
    }

    /// <summary>3. Dead Uninstall Entries: HKLM & HKCU ...\Uninstall</summary>
    public void ScanDeadUninstallEntries(List<RegistryIssue> issues, CancellationToken ct = default)
    {
        const string subKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        var hives = new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser };

        foreach (var hive in hives)
        {
            foreach (var view in GetViewsForHive(hive))
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                    using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
                    if (key == null) continue;

                    foreach (var unSubKeyName in key.GetSubKeyNames())
                    {
                        ct.ThrowIfCancellationRequested();
                        try
                        {
                            using var unKey = key.OpenSubKey(unSubKeyName, writable: false);
                            if (unKey == null) continue;

                            // Skip system components and updates
                            object? sysComp = unKey.GetValue("SystemComponent");
                            if (sysComp is int sysInt && sysInt == 1) continue;

                            object? parentKey = unKey.GetValue("ParentKeyName");
                            if (parentKey != null) continue;

                            // The program is still there (or may be, on a disconnected drive) while its folder or main file is.
                            string? installLocation = unKey.GetValue("InstallLocation") as string;
                            string cleanLoc = Environment.ExpandEnvironmentVariables(installLocation?.Trim('\"', ' ') ?? string.Empty);
                            if (cleanLoc.Length > 0 && !IsCertainlyMissing(cleanLoc)) continue;

                            string? icon = (unKey.GetValue("DisplayIcon") as string)?.Split(',')[0].Trim('\"', ' ');
                            if (!string.IsNullOrEmpty(icon) && File.Exists(Environment.ExpandEnvironmentVariables(icon))) continue;

                            string? displayName = unKey.GetValue("DisplayName") as string;
                            string? uninstallStr = (unKey.GetValue("UninstallString") ?? unKey.GetValue("QuietUninstallString")) as string;

                            // Without an uninstall command only a folder that is gone proves that the program is
                            if (string.IsNullOrWhiteSpace(uninstallStr))
                            {
                                if (cleanLoc.Length > 0)
                                {
                                    issues.Add(new RegistryIssue(
                                        Guid.NewGuid(),
                                        RegistryIssueCategory.DeadUninstallEntry,
                                        T("Устаревшие записи удаления"),
                                        hive,
                                        view,
                                        $"{subKeyPath}\\{unSubKeyName}",
                                        null,
                                        RegistryTargetType.Key,
                                        T($"Каталог программы удален: {cleanLoc}"),
                                        displayName ?? unSubKeyName));
                                }
                                continue;
                            }

                            // If uninstall string is MsiExec, it's Windows Installer managed
                            if (uninstallStr.IndexOf("msiexec", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                // Skip MSI entries to avoid false positives
                                continue;
                            }

                            string? exePath = FindMissingProgram(uninstallStr);
                            if (exePath != null)
                            {
                                issues.Add(new RegistryIssue(
                                    Guid.NewGuid(),
                                    RegistryIssueCategory.DeadUninstallEntry,
                                    T("Устаревшие записи удаления"),
                                    hive,
                                    view,
                                    $"{subKeyPath}\\{unSubKeyName}",
                                    null,
                                    RegistryTargetType.Key,
                                    T($"Файл деинсталлятора не найден: {exePath}"),
                                    displayName ?? unSubKeyName));
                            }
                        }
                        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
                        {
                            // Skip inaccessible subkey
                        }
                    }
                }
                catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
                {
                    FileLogger.Default.Warning($"RegistryScanner.ScanDeadUninstallEntries ({hive}, {view}) warning: {ex.Message}");
                }
            }
        }
    }

    /// <summary>4. Obsolete Startup Run entries: Run & RunOnce keys</summary>
    public void ScanObsoleteStartupRun(List<RegistryIssue> issues, CancellationToken ct = default)
    {
        var runKeys = new[]
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
        };

        var hives = new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser };

        foreach (var hive in hives)
        {
            foreach (var view in GetViewsForHive(hive))
            {
                foreach (var runPath in runKeys)
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                        using var key = baseKey.OpenSubKey(runPath, writable: false);
                        if (key == null) continue;

                        foreach (var valName in key.GetValueNames())
                        {
                            ct.ThrowIfCancellationRequested();
                            if (string.IsNullOrWhiteSpace(valName)) continue;

                            object? rawVal = key.GetValue(valName);
                            if (rawVal is not string cmdLine || string.IsNullOrWhiteSpace(cmdLine)) continue;

                            string? exePath = FindMissingProgram(cmdLine);
                            if (exePath != null)
                            {
                                issues.Add(new RegistryIssue(
                                    Guid.NewGuid(),
                                    RegistryIssueCategory.ObsoleteStartup,
                                    T("Недействительный автозапуск"),
                                    hive,
                                    view,
                                    runPath,
                                    valName,
                                    RegistryTargetType.Value,
                                    T($"Исполняемый файл не найден: {exePath}"),
                                    cmdLine));
                            }
                        }
                    }
                    catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
                    {
                        FileLogger.Default.Warning($"RegistryScanner.ScanObsoleteStartupRun ({hive}, {runPath}) warning: {ex.Message}");
                    }
                }
            }
        }
    }

    /// <summary>5. Obsolete File Associations / Extensions in Classes</summary>
    public void ScanObsoleteFileAssociations(List<RegistryIssue> issues, CancellationToken ct = default)
    {
        var hives = new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine };
        var reportedProgIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var hive in hives)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
                using var classesKey = baseKey.OpenSubKey(hive == RegistryHive.CurrentUser ? @"Software\Classes" : @"SOFTWARE\Classes", writable: false);
                if (classesKey == null) continue;

                foreach (var extName in classesKey.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    if (!extName.StartsWith('.') || extName.Length <= 1) continue;

                    // Exclude core system extensions to prevent accidental cleanup
                    if (IsProtectedExtension(extName)) continue;

                    try
                    {
                        using var extKey = classesKey.OpenSubKey(extName, writable: false);
                        if (extKey == null) continue;

                        string? progId = extKey.GetValue(null) as string;
                        if (string.IsNullOrWhiteSpace(progId) || progId.Contains('\\')) continue;

                        // Check if ProgID exists in this hive's Classes or merged ClassesRoot
                        using var progKey = classesKey.OpenSubKey(progId, writable: false);
                        using var crProgKey = progKey == null ? Registry.ClassesRoot.OpenSubKey(progId, writable: false) : null;
                        var activeProgKey = progKey ?? crProgKey;

                        if (activeProgKey == null)
                        {
                            // ProgID does not exist in either HKCU\Software\Classes or HKLM\SOFTWARE\Classes.
                            // Only the wrong default value goes: the key also holds content type, "Open with" and preview handlers.
                            issues.Add(new RegistryIssue(
                                Guid.NewGuid(),
                                RegistryIssueCategory.ObsoleteFileAssociation,
                                T("Неверные ассоциации файлов"),
                                hive,
                                RegistryView.Default,
                                $@"Software\Classes\{extName}",
                                string.Empty,
                                RegistryTargetType.Value,
                                T($"Расширение {extName} ссылается на отсутствующий тип файла «{progId}»"),
                                progId));
                        }
                        else if (progKey != null)
                        {
                            // Only report progId key deletion in the hive where progKey actually resides, and deduplicate
                            string? exe = FindMissingHandler(progKey);
                            if (exe != null && reportedProgIds.Add($"{hive}:{progId}"))
                            {
                                issues.Add(new RegistryIssue(
                                    Guid.NewGuid(),
                                    RegistryIssueCategory.ObsoleteFileAssociation,
                                    T("Неверные ассоциации файлов"),
                                    hive,
                                    RegistryView.Default,
                                    $@"Software\Classes\{progId}",
                                    null,
                                    RegistryTargetType.Key,
                                    T($"Тип файла «{progId}» открывается отсутствующей программой: {exe}"),
                                    exe));
                            }
                        }
                    }
                    catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
                    {
                        // Skip
                    }
                }
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
            {
                FileLogger.Default.Warning($"RegistryScanner.ScanObsoleteFileAssociations ({hive}) warning: {ex.Message}");
            }
        }
    }

    /// <summary>6. Invalid MUI Cache entries in HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache</summary>
    public void ScanInvalidMuiCache(List<RegistryIssue> issues, CancellationToken ct = default)
    {
        const string muiCachePath = @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";

        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
            using var key = baseKey.OpenSubKey(muiCachePath, writable: false);
            if (key == null) return;

            foreach (var valName in key.GetValueNames())
            {
                ct.ThrowIfCancellationRequested();
                if (string.IsNullOrWhiteSpace(valName)) continue;
                if (valName.Equals("LangID", StringComparison.OrdinalIgnoreCase)) continue;

                string candidate = valName.Trim();

                // Strip @ prefix and dll resource ID suffix
                if (candidate.StartsWith('@'))
                {
                    int commaIdx = candidate.LastIndexOf(',');
                    candidate = commaIdx > 1 ? candidate.Substring(1, commaIdx - 1) : candidate.Substring(1);
                }

                // Strip .FriendlyAppName or .ApplicationCompany
                if (candidate.EndsWith(".FriendlyAppName", StringComparison.OrdinalIgnoreCase))
                {
                    candidate = candidate[..^16];
                }
                else if (candidate.EndsWith(".ApplicationCompany", StringComparison.OrdinalIgnoreCase))
                {
                    candidate = candidate[..^19];
                }

                candidate = Environment.ExpandEnvironmentVariables(candidate.Trim('\"', ' '));

                if (IsCertainlyMissing(candidate))
                {
                    issues.Add(new RegistryIssue(
                        Guid.NewGuid(),
                        RegistryIssueCategory.InvalidMuiCache,
                        T("Недействительный MUI Cache"),
                        RegistryHive.CurrentUser,
                        RegistryView.Default,
                        muiCachePath,
                        valName,
                        RegistryTargetType.Value,
                        T($"Сохранено название программы, которой больше нет на диске: {candidate}"),
                        $"{key.GetValue(valName)}"));
                }
            }
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            FileLogger.Default.Warning($"RegistryScanner.ScanInvalidMuiCache warning: {ex.Message}");
        }
    }

    /// <summary>
    /// The program every command of a file type starts, when all of them are certainly gone; otherwise null.
    /// A type that is also a COM class or is opened by a component (DelegateExecute, DropTarget) is never reported.
    /// </summary>
    internal static string? FindMissingHandler(RegistryKey progKey)
    {
        string[] parts = progKey.GetSubKeyNames();
        if (parts.Contains("CLSID", StringComparer.OrdinalIgnoreCase) || parts.Contains("CurVer", StringComparer.OrdinalIgnoreCase)) return null;

        using var shellKey = progKey.OpenSubKey("shell", writable: false);
        if (shellKey == null) return null;

        string? missing = null;
        foreach (string verb in shellKey.GetSubKeyNames())
        {
            using var verbKey = shellKey.OpenSubKey(verb, writable: false);
            using var commandKey = verbKey?.OpenSubKey("command", writable: false);
            using var dropTarget = verbKey?.OpenSubKey("DropTarget", writable: false);
            if (dropTarget != null || commandKey?.GetValue("DelegateExecute") != null) return null;

            string? exe = FindMissingProgram(commandKey?.GetValue(null) as string);
            if (exe == null) return null;
            missing ??= exe;
        }
        return missing;
    }

    /// <summary>The program a command line starts, when that file is certainly gone; otherwise null.</summary>
    internal static string? FindMissingProgram(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;

        string? path = ExtractExecutablePath(commandLine);
        // Without quotes and without ".exe" it is unknown where the path ends and the arguments begin.
        bool ambiguous = !commandLine.TrimStart().StartsWith('\"') && commandLine.Trim().Contains(' ') &&
                         path?.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) != true;
        return !ambiguous && IsCertainlyMissing(path) ? path : null;
    }

    /// <summary>
    /// True only when the file or folder is certainly gone. Everything that cannot be decided counts as present: network and
    /// removable drives, drives that are not connected, unknown variables, folders without access, Store apps and their aliases.
    /// </summary>
    internal static bool IsCertainlyMissing(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Contains('%') || path.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase)) return false;
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || !Path.IsPathFullyQualified(path)) return false;

        try
        {
            var drive = new DriveInfo(path[..1]);
            return drive.DriveType == DriveType.Fixed && drive.IsReady && PossiblePlaces(path).All(IsGone);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>A 32-bit program sees System32 and Program Files in other folders than this 64-bit one, and ".exe" may be left out.</summary>
    private static IEnumerable<string> PossiblePlaces(string path)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        (string From, string To)[] redirections =
        [
            (windows + @"\System32\", windows + @"\SysWOW64\"),
            (windows + @"\Sysnative\", windows + @"\System32\"),
            (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + "\\", Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) + "\\")
        ];

        var places = redirections
            .Where(r => path.StartsWith(r.From, StringComparison.OrdinalIgnoreCase))
            .Select(r => r.To + path[r.From.Length..])
            .Prepend(path).ToList();
        return Path.HasExtension(path) ? places : places.Concat(places.Select(p => p + ".exe").ToList());
    }

    private static bool IsGone(string path)
    {
        try
        {
            File.GetAttributes(path);
            return false;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return true;
        }
    }

    /// <summary>
    /// Parses an executable path from a command line string.
    /// Handles quoted paths, unquoted paths with spaces, and parameters.
    /// </summary>
    public static string? ExtractExecutablePath(string rawCommandLine)
    {
        if (string.IsNullOrWhiteSpace(rawCommandLine)) return null;

        string trimmed = rawCommandLine.Trim();

        // 1. Quoted path: "C:\Program Files\App\app.exe" /arg
        if (trimmed.StartsWith('\"'))
        {
            int closeQuote = trimmed.IndexOf('\"', 1);
            if (closeQuote > 1)
            {
                string path = trimmed.Substring(1, closeQuote - 1);
                return Environment.ExpandEnvironmentVariables(path);
            }
        }

        // 2. Unquoted path: test substring up to .exe or progressive space tokens
        string expanded = Environment.ExpandEnvironmentVariables(trimmed);
        // ".exe" must end a word: "C:\old.exe.files\app.exe" is one path
        var exe = Regex.Match(expanded, @"^.+?\.exe(?=$|[\s"",])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (exe.Success) return exe.Value.Trim('\"', ' ');

        // Test progressive space-delimited prefixes in case an unquoted path with spaces omits .exe or is a non-.exe binary
        int searchPos = 0;
        while (searchPos < expanded.Length)
        {
            int spaceIdx = expanded.IndexOf(' ', searchPos);
            string prefix = (spaceIdx > 0 ? expanded[..spaceIdx] : expanded).Trim('\"', ' ');
            if (Path.IsPathRooted(prefix) && (File.Exists(prefix) || File.Exists(prefix + ".exe")))
            {
                return File.Exists(prefix) ? prefix : prefix + ".exe";
            }
            if (spaceIdx < 0) break;
            searchPos = spaceIdx + 1;
        }

        // 3. Fallback: take first whitespace-delimited token
        int firstSpace = expanded.IndexOf(' ');
        return firstSpace > 0 ? expanded[..firstSpace].Trim('\"', ' ') : expanded.Trim('\"', ' ');
    }

    private static bool IsProtectedExtension(string ext)
    {
        var protectedExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".sys", ".txt", ".bat", ".cmd", ".lnk", ".ini", ".com",
            ".msi", ".zip", ".reg", ".ps1", ".vbs", ".cpl", ".scr", ".msc"
        };

        return protectedExts.Contains(ext);
    }
}

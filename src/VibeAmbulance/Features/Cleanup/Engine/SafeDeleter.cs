using System.Runtime.InteropServices;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Cleanup.Engine;

/// <summary>
/// Safe file and directory deleter implementing strict safety rules:
/// - Never delete excluded paths.
/// - Never follow reparse points / junctions / symlinks (delete only the link, not the target).
/// - Temp files younger than minimum age (default 60 mins) are skipped.
/// - Locked files are safely skipped and counted.
/// - Stopping in the middle returns what was already done (<see cref="CleanupResult.WasCancelled"/>).
/// - Progress is reported continuously.
/// </summary>
public static class SafeDeleter
{
    public static async Task<CleanupResult> DeleteItemsAsync(
        IReadOnlyList<CleanupItem> items,
        CleanupContext ctx,
        IProgress<CleanupProgress>? progress,
        CancellationToken ct,
        bool sendToRecycleBin = false)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(ctx);

        var result = new CleanupResult();
        var selectedItems = items.Where(i => i.IsSelected).ToList();
        int total = selectedItems.Count;
        int processed = 0;
        var minAgeCutoff = TempAgeCutoff(ctx);
        long lastReportTicks = 0;

        await Task.Run(() =>
        {
            foreach (var item in selectedItems)
            {
                if (ct.IsCancellationRequested)
                {
                    result.WasCancelled = true;
                    break;
                }
                processed++;

                if (string.IsNullOrWhiteSpace(item.Path))
                {
                    result.SkippedCount++;
                    continue;
                }

                if (IsProtectedPath(item.Path))
                {
                    ctx.Logger.Warning(T($"[SECURITY] Удаление защищенного системного пути заблокировано: {item.Path}"));
                    result.Skip(ReasonProtected, T($"[Защита Windows] Заблокирована попытка удаления защищенного системного пути: {item.Path}"));
                    continue;
                }

                if (ctx.IsExcluded(item.Path))
                {
                    ctx.Logger.Info(T($"Пропущен путь (в списке исключений): {item.Path}"));
                    result.Skip(ReasonExcluded);
                    continue;
                }

                try
                {
                    if (item.IsDirectory)
                    {
                        DeleteDirectoryRecursively(item.Path, ctx, minAgeCutoff, result, ct, sendToRecycleBin);
                    }
                    else
                    {
                        DeleteSingleFile(item.Path, ctx, minAgeCutoff, result, sendToRecycleBin);
                    }
                }
                catch (OperationCanceledException)
                {
                    result.WasCancelled = true;
                    break;
                }
                catch (Exception ex)
                {
                    ctx.Logger.Warning(T($"Ошибка при удалении {item.Path}: {ex.Message}"));
                    result.Skip(ReasonOf(ex), $"{item.Path}: {ex.Message}");
                }

                long nowTicks = Environment.TickCount64;
                if (processed == total || processed % 25 == 0 || (nowTicks - lastReportTicks) >= 60)
                {
                    lastReportTicks = nowTicks;
                    progress?.Report(new CleanupProgress(item.Path, processed, total, result.FreedBytes + result.RecycledBytes));
                }
            }
        }, ct).ConfigureAwait(false);

        return result;
    }

    private static string ReasonProtected => T("защищены");
    private static string ReasonExcluded => T("в списке исключений");
    private static string ReasonTooYoung => T("новые временные файлы (могут быть нужны программам)");
    private static string ReasonNotRecycled => T("не удалось переместить в Корзину");

    private static string ReasonOf(Exception ex) => ex switch
    {
        UnauthorizedAccessException => T("нет доступа"),
        // ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
        IOException { HResult: unchecked((int)0x80070020) or unchecked((int)0x80070021) } => T("заняты другой программой"),
        _ => T("не удалось удалить")
    };

    internal static DateTime TempAgeCutoff(CleanupContext ctx) => DateTime.UtcNow.AddMinutes(-Math.Max(0, ctx.Settings.TempMinAgeMinutes));

    /// <summary>An unpacked or copied file keeps its old write time, so the creation time counts as well.</summary>
    internal static DateTime LastTouchedUtc(FileInfo file) =>
        file.CreationTimeUtc > file.LastWriteTimeUtc ? file.CreationTimeUtc : file.LastWriteTimeUtc;

    private static void DeleteSingleFile(string filePath, CleanupContext ctx, DateTime minAgeCutoff, CleanupResult result, bool sendToRecycleBin = false)
    {
        if (IsProtectedPath(filePath))
        {
            result.Skip(ReasonProtected);
            return;
        }

        var fileInfo = new FileInfo(filePath);
        if (!fileInfo.Exists) return;

        // Skip files that are too young in Temp locations
        if (IsInsideTemp(filePath) && LastTouchedUtc(fileInfo) > minAgeCutoff)
        {
            result.Skip(ReasonTooYoung);
            return;
        }

        long size = fileInfo.Length;
        if (sendToRecycleBin)
        {
            if (!TryMoveToRecycleBin(fileInfo.FullName))
            {
                ctx.Logger.Warning(T($"Не удалось отправить в Корзину: {filePath}"));
                result.Skip(ReasonNotRecycled, T($"{filePath}: файл не помещается в Корзину или занят, он оставлен на месте"));
                return;
            }
            result.RecycledBytes += size;
        }
        else
        {
            bool wasReadOnly = fileInfo.IsReadOnly;
            try
            {
                if (wasReadOnly) fileInfo.IsReadOnly = false;
                fileInfo.Delete();
            }
            catch when (wasReadOnly)
            {
                try { fileInfo.IsReadOnly = true; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                throw;
            }
            result.FreedBytes += size;
        }

        (ctx.Logger as FileLogger)?.Deleted(filePath, size);
        result.DeletedCount++;
    }

    #region Recycle Bin

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEOPSTRUCT
    {
        public IntPtr hwnd;
        public uint wFunc;
        public string pFrom;
        public string? pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)] public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public string? lpszProgressTitle;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperation(ref SHFILEOPSTRUCT op);

    private const uint FO_DELETE = 3;
    private const ushort FOF_SILENT = 0x0004, FOF_NOCONFIRMATION = 0x0010, FOF_ALLOWUNDO = 0x0040, FOF_NOERRORUI = 0x0400, FOF_WANTNUKEWARNING = 0x4000;

    private static bool TryMoveToRecycleBin(string fullPath)
    {
        var op = new SHFILEOPSTRUCT
        {
            wFunc = FO_DELETE,
            pFrom = fullPath + "\0\0",
            // WANTNUKEWARNING: without it Windows silently destroys a file that does not fit into the bin.
            fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI | FOF_WANTNUKEWARNING
        };
        return SHFileOperation(ref op) == 0 && !op.fAnyOperationsAborted && !File.Exists(fullPath);
    }

    #endregion

    private static void DeleteDirectoryRecursively(string dirPath, CleanupContext ctx, DateTime minAgeCutoff, CleanupResult result, CancellationToken ct, bool sendToRecycleBin = false)
    {
        ct.ThrowIfCancellationRequested();
        if (IsProtectedPath(dirPath))
        {
            result.Skip(ReasonProtected);
            return;
        }

        var dirInfo = new DirectoryInfo(dirPath);
        if (!dirInfo.Exists) return;

        // If the directory itself is a junction/symlink, only unbind/delete the link
        if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            dirInfo.Delete();
            result.DeletedCount++;
            return;
        }

        // Enumerate files
        try
        {
            foreach (var file in dirInfo.EnumerateFiles("*", SearchOption.TopDirectoryOnly))
            {
                ct.ThrowIfCancellationRequested();
                if (IsProtectedPath(file.FullName) || ctx.IsExcluded(file.FullName))
                {
                    result.Skip(ReasonExcluded);
                    continue;
                }

                try
                {
                    DeleteSingleFile(file.FullName, ctx, minAgeCutoff, result, sendToRecycleBin);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    result.Skip(ReasonOf(ex), $"{file.FullName}: {ex.Message}");
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            result.Skip(ReasonOf(ex), $"{dirPath}: {ex.Message}");
        }

        // Enumerate subdirectories
        try
        {
            foreach (var subDir in dirInfo.EnumerateDirectories("*", SearchOption.TopDirectoryOnly))
            {
                ct.ThrowIfCancellationRequested();
                if (IsProtectedPath(subDir.FullName) || ctx.IsExcluded(subDir.FullName))
                {
                    result.Skip(ReasonExcluded);
                    continue;
                }

                try
                {
                    if (subDir.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        subDir.Delete();
                        result.DeletedCount++;
                        continue;
                    }

                    DeleteDirectoryRecursively(subDir.FullName, ctx, minAgeCutoff, result, ct, sendToRecycleBin);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    result.Skip(ReasonOf(ex), $"{subDir.FullName}: {ex.Message}");
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            result.Skip(ReasonOf(ex), $"{dirPath}: {ex.Message}");
        }

        // Try removing the directory itself if now empty and not protected
        try
        {
            if (!IsProtectedPath(dirInfo.FullName) && !dirInfo.EnumerateFileSystemInfos().Any())
            {
                if (dirInfo.Attributes.HasFlag(FileAttributes.ReadOnly))
                {
                    dirInfo.Attributes &= ~FileAttributes.ReadOnly;
                }
                dirInfo.Delete();
            }
        }
        catch
        {
            // best effort for parent dir
        }
    }

    private static bool IsInsideTemp(string path)
    {
        var full = Path.GetFullPath(path);
        return IsInside(full, Path.GetTempPath()) ||
               full.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
               full.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>True when <paramref name="path"/> is the folder itself or lies below it (by whole names, not by prefix).</summary>
    internal static bool IsInside(string path, string folder)
    {
        folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        return path.StartsWith(folder, StringComparison.OrdinalIgnoreCase) &&
               (path.Length == folder.Length || path[folder.Length] == Path.DirectorySeparatorChar || folder.EndsWith(Path.DirectorySeparatorChar));
    }

    /// <summary>Caches of programs installed in Program Files; everything else there is a part of a program.</summary>
    private static readonly string[] AllowedProgramFilesDirs = [@"Steam\appcache\httpcache", @"Steam\dumps"];

    /// <summary>Folders which must stay even when their contents are cleaned.</summary>
    private static readonly Lazy<HashSet<string>> ProtectedUserRoots = new(() => new HashSet<string>(
        new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)) ?? "",
            Path.Combine(Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)) ?? "", "LocalLow"),
            Environment.GetEnvironmentVariable("OneDrive") ?? ""
        }
        .Concat(UserFolders.Existing)
        .Where(p => p.Length > 0)
        .Select(Path.TrimEndingDirectorySeparator), StringComparer.OrdinalIgnoreCase));

    /// <summary>
    /// Checks whether the given path points to a protected Windows operating system directory,
    /// critical system file, system drive root, or user profile root that must never be deleted.
    /// </summary>
    public static bool IsProtectedPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return true;

        string full;
        try
        {
            full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim()));
        }
        catch
        {
            return true; // Malformed path is treated as protected to prevent dangerous behavior
        }

        full = Path.TrimEndingDirectorySeparator(full);

        // 1. Root of any drive (e.g. C:, C:\, D:\)
        string? root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root)) return true;
        string rootTrimmed = Path.TrimEndingDirectorySeparator(root);
        if (string.Equals(full, rootTrimmed, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(full, root, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // 2. Windows folder and system subdirectories
        string winDir = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        if (string.Equals(full, winDir, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (full.StartsWith(winDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        {
            // Specific full memory dump file is allowed for CrashDumpsCategory
            string memDump = Path.Combine(winDir, "MEMORY.DMP");
            if (string.Equals(full, memDump, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // Inside C:\Windows. Only specific temporary / cache / log folders are allowed for content cleaning:
            string[] allowedWinDirs =
            [
                Path.Combine(winDir, "Temp"),
                Path.Combine(winDir, "SoftwareDistribution", "Download"),
                Path.Combine(winDir, "Prefetch"),
                Path.Combine(winDir, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
                Path.Combine(winDir, "ServiceProfiles", "LocalService", "AppData", "Local", "FontCache"),
                Path.Combine(winDir, "Minidump"),
                Path.Combine(winDir, "LiveKernelReports"),
                Path.Combine(winDir, "Logs", "CBS"),
                Path.Combine(winDir, "Logs", "DISM"),
                Path.Combine(winDir, "Logs", "WindowsUpdate"),
                Path.Combine(winDir, "Logs", "waasmedic"),
                Path.Combine(winDir, "Logs", "NetSetup"),
                Path.Combine(winDir, "Logs", "MoSetup"),
                Path.Combine(winDir, "Panther", "UnattendGC")
            ];

            // The allowed root folders themselves can never be deleted
            foreach (var allowedDir in allowedWinDirs)
            {
                if (string.Equals(full, allowedDir, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            bool insideAllowed = false;
            foreach (var allowedDir in allowedWinDirs)
            {
                if (full.StartsWith(allowedDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    insideAllowed = true;
                    break;
                }
            }

            if (!insideAllowed)
            {
                // Everything else in C:\Windows (System32, SysWOW64, WinSxS, INF, assembly, drivers, system binaries) is STRICTLY PROTECTED!
                return true;
            }
        }

        // 3. Program Files and Program Files (x86)
        string progFiles = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        string progFilesX86 = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        foreach (var programs in new[] { progFiles, progFilesX86 })
        {
            if (programs.Length > 0 && IsInside(full, programs) &&
                !AllowedProgramFilesDirs.Any(dir => IsInside(full, Path.Combine(programs, dir))))
            {
                return true;
            }
        }

        // The folder this program runs from, and every folder above it
        if (IsInside(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory), full))
        {
            return true;
        }

        // 4. User profile root and Users directory
        string userProfile = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        if (string.Equals(full, userProfile, StringComparison.OrdinalIgnoreCase) || ProtectedUserRoots.Value.Contains(full))
        {
            return true;
        }
        var usersDir = Directory.GetParent(userProfile)?.FullName;
        if (!string.IsNullOrEmpty(usersDir) && string.Equals(full, Path.TrimEndingDirectorySeparator(usersDir), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // 5. CommonApplicationData (C:\ProgramData) root and C:\ProgramData\Microsoft
        string progData = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        if (string.Equals(full, progData, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(full, Path.Combine(progData, "Microsoft"), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // 6. Critical boot and OS files & folders on any drive root
        string name = Path.GetFileName(full);
        if (string.IsNullOrEmpty(name)) return true;

        string? parentDir = Path.GetDirectoryName(full);
        bool isAtDriveRoot = !string.IsNullOrEmpty(parentDir) &&
                             (string.Equals(Path.TrimEndingDirectorySeparator(parentDir), rootTrimmed, StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(parentDir, root, StringComparison.OrdinalIgnoreCase));

        if (isAtDriveRoot)
        {
            string[] protectedRootNames =
            [
                "bootmgr", "bootnxt", "bcd", "pagefile.sys", "swapfile.sys", "hiberfil.sys",
                "dumpstack.log", "dumpstack.log.tmp", "ntldr", "boot.ini",
                "system volume information", "recovery", "$recycle.bin", "config.msi", "boot"
            ];

            foreach (var pn in protectedRootNames)
            {
                if (string.Equals(name, pn, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }
}

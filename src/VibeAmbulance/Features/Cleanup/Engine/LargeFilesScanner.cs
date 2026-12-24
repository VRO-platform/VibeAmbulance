using CommunityToolkit.Mvvm.ComponentModel;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Cleanup.Engine;

public enum LargeFileFilter
{
    Min100MB,
    Min500MB,
    Min1GB
}

public sealed record LargeFileScanProgress(
    string CurrentPath,
    int FilesScanned,
    int LargeFilesFound,
    long TotalLargeFilesBytes);

public sealed record LargeFileInfo(
    string Path,
    long SizeBytes,
    string Extension,
    DateTime LastModifiedUtc,
    DateTime? CreatedUtc = null,
    FileAttributes? Attributes = null,
    bool IsSelected = false)
{
    public string FormattedSize => ByteSize.Format(SizeBytes);
    public string FileName => System.IO.Path.GetFileName(Path);
    public CleanupItem ToCleanupItem() => new(Path, SizeBytes, IsDirectory: false, IsSelected: IsSelected);
}

public partial class LargeFileItemViewModel : ObservableObject
{
    public LargeFileInfo FileInfo { get; }

    [ObservableProperty]
    private bool _isSelected;

    public string Path => FileInfo.Path;
    public string FileName => FileInfo.FileName;
    public long SizeBytes => FileInfo.SizeBytes;
    public string FormattedSize => FileInfo.FormattedSize;
    public string ExactSizeBytesFormatted => T($"{SizeBytes:N0} байт");
    public string Extension => FileInfo.Extension;
    public string ExtensionUpper => string.IsNullOrEmpty(Extension) ? "FILE" : Extension.TrimStart('.').ToUpperInvariant();
    public string DirectoryName => System.IO.Path.GetDirectoryName(Path) ?? string.Empty;
    public DateTime LastModifiedUtc => FileInfo.LastModifiedUtc;
    public string LastModifiedDisplay => LastModifiedUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss");
    public string LastModifiedDate => LastModifiedUtc.ToLocalTime().ToString("dd.MM.yyyy");
    public DateTime CreatedUtc => FileInfo.CreatedUtc ?? FileInfo.LastModifiedUtc;
    public string CreatedDisplay => CreatedUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss");
    public FileAttributes Attributes => FileInfo.Attributes ?? FileAttributes.Normal;
    public string AttributesDisplay => FormatAttributes(Attributes);
    public string CategoryName => GetCategory(Extension);
    public string CategoryIcon => GetCategoryIcon(CategoryName);

    public LargeFileItemViewModel(LargeFileInfo fileInfo, bool isSelected = false)
    {
        FileInfo = fileInfo;
        _isSelected = isSelected;
    }

    public static string GetCategory(string extension)
    {
        string ext = (extension ?? string.Empty).ToLowerInvariant().TrimStart('.');
        return ext switch
        {
            "mp4" or "mkv" or "avi" or "mov" or "wmv" or "flv" or "webm" or "m4v" => T("Видео"),
            "zip" or "rar" or "7z" or "tar" or "gz" or "bz2" or "xz" => T("Архивы"),
            "iso" or "vhd" or "vhdx" or "img" or "bin" or "cue" or "mdf" => T("Образы"),
            "exe" or "msi" or "appx" or "msix" => T("Установщики"),
            "bak" or "db" or "sql" or "log" or "sqlite" or "sqlite3" or "ldf" or "accdb" => T("Бэкапы и базы"),
            _ => T("Другое")
        };
    }

    public static string GetCategoryIcon(string category) => category switch
    {
        var name when name == T("Видео") => "\uE714",
        var name when name == T("Архивы") => "\uF012",
        var name when name == T("Образы") => "\uEDA2",
        var name when name == T("Установщики") => "\uE7B8",
        var name when name == T("Бэкапы и базы") => "\uE74E",
        _ => "\uE8A5"
    };

    private static string FormatAttributes(FileAttributes attrs)
    {
        var list = new List<string>();
        if (attrs.HasFlag(FileAttributes.ReadOnly)) list.Add(T("Только чтение"));
        if (attrs.HasFlag(FileAttributes.Hidden)) list.Add(T("Скрытый"));
        if (attrs.HasFlag(FileAttributes.Archive)) list.Add(T("Архивный"));
        if (attrs.HasFlag(FileAttributes.Compressed)) list.Add(T("Сжатый"));
        if (attrs.HasFlag(FileAttributes.Encrypted)) list.Add(T("Зашифрован"));
        if (list.Count == 0) return T("Обычный");
        return string.Join(", ", list);
    }
}

public sealed class LargeFilesScanner
{
    public const long Threshold100MB = 100L * 1024 * 1024;
    public const long Threshold500MB = 500L * 1024 * 1024;
    public const long Threshold1GB = 1024L * 1024 * 1024;

    /// <summary>Folders of Windows and of installed programs: nothing there is a personal file.</summary>
    internal static readonly HashSet<string> SystemFoldersToSkip = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows",
        "Program Files",
        "Program Files (x86)",
        "ProgramData",
        "AppData",
        "$Recycle.Bin",
        "System Volume Information",
        "Recovery",
        "Config.Msi"
    };

    public static long GetBytesFromFilter(LargeFileFilter filter) => filter switch
    {
        LargeFileFilter.Min100MB => Threshold100MB,
        LargeFileFilter.Min500MB => Threshold500MB,
        LargeFileFilter.Min1GB => Threshold1GB,
        _ => Threshold100MB
    };

    public async Task<IReadOnlyList<LargeFileInfo>> ScanUserDirectoriesAsync(
        CleanupContext ctx,
        long minSizeBytes = Threshold100MB,
        IProgress<LargeFileScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        var results = new List<LargeFileInfo>();
        int scannedCount = 0;
        long totalFoundBytes = 0;

        await Task.Run(() =>
        {
            foreach (var folder in UserFolders.Existing)
            {
                ct.ThrowIfCancellationRequested();
                ScanDirectoryCore(folder, minSizeBytes, ctx, results, ref scannedCount, ref totalFoundBytes, progress, ct);
            }
        }, ct).ConfigureAwait(false);

        return results.OrderByDescending(f => f.SizeBytes).ToList();
    }

    public async Task<IReadOnlyList<LargeFileInfo>> ScanDrivesAsync(
        IEnumerable<string>? driveRoots = null,
        CleanupContext? ctx = null,
        long minSizeBytes = Threshold100MB,
        IProgress<LargeFileScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        ctx ??= CleanupContext.CreateDefault();
        var drives = driveRoots?.ToList() ?? DriveInfo.GetDrives()
            .Where(d => d.DriveType == DriveType.Fixed && d.IsReady)
            .Select(d => d.RootDirectory.FullName)
            .ToList();

        var results = new List<LargeFileInfo>();
        int scannedCount = 0;
        long totalFoundBytes = 0;

        await Task.Run(() =>
        {
            foreach (var drive in drives)
            {
                ct.ThrowIfCancellationRequested();
                ScanDirectoryCore(drive, minSizeBytes, ctx, results, ref scannedCount, ref totalFoundBytes, progress, ct);
            }
        }, ct).ConfigureAwait(false);

        return results.OrderByDescending(f => f.SizeBytes).ToList();
    }

    public async Task<IReadOnlyList<LargeFileInfo>> ScanDirectoryAsync(
        string directoryPath,
        CleanupContext ctx,
        long minSizeBytes = Threshold100MB,
        IProgress<LargeFileScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        var results = new List<LargeFileInfo>();
        int scannedCount = 0;
        long totalFoundBytes = 0;

        await Task.Run(() =>
        {
            ScanDirectoryCore(directoryPath, minSizeBytes, ctx, results, ref scannedCount, ref totalFoundBytes, progress, ct);
        }, ct).ConfigureAwait(false);

        return results.OrderByDescending(f => f.SizeBytes).ToList();
    }

    public static Task<CleanupResult> DeleteSelectedAsync(
        IEnumerable<LargeFileInfo> files,
        CleanupContext ctx,
        IProgress<CleanupProgress>? progress = null,
        CancellationToken ct = default,
        bool sendToRecycleBin = false)
    {
        var itemsToDelete = files
            .Where(f => f.IsSelected)
            .Select(f => f.ToCleanupItem())
            .ToList();

        return SafeDeleter.DeleteItemsAsync(itemsToDelete, ctx, progress, ct, sendToRecycleBin);
    }

    private static void ScanDirectoryCore(
        string rootDir,
        long minSizeBytes,
        CleanupContext ctx,
        List<LargeFileInfo> results,
        ref int scannedCount,
        ref long totalFoundBytes,
        IProgress<LargeFileScanProgress>? progress,
        CancellationToken ct)
    {
        var stack = new Stack<string>();
        stack.Push(rootDir);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var current = stack.Pop();

            DirectoryInfo dirInfo;
            try
            {
                dirInfo = new DirectoryInfo(current);
                if (!dirInfo.Exists) continue;

                // Never follow reparse points (symlinks, junctions)
                if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            if (ctx.IsExcluded(current)) continue;

            // Enumerate files
            try
            {
                foreach (var file in dirInfo.EnumerateFiles("*", SearchOption.TopDirectoryOnly))
                {
                    ct.ThrowIfCancellationRequested();
                    scannedCount++;

                    long len;
                    DateTime lastMod;
                    DateTime created;
                    FileAttributes attrs;
                    try
                    {
                        attrs = file.Attributes;
                        if (attrs.HasFlag(FileAttributes.ReparsePoint) || attrs.HasFlag(FileAttributes.Offline))
                            continue;
                        len = file.Length;
                        lastMod = file.LastWriteTimeUtc;
                        created = file.CreationTimeUtc;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        continue;
                    }

                    // Only the few large files need the path checks
                    if (len >= minSizeBytes)
                    {
                        if (SafeDeleter.IsProtectedPath(file.FullName) || ctx.IsExcluded(file.FullName)) continue;

                        var info = new LargeFileInfo(file.FullName, len, file.Extension, lastMod, created, attrs);
                        results.Add(info);
                        totalFoundBytes += len;

                        progress?.Report(new LargeFileScanProgress(
                            file.FullName, scannedCount, results.Count, totalFoundBytes));
                    }
                    else if (scannedCount % 500 == 0)
                    {
                        progress?.Report(new LargeFileScanProgress(
                            file.FullName, scannedCount, results.Count, totalFoundBytes));
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Access denied or folder disappeared
            }

            // Enumerate subdirectories
            try
            {
                foreach (var subDir in dirInfo.EnumerateDirectories("*", SearchOption.TopDirectoryOnly))
                {
                    if (subDir.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                    if (SystemFoldersToSkip.Contains(subDir.Name)) continue;
                    if (ctx.IsExcluded(subDir.FullName)) continue;

                    stack.Push(subDir.FullName);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Access denied
            }
        }
    }
}

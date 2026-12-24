using System.IO.Enumeration;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Cleanup.Engine;

public abstract class CategoryBase : ICleanupCategory
{
    protected static readonly string Local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    protected static readonly string Roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    protected static readonly string Profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    protected static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    protected static readonly string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    /// <summary>Real cache folders of a Chromium/Electron profile. Cookies, history and logins are not among them.</summary>
    private static readonly string[] ChromiumCacheFolders =
        ["Cache", "Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache", @"Service Worker\CacheStorage"];

    public abstract string Id { get; }
    public abstract string Group { get; }
    public abstract string Title { get; }
    public abstract string Description { get; }
    public abstract RiskLevel Risk { get; }
    public virtual bool RequiresAdmin => false;

    public abstract Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct);

    public virtual Task<CleanupResult> CleanAsync(
        IReadOnlyList<CleanupItem> items,
        CleanupContext ctx,
        IProgress<CleanupProgress> p,
        CancellationToken ct)
    {
        var selectedItems = items.Where(i => i.IsSelected).ToList();
        return SafeDeleter.DeleteItemsAsync(selectedItems, ctx, p, ct);
    }

    protected static Task<IReadOnlyList<CleanupItem>> Found(List<CleanupItem> items) => Task.FromResult<IReadOnlyList<CleanupItem>>(items);

    /// <summary>Adds the folder as one item when it exists, is not excluded and holds at least <paramref name="minBytes"/>.</summary>
    protected static void AddFolder(List<CleanupItem> items, string path, CleanupContext ctx, CancellationToken ct, string? note = null, long minBytes = 1)
    {
        ct.ThrowIfCancellationRequested();
        if (!Directory.Exists(path) || ctx.IsExcluded(path)) return;
        long size = GetDirectorySizeSafe(path, ctx, ct);
        if (size >= minBytes) items.Add(new CleanupItem(path, size, IsDirectory: true, IsSelected: note is null, note));
    }

    protected static void AddChromiumCaches(List<CleanupItem> items, string profileDir, CleanupContext ctx, CancellationToken ct)
    {
        foreach (var sub in ChromiumCacheFolders)
            AddFolder(items, Path.Combine(profileDir, sub), ctx, ct);
    }

    /// <summary>Caches of all profiles inside a Chromium "User Data" (or WebView2 "EBWebView") folder.</summary>
    protected static void AddChromiumProfiles(List<CleanupItem> items, string userDataDir, CleanupContext ctx, CancellationToken ct)
    {
        AddFolder(items, Path.Combine(userDataDir, "component_crx_cache"), ctx, ct);
        foreach (var profile in SubFolders(userDataDir))
        {
            var name = Path.GetFileName(profile);
            if (name.Equals("Default", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("System Profile", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("Profile", StringComparison.OrdinalIgnoreCase))
            {
                AddChromiumCaches(items, profile, ctx, ct);
            }
        }
    }

    /// <summary>Direct subfolders without links; an empty list when the folder is missing or not readable.</summary>
    protected static IReadOnlyList<string> SubFolders(string path, string pattern = "*")
    {
        try
        {
            return new DirectoryInfo(path).EnumerateDirectories(pattern)
                .Where(d => !d.Attributes.HasFlag(FileAttributes.ReparsePoint))
                .Select(d => d.FullName)
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    protected static List<CleanupItem> ScanDirectoryItems(
        string directoryPath,
        CleanupContext ctx,
        string searchPattern = "*",
        bool topDirectoryOnly = true,
        CancellationToken ct = default,
        bool filterTempAge = false)
    {
        var items = new List<CleanupItem>();
        if (!Directory.Exists(directoryPath)) return items;

        DateTime? minAgeCutoff = filterTempAge ? SafeDeleter.TempAgeCutoff(ctx) : null;

        try
        {
            var dir = new DirectoryInfo(directoryPath);
            if (topDirectoryOnly)
            {
                foreach (var f in dir.EnumerateFiles(searchPattern, SearchOption.TopDirectoryOnly))
                {
                    ct.ThrowIfCancellationRequested();
                    if (ctx.IsExcluded(f.FullName)) continue;
                    if (minAgeCutoff is { } cutoff && SafeDeleter.LastTouchedUtc(f) > cutoff) continue;
                    items.Add(new CleanupItem(f.FullName, f.Length, false));
                }

                // A pattern asks for certain files. Folders next to them (game saves, for example) are not junk.
                if (searchPattern != "*") return items;

                // Development leaves thousands of small folders in Temp, and an SSD answers several requests at once
                items.AddRange(dir.EnumerateDirectories("*", SearchOption.TopDirectoryOnly)
                    .Where(d => !ctx.IsExcluded(d.FullName))
                    .AsParallel().AsOrdered().WithDegreeOfParallelism(4).WithCancellation(ct)
                    .Select(d => new CleanupItem(d.FullName, GetDirectorySizeSafe(d.FullName, ctx, ct, minAgeCutoff), true))
                    .Where(item => item.SizeBytes > 0));
            }
            else
            {
                foreach (var f in EnumerateFilesDeep(directoryPath, ctx, ct, searchPattern))
                {
                    try { items.Add(new CleanupItem(f.FullName, f.Length, false)); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Access denied or folder disappeared
        }

        return items;
    }

    /// <param name="touchedBefore">Files touched later are not counted: the deleter will leave them.</param>
    protected static long GetDirectorySizeSafe(string dirPath, CleanupContext ctx, CancellationToken ct = default, DateTime? touchedBefore = null)
    {
        long size = 0;
        foreach (var f in EnumerateFilesDeep(dirPath, ctx, ct))
        {
            try
            {
                if (touchedBefore is null || SafeDeleter.LastTouchedUtc(f) <= touchedBefore) size += f.Length;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return size;
    }

    /// <summary>All files below the folder; links and exclusions are not entered, unreadable folders are passed over.</summary>
    private static IEnumerable<FileInfo> EnumerateFilesDeep(string root, CleanupContext ctx, CancellationToken ct, string pattern = "*")
    {
        var stack = new Stack<string>();
        stack.Push(root);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var current = stack.Pop();
            if (ctx.IsExcluded(current)) continue;

            List<FileInfo> files = [];
            try
            {
                var dir = new DirectoryInfo(current);
                if (current == root && (!dir.Exists || dir.Attributes.HasFlag(FileAttributes.ReparsePoint))) yield break;
                foreach (var entry in dir.EnumerateFileSystemInfos()) // one reading of the folder gives names, sizes and dates
                {
                    if (entry is FileInfo file)
                    {
                        if (FileSystemName.MatchesSimpleExpression(pattern, file.Name)) files.Add(file);
                    }
                    else if (!entry.Attributes.HasFlag(FileAttributes.ReparsePoint)) stack.Push(entry.FullName);
                }
                ctx.CountSeen(files.Count);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Access denied or folder disappeared
            }

            foreach (var f in files)
            {
                ct.ThrowIfCancellationRequested();
                if (!ctx.IsExcluded(f.FullName)) yield return f;
            }
        }
    }
}

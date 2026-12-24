using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Cleanup.Engine;

/// <summary>Safe = checked by default; Moderate/Caution are unchecked by default.</summary>
public enum RiskLevel { Safe, Moderate, Caution }

/// <param name="Note">
/// What the user loses with this item. An item with a note is ticked only by hand, never by default
/// or by the checkbox of the whole category.
/// </param>
public sealed record CleanupItem(string Path, long SizeBytes, bool IsDirectory, bool IsSelected = true, string? Note = null)
{
    public string FormattedSize => ByteSize.Format(SizeBytes);
}

public interface ICleanupCategory
{
    string Id { get; }
    /// <summary>"Система", "Браузеры", "Разработка", "Игры и лаунчеры", "Приложения".</summary>
    string Group { get; }
    string Title { get; }
    /// <summary>Human explanation: what it is and whether it is safe to delete.</summary>
    string Description { get; }
    RiskLevel Risk { get; }
    bool RequiresAdmin { get; }

    Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct);

    /// <summary>By default deletion is done by SafeDeleter; a category may override (recycle bin, DISM...).</summary>
    Task<CleanupResult> CleanAsync(IReadOnlyList<CleanupItem> items, CleanupContext ctx, IProgress<CleanupProgress> p, CancellationToken ct);
}

/// <summary>Everything a category needs while scanning/cleaning.</summary>
public sealed class CleanupContext
{
    public CleanupContext(AppSettings settings, IReadOnlyList<string> exclusions, ILogger logger, bool isAdmin)
    {
        Settings = settings;
        Exclusions = exclusions;
        Logger = logger;
        IsAdmin = isAdmin;
    }

    public AppSettings Settings { get; }
    /// <summary>Expanded, full-path exclusions (see <see cref="SettingsService.ExpandExclusions"/>).</summary>
    public IReadOnlyList<string> Exclusions { get; }
    public ILogger Logger { get; }
    public bool IsAdmin { get; }

    public bool IsExcluded(string path) => SettingsService.IsExcluded(path, Exclusions);

    private long _filesSeen;
    /// <summary>Files looked at so far, to show that a long scan is moving.</summary>
    public long FilesSeen => Interlocked.Read(ref _filesSeen);
    public void CountSeen(int files) => Interlocked.Add(ref _filesSeen, files);

    /// <summary>Context built from the persisted settings, the default file logger and the current elevation.</summary>
    public static CleanupContext CreateDefault(SettingsService? settings = null, ILogger? logger = null)
    {
        settings ??= SettingsService.Default;
        return new CleanupContext(settings.Current, settings.GetExpandedExclusions(), logger ?? FileLogger.Default, AdminHelper.IsElevated);
    }
}

public sealed class CleanupResult
{
    /// <summary>Space that is free on the disk now. Files in the Recycle Bin are not counted here.</summary>
    public long FreedBytes { get; set; }
    /// <summary>Moved to the Recycle Bin: the space is freed only when the bin is emptied.</summary>
    public long RecycledBytes { get; set; }
    public int DeletedCount { get; set; }
    /// <summary>Skipped items (locked, too young, excluded, reparse point...).</summary>
    public int SkippedCount { get; set; }
    /// <summary>The user stopped the operation; the counters show what was done before that.</summary>
    public bool WasCancelled { get; set; }
    /// <summary>Reason in Russian → how many objects were skipped because of it.</summary>
    public Dictionary<string, int> SkipReasons { get; } = [];
    public List<string> Errors { get; } = [];

    public void Skip(string reason, string? error = null)
    {
        SkippedCount++;
        SkipReasons[reason] = SkipReasons.GetValueOrDefault(reason) + 1;
        if (error is not null) Errors.Add(error);
    }

    public void Add(CleanupResult other)
    {
        ArgumentNullException.ThrowIfNull(other);
        FreedBytes += other.FreedBytes;
        RecycledBytes += other.RecycledBytes;
        DeletedCount += other.DeletedCount;
        SkippedCount += other.SkippedCount;
        WasCancelled |= other.WasCancelled;
        foreach (var (reason, count) in other.SkipReasons)
            SkipReasons[reason] = SkipReasons.GetValueOrDefault(reason) + count;
        Errors.AddRange(other.Errors);
    }
}

/// <summary>Progress report during cleaning.</summary>
public sealed record CleanupProgress(string CurrentPath, int ProcessedItems, int TotalItems, long FreedBytes)
{
    public double Percent => TotalItems <= 0 ? 0 : Math.Clamp(ProcessedItems * 100.0 / TotalItems, 0, 100);
}

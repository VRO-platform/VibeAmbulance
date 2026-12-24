using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup.Duplicates;
using VibeAmbulance.Features.Cleanup.Engine;

namespace VibeAmbulance.Features.Cleanup;

/// <summary>A file of a group: the rules "keep the newest" etc. work the same for copies and versions.</summary>
public interface IGroupedFile
{
    bool IsSelected { get; set; }
    string Path { get; }
    DateTime LastModifiedUtc { get; }
}

public partial class DuplicateFileItemViewModel : ObservableObject, IGroupedFile
{
    private readonly Action? _onSelectionChanged;
    public DuplicateFileEntry Source { get; }

    [ObservableProperty]
    private bool _isSelected;

    public string Path => Source.Path;
    public string FileName => Source.FileName;
    public string Directory => Source.Directory;
    public long SizeBytes => Source.SizeBytes;
    public string FormattedSize => Source.FormattedSize;
    public string ExactSizeBytesFormatted => T($"{SizeBytes:N0} байт");
    public DateTime LastModifiedUtc => Source.LastModifiedUtc;
    public string LastModifiedDisplay => Source.LastModifiedUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss");
    public string? QuickHash => Source.QuickHash;
    public string? FullHash => Source.FullHash;
    public string Extension => System.IO.Path.GetExtension(Path);
    public string ExtensionUpper => string.IsNullOrEmpty(Extension) ? "FILE" : Extension.TrimStart('.').ToUpperInvariant();

    [ObservableProperty]
    private bool _isOriginal;

    [ObservableProperty]
    private bool _isNewest;

    [ObservableProperty]
    private bool _isOldest;

    [ObservableProperty]
    private bool _isShortestPath;

    public DuplicateFileItemViewModel(DuplicateFileEntry source, Action? onSelectionChanged = null)
    {
        Source = source;
        _isSelected = source.IsSelected;
        _onSelectionChanged = onSelectionChanged;
    }

    partial void OnIsSelectedChanged(bool value)
    {
        _onSelectionChanged?.Invoke();
    }

    public DuplicateFileEntry ToModel() => Source with { IsSelected = IsSelected };
}

public partial class DuplicateGroupViewModel : ObservableObject
{
    private readonly Action? _onGroupSelectionChanged;
    public DuplicateGroup Source { get; }

    public string Hash => Source.Hash;
    public string HashShort => Hash.Length > 16 ? Hash[..8] + "..." + Hash[^8..] : Hash;
    public long FileSizeBytes => Source.FileSizeBytes;
    public string FormattedFileSize => Source.FormattedFileSize;
    public long TotalWastedBytes => Source.TotalWastedBytes;
    public string FormattedWastedBytes => Source.FormattedWastedBytes;
    public int FileCount => Files.Count;

    public string BaseName => Files.Count > 0 ? Files[0].FileName : T("Группа файлов");
    public string ExtensionUpper => Files.Count > 0 ? Files[0].ExtensionUpper : "FILE";

    public int SelectedCount => Files.Count(f => f.IsSelected);
    public string SelectionSummary => SelectedCount == FileCount
        ? T("Отмечены все: одна копия останется")
        : T($"Выбрано {SelectedCount} из {FileCount}");

    public ObservableCollection<DuplicateFileItemViewModel> Files { get; } = new();

    public DuplicateGroupViewModel(DuplicateGroup source, Action? onGroupSelectionChanged = null)
    {
        Source = source;
        _onGroupSelectionChanged = onGroupSelectionChanged;

        DateTime oldestDate = source.Files.Count > 0 ? source.Files.Min(f => f.LastModifiedUtc) : DateTime.MinValue;
        DateTime newestDate = source.Files.Count > 0 ? source.Files.Max(f => f.LastModifiedUtc) : DateTime.MaxValue;
        int minPathLen = source.Files.Count > 0 ? source.Files.Min(f => f.Path.Length) : 0;

        for (int i = 0; i < source.Files.Count; i++)
        {
            var file = source.Files[i];
            var vm = new DuplicateFileItemViewModel(file, () =>
            {
                OnPropertyChanged(nameof(SelectedCount));
                OnPropertyChanged(nameof(SelectionSummary));
                _onGroupSelectionChanged?.Invoke();
            })
            {
                IsOriginal = (i == 0),
                IsOldest = (file.LastModifiedUtc == oldestDate),
                IsNewest = (file.LastModifiedUtc == newestDate),
                IsShortestPath = (file.Path.Length == minPathLen)
            };
            Files.Add(vm);
        }
    }

    public IEnumerable<DuplicateFileEntry> GetSelectedEntries() =>
        Files.Where(f => f.IsSelected).Select(f => f.ToModel());
}

public partial class VersionCandidateItemViewModel : ObservableObject, IGroupedFile
{
    private readonly Action? _onSelectionChanged;
    public VersionCandidateEntry Source { get; }

    [ObservableProperty]
    private bool _isSelected;

    public string Path => Source.Path;
    public string FileName => Source.FileName;
    public string VersionToken => Source.VersionToken;
    public bool IsNewest => Source.IsNewest;
    public long SizeBytes => Source.SizeBytes;
    public string FormattedSize => Source.FormattedSize;
    public string ExactSizeBytesFormatted => T($"{SizeBytes:N0} байт");
    public DateTime LastModifiedUtc => Source.LastModifiedUtc;
    public string LastModifiedDisplay => Source.LastModifiedUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss");
    public string Extension => System.IO.Path.GetExtension(Path);
    public string ExtensionUpper => string.IsNullOrEmpty(Extension) ? "FILE" : Extension.TrimStart('.').ToUpperInvariant();

    public VersionCandidateItemViewModel(VersionCandidateEntry source, Action? onSelectionChanged = null)
    {
        Source = source;
        _isSelected = source.IsSelected;
        _onSelectionChanged = onSelectionChanged;
    }

    partial void OnIsSelectedChanged(bool value)
    {
        _onSelectionChanged?.Invoke();
    }

    public VersionCandidateEntry ToModel() => Source with { IsSelected = IsSelected };
}

public partial class VersionGroupViewModel : ObservableObject
{
    private readonly Action? _onGroupSelectionChanged;
    public VersionGroup Source { get; }

    public string BaseName => Source.BaseName;
    public string Extension => Source.Extension;
    public string ExtensionUpper => string.IsNullOrEmpty(Extension) ? "FILE" : Extension.TrimStart('.').ToUpperInvariant();
    public string Directory => Source.Directory;
    public string PotentialSavings => Source.FormattedPotentialSavings;
    public int VersionCount => Versions.Count;

    public int SelectedCount => Versions.Count(v => v.IsSelected);
    public string SelectionSummary => SelectedCount == VersionCount
        ? T("Отмечены все: один файл останется")
        : T($"Выбрано {SelectedCount} из {VersionCount}");

    public ObservableCollection<VersionCandidateItemViewModel> Versions { get; } = new();

    public VersionGroupViewModel(VersionGroup source, Action? onGroupSelectionChanged = null)
    {
        Source = source;
        _onGroupSelectionChanged = onGroupSelectionChanged;

        foreach (var v in source.Versions)
        {
            Versions.Add(new VersionCandidateItemViewModel(v, () =>
            {
                OnPropertyChanged(nameof(SelectedCount));
                OnPropertyChanged(nameof(SelectionSummary));
                _onGroupSelectionChanged?.Invoke();
            }));
        }
    }

    public IEnumerable<VersionCandidateEntry> GetSelectedEntries() =>
        Versions.Where(v => v.IsSelected).Select(v => v.ToModel());
}

public partial class CleanupViewModel
{
    private static string AllDrives => T("Все жёсткие диски");
    private static string PersonalFolders => T("Личные папки");

    private readonly DuplicateScanner _duplicateScanner = new();
    private bool _suppressDuplicateRecalc;
    private bool _exactScanned;
    private bool _versionsScanned;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    private bool _isDuplicateScanning;

    [ObservableProperty]
    private string _duplicateScanStatus = T("Поиск ещё не запускался. Выберите, где искать, и нажмите «Начать поиск».");

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsExactDuplicatesMode))]
    [NotifyPropertyChangedFor(nameof(IsVersionsMode))]
    private string _duplicateMode = "Exact";

    public bool IsExactDuplicatesMode => DuplicateMode == "Exact";
    public bool IsVersionsMode => DuplicateMode == "Versions";

    partial void OnDuplicateModeChanged(string value)
    {
        RecalculateDuplicateTotals();
    }

    [ObservableProperty]
    private string _duplicateScanTarget = PersonalFolders;

    public ObservableCollection<string> DuplicateScanTargets { get; } = new()
    {
        PersonalFolders,
        AllDrives
    };

    [ObservableProperty]
    private string _totalDuplicateSavingsFormatted = T("0 Б");

    [ObservableProperty]
    private DuplicateGroupViewModel? _selectedDuplicateGroup;

    [ObservableProperty]
    private VersionGroupViewModel? _selectedVersionGroup;

    [ObservableProperty]
    private bool _hasDuplicateGroups;

    [ObservableProperty]
    private bool _hasVersionGroups;

    /// <summary>The open mode has something to choose from.</summary>
    public bool HasGroupsInMode => IsExactDuplicatesMode ? HasDuplicateGroups : HasVersionGroups;

    public string DuplicatesEmptyTitle => (IsExactDuplicatesMode ? _exactScanned : _versionsScanned)
        ? (IsExactDuplicatesMode ? T("Одинаковых файлов не найдено") : T("Похожих версий не найдено"))
        : T("Поиск ещё не запускался");

    public string DuplicatesEmptyText => (IsExactDuplicatesMode, IsExactDuplicatesMode ? _exactScanned : _versionsScanned) switch
    {
        (true, true) => T("В проверенных папках все файлы разные. Папки программ, Windows и проектов с Git не проверяются."),
        (false, true) => T("В проверенных папках нет файлов, чьи имена отличаются только номером, датой или словом «копия»."),
        (true, false) => T("Программа найдёт файлы с полностью одинаковым содержимым, даже если имена разные."),
        (false, false) => T("Программа найдёт в одной папке файлы с похожими именами: setup_v1 и setup_v2, отчёт и отчёт (1). Содержимое у них разное, поэтому заранее ничего не отмечается.")
    };

    public ObservableCollection<DuplicateGroupViewModel> DuplicateGroups { get; } = new();
    public ObservableCollection<VersionGroupViewModel> VersionGroups { get; } = new();

    [RelayCommand]
    public Task StartDuplicateScanAsync() => RunAsync(b => IsDuplicateScanning = b, T("Составляю список файлов…"), t => DuplicateScanStatus = t, async ct =>
    {
        var ctx = CleanupContext.CreateDefault();
        bool allDrives = DuplicateScanTarget == AllDrives;
        var targetDirs = allDrives
            ? DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.RootDirectory.FullName).ToList()
            : UserFolders.Existing;

        var progress = new Progress<DuplicateScanProgress>(p => ReportProgress(
            T($"{p.CurrentPhase}: {p.ItemsProcessed:N0} из {p.TotalItems:N0}"),
            p.TotalItems > 0 ? p.ItemsProcessed * 100.0 / p.TotalItems : 0));

        if (IsExactDuplicatesMode)
        {
            var results = await _duplicateScanner.FindExactDuplicatesAsync(targetDirs, ctx, progress, ct).ConfigureAwait(true);
            DuplicateGroups.Clear();
            foreach (var group in results)
            {
                // Outside the personal folders a "copy" may belong to an installed program or a game.
                var shown = allDrives ? group with { Files = group.Files.Select(f => f with { IsSelected = false }).ToList() } : group;
                DuplicateGroups.Add(new DuplicateGroupViewModel(shown, RecalculateDuplicateTotals));
            }
            _exactScanned = true;
            DuplicateScanStatus = results.Count == 0
                ? T("Поиск закончен: одинаковых файлов не найдено.")
                : T($"Найдено групп одинаковых файлов: {results.Count:N0}. ") + (allDrives
                    ? T("Копии могут быть нужны программам и играм, поэтому заранее ничего не отмечено.")
                    : T("В каждой группе оставлен самый старый файл, остальные отмечены."));
        }
        else
        {
            var results = await _duplicateScanner.FindVersionCandidatesAsync(targetDirs, ctx, progress, ct).ConfigureAwait(true);
            VersionGroups.Clear();
            foreach (var group in results)
            {
                VersionGroups.Add(new VersionGroupViewModel(group, RecalculateDuplicateTotals));
            }
            _versionsScanned = true;
            DuplicateScanStatus = results.Count == 0
                ? T("Поиск закончен: похожих версий не найдено.")
                : T($"Найдено групп похожих файлов: {results.Count:N0}. Содержимое у них разное: отметьте ненужное сами.");
        }

        RecalculateDuplicateTotals();
    });

    private string DeleteModeText => DeleteToRecycleBin
        ? T("Файлы будут перемещены в Корзину: их можно вернуть, а место освободится после её очистки.")
        : T("Файлы будут удалены навсегда, вернуть их будет нельзя.");

    [RelayCommand]
    public async Task RequestCleanDuplicatesAsync()
    {
        if (IsBusy) return;

        // The engine gets whole groups, not only the ticked files: it checks itself that one copy stays.
        bool exact = IsExactDuplicatesMode;
        var copies = DuplicateGroups.SelectMany(g => g.Files).Select(f => f.ToModel()).ToList();
        var versions = VersionGroups.SelectMany(g => g.Versions).Select(v => v.ToModel()).ToList();
        var items = (exact ? copies.Select(f => f.ToCleanupItem()) : versions.Select(v => v.ToCleanupItem())).Where(i => i.IsSelected).ToList();
        if (items.Count == 0)
        {
            DuplicateScanStatus = T("Ничего не отмечено. Отметьте файлы, которые нужно удалить.");
            return;
        }

        bool recycle = DeleteToRecycleBin;
        string message = T($"Отмечено файлов: {items.Count:N0}, всего {ByteSize.Format(items.Sum(i => i.SizeBytes))}. {DeleteModeText}\n\n") + (exact
            ? T("Содержимое копий полностью одинаковое. В каждой группе хотя бы одна копия останется, даже если отмечены все.")
            : T("Это не копии: содержимое файлов разное, и после удаления оно может пропасть совсем. Проверьте список. Хотя бы один файл в каждой группе останется."));
        if (!Confirm.Ask(exact ? T("Удалить копии файлов?") : T("Удалить старые версии?"), message, recycle ? T("Переместить в Корзину") : T("Удалить навсегда"), DescribeFiles(items))) return;

        await RunCleaningAsync(T("Удаление…"), t => DuplicateScanStatus = t, async (ctx, progress, ct) =>
        {
            var result = exact
                ? await DuplicateScanner.DeleteSelectedDuplicatesAsync(copies, ctx, progress, ct, recycle).ConfigureAwait(true)
                : await DuplicateScanner.DeleteSelectedVersionsAsync(versions, ctx, progress, ct, recycle).ConfigureAwait(true);
            RemoveDeletedFromGroups();
            return result;
        });
    }

    private static IReadOnlyList<string> DescribeFiles(IReadOnlyCollection<CleanupItem> items) =>
        Shorten(items.Select(i => $"{i.Path} — {i.FormattedSize}").ToList(), 500);

    private void RemoveDeletedFromGroups()
    {
        foreach (var g in DuplicateGroups.ToList())
        {
            foreach (var f in g.Files.Where(f => !File.Exists(f.Path)).ToList()) g.Files.Remove(f);
            if (g.Files.Count < 2) DuplicateGroups.Remove(g);
        }

        foreach (var g in VersionGroups.ToList())
        {
            foreach (var v in g.Versions.Where(v => !File.Exists(v.Path)).ToList()) g.Versions.Remove(v);
            if (g.Versions.Count < 2) VersionGroups.Remove(g);
        }

        RecalculateDuplicateTotals();
    }

    #region Smart Selection Rules

    /// <param name="rule">Newest, Oldest, ShortestPath, AllExceptOne: which file stays; None clears the ticks.</param>
    [RelayCommand]
    public void ApplySmartRuleToAllGroups(string rule) => ApplyRule(
        IsExactDuplicatesMode ? DuplicateGroups.Select(g => (IReadOnlyList<IGroupedFile>)g.Files) : VersionGroups.Select(g => g.Versions), rule);

    [RelayCommand]
    public void ApplySmartRuleToActiveGroup(string rule)
    {
        IReadOnlyList<IGroupedFile>? files = IsExactDuplicatesMode ? SelectedDuplicateGroup?.Files : SelectedVersionGroup?.Versions;
        if (files is not null) ApplyRule([files], rule);
    }

    private void ApplyRule(IEnumerable<IReadOnlyList<IGroupedFile>> groups, string rule)
    {
        _suppressDuplicateRecalc = true;
        try
        {
            foreach (var files in groups)
            {
                var keep = rule switch
                {
                    "Newest" => files.MaxBy(f => f.LastModifiedUtc),
                    "Oldest" => files.MinBy(f => f.LastModifiedUtc),
                    "ShortestPath" => files.MinBy(f => f.Path.Length),
                    _ => files.FirstOrDefault()
                };
                foreach (var f in files) f.IsSelected = rule != "None" && f != keep;
            }
        }
        finally
        {
            _suppressDuplicateRecalc = false;
        }

        RecalculateDuplicateTotals();
    }

    #endregion

    #region Duplicate File Actions

    [RelayCommand]
    public void OpenDuplicateFile(string? path) => OpenFile(path);

    [RelayCommand]
    public void OpenDuplicateInExplorer(string? path) => ShowInExplorer(path);

    [RelayCommand]
    public void CopyDuplicatePath(string? path) => CopyPath(path);

    #endregion

    private void RecalculateDuplicateTotals()
    {
        if (_suppressDuplicateRecalc) return;

        long selectedBytes = IsExactDuplicatesMode
            ? DuplicateGroups.SelectMany(g => g.Files).Where(f => f.IsSelected).Sum(f => f.SizeBytes)
            : VersionGroups.SelectMany(g => g.Versions).Where(v => v.IsSelected).Sum(v => v.SizeBytes);

        HasDuplicateGroups = DuplicateGroups.Count > 0;
        HasVersionGroups = VersionGroups.Count > 0;
        TotalDuplicateSavingsFormatted = ByteSize.Format(selectedBytes);
        OnPropertyChanged(nameof(HasGroupsInMode));
        OnPropertyChanged(nameof(DuplicatesEmptyTitle));
        OnPropertyChanged(nameof(DuplicatesEmptyText));

        SelectedDuplicateGroup ??= DuplicateGroups.FirstOrDefault();
        SelectedVersionGroup ??= VersionGroups.FirstOrDefault();
    }
}

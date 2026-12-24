using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup.Engine;

namespace VibeAmbulance.Features.Cleanup;

public partial class CleanupItemViewModel : ObservableObject
{
    private readonly Action? _onSelectionChanged;

    public CleanupItem SourceItem { get; }

    [ObservableProperty]
    private bool _isSelected = true;

    [ObservableProperty]
    private string _path = string.Empty;

    [ObservableProperty]
    private long _sizeBytes;

    [ObservableProperty]
    private string _formattedSize = T("0 Б");

    [ObservableProperty]
    private bool _isDirectory;

    /// <summary>What the user loses with this item; such items are ticked only by hand.</summary>
    public string? Note => SourceItem.Note;

    public CleanupItemViewModel(CleanupItem item, Action? onSelectionChanged = null, bool isSelected = true)
    {
        SourceItem = item;
        _path = item.Path;
        _sizeBytes = item.SizeBytes;
        _formattedSize = item.FormattedSize;
        _isDirectory = item.IsDirectory;
        _isSelected = isSelected;
        _onSelectionChanged = onSelectionChanged;
    }

    public CleanupItemViewModel(string path, long sizeBytes, bool isDirectory, bool isSelected = true, Action? onSelectionChanged = null)
        : this(new CleanupItem(path, sizeBytes, isDirectory, isSelected), onSelectionChanged, isSelected)
    {
    }

    partial void OnIsSelectedChanged(bool value)
    {
        _onSelectionChanged?.Invoke();
    }

    public CleanupItem ToModel() => SourceItem with { IsSelected = IsSelected };
}

public partial class CategoryItemViewModel : ObservableObject
{
    /// <summary>The list on the screen is cut here; the tick of the category works for all items.</summary>
    private const int MaxVisibleItems = 500;

    private readonly Action? _onCategoryChanged;
    private readonly List<CleanupItemViewModel> _allItems = [];
    private bool _suppressSelectionSync;
    /// <summary>The tick given to the whole category by the user (or by default); a new scan starts from it.</summary>
    private bool _wanted;

    public ICleanupCategory Category { get; }

    [ObservableProperty]
    private bool _isSelected;

    [ObservableProperty]
    private long _totalSizeBytes;

    [ObservableProperty]
    private int _itemCount;

    [ObservableProperty]
    private bool _isExpanded;

    public long TotalFoundBytes { get; private set; }

    /// <summary>False until the first scan: "not checked" is not the same as "nothing found".</summary>
    public bool IsScanned { get; private set; }

    public ObservableCollection<CleanupItemViewModel> Items { get; } = new();

    public string Title => Category.Title;
    public string Description => Category.Description;
    public string Group => Category.Group;
    public RiskLevel Risk => Category.Risk;
    public bool RequiresAdmin => Category.RequiresAdmin;

    public string RiskBadgeText => Risk switch
    {
        RiskLevel.Safe => T("Безопасно"),
        RiskLevel.Moderate => T("Умеренно"),
        RiskLevel.Caution => T("Внимание"),
        _ => T("Инфо")
    };

    public CategoryItemViewModel(ICleanupCategory category, Action? onCategoryChanged = null)
    {
        Category = category;
        _onCategoryChanged = onCategoryChanged;
        _isSelected = _wanted = category.Risk == RiskLevel.Safe;
    }

    partial void OnIsSelectedChanged(bool value)
    {
        if (_suppressSelectionSync) return;

        SelectAllItems(value);
    }

    /// <summary>Ticks or clears the category with its items. Items with a note are left to the user.</summary>
    public void SelectAllItems(bool value)
    {
        _wanted = value;
        _suppressSelectionSync = true;
        try
        {
            foreach (var item in _allItems)
            {
                item.IsSelected = value && item.Note is null;
            }

            bool nothingToTick = value && _allItems.Count > 0 && !_allItems.Any(i => i.IsSelected);
            if (nothingToTick) IsExpanded = true; // show the notes: the user has to decide item by item
            IsSelected = value && !nothingToTick;
        }
        finally
        {
            _suppressSelectionSync = false;
        }

        RecalculateTotals();
        _onCategoryChanged?.Invoke();
    }

    public void UpdateItems(IReadOnlyList<CleanupItem> items) => SetItems(items, _wanted);

    /// <summary>What is left after cleaning was skipped for a reason, so it is shown without a tick.</summary>
    public void RefreshAfterClean(IReadOnlyList<CleanupItem> items) => SetItems(items, tick: false);

    /// <summary>Drops the deleted items without a new scan (used when the user stopped the cleaning).</summary>
    public void PruneDeletedItems() => RefreshAfterClean(
        _allItems.Where(i => File.Exists(i.Path) || Directory.Exists(i.Path)).Select(i => i.SourceItem).ToList());

    private void SetItems(IReadOnlyList<CleanupItem> items, bool tick)
    {
        IsScanned = true;
        _allItems.Clear();
        Items.Clear();
        TotalFoundBytes = items.Sum(i => i.SizeBytes);

        foreach (var i in items.OrderBy(i => i.Note is null).ThenByDescending(i => i.SizeBytes))
            _allItems.Add(new CleanupItemViewModel(i, OnItemSelectionChanged, isSelected: tick && i.Note is null));
        foreach (var itemVm in _allItems.Take(MaxVisibleItems))
            Items.Add(itemVm);

        _suppressSelectionSync = true;
        IsSelected = _allItems.Count == 0 ? _wanted : _allItems.Any(i => i.IsSelected);
        _suppressSelectionSync = false;

        RecalculateTotals();
        _onCategoryChanged?.Invoke();
    }

    private void OnItemSelectionChanged()
    {
        if (_suppressSelectionSync) return;

        RecalculateTotals();

        _suppressSelectionSync = true;
        try
        {
            IsSelected = _allItems.Any(i => i.IsSelected);
            if (!IsSelected) _wanted = false;
        }
        finally
        {
            _suppressSelectionSync = false;
        }

        _onCategoryChanged?.Invoke();
    }

    public string DisplaySize => !IsScanned ? "—" : _allItems.Count == 0 ? T("Пусто") : ByteSize.Format(TotalFoundBytes);

    public string DisplayItemCount => !IsScanned ? T("не проверено")
        : _allItems.Count == 0 ? T("ничего не найдено")
        : T($"отмечено {ItemCount:N0} из {_allItems.Count:N0}");

    public bool HasItems => _allItems.Count > 0;
    public bool HasHiddenItems => _allItems.Count > MaxVisibleItems;
    public string HiddenItemsNotice => T($"Показаны первые {MaxVisibleItems} из {_allItems.Count:N0}, самые крупные. Галочка категории действует на все.");

    public void RecalculateTotals()
    {
        var selected = _allItems.Where(i => i.IsSelected).ToList();
        TotalSizeBytes = selected.Sum(i => i.SizeBytes);
        ItemCount = selected.Count;
        OnPropertyChanged(nameof(DisplaySize));
        OnPropertyChanged(nameof(DisplayItemCount));
        OnPropertyChanged(nameof(HasItems));
        OnPropertyChanged(nameof(HasHiddenItems));
        OnPropertyChanged(nameof(HiddenItemsNotice));
    }

    public IReadOnlyList<CleanupItem> GetSelectedItems()
    {
        if (!IsSelected) return Array.Empty<CleanupItem>();
        return _allItems.Where(i => i.IsSelected).Select(i => i.ToModel()).ToList();
    }
}

/// <summary>How a cleaning ended; gives the banner its colour and icon.</summary>
public enum CleanupOutcome { Success, Partial, Nothing }

public partial class CleanupViewModel : ObservableObject
{
    private readonly CleanupScanner _scanner = new();
    private CancellationTokenSource? _cts;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    private bool _isScanning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    private bool _isCleaning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCategoriesTab))]
    [NotifyPropertyChangedFor(nameof(IsDuplicatesTab))]
    [NotifyPropertyChangedFor(nameof(IsLargeFilesTab))]
    private string _activeTab = "Categories";

    public bool IsCategoriesTab => ActiveTab == "Categories";
    public bool IsDuplicatesTab => ActiveTab == "Duplicates";
    public bool IsLargeFilesTab => ActiveTab == "LargeFiles";

    [RelayCommand]
    public void SwitchTab(string tab)
    {
        ActiveTab = tab;
    }

    public bool IsBusy => IsScanning || IsCleaning || IsDuplicateScanning || IsLargeFileScanning;

    /// <summary>What is running now; shown with the progress bar and the «Стоп» button on every tab.</summary>
    [ObservableProperty]
    private string _busyText = "";

    [ObservableProperty]
    private bool _isStopping;

    [ObservableProperty]
    private string _statusText = T("Проверка ещё не запускалась. Нажмите «Сканировать мусор».");

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsProgressUnknown))]
    private double _progressPercent;

    public bool IsProgressUnknown => ProgressPercent <= 0;

    [ObservableProperty]
    private string _totalFoundFormatted = T("0 Б");

    [ObservableProperty]
    private string _totalSelectedFormatted = T("0 Б");

    [ObservableProperty]
    private bool _showResultBanner;

    [ObservableProperty]
    private CleanupOutcome _resultOutcome;

    [ObservableProperty]
    private string _resultBannerText = "";

    /// <summary>Files that could not be deleted, with the reason.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasResultErrors))]
    private IReadOnlyList<string> _resultErrors = [];

    public bool HasResultErrors => ResultErrors.Count > 0;

    [ObservableProperty]
    private bool _deleteToRecycleBin = true;

    public ObservableCollection<CategoryItemViewModel> Categories { get; } = new();

    public CleanupViewModel()
    {
        foreach (var cat in _scanner.Categories)
        {
            var vm = new CategoryItemViewModel(cat, RecalculateTotals);
            Categories.Add(vm);
        }

        InitializeLargeFiles();
    }

    #region Running an operation

    /// <summary>Starts the scan of the tab that is open now (F5).</summary>
    [RelayCommand]
    public Task RefreshActiveTabAsync() =>
        IsDuplicatesTab ? StartDuplicateScanAsync() :
        IsLargeFilesTab ? StartLargeFileScanAsync() :
        StartScanAsync();

    [RelayCommand]
    public void Stop()
    {
        if (_cts is not { } cts) return;
        IsStopping = true;
        BusyText = T("Останавливаю…");
        cts.Cancel();
    }

    /// <summary>One search or cleaning at a time, with progress, «Стоп» and an error text instead of a crash.</summary>
    private async Task RunAsync(Action<bool> setBusy, string busyText, Action<string> setStatus, Func<CancellationToken, Task> work)
    {
        if (IsBusy) return;

        using var cts = new CancellationTokenSource();
        _cts = cts;
        IsStopping = false;
        ShowResultBanner = false;
        ProgressPercent = 0;
        BusyText = busyText;
        setBusy(true);
        try
        {
            await work(cts.Token).ConfigureAwait(true);
        }
        catch (OperationCanceledException)
        {
            setStatus(T("Остановлено. Список не обновлён."));
        }
        catch (Exception ex)
        {
            setStatus(T($"Ошибка: {ex.Message}"));
            FileLogger.Default.Error(T("[Очистка] ") + busyText, ex);
        }
        finally
        {
            _cts = null;
            setBusy(false);
            ProgressPercent = 0;
        }
    }

    private void ReportProgress(string text, double percent)
    {
        if (IsStopping) return;
        BusyText = text;
        ProgressPercent = percent;
    }

    /// <summary>Same for a deletion: no other change of the system may run at that time, and the outcome goes to the banner.</summary>
    private Task RunCleaningAsync(string busyText, Action<string> setStatus, Func<CleanupContext, IProgress<CleanupProgress>, CancellationToken, Task<CleanupResult>> work) =>
        RunAsync(b => IsCleaning = b, busyText, setStatus, async ct =>
        {
            using var operation = OperationTracker.TryBegin(T("очистка диска"));
            if (operation is null)
            {
                ShowBanner(CleanupOutcome.Nothing, OperationTracker.BusyMessage);
                return;
            }

            var progress = new Progress<CleanupProgress>(p => ReportProgress(T($"Удаление: {p.ProcessedItems:N0} из {p.TotalItems:N0}"), p.Percent));
            CleanupResult result;
            try
            {
                result = await work(CleanupContext.CreateDefault(), progress, ct).ConfigureAwait(true);
            }
            catch (OperationCanceledException)
            {
                result = new CleanupResult { WasCancelled = true };
            }
            catch (Exception ex)
            {
                ShowBanner(CleanupOutcome.Nothing, T($"Удаление прервано ошибкой: {ex.Message}"));
                throw;
            }

            var (outcome, text) = DescribeResult(result);
            setStatus(result.WasCancelled ? T("Удаление остановлено.") : T("Удаление закончено. Итог показан вверху."));
            ShowBanner(outcome, text, result.Errors);
        });

    internal static (CleanupOutcome Outcome, string Text) DescribeResult(CleanupResult r)
    {
        var text = new List<string>();
        if (r.WasCancelled) text.Add(T("Остановлено по вашей команде."));
        if (r.DeletedCount == 0) text.Add(T("Ничего не удалено."));
        else
        {
            if (r.FreedBytes > 0 || r.RecycledBytes == 0) text.Add(T($"Освобождено {ByteSize.Format(r.FreedBytes)}."));
            if (r.RecycledBytes > 0) text.Add(T($"Перемещено в Корзину {ByteSize.Format(r.RecycledBytes)}: место освободится, когда вы её очистите."));
            text.Add(T($"Всего объектов: {r.DeletedCount:N0}."));
        }

        if (r.SkippedCount > 0)
        {
            var reasons = string.Join(", ", r.SkipReasons.OrderByDescending(x => x.Value).Select(x => $"{x.Key} — {x.Value:N0}"));
            text.Add(T($"Пропущено {r.SkippedCount:N0}") + (reasons.Length > 0 ? $": {reasons}." : "."));
        }

        var outcome = r.DeletedCount == 0 ? CleanupOutcome.Nothing
            : r.WasCancelled || r.SkippedCount > 0 ? CleanupOutcome.Partial
            : CleanupOutcome.Success;
        return (outcome, string.Join(" ", text));
    }

    private void ShowBanner(CleanupOutcome outcome, string text, IReadOnlyList<string>? errors = null)
    {
        ResultOutcome = outcome;
        ResultBannerText = text;
        ResultErrors = Shorten(errors ?? [], 100);
        ShowResultBanner = true;
    }

    /// <summary>A list for the screen: the first lines and how many more there are.</summary>
    private static IReadOnlyList<string> Shorten(IReadOnlyCollection<string> lines, int max) =>
        lines.Count <= max ? lines.ToList() : [.. lines.Take(max), T($"…и ещё {lines.Count - max:N0}")];

    [RelayCommand]
    public void DismissResultBanner()
    {
        ShowResultBanner = false;
    }

    #endregion

    #region Categories

    [RelayCommand]
    public Task StartScanAsync() => ScanAsync(null, T("Проверка закончена."));

    private Task ScanAsync(Func<ICleanupCategory, bool>? only, string finished) => RunAsync(b => IsScanning = b, T("Подготовка к проверке…"), t => StatusText = t, async ct =>
    {
        var progress = new Progress<(string CategoryTitle, int Current, int Total)>(p =>
            ReportProgress(T($"Проверка {p.Current} из {p.Total}: {p.CategoryTitle}"), p.Current * 100.0 / p.Total));

        var results = await _scanner.ScanAllAsync(CleanupContext.CreateDefault(), progress, ct, only).ConfigureAwait(true);
        foreach (var res in results)
        {
            Categories.FirstOrDefault(c => c.Category.Id == res.Category.Id)?.UpdateItems(res.Items);
        }

        var failed = results.Where(r => r.Error is not null).Select(r => r.Category.Title).ToList();
        StatusText = results.Any(r => r.Items.Count > 0)
            ? T($"{finished} Посмотрите, что отмечено, и нажмите «Очистить выбранное».")
            : T($"{finished} Мусора не найдено.");
        if (failed.Count > 0) StatusText += T($" Не удалось проверить: {string.Join(", ", failed)}.");
    });

    /// <summary>Looks only for traces of development: tools, agents and temporary files. What can be risky to delete is shown without a tick.</summary>
    public Task ScanAfterAgentsAsync()
    {
        SwitchTab("Categories");
        if (IsBusy) return Task.CompletedTask;
        static bool IsTrace(ICleanupCategory c) => c.Group == T("Разработка") || c.Group == T("ИИ и агенты") || c.Id == "sys.temp.user";
        foreach (var category in Categories) category.SelectAllItems(category.Risk == RiskLevel.Safe && IsTrace(category.Category));
        return ScanAsync(IsTrace, T("Проверены папка Temp, инструменты разработки и ИИ-помощники. Перед очисткой закройте агентов и сборки."));
    }

    [RelayCommand]
    public async Task RequestCleanAsync()
    {
        if (IsBusy) return;

        // The selection is fixed here: exactly what the dialog shows is deleted.
        var selected = Categories
            .Select(c => (Vm: c, Items: c.GetSelectedItems()))
            .Where(x => x.Items.Count > 0)
            .ToList();
        if (selected.Count == 0)
        {
            StatusText = Categories.Any(c => c.IsScanned) ? T("Ничего не отмечено. Отметьте категории или отдельные объекты.") : T("Сначала нажмите «Сканировать мусор».");
            return;
        }

        int count = selected.Sum(x => x.Items.Count);
        var details = new List<string>();
        foreach (var (vm, items) in selected)
        {
            details.Add(T($"{vm.Title} — {ByteSize.Format(items.Sum(i => i.SizeBytes))}, объектов: {items.Count:N0}. {vm.RiskBadgeText}."));
            details.AddRange(items.Where(i => i.Note is not null).Select(i => $"    {i.Path}: {i.Note}"));
        }

        string message = T($"Будет удалено объектов: {count:N0}, всего {ByteSize.Format(selected.Sum(x => x.Items.Sum(i => i.SizeBytes)))}. Вернуть их будет нельзя.");
        if (selected.Any(x => x.Vm.Category is DownloadsLargeFilesCategory)) message += T(" Файлы из «Загрузок» попадут в Корзину.");
        if (!Confirm.Ask(T("Очистить выбранное?"), message, T("Удалить"), details)) return;

        await RunCleaningAsync(T("Очистка…"), t => StatusText = t, async (ctx, _, ct) =>
        {
            var overall = new CleanupResult();
            int done = 0;
            foreach (var (vm, items) in selected)
            {
                int before = done;
                var progress = new Progress<CleanupProgress>(p =>
                    ReportProgress(T($"Очистка: {vm.Title} — {p.ProcessedItems:N0} из {p.TotalItems:N0}"), (before + p.ProcessedItems) * 100.0 / count));
                try
                {
                    overall.Add(await vm.Category.CleanAsync(items, ctx, progress, ct).ConfigureAwait(true));
                    vm.RefreshAfterClean(await Task.Run(() => vm.Category.ScanAsync(ctx, ct), ct).ConfigureAwait(true));
                }
                catch (OperationCanceledException)
                {
                    overall.WasCancelled = true;
                    vm.PruneDeletedItems();
                }

                if (overall.WasCancelled) break;
                done += items.Count;
            }
            return overall;
        });
    }

    [RelayCommand]
    public void SelectAll() => SelectCategories(_ => true);

    [RelayCommand]
    public void SelectSafeOnly() => SelectCategories(c => c.Risk == RiskLevel.Safe);

    [RelayCommand]
    public void DeselectAll() => SelectCategories(_ => false);

    private void SelectCategories(Func<CategoryItemViewModel, bool> select)
    {
        foreach (var c in Categories) c.SelectAllItems(select(c));
    }

    private void RecalculateTotals()
    {
        TotalFoundFormatted = ByteSize.Format(Categories.Sum(c => c.TotalFoundBytes));
        TotalSelectedFormatted = ByteSize.Format(Categories.Sum(c => c.TotalSizeBytes));
    }

    #endregion

    #region Files on the screen

    private void OpenFile(string? path) => TryWithFile(path, p => StartExplorer($"\"{p}\""));
    private void ShowInExplorer(string? path) => TryWithFile(path, p => StartExplorer($"/select,\"{p}\""));
    private void CopyPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            System.Windows.Clipboard.SetText(path);
        }
        catch (Exception ex)
        {
            ShowBanner(CleanupOutcome.Nothing, T($"Не удалось скопировать: {ex.Message}"));
        }
    }

    /// <summary>Through Explorer the file opens with the rights of the user, not of this elevated program.</summary>
    private static void StartExplorer(string arguments) =>
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", arguments) { UseShellExecute = true })?.Dispose();

    private void TryWithFile(string? path, Action<string> action)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        if (!File.Exists(path))
        {
            ShowBanner(CleanupOutcome.Nothing, T($"Файла больше нет: {path}"));
            return;
        }

        try
        {
            action(path);
        }
        catch (Exception ex)
        {
            ShowBanner(CleanupOutcome.Nothing, T($"Не удалось открыть {path}: {ex.Message}"));
        }
    }

    #endregion
}

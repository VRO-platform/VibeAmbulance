using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup.Engine;

namespace VibeAmbulance.Features.Cleanup;

public partial class CleanupViewModel
{
    private readonly LargeFilesScanner _largeFilesScanner = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    private bool _isLargeFileScanning;

    [ObservableProperty]
    private string _largeFileScanStatus = T("Поиск ещё не запускался. Выберите место и размер и нажмите «Сканировать».");

    [ObservableProperty]
    private string _selectedLargeFileFilter = T(">= 100 МБ");

    public ObservableCollection<string> LargeFileFilters { get; } = new()
    {
        T(">= 100 МБ"),
        T(">= 500 МБ"),
        T(">= 1 ГБ")
    };

    [ObservableProperty]
    private string _selectedLargeFileTarget = AllDrives;

    public ObservableCollection<string> LargeFileTargets { get; } = new()
    {
        AllDrives,
        PersonalFolders
    };

    [ObservableProperty]
    private string _selectedCategoryFilter = T("Все");

    public ObservableCollection<string> LargeFileCategories { get; } = new()
    {
        T("Все"), T("Видео"), T("Архивы"), T("Образы"), T("Установщики"), T("Бэкапы и базы"), T("Другое")
    };

    [ObservableProperty]
    private string _selectedLargeFileSort = T("По размеру (убывание)");

    public ObservableCollection<string> LargeFileSortOptions { get; } = new()
    {
        T("По размеру (убывание)"),
        T("По размеру (возрастание)"),
        T("По дате (сначала новые)"),
        T("По дате (сначала старые)"),
        T("По имени (А-Я)"),
        T("По имени (Я-А)")
    };

    [ObservableProperty]
    private string _largeFilesSearchQuery = string.Empty;

    [ObservableProperty]
    private string _totalLargeFilesFoundFormatted = T("0 Б");

    [ObservableProperty]
    private string _totalLargeFilesSelectedFormatted = T("0 Б");

    [ObservableProperty]
    private LargeFileItemViewModel? _selectedLargeFile;

    [ObservableProperty]
    private bool _hasLargeFiles;

    /// <summary>Files are found, but the filter or the search hides all of them.</summary>
    [ObservableProperty]
    private bool _isLargeFileFilterEmpty;

    private bool _largeFilesScanned;

    public string LargeFilesEmptyTitle => _largeFilesScanned ? T("Крупных файлов не найдено") : T("Поиск ещё не запускался");

    public string LargeFilesEmptyText => _largeFilesScanned
        ? T("Файлов выбранного размера здесь нет. Папки Windows и установленных программ не проверяются.")
        : T("Выберите место и наименьший размер, затем нажмите «Сканировать»: программа покажет большие видео, архивы, образы и другие файлы. Заранее ничего не отмечается.");

    public ObservableCollection<LargeFileItemViewModel> LargeFiles { get; } = new();
    public ICollectionView FilteredLargeFiles { get; private set; } = null!;

    private void InitializeLargeFiles()
    {
        FilteredLargeFiles = CollectionViewSource.GetDefaultView(LargeFiles);
        FilteredLargeFiles.Filter = FilterLargeFile;
        ApplyLargeFileSort(SelectedLargeFileSort);
    }

    partial void OnLargeFilesSearchQueryChanged(string value) => RefreshLargeFileFilter();

    partial void OnSelectedCategoryFilterChanged(string value) => RefreshLargeFileFilter();

    private void RefreshLargeFileFilter()
    {
        FilteredLargeFiles.Refresh();
        IsLargeFileFilterEmpty = LargeFiles.Count > 0 && FilteredLargeFiles.IsEmpty;
    }

    partial void OnSelectedLargeFileSortChanged(string value) => ApplyLargeFileSort(value);

    private void ApplyLargeFileSort(string sortOption)
    {
        if (FilteredLargeFiles == null) return;

        using (FilteredLargeFiles.DeferRefresh())
        {
            FilteredLargeFiles.SortDescriptions.Clear();
            switch (sortOption)
            {
                case var sort when sort == T("По размеру (возрастание)"):
                    FilteredLargeFiles.SortDescriptions.Add(new SortDescription(nameof(LargeFileItemViewModel.SizeBytes), ListSortDirection.Ascending));
                    break;
                case var sort when sort == T("По дате (сначала новые)"):
                    FilteredLargeFiles.SortDescriptions.Add(new SortDescription(nameof(LargeFileItemViewModel.LastModifiedUtc), ListSortDirection.Descending));
                    break;
                case var sort when sort == T("По дате (сначала старые)"):
                    FilteredLargeFiles.SortDescriptions.Add(new SortDescription(nameof(LargeFileItemViewModel.LastModifiedUtc), ListSortDirection.Ascending));
                    break;
                case var sort when sort == T("По имени (А-Я)"):
                    FilteredLargeFiles.SortDescriptions.Add(new SortDescription(nameof(LargeFileItemViewModel.FileName), ListSortDirection.Ascending));
                    break;
                case var sort when sort == T("По имени (Я-А)"):
                    FilteredLargeFiles.SortDescriptions.Add(new SortDescription(nameof(LargeFileItemViewModel.FileName), ListSortDirection.Descending));
                    break;
                default:
                    FilteredLargeFiles.SortDescriptions.Add(new SortDescription(nameof(LargeFileItemViewModel.SizeBytes), ListSortDirection.Descending));
                    break;
            }
        }
    }

    private bool FilterLargeFile(object obj)
    {
        if (obj is not LargeFileItemViewModel item) return false;

        // 1. Category Filter check
        if (!string.Equals(SelectedCategoryFilter, T("Все"), StringComparison.OrdinalIgnoreCase))
        {
            if (!string.Equals(item.CategoryName, SelectedCategoryFilter, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        // 2. Search query filter check
        if (string.IsNullOrWhiteSpace(LargeFilesSearchQuery)) return true;

        string query = LargeFilesSearchQuery.Trim();
        return item.FileName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               item.Path.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               item.Extension.Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    [RelayCommand]
    public Task StartLargeFileScanAsync() => RunAsync(b => IsLargeFileScanning = b, T("Поиск крупных файлов…"), t => LargeFileScanStatus = t, async ct =>
    {
        var ctx = CleanupContext.CreateDefault();
        long thresholdBytes = SelectedLargeFileFilter switch
        {
            var filter when filter == T(">= 500 МБ") => LargeFilesScanner.Threshold500MB,
            var filter when filter == T(">= 1 ГБ") => LargeFilesScanner.Threshold1GB,
            _ => LargeFilesScanner.Threshold100MB
        };

        var progress = new Progress<LargeFileScanProgress>(p => ReportProgress(
            T($"Проверено файлов: {p.FilesScanned:N0}, найдено крупных: {p.LargeFilesFound:N0} ({ByteSize.Format(p.TotalLargeFilesBytes)})"), 0));

        var results = SelectedLargeFileTarget == AllDrives
            ? await _largeFilesScanner.ScanDrivesAsync(null, ctx, thresholdBytes, progress, ct).ConfigureAwait(true)
            : await _largeFilesScanner.ScanUserDirectoriesAsync(ctx, thresholdBytes, progress, ct).ConfigureAwait(true);

        LargeFiles.Clear();
        foreach (var info in results)
        {
            var vm = new LargeFileItemViewModel(info);
            vm.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(LargeFileItemViewModel.IsSelected)) RecalculateLargeFileTotals();
            };
            LargeFiles.Add(vm);
        }

        _largeFilesScanned = true;
        RecalculateLargeFileTotals();
        RefreshLargeFileFilter();
        LargeFileScanStatus = LargeFiles.Count == 0
            ? T("Поиск закончен: крупных файлов не найдено.")
            : T($"Найдено крупных файлов: {LargeFiles.Count:N0}. Отметьте те, которые не нужны.");
    });

    private bool _suppressLargeFileRecalc;

    [RelayCommand]
    public Task RequestCleanLargeFilesAsync() => DeleteLargeFilesAsync(LargeFiles.Where(f => f.IsSelected).ToList());

    private async Task DeleteLargeFilesAsync(IReadOnlyList<LargeFileItemViewModel> files)
    {
        if (IsBusy) return;
        if (files.Count == 0)
        {
            LargeFileScanStatus = T("Ничего не отмечено. Отметьте файлы, которые нужно удалить.");
            return;
        }

        var infos = files.Select(f => f.FileInfo with { IsSelected = true }).ToList();
        var items = infos.Select(f => f.ToCleanupItem()).ToList();
        bool recycle = DeleteToRecycleBin;
        string message = T($"Файлов: {items.Count:N0}, всего {ByteSize.Format(items.Sum(i => i.SizeBytes))}. {DeleteModeText}");
        if (!Confirm.Ask(T("Удалить крупные файлы?"), message, recycle ? T("Переместить в Корзину") : T("Удалить навсегда"), DescribeFiles(items))) return;

        await RunCleaningAsync(T("Удаление…"), t => LargeFileScanStatus = t, async (ctx, progress, ct) =>
        {
            var result = await LargeFilesScanner.DeleteSelectedAsync(infos, ctx, progress, ct, recycle).ConfigureAwait(true);
            foreach (var f in files.Where(f => !File.Exists(f.Path))) LargeFiles.Remove(f);
            RecalculateLargeFileTotals();
            RefreshLargeFileFilter();
            return result;
        });
    }

    [RelayCommand]
    public void SelectAllLargeFiles()
    {
        _suppressLargeFileRecalc = true;
        try
        {
            foreach (var f in FilteredLargeFiles.Cast<LargeFileItemViewModel>()) f.IsSelected = true;
        }
        finally
        {
            _suppressLargeFileRecalc = false;
        }
        RecalculateLargeFileTotals();
    }

    [RelayCommand]
    public void DeselectAllLargeFiles()
    {
        _suppressLargeFileRecalc = true;
        try
        {
            foreach (var f in LargeFiles) f.IsSelected = false;
        }
        finally
        {
            _suppressLargeFileRecalc = false;
        }
        RecalculateLargeFileTotals();
    }

    [RelayCommand]
    public void OpenLargeFile(string? targetPath = null) => OpenFile(targetPath ?? SelectedLargeFile?.Path);

    [RelayCommand]
    public void OpenLargeFileInExplorer(string? targetPath = null) => ShowInExplorer(targetPath ?? SelectedLargeFile?.Path);

    [RelayCommand]
    public void CopyLargeFilePath(string? targetPath = null) => CopyPath(targetPath ?? SelectedLargeFile?.Path);

    [RelayCommand]
    public void ToggleLargeFileSelection(LargeFileItemViewModel? item = null)
    {
        item ??= SelectedLargeFile;
        if (item == null) return;
        item.IsSelected = !item.IsSelected;
    }

    [RelayCommand]
    public Task DeleteSingleLargeFileAsync(LargeFileItemViewModel? item = null) =>
        (item ?? SelectedLargeFile) is { } file ? DeleteLargeFilesAsync([file]) : Task.CompletedTask;

    private void RecalculateLargeFileTotals()
    {
        if (_suppressLargeFileRecalc) return;

        HasLargeFiles = LargeFiles.Count > 0;
        TotalLargeFilesFoundFormatted = ByteSize.Format(LargeFiles.Sum(f => f.SizeBytes));
        TotalLargeFilesSelectedFormatted = ByteSize.Format(LargeFiles.Where(f => f.IsSelected).Sum(f => f.SizeBytes));
        OnPropertyChanged(nameof(LargeFilesEmptyTitle));
        OnPropertyChanged(nameof(LargeFilesEmptyText));

        SelectedLargeFile ??= LargeFiles.FirstOrDefault();
    }
}

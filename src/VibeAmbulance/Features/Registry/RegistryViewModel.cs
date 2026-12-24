using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.RegistryCleaner.Engine;

namespace VibeAmbulance.Features.RegistryCleaner;

public partial class RegistryViewModel : ObservableObject
{
    private readonly RegistryScanner _scanner;
    private readonly RegistryFixer _fixer;
    private readonly RegistryBackupService _backupService;

    private bool _suppressCounterNotifications;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy), nameof(CanRestore))]
    private bool _isScanning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy), nameof(CanRestore))]
    private bool _isFixing;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy), nameof(CanRestore))]
    private bool _isRestoring;

    public bool IsBusy => IsScanning || IsFixing || IsRestoring;
    public bool CanRestore => HasBackups && !IsBusy;

    /// <summary>A finished scan is behind the list, so an empty list means "nothing found".</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EmptyTitle), nameof(EmptyText))]
    private bool _hasScanned;

    public string EmptyTitle => HasScanned ? T("Неверных записей не найдено") : T("Реестр ещё не проверен");
    public string EmptyText => HasScanned
        ? T("Все проверенные записи ведут к существующим файлам. Записи о сетевых, съёмных и отключённых дисках не проверяются и не показываются.")
        : T("Нажмите «Сканировать реестр». Проверка только читает реестр: ищет ссылки на удалённые файлы, записи удалённых программ и неверные связи типов файлов.");

    [ObservableProperty]
    private string _statusMessage = T("Нажмите «Сканировать реестр» для поиска устаревших и неверных записей");

    [ObservableProperty]
    private string _fixSummary = string.Empty;

    /// <summary>Why entries were not fixed; empty when everything went well.</summary>
    [ObservableProperty]
    private string _fixErrors = string.Empty;

    [ObservableProperty]
    private string _searchFilter = string.Empty;

    [ObservableProperty]
    private string _selectedCategory = T("Все категории");

    [ObservableProperty]
    private RegistryBackupInfo? _selectedBackup;

    public ObservableCollection<RegistryIssueItemViewModel> Issues { get; } = new();
    public ObservableCollection<RegistryBackupInfo> Backups { get; } = new();
    public ObservableCollection<string> Categories { get; } = new()
    {
        T("Все категории"),
        T("Отсутствующие общие DLL"),
        T("Неверные пути приложений"),
        T("Устаревшие записи удаления"),
        T("Недействительный автозапуск"),
        T("Неверные ассоциации файлов"),
        T("Недействительный MUI Cache")
    };

    public ICollectionView FilteredIssues { get; }

    public int TotalCount => Issues.Count;
    public int SelectedCount => Issues.Count(i => i.IsSelected);
    private int HiddenSelectedCount => SelectedCount - VisibleIssues.Count(i => i.IsSelected);
    public string SelectionText => HiddenSelectedCount is > 0 and var hidden
        ? T($"Найдено: {TotalCount}, выбрано: {SelectedCount} (скрыто фильтром: {hidden})")
        : T($"Найдено: {TotalCount}, выбрано: {SelectedCount}");
    private IEnumerable<RegistryIssueItemViewModel> VisibleIssues => FilteredIssues.Cast<RegistryIssueItemViewModel>();
    public bool HasIssues => Issues.Count > 0;
    public bool HasBackups => Backups.Count > 0;

    public RegistryViewModel(
        RegistryScanner? scanner = null,
        RegistryFixer? fixer = null,
        RegistryBackupService? backupService = null)
    {
        _backupService = backupService ?? new RegistryBackupService();
        _scanner = scanner ?? new RegistryScanner();
        _fixer = fixer ?? new RegistryFixer(_backupService);

        FilteredIssues = CollectionViewSource.GetDefaultView(Issues);
        FilteredIssues.Filter = FilterIssue;

        RefreshBackups();
    }

    partial void OnSearchFilterChanged(string value) => ApplyFilter();
    partial void OnSelectedCategoryChanged(string value) => ApplyFilter();

    private void ApplyFilter()
    {
        FilteredIssues.Refresh();
        NotifyCounters();
    }

    private bool FilterIssue(object obj)
    {
        if (obj is not RegistryIssueItemViewModel item) return false;

        if (SelectedCategory != T("Все категории") &&
            !item.CategoryName.Equals(SelectedCategory, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(SearchFilter)) return true;

        string query = SearchFilter.Trim();
        return item.DisplayTarget.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               item.Details.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               item.CategoryName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               item.OriginalValuePreview.Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    [RelayCommand(IncludeCancelCommand = true)]
    public async Task ScanAsync(CancellationToken ct = default)
    {
        if (IsBusy) return;

        IsScanning = true;
        HasScanned = false;
        FixSummary = string.Empty;
        FixErrors = string.Empty;
        Issues.Clear();
        NotifyCounters();

        var progress = new Progress<string>(msg => StatusMessage = msg);

        try
        {
            var found = await _scanner.ScanAllAsync(progress, ct);
            foreach (var issue in found)
            {
                var vm = new RegistryIssueItemViewModel(issue);
                vm.PropertyChanged += (_, e) =>
                {
                    if (e.PropertyName == nameof(RegistryIssueItemViewModel.IsSelected))
                    {
                        NotifyCounters();
                    }
                };
                Issues.Add(vm);
            }

            HasScanned = true;
            StatusMessage = Issues.Count == 0
                ? T("Проверка завершена. Неверных записей не найдено.")
                : T($"Проверка завершена. Найдено записей: {Issues.Count}. Отметьте те, которые нужно удалить.");
        }
        catch (OperationCanceledException)
        {
            StatusMessage = T("Проверка остановлена.");
        }
        catch (Exception ex)
        {
            StatusMessage = T($"Ошибка сканирования реестра: {ex.Message}");
            FileLogger.Default.Error($"[RegistryViewModel] {ex}");
        }
        finally
        {
            IsScanning = false;
            NotifyCounters();
        }
    }

    [RelayCommand(IncludeCancelCommand = true)]
    public async Task FixSelectedAsync(CancellationToken ct = default)
    {
        if (IsBusy) return;

        // Only what is on the screen: an entry hidden by the filter is never deleted unseen.
        var selected = VisibleIssues.Where(i => i.IsSelected).Select(i => i.Issue).ToList();
        int hidden = HiddenSelectedCount;
        if (selected.Count == 0)
        {
            StatusMessage = hidden > 0
                ? T($"Все выбранные записи ({hidden}) скрыты фильтром. Сбросьте фильтр, чтобы удалить их.")
                : T("Не выбрано ни одной записи для исправления.");
            return;
        }

        string message = T($"Будет удалено записей реестра: {selected.Count}. Перед удалением они сохраняются в файл .reg в папке\n{_backupService.BackupFolder}\n" +
                         $"Вернуть их можно внизу этой страницы.");
        if (hidden > 0) message += T($"\n\nЕщё {hidden} выбранных записей скрыто фильтром, они останутся на месте.");
        if (!Confirm.Ask(T("Удалить записи реестра?"), message, T("Удалить"), selected.Select(i => $"{i.CategoryName}: {i.DisplayTarget}").ToList())) return;

        using var operation = OperationTracker.TryBegin(T("исправление реестра"));
        if (operation == null)
        {
            StatusMessage = OperationTracker.BusyMessage;
            return;
        }

        IsFixing = true;
        FixSummary = string.Empty;
        FixErrors = string.Empty;

        var progress = new Progress<string>(msg => StatusMessage = msg);

        try
        {
            var result = await _fixer.FixIssuesAsync(selected, progress, ct);

            StatusMessage = result.FailedCount == 0
                ? T($"Готово. Удалено записей: {result.FixedCount}")
                : T($"Удалено записей: {result.FixedCount}, не удалось: {result.FailedCount}");
            if (result.BackupPath != null) FixSummary = T($"Резервная копия: {result.BackupPath}");
            FixErrors = string.Join("\n", result.Errors.Take(3)) +
                        (result.Errors.Count > 3 ? T($"\n…и ещё {result.Errors.Count - 3}, полный список в журнале программы") : string.Empty);

            var fixedIds = result.FixedIssueIds ?? new HashSet<Guid>();
            for (int i = Issues.Count - 1; i >= 0; i--)
            {
                var issue = Issues[i].Issue;
                if (fixedIds.Contains(issue.Id) || !RegistryFixer.IssueStillExists(issue))
                {
                    Issues.RemoveAt(i);
                }
            }

            RefreshBackups();
        }
        catch (OperationCanceledException)
        {
            StatusMessage = T("Остановлено до начала удаления, реестр не изменён.");
        }
        catch (Exception ex)
        {
            StatusMessage = T($"Ошибка при исправлении записей реестра: {ex.Message}");
            FileLogger.Default.Error($"[RegistryViewModel] {ex}");
        }
        finally
        {
            IsFixing = false;
            NotifyCounters();
        }
    }

    [RelayCommand]
    public void SelectAll()
    {
        _suppressCounterNotifications = true;
        try
        {
            foreach (var issue in VisibleIssues)
            {
                issue.IsSelected = true;
            }
        }
        finally
        {
            _suppressCounterNotifications = false;
        }
        NotifyCounters();
    }

    [RelayCommand]
    public void DeselectAll()
    {
        _suppressCounterNotifications = true;
        try
        {
            foreach (var issue in Issues)
            {
                issue.IsSelected = false;
            }
        }
        finally
        {
            _suppressCounterNotifications = false;
        }
        NotifyCounters();
    }

    [RelayCommand]
    public async Task RestoreBackupAsync()
    {
        if (IsBusy) return;
        if (SelectedBackup is not { } backup)
        {
            StatusMessage = T("Выберите файл резервной копии из списка для восстановления.");
            return;
        }

        if (!Confirm.Ask(T("Восстановить записи реестра?"),
                T($"Записи из копии от {backup.CreatedAt:dd.MM.yyyy HH:mm} вернутся в реестр. Если они изменились после создания копии, новые значения будут заменены."),
                T("Восстановить"), [backup.FilePath])) return;

        using var operation = OperationTracker.TryBegin(T("восстановление реестра"));
        if (operation == null)
        {
            StatusMessage = OperationTracker.BusyMessage;
            return;
        }

        IsRestoring = true;
        FixSummary = string.Empty;
        FixErrors = string.Empty;
        StatusMessage = T($"Восстановление реестра из копии {backup.FileName}...");
        try
        {
            await _backupService.RestoreBackupAsync(backup.FilePath);
            StatusMessage = T("Реестр восстановлен из копии. Чтобы обновить список, запустите проверку ещё раз.");
        }
        catch (Exception ex)
        {
            StatusMessage = T("Не удалось полностью восстановить реестр из копии.");
            FixErrors = ex.Message;
            FileLogger.Default.Error($"[RegistryViewModel] {ex}");
        }
        finally
        {
            IsRestoring = false;
        }
    }

    [RelayCommand]
    public void RefreshBackups()
    {
        Backups.Clear();
        var list = _backupService.GetBackups();
        foreach (var b in list)
        {
            Backups.Add(b);
        }

        SelectedBackup = Backups.FirstOrDefault();

        OnPropertyChanged(nameof(HasBackups));
        OnPropertyChanged(nameof(CanRestore));
    }

    private void NotifyCounters()
    {
        if (_suppressCounterNotifications) return;
        OnPropertyChanged(nameof(TotalCount));
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(SelectionText));
        OnPropertyChanged(nameof(HasIssues));
    }
}

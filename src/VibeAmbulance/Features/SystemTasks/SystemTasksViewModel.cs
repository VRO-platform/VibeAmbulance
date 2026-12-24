using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.SystemTasks.Engine;
using VibeAmbulance.Features.SystemTasks.Models;

namespace VibeAmbulance.Features.SystemTasks;

public partial class SystemTasksViewModel : ObservableObject
{
    private readonly ProcessManager _processManager;
    private readonly ServicesManager _servicesManager;
    private readonly StartupManager _startupManager;
    private readonly TaskSchedulerManager _taskManager;
    private readonly MemoryThreatScanner _memoryScanner;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsProcessesTab))]
    [NotifyPropertyChangedFor(nameof(IsServicesTab))]
    [NotifyPropertyChangedFor(nameof(IsStartupTab))]
    [NotifyPropertyChangedFor(nameof(IsTasksTab))]
    [NotifyPropertyChangedFor(nameof(IsThreatsTab))]
    private string _currentTab = "Processes";

    public bool IsProcessesTab => CurrentTab == "Processes";
    public bool IsServicesTab => CurrentTab == "Services";
    public bool IsStartupTab => CurrentTab == "Startup";
    public bool IsTasksTab => CurrentTab == "Tasks";
    public bool IsThreatsTab => CurrentTab == "Threats";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    private bool _isLoading;

    /// <summary>A process, service, startup entry or task is being changed.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    private bool _isChanging;

    public bool IsBusy => IsLoading || IsChanging || IsScanningMemory;

    [ObservableProperty]
    private string _statusMessage = "";

    [ObservableProperty]
    private string _searchFilter = string.Empty;

    [ObservableProperty]
    private bool _onlySuspiciousProcesses;

    [ObservableProperty]
    private bool _hideMicrosoftServices;

    [ObservableProperty]
    private bool _onlyTelemetryTasks;

    [ObservableProperty]
    private bool _onlyDangerousThreats;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    private bool _isScanningMemory;

    /// <summary>A scan has finished at least once; before that nothing may be called clean.</summary>
    [ObservableProperty]
    private bool _hasScannedMemory;

    [ObservableProperty]
    private string _memoryScanSummary = string.Empty;

    /// <summary>Name of the startup entry that «Вернуть удалённое» would put back, or null.</summary>
    [ObservableProperty]
    private string? _lastDeletedStartupName;

    [ObservableProperty]
    private ProcessInfoItem? _selectedProcess;

    [ObservableProperty]
    private ServiceInfoItem? _selectedService;

    [ObservableProperty]
    private StartupInfoItem? _selectedStartupItem;

    [ObservableProperty]
    private ScheduledTaskInfoItem? _selectedTask;

    [ObservableProperty]
    private ActiveThreatItem? _selectedThreat;

    [ObservableProperty]
    private string _selectedServiceStartType = T("Вручную");

    [ObservableProperty]
    private bool _hasProcesses;

    [ObservableProperty]
    private bool _hasServices;

    [ObservableProperty]
    private bool _hasStartupItems;

    [ObservableProperty]
    private bool _hasTasks;

    [ObservableProperty]
    private bool _hasThreats;

    public ObservableCollection<ProcessInfoItem> Processes { get; } = new();
    public ObservableCollection<ServiceInfoItem> Services { get; } = new();
    public ObservableCollection<StartupInfoItem> StartupItems { get; } = new();
    public ObservableCollection<ScheduledTaskInfoItem> Tasks { get; } = new();
    public ObservableCollection<ActiveThreatItem> ActiveThreats { get; } = new();

    public ICollectionView FilteredProcesses { get; }
    public ICollectionView FilteredServices { get; }
    public ICollectionView FilteredStartupItems { get; }
    public ICollectionView FilteredTasks { get; }
    public ICollectionView FilteredThreats { get; }

    public IReadOnlyList<string> ServiceStartTypes { get; } =
        [T("Автоматически"), T("Вручную"), T("Отключено"), T("Авто (отложенный)")];

    private readonly object _processesLock = new();
    private readonly object _servicesLock = new();
    private readonly object _startupLock = new();
    private readonly object _tasksLock = new();
    private readonly object _threatsLock = new();

    public SystemTasksViewModel(
        ProcessManager? processManager = null,
        ServicesManager? servicesManager = null,
        StartupManager? startupManager = null,
        TaskSchedulerManager? taskManager = null,
        MemoryThreatScanner? memoryScanner = null)
    {
        _processManager = processManager ?? new ProcessManager();
        _servicesManager = servicesManager ?? new ServicesManager();
        _startupManager = startupManager ?? new StartupManager();
        _taskManager = taskManager ?? new TaskSchedulerManager();
        _memoryScanner = memoryScanner ?? new MemoryThreatScanner();

        BindingOperations.EnableCollectionSynchronization(Processes, _processesLock);
        BindingOperations.EnableCollectionSynchronization(Services, _servicesLock);
        BindingOperations.EnableCollectionSynchronization(StartupItems, _startupLock);
        BindingOperations.EnableCollectionSynchronization(Tasks, _tasksLock);
        BindingOperations.EnableCollectionSynchronization(ActiveThreats, _threatsLock);

        FilteredProcesses = CollectionViewSource.GetDefaultView(Processes);
        FilteredProcesses.Filter = FilterProcess;

        FilteredServices = CollectionViewSource.GetDefaultView(Services);
        FilteredServices.Filter = FilterService;

        FilteredStartupItems = CollectionViewSource.GetDefaultView(StartupItems);
        FilteredStartupItems.Filter = FilterStartup;

        FilteredTasks = CollectionViewSource.GetDefaultView(Tasks);
        FilteredTasks.Filter = FilterTask;

        FilteredThreats = CollectionViewSource.GetDefaultView(ActiveThreats);
        FilteredThreats.Filter = FilterThreat;
    }

    private bool _hasLoaded;

    /// <summary>Called when the page is shown for the first time; until then nothing is read from the system.</summary>
    public Task EnsureLoadedAsync() => _hasLoaded ? Task.CompletedTask : RefreshCurrentTabAsync();

    /// <summary>The list shows the real start type of the service, so that "change" never applies a leftover choice.</summary>
    partial void OnSelectedServiceChanged(ServiceInfoItem? value)
    {
        if (value is not null && ServiceStartTypes.Contains(value.StartType)) SelectedServiceStartType = value.StartType;
    }

    partial void OnSearchFilterChanged(string value) => RefreshAllFilters();
    partial void OnOnlySuspiciousProcessesChanged(bool value) => FilteredProcesses.Refresh();
    partial void OnHideMicrosoftServicesChanged(bool value) => FilteredServices.Refresh();
    partial void OnOnlyTelemetryTasksChanged(bool value) => FilteredTasks.Refresh();
    partial void OnOnlyDangerousThreatsChanged(bool value) => FilteredThreats.Refresh();

    private void RefreshAllFilters()
    {
        FilteredProcesses?.Refresh();
        FilteredServices?.Refresh();
        FilteredStartupItems?.Refresh();
        FilteredTasks?.Refresh();
        FilteredThreats?.Refresh();
    }

    private bool FilterProcess(object obj)
    {
        if (obj is not ProcessInfoItem p) return false;
        if (OnlySuspiciousProcesses && !p.IsSuspicious) return false;

        if (string.IsNullOrWhiteSpace(SearchFilter)) return true;
        string q = SearchFilter.Trim();
        return p.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               p.Pid.ToString().Contains(q) ||
               p.Company.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               p.Description.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               p.Path.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private bool FilterService(object obj)
    {
        if (obj is not ServiceInfoItem s) return false;
        if (HideMicrosoftServices && s.IsMicrosoftService) return false;

        if (string.IsNullOrWhiteSpace(SearchFilter)) return true;
        string q = SearchFilter.Trim();
        return s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               s.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               s.BinaryPath.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private bool FilterStartup(object obj)
    {
        if (obj is not StartupInfoItem st) return false;

        if (string.IsNullOrWhiteSpace(SearchFilter)) return true;
        string q = SearchFilter.Trim();
        return st.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               st.Command.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               st.Location.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private bool FilterTask(object obj)
    {
        if (obj is not ScheduledTaskInfoItem t) return false;
        if (OnlyTelemetryTasks && !t.IsTelemetryTask) return false;

        if (string.IsNullOrWhiteSpace(SearchFilter)) return true;
        string q = SearchFilter.Trim();
        return t.TaskName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               t.Action.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               t.Author.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private bool FilterThreat(object obj)
    {
        if (obj is not ActiveThreatItem t) return false;
        if (OnlyDangerousThreats && t.Level is not (ThreatLevel.Dangerous or ThreatLevel.Suspicious)) return false;

        if (string.IsNullOrWhiteSpace(SearchFilter)) return true;
        string q = SearchFilter.Trim();
        return t.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               t.TargetPid.ToString().Contains(q) ||
               t.Evidence.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               t.ThreatTypeName.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private bool _reloadRequested;

    [RelayCommand(AllowConcurrentExecutions = true)]
    public async Task SwitchTabAsync(string tab)
    {
        CurrentTab = tab;
        SearchFilter = string.Empty;
        if (tab == "Threats")
        {
            // Reading the memory of all programs takes time, so it starts only with the button.
            _hasLoaded = true;
            StatusMessage = HasScannedMemory ? MemoryScanSummary : T("Память ещё не проверялась. Нажмите «Проверить память».");
            return;
        }
        await RefreshCurrentTabAsync();
    }

    [RelayCommand]
    public async Task RefreshCurrentTabAsync()
    {
        _hasLoaded = true;
        if (IsThreatsTab)
        {
            await ScanMemoryThreatsCommand.ExecuteAsync(null);
            return;
        }
        if (IsLoading)
        {
            _reloadRequested = true;
            return;
        }

        IsLoading = true;
        try
        {
            do
            {
                _reloadRequested = false;
                string activeTab = CurrentTab;

                switch (activeTab)
                {
                    case "Processes":
                        StatusMessage = T("Читаю список процессов и проверяю подписи...");
                        var procs = await _processManager.GetProcessesAsync();
                        Processes.Clear();
                        foreach (var p in procs) Processes.Add(p);
                        if (CurrentTab == activeTab)
                        {
                            StatusMessage = T($"Запущено процессов: {Processes.Count}. Требуют внимания: {Processes.Count(p => p.IsSuspicious)}");
                        }
                        break;

                    case "Services":
                        StatusMessage = T("Читаю список служб и проверяю подписи...");
                        var svcs = await _servicesManager.GetServicesAsync();
                        Services.Clear();
                        foreach (var s in svcs) Services.Add(s);
                        if (CurrentTab == activeTab)
                        {
                            StatusMessage = T($"Всего служб: {Services.Count}, работает: {Services.Count(s => s.IsRunning)}");
                        }
                        break;

                    case "Startup":
                        StatusMessage = T("Читаю автозагрузку...");
                        var startup = await _startupManager.GetStartupItemsAsync();
                        StartupItems.Clear();
                        foreach (var st in startup) StartupItems.Add(st);
                        LastDeletedStartupName = _startupManager.GetLastDeletedName();
                        if (CurrentTab == activeTab)
                        {
                            StatusMessage = T($"Программ в автозагрузке: {StartupItems.Count}, включено: {StartupItems.Count(s => s.IsEnabled)}");
                        }
                        break;

                    case "Tasks":
                        StatusMessage = T("Читаю задачи планировщика...");
                        var tasks = await _taskManager.GetScheduledTasksAsync();
                        Tasks.Clear();
                        foreach (var t in tasks) Tasks.Add(t);
                        if (CurrentTab == activeTab)
                        {
                            StatusMessage = T($"Всего задач: {Tasks.Count}. Задач телеметрии: {Tasks.Count(t => t.IsTelemetryTask)}, из них включено: {Tasks.Count(t => t.IsTelemetryTask && t.IsEnabled)}");
                        }
                        break;
                }
            } while (_reloadRequested);
        }
        catch (Exception ex)
        {
            StatusMessage = T($"Не удалось прочитать список: {ex.Message}");
            FileLogger.Default.Error($"[SystemTasksViewModel] {ex}");
        }
        finally
        {
            HasProcesses = Processes.Count > 0;
            HasServices = Services.Count > 0;
            HasStartupItems = StartupItems.Count > 0;
            HasTasks = Tasks.Count > 0;
            IsLoading = false;
            RefreshAllFilters();
        }
    }

    /// <summary>
    /// Runs one change of the system: only one at a time in the whole program, and the list is read again afterwards,
    /// so it always shows what Windows really has. Callers pass a copy of the selected item, because the selection
    /// can change while the operation runs.
    /// </summary>
    private async Task RunChangeAsync(string operation, Func<Task<string>> change)
    {
        string result;
        using (var running = OperationTracker.TryBegin(operation))
        {
            if (running is null)
            {
                StatusMessage = OperationTracker.BusyMessage;
                return;
            }

            IsChanging = true;
            StatusMessage = operation + "...";
            try
            {
                result = await change();
            }
            catch (OperationCanceledException)
            {
                result = T("Остановлено. Windows могла успеть выполнить действие, поэтому список прочитан заново.");
            }
            catch (Exception ex)
            {
                result = T($"Не удалось выполнить: {ex.Message}");
                FileLogger.Default.Error($"[SystemTasksViewModel] {operation}: {ex}");
            }
            finally
            {
                IsChanging = false;
            }
        }

        if (!IsThreatsTab) await RefreshCurrentTabAsync();
        StatusMessage = result;
    }

    private Task KillAsync(int pid, string name, DateTime? startTime, string path)
    {
        bool confirmed = Confirm.Ask(
            T("Завершить процесс?"),
            T($"Программа «{name}» закроется сразу. Всё, что в ней не сохранено, пропадёт."),
            T("Завершить"),
            [T($"Номер процесса: {pid}"), T($"Файл: {(path.Length > 0 ? path : T("неизвестен"))}")]);
        if (!confirmed) return Task.CompletedTask;

        return RunChangeAsync(T($"Завершение процесса «{name}»"), () => Task.Run(() =>
        {
            _processManager.TerminateProcess(pid, name, startTime, out string message);
            return message;
        }));
    }

    #region Processes Actions
    [RelayCommand]
    public async Task KillSelectedProcessAsync()
    {
        if (SelectedProcess is not { } process) return;
        await KillAsync(process.Pid, process.Name, process.StartTime, process.Path);
    }
    #endregion

    #region Services Actions
    [RelayCommand(IncludeCancelCommand = true)]
    public async Task StartSelectedServiceAsync(CancellationToken ct = default)
    {
        if (SelectedService is not { } service) return;
        if (!Confirm.Ask(T("Запустить службу?"), T($"Служба «{service.DisplayName}» начнёт работать."), T("Запустить"), isDanger: false)) return;

        await RunChangeAsync(T($"Запуск службы «{service.DisplayName}»"), async () => (await _servicesManager.StartServiceAsync(service.Name, ct)).Message);
    }

    [RelayCommand(IncludeCancelCommand = true)]
    public async Task StopSelectedServiceAsync(CancellationToken ct = default)
    {
        if (SelectedService is not { } service) return;
        if (service.IsProtected)
        {
            StatusMessage = T($"Служба «{service.DisplayName}» нужна для работы или защиты Windows, поэтому остановить её здесь нельзя.");
            return;
        }

        var dependents = await _servicesManager.GetRunningDependentsAsync(service.Name, Services.ToList());
        bool confirmed = Confirm.Ask(
            T("Остановить службу?"),
            dependents.Count == 0
                ? T($"Служба «{service.DisplayName}» перестанет работать до следующего запуска.")
                : T($"Служба «{service.DisplayName}» перестанет работать до следующего запуска. Сначала остановятся службы, которые от неё зависят:"),
            T("Остановить"),
            dependents.Count == 0 ? null : dependents.Select(d => $"{d.DisplayName} ({d.Name})").ToList());
        if (!confirmed) return;

        await RunChangeAsync(T($"Остановка службы «{service.DisplayName}»"), async () => (await _servicesManager.StopServiceAsync(service.Name, ct)).Message);
    }

    [RelayCommand]
    public async Task ChangeServiceStartTypeAsync()
    {
        if (SelectedService is not { } service) return;
        string startType = SelectedServiceStartType;
        if (startType == service.StartType)
        {
            StatusMessage = T($"У службы «{service.DisplayName}» уже выбран запуск «{startType}».");
            return;
        }

        bool disables = startType == T("Отключено");
        bool confirmed = Confirm.Ask(
            T("Изменить запуск службы?"),
            disables
                ? T($"Служба «{service.DisplayName}» больше не сможет запускаться, пока вы не вернёте прежний режим.")
                : T($"Изменится то, как Windows запускает службу «{service.DisplayName}»."),
            T("Изменить"),
            [T($"Сейчас: {service.StartType}"), T($"Будет: {startType}")],
            isDanger: disables);
        if (!confirmed) return;

        await RunChangeAsync(T($"Смена запуска службы «{service.DisplayName}»"), async () =>
        {
            var (success, message) = await _servicesManager.ChangeStartTypeAsync(service.Name, startType);
            // The previous value is what a person needs to undo the change.
            return success ? T($"{message} Раньше было: {service.StartType}.") : message;
        });
    }
    #endregion

    #region Startup Actions
    [RelayCommand]
    public async Task ToggleStartupItemAsync()
    {
        if (SelectedStartupItem is not { } item) return;
        bool enable = !item.IsEnabled;
        bool confirmed = Confirm.Ask(
            enable ? T("Включить автозапуск?") : T("Отключить автозапуск?"),
            enable
                ? T($"«{item.Name}» будет запускаться вместе с Windows.")
                : T($"«{item.Name}» перестанет запускаться вместе с Windows. Сама программа останется, включить автозапуск можно здесь же или в диспетчере задач."),
            enable ? T("Включить") : T("Отключить"),
            [item.Command],
            isDanger: false);
        if (!confirmed) return;

        await RunChangeAsync(T($"Автозапуск «{item.Name}»"), async () =>
            await _startupManager.SetStartupItemEnabledAsync(item, enable)
                ? T($"Автозапуск «{item.Name}» {(enable ? T("включён") : T("отключён"))}.")
                : T($"Не удалось изменить автозапуск «{item.Name}». Причина записана в журнал."));
    }

    [RelayCommand]
    public async Task DeleteStartupItemAsync()
    {
        if (SelectedStartupItem is not { } item) return;
        bool confirmed = Confirm.Ask(
            T("Удалить из автозагрузки?"),
            T($"Запись «{item.Name}» исчезнет из автозагрузки. Сама программа останется. Копия записи сохранится, её вернёт кнопка «Вернуть удалённое»."),
            T("Удалить"),
            [item.Command]);
        if (!confirmed) return;

        await RunChangeAsync(T($"Удаление «{item.Name}» из автозагрузки"), async () =>
            await _startupManager.DeleteStartupItemAsync(item)
                ? T($"«{item.Name}» удалено из автозагрузки. Вернуть можно кнопкой «Вернуть удалённое».")
                : T($"Не удалось удалить «{item.Name}». Причина записана в журнал."));
    }

    [RelayCommand]
    public async Task RestoreStartupItemAsync()
    {
        if (LastDeletedStartupName is not { } name) return;
        if (!Confirm.Ask(T("Вернуть в автозагрузку?"), T($"Последняя удалённая запись «{name}» вернётся на прежнее место."), T("Вернуть"), isDanger: false)) return;

        await RunChangeAsync(T($"Возврат «{name}» в автозагрузку"), async () =>
            await _startupManager.RestoreLastDeletedAsync()
                ? T($"«{name}» снова в автозагрузке.")
                : T($"Не удалось вернуть «{name}»: возможно, такая запись уже есть. Причина записана в журнал."));
    }
    #endregion

    #region Tasks Actions
    [RelayCommand]
    public async Task ToggleTaskAsync()
    {
        if (SelectedTask is not { } task) return;
        bool enable = !task.IsEnabled;
        bool confirmed = Confirm.Ask(
            enable ? T("Включить задачу?") : T("Отключить задачу?"),
            enable
                ? T($"Windows снова будет выполнять задачу «{task.TaskName}» по расписанию.")
                : T($"Windows перестанет выполнять задачу «{task.TaskName}». Включить её обратно можно здесь же."),
            enable ? T("Включить") : T("Отключить"),
            task.Action.Length > 0 ? [T($"Что делает: {task.Action}")] : null,
            isDanger: !enable && !task.IsTelemetryTask);
        if (!confirmed) return;

        await RunChangeAsync(T($"Изменение задачи «{task.TaskName}»"), async () =>
            await _taskManager.SetTaskEnabledAsync(task.TaskName, enable)
                ? T($"Задача «{task.TaskName}» {(enable ? T("включена") : T("отключена"))}.")
                : T($"Windows не дала изменить задачу «{task.TaskName}»: некоторые задачи системы защищены. Причина записана в журнал."));
    }
    #endregion

    #region Threats Actions
    [RelayCommand(IncludeCancelCommand = true)]
    public async Task ScanMemoryThreatsAsync(CancellationToken ct = default)
    {
        if (IsScanningMemory) return;
        IsScanningMemory = true;
        StatusMessage = T("Проверяю запущенные программы...");
        try
        {
            var report = await _memoryScanner.ScanAllAsync(ct);
            ActiveThreats.Clear();
            foreach (var t in report.Items) ActiveThreats.Add(t);
            HasThreats = ActiveThreats.Count > 0;
            HasScannedMemory = true;

            int dangerous = report.Items.Count(t => t.IsDangerous), suspicious = report.Items.Count(t => t.IsSuspicious);
            MemoryScanSummary = T($"Проверено в {DateTime.Now:HH:mm}, процессов: {report.ScannedCount}. Опасных: {dangerous}, подозрительных: {suspicious}.") +
                (report.SkippedCount > 0 ? T($" Ещё {report.SkippedCount} Windows не дала открыть, они не проверены.") : "");
            StatusMessage = MemoryScanSummary;
        }
        catch (OperationCanceledException)
        {
            StatusMessage = HasScannedMemory ? T("Проверка остановлена. Показан прошлый результат.") : T("Проверка остановлена, результата нет.");
        }
        catch (Exception ex)
        {
            StatusMessage = T($"Проверка не удалась: {ex.Message}");
            FileLogger.Default.Error($"[SystemTasksViewModel.ScanMemoryThreats] {ex}");
        }
        finally
        {
            IsScanningMemory = false;
        }
    }

    [RelayCommand]
    public async Task KillSelectedThreatProcessAsync()
    {
        if (SelectedThreat is not { } threat) return;
        await KillAsync(threat.TargetPid, threat.ProcessName, threat.ProcessStartTime, ProcessInspector.Read(threat.TargetPid).Path);

        // The result of the scan stays on the screen; only finished processes leave it.
        if (ProcessInspector.Read(threat.TargetPid).StartTime == threat.ProcessStartTime) return;
        foreach (var item in ActiveThreats.Where(t => t.TargetPid == threat.TargetPid).ToList()) ActiveThreats.Remove(item);
        HasThreats = ActiveThreats.Count > 0;
    }
    #endregion
}

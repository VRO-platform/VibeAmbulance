using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.AiAgents.Engine;
using VibeAmbulance.Features.Audit.Engine;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using VibeAmbulance.Features.SystemSecurity.Engine;
using VibeAmbulance.Features.SystemSecurity.Models;
using VibeAmbulance.Features.SystemTasks.Engine;

namespace VibeAmbulance.Features.SystemSecurity;

/// <summary>One step of a check: what the user reads while it runs, its tile and the work itself.</summary>
public sealed record CheckStep(string Title, SecurityDirection Direction, Func<CancellationToken, Task<IEnumerable<SystemSecurityIssue>>> Check);

/// <summary>A page that runs several checks, lists their findings and fixes those the user has ticked.</summary>
public abstract partial class IssueCheckViewModel : ObservableObject
{
    private static string AllCategories => T("Все разделы");
    private static string AnySeverity => T("Любая важность");

    private readonly SecurityVerificationService _verificationService = new();
    private readonly UnifiedRemediationEngine _remediationEngine = new();
    private readonly RemediationEngine _policies = new();

    public abstract string PageTitle { get; }
    public abstract string PageDescription { get; }
    public abstract string ScanButtonText { get; }

    /// <summary>One more action of the page next to the common ones.</summary>
    public abstract string ExtraActionText { get; }
    public abstract string ExtraActionHint { get; }
    public abstract IAsyncRelayCommand ExtraActionCommand { get; }

    /// <summary>Called when a check was not stopped, with all findings in place. The answer is added to the status text.</summary>
    protected virtual string OnScanFinished() => "";

    private CancellationTokenSource? _operation;
    private bool _isChangingSelection;

    public Action<SecurityVerificationReport, SystemSecurityIssue?>? OnOpenVerificationDialog { get; set; }
    public Action<string>? OnOpenSubToolWindow { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy), nameof(CanFixSelected), nameof(EmptyText))]
    private bool _isScanning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBusy), nameof(CanFixSelected))]
    private bool _isRemediating;

    [ObservableProperty]
    private string _statusMessage = T("Проверка ещё не запускалась");

    [ObservableProperty]
    private double _scanProgress;

    [ObservableProperty]
    private string _searchText = "";

    [ObservableProperty]
    private string _selectedCategoryFilter = AllCategories;

    [ObservableProperty]
    private string _selectedSeverityFilter = AnySeverity;

    [ObservableProperty]
    private int _totalIssuesCount;

    [ObservableProperty]
    private int _criticalCount;

    [ObservableProperty]
    private int _warningCount;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FixSelectedText), nameof(CanFixSelected))]
    private int _selectedCount;

    /// <summary>The last check finished and covered every area.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasResults), nameof(EmptyText))]
    private bool _hasScanned;

    /// <summary>The last check was stopped or could not cover every area.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasResults), nameof(EmptyText))]
    private bool _isIncomplete;

    public bool IsBusy => IsScanning || IsRemediating;
    public bool HasResults => HasScanned || IsIncomplete;
    public bool CanFixSelected => SelectedCount > 0 && !IsBusy;
    public string FixSelectedText => SelectedCount == 0 ? T("Исправить отмеченные") : T($"Исправить отмеченные ({SelectedCount})");

    /// <summary>Explains an empty list; null when there is something to show.</summary>
    public string? EmptyText
    {
        get
        {
            if (IsScanning || !FilteredIssues.IsEmpty) return null;
            if (AllIssues.Count > 0) return T("Под поиск и фильтры ничего не подходит.");
            if (HasScanned) return T("Замечаний нет.");
            return IsIncomplete
                ? T("Проверка прошла не полностью, замечаний в проверенной части нет.")
                : T($"Нажмите «{ScanButtonText}». Проверка только читает настройки и ничего не меняет.");
        }
    }

    /// <summary>Areas of the check in the order of the tiles; the steps run area by area.</summary>
    public IReadOnlyList<SecurityDirection> Directions { get; }
    protected IReadOnlyList<CheckStep> Steps { get; }
    public IReadOnlyList<string> CategoryFilters { get; }
    public IReadOnlyList<string> SeverityFilters { get; } = [AnySeverity, T("Критично"), T("Внимание"), T("Совет")];

    public ObservableCollection<SystemSecurityIssue> AllIssues { get; } = [];
    public ICollectionView FilteredIssues { get; }

    /// <summary>Called once by the constructor of the page; the fields of the derived class are ready by then.</summary>
    protected abstract IReadOnlyList<CheckStep> CreateSteps();

    protected IssueCheckViewModel()
    {
        Steps = CreateSteps();
        Directions = Steps.Select(s => s.Direction).Distinct().ToList();
        CategoryFilters = [AllCategories, .. Directions.SelectMany(d => d.Categories).Select(SystemSecurityIssue.NameOf)];
        FilteredIssues = CollectionViewSource.GetDefaultView(AllIssues);
        FilteredIssues.Filter = FilterIssuePredicate;
        // Critical first: a few important findings must not drown among dozens of leftovers in the registry
        foreach (var property in new[] { nameof(SystemSecurityIssue.Severity), nameof(SystemSecurityIssue.Category), nameof(SystemSecurityIssue.Title), nameof(SystemSecurityIssue.Target) })
            FilteredIssues.SortDescriptions.Add(new SortDescription(property, ListSortDirection.Ascending));
        AllIssues.CollectionChanged += OnIssuesChanged;
    }

    private void OnIssuesChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        foreach (SystemSecurityIssue issue in e.NewItems ?? Array.Empty<object>()) issue.PropertyChanged += OnIssueChanged;
        OnPropertyChanged(nameof(EmptyText));
    }

    private void OnIssueChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(SystemSecurityIssue.IsSelected) or nameof(SystemSecurityIssue.IsFixed) && !_isChangingSelection)
            RecalculateCounts();
    }

    partial void OnSearchTextChanged(string value) => RefreshFilter();
    partial void OnSelectedCategoryFilterChanged(string value) => RefreshFilter();
    partial void OnSelectedSeverityFilterChanged(string value) => RefreshFilter();

    private void RefreshFilter()
    {
        FilteredIssues.Refresh();
        OnPropertyChanged(nameof(EmptyText));
    }

    [RelayCommand]
    public void FilterCategory(string? category) => SelectedCategoryFilter = category is null || category == T("Все") ? AllCategories : category;

    [RelayCommand]
    public void FilterSeverity(string? severity) => SelectedSeverityFilter = severity is null || severity == T("Все") ? AnySeverity : severity;

    private bool FilterIssuePredicate(object obj)
    {
        if (obj is not SystemSecurityIssue issue) return false;
        if (SelectedCategoryFilter != AllCategories && issue.CategoryDisplayName != SelectedCategoryFilter) return false;
        if (SelectedSeverityFilter != AnySeverity && issue.SeverityDisplayName != SelectedSeverityFilter) return false;

        string query = SearchText.Trim();
        return query.Length == 0 || new[] { issue.Title, issue.Target, issue.Details, issue.ActionableAdvice, issue.CategoryDisplayName }
            .Any(text => text.Contains(query, StringComparison.CurrentCultureIgnoreCase));
    }

    [RelayCommand]
    public void SelectVisible() => SetSelection(FilteredIssues.Cast<SystemSecurityIssue>().Where(i => i is { CanFix: true, IsFixed: false }), true);

    [RelayCommand]
    public void ClearSelection() => SetSelection(AllIssues, false);

    private void SetSelection(IEnumerable<SystemSecurityIssue> issues, bool isSelected)
    {
        _isChangingSelection = true;
        foreach (var issue in issues.ToList()) issue.IsSelected = isSelected;
        _isChangingSelection = false;
        RecalculateCounts();
    }

    [RelayCommand]
    public void Stop()
    {
        if (_operation is null) return;
        StatusMessage = T("Останавливаю…");
        _operation.Cancel();
    }

    [RelayCommand]
    public async Task ScanAllAsync()
    {
        if (IsBusy) return;

        using var operation = _operation = new CancellationTokenSource();
        HasScanned = IsIncomplete = false;
        IsScanning = true;
        AllIssues.Clear();
        foreach (var direction in Directions) (direction.Count, direction.HasFailed) = (null, false);
        RecalculateCounts();

        var failed = new List<string>();
        bool stopped = false;
        try
        {
            for (int i = 0; i < Steps.Count; i++)
            {
                var (title, direction, check) = Steps[i];
                StatusMessage = T($"Шаг {i + 1} из {Steps.Count}: {title}…");
                ScanProgress = 100.0 * i / Steps.Count;
                try
                {
                    foreach (var issue in await check(operation.Token)) AllIssues.Add(issue);
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !operation.IsCancellationRequested)
                {
                    // One broken check must not hide the results of the others
                    FileLogger.Default.Error(T($"[{GetType().Name}] Проверка «{title}» не выполнена: {ex}"));
                    direction.HasFailed = true;
                    failed.Add(title);
                }
                bool isAreaDone = i + 1 == Steps.Count || Steps[i + 1].Direction != direction;
                if (isAreaDone && !direction.HasFailed) direction.Count = 0;
                RecalculateCounts();
            }
        }
        catch (OperationCanceledException)
        {
            stopped = true;
        }
        finally
        {
            _operation = null;
            IsScanning = false;
            IsIncomplete = stopped || failed.Count > 0;
            HasScanned = !IsIncomplete;
            RecalculateCounts();
        }
        string addition = stopped ? "" : OnScanFinished();

        StatusMessage = stopped ? T($"Проверка остановлена. Найдено до остановки: {AllIssues.Count}")
            : failed.Count > 0 ? T($"Не удалось проверить: {string.Join("; ", failed)}. Замечаний в остальном: {AllIssues.Count}")
            : AllIssues.Count == 0 ? T("Проверка закончена, замечаний нет")
            : T($"Проверка закончена. Замечаний: {AllIssues.Count}{addition}");
    }

    [RelayCommand]
    public async Task RemediateIssueAsync(SystemSecurityIssue? issue)
    {
        if (issue is null or { IsFixed: true } or { CanFix: false }) return;
        await FixAsync([issue], new ConfirmRequest($"{issue.FixActionName}?", $"{issue.Title}\n\n{issue.ActionableAdvice}", issue.FixActionName, DescribeFix(issue)));
    }

    [RelayCommand]
    public async Task RemediateSelectedAsync()
    {
        var issues = AllIssues.Where(IsReadyToFix).ToList();
        if (issues.Count == 0) return;
        await FixAsync(issues, new ConfirmRequest(T("Исправить отмеченное?"),
            T($"Будет выполнено действий: {issues.Count}. Проверьте список. Удалённые приложения и изменённые настройки придётся возвращать вручную."),
            T($"Исправить ({issues.Count})"),
            issues.Select(i => $"{i.CategoryDisplayName}: {i.FixActionName} — {i.Title} ({i.Target})").ToList()));
    }

    /// <summary>What exactly will change, as far as the module can tell in advance.</summary>
    private IReadOnlyList<string> DescribeFix(SystemSecurityIssue issue) => issue.RawItem switch
    {
        AuditFinding finding when _policies.DescribeChanges(finding) is { Count: > 0 } changes => changes,
        WindowsUpdateDiagnosticIssue => WindowsUpdateRepairService.PlannedSteps,
        AgentFix agentFix => agentFix.Changes,
        HostsAuditResult hosts => hosts.Entries.Where(e => e.IsSuspicious).Select(e => e.DisplayText).ToList(),
        _ => [issue.Target]
    };

    private static bool IsReadyToFix(SystemSecurityIssue issue) => issue is { CanFix: true, IsFixed: false, IsSelected: true };

    private async Task FixAsync(IReadOnlyList<SystemSecurityIssue> issues, ConfirmRequest request)
    {
        if (IsBusy || !Confirm.Ask(request)) return;
        await RunChangeAsync(T("исправление замечаний"), async (progress, ct) =>
        {
            await _remediationEngine.RemediateAllAsync(issues, progress, ct);
            int done = issues.Count(i => i.IsFixed);
            return issues.Count == 1 ? issues[0].FixStatusMessage
                : done == issues.Count ? T($"Исправлено: {done}")
                : T($"Исправлено: {done}, не получилось: {issues.Count - done}. Причины указаны под замечаниями.");
        });
    }

    /// <summary>Runs one change at a time with a working «Остановить»; the result text becomes the status.</summary>
    protected async Task RunChangeAsync(string name, Func<IProgress<string>, CancellationToken, Task<string>> change)
    {
        using var scope = OperationTracker.TryBegin(name);
        if (scope is null)
        {
            StatusMessage = OperationTracker.BusyMessage;
            return;
        }

        using var operation = _operation = new CancellationTokenSource();
        IsRemediating = true;
        string result;
        try
        {
            result = await change(new Progress<string>(text => { if (IsRemediating) StatusMessage = text; }), operation.Token);
        }
        catch (OperationCanceledException)
        {
            result = T("Остановлено. Уже сделанные исправления сохранились.");
        }
        catch (Exception ex)
        {
            FileLogger.Default.Error($"[{GetType().Name}] {name}: {ex}");
            result = T($"Не удалось закончить: {ex.Message}");
        }
        finally
        {
            _operation = null;
            IsRemediating = false;
            RecalculateCounts();
        }
        StatusMessage = result;
    }

    [RelayCommand]
    public async Task VerifySecurityAsync(SystemSecurityIssue? issue)
    {
        if (issue is null) return;
        var item = issue.VerifyItem ?? issue.RawItem;
        var report = item is PortInfo port
            ? await Task.Run(() => _verificationService.VerifyNetworkPort(port.LocalPort, port.Protocol, port.ProcessName, port.LocalAddress, port.ProcessPath))
            : await _verificationService.VerifyFileOrTargetAsync(item switch
            {
                StartupInfoItem startup => startup.ExePath,
                ScheduledTaskInfoItem task => task.Action,
                _ => issue.Target,
            });
        OnOpenVerificationDialog?.Invoke(report, issue);
    }

    /// <summary>A tile opens its tool, or shows only its own findings when there is no separate tool.</summary>
    [RelayCommand]
    public void OpenDirection(SecurityDirection direction)
    {
        if (direction.Tool is { } tool) OnOpenSubToolWindow?.Invoke(tool);
        else
        {
            string name = SystemSecurityIssue.NameOf(direction.Categories[0]);
            SelectedCategoryFilter = SelectedCategoryFilter == name ? AllCategories : name;
        }
    }

    /// <summary>A finding about the firewall when it is off for some networks.</summary>
    protected static SystemSecurityIssue? CheckFirewall(NetworkScanner scanner, SystemSecurityCategory category)
    {
        var profiles = scanner.CheckFirewallState();
        var disabled = profiles.Where(p => p.Enabled == false).Select(p => p.ProfileName).ToList();
        return disabled.Count == 0 ? null : new SystemSecurityIssue
        {
            Category = category,
            Severity = SecuritySeverity.Critical,
            Title = T("Брандмауэр Windows выключен"),
            Target = string.Join(", ", disabled),
            Details = T("Для этих видов сетей Windows пропускает любые входящие подключения."),
            ActionableAdvice = T("Включите брандмауэр, если его не заменяет другой защитный пакет."),
            CanFix = true,
            FixActionName = T("Включить брандмауэр"),
            RawItem = profiles,
        };
    }

    protected static SystemSecurityIssue FromAudit(AuditFinding finding, SystemSecurityCategory category) => new()
    {
        Category = category,
        Severity = finding.Status == AuditStatus.Problem ? SecuritySeverity.Critical : SecuritySeverity.Warning,
        Title = finding.Name,
        Target = $"{finding.Section}: {finding.Value}",
        Details = finding.Explanation,
        ActionableAdvice = finding.Recommendation ?? T("Подробности в окне «Аудит системы»."),
        // A restart is not a fix; the audit window offers it separately
        CanFix = finding.IsRemediable && finding.FixId != AuditFixes.Reboot,
        FixActionName = finding.RemediationTitle,
        RawItem = finding,
    };

    private void RecalculateCounts()
    {
        var open = AllIssues.Where(i => !i.IsFixed).ToList();
        TotalIssuesCount = open.Count;
        CriticalCount = open.Count(i => i.Severity == SecuritySeverity.Critical);
        WarningCount = open.Count(i => i.Severity == SecuritySeverity.Warning);
        SelectedCount = open.Count(IsReadyToFix);
        foreach (var direction in Directions.Where(d => d.Count is not null))
            direction.Count = open.Count(i => direction.Categories.Contains(i.Category));
    }
}

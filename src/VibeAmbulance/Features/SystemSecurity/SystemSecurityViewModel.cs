using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Audit.Engine;
using VibeAmbulance.Features.Components.Engine;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using VibeAmbulance.Features.RegistryCleaner.Engine;
using VibeAmbulance.Features.SystemSecurity.Models;
using VibeAmbulance.Features.SystemTasks.Engine;
using VibeAmbulance.Features.SystemTasks.Models;

namespace VibeAmbulance.Features.SystemSecurity;

/// <summary>Runs the checks of all modules together.</summary>
public partial class SystemSecurityViewModel : IssueCheckViewModel
{
    public override string PageTitle => T("Система и защита");
    public override string PageDescription => T("Проверяет всё сразу: реестр, сеть, задачи, службы, настройки Windows и компоненты. Меняет только то, что вы отметите.");
    public override string ScanButtonText => T("Проверить систему");
    public override string ExtraActionText => T("Починить обновления Windows");
    public override string ExtraActionHint => T("Для случая, когда обновления Windows не устанавливаются или откатываются");
    public override IAsyncRelayCommand ExtraActionCommand => RepairWindowsUpdateCommand;

    private readonly RegistryScanner _registryScanner = new();
    private readonly NetworkScanner _networkScanner = new();
    private readonly KernelSecurityScanner _kernelScanner = new();
    private readonly TaskSchedulerManager _taskManager = new();
    private readonly ServicesManager _servicesManager = new();
    private readonly StartupManager _startupManager = new();
    private readonly ProcessManager _processManager = new();
    private readonly AuditRunner _auditRunner = new();
    private readonly ComponentsManager _componentsManager = new();
    private readonly IWindowsUpdateRepairService _windowsUpdateRepair = new WindowsUpdateRepairService();

    private readonly SecurityDirection _registry = new(T("Реестр"), "\uE74C", "Registry", SystemSecurityCategory.Registry);
    private readonly SecurityDirection _network = new(T("Сеть"), "\uE839", "Network", SystemSecurityCategory.Network);
    private readonly SecurityDirection _tasks = new(T("Задачи"), "\uE823", "Tasks", SystemSecurityCategory.TasksAndProcesses, SystemSecurityCategory.ServicesAndStartup);
    private readonly SecurityDirection _audit = new(T("Аудит"), "\uE9D9", "Audit", SystemSecurityCategory.AuditAndPolicies);
    private readonly SecurityDirection _components = new(T("Компоненты"), "\uE7B8", "Components", SystemSecurityCategory.Components);

    protected override IReadOnlyList<CheckStep> CreateSteps() =>
    [
        new(T("реестр"), _registry, CheckRegistryAsync),
        new(T("сеть, брандмауэр и файл hosts"), _network, CheckNetworkAsync),
        new(T("антивирус и защита загрузки"), _network, CheckKernelAsync),
        new(T("задачи планировщика и автозагрузка"), _tasks, CheckTasksAndStartupAsync),
        new(T("службы и запущенные программы"), _tasks, CheckServicesAndProcessesAsync),
        new(T("настройки Windows"), _audit, CheckPoliciesAsync),
        new(T("обновления Windows"), _audit, CheckWindowsUpdateAsync),
        new(T("компоненты и приложения"), _components, CheckComponentsAsync),
    ];

    private async Task<IEnumerable<SystemSecurityIssue>> CheckRegistryAsync(CancellationToken ct)
        => (await _registryScanner.ScanAllAsync(ct: ct))
            // The startup check reports the same entries, and it can switch them off without deleting
            .Where(r => r.Category != RegistryIssueCategory.ObsoleteStartup)
            .Select(r => new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.Registry,
                Severity = SecuritySeverity.Recommendation,
                Title = r.CategoryName,
                Target = r.DisplayTarget,
                Details = r.Details,
                ActionableAdvice = T("Запись осталась от удалённой программы. Она не мешает работе, её можно убрать. Перед удалением создаётся резервная копия."),
                CanFix = true,
                FixActionName = T("Удалить запись"),
                RawItem = r,
            });

    private async Task<IEnumerable<SystemSecurityIssue>> CheckNetworkAsync(CancellationToken ct)
    {
        var issues = new List<SystemSecurityIssue>();
        if (await Task.Run(() => CheckFirewall(_networkScanner, SystemSecurityCategory.Network), ct) is { } firewall) issues.Add(firewall);

        var hosts = await Task.Run(_networkScanner.AuditHostsFile, ct);
        if (hosts.SuspiciousCount > 0)
        {
            var suspicious = hosts.Entries.Where(e => e.IsSuspicious).ToList();
            issues.Add(new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.Network,
                Severity = SecuritySeverity.Critical,
                Title = T($"Файл hosts подменяет адреса сайтов ({suspicious.Count})"),
                Target = hosts.FilePath,
                Details = string.Join("; ", suspicious.Take(5).Select(e => $"{e.HostName} → {e.IpAddress}")) + (suspicious.Count > 5 ? T(" и другие") : ""),
                ActionableAdvice = T("Если вы не добавляли эти записи сами, удалите их. Остальные строки файла сохранятся, перед изменением создаётся копия."),
                CanFix = true,
                FixActionName = T("Удалить эти записи"),
                RawItem = hosts,
            });
        }

        var ports = await _networkScanner.GetActivePortsAsync(ct);
        // One finding per program, however many connections it has
        foreach (var program in ports.Where(p => p.IsSuspicious).GroupBy(p => (p.ProcessId, p.SuspiciousReason)))
        {
            var port = program.First();
            int others = program.Count() - 1;
            issues.Add(new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.Network,
                Severity = port.SuspiciousReason?.StartsWith(T("КРИТИЧЕСКАЯ"), StringComparison.Ordinal) == true ? SecuritySeverity.Critical : SecuritySeverity.Warning,
                Title = T($"Подозрительное подключение: {port.ProcessName}"),
                Target = $"{port.Protocol} {port.DisplayEndpoint}{(others > 0 ? T($" и ещё подключений: {others}") : "")}, {port.ProcessPath ?? port.ProcessName}",
                Details = port.SuspiciousReason ?? "",
                ActionableAdvice = port.CanTerminate
                    ? T("Проверьте файл антивирусом. Программу можно завершить сейчас, но она может запуститься снова. Закрыть порт можно в окне «Сеть и порты».")
                    : T("Это служба Windows, завершать её нельзя. Закрыть порт можно в окне «Сеть и порты»."),
                CanVerify = true,
                CanFix = port.CanTerminate,
                FixActionName = T("Завершить программу"),
                RawItem = port,
            });
        }
        return issues;
    }

    private async Task<IEnumerable<SystemSecurityIssue>> CheckKernelAsync(CancellationToken ct)
    {
        var state = await _kernelScanner.ScanAsync(ct);
        var issues = new List<SystemSecurityIssue>();
        void Add(bool? isOn, SecuritySeverity severity, string title, string status, string detail, string advice)
        {
            if (isOn != false) return;
            issues.Add(new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.Network,
                Severity = severity,
                Title = title,
                Target = T($"Состояние: {status}"),
                Details = detail,
                ActionableAdvice = advice,
            });
        }

        Add(state.DefenderRealtimeEnabled, SecuritySeverity.Critical, T("Антивирус не защищает компьютер"), state.DefenderRealtimeStatus, state.DefenderRealtimeDetail,
            T("Включите защиту в реальном времени: «Безопасность Windows» → «Защита от вирусов и угроз»."));
        Add(state.DepEnabled, SecuritySeverity.Warning, T("Выключена защита от запуска данных (DEP)"), state.DepStatus, state.DepDetail,
            T("Верните стандартную настройку в параметрах быстродействия Windows, вкладка «Предотвращение выполнения данных»."));
        Add(state.SecureBootEnabled, SecuritySeverity.Recommendation, T("Выключена безопасная загрузка"), state.SecureBootStatus, state.SecureBootDetail,
            T("Включать стоит, только если вы уверенно работаете с настройками UEFI: неверная настройка мешает загрузке."));
        return issues;
    }

    private async Task<IEnumerable<SystemSecurityIssue>> CheckTasksAndStartupAsync(CancellationToken ct)
    {
        var issues = (await _taskManager.GetScheduledTasksAsync(ct)).Where(t => t is { IsTelemetryTask: true, IsEnabled: true }).Select(t => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.TasksAndProcesses,
            Severity = SecuritySeverity.Recommendation,
            Title = T("Задача отправляет диагностические данные"),
            Target = t.TaskName,
            Details = T($"Запускает: {t.Action}"),
            ActionableAdvice = T("Это обычная часть Windows. Отключите, если не хотите отправлять диагностику. Включить обратно можно в окне «Задачи и службы»."),
            CanVerify = true,
            CanFix = true,
            FixActionName = T("Отключить задачу"),
            RawItem = t,
        }).ToList();

        foreach (var item in (await _startupManager.GetStartupItemsAsync(ct)).Where(s => s.IsEnabled))
        {
            bool isInTemp = item.ExePath.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase);
            if (item.Exists && !isInTemp) continue;
            issues.Add(new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.ServicesAndStartup,
                Severity = item.Exists ? SecuritySeverity.Critical : SecuritySeverity.Recommendation,
                Title = item.Exists ? T($"Автозапуск из временной папки: {item.Name}") : T($"Автозапуск удалённой программы: {item.Name}"),
                Target = item.Command,
                Details = item.Exists
                    ? T("Программа запускается вместе с Windows из временной папки. Обычные программы так не делают.")
                    : T("Запись запускает файл, которого нет на диске."),
                ActionableAdvice = item.Exists
                    ? T("Отключите автозапуск и проверьте файл антивирусом.")
                    : T("Запись можно отключить, ничего не изменится."),
                CanVerify = item.Exists,
                CanFix = true,
                FixActionName = T("Отключить автозапуск"),
                RawItem = item,
            });
        }
        return issues;
    }

    private async Task<IEnumerable<SystemSecurityIssue>> CheckServicesAndProcessesAsync(CancellationToken ct)
    {
        var services = (await _servicesManager.GetServicesAsync(ct)).Where(s => s.HasSecurityIssue).Select(s => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.ServicesAndStartup,
            Severity = s.IsServiceDangerous ? SecuritySeverity.Critical : SecuritySeverity.Warning,
            Title = T($"Служба: {s.DisplayName}"),
            Target = s.BinaryPath,
            Details = s.SecurityTooltip,
            ActionableAdvice = string.IsNullOrEmpty(s.Threat?.RemediationSuggestion) ? T("Проверьте файл службы антивирусом.") : s.Threat.RemediationSuggestion,
            CanVerify = true,
            // A path without quotes is a mistake of the vendor; switching the service off would only break the program
            CanFix = s is { IsServiceDangerous: true, IsProtected: false },
            FixActionName = T("Отключить службу"),
            RawItem = s,
        });

        var processes = (await _processManager.GetProcessesAsync(ct)).Where(p => p.ThreatLevel is ThreatLevel.Suspicious or ThreatLevel.Dangerous).Select(p => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.TasksAndProcesses,
            Severity = p.IsDangerous ? SecuritySeverity.Critical : SecuritySeverity.Warning,
            Title = T($"Подозрительная программа: {p.Name}"),
            Target = string.IsNullOrEmpty(p.Path) ? $"PID {p.Pid}" : p.Path,
            Details = p.SecurityTooltip,
            ActionableAdvice = T("Если программа вам незнакома, проверьте её файл антивирусом. Завершение закроет её до следующего запуска."),
            CanVerify = !string.IsNullOrEmpty(p.Path),
            CanFix = !CriticalProcesses.IsReservedPid(p.Pid) && !CriticalProcesses.Contains(p.Name),
            FixActionName = T("Завершить программу"),
            RawItem = p,
        });
        return services.Concat(processes).ToList();
    }

    private async Task<IEnumerable<SystemSecurityIssue>> CheckPoliciesAsync(CancellationToken ct)
        => (await _auditRunner.RunAllAsync(new Progress<string>(), includeSlow: false, ct))
            .Where(f => f.Status is AuditStatus.Problem or AuditStatus.Warning)
            .Select(f => FromAudit(f, SystemSecurityCategory.AuditAndPolicies));

    private async Task<IEnumerable<SystemSecurityIssue>> CheckWindowsUpdateAsync(CancellationToken ct)
        // Waiting for a restart is a normal state, the repair cannot and must not end it
        => (await _windowsUpdateRepair.DiagnoseAsync(ct: ct)).Issues.Where(i => i.IsCritical).Select(i => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.AuditAndPolicies,
            Severity = SecuritySeverity.Warning,
            Title = i.Title,
            Target = T("Обновления Windows"),
            Details = i.Description,
            ActionableAdvice = T("Можно починить обновления: программа включит нужные службы, сбросит кэш загрузок и проверит системные файлы. Это занимает 10–30 минут."),
            CanFix = true,
            FixActionName = T("Починить обновления"),
            RawItem = i,
        });

    private async Task<IEnumerable<SystemSecurityIssue>> CheckComponentsAsync(CancellationToken ct)
    {
        var issues = (await _componentsManager.GetBloatwareAppsAsync(ct)).Where(a => a.IsInstalled).Select(a => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.Components,
            Severity = SecuritySeverity.Recommendation,
            Title = T($"Предустановленное приложение: {a.DisplayName}"),
            Target = a.PackageName,
            Details = a.Description,
            ActionableAdvice = T("Если вы им не пользуетесь, его можно удалить. Вернуть приложение можно из Microsoft Store."),
            CanFix = true,
            FixActionName = T("Удалить приложение"),
            RawItem = a,
        }).ToList();

        issues.AddRange((await _componentsManager.GetOptionalFeaturesAsync(ct: ct)).Where(f => f.IsEnabled && (f.IsDangerous || f.IsDeprecated)).Select(f => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.Components,
            Severity = f.IsDangerous ? SecuritySeverity.Critical : SecuritySeverity.Recommendation,
            Title = T($"{(f.IsDangerous ? T("Небезопасный") : T("Устаревший"))} компонент включён: {f.DisplayName}"),
            Target = f.FeatureName,
            Details = f.Description,
            ActionableAdvice = T("Отключите, если вы не пользуетесь старыми программами или устройствами, которым он нужен."),
            CanFix = true,
            FixActionName = T("Отключить компонент"),
            RawItem = f,
        }));

        var runtimes = await Task.Run(_componentsManager.GetInstalledVcRuntimes, ct);
        issues.AddRange(runtimes.Where(r => r is { IsInstalled: false, CanDownload: true }).Select(r => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.Components,
            Severity = SecuritySeverity.Recommendation,
            Title = T($"Не установлены библиотеки {r.Name} ({r.Architecture})"),
            Target = $"{r.Name} {r.Architecture}",
            Details = T("Их требуют некоторые программы и игры."),
            ActionableAdvice = T("Ставьте, только если программа сообщает, что не хватает файлов MSVCP или VCRUNTIME."),
            CanFix = true,
            FixActionName = T("Скачать и установить"),
            RawItem = r,
        }));
        return issues;
    }

    /// <summary>Repairs Windows Update after showing what was found.</summary>
    [RelayCommand]
    public async Task RepairWindowsUpdateAsync()
    {
        if (IsBusy) return;
        await RunChangeAsync(T("восстановление обновлений Windows"), async (progress, ct) =>
        {
            var diagnosis = await _windowsUpdateRepair.DiagnoseAsync(progress, ct);
            var request = new ConfirmRequest(T("Починить обновления Windows?"),
                diagnosis.HasRollbackLoopRisk
                    ? T("Найдены причины, из-за которых обновления могут не устанавливаться.")
                    : T("Явных неполадок не найдено. Продолжайте, только если обновления действительно не устанавливаются."),
                T("Починить"),
                [.. diagnosis.Issues.Select(i => T($"Найдено: {i.Title}. {i.Description}")), .. WindowsUpdateRepairService.PlannedSteps]);
            if (!Confirm.Ask(request)) return T("Обновления Windows не изменялись");

            var result = await _windowsUpdateRepair.RepairRollbackLoopAsync(progress, ct);
            if (result.Success)
                foreach (var issue in AllIssues.Where(i => i.RawItem is WindowsUpdateDiagnosticIssue))
                    (issue.IsFixed, issue.FixStatusMessage) = (true, result.Message);
            return result.Message;
        });
    }
}

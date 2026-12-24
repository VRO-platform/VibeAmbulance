using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.AiAgents.Engine;
using VibeAmbulance.Features.Audit.Engine;
using VibeAmbulance.Features.Cleanup.Engine;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using VibeAmbulance.Features.SystemSecurity;
using VibeAmbulance.Features.SystemSecurity.Models;
using VibeAmbulance.Features.SystemTasks.Engine;

namespace VibeAmbulance.Features.AiAgents;

/// <summary>Looks for what AI agents and development work leave behind: open doors, weaker protection, keys, forgotten programs.</summary>
public partial class AiAgentsViewModel(string? historyFile = null) : IssueCheckViewModel
{
    private readonly string _historyFile = historyFile ?? Path.Combine(AppPaths.DataDirectory, "agents-check.json");
    private readonly NetworkScanner _networkScanner = new();
    private readonly AuditRunner _audit = new([new GroupPolicyAuditCheck()]);
    private readonly TaskSchedulerManager _taskManager = new();
    private readonly StartupManager _startupManager = new();

    private readonly SecurityDirection _access = new(T("Доступ"), "\uE839", null, SystemSecurityCategory.AgentAccess);
    private readonly SecurityDirection _protection = new(T("Защита"), "\uE83D", null, SystemSecurityCategory.AgentProtection);
    private readonly SecurityDirection _rights = new(T("Права"), "\uE99A", null, SystemSecurityCategory.AgentRights);
    private readonly SecurityDirection _secrets = new(T("Ключи"), "\uE8D7", null, SystemSecurityCategory.AgentSecrets);
    private readonly SecurityDirection _leftovers = new(T("Забытое"), "\uE823", null, SystemSecurityCategory.AgentLeftovers);

    /// <summary>Read once per check: several steps look at the same ports from different sides. Null when they could not be read.</summary>
    private IReadOnlyList<PortInfo>? _ports;

    public override string PageTitle => T("После ИИ-агентов");
    public override string PageDescription => T("Находит, что могло остаться после работы ИИ-помощников: открытые порты, ослабленная защита, лишние права, ключи на виду и забытые программы. Кто это сделал, программа не знает: решаете вы.");
    public override string ScanButtonText => T("Проверить после работы");
    public override string ExtraActionText => T("Убрать мусор агентов");
    public override string ExtraActionHint => T("Открыть очистку, где уже отмечены кэши разработки, ИИ-помощников и временные файлы");
    public override IAsyncRelayCommand ExtraActionCommand => CleanJunkCommand;

    public Func<Task>? OnCleanJunk { get; set; }

    [RelayCommand]
    private Task CleanJunkAsync() => OnCleanJunk?.Invoke() ?? Task.CompletedTask;

    protected override IReadOnlyList<CheckStep> CreateSteps() =>
    [
        new(T("открытые порты и туннели"), _access, CheckAccessAsync),
        new(T("правила брандмауэра и пересылка портов"), _access, CheckFirewallRulesAsync),
        new(T("защита Windows и сертификаты"), _protection, CheckProtectionAsync),
        new(T("исключения антивируса"), _protection, ct => RunAsync(ProtectionCheck.CheckExclusions, ct)),
        new(T("права агентов"), _rights, ct => RunAsync(AgentRightsCheck.Run, ct)),
        new(T("ключи и пароли"), _secrets, CheckSecretsAsync),
        new(T("запущенные программы, задачи и автозагрузка"), _leftovers, CheckLeftoversAsync),
    ];

    private static Task<IEnumerable<SystemSecurityIssue>> RunAsync(Func<IEnumerable<SystemSecurityIssue>> check, CancellationToken ct) =>
        Task.Run<IEnumerable<SystemSecurityIssue>>(() => check().ToList(), ct);

    private async Task<IEnumerable<SystemSecurityIssue>> CheckAccessAsync(CancellationToken ct)
    {
        _ports = null;
        var ports = _ports = await _networkScanner.GetActivePortsAsync(ct);
        return await RunAsync(() => OpenAccessCheck.CheckPorts(ports).Concat(OpenAccessCheck.CheckTunnels()), ct);
    }

    private Task<IEnumerable<SystemSecurityIssue>> CheckFirewallRulesAsync(CancellationToken ct) => RunAsync(() =>
        OpenAccessCheck.CheckFirewallRules(WindowsFirewall.ReadRules() ?? throw new IOException(T("Правила брандмауэра не читаются")), _ports ?? [])
            .Concat(OpenAccessCheck.CheckPortProxies()), ct);

    private async Task<IEnumerable<SystemSecurityIssue>> CheckProtectionAsync(CancellationToken ct)
    {
        // The rest of the audit is about convenience and updates; only these settings are holes
        var weakened = (await _audit.RunAllAsync(null, includeSlow: false, ct))
            .Where(f => f.Status is AuditStatus.Problem or AuditStatus.Warning
                && (f.FixId is AuditFixes.Uac or AuditFixes.Defender or AuditFixes.PowerShell or AuditFixes.SmartScreen or AuditFixes.RdpNla
                    || f.Name == GroupPolicyAuditCheck.AntivirusName))
            .Select(f => FromAudit(f, SystemSecurityCategory.AgentProtection));
        var others = await RunAsync(() => ProtectionCheck.CheckCertificates()
            .Concat(CheckFirewall(_networkScanner, SystemSecurityCategory.AgentProtection) is { } firewall ? [firewall] : []), ct);
        return weakened.Concat(others);
    }

    private static Task<IEnumerable<SystemSecurityIssue>> CheckSecretsAsync(CancellationToken ct)
    {
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        return RunAsync(() => SecretsCheck.CheckHistories(profile, roaming)
            .Concat(SecretsCheck.CheckEnvironment(EnvironmentVariableTarget.User, EnvironmentVariableTarget.Machine))
            .Concat(SecretsCheck.CheckGitCredentials(profile))
            .Concat(SecretsCheck.CheckProjects(ProjectBuildArtifactsCategory.FindProjectRoots(), profile, ct)), ct);
    }

    private async Task<IEnumerable<SystemSecurityIssue>> CheckLeftoversAsync(CancellationToken ct)
    {
        // "Nothing is running" would be a lie when the ports are unknown
        var ports = _ports ?? throw new IOException(T("Список открытых портов не прочитан"));
        var tasks = await _taskManager.GetScheduledTasksAsync(ct);
        var startup = await _startupManager.GetStartupItemsAsync(ct);
        return await RunAsync(() => LeftoversCheck.CheckServers(ports)
            .Concat(LeftoversCheck.CheckTasks(tasks)).Concat(LeftoversCheck.CheckStartup(startup)), ct);
    }

    #region What is new since the previous check

    /// <param name="Findings">Hashes, so that the file tells nothing about the computer.</param>
    /// <param name="Language">The hashes include titles: in another language every finding would look new.</param>
    private sealed record PreviousCheck(DateTime Time, HashSet<string> Findings, string? Language);

    private static string KeyOf(SystemSecurityIssue issue) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{issue.Category}|{issue.Title}|{issue.Target}")));

    protected override string OnScanFinished()
    {
        var previous = ReadPrevious();
        var current = AllIssues.Select(KeyOf).ToHashSet();
        if (previous is not null)
            foreach (var issue in AllIssues) issue.IsNew = !previous.Findings.Contains(KeyOf(issue));

        // An area that could not be checked must not make its old findings look new next time
        if (IsIncomplete && previous is not null) current.UnionWith(previous.Findings);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_historyFile)!);
            File.WriteAllText(_historyFile, JsonSerializer.Serialize(new PreviousCheck(DateTime.Now, current, Loc.Language)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            FileLogger.Default.Warning(T($"[AiAgents] Итог проверки не сохранён: {ex.Message}"));
        }

        return previous is null ? "" : T($". Новых с прошлой проверки ({previous.Time:d MMMM, HH:mm}): {AllIssues.Count(i => i.IsNew)}");
    }

    private PreviousCheck? ReadPrevious()
    {
        try
        {
            return File.Exists(_historyFile)
                && JsonSerializer.Deserialize<PreviousCheck>(File.ReadAllText(_historyFile)) is { Findings: not null } previous
                && previous.Language == Loc.Language ? previous : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    #endregion
}

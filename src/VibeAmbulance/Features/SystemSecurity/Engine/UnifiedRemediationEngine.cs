using System.IO;
using VibeAmbulance.Core;
using VibeAmbulance.Features.AiAgents.Engine;
using VibeAmbulance.Features.Audit.Engine;
using VibeAmbulance.Features.Components.Engine;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using VibeAmbulance.Features.RegistryCleaner.Engine;
using VibeAmbulance.Features.SystemSecurity.Models;
using VibeAmbulance.Features.SystemTasks.Engine;

namespace VibeAmbulance.Features.SystemSecurity.Engine;

/// <summary>
/// Fixes the findings of the full check. It decides only which module fixes what: every change is made by the
/// engine of that module, with its own protection, backup and verification of the result.
/// </summary>
public sealed class UnifiedRemediationEngine
{
    private readonly RegistryFixer _registryFixer;
    private readonly IWindowsUpdateRepairService _windowsUpdateRepair;
    private readonly RemediationEngine _policies = new();
    private readonly TaskSchedulerManager _tasks = new();
    private readonly ServicesManager _services = new();
    private readonly StartupManager _startup = new();
    private readonly ProcessManager _processes = new();
    private readonly NetworkScanner _network = new();
    private readonly ComponentsManager _components = new();
    private readonly ComponentDownloaderService _downloader = new();

    public UnifiedRemediationEngine(RegistryFixer? registryFixer = null, IWindowsUpdateRepairService? windowsUpdateRepair = null)
    {
        _registryFixer = registryFixer ?? new RegistryFixer();
        _windowsUpdateRepair = windowsUpdateRepair ?? new WindowsUpdateRepairService();
    }

    /// <summary>
    /// Fixes the findings one after another and stores the result in each of them.
    /// Registry entries share one backup, and the Windows Update repair runs once however many findings it covers.
    /// </summary>
    public async Task RemediateAllAsync(IReadOnlyList<SystemSecurityIssue> issues, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var registryIssues = issues.Where(i => i.RawItem is RegistryIssue).ToList();
        if (registryIssues.Count > 0)
        {
            progress?.Report(T($"Реестр: записей {registryIssues.Count}"));
            await FixRegistryAsync(registryIssues, ct);
        }

        (bool, string)? updateRepair = null;
        int done = registryIssues.Count;
        foreach (var issue in issues.Except(registryIssues))
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report(T($"{++done} из {issues.Count}: {issue.Title}"));

            var result = issue.RawItem is WindowsUpdateDiagnosticIssue && updateRepair is { } shared ? shared : await RemediateAsync(issue, ct);
            if (issue.RawItem is WindowsUpdateDiagnosticIssue) updateRepair = result;
            (issue.IsFixed, issue.FixStatusMessage) = result;
        }
    }

    private async Task FixRegistryAsync(IReadOnlyList<SystemSecurityIssue> issues, CancellationToken ct)
    {
        try
        {
            var result = await _registryFixer.FixIssuesAsync(issues.Select(i => (RegistryIssue)i.RawItem!).ToList(), ct: ct);
            string backup = result.BackupPath is null ? "" : T($" Резервная копия: {Path.GetFileName(result.BackupPath)}.");
            string error = result.Errors.Count > 0 ? result.Errors[0] : T("запись занята или уже изменилась");
            foreach (var issue in issues)
            {
                issue.IsFixed = result.FixedIssueIds?.Contains(((RegistryIssue)issue.RawItem!).Id) == true;
                issue.FixStatusMessage = issue.IsFixed ? T($"Запись удалена.{backup}") : T($"Запись не удалена: {error}");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            FileLogger.Default.Error(T($"[UnifiedRemediationEngine] Реестр: {ex}"));
            foreach (var issue in issues) issue.FixStatusMessage = T($"Запись не удалена: {ex.Message}");
        }
    }

    /// <summary>Success means that the module checked the new state, not only that a command ran.</summary>
    public async Task<(bool Success, string Message)> RemediateAsync(SystemSecurityIssue issue, CancellationToken ct = default)
    {
        try
        {
            switch (issue.RawItem)
            {
                case RegistryIssue:
                    await FixRegistryAsync([issue], ct);
                    return (issue.IsFixed, issue.FixStatusMessage);

                case AgentFix fix:
                    return await fix.ApplyAsync(ct);

                case ScheduledTaskInfoItem task:
                    return await _tasks.SetTaskEnabledAsync(task.TaskName, enable: false, ct)
                        ? (true, T("Задача отключена. Включить её можно в окне «Задачи и службы»."))
                        : (false, T("Windows не дала отключить задачу. Некоторые системные задачи защищены от изменений."));

                case StartupInfoItem startup:
                    return await _startup.SetStartupItemEnabledAsync(startup, enable: false, ct)
                        ? (true, T("Автозапуск отключён. Включить его можно в окне «Задачи и службы»."))
                        : (false, T("Не удалось отключить автозапуск: запись уже изменилась или защищена."));

                case ServiceInfoItem service:
                    var stopped = await _services.StopServiceAsync(service.Name, ct);
                    if (!stopped.Success) return stopped;
                    return await _services.ChangeStartTypeAsync(service.Name, "disabled", ct);

                case ProcessInfoItem process:
                    return _processes.TerminateProcess(process.Pid, process.Name, process.StartTime, out string? processError)
                        ? (true, T($"Программа {process.Name} завершена."))
                        : (false, processError ?? T("Не удалось завершить программу."));

                case PortInfo port:
                    return _network.KillProcess(port, out string? portError)
                        ? (true, T($"Программа {port.ProcessName} завершена, порт {port.LocalPort} закрыт."))
                        : (false, portError ?? T("Не удалось завершить программу."));

                case IReadOnlyList<FirewallProfileInfo>:
                    return await EnableFirewallAsync(ct);

                case HostsAuditResult hosts:
                    return RemoveHostsEntries(hosts);

                case WindowsUpdateDiagnosticIssue:
                    var repair = await _windowsUpdateRepair.RepairRollbackLoopAsync(ct: ct);
                    return (repair.Success, repair.Message);

                case AuditFinding finding:
                    var policy = await _policies.RemediateAsync(finding, ct: ct);
                    return (policy.Success, policy.Message);

                case BloatwareAppItem app:
                    var removed = await _components.RemoveAppxPackageAsync(app.PackageName, ct: ct);
                    return (removed.Success, removed.Message);

                case OptionalFeatureItem feature:
                    var disabled = await _components.DisableFeatureAsync(feature.FeatureName, ct: ct);
                    return (disabled.Success, disabled.Message);

                case VcRuntimeItem runtime:
                    var installed = await _downloader.InstallVcRuntimeAsync(runtime, ct: ct);
                    return (installed.Success, installed.Message);

                default:
                    return (false, T("Для этого замечания нет автоматического исправления."));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            FileLogger.Default.Error($"[UnifiedRemediationEngine] '{issue.Title}': {ex}");
            return (false, T($"Не удалось исправить: {ex.Message}"));
        }
    }

    private async Task<(bool, string)> EnableFirewallAsync(CancellationToken ct)
    {
        var result = await ProcessRunner.RunAsync("netsh.exe", ["advfirewall", "set", "allprofiles", "state", "on"], ct: ct);
        if (_network.CheckFirewallState().All(p => p.Enabled == true)) return (true, T("Брандмауэр Windows включён для всех сетей."));
        return (false, result.Success
            ? T("Windows не включила брандмауэр. Обычно это значит, что им управляет групповая политика или другой антивирус.")
            : T($"Не удалось включить брандмауэр: {(result.StartError ?? result.StdErr).Trim()}"));
    }

    private (bool, string) RemoveHostsEntries(HostsAuditResult hosts)
    {
        var entries = hosts.Entries.Where(e => e.IsSuspicious).Select(e => (e.IpAddress, e.HostName)).ToList();
        var (removed, backup) = HostsFile.Remove(hosts.FilePath, entries);
        int left = _network.AuditHostsFile().SuspiciousCount;
        return (left == 0, left == 0
            ? T($"Удалено записей: {removed}. Остальные строки файла не изменены. Копия: {Path.GetFileName(backup)}.")
            : T($"Удалено записей: {removed}, осталось: {left}. Файл мог измениться другой программой."));
    }
}

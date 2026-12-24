using System.Security;
using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.RegistryCleaner.Engine;

namespace VibeAmbulance.Features.Audit.Engine;

public sealed record RemediationResult(
    bool Success,
    string ActionName,
    string Message,
    string? Details = null,
    bool RequiresReboot = false);

/// <summary>Which fix belongs to a finding (<see cref="AuditFinding.FixId"/>).</summary>
public static class AuditFixes
{
    public const string Uac = "uac";
    public const string Smb1 = "smb1";
    public const string UpdateService = "wuauserv";
    public const string AutoUpdate = "autoupdate";
    public const string Telemetry = "telemetry";
    public const string WebSearch = "websearch";
    public const string Defender = "defender";
    public const string RdpNla = "rdp-nla";
    public const string PowerShell = "powershell";
    public const string SmartScreen = "smartscreen";
    public const string AutoRun = "autorun";
    public const string ComponentStore = "dism";
    /// <summary>Not a repair: only <see cref="RemediationEngine.RestartWindowsAsync"/> runs it, never a batch.</summary>
    public const string Reboot = "reboot";
}

/// <summary>
/// The one place that changes Windows policies and settings. Every fix is a list of registry values and, where needed, a Windows tool.
/// The previous values are saved to a .reg file (restore it on the registry page), then the new values are written and read back.
/// </summary>
public sealed class RemediationEngine
{
    /// <summary>One registry value; <c>Target</c> gets the current value (null when absent) and returns the wanted one (null deletes it).</summary>
    private sealed record PolicyValue(string KeyPath, string Name, Func<object?, object?> Target, RegistryHive Hive = RegistryHive.LocalMachine);

    private sealed record PolicyFix(string Title, bool RequiresReboot, params PolicyValue[] Values);

    private static Func<object?, object?> Set(object value) => _ => value;
    private static Func<object?, object?> Replace(object wrong, object value) => current =>
        string.Equals($"{current}", $"{wrong}", StringComparison.OrdinalIgnoreCase) ? value : current;
    private static readonly Func<object?, object?> Delete = _ => null;

    private const string SystemPolicies = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string DefenderPolicies = @"SOFTWARE\Policies\Microsoft\Windows Defender";
    private const string RdpTcp = @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";

    private static readonly Dictionary<string, PolicyFix> Fixes = new()
    {
        [AuditFixes.Uac] = new(T("Включить контроль учётных записей (UAC)"), RequiresReboot: true,
            new(SystemPolicies, "EnableLUA", Set(1)),
            // 0 = "never ask"; every other value may be a stricter choice of the user or the company and stays.
            new(SystemPolicies, "ConsentPromptBehaviorAdmin", Replace(0, 5))),
        [AuditFixes.Smb1] = new(T("Отключить устаревший протокол SMBv1"), RequiresReboot: true,
            new PolicyValue(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", Set(0))),
        [AuditFixes.UpdateService] = new(T("Включить службу Центра обновления"), RequiresReboot: false,
            // 3 = manual, the default: Windows starts the service itself when it is needed.
            new PolicyValue(@"SYSTEM\CurrentControlSet\Services\wuauserv", "Start", Replace(4, 3))),
        [AuditFixes.AutoUpdate] = new(T("Снова разрешить автоматические обновления"), RequiresReboot: false,
            new PolicyValue(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate", Delete)),
        [AuditFixes.Telemetry] = new(T("Сократить диагностические данные"), RequiresReboot: false,
            new PolicyValue(@"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", _ => TelemetryPolicy.LowestLevel)),
        [AuditFixes.WebSearch] = new(T("Отключить поиск в Интернете из меню «Пуск»"), RequiresReboot: false,
            new(@"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch", Set(1)),
            new(@"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "ConnectedSearchUseWeb", Set(0)),
            new(@"SOFTWARE\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", Set(1), RegistryHive.CurrentUser)),
        [AuditFixes.Defender] = new(T("Снять запрет Microsoft Defender"), RequiresReboot: true,
            new(DefenderPolicies, "DisableAntiSpyware", Delete),
            new(DefenderPolicies, "DisableAntiVirus", Delete),
            new(DefenderPolicies + @"\Real-Time Protection", "DisableRealtimeMonitoring", Delete)),
        [AuditFixes.RdpNla] = new(T("Требовать проверку подлинности (NLA) для удалённого рабочего стола"), RequiresReboot: false,
            new(RdpTcp, "UserAuthentication", Set(1)),
            new(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "UserAuthentication", Replace(0, 1))),
        [AuditFixes.PowerShell] = new(T("Разрешать только подписанные скрипты из Интернета (RemoteSigned)"), RequiresReboot: false,
            new PolicyValue(@"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", "ExecutionPolicy", Set("RemoteSigned"))),
        [AuditFixes.SmartScreen] = new(T("Включить SmartScreen"), RequiresReboot: false,
            new(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled", Replace("Off", "Warn")),
            new(@"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen", Replace(0, 1))),
        [AuditFixes.AutoRun] = new(T("Запретить автозапуск со съёмных дисков"), RequiresReboot: false,
            // Bit 0x04 = removable drives; 0x91 is what Windows uses while the value is absent.
            new PolicyValue(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun",
                current => (current is int bits ? bits : 0x91) | 0x04)),
        [AuditFixes.ComponentStore] = new(T("Восстановить хранилище компонентов (DISM)"), RequiresReboot: false)
    };

    private readonly RegistryBackupService _backups;
    private readonly ToolRunner _run;
    private readonly string? _testRoot;
    private readonly Func<IReadOnlyList<string>> _pendingReboot;

    public RemediationEngine() : this(new RegistryBackupService(), ComponentStore.DefaultRunner)
    {
    }

    /// <param name="testRoot">Tests only: a key below HKEY_CURRENT_USER that takes the place of both registry roots.</param>
    internal RemediationEngine(RegistryBackupService backups, ToolRunner run, string? testRoot = null, Func<IReadOnlyList<string>>? pendingReboot = null)
    {
        _backups = backups;
        _run = run;
        _testRoot = testRoot;
        _pendingReboot = pendingReboot ?? PendingReboot.Reasons;
    }

    /// <summary>Checks whether an audit finding can be automatically repaired (or, for a pending restart, acted on).</summary>
    public static bool CanRemediate(AuditFinding finding) =>
        finding.FixId is { } id && (id == AuditFixes.Reboot || Fixes.ContainsKey(id));

    /// <summary>Returns the user-facing remediation action title.</summary>
    public static string GetRemediationTitle(AuditFinding finding) => finding.FixId switch
    {
        AuditFixes.Reboot => T("Перезагрузить сейчас"),
        { } id when Fixes.TryGetValue(id, out var fix) => fix.Title,
        _ => ""
    };

    /// <summary>Exactly what the fix would change now, for the confirmation: "place: old → new". Reads only.</summary>
    public IReadOnlyList<string> DescribeChanges(AuditFinding finding)
    {
        if (finding.FixId is not { } id || !Fixes.TryGetValue(id, out var fix)) return [];

        var lines = FindChanges(fix).Select(c => c.ToString()).ToList();
        if (id == AuditFixes.Smb1) lines.Add(T("DISM: компонент Windows «SMB1Protocol» будет отключён"));
        if (id == AuditFixes.UpdateService) lines.Add(T("Служба wuauserv будет запущена"));
        if (id == AuditFixes.ComponentStore) lines.Add(T("DISM /RestoreHealth: повреждённые файлы хранилища компонентов будут заменены исправными (10–30 минут, нужен Интернет)"));
        return lines;
    }

    /// <summary>Executes the remediation action for a single finding. The caller asks for confirmation first.</summary>
    public async Task<RemediationResult> RemediateAsync(
        AuditFinding finding,
        IProgress<string>? log = null,
        CancellationToken ct = default)
    {
        if (finding.FixId == AuditFixes.Reboot)
            return new RemediationResult(false, finding.Name, T("Это не исправление: перезагрузите компьютер, чтобы Windows закончила установку."));
        if (finding.FixId is not { } id || !Fixes.TryGetValue(id, out var fix))
            return new RemediationResult(false, finding.Name, T("Для данного параметра нет автоматического сценария исправления."));

        log?.Report($"{fix.Title}...");
        RemediationResult result;
        try
        {
            result = await ApplyValuesAsync(fix, ct).ConfigureAwait(false);
            if (result.Success) result = await RunToolAsync(id, result, log, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            result = new RemediationResult(false, fix.Title, T($"{fix.Title}: не удалось. {ex.Message}"));
        }

        if (result.Success) FileLogger.Default.Info($"[Remediation] {result.Message} {result.Details}");
        else FileLogger.Default.Warning($"[Remediation] {result.Message} {result.Details}");
        return result;
    }

    /// <summary>Executes remediation for a collection of findings. Never restarts Windows. Stops after the running fix when cancelled.</summary>
    public async Task<IReadOnlyList<RemediationResult>> RemediateBatchAsync(
        IEnumerable<AuditFinding> findings,
        IProgress<string>? log = null,
        CancellationToken ct = default)
    {
        var results = new List<RemediationResult>();
        foreach (var finding in findings.Where(f => CanRemediate(f) && f.FixId != AuditFixes.Reboot))
        {
            if (ct.IsCancellationRequested) break;
            results.Add(await RemediateAsync(finding, log, ct).ConfigureAwait(false));
        }
        return results;
    }

    /// <summary>Restarts Windows in 30 seconds. Only after the user has confirmed exactly this.</summary>
    public async Task<RemediationResult> RestartWindowsAsync()
    {
        var result = await _run("shutdown.exe", ["/r", "/t", "30", "/c", T("Перезагрузка для завершения установки обновлений")], new ProcessRunOptions(), CancellationToken.None).ConfigureAwait(false);
        return result.Success
            ? new RemediationResult(true, T("Перезагрузка"), T("Компьютер перезагрузится через 30 секунд. Сохраните открытые документы."))
            : new RemediationResult(false, T("Перезагрузка"), T($"Не удалось начать перезагрузку: {ComponentStore.Failure(result)}"));
    }

    private sealed record PolicyChange(PolicyValue Value, object? Current, object? Target)
    {
        public override string ToString()
        {
            string root = Value.Hive == RegistryHive.CurrentUser ? "HKCU" : "HKLM";
            return $@"{root}\{Value.KeyPath}\{Value.Name}: {Current ?? T("не задано")} → {Target ?? T("удалить")}";
        }
    }

    private List<PolicyChange> FindChanges(PolicyFix fix)
    {
        var changes = new List<PolicyChange>();
        foreach (var value in fix.Values)
        {
            object? current = Read(value);
            object? target = value.Target(current);
            if (!Equals(current, target)) changes.Add(new PolicyChange(value, current, target));
        }
        return changes;
    }

    private async Task<RemediationResult> ApplyValuesAsync(PolicyFix fix, CancellationToken ct)
    {
        var changes = FindChanges(fix);
        if (changes.Count == 0) return new RemediationResult(true, fix.Title, T($"{fix.Title}: нужные параметры реестра уже заданы."));

        var saved = changes.Select(c => new RegistryIssue(Guid.NewGuid(), RegistryIssueCategory.PolicyChange, T("Параметры аудита"),
            HiveOf(c.Value), RegistryView.Default, PathOf(c.Value), c.Value.Name, RegistryTargetType.Value, fix.Title, $"{c.Current}")).ToList();
        var backup = await _backups.CreateBackupAsync(saved, "audit", ct).ConfigureAwait(false);
        if (backup.Failures.Count > 0)
            return new RemediationResult(false, fix.Title, T($"{fix.Title}: прежние значения не удалось сохранить, поэтому ничего не изменено. {backup.Failures.Values.First()}"));

        foreach (var change in changes) Write(change);

        var wrong = changes.Where(c => !Equals(Read(c.Value), c.Target)).ToList();
        string details = T($"{string.Join("; ", changes)}. Прежние значения: {backup.FilePath}");
        return wrong.Count == 0
            ? new RemediationResult(true, fix.Title, T($"{fix.Title}: готово.{(fix.RequiresReboot ? T(" Изменение вступит в силу после перезагрузки.") : "")}"), details, fix.RequiresReboot)
            : new RemediationResult(false, fix.Title, T($"{fix.Title}: Windows не приняла изменение ({string.Join("; ", wrong.Select(c => c.Value.Name))}). Возможно, параметром управляет ваша организация или защита Windows."), details);
    }

    /// <summary>The part of a fix that is not a registry value. Gets the result of the registry part and returns the final one.</summary>
    private async Task<RemediationResult> RunToolAsync(string id, RemediationResult done, IProgress<string>? log, CancellationToken ct)
    {
        switch (id)
        {
            case AuditFixes.Smb1:
            {
                var dism = await _run("dism.exe", ["/English", "/Online", "/Disable-Feature", "/FeatureName:SMB1Protocol", "/NoRestart"],
                    new ProcessRunOptions { Timeout = Timeout.InfiniteTimeSpan }, ct).ConfigureAwait(false);
                return dism.Success || dism.ExitCode == 3010
                    ? done with { Message = T($"{done.ActionName}: готово. Изменение вступит в силу после перезагрузки."), RequiresReboot = true }
                    : done with { Success = false, Message = T($"SMBv1 отключён для входящих подключений, но компонент Windows остался включён: {ComponentStore.Failure(dism)}") };
            }

            case AuditFixes.UpdateService:
            {
                // The service manager reads the start type only through sc.exe or after a restart.
                await _run("sc.exe", ["config", "wuauserv", "start=", "demand"], new ProcessRunOptions(), ct).ConfigureAwait(false);
                var start = await _run("sc.exe", ["start", "wuauserv"], new ProcessRunOptions(), ct).ConfigureAwait(false);
                const int alreadyRunning = 1056;
                return start.Success || start.ExitCode == alreadyRunning
                    ? done with { Message = T($"{done.ActionName}: готово, служба запущена.") }
                    : done with { Success = false, Message = T($"Тип запуска службы обновления восстановлен, но она не запустилась: {ComponentStore.Failure(start)}") };
            }

            case AuditFixes.ComponentStore:
            {
                var reboot = _pendingReboot();
                if (reboot.Count > 0)
                    return done with { Success = false, Message = T($"Восстановление не начато: Windows ждёт перезагрузки ({string.Join(", ", reboot)}). {PendingReboot.Advice}") };
                var restore = await ComponentStore.RestoreAsync(_run, log, ct).ConfigureAwait(false);
                return done with { Success = restore.Success, Message = restore.Message, RequiresReboot = restore.RequiresReboot };
            }

            default:
                return done;
        }
    }

    private RegistryHive HiveOf(PolicyValue value) => _testRoot == null ? value.Hive : RegistryHive.CurrentUser;

    private string PathOf(PolicyValue value) => _testRoot == null ? value.KeyPath : $@"{_testRoot}\{value.Hive}\{value.KeyPath}";

    private object? Read(PolicyValue value)
    {
        using var root = RegistryKey.OpenBaseKey(HiveOf(value), RegistryView.Default);
        using var key = root.OpenSubKey(PathOf(value), writable: false);
        return key?.GetValue(value.Name);
    }

    private void Write(PolicyChange change)
    {
        using var root = RegistryKey.OpenBaseKey(HiveOf(change.Value), RegistryView.Default);
        if (change.Target == null)
        {
            using var existing = root.OpenSubKey(PathOf(change.Value), writable: true);
            existing?.DeleteValue(change.Value.Name, throwOnMissingValue: false);
            return;
        }
        using var key = root.CreateSubKey(PathOf(change.Value), writable: true);
        key.SetValue(change.Value.Name, change.Target, change.Target is int ? RegistryValueKind.DWord : RegistryValueKind.String);
    }
}

/// <summary>What the AllowTelemetry policy really does on this edition of Windows.</summary>
internal static class TelemetryPolicy
{
    public static int LowestLevel { get; } = SupportsOff(ReadEditionId()) ? 0 : 1;

    /// <summary>Level 0 ("off") works only on Enterprise, Education, IoT Enterprise and Server; other editions treat it as 1.</summary>
    internal static bool SupportsOff(string? editionId) =>
        editionId != null && (editionId.StartsWith("Enterprise", StringComparison.OrdinalIgnoreCase) ||
                              editionId.StartsWith("Education", StringComparison.OrdinalIgnoreCase) ||
                              editionId.StartsWith("IoTEnterprise", StringComparison.OrdinalIgnoreCase) ||
                              editionId.StartsWith("Server", StringComparison.OrdinalIgnoreCase));

    private static string? ReadEditionId()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        return key?.GetValue("EditionID") as string;
    }
}

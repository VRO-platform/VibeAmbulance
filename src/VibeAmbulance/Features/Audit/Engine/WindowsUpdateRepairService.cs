using System.Diagnostics.Eventing.Reader;
using System.Security;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Audit.Engine;

public sealed record WindowsUpdateDiagnosticIssue(
    string Code,
    string Title,
    string Description,
    bool IsCritical);

public sealed record WindowsUpdateDiagnosticResult(
    bool HasRollbackLoopRisk,
    IReadOnlyList<WindowsUpdateDiagnosticIssue> Issues,
    string Summary);

public sealed record WindowsUpdateRepairResult(
    bool Success,
    string Message,
    IReadOnlyList<string> StepsCompleted,
    IReadOnlyList<string> Errors);

public interface IWindowsUpdateRepairService
{
    /// <summary>Reads only.</summary>
    Task<WindowsUpdateDiagnosticResult> DiagnoseAsync(
        IProgress<string>? log = null,
        CancellationToken ct = default);

    /// <summary>Changes the system: ask for confirmation first and show <see cref="WindowsUpdateRepairService.PlannedSteps"/>.</summary>
    Task<WindowsUpdateRepairResult> RepairRollbackLoopAsync(
        IProgress<string>? log = null,
        CancellationToken ct = default);
}

/// <summary>
/// Finds out why Windows updates fail and repairs what Microsoft supports repairing: disabled services, a broken download cache
/// (SoftwareDistribution and catroot2 are renamed, not deleted) and the component store (DISM). The servicing data of Windows itself
/// (pending.xml, the pending keys of Component Based Servicing) is never changed: that can make Windows unbootable.
/// </summary>
public sealed class WindowsUpdateRepairService : IWindowsUpdateRepairService
{
    public static IReadOnlyList<string> PlannedSteps { get; } =
    [
        T("Отключённые службы обновления (wuauserv, bits, cryptsvc, trustedinstaller, vss) получат обычный тип запуска"),
        T("Службы wuauserv, bits, cryptsvc, usosvc будут остановлены и затем снова запущены"),
        T(@"Папка Windows\SoftwareDistribution будет переименована, Windows создаст новую (история обновлений в «Параметрах» начнётся заново)"),
        T(@"Папка Windows\System32\catroot2 будет переименована, Windows создаст новую"),
        T("DISM проверит хранилище компонентов и восстановит его, если найдёт повреждения (10–30 минут, нужен Интернет)")
    ];

    /// <summary>Services of Windows Update with their default start type (as written for sc.exe).</summary>
    private static readonly (string Name, string Title, string StartType, string Effect)[] Services =
    [
        ("wuauserv", T("Центр обновления Windows (wuauserv)"), "demand", T("Пока она отключена, обновления не устанавливаются.")),
        ("bits", T("Фоновая интеллектуальная служба передачи (BITS)"), "demand", T("Пока она отключена, обновления не загружаются.")),
        ("cryptsvc", T("Службы криптографии (CryptSvc)"), "auto", T("Пока она отключена, Windows не может проверить подписи обновлений.")),
        ("trustedinstaller", T("Установщик модулей Windows (TrustedInstaller)"), "demand", T("Пока он отключён, обновления и компоненты Windows не устанавливаются.")),
        ("vss", T("Теневое копирование тома (VSS)"), "demand", T("Пока она отключена, перед обновлением нельзя создать точку восстановления."))
    ];

    /// <summary>These hold files in the renamed folders open. The order is the stop order; they are started in reverse.</summary>
    private static readonly string[] CacheServices = ["usosvc", "wuauserv", "bits", "cryptsvc"];

    private readonly string _windowsFolder;
    private readonly ToolRunner _run;
    private readonly Func<bool> _isElevated;
    private readonly Func<IReadOnlyList<string>> _pendingReboot;
    private readonly Func<string, int?> _startType;
    private readonly TimeSpan _serviceTimeout;

    public WindowsUpdateRepairService()
        : this(Environment.GetFolderPath(Environment.SpecialFolder.Windows), ComponentStore.DefaultRunner, () => AdminHelper.IsElevated,
            PendingReboot.Reasons, ReadStartType, TimeSpan.FromSeconds(60))
    {
    }

    internal WindowsUpdateRepairService(string windowsFolder, ToolRunner run, Func<bool> isElevated,
        Func<IReadOnlyList<string>> pendingReboot, Func<string, int?> startType, TimeSpan serviceTimeout)
    {
        _windowsFolder = windowsFolder;
        _run = run;
        _isElevated = isElevated;
        _pendingReboot = pendingReboot;
        _startType = startType;
        _serviceTimeout = serviceTimeout;
    }

    public async Task<WindowsUpdateDiagnosticResult> DiagnoseAsync(
        IProgress<string>? log = null,
        CancellationToken ct = default)
    {
        log?.Report(T("Проверка служб и журнала обновлений Windows..."));
        var issues = new List<WindowsUpdateDiagnosticIssue>();

        var reboot = _pendingReboot();
        if (reboot.Count > 0)
        {
            issues.Add(new WindowsUpdateDiagnosticIssue(
                "REBOOT_PENDING",
                T("Windows ждёт перезагрузки"),
                T($"Начатую установку закончит перезагрузка ({string.Join(", ", reboot)}). Это обычное состояние после обновлений."),
                IsCritical: false));
        }

        foreach (var service in Services.Where(s => _startType(s.Name) == 4))
        {
            issues.Add(new WindowsUpdateDiagnosticIssue(
                $"SERVICE_{service.Name}_DISABLED",
                T($"Отключена служба: {service.Title}"),
                service.Effect,
                IsCritical: true));
        }

        try
        {
            issues.AddRange(await Task.Run(() => FindRepeatedFailures(ReadUpdateEvents(ct)), ct).ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
        {
            FileLogger.Default.Warning(T($"[WU_Repair] Журнал обновлений не прочитан: {ex.Message}"));
        }

        bool risk = issues.Any(i => i.IsCritical);
        string summary = risk
            ? T($"Найдено причин, мешающих обновлениям: {issues.Count(i => i.IsCritical)}.")
            : reboot.Count > 0 ? T("Неисправностей не найдено. Windows ждёт перезагрузки, чтобы закончить установку.")
            : T("Неисправностей обновления не найдено.");
        return new WindowsUpdateDiagnosticResult(risk, issues, summary);
    }

    internal sealed record UpdateEvent(DateTime Time, bool Installed, string Title, int ErrorCode);

    /// <summary>An update that failed at least twice and was not installed afterwards is what a rollback loop looks like.</summary>
    internal static IEnumerable<WindowsUpdateDiagnosticIssue> FindRepeatedFailures(IEnumerable<UpdateEvent> events)
    {
        foreach (var update in events.GroupBy(e => e.Title, StringComparer.OrdinalIgnoreCase))
        {
            var failures = update.OrderByDescending(e => e.Time).TakeWhile(e => !e.Installed).ToList();
            if (failures.Count < 2) continue;
            yield return new WindowsUpdateDiagnosticIssue(
                "UPDATE_FAILS_REPEATEDLY",
                T($"Обновление не устанавливается: {update.Key}"),
                T($"Неудачных попыток за 60 дней: {failures.Count}, последняя {failures[0].Time:dd.MM.yyyy HH:mm}, код ошибки 0x{failures[0].ErrorCode:X8}."),
                IsCritical: true);
        }
    }

    /// <summary>Events 19 (installed: title, …) and 20 (failed: error code, title, …) of the update client.</summary>
    private static List<UpdateEvent> ReadUpdateEvents(CancellationToken ct)
    {
        const string query = "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20) and TimeCreated[timediff(@SystemTime) <= 5184000000]]]";
        var events = new List<UpdateEvent>();
        using var reader = new EventLogReader(new EventLogQuery("System", PathType.LogName, query));
        while (reader.ReadEvent() is { } record)
        {
            using (record)
            {
                ct.ThrowIfCancellationRequested();
                bool installed = record.Id == 19;
                var values = record.Properties.Select(p => p.Value).ToList();
                if (values.Count < 2 || record.TimeCreated is not { } time) continue;
                events.Add(new UpdateEvent(time, installed, values[installed ? 0 : 1]?.ToString() ?? "",
                    installed ? 0 : unchecked((int)Convert.ToInt64(values[0]))));
            }
        }
        return events;
    }

    public async Task<WindowsUpdateRepairResult> RepairRollbackLoopAsync(
        IProgress<string>? log = null,
        CancellationToken ct = default)
    {
        var steps = new List<string>();
        var errors = new List<string>();

        if (!_isElevated()) return Refuse(T("Для восстановления обновлений нужны права Администратора."));

        var reboot = _pendingReboot();
        if (reboot.Count > 0)
            return Refuse(T($"Восстановление не начато: Windows ждёт перезагрузки ({string.Join(", ", reboot)}). {PendingReboot.Advice} " +
                          $"Если после перезагрузки сообщение не исчезло, удалите последнее обновление в среде восстановления Windows."));

        FileLogger.Default.Info(T("[WU_Repair] Начато восстановление Центра обновления"));
        try
        {
            await EnableServicesAsync(log, steps, errors, ct).ConfigureAwait(false);
            await ResetCacheAsync(log, steps, errors, ct).ConfigureAwait(false);
            await RepairComponentStoreAsync(log, steps, errors, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            errors.Add(T("Остановлено пользователем, остальные шаги не выполнены."));
        }

        bool success = errors.Count == 0;
        string message = success
            ? T("Восстановление Центра обновления выполнено. Откройте «Параметры → Обновление Windows» и проверьте наличие обновлений.")
            : T($"Восстановление выполнено не полностью: {string.Join(" ", errors)}");
        foreach (string step in steps) FileLogger.Default.Info($"[WU_Repair] {step}");
        foreach (string error in errors) FileLogger.Default.Warning($"[WU_Repair] {error}");
        return new WindowsUpdateRepairResult(success, message, steps, errors);

        WindowsUpdateRepairResult Refuse(string message)
        {
            FileLogger.Default.Warning($"[WU_Repair] {message}");
            return new WindowsUpdateRepairResult(false, message, steps, [message]);
        }
    }

    private async Task EnableServicesAsync(IProgress<string>? log, List<string> steps, List<string> errors, CancellationToken ct)
    {
        log?.Report(T("1/3: Проверка служб обновления..."));
        foreach (var service in Services.Where(s => _startType(s.Name) == 4))
        {
            var result = await _run("sc.exe", ["config", service.Name, "start=", service.StartType], new ProcessRunOptions(), ct).ConfigureAwait(false);
            if (result.Success && _startType(service.Name) != 4) steps.Add(T($"Включена служба: {service.Title}."));
            else errors.Add(T($"Не удалось включить службу «{service.Title}»: {ComponentStore.Failure(result)}"));
        }
    }

    private async Task ResetCacheAsync(IProgress<string>? log, List<string> steps, List<string> errors, CancellationToken ct)
    {
        log?.Report(T("2/3: Сброс кэша обновлений..."));
        var stopped = new List<string>();
        try
        {
            foreach (string service in CacheServices)
            {
                if (await QueryStateAsync(service).ConfigureAwait(false) is null or "STOPPED") continue;
                ct.ThrowIfCancellationRequested();
                stopped.Add(service); // also when stopping fails half-way: starting a running service does no harm
                await _run("sc.exe", ["stop", service], new ProcessRunOptions(), CancellationToken.None).ConfigureAwait(false);
                if (!await WaitForStateAsync(service, "STOPPED").ConfigureAwait(false))
                {
                    errors.Add(T($"Служба {service} не остановилась, кэш обновлений не сброшен."));
                    return;
                }
            }

            string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
            await RenameAsync(Path.Combine(_windowsFolder, "SoftwareDistribution"), stamp, steps, errors).ConfigureAwait(false);
            await RenameAsync(Path.Combine(_windowsFolder, "System32", "catroot2"), stamp, steps, errors).ConfigureAwait(false);
        }
        finally
        {
            // Never cancelled: Windows must not stay without its services.
            foreach (string service in Enumerable.Reverse(stopped))
            {
                var start = await _run("sc.exe", ["start", service], new ProcessRunOptions(), CancellationToken.None).ConfigureAwait(false);
                if (!await WaitForStateAsync(service, "RUNNING").ConfigureAwait(false))
                    errors.Add(T($"Служба {service} не запустилась снова: {ComponentStore.Failure(start)} Перезагрузите компьютер."));
            }
            if (stopped.Count > 0 && errors.Count == 0) steps.Add(T("Службы обновления снова запущены."));
        }
    }

    private static async Task RenameAsync(string folder, string stamp, List<string> steps, List<string> errors)
    {
        if (!Directory.Exists(folder)) return;
        string copy = $"{folder}.old_{stamp}";
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                Directory.Move(folder, copy);
                steps.Add(T($"Папка переименована: {copy}. Её можно удалить, когда обновления снова заработают."));
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt == 3)
                {
                    errors.Add(T($"Не удалось переименовать {folder}: {ex.Message}"));
                    return;
                }
                await Task.Delay(1000).ConfigureAwait(false); // the services let go of their files a moment after they stop
            }
        }
    }

    private async Task RepairComponentStoreAsync(IProgress<string>? log, List<string> steps, List<string> errors, CancellationToken ct)
    {
        log?.Report(T("3/3: Проверка хранилища компонентов..."));
        var (state, message) = await ComponentStore.ScanAsync(_run, log, ct).ConfigureAwait(false);
        if (state == ComponentStoreState.Healthy)
        {
            steps.Add(message);
            return;
        }
        if (state != ComponentStoreState.Repairable)
        {
            errors.Add(message);
            return;
        }

        var restore = await ComponentStore.RestoreAsync(_run, log, ct).ConfigureAwait(false);
        (restore.Success ? steps : errors).Add(restore.Message);
        if (!restore.Success) return;

        // The repaired store is the source from which sfc replaces damaged system files.
        log?.Report(T("Проверка системных файлов (sfc)..."));
        var sfc = await _run("sfc.exe", ["/scannow"], new ProcessRunOptions { Timeout = Timeout.InfiniteTimeSpan }, ct).ConfigureAwait(false);
        if (sfc.Success) steps.Add(T(@"Проверка системных файлов (sfc) закончена, подробности в Windows\Logs\CBS\CBS.log."));
        else errors.Add(T($"Проверка системных файлов (sfc) не закончена: {ComponentStore.Failure(sfc)}"));
    }

    /// <summary>"RUNNING", "STOPPED"… (sc.exe never translates these words); null when there is no such service.</summary>
    private async Task<string?> QueryStateAsync(string service)
    {
        var result = await _run("sc.exe", ["query", service], new ProcessRunOptions(), CancellationToken.None).ConfigureAwait(false);
        string[] states = ["STOPPED", "START_PENDING", "STOP_PENDING", "RUNNING", "CONTINUE_PENDING", "PAUSE_PENDING", "PAUSED"];
        return result.Success ? states.FirstOrDefault(s => result.StdOut.Contains($" {s}", StringComparison.Ordinal)) : null;
    }

    private async Task<bool> WaitForStateAsync(string service, string wanted)
    {
        var deadline = DateTime.UtcNow + _serviceTimeout;
        while (true)
        {
            if (await QueryStateAsync(service).ConfigureAwait(false) == wanted) return true;
            if (DateTime.UtcNow >= deadline) return false;
            await Task.Delay(500).ConfigureAwait(false);
        }
    }

    private static int? ReadStartType(string service)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{service}");
            return key?.GetValue("Start") as int?;
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

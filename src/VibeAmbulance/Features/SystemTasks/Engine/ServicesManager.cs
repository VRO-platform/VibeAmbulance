using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.SystemTasks.Models;

namespace VibeAmbulance.Features.SystemTasks.Engine;

/// <summary>
/// Reads Windows services from the registry and the Service Control Manager,
/// starts and stops them and changes their start type, always checking the result.
/// </summary>
public sealed partial class ServicesManager
{
    private readonly ThreatKnowledgeBase _threatKb;

    public ServicesManager(ThreatKnowledgeBase? threatKb = null)
    {
        _threatKb = threatKb ?? new ThreatKnowledgeBase();
    }

    [GeneratedRegex(@"^[a-zA-Z0-9_\-\. \$]+$", RegexOptions.Compiled)]
    private static partial Regex ValidServiceNameRegex();

    public static bool IsValidServiceName(string? serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName) || serviceName.Length > 256) return false;
        return ValidServiceNameRegex().IsMatch(serviceName) && !serviceName.Contains('"') && !serviceName.Contains('\n');
    }

    /// <summary>
    /// Windows, the sign-in, the network or the protection breaks without these services.
    /// They cannot be stopped, and their start type can only be returned to automatic.
    /// </summary>
    private static readonly HashSet<string> ProtectedServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs", "KeyIso", "Netlogon", "ProfSvc", "UserManager", "gpsvc",
        "EventLog", "EventSystem", "Winmgmt", "Schedule", "Power", "PlugPlay", "CryptSvc", "TrustedInstaller", "Appinfo",
        "BrokerInfrastructure", "SystemEventsBroker", "CoreMessagingRegistrar", "StateRepository", "AppXSvc", "ClipSVC", "sppsvc",
        "TextInputManagementService", "Dhcp", "Dnscache", "nsi", "NlaSvc", "netprofm",
        "WinDefend", "WdNisSvc", "MDCoreSvc", "Sense", "SecurityHealthService", "wscsvc", "webthreatdefsvc", "SgrmBroker", "mpssvc", "BFE",
    };

    [GeneratedRegex(@"_[0-9a-f]{4,}$", RegexOptions.IgnoreCase)]
    private static partial Regex PerUserSuffixRegex();

    /// <summary>Per-user services have a random suffix (CDPUserSvc_1a2b3c), so the name is compared without it.</summary>
    public static bool IsProtectedService(string? serviceName)
        => serviceName is not null && (ProtectedServices.Contains(serviceName) || ProtectedServices.Contains(PerUserSuffixRegex().Replace(serviceName, "")));

    private const string ServicesRegistryKey = @"SYSTEM\CurrentControlSet\Services";
    private static readonly TimeSpan StateChangeTimeout = TimeSpan.FromSeconds(30);

    public async Task<IReadOnlyList<ServiceInfoItem>> GetServicesAsync(CancellationToken ct = default)
    {
        return await Task.Run(() =>
        {
            var found = new System.Collections.Concurrent.ConcurrentBag<ServiceInfoItem>();
            var states = QueryServicesViaScm();

            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var servicesKey = baseKey.OpenSubKey(ServicesRegistryKey, writable: false);
                if (servicesKey == null) return [];

                // Checking about 200 signatures one by one takes seconds.
                var options = new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount / 2) };
                Parallel.ForEach(servicesKey.GetSubKeyNames(), options, serviceName =>
                {
                    try
                    {
                        if (ReadService(servicesKey, serviceName, states) is { } item) found.Add(item);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                    {
                        FileLogger.Default.Warning(T($"[ServicesManager] Служба '{serviceName}' не прочитана: {ex.Message}"));
                    }
                });
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                FileLogger.Default.Error(T($"[ServicesManager] Ошибка чтения реестра служб: {ex.Message}"));
            }

            return found.OrderBy(s => s.DisplayName, StringComparer.CurrentCultureIgnoreCase).ToList();
        }, ct);
    }

    private ServiceInfoItem? ReadService(RegistryKey servicesKey, string serviceName, IReadOnlyDictionary<string, ScmService> states)
    {
        using var svcKey = servicesKey.OpenSubKey(serviceName, writable: false);
        // Only Win32 services (0x10, 0x20 and per-user ones): drivers and leftover keys are not services a person can control.
        if (svcKey?.GetValue("Type") is not int type || (type & 0x30) == 0) return null;

        states.TryGetValue(serviceName, out var scm);
        string displayName = !string.IsNullOrWhiteSpace(scm?.DisplayName)
            ? EncodingSanitizer.Sanitize(scm.DisplayName)
            : ResolveDisplayName(svcKey.GetValue("DisplayName") as string, serviceName);

        string imagePath = ThreatKnowledgeBase.NormalizePath(svcKey.GetValue("ImagePath") as string, keepQuotes: true);
        uint state = scm?.State ?? SERVICE_STOPPED;
        string status = state switch
        {
            SERVICE_RUNNING => T("Выполняется"),
            SERVICE_START_PENDING => T("Запускается..."),
            SERVICE_STOP_PENDING => T("Останавливается..."),
            SERVICE_PAUSED => T("Приостановлена"),
            _ => T("Остановлена")
        };

        // svchost.exe only hosts the service: its own code is in the DLL named under Parameters.
        string? serviceDll = null;
        using (var parameters = svcKey.OpenSubKey("Parameters", writable: false))
        {
            serviceDll = (parameters?.GetValue("ServiceDll") ?? svcKey.GetValue("ServiceDll")) as string;
        }
        string codeFile = !string.IsNullOrWhiteSpace(serviceDll)
            ? Environment.ExpandEnvironmentVariables(serviceDll)
            : ThreatKnowledgeBase.ExtractExecutableFromServicePath(imagePath);
        var signature = AuthenticodeVerifier.Verify(codeFile);

        return new ServiceInfoItem(
            serviceName,
            displayName,
            status,
            state == SERVICE_RUNNING,
            FormatStartType(svcKey.GetValue("Start"), svcKey.GetValue("DelayedAutoStart")),
            imagePath,
            signature.IsMicrosoft,
            _threatKb.EvaluateService(serviceName, displayName, imagePath, state == SERVICE_RUNNING, signature));
    }

    public async Task<(bool Success, string Message)> StartServiceAsync(string serviceName, CancellationToken ct = default)
    {
        if (!IsValidServiceName(serviceName)) return RejectName(serviceName);

        var res = await RunScAsync(ct, "start", serviceName);
        if (!res.Success && res.ExitCode != ERROR_SERVICE_ALREADY_RUNNING)
        {
            return Fail(T($"Не удалось запустить службу «{serviceName}»: {DescribeScError(res)}"));
        }

        // sc.exe returns while the service is still starting, so its answer alone proves nothing.
        return await WaitForStateAsync(serviceName, SERVICE_RUNNING, ct)
            ? Done(T($"Служба «{serviceName}» запущена."))
            : Fail(T($"Служба «{serviceName}» не заработала: она сразу остановилась или запускается слишком долго."));
    }

    /// <summary>Running services that depend on this one, in the order in which they have to be stopped.</summary>
    public Task<IReadOnlyList<ServiceInfoItem>> GetRunningDependentsAsync(string serviceName, IReadOnlyList<ServiceInfoItem> services, CancellationToken ct = default)
        => Task.Run<IReadOnlyList<ServiceInfoItem>>(() =>
        {
            var running = QueryServicesViaScm().Where(s => s.Value.State != SERVICE_STOPPED).Select(s => s.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var known = services.ToDictionary(s => s.Name, StringComparer.OrdinalIgnoreCase);
            return OrderRunningDependents(serviceName, ReadDependencies(), running)
                .Select(name => known.GetValueOrDefault(name) ?? new ServiceInfoItem(name, name, T("Выполняется"), true, T("Неизвестно"), "", false))
                .ToList();
        }, ct);

    /// <summary>Stops the service and first everything that depends on it; succeeds only when Windows reports it stopped.</summary>
    public async Task<(bool Success, string Message)> StopServiceAsync(string serviceName, CancellationToken ct = default)
    {
        if (!IsValidServiceName(serviceName)) return RejectName(serviceName);
        if (IsProtectedService(serviceName))
        {
            return Fail(T($"Служба «{serviceName}» нужна для работы или защиты Windows, поэтому программа её не останавливает."));
        }

        var running = QueryServicesViaScm().Where(s => s.Value.State != SERVICE_STOPPED).Select(s => s.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var dependents = OrderRunningDependents(serviceName, ReadDependencies(), running);
        if (dependents.FirstOrDefault(IsProtectedService) is { } protectedDependent)
        {
            return Fail(T($"От службы «{serviceName}» зависит «{protectedDependent}», без которой Windows не работает. Служба не остановлена."));
        }

        foreach (string name in dependents.Append(serviceName))
        {
            var res = await RunScAsync(ct, "stop", name);
            if (!res.Success && res.ExitCode != ERROR_SERVICE_NOT_ACTIVE)
            {
                return Fail(T($"Не удалось остановить службу «{name}»: {DescribeScError(res)}"));
            }
            if (!await WaitForStateAsync(name, SERVICE_STOPPED, ct))
            {
                return Fail(T($"Служба «{name}» не остановилась за {StateChangeTimeout.TotalSeconds:F0} секунд."));
            }
        }

        return Done(dependents.Count == 0
            ? T($"Служба «{serviceName}» остановлена.")
            : T($"Служба «{serviceName}» остановлена. Вместе с ней остановлены: {string.Join(", ", dependents)}."));
    }

    public async Task<(bool Success, string Message)> ChangeStartTypeAsync(string serviceName, string newStartType, CancellationToken ct = default)
    {
        if (!IsValidServiceName(serviceName)) return RejectName(serviceName);

        static bool IsText(string value, string text) => value.Equals(text, StringComparison.OrdinalIgnoreCase);
        (string scArg, string expected) = newStartType.ToLowerInvariant() switch
        {
            var name when name == "auto" || IsText(name, T("Автоматически")) => ("auto", T("Автоматически")),
            var name when name == "demand" || IsText(name, T("Вручную")) => ("demand", T("Вручную")),
            var name when name == "disabled" || IsText(name, T("Отключено")) => ("disabled", T("Отключено")),
            var name when name == "delayed-auto" || IsText(name, T("Авто (отложенный)")) => ("delayed-auto", T("Авто (отложенный)")),
            _ => ("", "")
        };
        if (scArg.Length == 0) return Fail(T($"Неизвестный режим запуска: {newStartType}"));
        if (scArg != "auto" && IsProtectedService(serviceName))
        {
            return Fail(T($"Служба «{serviceName}» нужна для работы или защиты Windows: её запуск нельзя отключить или отложить."));
        }

        var res = await RunScAsync(ct, "config", serviceName, "start=", scArg);
        if (!res.Success) return Fail(T($"Не удалось изменить запуск службы «{serviceName}»: {DescribeScError(res)}"));

        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        try
        {
            using var svcKey = baseKey.OpenSubKey($@"{ServicesRegistryKey}\{serviceName}", writable: scArg == "auto");
            // Windows reads this value at start-up; sc.exe can leave the old "delayed" mark behind.
            if (scArg == "auto" && svcKey?.GetValue("DelayedAutoStart") is 1) svcKey.SetValue("DelayedAutoStart", 0, RegistryValueKind.DWord);

            string actual = FormatStartType(svcKey?.GetValue("Start"), svcKey?.GetValue("DelayedAutoStart"));
            return actual == expected
                ? Done(T($"Запуск службы «{serviceName}»: {expected}."))
                : Fail(T($"Windows не сохранила новый режим службы «{serviceName}»: сейчас «{actual}»."));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return Fail(T($"Не удалось проверить новый режим службы «{serviceName}»: {ex.Message}"));
        }
    }

    /// <summary>Dependents of dependents come first, because Windows refuses to stop a service that others still use.</summary>
    internal static IReadOnlyList<string> OrderRunningDependents(string serviceName, IReadOnlyDictionary<string, string[]> dependsOn, IReadOnlySet<string> running)
    {
        var dependentsOf = dependsOn.SelectMany(s => s.Value.Select(needed => (needed, s.Key)))
            .ToLookup(p => p.needed, p => p.Key, StringComparer.OrdinalIgnoreCase);
        var ordered = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { serviceName };

        void Visit(string name)
        {
            foreach (string dependent in dependentsOf[name])
            {
                if (!running.Contains(dependent) || !seen.Add(dependent)) continue;
                Visit(dependent);
                ordered.Add(dependent);
            }
        }

        Visit(serviceName);
        return ordered;
    }

    private static Dictionary<string, string[]> ReadDependencies()
    {
        var result = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var servicesKey = baseKey.OpenSubKey(ServicesRegistryKey, writable: false);
        foreach (string name in servicesKey?.GetSubKeyNames() ?? [])
        {
            try
            {
                using var key = servicesKey!.OpenSubKey(name, writable: false);
                if (key?.GetValue("DependOnService") is string[] needed) result[name] = needed;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                // Windows itself still refuses to stop a service while an unread dependent runs.
            }
        }
        return result;
    }

    private static async Task<bool> WaitForStateAsync(string serviceName, uint wanted, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + StateChangeTimeout;
        while (true)
        {
            uint state = QueryServicesViaScm().GetValueOrDefault(serviceName)?.State ?? 0;
            if (state == wanted) return true;
            // A service that was asked to start and is stopped again has failed; there is nothing to wait for.
            if ((wanted == SERVICE_RUNNING && state == SERVICE_STOPPED) || DateTime.UtcNow > deadline) return false;
            await Task.Delay(300, ct);
        }
    }

    private static Task<ProcessResult> RunScAsync(CancellationToken ct, params string[] args)
        => ProcessRunner.RunAsync("sc.exe", args, new ProcessRunOptions { Timeout = StateChangeTimeout }, ct);

    /// <summary>The exit code of sc.exe is a Windows error code, so Windows can describe it in the user's language.</summary>
    private static string DescribeScError(ProcessResult res) => res switch
    {
        { Started: false } => res.StartError ?? T("sc.exe не запустился"),
        { TimedOut: true } => T("Windows не ответила вовремя"),
        { ExitCode: ERROR_SERVICE_DISABLED } => T("она отключена. Сначала выберите для неё запуск «Вручную» или «Автоматически»"),
        _ => new System.ComponentModel.Win32Exception(res.ExitCode).Message
    };

    private static (bool, string) RejectName(string serviceName) => Fail(T($"Недопустимое имя службы: '{serviceName}'"));

    private static (bool, string) Fail(string message)
    {
        FileLogger.Default.Warning($"[ServicesManager] {message}");
        return (false, message);
    }

    private static (bool, string) Done(string message)
    {
        FileLogger.Default.Info($"[ServicesManager] {message}");
        return (true, message);
    }

    private static string ResolveDisplayName(string? raw, string fallback)
    {
        string name = string.IsNullOrWhiteSpace(raw) ? "" : EncodingSanitizer.Sanitize(raw);
        return string.IsNullOrWhiteSpace(name) || name.StartsWith('@') ? fallback : name;
    }

    private static string FormatStartType(object? startVal, object? delayedVal)
    {
        if (startVal is not int s) return T("Неизвестно");

        return s switch
        {
            2 => delayedVal is 1 ? T("Авто (отложенный)") : T("Автоматически"),
            3 => T("Вручную"),
            4 => T("Отключено"),
            0 => T("Загрузка (Boot)"),
            1 => T("Система (System)"),
            _ => T($"Тип {s}")
        };
    }

    #region Service Control Manager Interop
    private const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    private const uint SERVICE_WIN32 = 0x00000030;
    private const uint SERVICE_STATE_ALL = 0x00000003;

    private const uint SERVICE_STOPPED = 0x00000001;
    private const uint SERVICE_START_PENDING = 0x00000002;
    private const uint SERVICE_STOP_PENDING = 0x00000003;
    private const uint SERVICE_RUNNING = 0x00000004;
    private const uint SERVICE_PAUSED = 0x00000007;

    private const int ERROR_SERVICE_ALREADY_RUNNING = 1056;
    private const int ERROR_SERVICE_DISABLED = 1058;
    private const int ERROR_SERVICE_NOT_ACTIVE = 1062;

    private sealed record ScmService(uint State, string DisplayName);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ENUM_SERVICE_STATUS_PROCESS
    {
        public string lpServiceName;
        public string lpDisplayName;
        public SERVICE_STATUS_PROCESS ServiceStatusProcess;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint dwAccess);

    [DllImport("advapi32.dll", EntryPoint = "CloseServiceHandle", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("advapi32.dll", EntryPoint = "EnumServicesStatusExW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumServicesStatusEx(
        IntPtr hSCManager,
        int infoLevel,
        uint dwServiceType,
        uint dwServiceState,
        IntPtr lpServices,
        uint cbBufSize,
        out uint pcbBytesNeeded,
        out uint lpServicesReturned,
        ref uint lpResumeHandle,
        string? pszGroupName);

    private static Dictionary<string, ScmService> QueryServicesViaScm()
    {
        var dict = new Dictionary<string, ScmService>(StringComparer.OrdinalIgnoreCase);

        IntPtr scm = OpenSCManager(null, null, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero) return dict;

        try
        {
            uint bytesNeeded = 0;
            uint servicesReturned = 0;
            uint resumeHandle = 0;

            // First call to get required buffer size
            EnumServicesStatusEx(scm, 0, SERVICE_WIN32, SERVICE_STATE_ALL, IntPtr.Zero, 0, out bytesNeeded, out servicesReturned, ref resumeHandle, null);

            if (bytesNeeded > 0)
            {
                IntPtr buffer = Marshal.AllocHGlobal((int)bytesNeeded);
                try
                {
                    if (EnumServicesStatusEx(scm, 0, SERVICE_WIN32, SERVICE_STATE_ALL, buffer, bytesNeeded, out _, out servicesReturned, ref resumeHandle, null))
                    {
                        IntPtr current = buffer;
                        int structSize = Marshal.SizeOf(typeof(ENUM_SERVICE_STATUS_PROCESS));

                        for (int i = 0; i < servicesReturned; i++)
                        {
                            var status = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESS>(current);
                            if (!string.IsNullOrEmpty(status.lpServiceName))
                            {
                                dict[status.lpServiceName] = new ScmService(status.ServiceStatusProcess.dwCurrentState, status.lpDisplayName);
                            }
                            current = IntPtr.Add(current, structSize);
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }
        catch (Exception ex)
        {
            FileLogger.Default.Warning(T($"[ServicesManager] Ошибка запроса SCM: {ex.Message}"));
        }
        finally
        {
            CloseServiceHandle(scm);
        }

        return dict;
    }
    #endregion
}

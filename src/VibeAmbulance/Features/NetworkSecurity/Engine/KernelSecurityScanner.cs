using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.NetworkSecurity.Engine;

/// <summary>
/// Reads the state of the protection built into Windows. Only numeric values are used, so the display language of
/// Windows does not matter, and a value that cannot be read is reported as unknown, never as on or off.
/// </summary>
public sealed class KernelSecurityScanner
{
    private static string UnknownStatus => T("Не удалось определить");

    [DllImport("kernel32.dll")]
    private static extern int GetSystemDEPPolicy();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFirmwareType(out int firmwareType);

    // Every class is read separately: one that is missing or denied must not hide the others.
    private const string QueryScript = """
        $ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
        function Q($ns,$c,$p,$f){ try { $r = Get-CimInstance -Namespace $ns -ClassName $c -Filter $f -OperationTimeoutSec 20 | Select-Object $p; ConvertTo-Json -InputObject @($r) -Compress -Depth 3 } catch { 'null' } }
        $d = Q 'root/Microsoft/Windows/DeviceGuard' 'Win32_DeviceGuard' @('VirtualizationBasedSecurityStatus','SecurityServicesRunning','SecurityServicesConfigured')
        $m = Q 'root/Microsoft/Windows/Defender' 'MSFT_MpComputerStatus' @('AMServiceEnabled','RealTimeProtectionEnabled')
        $a = Q 'root/SecurityCenter2' 'AntiVirusProduct' @('displayName','productState')
        $b = Q 'root/cimv2/Security/MicrosoftVolumeEncryption' 'Win32_EncryptableVolume' @('ProtectionStatus','ConversionStatus') ("DriveLetter='" + $env:SystemDrive + "'")
        "{""deviceGuard"":$d,""defender"":$m,""antivirus"":$a,""bitLocker"":$b}"
        """;

    public async Task<KernelSecurityReport> ScanAsync(CancellationToken ct = default)
    {
        var result = await ProcessRunner.RunAsync("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-Command", QueryScript],
            new ProcessRunOptions { Timeout = TimeSpan.FromSeconds(90), Encoding = OutputEncodingMode.Utf8 }, ct).ConfigureAwait(false);

        var platform = PlatformState.Parse(result.StdOut);
        if (platform is null)
            FileLogger.Default.Warning(T($"[KernelSecurityScanner] Состояние защиты не прочитано: {result.StartError ?? result.StdErr}"));
        platform ??= new PlatformState(null, null, null, null);

        var secureBoot = CheckSecureBoot();
        var hvci = EvaluateHvci(platform.DeviceGuard);
        var dep = CheckDepPolicy();
        var antivirus = EvaluateAntivirus(platform.DefenderRealtime, platform.Antivirus);
        var bitLocker = EvaluateBitLocker(platform.BitLocker);

        return new KernelSecurityReport(
            secureBoot.Enabled, secureBoot.Status, secureBoot.Detail,
            hvci.Enabled, hvci.Status, hvci.Detail,
            dep.Enabled, dep.Status, dep.Detail,
            antivirus.Enabled, antivirus.Status, antivirus.Detail,
            bitLocker.Enabled, bitLocker.Status, bitLocker.Detail);
    }

    public (bool? Enabled, string Status, string Detail) CheckSecureBoot()
    {
        int? value = null;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            if (key?.GetValue("UEFISecureBootEnabled") is int number) value = number;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or System.IO.IOException) { }

        const int legacyBios = 1;
        return EvaluateSecureBoot(value, GetFirmwareType(out int firmware) && firmware == legacyBios);
    }

    internal static (bool? Enabled, string Status, string Detail) EvaluateSecureBoot(int? registryValue, bool isLegacyBios) => registryValue switch
    {
        1 => (true, T("Включена"), T("До запуска Windows загружаются только подписанные загрузчики.")),
        0 => (false, T("Выключена"), T("Включается в настройках UEFI (BIOS) материнской платы.")),
        _ when isLegacyBios => (null, T("Недоступна"), T("Компьютер загружен в режиме обычного BIOS, в нём безопасной загрузки нет.")),
        _ => (null, UnknownStatus, T("Windows не сообщила состояние безопасной загрузки.")),
    };

    public (bool? Enabled, string Status, string Detail) CheckDepPolicy() => EvaluateDep(GetSystemDEPPolicy());

    internal static (bool? Enabled, string Status, string Detail) EvaluateDep(int policy) => policy switch
    {
        0 => (false, T("Выключена"), T("Защита от запуска кода из области данных отключена для всей системы (параметр загрузки nx).")),
        1 => (true, T("Включена для всех"), T("Работает для всех программ, исключения невозможны.")),
        2 => (true, T("Включена"), T("Работает для Windows и всех 64-разрядных программ. Это стандартная настройка.")),
        3 => (true, T("Включена"), T("Работает для всех программ, кроме добавленных в исключения.")),
        _ => (null, UnknownStatus, T("Windows не сообщила политику DEP.")),
    };

    internal static (bool? Enabled, string Status, string Detail) EvaluateHvci(DeviceGuardState? state)
    {
        const int hypervisorCodeIntegrity = 2;
        const int running = 2;

        if (state is null) return (null, UnknownStatus, T("Windows не сообщила состояние целостности памяти."));
        if (state.ServicesRunning.Contains(hypervisorCodeIntegrity))
            return (true, T("Включена"), T("Целостность памяти работает: в ядро Windows попадает только проверенный код."));
        if (state.ServicesConfigured.Contains(hypervisorCodeIntegrity))
            return (false, T("Настроена, но не работает"), T("Включится после перезагрузки. Если не включилась, мешает несовместимый драйвер или выключенная виртуализация."));
        return (false, T("Выключена"), state.VbsStatus == running
            ? T("Виртуализация для защиты работает, но целостность памяти выключена. Включается в «Безопасность Windows» → «Безопасность устройства» → «Изоляция ядра».")
            : T("Включается в «Безопасность Windows» → «Безопасность устройства» → «Изоляция ядра»."));
    }

    internal static (bool? Enabled, string Status, string Detail) EvaluateAntivirus(bool? defenderRealtime, IReadOnlyList<AntivirusProduct>? products)
    {
        if (defenderRealtime == true)
            return (true, T("Включена (Microsoft Defender)"), T("Файлы проверяются при открытии и загрузке."));

        var active = products?.FirstOrDefault(p => p.IsOn);
        if (active is not null)
            return (true, T($"Включена ({active.Name})"), T("Файлы проверяет этот антивирус, о своей работе он сообщает Windows сам."));

        if (defenderRealtime == false && products is not null)
            return (false, T("Выключена"), T("Защита в реальном времени в Microsoft Defender выключена, другой работающий антивирус не найден."));
        if (defenderRealtime == false)
            return (null, UnknownStatus, T("Microsoft Defender выключен, а есть ли другой антивирус, Windows не сообщила."));
        return products is { Count: > 0 }
            ? (false, T("Выключена"), T($"Антивирус {products[0].Name} сообщает, что защита выключена."))
            : (null, UnknownStatus, T("Windows не сообщила состояние антивируса."));
    }

    internal static (bool? Enabled, string Status, string Detail) EvaluateBitLocker((int? Protection, int? Conversion)? volume) => volume switch
    {
        (1, _) => (true, T("Включено"), T("Системный диск зашифрован, без ключа его не прочитать.")),
        (0, 0) => (false, T("Выключено"), T("Системный диск не зашифрован: при краже компьютера файлы можно прочитать.")),
        (0, 2) => (false, T("Идёт шифрование"), T("Защита заработает, когда шифрование закончится.")),
        (0, 3) => (false, T("Идёт расшифровка"), T("Системный диск расшифровывается, защиты нет.")),
        (0, 1 or 4 or 5) => (false, T("Приостановлено"), T("Диск зашифрован, но защита приостановлена: ключ лежит на диске открыто.")),
        _ => (null, UnknownStatus, T("Windows не сообщила состояние шифрования. Нужны права администратора.")),
    };
}

internal sealed record DeviceGuardState(int? VbsStatus, IReadOnlyList<int> ServicesRunning, IReadOnlyList<int> ServicesConfigured);

internal sealed record AntivirusProduct(string Name, int State)
{
    // Security Center packs the state into a number; the second byte is 0x10 or 0x11 while the protection runs.
    public bool IsOn => ((State >> 8) & 0xF0) == 0x10;
}

/// <summary>Answers of the four WMI classes; null means that the class could not be read.</summary>
internal sealed record PlatformState(
    DeviceGuardState? DeviceGuard,
    bool? DefenderRealtime,
    IReadOnlyList<AntivirusProduct>? Antivirus,
    (int? Protection, int? Conversion)? BitLocker)
{
    public static PlatformState? Parse(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;

            DeviceGuardState? deviceGuard = First(root, "deviceGuard") is { } guard
                ? new(Number(guard, "VirtualizationBasedSecurityStatus"), Numbers(guard, "SecurityServicesRunning"), Numbers(guard, "SecurityServicesConfigured"))
                : null;

            bool? defender = First(root, "defender") is { } mp && mp.TryGetProperty("RealTimeProtectionEnabled", out var realtime)
                ? realtime.ValueKind switch { JsonValueKind.True => true, JsonValueKind.False => false, _ => null }
                : null;

            List<AntivirusProduct>? antivirus = root.GetProperty("antivirus") is { ValueKind: JsonValueKind.Array } products
                ? products.EnumerateArray()
                    .Where(p => p.ValueKind == JsonValueKind.Object)
                    .Select(p => new AntivirusProduct(p.GetProperty("displayName").GetString() ?? T("Без названия"), Number(p, "productState") ?? 0))
                    .ToList()
                : null;

            (int?, int?)? bitLocker = First(root, "bitLocker") is { } volume
                ? (Number(volume, "ProtectionStatus"), Number(volume, "ConversionStatus"))
                : null;

            return new PlatformState(deviceGuard, defender, antivirus, bitLocker);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return null;
        }
    }

    private static JsonElement? First(JsonElement root, string name)
        => root.GetProperty(name) is { ValueKind: JsonValueKind.Array } array && array.GetArrayLength() > 0 && array[0].ValueKind == JsonValueKind.Object
            ? array[0] : null;

    private static int? Number(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int number) ? number : null;

    private static List<int> Numbers(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array
            ? value.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.Number).Select(v => v.GetInt32()).ToList() : [];
}

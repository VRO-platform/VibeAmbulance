using System.Runtime.InteropServices;
using System.Security;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Audit.Engine;

/// <summary>Shared by the checks: a value that cannot be read is shown as such, never as "all right".</summary>
internal static class Probe
{
    public static object? Read(string keyPath, string name, RegistryHive hive = RegistryHive.LocalMachine)
    {
        using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
        using var key = root.OpenSubKey(keyPath, writable: false);
        return key?.GetValue(name);
    }

    public static bool KeyExists(string keyPath)
    {
        using var key = Registry.LocalMachine.OpenSubKey(keyPath, writable: false);
        return key != null;
    }

    public static string SystemFile(params string[] parts) =>
        Path.Combine([Environment.GetFolderPath(Environment.SpecialFolder.System), .. parts]);

    public static void Add(this List<AuditFinding> findings, string section, string name, Func<AuditFinding> check)
    {
        try
        {
            findings.Add(check());
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException or DllNotFoundException or EntryPointNotFoundException)
        {
            FileLogger.Default.Warning($"[Audit] {name}: {ex.Message}");
            findings.Add(new AuditFinding(section, name, T("Не удалось проверить"), AuditStatus.Info, ex.Message));
        }
    }
}

public sealed class SystemAuditCheck : IAuditCheck
{
    private const string CurrentVersion = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    public string Section => T("Система");
    public bool IsSlow => false;

    [DllImport("slwga.dll")]
    private static extern int SLIsGenuineLocal(in Guid applicationId, out int state, IntPtr uiOptions);

    public Task<IReadOnlyList<AuditFinding>> RunAsync(IProgress<string> log, CancellationToken ct) => Task.Run<IReadOnlyList<AuditFinding>>(() =>
    {
        var findings = new List<AuditFinding>();
        log.Report(T("Проверка сведений об операционной системе..."));

        findings.Add(Section, T("Версия и выпуск Windows"), () =>
        {
            string product = ProductName(Probe.Read(CurrentVersion, "ProductName") as string, Environment.OSVersion.Version.Build);
            string version = (Probe.Read(CurrentVersion, "DisplayVersion") ?? Probe.Read(CurrentVersion, "ReleaseId"))?.ToString() ?? T("неизвестна");
            return new AuditFinding(Section, T("Версия и выпуск Windows"), T($"{product} (версия {version})"),
                AuditStatus.Ok, T("Выпуск и версия установленной операционной системы"));
        });

        findings.Add(Section, T("Номер сборки (Build)"), () =>
        {
            string build = $"{Environment.OSVersion.Version.Build}.{Probe.Read(CurrentVersion, "UBR") ?? 0}";
            return new AuditFinding(Section, T("Номер сборки (Build)"), build, AuditStatus.Ok, T($"Текущая сборка Windows: {build}"));
        });

        findings.Add(new AuditFinding(Section, T("Разрядность ОС"), RuntimeInformation.OSArchitecture switch
        {
            Architecture.X64 => T("64-разрядная (x64)"),
            Architecture.Arm64 => T("64-разрядная (ARM64)"),
            Architecture.X86 => T("32-разрядная (x86)"),
            var other => other.ToString()
        }, AuditStatus.Ok, T("Архитектура процессора и ОС")));

        findings.Add(new AuditFinding(Section, T("Имя компьютера"), Environment.MachineName, AuditStatus.Ok, T("Сетевое имя рабочей станции")));

        findings.Add(Section, T("Активация Windows"), () =>
        {
            int result = SLIsGenuineLocal(new Guid("55c92734-d682-4d71-983e-d6ec3f16059f"), out int state, IntPtr.Zero);
            return (result, state) switch
            {
                (0, 0) => new AuditFinding(Section, T("Активация Windows"), T("Активирована"), AuditStatus.Ok, T("Windows сообщает о действующей лицензии.")),
                (0, 1 or 2) => new AuditFinding(Section, T("Активация Windows"), T("Не активирована"), AuditStatus.Warning,
                    T("Windows сообщает, что действующей лицензии нет."), T("Откройте «Параметры → Активация» и активируйте Windows.")),
                _ => new AuditFinding(Section, T("Активация Windows"), T("Не удалось проверить"), AuditStatus.Info,
                    T($"Служба лицензирования Windows не ответила (код 0x{result:X8})."))
            };
        });

        return findings;
    }, ct);

    /// <summary>Windows 11 still calls itself "Windows 10" in the registry; the build number tells them apart.</summary>
    internal static string ProductName(string? registryName, int build) =>
        build >= 22000 ? (registryName ?? "Windows 11").Replace("Windows 10", "Windows 11") : registryName ?? "Windows";
}

public sealed class GroupPolicyAuditCheck : IAuditCheck
{
    public string Section => T("Групповые политики и безопасность");
    public bool IsSlow => false;

    public static string AntivirusName => T("Антивирусная защита");
    private const uint AntivirusProvider = 4;

    [DllImport("wscapi.dll")]
    private static extern int WscGetSecurityProviderHealth(uint providers, out int health);

    public Task<IReadOnlyList<AuditFinding>> RunAsync(IProgress<string> log, CancellationToken ct) => Task.Run<IReadOnlyList<AuditFinding>>(() =>
    {
        var findings = new List<AuditFinding>();
        log.Report(T("Анализ политик безопасности и групповых политик в реестре..."));

        findings.Add(Section, T("Политика телеметрии (AllowTelemetry)"), () => Telemetry(
            Probe.Read(@"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry") as int?, TelemetryPolicy.LowestLevel));

        findings.Add(Section, T("Защитник Windows (политика)"), () =>
        {
            const string policy = @"SOFTWARE\Policies\Microsoft\Windows Defender";
            bool blocked = Probe.Read(policy, "DisableAntiSpyware") is 1 || Probe.Read(policy, "DisableAntiVirus") is 1 ||
                           Probe.Read(policy + @"\Real-Time Protection", "DisableRealtimeMonitoring") is 1;
            return blocked
                ? new AuditFinding(Section, T("Защитник Windows (политика)"), T("Запрещён политикой"), AuditStatus.Warning,
                    T("В политиках задан запрет Microsoft Defender."),
                    T("Если другого антивируса нет, снимите запрет."), AuditFixes.Defender)
                : new AuditFinding(Section, T("Защитник Windows (политика)"), T("Не запрещён"), AuditStatus.Ok, T("Запрета Microsoft Defender в политиках нет."));
        });

        // Windows itself knows whether any antivirus protects the computer, also when it is not Defender.
        findings.Add(Section, AntivirusName, () =>
        {
            int result = WscGetSecurityProviderHealth(AntivirusProvider, out int health);
            return (result, health) switch
            {
                (0, 0) => new AuditFinding(Section, AntivirusName, T("Включена"), AuditStatus.Ok, T("Центр безопасности Windows сообщает, что антивирус работает.")),
                (0, 1) => new AuditFinding(Section, AntivirusName, T("Не отслеживается"), AuditStatus.Info, T("Центр безопасности Windows не следит за антивирусом.")),
                (0, _) => new AuditFinding(Section, AntivirusName, T("Требует внимания"), AuditStatus.Problem,
                    T("Центр безопасности Windows сообщает, что антивирус отключён или устарел."), T("Откройте «Безопасность Windows → Защита от вирусов и угроз».")),
                _ => new AuditFinding(Section, AntivirusName, T("Не удалось проверить"), AuditStatus.Info, T("Центр безопасности Windows не отвечает."))
            };
        });

        findings.Add(Section, T("Контроль учетных записей (UAC)"), () =>
        {
            const string policy = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
            if (Probe.Read(policy, "EnableLUA") is 0)
                return new AuditFinding(Section, T("Контроль учетных записей (UAC)"), T("Отключен (EnableLUA = 0)"), AuditStatus.Warning,
                    T("Программы администратора получают полные права без предупреждения."), T("Включите UAC, чтобы программы не меняли систему незаметно."), AuditFixes.Uac);
            if (Probe.Read(policy, "ConsentPromptBehaviorAdmin") is 0)
                return new AuditFinding(Section, T("Контроль учетных записей (UAC)"), T("Включен, но никогда не спрашивает"), AuditStatus.Warning,
                    T("Запросы на повышение прав для администраторов подтверждаются без вопроса."), T("Верните обычный режим запросов."), AuditFixes.Uac);
            return new AuditFinding(Section, T("Контроль учетных записей (UAC)"), T("Включен"), AuditStatus.Ok, T("Windows спрашивает разрешение, когда программе нужны права администратора."));
        });

        findings.Add(Section, T("Автообновление Windows (AU)"), () => Probe.Read(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate") is 1
            ? new AuditFinding(Section, T("Автообновление Windows (AU)"), T("Отключено политикой (NoAutoUpdate = 1)"), AuditStatus.Warning,
                T("Windows не ищет и не устанавливает обновления сама."), T("Снимите запрет или проверяйте обновления вручную."), AuditFixes.AutoUpdate)
            : new AuditFinding(Section, T("Автообновление Windows (AU)"), T("Не запрещено"), AuditStatus.Ok, T("Запрета автоматических обновлений в политиках нет.")));

        findings.Add(Section, T("Поиск в Интернете в меню Пуск"), () =>
        {
            bool off = Probe.Read(@"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch") is 1 ||
                       Probe.Read(@"SOFTWARE\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", RegistryHive.CurrentUser) is 1;
            return off
                ? new AuditFinding(Section, T("Поиск в Интернете в меню Пуск"), T("Отключен политикой"), AuditStatus.Ok, T("Меню «Пуск» ищет только на этом компьютере."))
                : new AuditFinding(Section, T("Поиск в Интернете в меню Пуск"), T("Не ограничен политикой"), AuditStatus.Info,
                    T("Запросы из меню «Пуск» могут отправляться в Bing. Это обычная настройка Windows."), null, AuditFixes.WebSearch);
        });

        findings.Add(Section, T("Удаленный рабочий стол (RDP)"), () =>
        {
            string name = T("Удаленный рабочий стол (RDP)");
            const string policy = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
            // A policy wins over the setting.
            object? denied = Probe.Read(policy, "fDenyTSConnections") ?? Probe.Read(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
            if (denied is not 0) return new AuditFinding(Section, name, T("Отключен"), AuditStatus.Ok, T("Входящие подключения к удалённому рабочему столу запрещены."));

            object? nla = Probe.Read(policy, "UserAuthentication") ?? Probe.Read(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication");
            return nla is 1
                ? new AuditFinding(Section, name, T("Включен (с проверкой NLA)"), AuditStatus.Ok, T("Перед подключением Windows проверяет имя и пароль (NLA)."))
                : new AuditFinding(Section, name, T("Включен без проверки подлинности (NLA)"), AuditStatus.Warning,
                    T("Экран входа доступен любому, кто может подключиться к этому компьютеру по сети."), T("Включите проверку подлинности на уровне сети (NLA)."), AuditFixes.RdpNla);
        });

        findings.Add(Section, T("Политика выполнения PowerShell"), () =>
        {
            string name = T("Политика выполнения PowerShell");
            string? fromPolicy = Probe.Read(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell", "ExecutionPolicy") as string;
            string? own = Probe.Read(@"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", "ExecutionPolicy") as string;
            string? effective = fromPolicy ?? own;
            string source = fromPolicy != null ? T(", задана групповой политикой") : "";
            return effective?.ToUpperInvariant() is "UNRESTRICTED" or "BYPASS"
                ? new AuditFinding(Section, name, $"{effective}{source}", AuditStatus.Warning,
                    T("Скрипты из Интернета запускаются без проверки подписи."),
                    fromPolicy != null ? T("Измените групповую политику «Включить выполнение сценариев».") : T("Переведите политику в режим RemoteSigned."),
                    fromPolicy != null ? null : AuditFixes.PowerShell)
                : new AuditFinding(Section, name, $"{effective ?? T("По умолчанию")}{source}", AuditStatus.Ok, T("Неподписанные скрипты из Интернета не запускаются."));
        });

        findings.Add(Section, T("Фильтр Windows SmartScreen"), () =>
        {
            string name = T("Фильтр Windows SmartScreen");
            object? policy = Probe.Read(@"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen");
            bool off = policy is 0 || policy is null &&
                "Off".Equals(Probe.Read(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled") as string, StringComparison.OrdinalIgnoreCase);
            return off
                ? new AuditFinding(Section, name, T("Отключен"), AuditStatus.Warning, T("Windows не предупреждает о неизвестных программах, загруженных из Интернета."), T("Включите SmartScreen."), AuditFixes.SmartScreen)
                : new AuditFinding(Section, name, T("Включен"), AuditStatus.Ok, T("Windows предупреждает о неизвестных программах, загруженных из Интернета."));
        });

        findings.Add(Section, T("Автозапуск со съемных носителей (USB)"), () =>
        {
            string name = T("Автозапуск со съемных носителей (USB)");
            const int removable = 0x04;
            return Probe.Read(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun") is int bits && (bits & removable) != 0
                ? new AuditFinding(Section, name, T("Запрещён политикой"), AuditStatus.Ok, T("Окно автозапуска для съёмных дисков не появляется."))
                : new AuditFinding(Section, name, T("Не запрещён политикой"), AuditStatus.Info,
                    T("Windows сама не запускает программы с флешек, но может показать окно автозапуска с выбором действия."), T("При желании автозапуск можно запретить полностью."), AuditFixes.AutoRun);
        });

        return findings;
    }, ct);

    /// <param name="lowest">The lowest level this edition of Windows really applies.</param>
    internal static AuditFinding Telemetry(int? level, int lowest)
    {
        string section = T("Групповые политики и безопасность"), name = T("Политика телеметрии (AllowTelemetry)");
        if (level is not { } value)
            return new AuditFinding(section, name, T("Не задана"), AuditStatus.Info,
                T("Объём диагностических данных выбран в «Параметры → Конфиденциальность»."), null, AuditFixes.Telemetry);

        string text = value switch
        {
            0 when lowest == 0 => T("Диагностические данные отключены (0)"),
            0 => T("0, действует как 1 — только обязательные данные"),
            1 => T("Только обязательные данные (1)"),
            2 => T("Расширенные данные (2)"),
            3 => T("Все данные (3)"),
            _ => $"{value}"
        };
        return value <= lowest
            ? new AuditFinding(section, name, text, AuditStatus.Ok, lowest == 0 || value == 1
                ? T("Задан наименьший объём диагностических данных для этого выпуска Windows.")
                : T("Полностью отключить диагностические данные можно только в выпусках Enterprise, Education и Server."))
            : new AuditFinding(section, name, text, AuditStatus.Info, T("Объём диагностических данных можно сократить."), null, AuditFixes.Telemetry);
    }
}

public sealed class WindowsComponentsAuditCheck : IAuditCheck
{
    public string Section => T("Компоненты Windows");
    public bool IsSlow => false;

    public Task<IReadOnlyList<AuditFinding>> RunAsync(IProgress<string> log, CancellationToken ct) => Task.Run<IReadOnlyList<AuditFinding>>(() =>
    {
        var findings = new List<AuditFinding>();
        log.Report(T("Проверка присутствующих и отсутствующих компонентов Windows..."));

        findings.Add(Section, T("Microsoft Store (Магазин приложений)"), () =>
        {
            using var apps = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications");
            bool found = apps?.GetSubKeyNames().Any(k => k.StartsWith("Microsoft.WindowsStore_", StringComparison.OrdinalIgnoreCase)) == true ||
                         Directory.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Packages\Microsoft.WindowsStore_8wekyb3d8bbwe"));
            return new AuditFinding(Section, T("Microsoft Store (Магазин приложений)"), found ? T("Присутствует") : T("Отсутствует"),
                found ? AuditStatus.Ok : AuditStatus.Missing,
                found ? T("Магазин Windows установлен.") : T("Microsoft Store не найден. В выпусках LTSC и Server его нет изначально."));
        });

        findings.Add(Section, T("Браузер Microsoft Edge"), () =>
        {
            bool found = new[] { Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.ProgramFiles }
                .Any(folder => File.Exists(Path.Combine(Environment.GetFolderPath(folder), @"Microsoft\Edge\Application\msedge.exe")));
            return Presence(T("Браузер Microsoft Edge"), found, T("Браузер Edge установлен."), T("Edge не установлен."));
        });

        findings.Add(Section, T("Подсистема Linux (WSL)"), () => Presence(T("Подсистема Linux (WSL)"),
            File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WSL", "wsl.exe")) || Probe.KeyExists(@"SYSTEM\CurrentControlSet\Services\LxssManager"),
            T("Можно запускать дистрибутивы Linux."), T("Компонент WSL не установлен.")));

        findings.Add(Section, T("Песочница Windows (Windows Sandbox)"), () => Presence(T("Песочница Windows (Windows Sandbox)"),
            File.Exists(Probe.SystemFile("WindowsSandbox.exe")), T("Программы можно запускать в изолированной среде."), T("Компонент песочницы не установлен.")));

        findings.Add(Section, T("Устаревший протокол SMBv1"), () =>
        {
            string name = T("Устаревший протокол SMBv1");
            // The drivers are on disk only while the Windows feature is installed.
            bool client = File.Exists(Probe.SystemFile("drivers", "mrxsmb10.sys")) && Probe.Read(@"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start") is not 4;
            bool server = File.Exists(Probe.SystemFile("drivers", "srv.sys")) && Probe.Read(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1") is not 0;
            if (!client && !server) return new AuditFinding(Section, name, T("Отключен"), AuditStatus.Ok, T("Уязвимый протокол SMBv1 не работает."));

            string which = client && server ? T("Включен") : client ? T("Включен для исходящих подключений") : T("Включен для входящих подключений");
            return new AuditFinding(Section, name, which, AuditStatus.Warning, T("Через уязвимости SMBv1 распространялись вирусы WannaCry и NotPetya."),
                T("Отключите SMBv1, если им не пользуется старый сетевой диск, принтер или сканер."), AuditFixes.Smb1);
        });

        findings.Add(Section, T("Telnet Клиент"), () => Presence(T("Telnet Клиент"), File.Exists(Probe.SystemFile("telnet.exe")),
            T("Telnet передаёт данные и пароли открытым текстом. Если вы им не пользуетесь, отключите его в компонентах Windows."), T("Клиент Telnet не установлен.")));

        findings.Add(Section, T("TFTP Клиент"), () => Presence(T("TFTP Клиент"), File.Exists(Probe.SystemFile("tftp.exe")),
            T("TFTP передаёт файлы без пароля. Если вы им не пользуетесь, отключите его в компонентах Windows."), T("Клиент TFTP не установлен.")));

        findings.Add(Section, T("DirectPlay (компонент DirectX)"), () =>
        {
            // While the feature is off, Windows keeps an 8 KB placeholder in place of the real library (over 200 KB).
            var library = new FileInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86), "dplayx.dll"));
            return Presence(T("DirectPlay (компонент DirectX)"), library is { Exists: true, Length: > 64 * 1024 },
                T("Доступен старым сетевым играм."), T("Нужен только некоторым старым играм."));
        });

        findings.Add(Section, T(".NET Framework 3.5 (включая 2.0)"), () => Presence(T(".NET Framework 3.5 (включая 2.0)"),
            Probe.Read(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5", "Install") is 1,
            T("Доступен старым программам."), T("Может понадобиться старым программам.")));

        findings.Add(Section, T("OpenSSH Клиент"), () => Presence(T("OpenSSH Клиент"), File.Exists(Probe.SystemFile("OpenSSH", "ssh.exe")),
            T("Консольный клиент SSH готов к работе."), T("Клиент OpenSSH не установлен.")));

        findings.Add(Section, "Visual C++ 2015-2022 Redistributable (x64)", () =>
        {
            const string runtime = @"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\X64";
            bool found = Probe.Read(runtime, "Installed") is 1;
            return new AuditFinding(Section, "Visual C++ 2015-2022 Redistributable (x64)",
                found ? T($"Установлен ({Probe.Read(runtime, "Version") ?? "v14"})") : T("Отсутствует"), found ? AuditStatus.Ok : AuditStatus.Missing,
                found ? T("Библиотеки Visual C++ установлены.") : T("Без этих библиотек не запускаются многие программы и игры. Установить их можно в окне «Компоненты»."));
        });

        return findings;
    }, ct);

    private AuditFinding Presence(string name, bool found, string whenFound, string whenMissing) =>
        new(Section, name, found ? T("Установлено") : T("Не установлено"), AuditStatus.Info, found ? whenFound : whenMissing);
}

public sealed class WindowsUpdateAuditCheck : IAuditCheck
{
    public string Section => T("Обновления Windows");
    public bool IsSlow => false;

    public Task<IReadOnlyList<AuditFinding>> RunAsync(IProgress<string> log, CancellationToken ct) => Task.Run<IReadOnlyList<AuditFinding>>(() =>
    {
        var findings = new List<AuditFinding>();
        log.Report(T("Проверка статуса Центра обновлений и исправлений..."));

        findings.Add(Section, T("Служба обновления (wuauserv)"), () =>
        {
            string name = T("Служба обновления (wuauserv)");
            return Probe.Read(@"SYSTEM\CurrentControlSet\Services\wuauserv", "Start") switch
            {
                4 => new AuditFinding(Section, name, T("Отключена"), AuditStatus.Warning, T("Пока служба отключена, Windows не получает обновления безопасности."), T("Включите службу обновления."), AuditFixes.UpdateService),
                3 => new AuditFinding(Section, name, T("Запускается по необходимости"), AuditStatus.Ok, T("Обычная настройка: Windows сама запускает службу, когда она нужна.")),
                2 => new AuditFinding(Section, name, T("Запускается автоматически"), AuditStatus.Ok, T("Служба обновления доступна.")),
                _ => new AuditFinding(Section, name, T("Служба не найдена"), AuditStatus.Problem, T("Службы обновления нет в системе, обновления не устанавливаются."))
            };
        });

        findings.Add(Section, T("Требуется перезагрузка после обновлений"), () =>
        {
            string name = T("Требуется перезагрузка после обновлений");
            var reasons = PendingReboot.Reasons();
            return reasons.Count > 0
                ? new AuditFinding(Section, name, T("Да, требуется перезагрузка"), AuditStatus.Info,
                    T($"Windows закончит установку после перезагрузки ({string.Join(", ", reasons)}). Это обычное состояние."), T("Перезагрузите компьютер, когда будет удобно."), AuditFixes.Reboot)
                : new AuditFinding(Section, name, T("Нет"), AuditStatus.Ok, T("Незаконченных установок нет."));
        });

        findings.Add(Section, T("Пакеты исправлений (KB)"), () =>
        {
            const int installed = 112; // CurrentState of the servicing stack
            using var packages = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages");
            int count = (packages?.GetSubKeyNames() ?? []).Count(name =>
            {
                if (!name.StartsWith("Package_for_KB", StringComparison.OrdinalIgnoreCase) && !name.StartsWith("Package_for_RollupFix", StringComparison.OrdinalIgnoreCase)) return false;
                using var package = packages!.OpenSubKey(name);
                return package?.GetValue("CurrentState") is installed;
            });
            return new AuditFinding(Section, T("Пакеты исправлений (KB)"), $"{count}", AuditStatus.Info, T("Столько пакетов обновлений сейчас установлено в Windows."));
        });

        return findings;
    }, ct);
}

public sealed class ServicesAndStartupAuditCheck : IAuditCheck
{
    public string Section => T("Службы и автозагрузка");
    public bool IsSlow => false;

    public Task<IReadOnlyList<AuditFinding>> RunAsync(IProgress<string> log, CancellationToken ct) => Task.Run<IReadOnlyList<AuditFinding>>(() =>
    {
        var findings = new List<AuditFinding>();
        log.Report(T("Анализ автозагрузки и сторонних служб..."));

        findings.Add(Section, T("Программ в автозагрузке (Реестр)"), () =>
        {
            const string explorer = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\";
            var items = EnabledStartup(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", explorer + "Run").Select(n => T($"[Пользователь] {n}"))
                .Concat(EnabledStartup(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", explorer + "Run").Select(n => T($"[Система] {n}")))
                .Concat(EnabledStartup(RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", explorer + "Run32").Select(n => T($"[Система] {n}")))
                .ToList();
            bool many = items.Count > 10;
            return new AuditFinding(Section, T("Программ в автозагрузке (Реестр)"), T($"{items.Count} шт."), many ? AuditStatus.Warning : AuditStatus.Ok,
                items.Count > 0 ? string.Join(", ", items) : T("Включённых программ в автозагрузке нет."),
                many ? T("Много программ в автозагрузке замедляет включение компьютера. Отключите лишние в окне «Автозагрузка».") : null);
        });

        findings.Add(Section, T("Фоновые серверные службы"), () =>
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            string[] servers = ["postgresql", "pemhttpd", "sqlwriter", "mssql"];
            var found = (services?.GetSubKeyNames() ?? []).Where(name => servers.Any(s => name.Contains(s, StringComparison.OrdinalIgnoreCase))).Select(name =>
            {
                using var service = services!.OpenSubKey(name);
                string mode = service?.GetValue("Start") switch { 2 => T("автоматически"), 3 => T("вручную"), 4 => T("отключена"), _ => T("иначе") };
                return $"{service?.GetValue("DisplayName") ?? name} [{mode}]";
            }).ToList();
            return new AuditFinding(Section, T("Фоновые серверные службы"), $"{found.Count}", AuditStatus.Info,
                found.Count > 0 ? string.Join("; ", found) : T("Серверы баз данных не найдены."),
                found.Count > 0 ? T("Если они нужны не всегда, смените тип запуска на «Вручную».") : null);
        });

        return findings;
    }, ct);

    /// <summary>Run entries without those switched off in the Task Manager (first byte of the approval is odd).</summary>
    private static List<string> EnabledStartup(RegistryHive hive, string runPath, string approvedPath)
    {
        using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
        using var run = root.OpenSubKey(runPath, writable: false);
        using var approved = root.OpenSubKey(approvedPath, writable: false);
        return (run?.GetValueNames() ?? [])
            .Where(name => name.Length > 0 && !(approved?.GetValue(name) is byte[] { Length: > 0 } state && (state[0] & 1) == 1))
            .ToList();
    }
}

public sealed class IntegrityAndDisksAuditCheck : IAuditCheck
{
    public static string ComponentStoreName => T("Целостность хранилища компонентов (DISM)");

    private readonly ToolRunner _run;

    public string Section => T("Диски и целостность");
    public bool IsSlow { get; }

    public IntegrityAndDisksAuditCheck(bool isSlow = false) : this(isSlow, ComponentStore.DefaultRunner)
    {
    }

    internal IntegrityAndDisksAuditCheck(bool isSlow, ToolRunner run)
    {
        IsSlow = isSlow;
        _run = run;
    }

    public async Task<IReadOnlyList<AuditFinding>> RunAsync(IProgress<string> log, CancellationToken ct)
    {
        var findings = new List<AuditFinding>();
        log.Report(T("Проверка дисковых накопителей..."));

        foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed))
        {
            findings.Add(Section, T($"Диск {drive.Name}"), () => drive.IsReady && drive.TotalSize > 0
                ? DiskSpace(T($"Диск {drive.Name} ({drive.DriveFormat})"), drive.VolumeLabel, drive.AvailableFreeSpace, drive.TotalSize)
                : new AuditFinding(Section, T($"Диск {drive.Name}"), T("Недоступен"), AuditStatus.Info, T("Диск не готов: он зашифрован, не отформатирован или отключён.")));
        }

        // Slow DISM check only if explicitly requested
        if (IsSlow)
        {
            var (state, message) = await ComponentStore.ScanAsync(_run, log, ct).ConfigureAwait(false);
            findings.Add(state switch
            {
                ComponentStoreState.Healthy => new AuditFinding(Section, ComponentStoreName, T("Повреждений не обнаружено"), AuditStatus.Ok, message),
                ComponentStoreState.Repairable => new AuditFinding(Section, ComponentStoreName, T("Обнаружены повреждения"), AuditStatus.Warning, message, T("Запустите восстановление компонентов."), AuditFixes.ComponentStore),
                ComponentStoreState.NotRepairable => new AuditFinding(Section, ComponentStoreName, T("Повреждено, не восстанавливается"), AuditStatus.Problem, message),
                _ => new AuditFinding(Section, ComponentStoreName, T("Не удалось проверить"), AuditStatus.Error, message)
            });
        }

        return findings;
    }

    /// <summary>A percentage alone would call 400 free gigabytes on a large disk a problem, so the absolute size counts too.</summary>
    internal AuditFinding DiskSpace(string name, string label, long free, long total)
    {
        const double gb = 1024.0 * 1024 * 1024;
        double percent = free * 100.0 / total;
        AuditStatus status = percent < 10 && free < 20 * gb ? AuditStatus.Problem
            : percent < 15 && free < 50 * gb ? AuditStatus.Warning
            : AuditStatus.Ok;
        return new AuditFinding(Section, name, T($"Свободно {free / gb:0.#} ГБ из {total / gb:0.#} ГБ ({percent:0.#}%)"), status,
            string.IsNullOrWhiteSpace(label) ? T("Локальный диск") : T($"Локальный диск «{label}»"),
            status == AuditStatus.Ok ? null : T("На диске мало места. Освободите его на странице «Очистка диска»."));
    }
}

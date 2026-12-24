using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Components.Engine;

public sealed partial class ComponentsManager
{
    [GeneratedRegex(@"^[a-zA-Z0-9_\-\.~]+\z", RegexOptions.Compiled)]
    private static partial Regex ValidFeatureNameRegex();

    [GeneratedRegex(@"^[a-zA-Z0-9_\-\.]+\z", RegexOptions.Compiled)]
    private static partial Regex ValidPackageNameRegex();

    public static bool IsValidFeatureName(string? featureName)
    {
        if (string.IsNullOrWhiteSpace(featureName) || featureName.Length > 256) return false;
        return ValidFeatureNameRegex().IsMatch(featureName);
    }

    public static bool IsValidPackageName(string? packageName)
    {
        if (string.IsNullOrWhiteSpace(packageName) || packageName.Length > 256) return false;
        return ValidPackageNameRegex().IsMatch(packageName);
    }

    private static readonly List<OptionalFeatureItem> KnownFeaturesCatalog = new()
    {
        new OptionalFeatureItem
        {
            FeatureName = "NetFx3",
            DisplayName = T(".NET Framework 3.5 (включает 2.0 и 3.0)"),
            Description = T("Необходим для запуска многих классических приложений, старых игр и служебных утилит Windows."),
            Category = T("Система"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "Microsoft-Windows-Subsystem-Linux",
            DisplayName = T("Подсистема Windows для Linux (WSL)"),
            Description = T("Позволяет разработчикам запускать окружение GNU/Linux (Ubuntu, Debian и др.) непосредственно в Windows."),
            Category = T("Разработка"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "VirtualMachinePlatform",
            DisplayName = T("Платформа виртуальных машин"),
            Description = T("Базовые службы виртуализации Hyper-V для поддержки WSL2 и эмуляторов мобильных систем."),
            Category = T("Виртуализация"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "Microsoft-Hyper-V-All",
            DisplayName = T("Hyper-V (Гипервизор и управление)"),
            Description = T("Аппаратная виртуализация Microsoft для создания и запуска полноценных виртуальных машин."),
            Category = T("Виртуализация"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "Containers-DisposableClientVM",
            DisplayName = T("Песочница Windows (Windows Sandbox)"),
            Description = T("Изолированная одноразовая среда рабочего стола для безопасного тестирования подозрительных программ."),
            Category = T("Безопасность"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "OpenSSH.Client~~~~0.0.1.0",
            DisplayName = T("OpenSSH Клиент"),
            Description = T("Консольный клиент для безопасного удаленного управления серверами и передачи файлов по протоколу SSH."),
            Category = T("Инструменты"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "OpenSSH.Server~~~~0.0.1.0",
            DisplayName = T("OpenSSH Сервер"),
            Description = T("Служба SSH-сервера для удаленного терминального доступа к текущему компьютеру."),
            Category = T("Инструменты"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "SMB1Protocol",
            DisplayName = T("Поддержка общего доступа к файлам SMB 1.0/CIFS"),
            Description = T("Старый протокол общего доступа, через который распространялся вирус WannaCry. Нужен только очень старым сетевым дискам и принтерам."),
            Category = T("Устаревшие"),
            IsDeprecated = true,
            IsDangerous = true
        },
        new OptionalFeatureItem
        {
            FeatureName = "TelnetClient",
            DisplayName = T("Telnet Клиент"),
            Description = T("Устаревший консольный клиент сетевого протокола Telnet без шифрования трафика."),
            Category = T("Устаревшие"),
            IsDeprecated = true,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "DirectPlay",
            DisplayName = T("DirectPlay (компонент DirectX)"),
            Description = T("Устаревший компонент сетевых мультиплеерных игр эпохи DirectX 9 и более ранних."),
            Category = T("Игры"),
            IsDeprecated = true,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "XPS-Foundation-XPS-Viewer",
            DisplayName = T("Средство просмотра документов XPS"),
            Description = T("Программа для открытия устаревших документов в формате Microsoft XPS."),
            Category = T("Устаревшие"),
            IsDeprecated = true,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "WindowsMediaPlayer",
            DisplayName = T("Проигрыватель Windows Media (Классический)"),
            Description = T("Классический встроенный мультимедийный проигрыватель Windows."),
            Category = T("Мультимедиа"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "MediaPlayback",
            DisplayName = T("Компоненты работы с мультимедиа"),
            Description = T("Системные кодеки и службы для воспроизведения аудио и видео."),
            Category = T("Мультимедиа"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "Internet-Explorer-Optional-amd64",
            DisplayName = T("Режим Internet Explorer"),
            Description = T("Поддержка устаревших стандартов веб-страниц и ActiveX для старых корпоративных порталов."),
            Category = T("Устаревшие"),
            IsDeprecated = true,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "TFTP",
            DisplayName = T("TFTP Клиент"),
            Description = T("Простой протокол передачи файлов без аутентификации (Trivial File Transfer Protocol)."),
            Category = T("Устаревшие"),
            IsDeprecated = true,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "IIS-WebServerRole",
            DisplayName = T("Веб-сервер IIS"),
            Description = T("Веб-сервер Microsoft. Если вы не держите на компьютере сайты, его лучше отключить: он открывает порты."),
            Category = T("Инструменты"),
            IsDeprecated = false,
            IsDangerous = false
        },
        new OptionalFeatureItem
        {
            FeatureName = "MicrosoftWindowsPowerShellV2",
            DisplayName = T("PowerShell 2.0 (Устаревший)"),
            Description = T("Старая версия PowerShell без современной защиты: через неё вредоносные программы обходят антивирус. Рекомендуется отключить."),
            Category = T("Устаревшие"),
            IsDeprecated = true,
            IsDangerous = true
        },
        new OptionalFeatureItem
        {
            FeatureName = "HypervisorPlatform",
            DisplayName = T("Платформа гипервизора Windows"),
            Description = T("Нужна эмуляторам и виртуальным машинам других производителей, например VirtualBox и эмуляторам Android."),
            Category = T("Виртуализация"),
            IsDeprecated = false,
            IsDangerous = false
        }
    };

    private static readonly List<BloatwareAppItem> KnownBloatwareCatalog = new()
    {
        new BloatwareAppItem
        {
            Id = "XboxBar",
            DisplayName = T("Xbox Game Bar и Оверлей"),
            PackageName = "Microsoft.XboxGamingOverlay",
            Category = T("Игры и развлечения"),
            Description = T("Игровая панель Windows, оверлей записи экрана и виджеты производительности.")
        },
        new BloatwareAppItem
        {
            Id = "Cortana",
            DisplayName = T("Голосовой помощник Cortana"),
            PackageName = "Microsoft.549981C3F5F10",
            Category = T("Сервисы Microsoft"),
            Description = T("Голосовой помощник Microsoft, его поддержка прекращена.")
        },
        new BloatwareAppItem
        {
            Id = "FeedbackHub",
            DisplayName = T("Центр отзывов (Feedback Hub)"),
            PackageName = "Microsoft.WindowsFeedbackHub",
            Category = T("Сервисы Microsoft"),
            Description = T("Отправка отзывов и сообщений об ошибках в Microsoft.")
        },
        new BloatwareAppItem
        {
            Id = "Solitaire",
            DisplayName = T("Коллекция пасьянсов Solitaire"),
            PackageName = "Microsoft.MicrosoftSolitaireCollection",
            Category = T("Игры и развлечения"),
            Description = T("Предустановленные карточные пасьянсы со встроенной рекламой и подписками.")
        },
        new BloatwareAppItem
        {
            Id = "Tips",
            DisplayName = T("Советы и подсказки Windows"),
            PackageName = "Microsoft.Getstarted",
            Category = T("Сервисы Microsoft"),
            Description = T("Советы по работе с Windows и сервисами Microsoft.")
        },
        new BloatwareAppItem
        {
            Id = "GetHelp",
            DisplayName = T("Техническая поддержка (Get Help)"),
            PackageName = "Microsoft.GetHelp",
            Category = T("Сервисы Microsoft"),
            Description = T("Справка и связь с поддержкой Microsoft.")
        },
        new BloatwareAppItem
        {
            Id = "MixedReality",
            DisplayName = T("Портал смешанной реальности"),
            PackageName = "Microsoft.MixedReality.Portal",
            Category = T("Игры и развлечения"),
            Description = T("Среда для гарнитур виртуальной и смешанной реальности Windows Mixed Reality.")
        },
        new BloatwareAppItem
        {
            Id = "BingNews",
            DisplayName = T("Новости Microsoft (Bing News)"),
            PackageName = "Microsoft.BingNews",
            Category = T("Сервисы Microsoft"),
            Description = T("Лента новостей Microsoft.")
        },
        new BloatwareAppItem
        {
            Id = "BingWeather",
            DisplayName = T("Погода (Bing Weather)"),
            PackageName = "Microsoft.BingWeather",
            Category = T("Сервисы Microsoft"),
            Description = T("Прогноз погоды Microsoft.")
        },
        new BloatwareAppItem
        {
            Id = "Skype",
            DisplayName = T("Skype для Windows"),
            PackageName = "Microsoft.SkypeApp",
            PublisherId = "kzf8qxf38zg5c",
            Category = T("Связь"),
            Description = T("Предустановленное приложение Skype.")
        },
        new BloatwareAppItem
        {
            Id = "People",
            DisplayName = T("Люди / Контакты Windows"),
            PackageName = "Microsoft.People",
            Category = T("Связь"),
            Description = T("Устаревшая адресная книга Windows.")
        },
        new BloatwareAppItem
        {
            Id = "OfficeHub",
            DisplayName = T("Приложение Microsoft 365 (Office Hub)"),
            PackageName = "Microsoft.MicrosoftOfficeHub",
            Category = T("Сервисы Microsoft"),
            Description = T("Ссылки на веб-версии Office и подписку Microsoft 365. Сам Office это приложение не затрагивает.")
        },
        new BloatwareAppItem
        {
            Id = "ZuneVideo",
            DisplayName = T("Кино и ТВ (Zune Video)"),
            PackageName = "Microsoft.ZuneVideo",
            Category = T("Мультимедиа"),
            Description = T("Проигрыватель видео с магазином фильмов.")
        },
        new BloatwareAppItem
        {
            Id = "ZuneMusic",
            DisplayName = T("Groove Музыка (Zune Music)"),
            PackageName = "Microsoft.ZuneMusic",
            Category = T("Мультимедиа"),
            Description = T("Проигрыватель музыки Windows.")
        },
        new BloatwareAppItem
        {
            Id = "YourPhone",
            DisplayName = T("Связь с телефоном (Phone Link)"),
            PackageName = "Microsoft.YourPhone",
            Category = T("Связь"),
            Description = T("Синхронизация звонков, SMS и уведомлений со смартфонами.")
        }
    };

    /// <summary>States of the features and capabilities from the catalog.</summary>
    public async Task<IReadOnlyList<OptionalFeatureItem>> GetOptionalFeaturesAsync(
        IProgress<string>? log = null,
        CancellationToken ct = default)
    {
        var (items, error) = await ReadFeaturesAsync(log, ct).ConfigureAwait(false);
        if (error is not null) log?.Report(error);
        return items;
    }

    /// <summary>The same with the reason why some states could not be read.</summary>
    internal async Task<(IReadOnlyList<OptionalFeatureItem> Items, string? Error)> ReadFeaturesAsync(IProgress<string>? log, CancellationToken ct)
    {
        log?.Report(T("Windows читает состояние компонентов, это может занять минуту..."));

        var states = await ReadStatesAsync(ct).ConfigureAwait(false);

        var items = KnownFeaturesCatalog.Select(f => new OptionalFeatureItem
        {
            FeatureName = f.FeatureName,
            DisplayName = f.DisplayName,
            Description = f.Description,
            Category = f.Category,
            IsDeprecated = f.IsDeprecated,
            IsDangerous = f.IsDangerous,
            CurrentState = states.Resolve(f.FeatureName),
        }).ToList();

        return (items, states.Error is null ? null : T($"Состояние части компонентов не прочитано. {states.Error}"));
    }

    // The cmdlets return the state as a value. The text of dism.exe is in the language of Windows, and /English does
    // not help where the English resources are absent, as in the Russian Windows 10 LTSC.
    // -LimitAccess keeps DISM from asking Windows Update about each capability.
    internal const string ListStatesScript = """
        $ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
        $r = @{ features=$null; capabilities=$null; error=0 }
        try { $h = @{}; foreach ($f in Get-WindowsOptionalFeature -Online) { $h[$f.FeatureName] = "$($f.State)" }; $r.features = $h } catch { $r.error = $_.Exception.HResult }
        try { $h = @{}; foreach ($c in Get-WindowsCapability -Online -LimitAccess) { $h[$c.Name] = "$($c.State)" }; $r.capabilities = $h } catch { $r.error = $_.Exception.HResult }
        ConvertTo-Json -InputObject $r -Compress
        """;

    private static async Task<DismStates> ReadStatesAsync(CancellationToken ct)
    {
        var result = await RunPowerShellAsync(ListStatesScript, TimeSpan.FromMinutes(5), ct).ConfigureAwait(false);
        var states = DismStates.Parse(result.StdOut);
        if (states.Error is not null) FileLogger.Default.Warning($"[ComponentsManager] {states.Error} {result.StartError} {result.StdErr}");
        return states;
    }

    /// <summary>States by name. A list that could not be read is null.</summary>
    internal sealed record DismStates(Dictionary<string, FeatureState>? Features, Dictionary<string, FeatureState>? Capabilities, string? Error)
    {
        public static DismStates Parse(string json)
        {
            try
            {
                using var document = JsonDocument.Parse(json);
                var root = document.RootElement;
                int code = root.GetProperty("error").GetInt32();
                return new DismStates(Read(root.GetProperty("features")), Read(root.GetProperty("capabilities")), code == 0 ? null : DescribeDismError(code));
            }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
            {
                return new DismStates(null, null, T("Windows не ответила на запрос."));
            }

            // An empty list means a failure too: every Windows has some features.
            static Dictionary<string, FeatureState>? Read(JsonElement list) => list.ValueKind != JsonValueKind.Object || !list.EnumerateObject().Any() ? null
                : list.EnumerateObject().ToDictionary(p => p.Name, p => ParseState(p.Value.GetString()), StringComparer.OrdinalIgnoreCase);
        }

        public FeatureState Resolve(string name)
        {
            var list = IsCapability(name) ? Capabilities : Features;
            if (list is null) return IsSurelyPresent(name) ? FeatureState.Enabled : FeatureState.Unknown;
            // The list was read, but the feature is not in it: this edition of Windows does not have it.
            return list.TryGetValue(name, out var state) ? state : FeatureState.NotAvailable;
        }
    }

    /// <summary>Signs that a feature is on, for the case when DISM did not answer. Their absence proves nothing.</summary>
    private static bool IsSurelyPresent(string name)
    {
        string system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        return name switch
        {
            "NetFx3" => ComponentDownloaderService.CheckNetFx3Installed(),
            "Containers-DisposableClientVM" => File.Exists(Path.Combine(system, "WindowsSandbox.exe")),
            _ when name.StartsWith("OpenSSH.Client", StringComparison.Ordinal) => File.Exists(Path.Combine(system, "OpenSSH", "ssh.exe")),
            _ when name.StartsWith("OpenSSH.Server", StringComparison.Ordinal) => File.Exists(Path.Combine(system, "OpenSSH", "sshd.exe")),
            _ => false,
        };
    }

    private static bool IsCapability(string name) => name.Contains('~');

    internal static FeatureState ParseState(string? state) => state switch
    {
        "Enabled" or "Installed" => FeatureState.Enabled,
        "EnablePending" or "InstallPending" => FeatureState.EnablePending,
        "DisablePending" or "UninstallPending" => FeatureState.DisablePending,
        "Disabled" or "DisabledWithPayloadRemoved" or "NotPresent" or "Staged" or "Removed" => FeatureState.Disabled,
        _ => FeatureState.Unknown,
    };

    /// <summary>Turns on a Windows feature or installs a capability. It cannot be stopped once DISM has started.</summary>
    public Task<ComponentActionResult> EnableFeatureAsync(string featureName, IProgress<string>? log = null, CancellationToken ct = default)
        => SetFeatureAsync(featureName, enable: true, log, ct);

    /// <summary>Turns off a Windows feature or removes a capability. It cannot be stopped once DISM has started.</summary>
    public Task<ComponentActionResult> DisableFeatureAsync(string featureName, IProgress<string>? log = null, CancellationToken ct = default)
        => SetFeatureAsync(featureName, enable: false, log, ct);

    private static async Task<ComponentActionResult> SetFeatureAsync(string featureName, bool enable, IProgress<string>? log, CancellationToken ct)
    {
        if (!IsValidFeatureName(featureName))
            return new ComponentActionResult(false, T($"Недопустимое имя компонента: '{featureName}'. Имя содержит недопустимые символы."));

        ct.ThrowIfCancellationRequested();
        string displayName = KnownFeaturesCatalog.FirstOrDefault(f => f.FeatureName == featureName)?.DisplayName ?? featureName;
        string action = enable ? T("Включается") : T("Отключается");
        log?.Report($"{action}: {displayName}...");
        FileLogger.Default.Info($"[ComponentsManager] {action} {featureName}");

        var percent = log is null ? null : new DismPercent(value => log.Report($"{action}: {displayName}, {value} %"));
        // No time limit and no cancellation: stopping DISM in the middle of a change can leave Windows unfinished.
        var result = await ProcessRunner.RunAsync("dism.exe", BuildChangeArguments(featureName, enable),
            new ProcessRunOptions { Timeout = Timeout.InfiniteTimeSpan, Encoding = OutputEncodingMode.Oem, OutputLine = percent }, CancellationToken.None).ConfigureAwait(false);
        if (result.ExitCode is not (0 or RebootRequired))
        {
            FileLogger.Default.Warning(T($"[ComponentsManager] {featureName}: код {result.ExitCode}. {result.StdOut} {result.StdErr}"));
            return new ComponentActionResult(false, T($"{(enable ? T("Включить") : T("Отключить"))} «{displayName}» не удалось. {result.StartError ?? DescribeDismError(result.ExitCode)}"), result.StdOut);
        }

        // The exit code speaks about the command; whether the feature changed is asked separately.
        log?.Report(T($"Проверяется результат: {displayName}..."));
        var states = await ReadStatesAsync(CancellationToken.None).ConfigureAwait(false);
        return DescribeChange(displayName, enable, result.ExitCode == RebootRequired, states.Resolve(featureName));
    }

    private const int RebootRequired = 3010;

    internal static ComponentActionResult DescribeChange(string displayName, bool enable, bool rebootRequired, FeatureState state)
    {
        bool isDone = enable ? state is FeatureState.Enabled or FeatureState.EnablePending : state is FeatureState.Disabled or FeatureState.DisablePending;
        bool needsRestart = rebootRequired || state is FeatureState.EnablePending or FeatureState.DisablePending;
        string message = state == FeatureState.Unknown ? T($"Windows приняла команду для «{displayName}», но проверить результат не удалось.")
            : !isDone ? T($"Windows приняла команду, но состояние «{displayName}» не изменилось.")
            : $"«{displayName}»: {(enable ? T("включён") : T("отключён"))}." + (needsRestart ? T(" Чтобы изменение заработало, перезагрузите компьютер.") : "");
        return new ComponentActionResult(isDone, message) { NewState = state, NeedsRestart = isDone && needsRestart };
    }

    internal static string[] BuildChangeArguments(string featureName, bool enable) => (IsCapability(featureName), enable) switch
    {
        (true, true) => ["/English", "/online", "/add-capability", $"/capabilityname:{featureName}", "/norestart"],
        (true, false) => ["/English", "/online", "/remove-capability", $"/capabilityname:{featureName}", "/norestart"],
        (false, true) => ["/English", "/online", "/enable-feature", $"/featurename:{featureName}", "/all", "/norestart"],
        (false, false) => ["/English", "/online", "/disable-feature", $"/featurename:{featureName}", "/norestart"],
    };

    internal static string DescribeDismError(int errorCode) => unchecked((uint)errorCode) switch
    {
        740 or 0x800702E4 => T("Нужны права администратора."),
        0x800F081F or 0x800F0906 or 0x800F0907 => T("Windows не смогла скачать файлы компонента. Проверьте интернет и работу Центра обновления Windows."),
        0x800F0954 => T("Обновлениями управляет организация, её сервер не отдаёт файлы компонента."),
        0x800F080C => T("В этой редакции Windows такого компонента нет."),
        0x800F0922 => T("Windows не смогла завершить установку. Возможно, не хватает места на системном разделе."),
        0x800F0830 or 0x800F0831 or 0x80073712 => T("Хранилище компонентов Windows повреждено, его восстанавливает полный аудит Windows в этой программе."),
        0x800F0806 or 3017 => T("Сначала перезагрузите компьютер: Windows ждёт завершения прошлых изменений."),
        1618 => T("Windows уже устанавливает другое обновление. Повторите позже."),
        var code => T($"Код ошибки Windows: 0x{code:X8}."),
    };

    /// <summary>Takes the percentage out of the DISM progress bar ("[=====  20.0%  ]") and skips repeated values.</summary>
    private sealed partial class DismPercent(Action<int> report) : IProgress<string>
    {
        private int _last = -1;

        [GeneratedRegex(@"\[[=\s]*(\d+)\.\d+%")]
        private static partial Regex Percent();

        public void Report(string line)
        {
            if (Percent().Match(line) is not { Success: true } match || !int.TryParse(match.Groups[1].Value, out int value) || value == _last) return;
            _last = value;
            report(value);
        }
    }

    /// <summary>
    /// Scans the registry for installed Visual C++ Redistributable packages (2005 - 2022, x86 and x64).
    /// </summary>
    public IReadOnlyList<VcRuntimeItem> GetInstalledVcRuntimes()
    {
        var targetRuntimes = new (string KeyName, string Architecture, string DownloadUrl, string SilentArgs)[]
        {
            ("Visual C++ 2005", "x86", "https://download.microsoft.com/download/8/B/4/8B42259F-5D70-43F4-AC2E-4B208FD8D66A/vcredist_x86.exe", "/q"),
            ("Visual C++ 2005", "x64", "https://download.microsoft.com/download/8/B/4/8B42259F-5D70-43F4-AC2E-4B208FD8D66A/vcredist_x64.exe", "/q"),
            ("Visual C++ 2008", "x86", "https://download.microsoft.com/download/5/D/8/5D8C65CB-C849-4025-8E95-C3966CAFD8AE/vcredist_x86.exe", "/q"),
            ("Visual C++ 2008", "x64", "https://download.microsoft.com/download/5/D/8/5D8C65CB-C849-4025-8E95-C3966CAFD8AE/vcredist_x64.exe", "/q"),
            ("Visual C++ 2010", "x86", "https://download.microsoft.com/download/1/6/5/165255E7-1014-4D0A-B094-B6A430A6BFFC/vcredist_x86.exe", "/q /norestart"),
            ("Visual C++ 2010", "x64", "https://download.microsoft.com/download/1/6/5/165255E7-1014-4D0A-B094-B6A430A6BFFC/vcredist_x64.exe", "/q /norestart"),
            ("Visual C++ 2012", "x86", "https://download.microsoft.com/download/1/6/B/16B06F60-3B20-4FF2-B699-5E9B7962F9AE/VSU_4/vcredist_x86.exe", "/install /quiet /norestart"),
            ("Visual C++ 2012", "x64", "https://download.microsoft.com/download/1/6/B/16B06F60-3B20-4FF2-B699-5E9B7962F9AE/VSU_4/vcredist_x64.exe", "/install /quiet /norestart"),
            ("Visual C++ 2013", "x86", "https://download.microsoft.com/download/2/E/6/2E61CFA4-993B-4DD4-91DA-3737CD5CD6E3/vcredist_x86.exe", "/install /quiet /norestart"),
            ("Visual C++ 2013", "x64", "https://download.microsoft.com/download/2/E/6/2E61CFA4-993B-4DD4-91DA-3737CD5CD6E3/vcredist_x64.exe", "/install /quiet /norestart"),
            ("Visual C++ 2015-2022", "x86", "https://aka.ms/vs/17/release/vc_redist.x86.exe", "/install /quiet /norestart"),
            ("Visual C++ 2015-2022", "x64", "https://aka.ms/vs/17/release/vc_redist.x64.exe", "/install /quiet /norestart")
        };

        var installedFromRegistry = ReadAllUninstallEntries();
        var result = new List<VcRuntimeItem>();

        foreach (var (name, arch, url, args) in targetRuntimes)
        {
            var (installed, version, date) = CheckVcRuntimeInstalled(name, arch, installedFromRegistry);

            result.Add(new VcRuntimeItem(
                name,
                arch,
                version,
                "Microsoft Corporation",
                installed,
                date,
                url,
                args));
        }

        return result;
    }

    private static (bool Installed, string Version, string? Date) CheckVcRuntimeInstalled(
        string targetName,
        string arch,
        List<UninstallEntry> uninstallEntries)
    {
        // 1. Dedicated Registry Check for Visual C++ 2015-2022 (v14.0)
        if (targetName.Contains("2015-2022"))
        {
            string regSub = arch.Equals("x64", StringComparison.OrdinalIgnoreCase) ? "X64" : "X86";
            var regPaths = new[]
            {
                $@"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\{regSub}",
                $@"SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\{regSub}"
            };

            foreach (var rPath in regPaths)
            {
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(rPath);
                    if (key != null && Convert.ToInt32(key.GetValue("Installed", 0)) == 1)
                    {
                        string ver = key.GetValue("Version")?.ToString() ?? "";
                        if (string.IsNullOrWhiteSpace(ver))
                        {
                            object? maj = key.GetValue("Major");
                            object? min = key.GetValue("Minor");
                            object? bld = key.GetValue("Bld");
                            if (maj != null) ver = $"{maj}.{min}.{bld}";
                        }
                        return (true, string.IsNullOrWhiteSpace(ver) ? "14.x" : ver.TrimStart('v'), null);
                    }
                }
                catch { }
            }
        }

        // 2. Check all Uninstall entries from both native and 32-bit registry hives
        var matches = uninstallEntries.Where(e =>
        {
            if (string.IsNullOrWhiteSpace(e.DisplayName)) return false;
            string dName = e.DisplayName;

            // Architecture check (note: VC++ 2005 x86 DisplayName is "Microsoft Visual C++ 2005 Redistributable" without "x86")
            bool archMatch;
            if (arch.Equals("x64", StringComparison.OrdinalIgnoreCase))
            {
                archMatch = dName.Contains("x64", StringComparison.OrdinalIgnoreCase) ||
                            dName.Contains("amd64", StringComparison.OrdinalIgnoreCase);
            }
            else if (targetName.Contains("2005", StringComparison.OrdinalIgnoreCase))
            {
                archMatch = dName.Contains("x86", StringComparison.OrdinalIgnoreCase) ||
                            dName.Contains("32-bit", StringComparison.OrdinalIgnoreCase) ||
                            (!dName.Contains("x64", StringComparison.OrdinalIgnoreCase) &&
                             !dName.Contains("amd64", StringComparison.OrdinalIgnoreCase) &&
                             !dName.Contains("ia64", StringComparison.OrdinalIgnoreCase));
            }
            else
            {
                archMatch = dName.Contains("x86", StringComparison.OrdinalIgnoreCase) ||
                            dName.Contains("32-bit", StringComparison.OrdinalIgnoreCase);
            }

            if (!archMatch) return false;

            if (targetName.Contains("2015-2022"))
            {
                return (dName.Contains("2015-2022", StringComparison.OrdinalIgnoreCase) ||
                        dName.Contains("2015-2019", StringComparison.OrdinalIgnoreCase) ||
                        dName.Contains("2022", StringComparison.OrdinalIgnoreCase) ||
                        dName.Contains("2019", StringComparison.OrdinalIgnoreCase) ||
                        dName.Contains("2017", StringComparison.OrdinalIgnoreCase) ||
                        dName.Contains("2015", StringComparison.OrdinalIgnoreCase) ||
                        dName.Contains("v14", StringComparison.OrdinalIgnoreCase)) &&
                       dName.Contains("Visual C++", StringComparison.OrdinalIgnoreCase) &&
                       !dName.Contains("Debug", StringComparison.OrdinalIgnoreCase);
            }

            return dName.Contains(targetName, StringComparison.OrdinalIgnoreCase);
        }).ToList();

        if (matches.Count > 0)
        {
            var best = matches.OrderByDescending(m => Version.TryParse(m.DisplayVersion, out var version) ? version : null).First();
            string ver = string.IsNullOrWhiteSpace(best.DisplayVersion) ? T("Установлен") : best.DisplayVersion;
            return (true, ver, best.InstallDate);
        }

        return (false, "-", null);
    }

    private sealed record UninstallEntry(string DisplayName, string DisplayVersion, string Publisher, string? InstallDate);

    private static List<UninstallEntry> ReadAllUninstallEntries()
    {
        var entries = new List<UninstallEntry>();
        var subKeys = new[]
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        };

        foreach (var path in subKeys)
        {
            try
            {
                using var root = Registry.LocalMachine.OpenSubKey(path);
                if (root == null) continue;

                foreach (var subName in root.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = root.OpenSubKey(subName);
                        if (appKey == null) continue;

                        string? name = appKey.GetValue("DisplayName")?.ToString();
                        if (string.IsNullOrWhiteSpace(name)) continue;

                        string version = appKey.GetValue("DisplayVersion")?.ToString() ?? "";
                        string publisher = appKey.GetValue("Publisher")?.ToString() ?? "Microsoft Corporation";
                        string? installDate = appKey.GetValue("InstallDate")?.ToString();

                        entries.Add(new UninstallEntry(name, version, publisher, installDate));
                    }
                    catch { }
                }
            }
            catch { }
        }

        return entries;
    }

    // Reading for all users needs administrator rights; without them the packages of the current user are read.
    private const string ListAppsScript = """
        $ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
        $all = try { Get-AppxPackage -AllUsers } catch { Get-AppxPackage }
        $list = $all | Where-Object { $u = @($_.PackageUserInformation); $u.Count -eq 0 -or @($u | Where-Object { "$($_.InstallState)" -eq 'Installed' }).Count -gt 0 } |
            Select-Object PackageFamilyName, PackageFullName, @{n='NonRemovable';e={[bool]$_.NonRemovable}}
        ConvertTo-Json -InputObject @($list) -Compress
        """;

    /// <summary>Preinstalled apps from the catalog that are really installed for somebody on this computer.</summary>
    public async Task<IReadOnlyList<BloatwareAppItem>> GetBloatwareAppsAsync(CancellationToken ct = default)
        => (await ReadInstalledAppsAsync(ct).ConfigureAwait(false)).Items;

    /// <summary>The same with the reason why the list could not be read.</summary>
    internal async Task<(IReadOnlyList<BloatwareAppItem> Items, string? Error)> ReadInstalledAppsAsync(CancellationToken ct)
    {
        var result = await RunPowerShellAsync(ListAppsScript, TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
        if (result.Success && ParseInstalledApps(result.StdOut) is { } items) return (items, null);

        string reason = result.StartError ?? (result.TimedOut ? T("Windows не ответила за 2 минуты.") : result.StdErr.Trim());
        FileLogger.Default.Warning(T($"[ComponentsManager] Список приложений не прочитан: {reason}"));
        return ([], T("Список приложений не прочитан. Повторите проверку, причина записана в журнал."));
    }

    private static Task<ProcessResult> RunPowerShellAsync(string script, TimeSpan timeout, CancellationToken ct)
        => ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            new ProcessRunOptions { Timeout = timeout, Encoding = OutputEncodingMode.Utf8 }, ct);

    /// <summary>Matches packages by the exact family name. Returns null when the text is not the expected list.</summary>
    internal static List<BloatwareAppItem>? ParseInstalledApps(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var packages = document.RootElement.EnumerateArray()
                .Where(p => p.ValueKind == JsonValueKind.Object && !p.GetProperty("NonRemovable").GetBoolean())
                .ToLookup(p => p.GetProperty("PackageFamilyName").GetString() ?? "", p => p.GetProperty("PackageFullName").GetString(), StringComparer.OrdinalIgnoreCase);

            return KnownBloatwareCatalog.Where(b => packages.Contains(b.PackageFamilyName)).Select(b => new BloatwareAppItem
            {
                Id = b.Id,
                DisplayName = b.DisplayName,
                PackageName = b.PackageName,
                PublisherId = b.PublisherId,
                PackageFullName = packages[b.PackageFamilyName].First(),
                Category = b.Category,
                Description = b.Description,
                IsInstalled = true,
            }).ToList();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException)
        {
            return null;
        }
    }

    /// <summary>
    /// Removes an app from the catalog for all users, together with the copy that Windows gives to new users, and
    /// checks that it is gone. Any other package is refused, so a part of Windows can never be removed here.
    /// </summary>
    public async Task<ComponentActionResult> RemoveAppxPackageAsync(
        string packageName,
        IProgress<string>? log = null,
        CancellationToken ct = default)
    {
        if (!IsValidPackageName(packageName))
            return new ComponentActionResult(false, T($"Недопустимое имя пакета: '{packageName}'. Имя содержит недопустимые символы."));

        var app = KnownBloatwareCatalog.FirstOrDefault(b => b.PackageName.Equals(packageName, StringComparison.OrdinalIgnoreCase)
            || b.PackageFamilyName.Equals(packageName, StringComparison.OrdinalIgnoreCase));
        if (app is null)
            return new ComponentActionResult(false, T($"Пакет «{packageName}» нельзя удалить здесь: его нет в списке приложений, без которых Windows работает нормально."));

        ct.ThrowIfCancellationRequested();
        log?.Report(T($"Удаляется {app.DisplayName}..."));
        FileLogger.Default.Info(T($"[ComponentsManager] Удаление {app.PackageFamilyName}"));

        // The removal itself is not stopped halfway: Windows finishes it in its own service anyway.
        var result = await RunPowerShellAsync(BuildRemoveScript(app), TimeSpan.FromMinutes(10), CancellationToken.None).ConfigureAwait(false);
        var outcome = DescribeRemoval(app.DisplayName, result);
        if (!outcome.Success) FileLogger.Default.Warning($"[ComponentsManager] {app.PackageFamilyName}: {outcome.Message} {result.StdErr}");
        return outcome;
    }

    internal static string BuildRemoveScript(BloatwareAppItem app) => $$"""
        $ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
        $name = {{ProcessRunner.QuoteForPowerShell(app.PackageName)}}; $family = {{ProcessRunner.QuoteForPowerShell(app.PackageFamilyName)}}; $errors = @()
        function Installed { @(Get-AppxPackage -AllUsers -Name $name | Where-Object { $_.PackageFamilyName -eq $family }) }
        try { foreach ($p in @(Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $name })) { Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName | Out-Null } } catch { $errors += $_.Exception.Message }
        foreach ($p in (Installed)) { try { Remove-AppxPackage -Package $p.PackageFullName -AllUsers } catch { $errors += $_.Exception.Message } }
        $left = @(Installed | Where-Object { $u = @($_.PackageUserInformation); $u.Count -eq 0 -or @($u | Where-Object { "$($_.InstallState)" -eq 'Installed' }).Count -gt 0 })
        ConvertTo-Json -InputObject @{ left = $left.Count; errors = @($errors) } -Compress
        """;

    internal static ComponentActionResult DescribeRemoval(string displayName, ProcessResult result)
    {
        if (result.StartError is not null) return new(false, $"{displayName}: {result.StartError}");
        if (result.TimedOut) return new(false, T($"{displayName}: Windows не закончила удаление за 10 минут. Проверьте список позже."));
        try
        {
            using var document = JsonDocument.Parse(result.StdOut);
            int left = document.RootElement.GetProperty("left").GetInt32();
            string error = document.RootElement.GetProperty("errors").EnumerateArray().Select(e => e.GetString()).FirstOrDefault() ?? "";
            return left > 0
                ? new(false, T($"{displayName}: приложение осталось. {(error.Length > 0 ? error.Trim() : T("Windows не сообщила причину."))}"))
                : new(true, error.Length > 0
                    ? T($"{displayName}: удалено, но Windows может снова поставить его новым пользователям.")
                    : T($"{displayName}: удалено."));
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return new(false, T($"{displayName}: удалить не удалось. {result.StdErr.Trim()}"));
        }
    }
}

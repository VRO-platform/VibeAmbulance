using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.NetworkSecurity.Engine;

namespace VibeAmbulance.Features.NetworkSecurity;

/// <param name="State">true = protects, false = off, null = not known.</param>
public sealed record ProtectionItem(string Title, bool? State, string Status, string Detail);

public partial class NetworkSecurityViewModel : ObservableObject
{
    private static string NotChecked => T("Не проверялось");

    private readonly NetworkScanner _scanner = new();
    private readonly KernelSecurityScanner _kernelScanner = new();

    /// <summary>Tests point it at a file in their own folder.</summary>
    internal string HostsPath { get; init; } = NetworkScanner.HostsPath;

    [ObservableProperty]
    private bool _isLoading;

    /// <summary>Until the first complete scan the page shows "not checked", not zeros and alarms.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PortsSummary), nameof(SuspiciousSummary))]
    private bool _hasScanned;

    [ObservableProperty]
    private string _statusMessage = T("Проверка ещё не запускалась");

    [ObservableProperty]
    private string _searchQuery = "";

    [ObservableProperty]
    private bool _filterSuspiciousOnly;

    [ObservableProperty]
    private bool _filterListeningOnly = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PortsSummary))]
    private int _openPortsCount;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SuspiciousSummary))]
    private int _suspiciousPortsCount;

    /// <summary>true = on for every network type, false = off for some, null = not checked or not known.</summary>
    [ObservableProperty]
    private bool? _firewallAllActive;

    [ObservableProperty]
    private string _firewallSummary = NotChecked;

    [ObservableProperty]
    private int _hostsSuspiciousCount;

    [ObservableProperty]
    private bool _hostsIsWritable;

    [ObservableProperty]
    private string _hostsFilePath = NetworkScanner.HostsPath;

    [ObservableProperty]
    private string _hostsSummary = NotChecked;

    [ObservableProperty]
    private string _hostsCardText = "";

    [ObservableProperty]
    private string _internetPingStatus = NotChecked;

    [ObservableProperty]
    private KernelSecurityReport? _kernelSecurity;

    [ObservableProperty]
    private string _protectionSummary = NotChecked;

    [ObservableProperty]
    private string _protectionNote = "";

    [ObservableProperty]
    private PortInfo? _selectedPort;

    [ObservableProperty]
    private bool _showBanner;

    [ObservableProperty]
    private string _bannerMessage = "";

    [ObservableProperty]
    private bool _bannerIsSuccess;

    public string PortsSummary => HasScanned ? T($"Открыто: {OpenPortsCount}") : NotChecked;
    public string SuspiciousSummary => HasScanned ? T($"Подозрительных: {SuspiciousPortsCount}") : T("Нажмите «Проверить сеть»");

    public ObservableCollection<PortInfo> AllPorts { get; } = new();
    public ICollectionView FilteredPorts { get; }

    public ObservableCollection<FirewallProfileInfo> FirewallProfiles { get; } = new();
    public ObservableCollection<ProtectionItem> ProtectionItems { get; } = new();
    public ObservableCollection<HostsEntry> HostsEntries { get; } = new();
    public ObservableCollection<NetworkAdapterInfo> NetworkAdapters { get; } = new();

    public NetworkSecurityViewModel()
    {
        FilteredPorts = CollectionViewSource.GetDefaultView(AllPorts);
        FilteredPorts.Filter = FilterPortItem;
    }

    partial void OnSearchQueryChanged(string value) => FilteredPorts.Refresh();
    partial void OnFilterSuspiciousOnlyChanged(bool value) => FilteredPorts.Refresh();
    partial void OnFilterListeningOnlyChanged(bool value) => FilteredPorts.Refresh();

    private bool FilterPortItem(object obj)
    {
        if (obj is not PortInfo p) return false;
        // A suspicious program must stay visible even when it only has outgoing connections.
        if (FilterListeningOnly && !p.IsListening && !p.IsSuspicious) return false;
        if (FilterSuspiciousOnly && !p.IsSuspicious) return false;
        if (string.IsNullOrWhiteSpace(SearchQuery)) return true;

        string query = SearchQuery.Trim();
        string?[] fields = [p.LocalPort.ToString(), p.DisplayEndpoint, p.DisplayRemote, p.ProcessName, p.ProcessId.ToString(), p.ProcessPath, p.AttentionText];
        return fields.Any(field => field?.Contains(query, StringComparison.OrdinalIgnoreCase) == true);
    }

    // The toolkit's own cancel command is not used: F5 during a scan would start the command again and so cancel the scan.
    private CancellationTokenSource? _stop;

    [RelayCommand]
    private void StopScan() => _stop?.Cancel();

    [RelayCommand]
    public async Task ScanAllAsync()
    {
        if (IsLoading) return;
        using var stop = _stop = new CancellationTokenSource();
        var ct = stop.Token;
        IsLoading = true;
        StatusMessage = T("Проверяются брандмауэр, файл hosts и связь с интернетом...");
        DismissBanner();

        try
        {
            var kernelTask = _kernelScanner.ScanAsync(ct);
            var pingTask = _scanner.CheckInternetPingAsync(ct);
            var portsTask = _scanner.GetActivePortsAsync(ct);
            var firewallTask = Task.Run(_scanner.CheckFirewallState, ct);
            var hostsTask = Task.Run(() => NetworkScanner.AuditHostsFile(HostsPath), ct);
            var adaptersTask = Task.Run(_scanner.GetNetworkAdapters, ct);
            var all = Task.WhenAll(kernelTask, pingTask, portsTask, firewallTask, hostsTask, adaptersTask);
            _ = all.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);

            ShowFirewall(await firewallTask);
            ShowHosts(await hostsTask);
            Replace(NetworkAdapters, await adaptersTask);

            var ping = (await pingTask).FirstOrDefault(p => p.Success);
            InternetPingStatus = ping is not null ? T($"Связь есть, {ping.RoundtripMs} мс") : T("Сервер не ответил");

            StatusMessage = T("Проверяются порты и подписи программ...");
            ShowPorts(await portsTask);
            HasScanned = true;

            StatusMessage = T("Проверяется защита Windows...");
            ShowProtection(await kernelTask);
            await all;
            StatusMessage = T($"Проверено в {DateTime.Now:HH:mm}: соединений и портов {AllPorts.Count}, подозрительных {SuspiciousPortsCount}");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            StatusMessage = HasScanned ? T("Проверка остановлена, показаны данные, которые успели прочитать") : T("Проверка остановлена");
        }
        catch (Exception ex)
        {
            FileLogger.Default.Error(T("[NetworkSecurityViewModel] Проверка сети не удалась"), ex);
            StatusMessage = T("Проверка не завершена");
            ShowNoticeBanner(T($"Проверить сеть не удалось: {ex.Message}"), isSuccess: false);
        }
        finally
        {
            _stop = null;
            IsLoading = false;
        }
    }

    private static void Replace<T>(ObservableCollection<T> target, IEnumerable<T> items)
    {
        target.Clear();
        foreach (var item in items) target.Add(item);
    }

    private void ShowPorts(IReadOnlyList<PortInfo> ports)
    {
        var selected = SelectedPort;
        Replace(AllPorts, ports);
        OpenPortsCount = ports.Count(p => p.IsListening);
        SuspiciousPortsCount = ports.Count(p => p.IsSuspicious);
        FilteredPorts.Refresh();
        SelectedPort = selected is null ? null : ports.FirstOrDefault(p => p.Protocol == selected.Protocol
            && p.DisplayEndpoint == selected.DisplayEndpoint && p.DisplayRemote == selected.DisplayRemote && p.ProcessId == selected.ProcessId);
    }

    private void ShowFirewall(IReadOnlyList<FirewallProfileInfo> profiles)
    {
        Replace(FirewallProfiles, profiles);
        FirewallAllActive = profiles.Any(p => p.Enabled == false) ? false : profiles.All(p => p.Enabled == true) ? true : null;
        FirewallSummary = FirewallAllActive switch
        {
            true => T("Включён"),
            false => T("Есть отключённые сети"),
            _ => T("Не удалось определить"),
        };
    }

    private void ShowHosts(HostsAuditResult hosts)
    {
        Replace(HostsEntries, hosts.Entries);
        HostsFilePath = hosts.FilePath;
        HostsIsWritable = hosts.IsWritable;
        HostsSuspiciousCount = hosts.SuspiciousCount;
        HostsCardText = hosts.Error is null ? T($"hosts: подозрительных {hosts.SuspiciousCount}") : T("hosts: не прочитан");
        HostsSummary = hosts.Error is not null ? T($"Файл hosts не прочитан: {hosts.Error}")
            : !hosts.Exists ? T("Файла hosts нет, это не мешает работе")
            : T($"Записей в hosts: {hosts.Entries.Count}, подозрительных: {hosts.SuspiciousCount}");
    }

    private void ShowProtection(KernelSecurityReport report)
    {
        KernelSecurity = report;
        Replace(ProtectionItems,
        [
            new(T("Антивирус"), report.DefenderRealtimeEnabled, report.DefenderRealtimeStatus, report.DefenderRealtimeDetail),
            new(T("Безопасная загрузка (Secure Boot)"), report.SecureBootEnabled, report.SecureBootStatus, report.SecureBootDetail),
            new(T("Целостность памяти (HVCI)"), report.HvciEnabled, report.HvciStatus, report.HvciDetail),
            new(T("Запрет запуска данных (DEP)"), report.DepEnabled, report.DepStatus, report.DepDetail),
            new(T("Шифрование диска (BitLocker)"), report.BitLockerEnabled, report.BitLockerStatus, report.BitLockerDetail),
        ]);
        int unknown = ProtectionItems.Count(i => i.State is null);
        ProtectionSummary = T($"Включено {ProtectionItems.Count(i => i.State == true)} из {ProtectionItems.Count}");
        ProtectionNote = unknown > 0 ? T($"Неизвестно: {unknown}") : "";
    }

    [RelayCommand]
    public async Task EnableAllFirewallsAsync()
    {
        if (!Confirm.Ask(T("Включить брандмауэр Windows?"),
            T("Брандмауэр будет включён для всех типов сетей. Уже настроенные правила сохранятся. Если у вас стоит другой брандмауэр, включать этот не нужно."),
            T("Включить"), isDanger: false)) return;

        try
        {
            var result = await ProcessRunner.RunAsync("netsh.exe", "advfirewall set allprofiles state on");
            ShowFirewall(await Task.Run(_scanner.CheckFirewallState));

            if (FirewallAllActive == true)
                ShowNoticeBanner(T("Брандмауэр Windows включён для всех сетей."), isSuccess: true);
            else if (result.Success)
                ShowNoticeBanner(T("Команда выполнена, но брандмауэр включён не для всех сетей. Возможно, им управляет организация или другая программа."), isSuccess: false);
            else
                ShowNoticeBanner(T($"Включить брандмауэр не удалось: {FirstText(result.StartError, result.StdErr, result.StdOut, T($"код {result.ExitCode}"))}"), isSuccess: false);
        }
        catch (Exception ex)
        {
            ShowNoticeBanner(T($"Включить брандмауэр не удалось: {ex.Message}"), isSuccess: false);
        }
    }

    private static string FirstText(params string?[] values) => values.First(v => !string.IsNullOrWhiteSpace(v))!.Trim();

    [RelayCommand]
    public async Task KillPortProcessAsync(PortInfo? port)
    {
        if (port is null) return;
        if (!port.CanTerminate)
        {
            ShowNoticeBanner(T($"{port.ProcessName}: это системный процесс, завершать его нельзя. Порт можно закрыть брандмауэром."), isSuccess: false);
            return;
        }

        if (!Confirm.Ask(T("Завершить программу?"),
            T("Программа закроется сразу, несохранённые данные в ней пропадут. При следующем запуске она снова откроет порт."),
            T("Завершить"), [T($"{port.ProcessName} (номер процесса {port.ProcessId})"), port.ProcessPath ?? T("Путь к файлу неизвестен")])) return;

        string? error = null;
        bool closed = await Task.Run(() => _scanner.KillProcess(port, out error));
        ShowNoticeBanner(closed ? T($"Программа {port.ProcessName} завершена.") : T($"Завершить {port.ProcessName} не удалось. {error}"), closed);
        await RefreshPortsAsync();
    }

    [RelayCommand]
    public Task BlockPortAsync(PortInfo? port) => SetPortBlockedAsync(port, blocked: true);

    [RelayCommand]
    public Task UnblockPortAsync(PortInfo? port) => SetPortBlockedAsync(port, blocked: false);

    private async Task SetPortBlockedAsync(PortInfo? port, bool blocked)
    {
        if (port is null) return;
        string name = $"{port.Protocol} {port.LocalPort}";
        bool agreed = blocked
            ? Confirm.Ask(T($"Закрыть порт {name}?"),
                T("В брандмауэр Windows добавится правило: другие компьютеры не смогут подключаться к этому порту. Программа продолжит работать, снять блокировку можно здесь же."),
                T("Закрыть порт"), [T($"Порт использует: {port.ProcessName}")])
            : Confirm.Ask(T($"Снять блокировку порта {name}?"),
                T("Правило, которое добавила эта программа, будет удалено. Другие правила брандмауэра останутся."),
                T("Снять блокировку"), isDanger: false);
        if (!agreed) return;

        var (success, message) = await Task.Run(() => WindowsFirewall.SetPortBlocked(port.Protocol, port.LocalPort, blocked));
        FileLogger.Default.Info(T($"[NetworkSecurity] Порт {name}, блокировка {(blocked ? T("добавление") : T("снятие"))}: {message}"));
        ShowNoticeBanner(message, success);
        await RefreshPortsAsync();
    }

    private async Task RefreshPortsAsync()
    {
        try { ShowPorts(await _scanner.GetActivePortsAsync()); }
        catch (Exception ex) { StatusMessage = T($"Список портов не обновлён: {ex.Message}"); }
    }

    [RelayCommand]
    public void OpenHostsFileInNotepad()
    {
        try
        {
            string notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
            using var process = Process.Start(new ProcessStartInfo(notepad) { UseShellExecute = false, ArgumentList = { HostsPath } });
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or FileNotFoundException)
        {
            ShowNoticeBanner(T($"Открыть файл hosts не удалось: {ex.Message}"), isSuccess: false);
        }
    }

    [RelayCommand]
    public async Task RemoveSelectedHostsAsync()
    {
        var selected = HostsEntries.Where(e => e.IsSelected).ToList();
        if (selected.Count == 0)
        {
            ShowNoticeBanner(T("Отметьте записи, которые нужно удалить."), isSuccess: false);
            return;
        }

        if (!Confirm.Ask(T("Удалить записи из файла hosts?"),
            T($"Будет удалено записей: {selected.Count}. Остальные строки не изменятся. Перед этим сохранится копия файла, вернуть её можно кнопкой «Вернуть копию»."),
            T("Удалить"), selected.Select(e => $"{e.IpAddress}  {e.HostName}").ToList())) return;

        await ChangeHostsAsync(() =>
        {
            var (removed, backup) = HostsFile.Remove(HostsPath, selected.Select(e => (e.IpAddress, e.HostName)).ToList());
            return removed == 0
                ? (false, T("Этих записей в файле уже нет, он изменился после проверки."))
                : (true, T($"Удалено записей: {removed}. Копия прежнего файла: {Path.GetFileName(backup)}"));
        });
    }

    [RelayCommand]
    public async Task RestoreHostsAsync()
    {
        string? backup = HostsFile.FindLatestBackup(HostsPath);
        if (backup is null)
        {
            ShowNoticeBanner(T("Копий файла hosts нет: они появляются, когда программа меняет этот файл."), isSuccess: false);
            return;
        }

        if (!Confirm.Ask(T("Вернуть копию файла hosts?"),
            T("Файл hosts заменится последней копией. Текущий файл тоже сохранится, поэтому действие можно отменить той же кнопкой."),
            T("Вернуть копию"), [Path.GetFileName(backup), T($"Записей в копии: {await Task.Run(() => CountEntries(backup))}")], isDanger: false)) return;

        await ChangeHostsAsync(() =>
        {
            HostsFile.Restore(HostsPath, backup);
            return (true, T($"Файл hosts восстановлен из копии {Path.GetFileName(backup)}."));
        });
    }

    private static string CountEntries(string path)
    {
        try { return HostsFile.ParseEntries(HostsFile.ReadLines(path)).Count.ToString(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return T("не удалось прочитать"); }
    }

    private async Task ChangeHostsAsync(Func<(bool Success, string Message)> change)
    {
        try
        {
            var (success, message) = await Task.Run(change);
            ShowNoticeBanner(message, success);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            FileLogger.Default.Error(T("[NetworkSecurityViewModel] Файл hosts не изменён"), ex);
            ShowNoticeBanner(T($"Изменить файл hosts не удалось: {ex.Message} Его может защищать антивирус."), isSuccess: false);
        }
        ShowHosts(await Task.Run(() => NetworkScanner.AuditHostsFile(HostsPath)));
    }

    private void ShowNoticeBanner(string message, bool isSuccess)
    {
        BannerMessage = message;
        BannerIsSuccess = isSuccess;
        ShowBanner = true;
    }

    [RelayCommand]
    public void DismissBanner()
    {
        ShowBanner = false;
        BannerMessage = "";
    }
}

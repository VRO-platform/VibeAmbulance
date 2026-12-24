using System.Collections.ObjectModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.SystemSecurity;
using VibeAmbulance.Shell;

namespace VibeAmbulance.Features.Dashboard;

public sealed class DriveCardItem
{
    public string Name { get; init; } = "";
    public string Label { get; init; } = "";
    public string TotalText { get; init; } = "";
    public string FreeText { get; init; } = "";
    public double UsedPercent { get; init; }
    public bool IsLowSpace { get; init; }
}

public partial class DashboardViewModel : ObservableObject
{
    private readonly MainViewModel _mainVM;

    [ObservableProperty]
    private string _osVersionText = T("Загрузка...");

    [ObservableProperty]
    private string _pcNameText = Environment.MachineName;

    [ObservableProperty]
    private string _userGreeting = T($"Привет, {Environment.UserName}");

    /// <summary>Results of the last checks in this session; nothing is claimed before they have run.</summary>
    public string SecurityStatusText => DescribeCheck(_mainVM.SystemSecurityVM, T("Система не проверялась"));
    public string AgentsStatusText => DescribeCheck(_mainVM.AiAgentsVM, T("Ещё не проверялось"));

    /// <summary>True: everything checked, nothing critical. False: critical findings. Null: not checked completely.</summary>
    public bool? IsSecurityOk => IsCheckOk(_mainVM.SystemSecurityVM);
    public bool? IsAgentsOk => IsCheckOk(_mainVM.AiAgentsVM);

    private static string DescribeCheck(IssueCheckViewModel check, string notChecked) => check switch
    {
        { IsScanning: true } => T("Идёт проверка…"),
        { CriticalCount: > 0 } => T($"Критичных замечаний: {check.CriticalCount}"),
        { IsIncomplete: true } => check.TotalIssuesCount == 0 ? T("Проверка прошла не полностью") : T($"Проверка прошла не полностью, замечаний: {check.TotalIssuesCount}"),
        { HasScanned: false } => notChecked,
        { TotalIssuesCount: > 0 } => T($"Критичных нет, замечаний: {check.TotalIssuesCount}"),
        _ => T("Замечаний нет")
    };

    private static bool? IsCheckOk(IssueCheckViewModel check) => check switch
    {
        { CriticalCount: > 0 } => false,
        { HasScanned: true } => true,
        _ => null
    };

    public ObservableCollection<DriveCardItem> Drives { get; } = new();

    public DashboardViewModel(MainViewModel mainVM)
    {
        _mainVM = mainVM;
        _mainVM.SystemSecurityVM.PropertyChanged += (_, _) =>
        {
            OnPropertyChanged(nameof(SecurityStatusText));
            OnPropertyChanged(nameof(IsSecurityOk));
        };
        _mainVM.AiAgentsVM.PropertyChanged += (_, _) =>
        {
            OnPropertyChanged(nameof(AgentsStatusText));
            OnPropertyChanged(nameof(IsAgentsOk));
        };
        LoadSystemInfo();
        RefreshDrives();
    }

    /// <summary>Opens the check after agents and starts it at once: that is what the button promises.</summary>
    [RelayCommand]
    public void CheckAfterAgents()
    {
        _mainVM.Navigate("AiAgents");
        if (!_mainVM.AiAgentsVM.IsBusy) _mainVM.AiAgentsVM.ScanAllCommand.Execute(null);
    }

    [RelayCommand]
    public void CleanAfterAgents() => _mainVM.AiAgentsVM.CleanJunkCommand.Execute(null);

    [RelayCommand]
    public void GoToSystemSecurity()
    {
        _mainVM.Navigate("SystemSecurity");
    }

    [RelayCommand]
    public void RefreshDrives()
    {
        Drives.Clear();
        DriveInfo[] drives;
        try
        {
            drives = DriveInfo.GetDrives();
        }
        catch
        {
            return;
        }

        foreach (var d in drives)
        {
            try
            {
                if (d.DriveType != DriveType.Fixed || !d.IsReady)
                    continue;

                double totalGb = Math.Round(d.TotalSize / (1024.0 * 1024 * 1024), 1);
                double freeGb = Math.Round(d.AvailableFreeSpace / (1024.0 * 1024 * 1024), 1);
                double usedGb = Math.Round(totalGb - freeGb, 1);
                double usedPercent = totalGb > 0 ? Math.Round((usedGb / totalGb) * 100.0, 1) : 0;
                bool isLow = freeGb < 15 || usedPercent > 85;

                Drives.Add(new DriveCardItem
                {
                    Name = d.Name,
                    Label = string.IsNullOrWhiteSpace(d.VolumeLabel) ? T("Локальный диск") : d.VolumeLabel,
                    TotalText = T($"{totalGb} ГБ"),
                    FreeText = T($"{freeGb} ГБ"),
                    UsedPercent = usedPercent,
                    IsLowSpace = isLow
                });
            }
            catch
            {
                // Пропускаем недоступный или заблокированный том
            }
        }
    }

    private void LoadSystemInfo()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            string prod = key?.GetValue("ProductName")?.ToString() ?? "Windows";
            string disp = key?.GetValue("DisplayVersion")?.ToString() ?? "";
            string build = key?.GetValue("CurrentBuild")?.ToString() ?? "";
            if (int.TryParse(build, out int buildNumber) && buildNumber >= 22000 && prod.Contains("Windows 10"))
            {
                prod = prod.Replace("Windows 10", "Windows 11");
            }
            OsVersionText = T($"{prod} {disp} (сборка {build})");
        }
        catch
        {
            OsVersionText = "Windows 10 / 11";
        }
    }

    [RelayCommand]
    public void GoToCleanup()
    {
        _mainVM.Navigate("Cleanup");
    }

    [RelayCommand]
    public void GoToAudit()
    {
        _mainVM.OpenSubToolWindow("Audit");
    }

    [RelayCommand]
    public void GoToRegistry()
    {
        _mainVM.OpenSubToolWindow("Registry");
    }

    [RelayCommand]
    public void GoToSystemTasks()
    {
        _mainVM.OpenSubToolWindow("Tasks");
    }

    [RelayCommand]
    public void GoToNetworkSecurity()
    {
        _mainVM.OpenSubToolWindow("Network");
    }

    [RelayCommand]
    public void GoToComponents()
    {
        _mainVM.OpenSubToolWindow("Components");
    }
}


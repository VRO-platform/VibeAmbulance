using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.AiAgents;
using VibeAmbulance.Features.Dashboard;
using VibeAmbulance.Features.Cleanup;
using VibeAmbulance.Features.Audit;
using VibeAmbulance.Features.Settings;
using VibeAmbulance.Features.NetworkSecurity;
using VibeAmbulance.Features.Components;
using VibeAmbulance.Features.RegistryCleaner;
using VibeAmbulance.Features.SystemTasks;
using VibeAmbulance.Features.SystemSecurity;
using VibeAmbulance.Features.SystemSecurity.Models;

namespace VibeAmbulance.Shell;

public partial class MainViewModel : ObservableObject
{
    [ObservableProperty]
    private ObservableObject _currentView;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDashboardActive))]
    [NotifyPropertyChangedFor(nameof(IsAiAgentsActive))]
    [NotifyPropertyChangedFor(nameof(IsCleanupActive))]
    [NotifyPropertyChangedFor(nameof(IsSystemSecurityActive))]
    [NotifyPropertyChangedFor(nameof(IsRegistryActive))]
    [NotifyPropertyChangedFor(nameof(IsSystemTasksActive))]
    [NotifyPropertyChangedFor(nameof(IsAuditActive))]
    [NotifyPropertyChangedFor(nameof(IsNetworkSecurityActive))]
    [NotifyPropertyChangedFor(nameof(IsComponentsActive))]
    [NotifyPropertyChangedFor(nameof(IsSettingsActive))]
    private string _activePage = "Dashboard";

    public bool IsDashboardActive => ActivePage == "Dashboard";
    public bool IsAiAgentsActive => ActivePage == "AiAgents";
    public bool IsCleanupActive => ActivePage == "Cleanup";
    public bool IsSystemSecurityActive => ActivePage == "SystemSecurity";
    public bool IsRegistryActive => ActivePage == "Registry";
    public bool IsSystemTasksActive => ActivePage == "SystemTasks";
    public bool IsAuditActive => ActivePage == "Audit";
    public bool IsNetworkSecurityActive => ActivePage == "NetworkSecurity";
    public bool IsComponentsActive => ActivePage == "Components";
    public bool IsSettingsActive => ActivePage == "Settings";

    public bool IsAdmin => AdminHelper.IsElevated;
    public string VersionText => T($"Версия {AppInfo.Version}");

    public DashboardViewModel DashboardVM { get; }
    public AiAgentsViewModel AiAgentsVM { get; }
    public CleanupViewModel CleanupVM { get; }
    public SystemSecurityViewModel SystemSecurityVM { get; }
    public RegistryViewModel RegistryVM { get; }
    public SystemTasksViewModel SystemTasksVM { get; }
    public AuditViewModel AuditVM { get; }
    public NetworkSecurityViewModel NetworkSecurityVM { get; }
    public ComponentsViewModel ComponentsVM { get; }
    public SettingsViewModel SettingsVM { get; }

    public MainViewModel()
    {
        AiAgentsVM = new AiAgentsViewModel();
        CleanupVM = new CleanupViewModel();
        SystemSecurityVM = new SystemSecurityViewModel();
        RegistryVM = new RegistryViewModel();
        SystemTasksVM = new SystemTasksViewModel();
        AuditVM = new AuditViewModel();
        NetworkSecurityVM = new NetworkSecurityViewModel();
        ComponentsVM = new ComponentsViewModel();
        SettingsVM = new SettingsViewModel();
        DashboardVM = new DashboardViewModel(this);

        SystemSecurityVM.OnOpenSubToolWindow = OpenSubToolWindow;
        SystemSecurityVM.OnOpenVerificationDialog = (report, issue) => OpenVerificationDialog(SystemSecurityVM, report, issue);
        AiAgentsVM.OnOpenSubToolWindow = OpenSubToolWindow;
        AiAgentsVM.OnOpenVerificationDialog = (report, issue) => OpenVerificationDialog(AiAgentsVM, report, issue);
        AiAgentsVM.OnCleanJunk = () =>
        {
            Navigate("Cleanup");
            return CleanupVM.ScanAfterAgentsAsync();
        };

        _currentView = DashboardVM;
    }

    [RelayCommand]
    public void Navigate(string page)
    {
        ActivePage = page;
        CurrentView = page switch
        {
            "Dashboard" => DashboardVM,
            "AiAgents" => AiAgentsVM,
            "Cleanup" => CleanupVM,
            "SystemSecurity" => SystemSecurityVM,
            "Registry" => RegistryVM,
            "SystemTasks" => SystemTasksVM,
            "Audit" => AuditVM,
            "NetworkSecurity" => NetworkSecurityVM,
            "Components" => ComponentsVM,
            "Settings" => SettingsVM,
            _ => DashboardVM
        };
    }

    private readonly Dictionary<string, SubToolWindow> _openSubToolWindows = new(StringComparer.OrdinalIgnoreCase);

    [RelayCommand]
    public void OpenTool(string toolName) => OpenSubToolWindow(toolName);

    public void OpenSubToolWindow(string toolName)
    {
        // The window of a tool shows the same page as Navigate would
        string page = toolName switch
        {
            "Tasks" or "Services" or "Startup" or "Processes" => "SystemTasks",
            "Network" => "NetworkSecurity",
            _ => toolName
        };

        var (title, icon) = toolName switch
        {
            "Tasks" => (T("Задачи планировщика"), "\uE823"),
            "Services" => (T("Службы Windows"), "\uE713"),
            "Startup" => (T("Автозагрузка программ"), "\uE8B7"),
            "Processes" => (T("Процессы и память"), "\uE823"),
            "Registry" => (T("Очистка реестра"), "\uE74C"),
            "Network" => (T("Сеть и порты"), "\uE839"),
            "Components" => (T("Компоненты Windows"), "\uE7B8"),
            "Audit" => (T("Аудит Windows"), "\uE9D9"),
            _ => (T("Инструмент"), "\uE83D")
        };

        if (toolName is "Tasks" or "Services" or "Startup" or "Processes")
        {
            SystemTasksVM.SwitchTabCommand.Execute(toolName);
        }

        if (_openSubToolWindows.TryGetValue(page, out var existingWin) && existingWin.IsLoaded)
        {
            existingWin.UpdateHeader(title, icon);
            if (existingWin.WindowState == WindowState.Minimized)
            {
                existingWin.WindowState = WindowState.Normal;
            }
            existingWin.Activate();
            return;
        }

        object view = toolName switch
        {
            "Registry" => new Features.RegistryCleaner.RegistryCleanerView { DataContext = RegistryVM },
            "Network" => new Features.NetworkSecurity.NetworkSecurityView { DataContext = NetworkSecurityVM },
            "Components" => new Features.Components.ComponentsView { DataContext = ComponentsVM },
            "Audit" => new Features.Audit.AuditView { DataContext = AuditVM },
            _ => new Features.SystemTasks.SystemTasksView { DataContext = SystemTasksVM }
        };

        var win = new SubToolWindow(title, icon, view, () => RefreshPage(page))
        {
            Owner = System.Windows.Application.Current?.MainWindow
        };
        win.Closed += (_, _) => _openSubToolWindows.Remove(page);
        _openSubToolWindows[page] = win;
        win.Show();
    }

    private static void OpenVerificationDialog(IssueCheckViewModel page, SecurityVerificationReport report, SystemSecurityIssue? issue)
    {
        var dlg = new SecurityVerificationDialog(report, issue, i => page.RemediateIssueCommand.ExecuteAsync(i))
        {
            Owner = System.Windows.Application.Current?.MainWindow
        };
        dlg.ShowDialog();
    }

    [RelayCommand]
    public void RefreshActiveView() => RefreshPage(ActivePage);

    private void RefreshPage(string page)
    {
        System.Windows.Input.ICommand? refresh = page switch
        {
            "Dashboard" => DashboardVM.RefreshDrivesCommand,
            "Cleanup" => CleanupVM.RefreshActiveTabCommand,
            "AiAgents" => AiAgentsVM.ScanAllCommand,
            "SystemSecurity" => SystemSecurityVM.ScanAllCommand,
            "Registry" => RegistryVM.ScanCommand,
            "SystemTasks" => SystemTasksVM.RefreshCurrentTabCommand,
            "Audit" => AuditVM.RunAuditCommand,
            "NetworkSecurity" => NetworkSecurityVM.ScanAllCommand,
            "Components" => ComponentsVM.LoadAllComponentsCommand,
            _ => null
        };
        // Executing a running command again would cancel it
        if (refresh?.CanExecute(null) == true) refresh.Execute(null);
    }

    [RelayCommand]
    public void EscapeActive()
    {
        CleanupVM.DismissResultBannerCommand.Execute(null);
    }
}

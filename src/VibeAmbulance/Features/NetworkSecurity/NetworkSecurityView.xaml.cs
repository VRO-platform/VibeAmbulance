using System.Windows;
using System.Windows.Controls;

namespace VibeAmbulance.Features.NetworkSecurity;

public partial class NetworkSecurityView : UserControl
{
    public NetworkSecurityView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (DataContext is NetworkSecurityViewModel vm && vm.AllPorts.Count == 0 && !vm.IsLoading)
        {
            await vm.ScanAllCommand.ExecuteAsync(null);
        }
    }

    private void OnTabPortsClick(object sender, RoutedEventArgs e)
    {
        SwitchTab(TabPortsView);
    }

    private void OnTabSecurityClick(object sender, RoutedEventArgs e)
    {
        SwitchTab(TabSecurityView);
    }

    private void OnTabHostsClick(object sender, RoutedEventArgs e)
    {
        SwitchTab(TabHostsView);
    }

    private void OnTabAdaptersClick(object sender, RoutedEventArgs e)
    {
        SwitchTab(TabAdaptersView);
    }

    private void SwitchTab(FrameworkElement target)
    {
        TabPortsView.Visibility = Visibility.Collapsed;
        TabSecurityView.Visibility = Visibility.Collapsed;
        TabHostsView.Visibility = Visibility.Collapsed;
        TabAdaptersView.Visibility = Visibility.Collapsed;

        target.Visibility = Visibility.Visible;
    }
}

using System.Windows;
using System.Windows.Controls;

namespace VibeAmbulance.Features.Components;

public partial class ComponentsView : UserControl
{
    public ComponentsView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (DataContext is ComponentsViewModel vm && vm.AllFeatures.Count == 0 && !vm.IsBusy)
        {
            await vm.LoadAllComponentsCommand.ExecuteAsync(null);
        }
    }

    private void OnTabFeaturesClick(object sender, RoutedEventArgs e)
    {
        SwitchTab(TabFeaturesView);
    }

    private void OnTabVcClick(object sender, RoutedEventArgs e)
    {
        SwitchTab(TabVcView);
    }

    private void OnTabBloatwareClick(object sender, RoutedEventArgs e)
    {
        SwitchTab(TabBloatwareView);
    }

    private void OnTabDownloaderClick(object sender, RoutedEventArgs e)
    {
        SwitchTab(TabDownloaderView);
    }

    private void SwitchTab(FrameworkElement target)
    {
        TabFeaturesView.Visibility = Visibility.Collapsed;
        TabVcView.Visibility = Visibility.Collapsed;
        TabBloatwareView.Visibility = Visibility.Collapsed;
        TabDownloaderView.Visibility = Visibility.Collapsed;

        target.Visibility = Visibility.Visible;
    }
}

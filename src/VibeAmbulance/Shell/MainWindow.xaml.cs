using System.ComponentModel;
using System.Windows;
using VibeAmbulance.Core;

namespace VibeAmbulance.Shell;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;

    public MainWindow()
    {
        InitializeComponent();
        _vm = new MainViewModel();
        DataContext = _vm;

        // Laptops with display scaling have less room than the default size
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);

        StateChanged += MainWindow_StateChanged;
    }

    private void MainWindow_StateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Maximized)
        {
            MaximizeIcon.Text = "\uE923"; // Restore glyph
        }
        else
        {
            MaximizeIcon.Text = "\uE922"; // Maximize glyph
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (!e.Cancel && OperationTracker.Current is { } operation)
        {
            e.Cancel = !Confirm.Ask(T("Закрыть программу?"),
                T($"Ещё выполняется: {operation}. Если закрыть программу сейчас, работа останется незаконченной."),
                T("Всё равно закрыть"));
        }
    }

    private void OnMinimizeClick(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState.Minimized;
    }

    private void OnMaximizeRestoreClick(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        Close();
    }
}

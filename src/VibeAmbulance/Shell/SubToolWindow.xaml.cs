using System.Windows;
using System.Windows.Input;

namespace VibeAmbulance.Shell;

public partial class SubToolWindow : Window
{
    /// <param name="refresh">Runs the tool's check again (F5).</param>
    public SubToolWindow(string title, string iconGlyph, object viewContent, Action refresh)
    {
        InitializeComponent();
        UpdateHeader(title, iconGlyph);
        ToolContentHolder.Content = viewContent;
        StateChanged += SubToolWindow_StateChanged;
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key != Key.F5) return;
            refresh();
            e.Handled = true;
        };
    }

    public void UpdateHeader(string title, string iconGlyph)
    {
        Title = $"VibeAmbulance — {title}";
        ToolTitleText.Text = title;
        ToolIcon.Text = iconGlyph;
    }

    private void SubToolWindow_StateChanged(object? sender, EventArgs e)
    {
        MaximizeIcon.Text = WindowState == WindowState.Maximized ? "\uE923" : "\uE922";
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

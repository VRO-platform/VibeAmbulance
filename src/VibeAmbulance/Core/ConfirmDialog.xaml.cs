using System.Windows;

namespace VibeAmbulance.Core;

public partial class ConfirmDialog : Window
{
    public ConfirmDialog(ConfirmRequest request)
    {
        InitializeComponent();
        Title = request.Title;
        TitleBlock.Text = request.Title;
        MessageBlock.Text = request.Message;
        ConfirmButton.Content = request.ConfirmText;
        ConfirmButton.Style = (Style)FindResource(request.IsDanger ? "DangerButton" : "PrimaryButton");
        DetailsList.ItemsSource = request.Details;
        DetailsPanel.Visibility = request.Details is { Count: > 0 } ? Visibility.Visible : Visibility.Collapsed;
        Loaded += (_, _) => CancelButton.Focus();
    }

    private void OnConfirmClick(object sender, RoutedEventArgs e) => DialogResult = true;
}

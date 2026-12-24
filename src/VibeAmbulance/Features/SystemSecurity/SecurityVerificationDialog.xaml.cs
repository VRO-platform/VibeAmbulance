using System.Windows;
using System.Windows.Media;
using VibeAmbulance.Core;
using VibeAmbulance.Features.SystemSecurity.Models;

namespace VibeAmbulance.Features.SystemSecurity;

public partial class SecurityVerificationDialog : Window
{
    private readonly SystemSecurityIssue? _issue;
    private readonly Func<SystemSecurityIssue, Task> _fix;

    /// <param name="fix">The same command as on the page: it asks for confirmation and stores the result in the issue.</param>
    public SecurityVerificationDialog(SecurityVerificationReport report, SystemSecurityIssue? issue, Func<SystemSecurityIssue, Task> fix)
    {
        InitializeComponent();
        _issue = issue;
        _fix = fix;
        Show(report);
    }

    private void Show(SecurityVerificationReport report)
    {
        TargetText.Text = report.Target;
        FilePathText.Text = report.FilePath ?? T("Файл не указан");

        (VerdictText.Text, string background, string foreground) = report.Verdict switch
        {
            SecurityThreatVerdict.Safe => (T("Безопасно"), "SuccessSubtleBrush", "SuccessBrush"),
            SecurityThreatVerdict.Unverified => (T("Не подтверждено"), "SubtleFillBrush", "TextSecondaryBrush"),
            SecurityThreatVerdict.Suspicious => (T("Подозрительно"), "WarningSubtleBrush", "WarningBrush"),
            _ => (T("Опасно"), "DangerSubtleBrush", "DangerBrush"),
        };
        VerdictBadge.Background = (Brush)FindResource(background);
        VerdictText.Foreground = (Brush)FindResource(foreground);

        SignatureCard.Visibility = report.Signature is null ? Visibility.Collapsed : Visibility.Visible;
        if (report.Signature is { } signature)
        {
            SignatureStatusText.Text = signature.StatusText;
            SignatureStatusText.Foreground = (Brush)FindResource(signature.Status switch
            {
                SignatureStatus.Trusted => "SuccessBrush",
                SignatureStatus.Tampered => "DangerBrush",
                _ => "WarningBrush",
            });
            SignatureSubjectText.Text = signature.Organization ?? signature.SignerName ?? "—";
            SignatureIssuerText.Text = signature.Issuer ?? "—";
        }

        DetailsCard.Visibility = report is { Exists: true, FileSizeBytes: > 0 } ? Visibility.Visible : Visibility.Collapsed;
        FileSizeText.Text = ByteSize.Format(report.FileSizeBytes);
        EntropyText.Text = T($"{report.EntropyScore:F2} из 8{(report.IsPacked ? T(" (данные сжаты или зашифрованы)") : "")}");
        Sha256Text.Text = report.Sha256Hash ?? T("Не удалось прочитать файл");
        Md5Text.Text = report.Md5Hash ?? T("Не удалось прочитать файл");

        FindingsList.ItemsSource = report.Findings;
        AdviceText.Text = report.ActionableAdvice;

        // The button says what the fix really does, not what the report advises.
        FixButton.Content = _issue?.FixActionName;
        FixButton.Visibility = _issue is { CanFix: true, IsFixed: false } ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void OnFixClick(object sender, RoutedEventArgs e)
    {
        if (_issue is null) return;

        FixButton.IsEnabled = false;
        try
        {
            await _fix(_issue);
        }
        finally
        {
            FixButton.IsEnabled = true;
        }
        FixResultText.Text = _issue.FixStatusMessage;
        FixResultText.Foreground = (Brush)FindResource(_issue.IsFixed ? "SuccessBrush" : "DangerBrush");
        if (_issue.IsFixed) FixButton.Visibility = Visibility.Collapsed;
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}

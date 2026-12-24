using System.Globalization;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Threading;
using VibeAmbulance.Core;

namespace VibeAmbulance;

public partial class App : Application
{
    static App()
    {
        Loc.Use(SettingsService.Default.Current.Language);
        CultureInfo.CurrentCulture = CultureInfo.DefaultThreadCurrentCulture = Loc.Culture;
        FrameworkElement.LanguageProperty.OverrideMetadata(typeof(FrameworkElement),
            new FrameworkPropertyMetadata(XmlLanguage.GetLanguage(Loc.Culture.IetfLanguageTag)));
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += App_DispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += CurrentDomain_UnhandledException;
        TaskScheduler.UnobservedTaskException += TaskScheduler_UnobservedTaskException;

        FileLogger.Default.Info(T("VibeAmbulance запущен."));
    }

    private void App_DispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        FileLogger.Default.Error(T($"Необработанное исключение UI: {e.Exception}"));
        MessageBox.Show(
            T($"Произошла непредвиденная ошибка:\n{e.Exception.Message}\n\nПодробности записаны в журнал логов."),
            T("VibeAmbulance — Ошибка"),
            MessageBoxButton.OK,
            MessageBoxImage.Warning);

        e.Handled = true;
    }

    private void CurrentDomain_UnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception ex)
        {
            FileLogger.Default.Error(T($"Критическое исключение домена: {ex}"));
        }
    }

    private void TaskScheduler_UnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        FileLogger.Default.Error(T($"Необработанная ошибка фоновой задачи: {e.Exception}"));
        e.SetObserved();
    }
}

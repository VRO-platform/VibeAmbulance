using System.Windows;

namespace VibeAmbulance.Core;

/// <param name="Details">What exactly will be changed; shown as a scrollable list.</param>
public sealed record ConfirmRequest(
    string Title,
    string Message,
    string ConfirmText,
    IReadOnlyList<string>? Details = null,
    bool IsDanger = true);

/// <summary>
/// The one confirmation dialog of the program. Every command that changes the system calls it first.
/// Without a visible main window the answer is always "no", so nothing can be changed by accident.
/// </summary>
public static class Confirm
{
    private static readonly AsyncLocal<Func<ConfirmRequest, bool>?> TestAnswer = new();

    public static bool Ask(ConfirmRequest request) => TestAnswer.Value is { } answer ? answer(request) : Show(request);

    public static bool Ask(string title, string message, string confirmText, IReadOnlyList<string>? details = null, bool isDanger = true)
        => Ask(new ConfirmRequest(title, message, confirmText, details, isDanger));

    /// <summary>Answers for the user in unit tests, in the current async flow only.</summary>
    internal static void AnswerInTests(Func<ConfirmRequest, bool>? answer) => TestAnswer.Value = answer;

    private static bool Show(ConfirmRequest request)
    {
        // A dispatcher whose thread has ended would never answer
        if (Application.Current is not { } app || app.Dispatcher.HasShutdownStarted || !app.Dispatcher.Thread.IsAlive) return false;
        return app.Dispatcher.Invoke(() =>
        {
            var owner = app.Windows.OfType<Window>().FirstOrDefault(w => w.IsActive) ?? app.MainWindow;
            if (owner is not { IsLoaded: true }) return false;
            return new ConfirmDialog(request) { Owner = owner }.ShowDialog() == true;
        });
    }
}

namespace VibeAmbulance.Core;

/// <summary>
/// Lets only one operation change the system at a time (cleaning, registry fixes, DISM, services…)
/// and tells the main window what is still running when the user closes it.
/// </summary>
public static class OperationTracker
{
    private static readonly object Sync = new();
    private static string? _current;

    /// <summary>Name of the running operation in Russian, or null.</summary>
    public static string? Current
    {
        get { lock (Sync) return _current; }
    }

    public static string BusyMessage => T($"Дождитесь окончания другой операции: {Current ?? T("завершается")}.");

    /// <summary>Returns null when another operation is running; otherwise dispose the result when done.</summary>
    public static IDisposable? TryBegin(string name)
    {
        lock (Sync)
        {
            if (_current is not null) return null;
            _current = name;
            return new Scope();
        }
    }

    private sealed class Scope : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            lock (Sync)
            {
                if (_disposed) return;
                _disposed = true;
                _current = null;
            }
        }
    }
}

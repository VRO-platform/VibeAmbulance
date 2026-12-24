using System.Text;

namespace VibeAmbulance.Core;

public enum LogLevel { Info, Warning, Error, Delete }

public interface ILogger
{
    void Log(LogLevel level, string message, Exception? ex = null);
    void Info(string message) => Log(LogLevel.Info, message);
    void Warning(string message, Exception? ex = null) => Log(LogLevel.Warning, message, ex);
    void Error(string message, Exception? ex = null) => Log(LogLevel.Error, message, ex);
    /// <summary>Records a deletion (required by SPEC: every deletion is logged).</summary>
    void Deleted(string path, long sizeBytes) => Log(LogLevel.Delete, $"{path} ({ByteSize.Format(sizeBytes)})");
}

/// <summary>
/// Thread-safe file logger: one UTF-8 file per day, %LOCALAPPDATA%\VibeAmbulance\logs\yyyy-MM-dd.log.
/// Logging never throws — a failing log must not break cleanup.
/// </summary>
public sealed class FileLogger : ILogger
{
    private static readonly Lazy<FileLogger> DefaultInstance = new(() => new FileLogger(AppPaths.LogsDirectory));
    public static FileLogger Default => DefaultInstance.Value;

    public void Info(string message) => Log(LogLevel.Info, message);
    public void Warning(string message, Exception? ex = null) => Log(LogLevel.Warning, message, ex);
    public void Error(string message, Exception? ex = null) => Log(LogLevel.Error, message, ex);
    public void Deleted(string path, long sizeBytes) => Log(LogLevel.Delete, $"{path} ({ByteSize.Format(sizeBytes)})");

    private readonly object _sync = new();
    private readonly Encoding _utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    private StreamWriter? _writer;
    private string? _activeDate;

    public FileLogger(string directory) => Directory = directory;

    public string Directory { get; }

    public string CurrentLogFile => Path.Combine(Directory, DateTime.Now.ToString("yyyy-MM-dd") + ".log");

    public void Log(LogLevel level, string message, Exception? ex = null)
    {
        var sb = new StringBuilder();
        sb.Append(DateTime.Now.ToString("HH:mm:ss.fff")).Append(" [").Append(level.ToString().ToUpperInvariant()).Append("] ").Append(message);
        if (ex is not null)
        {
            sb.Append(" | ").Append(ex.GetType().Name).Append(": ").Append(ex.Message);
            if (ex.InnerException is not null)
                sb.Append(" -> ").Append(ex.InnerException.GetType().Name).Append(": ").Append(ex.InnerException.Message);
        }

        try
        {
            lock (_sync)
            {
                string today = DateTime.Now.ToString("yyyy-MM-dd");
                if (_writer == null || _activeDate != today)
                {
                    try { _writer?.Dispose(); } catch { }
                    System.IO.Directory.CreateDirectory(Directory);
                    var fs = new FileStream(CurrentLogFile, FileMode.Append, FileAccess.Write, FileShare.ReadWrite, 4096);
                    _writer = new StreamWriter(fs, _utf8) { AutoFlush = true };
                    _activeDate = today;
                }
                _writer.WriteLine(sb.ToString());
            }
        }
        catch
        {
            // Intentionally swallowed: logging is best-effort.
        }
    }
}

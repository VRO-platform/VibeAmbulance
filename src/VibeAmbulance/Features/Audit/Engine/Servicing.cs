using System.Security;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Audit.Engine;

/// <summary>Starts a Windows tool; replaced in tests, so that they never change this computer.</summary>
internal delegate Task<ProcessResult> ToolRunner(string tool, string[] arguments, ProcessRunOptions options, CancellationToken ct);

/// <summary>Whether Windows still has to restart to finish an installation. This is an ordinary state, not a fault.</summary>
internal static class PendingReboot
{
    public static string Advice => T("Перезагрузите компьютер: Windows закончит начатую установку. До перезагрузки восстановление не запускается, " +
                                 "потому что вмешательство в незаконченную установку может повредить систему.");

    /// <summary>Reads only. Returns the places that ask for a restart, empty when there are none.</summary>
    public static IReadOnlyList<string> Reasons()
    {
        var reasons = new List<string>();
        AddKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", T("установка компонентов Windows"));
        AddKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress", T("незавершённая установка компонентов Windows"));
        AddKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", T("Центр обновления Windows"));

        string pendingXml = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "WinSxS", "pending.xml");
        if (new FileInfo(pendingXml) is { Exists: true, Length: > 0 }) reasons.Add(T("отложенная замена системных файлов"));
        return reasons;

        void AddKey(string path, string reason)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(path);
                if (key != null) reasons.Add(reason);
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
            {
                reasons.Add(reason); // the key exists, but is not readable
            }
        }
    }
}

internal enum ComponentStoreState { Healthy, Repairable, NotRepairable, Unknown }

/// <summary>DISM checks and repairs of the Windows component store. No time limit: stopping DISM half-way is only done when the user asks.</summary>
internal static partial class ComponentStore
{
    private static readonly ProcessRunOptions NoTimeLimit = new() { Timeout = Timeout.InfiniteTimeSpan };

    public static ToolRunner DefaultRunner { get; } = (tool, arguments, options, ct) => ProcessRunner.RunAsync(tool, arguments, options, ct);

    public static async Task<(ComponentStoreState State, string Message)> ScanAsync(ToolRunner run, IProgress<string>? log, CancellationToken ct)
    {
        var result = await run("dism.exe", ["/English", "/Online", "/Cleanup-Image", "/ScanHealth"], WithProgress(log, T("Проверка хранилища компонентов")), ct).ConfigureAwait(false);
        return ReadScan(result);
    }

    /// <summary>The wording is fixed because DISM is started with /English on every Windows language.</summary>
    internal static (ComponentStoreState State, string Message) ReadScan(ProcessResult result)
    {
        if (!result.Success) return (ComponentStoreState.Unknown, T($"DISM не смог проверить хранилище компонентов: {Failure(result)}"));
        if (result.StdOut.Contains("No component store corruption detected", StringComparison.OrdinalIgnoreCase))
            return (ComponentStoreState.Healthy, T("Повреждений хранилища компонентов не обнаружено."));
        if (result.StdOut.Contains("cannot be repaired", StringComparison.OrdinalIgnoreCase))
            return (ComponentStoreState.NotRepairable, T("Хранилище компонентов повреждено, и DISM не может его восстановить. Поможет обновление Windows поверх (с сохранением файлов)."));
        if (result.StdOut.Contains("repairable", StringComparison.OrdinalIgnoreCase))
            return (ComponentStoreState.Repairable, T("Хранилище компонентов повреждено, его можно восстановить."));
        return (ComponentStoreState.Unknown, T("DISM завершился без ошибки, но не сообщил о состоянии хранилища компонентов."));
    }

    public static async Task<(bool Success, bool RequiresReboot, string Message)> RestoreAsync(ToolRunner run, IProgress<string>? log, CancellationToken ct)
    {
        var result = await run("dism.exe", ["/English", "/Online", "/Cleanup-Image", "/RestoreHealth", "/NoRestart"], WithProgress(log, T("Восстановление хранилища компонентов")), ct).ConfigureAwait(false);
        return result switch
        {
            { Success: true } => (true, false, T("Хранилище компонентов восстановлено.")),
            { ExitCode: 3010 } => (true, true, T("Хранилище компонентов восстановлено, нужна перезагрузка.")),
            _ => (false, false, T($"DISM не восстановил хранилище компонентов: {Failure(result)}"))
        };
    }

    public static string Failure(ProcessResult result)
    {
        if (result.StartError != null) return result.StartError;
        if (result.TimedOut) return T("превышено время ожидания");
        string text = string.IsNullOrWhiteSpace(result.StdErr) ? result.StdOut : result.StdErr;
        string last = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault() ?? "";
        return T($"код {result.ExitCode} (0x{result.ExitCode:X8}). {last}").TrimEnd();
    }

    private static ProcessRunOptions WithProgress(IProgress<string>? log, string stage)
    {
        if (log == null) return NoTimeLimit;
        log.Report(T($"{stage}: DISM запущен, это может занять 10–30 минут..."));
        return NoTimeLimit with { OutputLine = new PercentProgress(log, stage) };
    }

    /// <summary>Turns "[==== 23.4% ====]" into a Russian status line.</summary>
    private sealed class PercentProgress(IProgress<string> log, string stage) : IProgress<string>
    {
        public void Report(string value)
        {
            var match = Percent().Match(value);
            if (match.Success) log.Report($"{stage}: {match.Groups[1].Value}%");
        }
    }

    [GeneratedRegex(@"(\d{1,3})(?:\.\d)?%")]
    private static partial Regex Percent();
}

using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace VibeAmbulance.Core;

/// <summary>How to decode the output of a child process.</summary>
public enum OutputEncodingMode
{
    /// <summary>
    /// Detect per stream/line: UTF-16LE (sfc.exe writes it when redirected), strict UTF-8,
    /// otherwise the OEM code page (DISM and most console tools on ru-RU write CP866).
    /// </summary>
    Auto,
    Oem,
    Utf8,
    Unicode,
}

public sealed record ProcessRunOptions
{
    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(5);
    public OutputEncodingMode Encoding { get; init; } = OutputEncodingMode.Auto;
    public string? WorkingDirectory { get; init; }
    /// <summary>Receives each non-empty decoded line of stdout and stderr as it arrives (CR and LF both split lines).</summary>
    public IProgress<string>? OutputLine { get; init; }
}

public sealed record ProcessResult(
    int ExitCode,
    string StdOut,
    string StdErr,
    bool TimedOut,
    TimeSpan Duration,
    string? StartError = null)
{
    public bool Started => StartError is null;
    public bool Success => Started && !TimedOut && ExitCode == 0;
}

/// <summary>Runs an external executable asynchronously with a timeout and captures its output.</summary>
public static class ProcessRunner
{
    static ProcessRunner()
    {
        // Needed for CP866 and other OEM code pages on .NET (Core).
        System.Text.Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public static Encoding OemEncoding { get; } = GetOemEncoding();

    private static Encoding GetOemEncoding()
    {
        System.Text.Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        try
        {
            bool isRussianUi = CultureInfo.CurrentUICulture.Name.StartsWith("ru", StringComparison.OrdinalIgnoreCase) ||
                               CultureInfo.InstalledUICulture.Name.StartsWith("ru", StringComparison.OrdinalIgnoreCase);
            if (isRussianUi)
            {
                return System.Text.Encoding.GetEncoding(866);
            }

            int oemCp = GetOEMCP();
            return oemCp > 0 ? System.Text.Encoding.GetEncoding(oemCp) : System.Text.Encoding.GetEncoding(866);
        }
        catch
        {
            return System.Text.Encoding.GetEncoding(866);
        }
    }

    /// <summary>The code page Windows gives to console programs, whatever the language of this interface.</summary>
    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern int GetOEMCP();

    /// <summary>
    /// Runs <paramref name="fileName"/>. On timeout the process tree is killed and
    /// <see cref="ProcessResult.TimedOut"/> is set. On cancellation the process tree is killed and
    /// <see cref="OperationCanceledException"/> is thrown. If the process cannot be started,
    /// a result with <see cref="ProcessResult.StartError"/> is returned (no exception).
    /// </summary>
    public static async Task<ProcessResult> RunAsync(
        string fileName,
        IEnumerable<string> arguments,
        ProcessRunOptions? options = null,
        CancellationToken ct = default)
    {
        options ??= new ProcessRunOptions();
        ct.ThrowIfCancellationRequested();

        string? executable = ResolveExecutable(fileName);
        if (executable is null)
            return new ProcessResult(-1, "", "", false, TimeSpan.Zero, T($"Программа {fileName} не найдена в системных папках Windows"));

        var psi = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            WorkingDirectory = options.WorkingDirectory ?? string.Empty,
        };
        foreach (var arg in arguments)
            psi.ArgumentList.Add(arg);

        var sw = Stopwatch.StartNew();
        using var process = new Process { StartInfo = psi };
        try
        {
            if (!process.Start())
                return new ProcessResult(-1, "", "", false, sw.Elapsed, T("Процесс не запустился"));
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or FileNotFoundException)
        {
            return new ProcessResult(-1, "", "", false, sw.Elapsed, ex.Message);
        }

        try { process.StandardInput.Close(); } catch { /* not important */ }

        var stdoutTask = ReadStreamAsync(process.StandardOutput.BaseStream, options.Encoding, options.OutputLine);
        var stderrTask = ReadStreamAsync(process.StandardError.BaseStream, options.Encoding, options.OutputLine);

        using var timeoutCts = new CancellationTokenSource(options.Timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
        bool timedOut = false;
        try
        {
            await process.WaitForExitAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            KillTree(process);
            if (ct.IsCancellationRequested)
            {
                await Task.WhenAny(Task.WhenAll(stdoutTask, stderrTask), Task.Delay(2000)).ConfigureAwait(false);
                throw;
            }
            timedOut = true;
        }

        // Child processes may keep the pipes open; don't wait forever for EOF.
        await Task.WhenAny(Task.WhenAll(stdoutTask, stderrTask), Task.Delay(5000)).ConfigureAwait(false);
        string stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : "";
        string stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : "";

        int exitCode = -1;
        try { if (process.HasExited) exitCode = process.ExitCode; } catch { /* ignore */ }

        return new ProcessResult(exitCode, stdout, stderr, timedOut, sw.Elapsed);
    }

    public static Task<ProcessResult> RunAsync(string fileName, string arguments, ProcessRunOptions? options = null, CancellationToken ct = default)
        => RunAsync(fileName, SplitArgs(arguments), options, ct);

    /// <summary>
    /// Turns a bare tool name into its full path inside the Windows folder. This program runs elevated, so a
    /// same-named file from its own folder or from a user-writable PATH folder must never start instead.
    /// </summary>
    internal static string? ResolveExecutable(string fileName)
    {
        if (fileName.IndexOfAny(['\\', '/', ':']) >= 0) return fileName;

        string name = Path.HasExtension(fileName) ? fileName : fileName + ".exe";
        string system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string[] folders = [system, Path.Combine(system, "WindowsPowerShell", "v1.0"), Path.Combine(system, "wbem"),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows)];
        return folders.Select(f => Path.Combine(f, name)).FirstOrDefault(File.Exists);
    }

    /// <summary>Makes a PowerShell string literal, so that a name taken from the system cannot become code.</summary>
    public static string QuoteForPowerShell(string value)
    {
        // PowerShell treats the typographic single quotes as quotes too.
        var sb = new StringBuilder("'", value.Length + 2);
        foreach (char c in value)
        {
            if (c is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B') sb.Append(c);
            sb.Append(c);
        }
        return sb.Append('\'').ToString();
    }

    private static IEnumerable<string> SplitArgs(string arguments)
    {
        // Simple splitter honoring double quotes; use the IEnumerable overload for anything complex.
        var current = new StringBuilder();
        bool inQuotes = false;
        foreach (char c in arguments)
        {
            if (c == '"') { inQuotes = !inQuotes; continue; }
            if (char.IsWhiteSpace(c) && !inQuotes)
            {
                if (current.Length > 0) { yield return current.ToString(); current.Clear(); }
                continue;
            }
            current.Append(c);
        }
        if (current.Length > 0) yield return current.ToString();
    }

    private static void KillTree(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch
        {
            // Already exited or access denied.
        }
    }

    private static async Task<string> ReadStreamAsync(Stream stream, OutputEncodingMode mode, IProgress<string>? lineSink)
    {
        var decoder = new OutputDecoder(mode);
        var buffer = new byte[8192];
        var result = new StringBuilder();
        int read;
        while ((read = await stream.ReadAsync(buffer).ConfigureAwait(false)) > 0)
        {
            foreach (var line in decoder.Feed(buffer.AsSpan(0, read)))
                Emit(line);
        }
        foreach (var line in decoder.Flush())
            Emit(line);
        return result.ToString().TrimEnd('\r', '\n');

        void Emit(string line)
        {
            result.AppendLine(line);
            if (lineSink is not null && line.Trim().Length > 0)
                lineSink.Report(line);
        }
    }

    /// <summary>Decodes raw process output into lines. Public for unit tests.</summary>
    internal sealed class OutputDecoder(OutputEncodingMode mode)
    {
        private readonly List<byte> _pending = [];
        private bool? _isUnicode = mode switch
        {
            OutputEncodingMode.Unicode => true,
            OutputEncodingMode.Auto => null,
            _ => false,
        };

        public IEnumerable<string> Feed(ReadOnlySpan<byte> chunk)
        {
            _pending.AddRange(chunk.ToArray());
            _isUnicode ??= LooksLikeUtf16(_pending);
            return DrainLines(final: false);
        }

        public IEnumerable<string> Flush() => DrainLines(final: true);

        private List<string> DrainLines(bool final)
        {
            var lines = new List<string>();
            if (_isUnicode is null && !final)
                return lines;                             // encoding not decided yet (fewer than 2 bytes)
            int unit = _isUnicode == true ? 2 : 1;
            int start = 0;
            for (int i = 0; i + unit <= _pending.Count; i += unit)
            {
                byte b = _pending[i];
                bool isBreak = (b == 0x0A || b == 0x0D) && (unit == 1 || _pending[i + 1] == 0);
                if (!isBreak) continue;
                lines.Add(Decode(start, i - start));
                start = i + unit;
            }
            if (final && start < _pending.Count)
            {
                lines.Add(Decode(start, _pending.Count - start));
                start = _pending.Count;
            }
            _pending.RemoveRange(0, start);
            // CR LF pairs and CR-only progress updates produce empty fragments; drop them.
            return lines.Where(l => l.Length > 0).ToList();
        }

        private string Decode(int start, int count)
        {
            if (count <= 0) return string.Empty;
            var bytes = _pending.GetRange(start, count).ToArray();
            if (_isUnicode == true)
                return EncodingSanitizer.Sanitize(System.Text.Encoding.Unicode.GetString(bytes));
            if (mode == OutputEncodingMode.Utf8)
                return EncodingSanitizer.Sanitize(System.Text.Encoding.UTF8.GetString(bytes));
            if (mode == OutputEncodingMode.Oem)
                return EncodingSanitizer.Sanitize(OemEncoding.GetString(bytes));

            return EncodingSanitizer.DecodeSmart(bytes);
        }

        private static bool? LooksLikeUtf16(List<byte> data)
        {
            if (data.Count < 2) return null;              // decide later
            if (data[0] == 0xFF && data[1] == 0xFE) return true;
            int pairs = Math.Min(data.Count / 2, 512);
            int zeroHigh = 0;
            for (int i = 0; i < pairs; i++)
                if (data[i * 2 + 1] == 0) zeroHigh++;
            return zeroHigh * 3 > pairs;                  // > 1/3 of high bytes are zero → UTF-16LE
        }
    }
}

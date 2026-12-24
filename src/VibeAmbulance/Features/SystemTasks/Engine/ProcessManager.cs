using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using VibeAmbulance.Core;
using VibeAmbulance.Features.SystemTasks.Models;

namespace VibeAmbulance.Features.SystemTasks.Engine;

/// <summary>Lists running processes with their load and signature, and ends one process on request.</summary>
public sealed class ProcessManager
{
    private const uint TerminateRight = 0x0001;
    private const uint SynchronizeRight = 0x00100000;
    private const int ProcessBreakOnTermination = 29;
    private const uint WaitObject0 = 0;

    private readonly ThreatKnowledgeBase _threatKb;

    public ProcessManager(ThreatKnowledgeBase? threatKb = null)
    {
        _threatKb = threatKb ?? new ThreatKnowledgeBase();
    }

    public async Task<IReadOnlyList<ProcessInfoItem>> GetProcessesAsync(CancellationToken ct = default)
    {
        return await Task.Run<IReadOnlyList<ProcessInfoItem>>(async () =>
        {
            // The load is the processor time spent between two readings.
            var before = Sample().ToDictionary(p => p.Pid);
            var clock = Stopwatch.StartNew();
            await Task.Delay(250, ct);
            var now = Sample();
            double elapsedMs = clock.Elapsed.TotalMilliseconds * Environment.ProcessorCount;

            // Checking the signatures of about 100 different files one by one takes seconds; later calls use the cache.
            return now.AsParallel().WithCancellation(ct).WithDegreeOfParallelism(Math.Max(1, Environment.ProcessorCount / 2))
                .Select(p =>
                {
                    double cpu = before.TryGetValue(p.Pid, out var old) && p.Cpu is { } used && old.Cpu is { } usedBefore
                        ? Math.Clamp((used - usedBefore).TotalMilliseconds / elapsedMs * 100, 0, 100)
                        : 0;
                    return Describe(p.Pid, p.Name, p.RamBytes / (1024.0 * 1024.0), cpu);
                })
                .OrderByDescending(p => p.CpuPercent).ThenByDescending(p => p.RamMb).ToList();
        }, ct);
    }

    private ProcessInfoItem Describe(int pid, string name, double ramMb, double cpuPercent)
    {
        var facts = ProcessInspector.Read(pid);
        string company = "", description = name;
        if (facts.Path.Length > 0)
        {
            try
            {
                var version = FileVersionInfo.GetVersionInfo(facts.Path);
                company = EncodingSanitizer.Sanitize(version.CompanyName ?? "");
                if (!string.IsNullOrWhiteSpace(version.FileDescription)) description = EncodingSanitizer.Sanitize(version.FileDescription);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The file was deleted or replaced after the start; the name is shown instead.
            }
        }

        var threat = _threatKb.EvaluateProcess(pid, name, facts.Path, facts.CommandLine, facts.IsElevated,
            facts.Path.Length > 0 ? AuthenticodeVerifier.Verify(facts.Path) : null);
        return new ProcessInfoItem(pid, name, ramMb, cpuPercent, company, description, facts.Path, facts.IsElevated,
            threat.IsThreat, threat.IsThreat ? threat.Rationale : "", threat, facts.StartTime);
    }

    private static List<(int Pid, string Name, long RamBytes, TimeSpan? Cpu)> Sample()
    {
        var result = new List<(int, string, long, TimeSpan?)>();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    TimeSpan? cpu = null;
                    try
                    {
                        // The idle process counts the time when the processor does nothing.
                        if (process.Id != 0) cpu = process.TotalProcessorTime;
                    }
                    catch (Win32Exception)
                    {
                        // Windows hides the time of protected processes.
                    }
                    result.Add((process.Id, process.ProcessName, process.WorkingSet64, cpu));
                }
                catch (InvalidOperationException)
                {
                    // The process ended while the list was being read.
                }
            }
        }
        return result;
    }

    /// <summary>
    /// Ends exactly the process that the user saw in the list: Windows reuses process numbers, so the start time
    /// is checked on the same handle that is used for ending. Child processes keep running.
    /// </summary>
    public bool TerminateProcess(int pid, string expectedName, DateTime? expectedStartTime, out string message)
    {
        bool ended = TryTerminate(pid, expectedName, expectedStartTime, out message);
        if (ended) FileLogger.Default.Info($"[ProcessManager] {message}");
        else FileLogger.Default.Warning($"[ProcessManager] {message}");
        return ended;
    }

    private static bool TryTerminate(int pid, string expectedName, DateTime? expectedStartTime, out string message)
    {
        if (CriticalProcesses.IsReservedPid(pid))
        {
            message = pid == Environment.ProcessId ? T("Это сама программа VibeAmbulance.") : T("Это ядро Windows, завершить его нельзя.");
            return false;
        }

        using var handle = ProcessInspector.OpenProcess(TerminateRight | SynchronizeRight | ProcessInspector.QueryLimitedInformation, false, pid);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            const int invalidParameter = 87;
            message = error == invalidParameter
                ? T($"Процесс «{expectedName}» уже завершился сам.")
                : T($"Windows не дала завершить «{expectedName}» (PID {pid}): {new Win32Exception(error).Message}");
            return error == invalidParameter;
        }

        if (expectedStartTime is null || ProcessInspector.GetStartTime(handle) != expectedStartTime)
        {
            message = T($"Номер {pid} теперь принадлежит другому процессу или процесс не удалось опознать. Обновите список.");
            return false;
        }

        if (CriticalProcesses.Contains(expectedName) && !IsImpostor(ProcessInspector.GetPath(handle)) || IsMarkedCritical(handle))
        {
            message = T($"«{expectedName}» нужен для работы или защиты Windows. Без него компьютер аварийно перезагрузится или останется без защиты.");
            return false;
        }

        const uint timeoutMs = 5000;
        if (!NativeTerminateProcess(handle, 1))
        {
            message = T($"Windows не дала завершить «{expectedName}» (PID {pid}): {new Win32Exception(Marshal.GetLastWin32Error()).Message}");
            return false;
        }
        bool ended = WaitForSingleObject(handle, timeoutMs) == WaitObject0;
        message = ended
            ? T($"Процесс «{expectedName}» (PID {pid}) завершён.")
            : T($"Процесс «{expectedName}» (PID {pid}) не завершился за {timeoutMs / 1000} секунд.");
        return ended;
    }

    /// <summary>A program that only borrowed the name of a system process may be ended.</summary>
    private static bool IsImpostor(string path)
        => path.Length > 0 &&
           !path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\", StringComparison.OrdinalIgnoreCase) &&
           !AuthenticodeVerifier.Verify(path).IsMicrosoft;

    /// <summary>Windows shows a blue screen when a process with this mark ends, whatever its name is.</summary>
    private static bool IsMarkedCritical(SafeProcessHandle handle)
    {
        IntPtr flag = Marshal.AllocHGlobal(sizeof(int));
        try
        {
            return ProcessInspector.NtQueryInformationProcess(handle, ProcessBreakOnTermination, flag, sizeof(int), out _) == 0 && Marshal.ReadInt32(flag) != 0;
        }
        finally
        {
            Marshal.FreeHGlobal(flag);
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "TerminateProcess", SetLastError = true)]
    private static extern bool NativeTerminateProcess(SafeProcessHandle process, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);
}

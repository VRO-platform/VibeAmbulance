using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace VibeAmbulance.Features.SystemTasks.Engine;

/// <summary>What Windows tells about a process to a caller with the smallest access right.</summary>
internal sealed record ProcessFacts(string Path, string CommandLine, bool IsElevated, DateTime? StartTime)
{
    public static ProcessFacts Unknown { get; } = new("", "", false, null);
}

/// <summary>Reads facts about running processes with PROCESS_QUERY_LIMITED_INFORMATION, which works even for protected ones.</summary>
internal static class ProcessInspector
{
    public const uint QueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;
    private const int TokenElevation = 20;
    private const int ProcessCommandLineInformation = 60;

    public static ProcessFacts Read(int pid)
    {
        using var handle = OpenProcess(QueryLimitedInformation, false, pid);
        return handle.IsInvalid
            ? ProcessFacts.Unknown
            : new ProcessFacts(GetPath(handle), GetCommandLine(handle), IsElevated(handle), GetStartTime(handle));
    }

    /// <param name="native">True returns "\Device\HarddiskVolume3\…", the form in which Windows names mapped files.</param>
    public static string GetPath(SafeProcessHandle process, bool native = false)
    {
        var buffer = new StringBuilder(32768);
        uint length = (uint)buffer.Capacity;
        return QueryFullProcessImageName(process, native ? 1u : 0u, buffer, ref length) ? buffer.ToString() : "";
    }

    public static DateTime? GetStartTime(SafeProcessHandle process)
        => GetProcessTimes(process, out long created, out _, out _, out _) ? DateTime.FromFileTime(created) : null;

    private static bool IsElevated(SafeProcessHandle process)
    {
        if (!OpenProcessToken(process, TokenQuery, out var token)) return false;
        using (token)
        {
            return GetTokenInformation(token, TokenElevation, out int elevated, sizeof(int), out _) && elevated != 0;
        }
    }

    private static string GetCommandLine(SafeProcessHandle process)
    {
        NtQueryInformationProcess(process, ProcessCommandLineInformation, IntPtr.Zero, 0, out uint size);
        if (size == 0) return "";
        IntPtr buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (NtQueryInformationProcess(process, ProcessCommandLineInformation, buffer, size, out _) != 0) return "";
            // UNICODE_STRING: length in bytes, then (aligned) the pointer to the text.
            int bytes = (ushort)Marshal.ReadInt16(buffer);
            IntPtr text = Marshal.ReadIntPtr(buffer, IntPtr.Size);
            return text == IntPtr.Zero ? "" : Marshal.PtrToStringUni(text, bytes / 2);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern SafeProcessHandle OpenProcess(uint access, bool inheritHandle, int pid);

    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(SafeProcessHandle process, int informationClass, IntPtr information, uint length, out uint returnLength);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder name, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long exited, out long kernel, out long user);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int informationClass, out int information, int length, out int returnLength);
}

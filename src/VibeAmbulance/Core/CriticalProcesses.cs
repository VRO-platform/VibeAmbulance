namespace VibeAmbulance.Core;

/// <summary>Processes whose termination crashes Windows, ends the session or stops the protection.</summary>
public static class CriticalProcesses
{
    private static readonly HashSet<string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "system idle process", "idle", "registry", "secure system", "memory compression", "vmmem",
        "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso", "svchost", "fontdrvhost", "dwm",
        "logonui", "sihost", "msmpeng", "nissrv", "securityhealthservice", "sgrmbroker", "trustedinstaller", "tiworker",
    };

    /// <param name="processName">Process or file name, with or without ".exe".</param>
    public static bool Contains(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        string name = processName.Trim();
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name = name[..^4];
        return Names.Contains(name);
    }

    /// <summary>True for PIDs that must never be terminated: Idle, System and this program itself.</summary>
    public static bool IsReservedPid(int pid) => pid is 0 or 4 || pid == Environment.ProcessId;
}

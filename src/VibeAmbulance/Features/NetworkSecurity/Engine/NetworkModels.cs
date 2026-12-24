using VibeAmbulance.Core;

namespace VibeAmbulance.Features.NetworkSecurity.Engine;

public sealed record PortInfo(
    string Protocol,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    string State,
    int ProcessId,
    string ProcessName,
    bool IsSuspicious,
    string? SuspiciousReason = null,
    string? ProcessPath = null)
{
    /// <summary>Together with the PID it identifies the process: Windows gives a freed PID to another program.</summary>
    public DateTime? ProcessStartTime { get; init; }

    /// <summary>A remark worth reading that is not a sign of a threat.</summary>
    public string? Note { get; init; }

    public string? SignatureText { get; init; }

    public FirewallReach Reach { get; init; } = FirewallReach.Unknown;

    /// <summary>This program added a firewall rule that blocks the port.</summary>
    public bool IsBlockedByRule { get; init; }

    /// <summary>The port waits for connections (UDP has no states: an open UDP port always receives).</summary>
    public bool IsListening => State == "LISTENING" || Protocol == "UDP";

    public string DisplayEndpoint => LocalAddress.Contains(':') ? $"[{LocalAddress}]:{LocalPort}" : $"{LocalAddress}:{LocalPort}";
    public string DisplayRemote => RemotePort > 0 ? $"{RemoteAddress}:{RemotePort}" : "-";

    public string RemoteDetail => RemotePort > 0 ? T($", подключён к {DisplayRemote}") : "";

    public string StateText => State switch
    {
        "LISTENING" => T("Открыт"),
        "ESTABLISHED" => T("Подключён"),
        "SYN_SENT" or "SYN_RCVD" => T("Подключается"),
        "FIN_WAIT1" or "FIN_WAIT2" or "CLOSE_WAIT" or "CLOSING" or "LAST_ACK" or "TIME_WAIT" or "DELETE_TCB" => T("Закрывается"),
        "CLOSED" => T("Закрыт"),
        _ => Protocol == "UDP" ? T("Открыт") : State,
    };

    public string AccessText => !IsListening ? "—"
        : NetworkScanner.IsLoopback(LocalAddress) ? T("Только этот ПК")
        : IsBlockedByRule ? T("Закрыт вами")
        : Reach switch
        {
            FirewallReach.Blocked => T("Закрыт"),
            FirewallReach.Limited => T("Открыт частично"),
            FirewallReach.Open => T("Открыт для сети"),
            _ => T("Неизвестно"),
        };

    /// <summary>The same in full, for the details of one port.</summary>
    public string AccessDetail => !IsListening ? T("Это соединение, а не открытый порт.")
        : NetworkScanner.IsLoopback(LocalAddress) ? T("Порт доступен только программам на этом компьютере.")
        : IsBlockedByRule ? T("Порт закрыт правилом брандмауэра, которое добавили вы.")
        : Reach switch
        {
            FirewallReach.Blocked => T("Брандмауэр не пускает к этому порту другие компьютеры."),
            FirewallReach.Limited => T("Брандмауэр пускает к порту только часть компьютеров, например из локальной сети."),
            FirewallReach.Open => T("Брандмауэр пускает к порту другие компьютеры из текущей сети."),
            _ => T("Не удалось определить, пускает ли брандмауэр к порту другие компьютеры."),
        };

    public string AttentionText => SuspiciousReason ?? Note ?? T("Замечаний нет");

    /// <summary>System processes that Windows cannot live without are never offered for termination.</summary>
    public bool CanTerminate => !string.IsNullOrWhiteSpace(ProcessName)
        && !CriticalProcesses.IsReservedPid(ProcessId) && !CriticalProcesses.Contains(ProcessName);

    /// <summary>Blocking makes sense only for a port that other computers could reach.</summary>
    public bool CanBlock => IsListening && !IsBlockedByRule && !NetworkScanner.IsLoopback(LocalAddress);
}

/// <param name="Enabled">null when the state could not be read.</param>
public sealed record FirewallProfileInfo(
    string ProfileName,
    bool? Enabled,
    string InboundAction,
    string OutboundAction)
{
    /// <summary>False only when the profile is known to be off; <see cref="Enabled"/> tells an unknown state apart.</summary>
    public bool IsEnabled => Enabled != false;

    public string StatusText => Enabled switch { true => T("Включён"), false => T("Выключен"), _ => T("Не удалось определить") };
}

public sealed record HostsEntry(
    string IpAddress,
    string HostName,
    bool IsSuspicious,
    string? SuspiciousReason = null,
    string? Comment = null)
{
    public string Kind { get; init; } = "";
    public string Explanation { get; init; } = "";

    /// <summary>Ticked by the user for removal. Nothing is ticked in advance.</summary>
    public bool IsSelected { get; set; }

    public string DisplayText => $"{IpAddress}\t{HostName}" + (string.IsNullOrWhiteSpace(Comment) ? "" : $" # {Comment}");
}

/// <param name="Error">Why the file could not be read; the entries are then unknown, not absent.</param>
public sealed record HostsAuditResult(
    string FilePath,
    bool Exists,
    bool IsWritable,
    IReadOnlyList<HostsEntry> Entries,
    int SuspiciousCount,
    int TelemetryBlockedCount,
    string? Error = null);

public sealed record NetworkAdapterInfo(
    string Id,
    string Name,
    string Description,
    string Status,
    string Speed,
    string Ipv4,
    string Gateway,
    string Dns,
    string MacAddress);

public sealed record PingCheckResult(
    string Host,
    bool Success,
    long RoundtripMs,
    string Status);

/// <summary>For every feature: true = protects, false = off, null = the state could not be read or the feature does not exist here.</summary>
public sealed record KernelSecurityReport(
    bool? SecureBootEnabled,
    string SecureBootStatus,
    string SecureBootDetail,
    bool? HvciEnabled,
    string HvciStatus,
    string HvciDetail,
    bool? DepEnabled,
    string DepStatus,
    string DepDetail,
    bool? DefenderRealtimeEnabled,
    string DefenderRealtimeStatus,
    string DefenderRealtimeDetail,
    bool? BitLockerEnabled,
    string BitLockerStatus,
    string BitLockerDetail);

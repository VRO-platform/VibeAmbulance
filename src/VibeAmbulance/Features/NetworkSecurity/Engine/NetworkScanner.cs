using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.NetworkSecurity.Engine;

public sealed class NetworkScanner
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;
    private const int NO_ERROR = 0;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int TableClass,
        uint reserved = 0);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int TableClass,
        uint reserved = 0);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, [Out] char[] path, ref int length);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucRemoteAddr;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDPROW_OWNER_PID
    {
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        public uint dwOwningPid;
    }

    /// <summary>One row of a Windows connection table.</summary>
    private readonly record struct Socket(string Protocol, string LocalIp, uint LocalPort, string RemoteIp, uint RemotePort, string State, uint ProcessId);

    /// <summary>
    /// Lists the open TCP and UDP ports with their programs and says for each what is known about its safety.
    /// </summary>
    public Task<IReadOnlyList<PortInfo>> GetActivePortsAsync(CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var sockets = new List<Socket>();
            sockets.AddRange(ReadTable<MIB_TCPROW_OWNER_PID>(isTcp: true, AF_INET, r => new Socket("TCP", Ip(r.dwLocalAddr), r.dwLocalPort, Ip(r.dwRemoteAddr), r.dwRemotePort, ResolveTcpState(r.dwState), r.dwOwningPid)));
            sockets.AddRange(ReadTable<MIB_TCP6ROW_OWNER_PID>(isTcp: true, AF_INET6, r => new Socket("TCP", Ip(r.ucLocalAddr), r.dwLocalPort, Ip(r.ucRemoteAddr), r.dwRemotePort, ResolveTcpState(r.dwState), r.dwOwningPid)));
            sockets.AddRange(ReadTable<MIB_UDPROW_OWNER_PID>(isTcp: false, AF_INET, r => new Socket("UDP", Ip(r.dwLocalAddr), r.dwLocalPort, "*", 0, "-", r.dwOwningPid)));
            sockets.AddRange(ReadTable<MIB_UDP6ROW_OWNER_PID>(isTcp: false, AF_INET6, r => new Socket("UDP", Ip(r.ucLocalAddr), r.dwLocalPort, "*", 0, "-", r.dwOwningPid)));
            ct.ThrowIfCancellationRequested();

            var processes = BuildProcessCache();
            var rules = WindowsFirewall.ReadRules();
            int activeMask = WindowsFirewall.ReadActiveProfiles() ?? 0;
            var activeProfiles = WindowsFirewall.ReadProfiles().Where(p => (p.Mask & activeMask) != 0).ToList();
            bool hasPublicAddress = HasPublicIpv4Address();

            // Hashing large program files takes most of the time, so the results are prepared in parallel; the verifier keeps them.
            var programs = sockets.Select(s => processes.GetValueOrDefault((int)s.ProcessId)?.Path).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);
            Parallel.ForEach(programs, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = 4 }, path => AuthenticodeVerifier.Verify(path));

            var ports = new List<PortInfo>(sockets.Count);
            foreach (var socket in sockets)
            {
                ct.ThrowIfCancellationRequested();
                int pid = (int)socket.ProcessId, port = DecodePort(socket.LocalPort);
                var process = processes.GetValueOrDefault(pid, new ProcessDetails(T("Неизвестный процесс"), null, null));
                var signature = process.Path is null ? null : AuthenticodeVerifier.Verify(process.Path);
                var info = new PortInfo(socket.Protocol, socket.LocalIp, port, socket.RemoteIp, DecodePort(socket.RemotePort), socket.State, pid, process.Name,
                    IsSuspicious: false, ProcessPath: process.Path)
                {
                    ProcessStartTime = process.StartTime,
                    SignatureText = signature?.StatusText,
                };
                if (info.IsListening && !IsLoopback(info.LocalAddress))
                {
                    info = info with
                    {
                        Reach = WindowsFirewall.Evaluate(rules, activeProfiles, info.Protocol, port, pid == 4 ? "System" : process.Path),
                        IsBlockedByRule = WindowsFirewall.HasBlockRule(rules, info.Protocol, port),
                    };
                }

                var (isSuspicious, text) = AssessPort(info, signature?.Status, hasPublicAddress);
                ports.Add(info with { IsSuspicious = isSuspicious, SuspiciousReason = isSuspicious ? text : null, Note = isSuspicious ? null : text });
            }

            return (IReadOnlyList<PortInfo>)ports
                .OrderByDescending(p => p.IsSuspicious)
                .ThenBy(p => p.Protocol)
                .ThenBy(p => p.LocalPort)
                .ToList();
        }, ct);
    }

    private static string Ip(uint address) => new IPAddress(address).ToString();
    private static string Ip(byte[] address) => new IPAddress(address).ToString();

    public static bool IsLoopback(string ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        if (ip == "127.0.0.1" || ip == "::1" || ip.StartsWith("127.")) return true;
        if (IPAddress.TryParse(ip, out var addr))
        {
            return IPAddress.IsLoopback(addr);
        }
        return false;
    }

    public static bool IsWildcard(string ip)
    {
        return ip == "0.0.0.0" || ip == "::";
    }

    public static bool IsPrivateOrLocal(string ip)
    {
        if (IsLoopback(ip) || IsWildcard(ip)) return true;
        if (!IPAddress.TryParse(ip, out var addr)) return false;

        if (addr.IsIPv4MappedToIPv6)
        {
            addr = addr.MapToIPv4();
        }

        if (IPAddress.IsLoopback(addr)) return true;

        if (addr.AddressFamily == AddressFamily.InterNetworkV6)
        {
            byte[] v6Bytes = addr.GetAddressBytes();
            bool isUla = v6Bytes.Length > 0 && (v6Bytes[0] & 0xFE) == 0xFC; // fc00::/7
            return isUla || addr.IsIPv6LinkLocal || addr.IsIPv6SiteLocal || ip.StartsWith("fe80", StringComparison.OrdinalIgnoreCase);
        }

        byte[] bytes = addr.GetAddressBytes();
        // 10.0.0.0/8
        if (bytes[0] == 10) return true;
        // 172.16.0.0/12 (172.16.0.0 - 172.31.255.255)
        if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
        // 192.168.0.0/16
        if (bytes[0] == 192 && bytes[1] == 168) return true;
        // 169.254.0.0/16 (APIPA link-local)
        if (bytes[0] == 169 && bytes[1] == 254) return true;
        // 100.64.0.0/10: provider NAT, Tailscale and other VPNs
        if (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127) return true;
        // Hamachi (25.x) and Radmin VPN (26.x) use these ranges, which are never routed on the Internet
        if (bytes[0] is 25 or 26) return true;

        return false;
    }

    /// <summary>True when the computer is connected to the Internet directly, without a router in between.</summary>
    private static bool HasPublicIpv4Address()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(ni => ni.OperationalStatus == OperationalStatus.Up)
                .SelectMany(ni => ni.GetIPProperties().UnicastAddresses)
                .Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IsPrivateOrLocal(a.Address.ToString()));
        }
        catch (NetworkInformationException) { return false; }
    }

    private sealed record ProcessDetails(string Name, string? Path, DateTime? StartTime);

    private static Dictionary<int, ProcessDetails> BuildProcessCache()
    {
        var result = new Dictionary<int, ProcessDetails>();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                // Protected system processes do not let their start time be read.
                DateTime? started = null;
                try { started = process.StartTime; } catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException) { }
                result[process.Id] = new ProcessDetails(process.ProcessName, ReadProcessPath(process.Id), started);
            }
        }
        result[0] = new ProcessDetails(T("Бездействие системы"), null, null);
        result[4] = new ProcessDetails("System", null, null);
        return result;
    }

    /// <summary>Unlike Process.MainModule this also works for protected processes such as many svchost instances.</summary>
    private static string? ReadProcessPath(int processId)
    {
        const uint queryLimitedInformation = 0x1000;
        using var handle = OpenProcess(queryLimitedInformation, false, processId);
        if (handle.IsInvalid) return null;
        var buffer = new char[1024];
        int length = buffer.Length;
        return QueryFullProcessImageName(handle, 0, buffer, ref length) ? new string(buffer, 0, length) : null;
    }

    private static List<Socket> ReadTable<TRow>(bool isTcp, int family, Func<TRow, Socket> convert) where TRow : struct
    {
        uint Query(IntPtr buffer, ref int size) => isTcp
            ? GetExtendedTcpTable(buffer, ref size, true, family, TCP_TABLE_OWNER_PID_ALL)
            : GetExtendedUdpTable(buffer, ref size, true, family, UDP_TABLE_OWNER_PID);

        int size = 0;
        uint result = Query(IntPtr.Zero, ref size);
        // The table can grow between two calls, so the size is asked again a few times.
        for (int attempt = 0; attempt < 5 && result == ERROR_INSUFFICIENT_BUFFER; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                result = Query(buffer, ref size);
                if (result != NO_ERROR) continue;

                int count = Marshal.ReadInt32(buffer), rowSize = Marshal.SizeOf<TRow>();
                var rows = new List<Socket>(count);
                for (int i = 0; i < count; i++)
                    rows.Add(convert(Marshal.PtrToStructure<TRow>(buffer + 4 + i * rowSize)));
                return rows;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        if (result != NO_ERROR)
            FileLogger.Default.Warning(T($"[NetworkScanner] Таблица портов не прочитана ({(isTcp ? "TCP" : "UDP")}, семейство {family}): код {result}"));
        return [];
    }

    private static int DecodePort(uint dwPort)
    {
        return (int)(((dwPort & 0xFF) << 8) | ((dwPort >> 8) & 0xFF));
    }

    private static string ResolveTcpState(uint state) => state switch
    {
        1 => "CLOSED",
        2 => "LISTENING",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => $"STATE_{state}"
    };

    private static readonly HashSet<string> WindowsProcessNames = new(StringComparer.OrdinalIgnoreCase)
        { "svchost", "lsass", "csrss", "services", "wininit", "winlogon", "smss" };

    /// <summary>Ports that remote control programs used by attackers open by default.</summary>
    private static readonly HashSet<int> RemoteControlPorts = [1337, 4444, 5555, 6666, 12345, 27374, 31337, 54321];

    private static bool IsInside(string path, string folder)
        => folder.Length > 0 && path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Decides whether a port deserves an alarm. A port number alone never does: there must be evidence about the
    /// program itself, or an open door to the Internet. Everything else worth knowing is returned as a remark.
    /// </summary>
    /// <param name="signature">null when the program file is unknown.</param>
    /// <param name="hasPublicAddress">The computer itself has an Internet address, so "all addresses" includes it.</param>
    internal static (bool IsSuspicious, string? Text) AssessPort(PortInfo port, SignatureStatus? signature, bool hasPublicAddress)
    {
        bool badSignature = signature is SignatureStatus.Unsigned or SignatureStatus.Untrusted;

        if (port.ProcessPath is { } path)
        {
            string folder = Path.GetDirectoryName(path) ?? path;
            string name = Path.GetFileNameWithoutExtension(path);
            if (WindowsProcessNames.Contains(name)
                && !IsInside(path, Environment.GetFolderPath(Environment.SpecialFolder.System))
                && !IsInside(path, Environment.GetFolderPath(Environment.SpecialFolder.SystemX86)))
                return (true, T($"КРИТИЧЕСКАЯ УГРОЗА: программа маскируется под системный процесс «{name}», но запущена из папки {folder}."));

            if (signature == SignatureStatus.Tampered)
                return (true, T($"Файл программы изменили после подписания: {path}. Проверьте его антивирусом."));

            bool isTemporary = path.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase)
                || IsInside(path, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"));
            if (isTemporary && badSignature)
                return (true, T($"Программа без действительной подписи запущена из временной папки {folder} и работает с сетью. Проверьте файл антивирусом."));
        }

        if (!port.IsListening || IsLoopback(port.LocalAddress)) return (false, null);

        bool isReachable = port.Reach is FirewallReach.Open or FirewallReach.Limited;
        if (isReachable && port.Protocol == "TCP" && badSignature && RemoteControlPorts.Contains(port.LocalPort))
            return (true, T($"Программа без действительной подписи ждёт подключений на порту {port.LocalPort}, который часто используют программы удалённого управления, и брандмауэр их пропускает. Если программа вам незнакома, проверьте её антивирусом."));

        bool facesInternet = IsWildcard(port.LocalAddress) ? hasPublicAddress && port.LocalAddress == "0.0.0.0" : !IsPrivateOrLocal(port.LocalAddress);
        bool isFileSharing = port.LocalPort is 135 or 137 or 138 or 139 or 445;
        if (facesInternet && port.Reach == FirewallReach.Open && isFileSharing)
            return (true, T($"КРИТИЧЕСКАЯ УГРОЗА: служба общего доступа Windows (порт {port.LocalPort}) открыта прямо в интернет. Через неё распространяются сетевые черви. Закройте порт."));
        if (facesInternet && port.Reach == FirewallReach.Open && port.LocalPort == 3389)
            return (true, T("Удалённый рабочий стол (порт 3389) открыт прямо в интернет, пароль к нему могут подбирать. Закройте порт или разрешите доступ только через VPN."));

        if (!isReachable) return (false, null);
        return (false, port.LocalPort switch
        {
            21 when port.Protocol == "TCP" => T("Похоже на FTP: пароли и файлы передаются без шифрования."),
            23 when port.Protocol == "TCP" => T("Похоже на Telnet: пароли и команды передаются без шифрования."),
            3389 => T("Удалённый рабочий стол доступен из сети. Если вы им не пользуетесь, порт можно закрыть."),
            5555 when port.Protocol == "TCP" => T("Этот порт использует отладка Android. Если вы ей не пользуетесь, порт можно закрыть."),
            _ => null,
        });
    }

    /// <summary>Effective state of Windows Firewall for the three network types.</summary>
    public IReadOnlyList<FirewallProfileInfo> CheckFirewallState()
        => WindowsFirewall.ReadProfiles().Select(p => new FirewallProfileInfo(
            p.DisplayName + (p.IsPolicyManaged ? T(", задан групповой политикой") : ""),
            p.Enabled,
            p.Enabled is null ? T("не удалось определить")
                : p.BlocksAllInbound ? T("все заблокированы")
                : p.InboundAllowed ? T("разрешены все (небезопасно)") : T("только разрешённые правилами"),
            p.Enabled is null ? T("не удалось определить") : p.OutboundBlocked ? T("только разрешённые правилами") : T("разрешены")))
            .ToList();

    internal static string HostsPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");

    public HostsAuditResult AuditHostsFile() => AuditHostsFile(HostsPath);

    internal static HostsAuditResult AuditHostsFile(string path)
    {
        if (!File.Exists(path)) return new HostsAuditResult(path, false, false, [], 0, 0);

        List<HostsEntry> entries;
        try { entries = HostsFile.ParseEntries(HostsFile.ReadLines(path)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new HostsAuditResult(path, true, false, [], 0, 0, ex.Message);
        }

        bool isWritable = false;
        try
        {
            // The read-only mark is not a barrier: it is removed for the time of writing.
            if (!File.GetAttributes(path).HasFlag(FileAttributes.ReadOnly))
                using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite)) { }
            isWritable = true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        return new HostsAuditResult(path, true, isWritable, entries,
            entries.Count(e => e.IsSuspicious),
            entries.Count(e => e.Kind == T("Блокировка сайта")));
    }

    /// <summary>
    /// Removes only the entries that redirect update, antivirus or bank sites to a foreign address. Block lists,
    /// personal entries, comments and other names on the same line stay.
    /// </summary>
    public static List<string> CleanHostsLines(IEnumerable<string> rawLines, out int removedCount)
        => HostsFile.RemoveEntries(rawLines, (ip, host) => HostsFile.Classify(ip, host).IsSuspicious, out removedCount);

    /// <summary>
    /// Inspects active network adapters and returns their configuration.
    /// </summary>
    public IReadOnlyList<NetworkAdapterInfo> GetNetworkAdapters()
    {
        var result = new List<NetworkAdapterInfo>();

        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                    continue;
                // Windows lists every filter driver ("Ethernet-WFP ...-0000") and internal miniport as one more adapter.
                if (System.Text.RegularExpressions.Regex.IsMatch(ni.Name, @"-\d{4}$") || ni.Description.StartsWith("WAN Miniport", StringComparison.OrdinalIgnoreCase))
                    continue;

                string status = ni.OperationalStatus == OperationalStatus.Up ? T("В сети") : T("Отключен");
                string speed = ni.Speed > 0 ? T($"{ni.Speed / (1000 * 1000)} Мбит/с") : T("Неизвестно");
                string mac = string.Join(":", ni.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("X2")));

                var ipProps = ni.GetIPProperties();
                var ipv4 = ipProps.UnicastAddresses
                    .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
                    .Select(a => a.Address.ToString())
                    .ToList();
                var gateways = ipProps.GatewayAddresses
                    .Select(g => g.Address.ToString())
                    .ToList();
                var dns = ipProps.DnsAddresses
                    .Where(d => d.AddressFamily == AddressFamily.InterNetwork)
                    .Select(d => d.ToString())
                    .ToList();

                result.Add(new NetworkAdapterInfo(
                    ni.Id,
                    ni.Name,
                    EncodingSanitizer.Sanitize(ni.Description),
                    status,
                    speed,
                    ipv4.Count > 0 ? string.Join(", ", ipv4) : "-",
                    gateways.Count > 0 ? string.Join(", ", gateways) : "-",
                    dns.Count > 0 ? string.Join(", ", dns) : "-",
                    string.IsNullOrWhiteSpace(mac) ? "-" : mac));
            }
        }
        catch { }

        return result;
    }

    /// <summary>
    /// Measures the delay to two public DNS servers. No answer does not prove that there is no Internet: many
    /// networks drop ping requests.
    /// </summary>
    public async Task<IReadOnlyList<PingCheckResult>> CheckInternetPingAsync(CancellationToken ct = default)
    {
        var results = new List<PingCheckResult>();
        using var pinger = new Ping();
        foreach (string target in new[] { "1.1.1.1", "8.8.8.8" })
        {
            try
            {
                var reply = await pinger.SendPingAsync(IPAddress.Parse(target), TimeSpan.FromSeconds(2), cancellationToken: ct).ConfigureAwait(false);
                results.Add(reply.Status == IPStatus.Success
                    ? new PingCheckResult(target, true, reply.RoundtripTime, T($"Доступен ({reply.RoundtripTime} мс)"))
                    : new PingCheckResult(target, false, -1, T("Не отвечает")));
            }
            catch (PingException)
            {
                results.Add(new PingCheckResult(target, false, -1, T("Не отвечает")));
            }
        }
        return results;
    }

    /// <summary>
    /// Ends the program that owned the port at the time of the scan. Its child processes stay: nobody agreed to end them.
    /// </summary>
    public bool KillProcess(PortInfo port, out string? errorMessage)
    {
        if (port.ProcessStartTime is null)
        {
            errorMessage = T("Windows не дала проверить, что это та же самая программа.");
            return false;
        }
        return KillProcess(port.ProcessId, port.ProcessName, port.ProcessStartTime, out errorMessage);
    }

    /// <summary>Prefer the overload with <see cref="PortInfo"/>: a PID alone may already belong to another program.</summary>
    public bool KillProcess(int processId, out string? errorMessage) => KillProcess(processId, null, null, out errorMessage);

    private static bool KillProcess(int processId, string? expectedName, DateTime? expectedStart, out string? errorMessage)
    {
        errorMessage = null;
        if (CriticalProcesses.IsReservedPid(processId))
        {
            errorMessage = T("Этот процесс нельзя завершать: без него Windows или эта программа не сможет работать.");
            return false;
        }

        try
        {
            using var process = Process.GetProcessById(processId);
            if (CriticalProcesses.Contains(process.ProcessName))
            {
                errorMessage = T($"{process.ProcessName} — системный процесс, без него Windows не сможет работать.");
                return false;
            }
            if (expectedStart is not null && (process.StartTime != expectedStart || process.ProcessName != expectedName))
            {
                errorMessage = T("Программа уже закрыта, её номер получила другая. Обновите список.");
                return false;
            }

            process.Kill();
            if (process.WaitForExit(5000)) return true;
            errorMessage = T("Программа не закрылась за 5 секунд.");
            return false;
        }
        catch (ArgumentException)
        {
            errorMessage = T("Программа уже закрыта.");
            return false;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
        {
            errorMessage = ex.Message;
            return false;
        }
    }
}

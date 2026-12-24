using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using VibeAmbulance.Features.SystemSecurity.Models;
using VibeAmbulance.Features.SystemTasks.Engine;

namespace VibeAmbulance.Features.AiAgents.Engine;

/// <summary>Ways into this computer that development work leaves open: servers, tunnels, firewall rules, port forwarding.</summary>
internal static partial class OpenAccessCheck
{
    /// <param name="NoPassword">The program asks for no password unless somebody has set one up.</param>
    private sealed record KnownService(string Name, bool NoPassword);

    private static readonly Dictionary<int, KnownService> KnownServices = new()
    {
        [1433] = new(T("база SQL Server"), false),
        [2375] = new(T("управление Docker"), true),
        [3306] = new(T("база MySQL"), false),
        [5432] = new(T("база PostgreSQL"), false),
        [5984] = new(T("база CouchDB"), false),
        [6379] = new(T("база Redis"), true),
        [7860] = new(T("интерфейс Gradio"), true),
        [8188] = new("ComfyUI", true),
        [8888] = new("Jupyter", false),
        [9200] = new(T("база Elasticsearch"), true),
        [9222] = new(T("отладка браузера"), true),
        [9229] = new(T("отладка Node.js"), true),
        [11211] = new(T("кэш Memcached"), true),
        [11434] = new("Ollama", true),
        [27017] = new(T("база MongoDB"), true),
    };

    private static readonly HashSet<string> TunnelPrograms = new(StringComparer.OrdinalIgnoreCase)
        { "ngrok", "cloudflared", "devtunnel", "code-tunnel", "bore", "frpc", "zrok", "localtunnel", "loophole", "pagekite" };

    /// <summary>Programs that run somebody's script or server rather than do one job of their own.</summary>
    [GeneratedRegex(@"^(node|deno|bun|pythonw?|python\d[\d.]*|py|uvicorn|gunicorn|hypercorn|streamlit|jupyter[\w-]*|ruby|php|php-cgi|java|javaw|dotnet|go|air|caddy|nginx|httpd|redis-server|mongod|mysqld|postgres|ollama|com\.docker\.backend|wslrelay)$", RegexOptions.IgnoreCase)]
    internal static partial Regex DevelopmentProgram();

    #region Ports

    public static IEnumerable<SystemSecurityIssue> CheckPorts(IEnumerable<PortInfo> ports) =>
        ports.Where(p => p is { IsListening: true, Protocol: "TCP" } && !NetworkScanner.IsLoopback(p.LocalAddress))
            // The same port on IPv4 and IPv6 is one door; the more open of the two counts
            .GroupBy(p => p.LocalPort)
            .Select(g => AssessPort(g.OrderByDescending(p => p.Reach).First()))
            .OfType<SystemSecurityIssue>();

    internal static SystemSecurityIssue? AssessPort(PortInfo port)
    {
        // The firewall already keeps other computers out
        if (port.Reach == FirewallReach.Blocked || port.IsBlockedByRule) return null;

        if (port.ProcessName.Equals("sshd", StringComparison.OrdinalIgnoreCase))
            return RemoteControl(port, "sshd", "OpenSSH Server", T("Работает сервер SSH"),
                T("Через него можно войти в этот компьютер из сети и выполнять команды."));
        if (port is { LocalPort: 5985 or 5986, ProcessId: 4 })
            return RemoteControl(port, "WinRM", "Windows Remote Management", T("Включено удалённое управление Windows (WinRM)"),
                T("Через него можно выполнять команды на этом компьютере из сети."));

        var known = KnownServices.GetValueOrDefault(port.LocalPort);
        if (known is null && !DevelopmentProgram().IsMatch(port.ProcessName)) return null;

        bool isSure = port.Reach != FirewallReach.Unknown;
        return new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.AgentAccess,
            Severity = !isSure ? SecuritySeverity.Recommendation : known is { NoPassword: true } ? SecuritySeverity.Critical : SecuritySeverity.Warning,
            Title = T($"Порт {port.LocalPort} {(isSure ? T("открыт") : T("может быть открыт"))} для сети: {known?.Name ?? T($"сервер {port.ProcessName}")}"),
            Target = $"{port.DisplayEndpoint}, {port.ProcessPath ?? port.ProcessName}",
            Details = (known is null ? "" : T($"Судя по номеру порта, это {known.Name}. ")) + port.AccessDetail + (known is { NoPassword: true }
                ? T(" Обычно такая программа не спрашивает пароль, значит пользоваться ей сможет любой в вашей сети.")
                : T(" Всё, что показывает этот сервер, увидит любой в вашей сети.")),
            ActionableAdvice = T("Если сервер нужен только вам, закройте порт: на этом компьютере он продолжит работать. В настройках сервера укажите адрес 127.0.0.1 вместо 0.0.0.0."),
            CanVerify = true,
            CanFix = true,
            FixActionName = T("Закрыть порт"),
            RawItem = AgentFix.Sync(T($"Новое правило брандмауэра закроет порт TCP {port.LocalPort} для других компьютеров. Снять его можно в окне «Сеть и порты»."),
                () => WindowsFirewall.SetPortBlocked("TCP", port.LocalPort, blocked: true)),
            VerifyItem = port,
        };
    }

    private static SystemSecurityIssue RemoteControl(PortInfo port, string service, string displayName, string title, string details) => new()
    {
        Category = SystemSecurityCategory.AgentAccess,
        Severity = SecuritySeverity.Warning,
        Title = title,
        Target = T($"{port.DisplayEndpoint}, служба {service}"),
        Details = $"{details} {port.AccessDetail}",
        ActionableAdvice = T("Если вы не подключаетесь к этому компьютеру удалённо, отключите службу. Включить её обратно можно в окне «Задачи и службы»."),
        CanFix = !ServicesManager.IsProtectedService(service),
        FixActionName = T("Отключить службу"),
        RawItem = new ServiceInfoItem(service, displayName, "", true, "", "", true),
    };

    #endregion

    #region Tunnels

    public static IEnumerable<SystemSecurityIssue> CheckTunnels()
    {
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                bool isTunnelProgram = TunnelPrograms.Contains(process.ProcessName);
                if (!isTunnelProgram && process.ProcessName is not ("ssh" or "node" or "code")) continue;
                var facts = ProcessInspector.Read(process.Id);
                if (!isTunnelProgram && !IsTunnelCommand(process.ProcessName, facts.CommandLine)) continue;

                bool isService = process.SessionId == 0;
                yield return new SystemSecurityIssue
                {
                    Category = SystemSecurityCategory.AgentAccess,
                    Severity = SecuritySeverity.Critical,
                    Title = T($"Туннель открывает доступ из интернета: {process.ProcessName}"),
                    // The command line of a tunnel often carries its access token, so it is not shown
                    Target = facts.Path.Length > 0 ? facts.Path : $"PID {process.Id}",
                    Details = T("Туннель обходит брандмауэр и роутер. Программа на этом компьютере, к которой он ведёт, доступна всем, у кого есть адрес."),
                    ActionableAdvice = isService
                        ? T("Туннель работает как служба. Если он не нужен, отключите её в окне «Задачи и службы».")
                        : T("Если вы уже никому ничего не показываете, завершите туннель."),
                    CanFix = !isService,
                    FixActionName = T("Завершить туннель"),
                    RawItem = new ProcessInfoItem(process.Id, process.ProcessName, 0, 0, "", "", facts.Path, facts.IsElevated, true, "", null, facts.StartTime),
                };
            }
        }
    }

    internal static bool IsTunnelCommand(string process, string commandLine) => process.ToLowerInvariant() switch
    {
        "ssh" => SshReverse().IsMatch(commandLine),
        "node" => commandLine.Contains("localtunnel", StringComparison.OrdinalIgnoreCase) || commandLine.Contains(@"\ngrok", StringComparison.OrdinalIgnoreCase),
        "code" => CodeTunnel().IsMatch(commandLine),
        _ => false
    };

    [GeneratedRegex(@"\s-[NTfnqvCg46]*R[\s\d\[*]")]
    private static partial Regex SshReverse();

    [GeneratedRegex(@"\stunnel(\s|$)")]
    private static partial Regex CodeTunnel();

    #endregion

    #region Firewall rules

    /// <param name="ports">Ports open now: a rule nobody uses at the moment is less urgent.</param>
    public static IEnumerable<SystemSecurityIssue> CheckFirewallRules(IReadOnlyList<FirewallRule> rules, IReadOnlyList<PortInfo> ports)
    {
        var listening = ports.Where(p => p.IsListening && !NetworkScanner.IsLoopback(p.LocalAddress)).ToList();

        // All rules of one name and program are shown and switched off together, because Windows tells them apart only by these
        foreach (var group in rules
                     .Where(r => r is { IsAllow: true, IsFromPolicy: false, IsService: false, IsForPackage: false } && !r.Name.StartsWith('@'))
                     .GroupBy(r => (Name: r.Name, Program: r.Program ?? ""))
                     .Where(g => g.Any(r => !r.HasLimits)))
        {
            string file = Path.GetFileNameWithoutExtension(group.Key.Program);
            bool forDevelopment = group.Key.Program.Length > 0;
            if (forDevelopment && (!DevelopmentProgram().IsMatch(file) || LeftoversCheck.IsBundled(group.Key.Program))) continue;

            var numbers = group.Where(r => r.LocalPorts is not null).SelectMany(r => r.LocalPorts!).Distinct().OrderBy(p => p.From)
                .Select(p => p.From == p.To ? $"{p.From}" : $"{p.From}–{p.To}").ToList();
            bool everyPort = group.Any(r => r.LocalPorts is null);
            // ICMP and other protocols without ports are not a door into a program
            if (!forDevelopment && everyPort && group.All(r => r.Protocol is not (null or 6))) continue;

            bool inUse = everyPort || group.Any(r => listening.Any(p => r.MatchesPort(p.Protocol == "UDP" ? 17 : 6, p.LocalPort)));
            bool inPublic = group.Any(r => (r.ProfileMask & 4) != 0);
            yield return new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.AgentAccess,
                Severity = forDevelopment ? SecuritySeverity.Warning : everyPort ? SecuritySeverity.Critical
                    : inUse ? SecuritySeverity.Warning : SecuritySeverity.Recommendation,
                Title = forDevelopment ? T($"Брандмауэр пускает из сети к программе {file}")
                    : everyPort ? T("Правило брандмауэра открывает все порты")
                    : T($"Правило брандмауэра открывает {(numbers.Count == 1 ? T("порт") : T("порты"))} {string.Join(", ", numbers.Take(4))}{(numbers.Count > 4 ? T($" и ещё {numbers.Count - 4}") : "")}"),
                Target = T($"Правило «{group.Key.Name}»{(forDevelopment ? $", {group.Key.Program}" : "")}"),
                Details = (forDevelopment
                        ? T("Любой сервер, который запустит эта программа, сразу станет виден другим компьютерам. Такое правило появляется, если нажать «Разрешить доступ» в окне Windows или создать его командой.")
                        : everyPort ? T("Правило действует для любой программы: брандмауэр больше ничего не закрывает.")
                        : T("Правило действует для любой программы, не только для той, которая его создала.")
                            + (inUse ? "" : T(" Сейчас эти порты никто не использует.")))
                    + (inPublic ? T(" Оно работает и в общедоступных сетях, например в кафе.") : ""),
                ActionableAdvice = T("Если вы не показываете свои проекты другим устройствам и не узнаёте название правила, отключите его. Правило останется в брандмауэре Windows, его можно включить снова."),
                CanFix = true,
                FixActionName = T("Отключить правило"),
                RawItem = new AgentFix([T($"Правила брандмауэра «{group.Key.Name}» будут отключены: {group.Count()}. Они не удаляются.")],
                    ct => Task.Run(() => WindowsFirewall.DisableAllowRules(group.Key.Name, group.Key.Program), ct)),
            };
        }
    }

    #endregion

    #region Port forwarding

    private const string PortProxyKey = @"SYSTEM\CurrentControlSet\Services\PortProxy";

    internal sealed record PortProxy(string Kind, string ListenAddress, string ListenPort, string Target);

    internal static PortProxy? ParsePortProxy(string kind, string name, string target)
    {
        int slash = name.LastIndexOf('/');
        return slash <= 0 ? null : new PortProxy(kind, name[..slash], name[(slash + 1)..], target.Replace('/', ':'));
    }

    private static IReadOnlyList<PortProxy> ReadPortProxies()
    {
        var result = new List<PortProxy>();
        foreach (string kind in new[] { "v4tov4", "v4tov6", "v6tov4", "v6tov6" })
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"{PortProxyKey}\{kind}\tcp");
            foreach (string name in key?.GetValueNames() ?? [])
                if (ParsePortProxy(kind, name, key!.GetValue(name)?.ToString() ?? "") is { } proxy) result.Add(proxy);
        }
        return result;
    }

    public static IEnumerable<SystemSecurityIssue> CheckPortProxies() => ReadPortProxies()
        .Where(p => !NetworkScanner.IsLoopback(p.ListenAddress))
        .Select(p => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.AgentAccess,
            Severity = SecuritySeverity.Warning,
            Title = T($"Windows пересылает подключения с порта {p.ListenPort}"),
            Target = $"{p.ListenAddress}:{p.ListenPort} → {p.Target}",
            Details = T("Пересылка (netsh portproxy) открывает из сети то, что работает внутри WSL, Docker или только на этом компьютере. Она сохраняется после перезагрузки."),
            ActionableAdvice = T("Удалите пересылку, если больше не показываете проект другим устройствам."),
            CanFix = true,
            FixActionName = T("Удалить пересылку"),
            RawItem = new AgentFix([$"netsh interface portproxy delete {p.Kind} listenaddress={p.ListenAddress} listenport={p.ListenPort}"], async ct =>
            {
                var result = await ProcessRunner.RunAsync("netsh.exe",
                    ["interface", "portproxy", "delete", p.Kind, $"listenaddress={p.ListenAddress}", $"listenport={p.ListenPort}"], ct: ct);
                return ReadPortProxies().Contains(p)
                    ? (false, T($"Пересылка осталась. {(result.StartError ?? result.StdOut).Trim()}"))
                    : (true, T($"Пересылка с порта {p.ListenPort} удалена."));
            }),
        });

    #endregion
}

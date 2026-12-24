using System.IO;
using System.Runtime.InteropServices;
using Microsoft.CSharp.RuntimeBinder;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.NetworkSecurity.Engine;

/// <summary>What Windows Firewall does with incoming connections to a port. The order is from closed to open.</summary>
public enum FirewallReach
{
    Blocked,
    /// <summary>Allowed only from some addresses, interfaces or users, for example from the local network.</summary>
    Limited,
    Unknown,
    Open,
}

/// <param name="Mask">NET_FW_PROFILE_TYPE2: 1 domain, 2 private, 4 public.</param>
/// <param name="Enabled">null when the state could not be read.</param>
internal sealed record FirewallProfile(int Mask, string DisplayName, bool? Enabled, bool InboundAllowed, bool OutboundBlocked, bool BlocksAllInbound, bool LocalRulesApply, bool IsPolicyManaged);

/// <summary>One inbound rule in the form Windows keeps in the registry ("v2.30|Action=Allow|Active=TRUE|Dir=In|...").</summary>
internal sealed record FirewallRule(
    string Name, bool IsAllow, int? Protocol, int ProfileMask, IReadOnlyList<(int From, int To)>? LocalPorts,
    string? Program, bool IsService, bool IsForPackage, bool HasLimits, bool IsFromPolicy)
{
    private const int AllProfiles = 7;

    /// <summary>Returns null for a rule that is off, outbound or malformed.</summary>
    public static FirewallRule? Parse(string text, bool isFromPolicy)
    {
        string name = "";
        bool active = false, inbound = false, service = false, package = false, limits = false;
        bool? allow = null;
        int? protocol = null;
        int profiles = 0;
        List<(int, int)>? ports = null;
        string? program = null;

        foreach (string field in text.Split('|'))
        {
            int separator = field.IndexOf('=');
            if (separator <= 0) continue;
            string key = field[..separator], value = field[(separator + 1)..];
            switch (key)
            {
                case "Name": name = value; break;
                case "Active": active = value.Equals("TRUE", StringComparison.OrdinalIgnoreCase); break;
                case "Dir": inbound = value.Equals("In", StringComparison.OrdinalIgnoreCase); break;
                case "Action": allow = value.Equals("Block", StringComparison.OrdinalIgnoreCase) ? false : true; break;
                case "Protocol": protocol = int.TryParse(value, out int number) ? number : null; break;
                case "Profile": profiles |= value.ToLowerInvariant() switch { "domain" => 1, "private" => 2, "public" => 4, _ => 0 }; break;
                case "App": program = value; break;
                case "Svc": service = value != "*"; break;
                case "AppPkgId": package = true; break;
                default:
                    if (key == "LPort" || key.StartsWith("LPort2_", StringComparison.Ordinal))
                        (ports ??= []).AddRange(ParsePort(value));
                    else if (key.StartsWith("RA", StringComparison.Ordinal) || key.StartsWith("LA", StringComparison.Ordinal)
                        || key.StartsWith("IF", StringComparison.Ordinal) || key is "RPort" or "LUAuth" or "RMauth" or "RUAuth" or "Security"
                        || key.StartsWith("RPort2_", StringComparison.Ordinal))
                        limits = true;
                    break;
            }
        }

        if (!active || !inbound || allow is null) return null;
        return new FirewallRule(name, allow.Value, protocol, profiles == 0 ? AllProfiles : profiles, ports, program, service, package, limits, isFromPolicy);
    }

    private static IEnumerable<(int, int)> ParsePort(string value)
    {
        if (int.TryParse(value, out int port)) return [(port, port)];
        if (value.Split('-') is [var from, var to] && int.TryParse(from, out int first) && int.TryParse(to, out int last)) return [(first, last)];
        return value switch
        {
            "RPC-EPMap" => [(135, 135)],
            "RPC" => [(49152, 65535)],
            _ => [],
        };
    }

    public bool MatchesPort(int protocol, int port)
        => (Protocol is null || Protocol == protocol) && (LocalPorts is null || LocalPorts.Any(range => port >= range.From && port <= range.To));

    /// <summary>null: the rule is for one program, and the program that owns the port is unknown.</summary>
    public bool? MatchesProgram(string? program)
    {
        if (string.IsNullOrEmpty(Program)) return true;
        if (program is null) return null;
        return string.Equals(Environment.ExpandEnvironmentVariables(Program), program, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>Reads the effective state of Windows Firewall, group policy included, and adds or removes this program's own blocking rules.</summary>
internal static class WindowsFirewall
{
    private const string LocalRoot = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    private const string PolicyRoot = @"SOFTWARE\Policies\Microsoft\WindowsFirewall";
    private const string BlockRulePrefix = "VibeAmbulance: blocked port";
    private const int Tcp = 6, Udp = 17;

    private static int ProtocolNumber(string protocol) => protocol == "UDP" ? Udp : Tcp;
    internal static string BlockRuleName(string protocol, int port) => $"{BlockRulePrefix} {protocol} {port}";

    private static dynamic CreateCom(string progId)
        => Activator.CreateInstance(Type.GetTypeFromProgID(progId, throwOnError: true)!)!;

    // Late-bound COM reports its errors through these types.
    private static bool IsComFailure(Exception ex)
        => ex is COMException or RuntimeBinderException or UnauthorizedAccessException or ArgumentException or InvalidOperationException
            or System.Reflection.TargetInvocationException or FileNotFoundException or TypeLoadException;

    public static IReadOnlyList<FirewallProfile> ReadProfiles()
    {
        dynamic? policy = null;
        try { policy = CreateCom("HNetCfg.FwPolicy2"); }
        catch (Exception ex) when (IsComFailure(ex)) { FileLogger.Default.Warning(T($"[WindowsFirewall] Состояние недоступно: {ex.Message}")); }

        bool serviceDisabled = ReadNumber(@"SYSTEM\CurrentControlSet\Services\MpsSvc", "Start") == 4;
        return
        [
            ReadProfile(policy, 1, T("Доменный (рабочая сеть)"), serviceDisabled, "DomainProfile"),
            ReadProfile(policy, 2, T("Частный (домашняя сеть)"), serviceDisabled, "PrivateProfile", "StandardProfile"),
            ReadProfile(policy, 4, T("Общедоступный (кафе, вокзал)"), serviceDisabled, "PublicProfile"),
        ];
    }

    private static FirewallProfile ReadProfile(dynamic? policy, int mask, string name, bool serviceDisabled, params string[] policyKeys)
    {
        // COM returns the local settings only; group policy wins over them.
        int? FromPolicy(string value) => policyKeys.Select(key => ReadNumber($@"{PolicyRoot}\{key}", value)).FirstOrDefault(v => v is not null);

        bool? enabled = null, inboundAllowed = null, outboundBlocked = null, blocksAll = null;
        if (policy is not null)
        {
            try
            {
                enabled = (bool)policy.FirewallEnabled[mask];
                inboundAllowed = (int)policy.DefaultInboundAction[mask] == 1;
                outboundBlocked = (int)policy.DefaultOutboundAction[mask] == 0;
                blocksAll = (bool)policy.BlockAllInboundTraffic[mask];
            }
            catch (Exception ex) when (IsComFailure(ex)) { FileLogger.Default.Warning($"[WindowsFirewall] {name}: {ex.Message}"); }
        }

        return MergeWithPolicy(mask, name, enabled, inboundAllowed, outboundBlocked, blocksAll, serviceDisabled,
            FromPolicy("EnableFirewall"), FromPolicy("DefaultInboundAction"), FromPolicy("DefaultOutboundAction"),
            FromPolicy("DoNotAllowExceptions"), FromPolicy("AllowLocalPolicyMerge"));
    }

    internal static FirewallProfile MergeWithPolicy(int mask, string name, bool? enabled, bool? inboundAllowed, bool? outboundBlocked, bool? blocksAll,
        bool serviceDisabled, int? policyEnabled, int? policyInbound, int? policyOutbound, int? policyBlockAll, int? policyMerge)
        => new(mask, name,
            serviceDisabled ? false : policyEnabled is { } value ? value != 0 : enabled,
            policyInbound is { } inbound ? inbound == 0 : inboundAllowed ?? false,
            policyOutbound is { } outbound ? outbound == 1 : outboundBlocked ?? false,
            policyBlockAll is { } block ? block == 1 : blocksAll ?? false,
            policyMerge != 0,
            policyEnabled is not null);

    private static int? ReadNumber(string path, string value)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(path);
            return key?.GetValue(value) is int number ? number : null;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return null; }
    }

    /// <summary>Inbound rules that are switched on: local ones and those from group policy.</summary>
    /// <returns>null when the rules could not be read.</returns>
    public static IReadOnlyList<FirewallRule>? ReadRules()
    {
        var rules = new List<FirewallRule>();
        foreach (var (path, isPolicy) in new[] { ($@"{LocalRoot}\FirewallRules", false), ($@"{PolicyRoot}\FirewallRules", true) })
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(path);
                if (key is null)
                {
                    if (!isPolicy) return null;
                    continue;
                }
                foreach (string name in key.GetValueNames())
                    if (key.GetValue(name) is string text && FirewallRule.Parse(text, isPolicy) is { } rule)
                        rules.Add(rule);
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return null; }
        }
        return rules;
    }

    /// <summary>Profiles in use right now; several at once when the computer is connected to several networks.</summary>
    public static int? ReadActiveProfiles()
    {
        try { return (int)CreateCom("HNetCfg.FwPolicy2").CurrentProfileTypes; }
        catch (Exception ex) when (IsComFailure(ex)) { return null; }
    }

    /// <param name="program">Full path of the program that owns the port, "System" for the kernel, null if unknown.</param>
    internal static FirewallReach Evaluate(IReadOnlyList<FirewallRule>? rules, IEnumerable<FirewallProfile> activeProfiles, string protocol, int port, string? program)
    {
        // The port is as open as the least strict of the connected networks lets it be.
        FirewallReach? result = null;
        foreach (var profile in activeProfiles)
        {
            var reach = EvaluateProfile(rules, profile, ProtocolNumber(protocol), port, program);
            if (result is null || reach > result) result = reach;
        }
        return result ?? FirewallReach.Unknown;
    }

    private static FirewallReach EvaluateProfile(IReadOnlyList<FirewallRule>? rules, FirewallProfile profile, int protocol, int port, string? program)
    {
        if (profile.Enabled is null) return FirewallReach.Unknown;
        if (profile.Enabled == false) return FirewallReach.Open;
        if (profile.BlocksAllInbound) return FirewallReach.Blocked;
        if (rules is null) return FirewallReach.Unknown;

        var matching = rules
            .Where(r => (r.ProfileMask & profile.Mask) != 0 && (r.IsFromPolicy || profile.LocalRulesApply) && r.MatchesPort(protocol, port))
            .ToList();

        // A blocking rule wins over an allowing one, but only a rule without conditions surely blocks everything.
        if (matching.Any(r => !r.IsAllow && !r.HasLimits && !r.IsService && !r.IsForPackage && r.MatchesProgram(program) == true))
            return FirewallReach.Blocked;
        if (profile.InboundAllowed) return FirewallReach.Open;

        var allowing = matching.Where(r => r.IsAllow && !r.IsForPackage && r.MatchesProgram(program) == true).ToList();
        if (allowing.Any(r => !r.HasLimits)) return FirewallReach.Open;
        if (allowing.Count > 0) return FirewallReach.Limited;

        // A Store app is matched by its package identity, which is not known here.
        bool isStoreApp = program?.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) == true;
        bool uncertain = matching.Any(r => r.IsAllow && ((r.IsForPackage && isStoreApp) || r.MatchesProgram(program) is null));
        return uncertain ? FirewallReach.Unknown : FirewallReach.Blocked;
    }

    internal static bool HasBlockRule(IReadOnlyList<FirewallRule>? rules, string protocol, int port)
        => rules?.Any(r => !r.IsAllow && r.Name == BlockRuleName(protocol, port)) == true;

    /// <summary>Makes the rule in memory only; it takes effect after it is added to the policy.</summary>
    internal static dynamic CreateBlockRule(string protocol, int port)
    {
        const int inbound = 1, block = 0, allProfiles = int.MaxValue;
        dynamic rule = CreateCom("HNetCfg.FWRule");
        rule.Name = BlockRuleName(protocol, port);
        rule.Description = T("Создано в VibeAmbulance. Снять блокировку можно там же, на странице сетевой безопасности.");
        rule.Protocol = ProtocolNumber(protocol);
        rule.LocalPorts = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        rule.Direction = inbound;
        rule.Action = block;
        rule.Profiles = allProfiles;
        rule.Enabled = true;
        return rule;
    }

    /// <summary>Switches off the inbound allowing rules with this name and program. They stay in the firewall and can be switched on again.</summary>
    /// <param name="program">Empty for rules that are not tied to a program.</param>
    public static (bool Success, string Message) DisableAllowRules(string name, string program)
    {
        const int inbound = 1, allow = 1;
        string wanted = Environment.ExpandEnvironmentVariables(program);
        try
        {
            foreach (dynamic rule in CreateCom("HNetCfg.FwPolicy2").Rules)
            {
                if ((int)rule.Direction != inbound || (int)rule.Action != allow || !(bool)rule.Enabled || (string)rule.Name != name) continue;
                string owner = Environment.ExpandEnvironmentVariables((string?)rule.ApplicationName ?? "");
                if (owner.Equals(wanted, StringComparison.OrdinalIgnoreCase)) rule.Enabled = false;
            }
        }
        catch (Exception ex) when (IsComFailure(ex))
        {
            return (false, T($"Брандмауэр не принял изменение: {ex.Message}"));
        }

        if (ReadRules() is not { } current) return (false, T("Изменение отправлено, но проверить его не удалось: правила брандмауэра не читаются."));
        return current.Any(r => r is { IsAllow: true, IsFromPolicy: false } && r.Name == name && (r.Program ?? "").Equals(program, StringComparison.OrdinalIgnoreCase))
            ? (false, T("Правило осталось включённым."))
            : (true, T("Правило отключено. Включить его снова можно в брандмауэре Windows."));
    }

    /// <summary>Adds or removes this program's rule for the port and reads the rules again to see that it worked.</summary>
    public static (bool Success, string Message) SetPortBlocked(string protocol, int port, bool blocked)
    {
        if (port is < 1 or > 65535 || protocol is not ("TCP" or "UDP")) return (false, T("Недопустимый порт."));
        try
        {
            dynamic rules = CreateCom("HNetCfg.FwPolicy2").Rules;
            if (!blocked)
            {
                // Remove deletes one rule per call; the limit only guards against an endless loop.
                for (int i = 0; i < 20 && HasBlockRule(ReadRules(), protocol, port); i++)
                    rules.Remove(BlockRuleName(protocol, port));
            }
            else if (!HasBlockRule(ReadRules(), protocol, port))
            {
                rules.Add(CreateBlockRule(protocol, port));
            }
        }
        catch (Exception ex) when (IsComFailure(ex))
        {
            return (false, T($"Брандмауэр не принял изменение: {ex.Message}"));
        }

        var current = ReadRules();
        if (current is null) return (false, T("Изменение отправлено, но проверить его не удалось: правила брандмауэра не читаются."));
        if (HasBlockRule(current, protocol, port) != blocked)
            return (false, blocked ? T("Правило не появилось в брандмауэре.") : T("Правило осталось в брандмауэре."));
        if (!blocked) return (true, T($"Блокировка порта {protocol} {port} снята."));

        int active = ReadActiveProfiles() ?? 0;
        var profiles = ReadProfiles().Where(p => (p.Mask & active) != 0).ToList();
        if (profiles.Any(p => p.Enabled == false))
            return (false, T($"Правило для порта {port} добавлено, но не действует: брандмауэр в текущей сети выключен."));
        if (profiles.Any(p => !p.LocalRulesApply))
            return (false, T($"Правило для порта {port} добавлено, но не действует: групповая политика разрешает только правила организации."));
        return (true, T($"Порт {protocol} {port} закрыт для входящих подключений. Программы на этом компьютере продолжат им пользоваться."));
    }
}

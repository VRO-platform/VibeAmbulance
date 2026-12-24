using System.Diagnostics;
using System.IO;
using System.Text;
using VibeAmbulance.Core;
using VibeAmbulance.Features.NetworkSecurity;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

/// <summary>None of these tests changes the firewall, the hosts file or programs of this PC: files live in an own temp folder, the only process ended is a child of the test.</summary>
public sealed class NetworkSafetyTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("wcp-net-").FullName;

    public void Dispose()
    {
        Confirm.AnswerInTests(null);
        foreach (string file in Directory.GetFiles(_folder)) File.SetAttributes(file, FileAttributes.Normal);
        Directory.Delete(_folder, recursive: true);
    }

    // ---------- Ports ----------

    private static PortInfo Port(int port, string address = "0.0.0.0", string protocol = "TCP", string state = "LISTENING", string? path = @"C:\Program Files\App\app.exe", FirewallReach reach = FirewallReach.Open)
        => new(protocol, address, port, "0.0.0.0", 0, protocol == "UDP" ? "-" : state, 5000, "app", false, ProcessPath: path) { Reach = reach };

    [Theory]
    [InlineData(SignatureStatus.Trusted, "0.0.0.0", "LISTENING", FirewallReach.Open)]
    [InlineData(null, "0.0.0.0", "LISTENING", FirewallReach.Open)]
    [InlineData(SignatureStatus.Unknown, "0.0.0.0", "LISTENING", FirewallReach.Open)]
    [InlineData(SignatureStatus.Unsigned, "127.0.0.1", "LISTENING", FirewallReach.Unknown)]
    [InlineData(SignatureStatus.Unsigned, "0.0.0.0", "LISTENING", FirewallReach.Blocked)]
    [InlineData(SignatureStatus.Unsigned, "0.0.0.0", "LISTENING", FirewallReach.Unknown)]
    [InlineData(SignatureStatus.Unsigned, "192.168.1.5", "ESTABLISHED", FirewallReach.Unknown)]
    public void PortNumberAloneIsNeverAnAlarm(SignatureStatus? signature, string address, string state, FirewallReach reach)
    {
        foreach (int port in new[] { 4444, 31337, 54321 })
            Assert.False(NetworkScanner.AssessPort(Port(port, address, state: state, reach: reach), signature, false).IsSuspicious);
    }

    [Fact]
    public void UnsignedProgramOnRemoteControlPortOpenToTheNetworkIsSuspicious()
        => Assert.True(NetworkScanner.AssessPort(Port(4444), SignatureStatus.Unsigned, false).IsSuspicious);

    [Theory]
    [InlineData(SignatureStatus.Unsigned, true)]
    [InlineData(SignatureStatus.Untrusted, true)]
    [InlineData(SignatureStatus.Trusted, false)]
    public void ProgramInTempIsSuspiciousOnlyWithoutValidSignature(SignatureStatus signature, bool expected)
        => Assert.Equal(expected, NetworkScanner.AssessPort(Port(50000, path: @"C:\Users\u\AppData\Local\Temp\setup.exe"), signature, false).IsSuspicious);

    [Fact]
    public void FileSharingIsCriticalOnlyWhenReallyOpenToTheInternet()
    {
        Assert.True(NetworkScanner.AssessPort(Port(445), null, hasPublicAddress: true).IsSuspicious);
        Assert.True(NetworkScanner.AssessPort(Port(445, "93.184.216.34"), null, false).IsSuspicious);
        Assert.False(NetworkScanner.AssessPort(Port(445), null, hasPublicAddress: false).IsSuspicious);
        Assert.False(NetworkScanner.AssessPort(Port(445, "93.184.216.34", reach: FirewallReach.Blocked), null, true).IsSuspicious);
        // Radmin VPN and Hamachi addresses are not the Internet
        Assert.False(NetworkScanner.AssessPort(Port(139, "26.10.20.30"), null, false).IsSuspicious);
        Assert.False(NetworkScanner.AssessPort(Port(137, "25.1.2.3", "UDP"), null, false).IsSuspicious);
    }

    [Theory]
    [InlineData("100.64.0.1", true)]
    [InlineData("100.127.255.254", true)]
    [InlineData("100.128.0.1", false)]
    [InlineData("25.0.0.1", true)]
    [InlineData("26.0.0.1", true)]
    [InlineData("fd00::1", true)]
    [InlineData("::ffff:192.168.1.1", true)]
    [InlineData("2001:4860:4860::8888", false)]
    public void VpnAndProviderRangesAreNotTheInternet(string ip, bool isPrivate) => Assert.Equal(isPrivate, NetworkScanner.IsPrivateOrLocal(ip));

    [Fact]
    public async Task ScannedPortsOfOwnProcessCarryStartTime()
    {
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            var found = (await new NetworkScanner().GetActivePortsAsync()).Single(p => p.LocalPort == port && p.State == "LISTENING");
            Assert.Equal(Environment.ProcessId, found.ProcessId);
            Assert.NotNull(found.ProcessStartTime);
            Assert.False(found.IsSuspicious);
            Assert.False(found.CanBlock);
            Assert.False(found.CanTerminate); // the program never offers to end itself
        }
        finally { listener.Stop(); }
    }

    // ---------- Ending a program ----------

    [Fact]
    public void KillRefusesReusedPidAndUnknownStartTimeAndReservedPids()
    {
        using var child = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "ping.exe"), "-n 60 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        try
        {
            var scanner = new NetworkScanner();
            var port = new PortInfo("TCP", "127.0.0.1", 1, "0.0.0.0", 0, "LISTENING", child.Id, child.ProcessName, false);

            Assert.False(scanner.KillProcess(port, out string? unknown));
            Assert.NotNull(unknown);
            Assert.False(scanner.KillProcess(port with { ProcessStartTime = child.StartTime.AddSeconds(-1) }, out string? reused));
            Assert.Contains("другая", reused);
            Assert.False(child.HasExited);

            Assert.False(scanner.KillProcess(Environment.ProcessId, out _));
            Assert.False(scanner.KillProcess(4, out _));

            Assert.True(scanner.KillProcess(port with { ProcessStartTime = child.StartTime }, out string? error), error);
            Assert.True(child.HasExited);
        }
        finally { if (!child.HasExited) child.Kill(); }
    }

    [Fact]
    public async Task KillAndBlockDoNothingWithoutConsent()
    {
        var asked = new List<ConfirmRequest>();
        Confirm.AnswerInTests(request => { asked.Add(request); return false; });
        var vm = new NetworkSecurityViewModel();
        var port = Port(8080) with { ProcessStartTime = DateTime.Now };

        await vm.KillPortProcessAsync(port);
        await vm.BlockPortAsync(port);
        await vm.UnblockPortAsync(port);
        await vm.EnableAllFirewallsAsync();

        Assert.Equal(4, asked.Count);
        Assert.False(vm.ShowBanner);
    }

    // ---------- Firewall ----------

    private static FirewallProfile Profile(int mask = 2, bool? enabled = true, bool allowIn = false, bool blockAll = false, bool localRules = true)
        => new(mask, "test", enabled, allowIn, false, blockAll, localRules, false);

    private static FirewallReach Reach(string? program, FirewallProfile profile, params string[] rules)
        => WindowsFirewall.Evaluate(rules.Select(r => FirewallRule.Parse(r, isFromPolicy: false)).OfType<FirewallRule>().ToList(), [profile], "TCP", 8080, program);

    [Fact]
    public void FirewallRulesDecideWhetherAPortIsReachable()
    {
        const string app = @"C:\Apps\server.exe";
        const string allow = @"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|LPort2_10=8000-8100|App=C:\Apps\server.exe|Name=x|";

        Assert.Equal(FirewallReach.Blocked, Reach(app, Profile()));
        Assert.Equal(FirewallReach.Open, Reach(app, Profile(), allow));
        Assert.Equal(FirewallReach.Blocked, Reach(@"C:\Apps\other.exe", Profile(), allow));
        Assert.Equal(FirewallReach.Unknown, Reach(null, Profile(), allow));
        Assert.Equal(FirewallReach.Blocked, Reach(app, Profile(mask: 4), allow));
        Assert.Equal(FirewallReach.Blocked, Reach(app, Profile(localRules: false), allow));
        Assert.Equal(FirewallReach.Limited, Reach(app, Profile(), allow + "RA4=LocalSubnet|"));
        Assert.Equal(FirewallReach.Blocked, Reach(app, Profile(), allow.Replace("Active=TRUE", "Active=FALSE")));
        Assert.Equal(FirewallReach.Blocked, Reach(app, Profile(), allow.Replace("Dir=In", "Dir=Out")));
        Assert.Equal(FirewallReach.Blocked, Reach(app, Profile(), allow, "v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=8080|Name=y|"));
        Assert.Equal(FirewallReach.Open, Reach(app, Profile(), allow, "v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=8080|RA4=10.0.0.1|Name=y|"));
        Assert.Equal(FirewallReach.Open, Reach(app, Profile(enabled: false)));
        Assert.Equal(FirewallReach.Unknown, Reach(app, Profile(enabled: null)));
        Assert.Equal(FirewallReach.Blocked, Reach(app, Profile(allowIn: true, blockAll: true), allow));
        Assert.Equal(FirewallReach.Unknown, WindowsFirewall.Evaluate([], [], "TCP", 8080, app));
    }

    [Fact]
    public void GroupPolicyWinsOverLocalFirewallSettings()
    {
        FirewallProfile Merge(bool? local, int? policy, bool serviceDisabled = false)
            => WindowsFirewall.MergeWithPolicy(1, "x", local, false, false, false, serviceDisabled, policy, null, null, null, null);

        Assert.False(Merge(local: true, policy: 0).Enabled);
        Assert.True(Merge(local: false, policy: 1).Enabled);
        Assert.True(Merge(local: true, policy: null).Enabled);
        Assert.False(Merge(local: true, policy: null, serviceDisabled: true).Enabled);
        Assert.Null(Merge(local: null, policy: null).Enabled);
        // Unknown is not reported as switched off
        Assert.True(new FirewallProfileInfo("x", null, "", "").IsEnabled);
        Assert.Equal("Не удалось определить", new FirewallProfileInfo("x", null, "", "").StatusText);
    }

    [Fact]
    public void BlockRuleObjectIsBuiltCorrectly()
    {
        dynamic rule = WindowsFirewall.CreateBlockRule("UDP", 5353); // in memory only, never added
        Assert.Equal("VibeAmbulance: blocked port UDP 5353", (string)rule.Name);
        Assert.Equal(17, (int)rule.Protocol);
        Assert.Equal("5353", (string)rule.LocalPorts);
        Assert.Equal(1, (int)rule.Direction);
        Assert.Equal(0, (int)rule.Action);
        Assert.True((bool)rule.Enabled);

        var parsed = FirewallRule.Parse("v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=17|LPort=5353|Name=VibeAmbulance: blocked port UDP 5353|", false)!;
        Assert.True(WindowsFirewall.HasBlockRule([parsed], "UDP", 5353));
        Assert.False(WindowsFirewall.HasBlockRule([parsed], "TCP", 5353));
        Assert.False(WindowsFirewall.SetPortBlocked("TCP", 0, blocked: true).Success);
    }

    // ---------- Hosts ----------

    [Theory]
    [InlineData("0.0.0.0", "ads.example.com", false)]
    [InlineData("127.0.0.1", "kaspersky.com", false)]
    [InlineData("0.0.0.0", "telemetry.microsoft.com", false)]
    [InlineData("203.0.113.5", "chatgpt.com", false)]
    [InlineData("203.0.113.5", "copilot.microsoft.com", false)]
    [InlineData("192.168.1.10", "sberbank.ru", false)]
    [InlineData("203.0.113.5", "online.sberbank.ru", true)]
    [InlineData("203.0.113.5", "download.windowsupdate.com", true)]
    [InlineData("203.0.113.5", "notsberbank.ru", false)]
    [InlineData("mistake", "sberbank.ru", false)]
    public void OnlyForeignRedirectOfSensitiveSitesIsSuspicious(string ip, string host, bool expected)
    {
        var entry = HostsFile.Classify(ip, host);
        Assert.Equal(expected, entry.IsSuspicious);
        Assert.NotEmpty(entry.Kind);
        Assert.NotEmpty(entry.Explanation);
        Assert.False(entry.IsSelected);
    }

    [Fact]
    public async Task RemovingHostsKeepsEverythingElseByteForByteAndCanBeUndone()
    {
        // "привет" in the ANSI code page: not valid UTF-8, it must survive the rewrite
        byte[] ansiComment = [0xEF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
        byte[] original = [.. "# "u8, .. ansiComment, .. "\r\n0.0.0.0 ads.example.com good.example.com # list\r\n203.0.113.5 sberbank.ru\r\n\r\n10.0.0.1\tnas"u8];
        byte[] expected = [.. "# "u8, .. ansiComment, .. "\r\n0.0.0.0 good.example.com # list\r\n\r\n10.0.0.1\tnas"u8];
        string path = Path.Combine(_folder, "hosts");
        await File.WriteAllBytesAsync(path, original);
        File.SetAttributes(path, FileAttributes.ReadOnly);

        var vm = new NetworkSecurityViewModel { HostsPath = path };
        foreach (var entry in NetworkScanner.AuditHostsFile(path).Entries) vm.HostsEntries.Add(entry);

        await vm.RemoveSelectedHostsAsync(); // nothing ticked
        Confirm.AnswerInTests(_ => false);
        foreach (var entry in vm.HostsEntries.Where(e => e.HostName is "ads.example.com" or "sberbank.ru")) entry.IsSelected = true;
        await vm.RemoveSelectedHostsAsync(); // refused
        Assert.Equal(original, await File.ReadAllBytesAsync(path));
        Assert.Single(Directory.GetFiles(_folder));

        ConfirmRequest? request = null;
        Confirm.AnswerInTests(r => { request = r; return true; });
        await vm.RemoveSelectedHostsAsync();
        Assert.Equal(2, request!.Details!.Count);
        Assert.Equal(expected, await File.ReadAllBytesAsync(path));
        Assert.True(File.GetAttributes(path).HasFlag(FileAttributes.ReadOnly));
        Assert.True(vm.BannerIsSuccess, vm.BannerMessage);
        Assert.Equal(2, vm.HostsEntries.Count);

        await vm.RestoreHostsAsync();
        Assert.True(vm.BannerIsSuccess, vm.BannerMessage);
        Assert.Equal(original, await File.ReadAllBytesAsync(path));
        Assert.Equal(3, Directory.GetFiles(_folder).Length); // the file and two backups
    }

    // ---------- Windows protection ----------

    [Fact]
    public void UnreadableProtectionStateIsUnknownNotOnOrOff()
    {
        Assert.Null(KernelSecurityScanner.EvaluateHvci(null).Enabled);
        Assert.Null(KernelSecurityScanner.EvaluateAntivirus(null, null).Enabled);
        Assert.Null(KernelSecurityScanner.EvaluateBitLocker(null).Enabled);
        Assert.Null(KernelSecurityScanner.EvaluateBitLocker((2, 1)).Enabled);
        Assert.Null(KernelSecurityScanner.EvaluateSecureBoot(null, false).Enabled);
        Assert.Null(KernelSecurityScanner.EvaluateDep(-1).Enabled);
        Assert.Null(PlatformState.Parse(""));
        Assert.Null(PlatformState.Parse("{}"));
    }

    [Fact]
    public void ProtectionStateIsReadFromNumbers()
    {
        var state = PlatformState.Parse("""
            {"deviceGuard":[{"VirtualizationBasedSecurityStatus":2,"SecurityServicesRunning":[0],"SecurityServicesConfigured":[0]}],
             "defender":[{"AMServiceEnabled":true,"RealTimeProtectionEnabled":false}],
             "antivirus":[{"displayName":"Windows Defender","productState":393472},{"displayName":"Другой антивирус","productState":266240}],
             "bitLocker":null}
            """)!;

        // Virtualization-based security alone is not memory integrity
        Assert.False(KernelSecurityScanner.EvaluateHvci(state.DeviceGuard).Enabled);
        Assert.True(KernelSecurityScanner.EvaluateHvci(new DeviceGuardState(2, [1, 2], [2])).Enabled);
        Assert.False(KernelSecurityScanner.EvaluateHvci(new DeviceGuardState(1, [], [2])).Enabled);

        var antivirus = KernelSecurityScanner.EvaluateAntivirus(state.DefenderRealtime, state.Antivirus);
        Assert.True(antivirus.Enabled);
        Assert.Contains("Другой антивирус", antivirus.Status);
        Assert.False(KernelSecurityScanner.EvaluateAntivirus(false, [new AntivirusProduct("Windows Defender", 393472)]).Enabled);
        Assert.Null(KernelSecurityScanner.EvaluateAntivirus(false, null).Enabled);

        Assert.Null(state.BitLocker);
        Assert.True(KernelSecurityScanner.EvaluateBitLocker((1, 1)).Enabled);
        Assert.False(KernelSecurityScanner.EvaluateBitLocker((0, 0)).Enabled);
        Assert.Equal("Приостановлено", KernelSecurityScanner.EvaluateBitLocker((0, 1)).Status);
        Assert.False(KernelSecurityScanner.EvaluateDep(0).Enabled);
    }

    [Fact]
    public void PageShowsNotCheckedBeforeTheFirstScan()
    {
        var vm = new NetworkSecurityViewModel();
        Assert.False(vm.HasScanned);
        Assert.Null(vm.FirewallAllActive);
        Assert.Equal("Не проверялось", vm.PortsSummary);
        Assert.Equal("Не проверялось", vm.FirewallSummary);
        Assert.Equal("Не проверялось", vm.ProtectionSummary);
    }

    [Fact]
    public async Task SecondScan_DoesNotCancelTheRunningOne()
    {
        string hosts = Path.Combine(_folder, "hosts-f5");
        File.WriteAllText(hosts, "127.0.0.1 localhost\r\n");
        var vm = new NetworkSecurityViewModel { HostsPath = hosts };
        var scan = vm.ScanAllCommand.ExecuteAsync(null);
        vm.ScanAllCommand.Execute(null); // what F5 does
        await scan;
        // Without a window the lists cannot be filled, so only the reason for the end is checked.
        Assert.DoesNotContain("остановлена", vm.StatusMessage);
    }
}

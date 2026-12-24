using System.IO;
using VibeAmbulance.Features.NetworkSecurity;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public class NetworkSecurityTests
{
    [Fact]
    public async Task NetworkScanner_GetActivePortsAsync_ReturnsPortsWithoutCrashing()
    {
        var scanner = new NetworkScanner();
        var ports = await scanner.GetActivePortsAsync(CancellationToken.None);

        Assert.NotNull(ports);
        Assert.NotEmpty(ports);
        Assert.All(ports, p =>
        {
            Assert.False(string.IsNullOrWhiteSpace(p.Protocol));
            Assert.True(p.LocalPort > 0);
            Assert.False(string.IsNullOrWhiteSpace(p.LocalAddress));
        });
    }

    [Fact]
    public void NetworkScanner_CheckFirewallState_ReturnsAllThreeProfiles()
    {
        var scanner = new NetworkScanner();
        var profiles = scanner.CheckFirewallState();

        Assert.NotNull(profiles);
        Assert.Equal(3, profiles.Count);
        Assert.Contains(profiles, p => p.ProfileName.Contains("Доменный"));
        Assert.Contains(profiles, p => p.ProfileName.Contains("Частный"));
        Assert.Contains(profiles, p => p.ProfileName.Contains("Общедоступный"));
    }

    [Fact]
    public void NetworkScanner_AuditHostsFile_ParsesFileSuccessfully()
    {
        var scanner = new NetworkScanner();
        var result = scanner.AuditHostsFile();

        Assert.NotNull(result);
        Assert.True(result.Exists);
        Assert.NotNull(result.Entries);
    }

    [Fact]
    public void NetworkScanner_GetNetworkAdapters_ReturnsAdaptersList()
    {
        var scanner = new NetworkScanner();
        var adapters = scanner.GetNetworkAdapters();

        Assert.NotNull(adapters);
        // On any standard PC there should be at least physical or virtual adapters
        Assert.All(adapters, a =>
        {
            Assert.False(string.IsNullOrWhiteSpace(a.Name));
            Assert.False(string.IsNullOrWhiteSpace(a.Status));
        });
    }

    [Fact]
    public async Task KernelSecurityScanner_ScanAsync_ReturnsValidReport()
    {
        var scanner = new KernelSecurityScanner();
        var report = await scanner.ScanAsync(CancellationToken.None);

        Assert.NotNull(report);
        Assert.False(string.IsNullOrWhiteSpace(report.SecureBootStatus));
        Assert.False(string.IsNullOrWhiteSpace(report.HvciStatus));
        Assert.False(string.IsNullOrWhiteSpace(report.DepStatus));
        Assert.False(string.IsNullOrWhiteSpace(report.DefenderRealtimeStatus));
        Assert.False(string.IsNullOrWhiteSpace(report.BitLockerStatus));
    }

    [Fact]
    public void KernelSecurityScanner_CheckDepPolicy_ReportsHardwareOrSystemDep()
    {
        var scanner = new KernelSecurityScanner();
        var (enabled, status, detail) = scanner.CheckDepPolicy();

        Assert.NotNull(enabled);
        Assert.True(enabled.Value);
        Assert.Contains("Включена", status);
    }

    [Fact]
    public void NetworkSecurityViewModel_Filtering_FiltersListeningAndSuspiciousPorts()
    {
        var vm = new NetworkSecurityViewModel();

        var normalPort = new PortInfo("TCP", "0.0.0.0", 80, "0.0.0.0", 0, "LISTENING", 100, "svchost", false);
        var suspiciousPort = new PortInfo("TCP", "0.0.0.0", 23, "0.0.0.0", 0, "LISTENING", 200, "telnetd", true, "Telnet insecure");
        var establishedPort = new PortInfo("TCP", "192.168.1.10", 50000, "1.1.1.1", 443, "ESTABLISHED", 300, "chrome", false);

        vm.AllPorts.Add(normalPort);
        vm.AllPorts.Add(suspiciousPort);
        vm.AllPorts.Add(establishedPort);

        // Default: FilterListeningOnly = true, FilterSuspiciousOnly = false
        var filteredList = vm.FilteredPorts.Cast<PortInfo>().ToList();
        Assert.Contains(normalPort, filteredList);
        Assert.Contains(suspiciousPort, filteredList);
        Assert.DoesNotContain(establishedPort, filteredList);

        // Filter suspicious only
        vm.FilterSuspiciousOnly = true;
        filteredList = vm.FilteredPorts.Cast<PortInfo>().ToList();
        Assert.Single(filteredList);
        Assert.Equal(23, filteredList[0].LocalPort);

        // Search query
        vm.FilterSuspiciousOnly = false;
        vm.SearchQuery = "svchost";
        filteredList = vm.FilteredPorts.Cast<PortInfo>().ToList();
        Assert.Single(filteredList);
        Assert.Equal("svchost", filteredList[0].ProcessName);
    }

    [Theory]
    [InlineData(0, "System Idle Process", false)]
    [InlineData(4, "System", false)]
    [InlineData(124, "svchost.exe", false)]
    [InlineData(512, "csrss", false)]
    [InlineData(600, "lsass.exe", false)]
    [InlineData(700, "services", false)]
    [InlineData(800, "wininit.exe", false)]
    [InlineData(1234, "notepad.exe", true)]
    [InlineData(5678, "chrome.exe", true)]
    [InlineData(9999, "malware.exe", true)]
    [InlineData(4321, "MsMpEng.exe", false)]
    public void PortInfo_CanTerminate_ProtectsSystemAndAllowsUserProcesses(int pid, string procName, bool expectedCanTerminate)
    {
        var port = new PortInfo("TCP", "0.0.0.0", 8080, "0.0.0.0", 0, "LISTENING", pid, procName, false);
        Assert.Equal(expectedCanTerminate, port.CanTerminate);
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.0.0.2", true)]
    [InlineData("::1", true)]
    [InlineData("localhost", false)]
    [InlineData("192.168.1.1", false)]
    public void NetworkScanner_IsLoopback_IdentifiesLoopbackAddresses(string ip, bool expected)
    {
        Assert.Equal(expected, NetworkScanner.IsLoopback(ip));
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("10.0.0.5", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.254", true)]
    [InlineData("192.168.1.4", true)]
    [InlineData("169.254.10.20", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("1.1.1.1", false)]
    [InlineData("93.184.216.34", false)]
    public void NetworkScanner_IsPrivateOrLocal_CorrectlyDistinguishesPrivateLanFromWan(string ip, bool expected)
    {
        Assert.Equal(expected, NetworkScanner.IsPrivateOrLocal(ip));
    }

    [Fact]
    public void NetworkScanner_AssessPort_FlagsProgramsThatPretendToBeSystemOnes()
    {
        static PortInfo Port(string path) => new("TCP", "0.0.0.0", 135, "0.0.0.0", 0, "LISTENING", 900, "svchost", false, ProcessPath: path);

        var (isFake, reason) = NetworkScanner.AssessPort(Port(@"C:\ProgramData\svchost.exe"), VibeAmbulance.Core.SignatureStatus.Unsigned, false);
        Assert.True(isFake);
        Assert.Contains("маскируется под системный", reason);

        // A folder whose name only starts like System32 is not System32
        Assert.True(NetworkScanner.AssessPort(Port(Environment.SystemDirectory + @"_\svchost.exe"), null, false).IsSuspicious);
        Assert.False(NetworkScanner.AssessPort(Port(Path.Combine(Environment.SystemDirectory, "svchost.exe")), null, false).IsSuspicious);
    }
}

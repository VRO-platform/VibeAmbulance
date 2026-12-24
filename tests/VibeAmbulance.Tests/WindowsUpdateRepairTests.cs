using VibeAmbulance.Core;
using VibeAmbulance.Features.Audit;
using VibeAmbulance.Features.Audit.Engine;

namespace VibeAmbulance.Tests;

/// <summary>The repair runs on a temporary "Windows" folder with imitated tools; this computer is never changed.</summary>
[Collection("Operations")]
public sealed class WindowsUpdateRepairTests : IDisposable
{
    private readonly string _windows = Path.Combine(Path.GetTempPath(), "wcp-wu-" + Guid.NewGuid().ToString("N"));
    private readonly Dictionary<string, string> _services = new() { ["usosvc"] = "RUNNING", ["wuauserv"] = "RUNNING", ["bits"] = "STOPPED", ["cryptsvc"] = "RUNNING" };
    private readonly Dictionary<string, int> _startTypes = new() { ["wuauserv"] = 3, ["bits"] = 3, ["cryptsvc"] = 2, ["trustedinstaller"] = 3, ["vss"] = 3 };
    private readonly List<string> _commands = [];
    private readonly List<string> _reboot = [];
    private string _scan = "No component store corruption detected.";
    private int _restoreExitCode;
    private string? _serviceThatIgnoresStop;
    private Action<string>? _onCommand;
    private bool _elevated = true;

    public WindowsUpdateRepairTests()
    {
        Directory.CreateDirectory(Path.Combine(_windows, "SoftwareDistribution", "Download"));
        Directory.CreateDirectory(Path.Combine(_windows, "System32", "catroot2"));
        Directory.CreateDirectory(Path.Combine(_windows, "WinSxS"));
        File.WriteAllText(Path.Combine(_windows, "WinSxS", "pending.xml"), "<pending/>");
    }

    public void Dispose()
    {
        Confirm.AnswerInTests(null);
        Directory.Delete(_windows, recursive: true);
    }

    private WindowsUpdateRepairService Service() => new(_windows, RunAsync, () => _elevated, () => _reboot, name => _startTypes.GetValueOrDefault(name), TimeSpan.FromMilliseconds(50));

    private async Task<ProcessResult> RunAsync(string tool, string[] arguments, ProcessRunOptions options, CancellationToken ct)
    {
        await Task.Delay(1, CancellationToken.None).ConfigureAwait(false); // a real tool never answers at once
        string command = $"{tool} {string.Join(' ', arguments)}";
        _commands.Add(command);
        _onCommand?.Invoke(command);
        ct.ThrowIfCancellationRequested();
        if (tool is "dism.exe" or "sfc.exe") Assert.Equal(Timeout.InfiniteTimeSpan, options.Timeout);

        return arguments switch
        {
            ["query", var name] => Result(0, $"        STATE              : 4  {_services[name]} \r\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)"),
            ["stop", var name] => Change(name, name == _serviceThatIgnoresStop ? "RUNNING" : "STOPPED"),
            ["start", var name] => Change(name, "RUNNING"),
            ["config", var name, "start=", _] => Configure(name),
            [.., "/ScanHealth"] => Result(0, _scan),
            [.., "/RestoreHealth", "/NoRestart"] => Result(_restoreExitCode, "The restore operation completed."),
            ["/scannow"] => Result(0, ""),
            _ => throw new InvalidOperationException($"Unexpected command: {command}")
        };

        ProcessResult Change(string name, string state) { _services[name] = state; return Result(0, ""); }
        ProcessResult Configure(string name) { _startTypes[name] = 3; return Result(0, ""); }
    }

    private static ProcessResult Result(int exitCode, string output) => new(exitCode, output, "", false, TimeSpan.Zero);

    private void AssertServicesRestored() =>
        Assert.Equal(["RUNNING", "RUNNING", "STOPPED", "RUNNING"], new[] { "usosvc", "wuauserv", "bits", "cryptsvc" }.Select(s => _services[s]));

    [Fact]
    public async Task Repair_RenamesCache_RestartsServices_AndNeverTouchesServicingData()
    {
        var result = await Service().RepairRollbackLoopAsync();

        Assert.True(result.Success, result.Message);
        Assert.Single(Directory.GetDirectories(_windows, "SoftwareDistribution.old_*"));
        Assert.Single(Directory.GetDirectories(Path.Combine(_windows, "System32"), "catroot2.old_*"));
        Assert.False(Directory.Exists(Path.Combine(_windows, "SoftwareDistribution")));
        Assert.Equal("<pending/>", File.ReadAllText(Path.Combine(_windows, "WinSxS", "pending.xml")));
        AssertServicesRestored();
        Assert.Contains(_commands, c => c == "dism.exe /English /Online /Cleanup-Image /ScanHealth");
        Assert.DoesNotContain(_commands, c => c.Contains("RestoreHealth") || c.Contains("config"));
    }

    [Fact]
    public async Task Repair_IsRefused_WithoutAdministrator_AndWhileRestartIsPending()
    {
        _elevated = false;
        var denied = await Service().RepairRollbackLoopAsync();
        _elevated = true;
        _reboot.Add("Центр обновления Windows");
        var pending = await Service().RepairRollbackLoopAsync();

        Assert.False(denied.Success);
        Assert.Contains("Администратора", denied.Message);
        Assert.False(pending.Success);
        Assert.Contains("перезагрузки", pending.Message);
        Assert.Empty(_commands);
        Assert.True(Directory.Exists(Path.Combine(_windows, "SoftwareDistribution")));
    }

    [Fact]
    public async Task Repair_WhenServiceDoesNotStop_ReportsFailure_AndKeepsTheCache()
    {
        _serviceThatIgnoresStop = "cryptsvc";

        var result = await Service().RepairRollbackLoopAsync();

        Assert.False(result.Success);
        Assert.Contains("cryptsvc", result.Message);
        Assert.True(Directory.Exists(Path.Combine(_windows, "SoftwareDistribution")));
        AssertServicesRestored();
    }

    [Fact]
    public async Task Repair_WhenStopped_StartsTheServicesAgain()
    {
        using var cts = new CancellationTokenSource();
        _onCommand = command => { if (command == "sc.exe stop wuauserv") cts.Cancel(); };

        var result = await Service().RepairRollbackLoopAsync(ct: cts.Token);

        Assert.False(result.Success);
        Assert.Contains("Остановлено", result.Message);
        Assert.DoesNotContain(_commands, c => c.StartsWith("dism"));
        AssertServicesRestored();
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(3010, true)]
    [InlineData(unchecked((int)0x800F081F), false)]
    public async Task Repair_OfDamagedStore_SucceedsOnlyWhenDismDoes(int exitCode, bool success)
    {
        _scan = "The component store is repairable.";
        _restoreExitCode = exitCode;

        var result = await Service().RepairRollbackLoopAsync();

        Assert.Equal(success, result.Success);
        Assert.Equal(success, _commands.Contains("sfc.exe /scannow"));
        if (!success) Assert.Contains("0x800F081F", result.Message);
    }

    [Fact]
    public async Task DisabledService_IsDiagnosed_AndEnabledByRepair()
    {
        _startTypes["wuauserv"] = 4;

        var diagnosis = await Service().DiagnoseAsync();
        Assert.True(diagnosis.HasRollbackLoopRisk);
        Assert.Contains(diagnosis.Issues, i => i.Code == "SERVICE_wuauserv_DISABLED");

        var result = await Service().RepairRollbackLoopAsync();
        Assert.True(result.Success, result.Message);
        Assert.Contains("sc.exe config wuauserv start= demand", _commands);
    }

    [Fact]
    public async Task PendingRestart_IsNotAFault()
    {
        _reboot.Add("Центр обновления Windows");

        var issue = Assert.Single((await Service().DiagnoseAsync()).Issues, i => i.Code == "REBOOT_PENDING");

        Assert.False(issue.IsCritical);
    }

    [Fact]
    public void RepeatedFailures_CountOnlyAfterTheLastSuccess()
    {
        var day = new DateTime(2026, 12, 1);
        WindowsUpdateRepairService.UpdateEvent Event(int days, bool installed, string title) => new(day.AddDays(days), installed, title, unchecked((int)0x800F0922));

        var issues = WindowsUpdateRepairService.FindRepeatedFailures([
            Event(1, false, "KB1"), Event(2, false, "KB1"),
            Event(1, false, "KB2"), Event(2, false, "KB2"), Event(3, true, "KB2"),
            Event(1, false, "KB3")]).ToList();

        var issue = Assert.Single(issues);
        Assert.Contains("KB1", issue.Title);
        Assert.Contains("0x800F0922", issue.Description);
    }

    [Theory]
    [InlineData("No component store corruption detected.", 0, "Healthy")]
    [InlineData("The component store is repairable.", 0, "Repairable")]
    [InlineData("The component store cannot be repaired.", 0, "NotRepairable")]
    [InlineData("Операция успешно завершена.", 0, "Unknown")]
    [InlineData("No component store corruption detected.", 740, "Unknown")]
    public void DismAnswer_IsNeverGuessed(string output, int exitCode, string expected) =>
        Assert.Equal(expected, ComponentStore.ReadScan(Result(exitCode, output)).State.ToString());

    [Fact]
    public Task AuditPage_RepairsUpdatesOnlyAfterConfirmation() => UiThread.RunAsync(async () =>
    {
        var vm = new AuditViewModel(new AuditRunner([]), wuRepair: Service());
        ConfirmRequest? asked = null;
        Confirm.AnswerInTests(r => { asked = r; return false; });

        await vm.RepairWindowsUpdateRollbackAsync();
        Assert.Equal(WindowsUpdateRepairService.PlannedSteps, asked!.Details);
        Assert.Empty(_commands);

        Confirm.AnswerInTests(_ => true);
        await vm.RepairWindowsUpdateRollbackAsync();
        Assert.StartsWith("Восстановление Центра обновления выполнено", vm.StatusText);
        Assert.Contains("✓", vm.ResultDetails);
        Assert.False(vm.IsRunning);

        _reboot.Add("Центр обновления Windows");
        _commands.Clear();
        await vm.RepairWindowsUpdateRollbackAsync();
        Assert.Empty(_commands);
        Assert.Contains("Перезагрузите", vm.StatusText);
    });
}

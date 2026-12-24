using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Audit;
using VibeAmbulance.Features.Audit.Engine;
using VibeAmbulance.Features.RegistryCleaner.Engine;

namespace VibeAmbulance.Tests;

/// <summary>The fixes write below HKCU\Software\VibeAmbulanceTests instead of the real registry roots, and all tools are imitated.</summary>
[Collection("Operations")]
public sealed class RemediationEngineTests : IDisposable
{
    private const string Policies = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

    private readonly string _root = @"Software\VibeAmbulanceTests\Fix_" + Guid.NewGuid().ToString("N");
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "wcp-fix-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> _commands = [];
    private readonly List<string> _reboot = [];
    private int _exitCode;

    private RemediationEngine Engine() => new(new RegistryBackupService(_folder), (tool, arguments, _, _) =>
    {
        _commands.Add($"{tool} {string.Join(' ', arguments)}");
        return Task.FromResult(new ProcessResult(_exitCode, "", "", false, TimeSpan.Zero));
    }, _root, () => _reboot);

    public void Dispose()
    {
        Confirm.AnswerInTests(null);
        Registry.CurrentUser.DeleteSubKeyTree(_root, throwOnMissingSubKey: false);
        TestRegistry.RemoveEmptyRoot();
        if (Directory.Exists(_folder)) Directory.Delete(_folder, recursive: true);
    }

    private static AuditFinding Finding(string? fixId, AuditStatus status = AuditStatus.Warning) => new("Раздел", "Параметр", "Значение", status, "Пояснение", null, fixId);

    private void Write(string key, string name, object value)
    {
        using var k = Registry.CurrentUser.CreateSubKey($@"{_root}\LocalMachine\{key}");
        k.SetValue(name, value);
    }

    private object? Read(string key, string name, string hive = "LocalMachine")
    {
        using var k = Registry.CurrentUser.OpenSubKey($@"{_root}\{hive}\{key}");
        return k?.GetValue(name);
    }

    [Fact]
    public void OnlyFindingsWithAFix_AreRemediable()
    {
        Assert.True(RemediationEngine.CanRemediate(Finding(AuditFixes.Uac)));
        Assert.True(RemediationEngine.CanRemediate(Finding(AuditFixes.Reboot)));
        Assert.Equal("Перезагрузить сейчас", RemediationEngine.GetRemediationTitle(Finding(AuditFixes.Reboot)));
        Assert.False(RemediationEngine.CanRemediate(Finding(null)));
        Assert.False(RemediationEngine.CanRemediate(Finding("unknown")));
    }

    [Fact]
    public async Task UnsupportedFinding_FailsGracefully()
    {
        var result = await Engine().RemediateAsync(Finding(null));

        Assert.False(result.Success);
        Assert.Contains("нет автоматического сценария", result.Message);
    }

    [Fact]
    public async Task Uac_ShowsAndMakesExactlyTheseChanges_AndCanBeUndone()
    {
        Write(Policies, "EnableLUA", 0);
        Write(Policies, "ConsentPromptBehaviorAdmin", 2); // stricter than the default: must stay
        var engine = Engine();

        Assert.Equal([$@"HKLM\{Policies}\EnableLUA: 0 → 1"], engine.DescribeChanges(Finding(AuditFixes.Uac)));
        var result = await engine.RemediateAsync(Finding(AuditFixes.Uac));

        Assert.True(result.Success, result.Message);
        Assert.True(result.RequiresReboot);
        Assert.Equal((1, 2), (Read(Policies, "EnableLUA"), Read(Policies, "ConsentPromptBehaviorAdmin")));
        Assert.Empty(engine.DescribeChanges(Finding(AuditFixes.Uac)));

        var backups = new RegistryBackupService(_folder);
        await backups.RestoreBackupAsync(Assert.Single(backups.GetBackups()).FilePath);
        Assert.Equal(0, Read(Policies, "EnableLUA"));
    }

    [Fact]
    public async Task Telemetry_LeavesWebSearchAlone()
    {
        Assert.True((await Engine().RemediateAsync(Finding(AuditFixes.Telemetry))).Success);

        Assert.Equal(TelemetryPolicy.LowestLevel, Read(@"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry"));
        Assert.Null(Read(@"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch"));

        Assert.True((await Engine().RemediateAsync(Finding(AuditFixes.WebSearch))).Success);
        Assert.Equal(1, Read(@"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch"));
        Assert.Equal(1, Read(@"SOFTWARE\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", "CurrentUser"));
    }

    [Fact]
    public async Task DefenderPolicy_IsDeleted_AndAutoRunKeepsItsOtherBits()
    {
        const string defender = @"SOFTWARE\Policies\Microsoft\Windows Defender", explorer = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
        Write(defender, "DisableAntiSpyware", 1);
        Write(defender, "Other", 7);
        Write(explorer, "NoDriveTypeAutoRun", 0x20);

        var results = await Engine().RemediateBatchAsync([Finding(AuditFixes.Defender), Finding(AuditFixes.AutoRun)]);

        Assert.All(results, r => Assert.True(r.Success, r.Message));
        Assert.Null(Read(defender, "DisableAntiSpyware"));
        Assert.Equal(7, Read(defender, "Other"));
        Assert.Equal(0x24, Read(explorer, "NoDriveTypeAutoRun"));
    }

    [Fact]
    public async Task FailedTool_IsNotReportedAsSuccess()
    {
        Write(@"SYSTEM\CurrentControlSet\Services\wuauserv", "Start", 4);
        _exitCode = 5;

        var service = await Engine().RemediateAsync(Finding(AuditFixes.UpdateService));
        var smb = await Engine().RemediateAsync(Finding(AuditFixes.Smb1));

        Assert.False(service.Success);
        Assert.False(smb.Success);
        Assert.Contains("код 5", smb.Message);
    }

    [Fact]
    public async Task Restart_HappensOnlyThroughItsOwnCommand()
    {
        var engine = Engine();

        Assert.False((await engine.RemediateAsync(Finding(AuditFixes.Reboot))).Success);
        Assert.Empty(await engine.RemediateBatchAsync([Finding(AuditFixes.Reboot)]));
        Assert.Empty(_commands);

        Assert.True((await engine.RestartWindowsAsync()).Success);
        Assert.StartsWith("shutdown.exe /r", Assert.Single(_commands));
    }

    [Fact]
    public async Task ComponentStore_IsNotRepairedWhileRestartIsPending()
    {
        _reboot.Add("Центр обновления Windows");

        var result = await Engine().RemediateAsync(Finding(AuditFixes.ComponentStore));

        Assert.False(result.Success);
        Assert.Empty(_commands);
    }

    [Fact]
    public Task AuditPage_ChangesNothingWithoutConfirmation_AndNeverRestartsInTheBatch() => UiThread.RunAsync(async () =>
    {
        var vm = new AuditViewModel(new AuditRunner([]), Engine());
        vm.AllFindings.Add(Finding(AuditFixes.AutoUpdate));
        vm.AllFindings.Add(Finding(AuditFixes.Reboot, AuditStatus.Info));
        vm.AllFindings.Add(Finding(AuditFixes.WebSearch, AuditStatus.Info));
        const string au = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
        Write(au, "NoAutoUpdate", 1);

        ConfirmRequest? asked = null;
        Confirm.AnswerInTests(r => { asked = r; return false; });
        await vm.RemediateAllIssuesAsync();
        Assert.Equal([$@"HKLM\{au}\NoAutoUpdate: 1 → удалить"], asked!.Details);
        Assert.Equal(1, Read(au, "NoAutoUpdate"));

        await vm.RemediateFindingAsync(vm.AllFindings[1]);
        Assert.Empty(_commands);

        Confirm.AnswerInTests(_ => true);
        await vm.RemediateAllIssuesAsync();
        Assert.Null(Read(au, "NoAutoUpdate"));
        Assert.Empty(_commands);
        Assert.False(vm.IsRunning);
        Assert.StartsWith("Готово", vm.StatusText);
    });

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    public Task AuditPage_KeepsDamagedStoreInTheList_OnlyWhileItIsNotRepaired(int exitCode, bool stays) => UiThread.RunAsync(async () =>
    {
        _exitCode = exitCode;
        var vm = new AuditViewModel(new AuditRunner([]), Engine());
        vm.AllFindings.Add(Finding(AuditFixes.ComponentStore) with { Name = IntegrityAndDisksAuditCheck.ComponentStoreName });
        Confirm.AnswerInTests(_ => true);

        await vm.RemediateAllIssuesAsync();

        Assert.Equal(stays, vm.AllFindings.Count == 1);
    });
}

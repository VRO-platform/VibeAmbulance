using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup.Duplicates;
using VibeAmbulance.Features.Cleanup.Engine;
using VibeAmbulance.Features.Components.Engine;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using VibeAmbulance.Features.RegistryCleaner.Engine;
using VibeAmbulance.Features.SystemTasks.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public class SecurityAuditTests
{
    // =========================================================================
    // 1. PROTECTION OF CRITICAL WINDOWS OS FILES & DIRECTORIES
    // =========================================================================

    [Theory]
    [InlineData(@"C:\Windows")]
    [InlineData(@"C:\Windows\System32")]
    [InlineData(@"C:\Windows\System32\cmd.exe")]
    [InlineData(@"C:\Windows\System32\drivers\etc\hosts")]
    [InlineData(@"C:\Windows\WinSxS")]
    [InlineData(@"C:\Windows\WinSxS\manifests")]
    [InlineData(@"C:\Windows\explorer.exe")]
    [InlineData(@"C:\Windows\regedit.exe")]
    [InlineData(@"C:\Windows\SysWOW64")]
    [InlineData(@"C:\Windows\Boot")]
    [InlineData(@"C:\")]
    [InlineData(@"C:\pagefile.sys")]
    [InlineData(@"C:\swapfile.sys")]
    [InlineData(@"C:\hiberfil.sys")]
    [InlineData(@"C:\bootmgr")]
    [InlineData(@"C:\System Volume Information")]
    [InlineData(@"C:\Recovery")]
    [InlineData(@"C:\Program Files")]
    [InlineData(@"C:\Program Files (x86)")]
    [InlineData(@"C:\Users")]
    [InlineData(@"C:\ProgramData\Microsoft")]
    [InlineData(@"C:\Windows\Temp")] // The folder itself cannot be deleted
    [InlineData("")]
    [InlineData("   ")]
    public void SafeDeleter_IsProtectedPath_BlocksCriticalSystemPaths(string path)
    {
        Assert.True(SafeDeleter.IsProtectedPath(path));
    }

    [Fact]
    public void SafeDeleter_IsProtectedPath_AllowsSafeTemporaryFiles()
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string tempItem = Path.Combine(winDir, "Temp", "sample_junk_file.tmp");
        Assert.False(SafeDeleter.IsProtectedPath(tempItem));

        string userTempItem = Path.Combine(Path.GetTempPath(), "user_junk.tmp");
        Assert.False(SafeDeleter.IsProtectedPath(userTempItem));

        string wuLogItem = Path.Combine(winDir, "Logs", "WindowsUpdate", "WindowsUpdate.20261016.etl");
        Assert.False(SafeDeleter.IsProtectedPath(wuLogItem));

        string liveKernelItem = Path.Combine(winDir, "LiveKernelReports", "WATCHDOG", "dump.dmp");
        Assert.False(SafeDeleter.IsProtectedPath(liveKernelItem));
    }

    [Fact]
    public async Task SafeDeleter_DeleteItemsAsync_RefusesToDeleteProtectedSystemFile()
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string systemFile = Path.Combine(winDir, "System32", "notepad.exe");

        var settings = new AppSettings();
        var ctx = new CleanupContext(settings, [], FileLogger.Default, isAdmin: true);
        var item = new CleanupItem(systemFile, 1024, IsDirectory: false);

        var result = await SafeDeleter.DeleteItemsAsync([item], ctx, null, CancellationToken.None);

        Assert.Equal(0, result.DeletedCount);
        Assert.Equal(1, result.SkippedCount);
        Assert.NotEmpty(result.Errors);
        Assert.Contains(result.Errors, e => e.Contains("Защита Windows"));
        Assert.True(File.Exists(systemFile));
    }

    [Fact]
    public async Task SafeDeleter_DeleteItemsAsync_RefusesToDeleteProtectedDirectory()
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string system32 = Path.Combine(winDir, "System32");

        var settings = new AppSettings();
        var ctx = new CleanupContext(settings, [], FileLogger.Default, isAdmin: true);
        var item = new CleanupItem(system32, 1024, IsDirectory: true);

        var result = await SafeDeleter.DeleteItemsAsync([item], ctx, null, CancellationToken.None);

        Assert.Equal(0, result.DeletedCount);
        Assert.Equal(1, result.SkippedCount);
        Assert.NotEmpty(result.Errors);
        Assert.Contains(result.Errors, e => e.Contains("Защита Windows"));
        Assert.True(Directory.Exists(system32));
    }

    // =========================================================================
    // 2. REGISTRY SAFETY & PROTECTED KEYS
    // =========================================================================

    [Theory]
    [InlineData("SOFTWARE")]
    [InlineData("SYSTEM")]
    [InlineData("SAM")]
    [InlineData("SECURITY")]
    [InlineData("HARDWARE")]
    [InlineData(@"SYSTEM\CurrentControlSet")]
    [InlineData(@"SYSTEM\CurrentControlSet\Services")]
    [InlineData(@"SYSTEM\CurrentControlSet\Control")]
    [InlineData(@"SYSTEM\Setup")]
    [InlineData(@"SOFTWARE\Microsoft\Windows")]
    [InlineData(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")]
    [InlineData(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")]
    [InlineData(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")]
    [InlineData(@"SOFTWARE\Microsoft\Windows\CurrentVersion")]
    [InlineData(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths")] // Container itself
    [InlineData(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")] // Container itself
    [InlineData(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run")]       // Container itself
    [InlineData(@"SOFTWARE\Policies")]
    [InlineData(@"SOFTWARE\Policies\Microsoft\Windows")]
    [InlineData("")]
    [InlineData("   ")]
    public void RegistryFixer_IsProtectedRegistryKey_BlocksCriticalKeys(string keyPath)
    {
        Assert.True(RegistryFixer.IsProtectedRegistryKey(RegistryHive.LocalMachine, keyPath));
    }

    [Fact]
    public void RegistryFixer_IsProtectedRegistryKey_AllowsIndividualCleanableKeys()
    {
        // Subkeys of App Paths or Uninstall are legitimate clean targets
        Assert.False(RegistryFixer.IsProtectedRegistryKey(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\missing_app.exe"));
        Assert.False(RegistryFixer.IsProtectedRegistryKey(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{12345678-ABCD-1234-ABCD-1234567890AB}"));
        Assert.False(RegistryFixer.IsProtectedRegistryKey(RegistryHive.CurrentUser, @"Software\MyObsoleteTestSoftware\TempSettings"));
    }

    [Fact]
    public async Task RegistryFixer_RefusesToDeleteProtectedKey()
    {
        string testBackupDir = Path.Combine(Path.GetTempPath(), $"vibeambulance_sec_reg_{Guid.NewGuid():N}");
        try
        {
            var backupService = new RegistryBackupService(testBackupDir);
            var fixer = new RegistryFixer(backupService);

            // Attempt to delete HKLM\SOFTWARE\Microsoft\Windows as an entire key
            var maliciousIssue = new RegistryIssue(
                Guid.NewGuid(),
                RegistryIssueCategory.InvalidAppPath,
                "Опасная атака на реестр",
                RegistryHive.LocalMachine,
                RegistryView.Default,
                @"SOFTWARE\Microsoft\Windows",
                null,
                RegistryTargetType.Key,
                "Попытка удалить ветку Windows",
                "");

            var result = await fixer.FixIssuesAsync(new[] { maliciousIssue });

            Assert.Equal(0, result.FixedCount);
            Assert.Equal(1, result.FailedCount);
            Assert.NotEmpty(result.Errors);
            Assert.Contains(result.Errors, e => e.Contains("Защита реестра"));
        }
        finally
        {
            if (Directory.Exists(testBackupDir))
            {
                try { Directory.Delete(testBackupDir, recursive: true); } catch { }
            }
        }
    }

    // =========================================================================
    // 3. COMMAND INJECTION & ARGUMENT ESCAPING
    // =========================================================================

    [Theory]
    [InlineData("test'; Start-Process calc.exe; #")]
    [InlineData("test' | whoami")]
    [InlineData("test; Remove-Item C:\\ -Recurse")]
    [InlineData("test`ncalc.exe")]
    [InlineData("test\" | evil")]
    [InlineData("test$env:PATH")]
    [InlineData("test space not allowed")]
    [InlineData("")]
    [InlineData("   ")]
    public void ComponentsManager_IsValidPackageName_BlocksInjectionPayloads(string name)
    {
        Assert.False(ComponentsManager.IsValidPackageName(name));
    }

    [Fact]
    public void ComponentsManager_IsValidPackageName_AllowsLegitimateAppxNames()
    {
        Assert.True(ComponentsManager.IsValidPackageName("Microsoft.ZuneVideo"));
        Assert.True(ComponentsManager.IsValidPackageName("Microsoft.ZuneVideo_11.2201.10.0_x64__8wekyb3d8bbwe"));
        Assert.True(ComponentsManager.IsValidPackageName("Microsoft.WindowsFeedbackHub_1.2203.741.0_x64__8wekyb3d8bbwe"));
    }

    [Theory]
    [InlineData("NetFx3 /all & whoami")]
    [InlineData("NetFx3\" | calc.exe")]
    [InlineData("NetFx3; del /f /s C:\\*")]
    [InlineData("NetFx3`nwhoami")]
    [InlineData("NetFx3 & notepad.exe")]
    [InlineData("")]
    public void ComponentsManager_IsValidFeatureName_BlocksInjectionPayloads(string featureName)
    {
        Assert.False(ComponentsManager.IsValidFeatureName(featureName));
    }

    [Fact]
    public void ComponentsManager_IsValidFeatureName_AllowsValidFeatures()
    {
        Assert.True(ComponentsManager.IsValidFeatureName("NetFx3"));
        Assert.True(ComponentsManager.IsValidFeatureName("Microsoft-Windows-Subsystem-Linux"));
        Assert.True(ComponentsManager.IsValidFeatureName("Containers-DisposableClientVM"));
        Assert.True(ComponentsManager.IsValidFeatureName("SMB1Protocol"));
    }

    [Fact]
    public async Task ComponentsManager_RemoveAppxPackageAsync_SafelyRejectsInjection()
    {
        var manager = new ComponentsManager();
        var result = await manager.RemoveAppxPackageAsync("malicious'; Start-Process calc.exe; #");

        Assert.False(result.Success);
        Assert.Contains("Недопустимое имя пакета", result.Message);
    }

    [Fact]
    public async Task ComponentsManager_EnableFeatureAsync_SafelyRejectsInjection()
    {
        var manager = new ComponentsManager();
        var result = await manager.EnableFeatureAsync("NetFx3 /all & calc.exe");

        Assert.False(result.Success);
        Assert.Contains("Недопустимое имя компонента", result.Message);
    }

    [Fact]
    public async Task ComponentsManager_DisableFeatureAsync_SafelyRejectsInjection()
    {
        var manager = new ComponentsManager();
        var result = await manager.DisableFeatureAsync("SMB1Protocol\" | notepad.exe");

        Assert.False(result.Success);
        Assert.Contains("Недопустимое имя компонента", result.Message);
    }

    [Theory]
    [InlineData("wuauserv\" binpath= \"cmd.exe /c calc.exe\"")]
    [InlineData("wuauserv; whoami")]
    [InlineData("wuauserv\nwhoami")]
    [InlineData("wuauserv & calc.exe")]
    [InlineData("")]
    public void ServicesManager_IsValidServiceName_BlocksInjectionPayloads(string serviceName)
    {
        Assert.False(ServicesManager.IsValidServiceName(serviceName));
    }

    [Fact]
    public void ServicesManager_IsValidServiceName_AllowsLegitimateServiceNames()
    {
        Assert.True(ServicesManager.IsValidServiceName("wuauserv"));
        Assert.True(ServicesManager.IsValidServiceName("LanmanServer"));
        Assert.True(ServicesManager.IsValidServiceName("RpcSs"));
        Assert.True(ServicesManager.IsValidServiceName("AppReadiness"));
        Assert.True(ServicesManager.IsValidServiceName("DiagTrack"));
    }

    [Fact]
    public async Task ServicesManager_ServiceControl_SafelyRejectsInjection()
    {
        var manager = new ServicesManager();
        const string injection = "wuauserv\" binpath= \"cmd.exe /c calc.exe\"";

        bool startRes = (await manager.StartServiceAsync(injection)).Success;
        Assert.False(startRes);

        bool stopRes = (await manager.StopServiceAsync(injection)).Success;
        Assert.False(stopRes);

        bool changeRes = (await manager.ChangeStartTypeAsync(injection, "disabled")).Success;
        Assert.False(changeRes);
    }

    [Theory]
    [InlineData("MyTask\" /delete /f \"")]
    [InlineData("MyTask\nwhoami")]
    [InlineData("MyTask\r\ncmd.exe")]
    [InlineData("MyTask\t/delete")]
    [InlineData("")]
    public void TaskSchedulerManager_IsValidTaskName_BlocksInjectionPayloads(string taskName)
    {
        Assert.False(TaskSchedulerManager.IsValidTaskName(taskName));
    }

    [Fact]
    public void TaskSchedulerManager_IsValidTaskName_AllowsLegitimateTaskNames()
    {
        Assert.True(TaskSchedulerManager.IsValidTaskName(@"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator"));
        Assert.True(TaskSchedulerManager.IsValidTaskName(@"\Microsoft\Windows\Defrag\ScheduledDefrag"));
        Assert.True(TaskSchedulerManager.IsValidTaskName("GoogleUpdateTaskMachineUA"));
    }

    [Fact]
    public async Task TaskSchedulerManager_SetTaskEnabledAsync_SafelyRejectsInjection()
    {
        var manager = new TaskSchedulerManager();
        const string injection = "MyTask\" /delete /f \"";

        bool result = await manager.SetTaskEnabledAsync(injection, enable: false);
        Assert.False(result);
    }

    // =========================================================================
    // 4. HOSTS FILE SAFETY
    // =========================================================================

    [Fact]
    public void NetworkScanner_CleanHostsLines_RemovesOnlyForeignRedirectsOfSensitiveSites()
    {
        var rawLines = new[]
        {
            "# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.",
            "127.0.0.1 localhost",
            "127.0.0.1 microsoft.com # blocked by the user",
            "0.0.0.0 windowsupdate.com",
            "127.0.0.1 kaspersky.com",
            "203.0.113.50 virustotal.com # phishing redirect",
            "203.0.113.50 my.example.com sberbank.ru # mixed line",
            "192.168.1.100 myrouter.local"
        };

        var cleaned = NetworkScanner.CleanHostsLines(rawLines, out int removedCount);

        Assert.Equal(2, removedCount);
        Assert.Equal(
        [
            rawLines[0], rawLines[1], rawLines[2], rawLines[3], rawLines[4],
            "203.0.113.50 my.example.com # mixed line",
            rawLines[7],
        ], cleaned);
    }

    [Fact]
    public void NetworkScanner_CleanHostsLines_AddsNothingOfItsOwn()
    {
        var rawLines = new[] { "# hosts without localhost", "192.168.1.20 nas.local" };

        var cleaned = NetworkScanner.CleanHostsLines(rawLines, out int removedCount);

        Assert.Equal(0, removedCount);
        Assert.Equal(rawLines, cleaned);
    }
}

using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.RegistryCleaner.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

[Collection("Operations")]
public sealed class RegistryCleanerTests : IDisposable
{
    public void Dispose() => TestRegistry.RemoveEmptyRoot();

    [Fact]
    public void ExtractExecutablePath_ParsesCorrectly()
    {
        // Quoted with spaces and args
        string cmd1 = "\"C:\\Program Files\\Test App\\app.exe\" --start-minimized";
        Assert.Equal(@"C:\Program Files\Test App\app.exe", RegistryScanner.ExtractExecutablePath(cmd1));

        // Unquoted with .exe and args
        string cmd2 = @"C:\Windows\System32\notepad.exe C:\test.txt";
        Assert.Equal(@"C:\Windows\System32\notepad.exe", RegistryScanner.ExtractExecutablePath(cmd2));

        // Simple token
        string cmd3 = "calc.exe";
        Assert.Equal("calc.exe", RegistryScanner.ExtractExecutablePath(cmd3));
    }

    [Fact]
    public async Task RegistryScanner_ScansWithoutCrashing()
    {
        var scanner = new RegistryScanner();
        var progress = new Progress<string>();

        var issues = await scanner.ScanAllAsync(progress, CancellationToken.None);

        Assert.NotNull(issues);
        // Each issue must have a non-empty category and key path
        foreach (var issue in issues)
        {
            Assert.False(string.IsNullOrWhiteSpace(issue.CategoryName));
            Assert.False(string.IsNullOrWhiteSpace(issue.KeyPath));
            Assert.NotNull(issue.DisplayTarget);
            FileLogger.Default.Info($"[TestScan] Cat={issue.Category} Hive={issue.Hive} View={issue.View} Type={issue.TargetType} Key={issue.KeyPath} Val={issue.ValueName} Target={issue.DisplayTarget}");
        }
    }

    [Fact]
    public async Task RegistryBackupService_CreatesValidRegBackup()
    {
        string testBackupDir = Path.Combine(Path.GetTempPath(), $"vibeambulance_backup_test_{Guid.NewGuid():N}");
        try
        {
            var service = new RegistryBackupService(testBackupDir);

            // Create a test issue
            var issue = new RegistryIssue(
                Guid.NewGuid(),
                RegistryIssueCategory.InvalidAppPath,
                "Тестовая категория",
                RegistryHive.CurrentUser,
                RegistryView.Default,
                @"Software\VibeAmbulanceTests\VibeAmbulanceTestNonExistent",
                "TestVal",
                RegistryTargetType.Value,
                "Детали проблемы",
                "Тестовое значение");

            string? backupPath = (await service.CreateBackupAsync(new[] { issue })).FilePath;

            Assert.NotNull(backupPath);
            string content = await File.ReadAllTextAsync(backupPath);
            Assert.Contains("Windows Registry Editor Version 5.00", content);
            Assert.Contains("VibeAmbulanceTestNonExistent", content);

            var backups = service.GetBackups();
            Assert.NotEmpty(backups);
            Assert.Equal(backupPath, backups[0].FilePath);
        }
        finally
        {
            if (Directory.Exists(testBackupDir))
            {
                Directory.Delete(testBackupDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task RegistryFixer_SafelyDeletesValueAndCreatesBackup()
    {
        const string testSubKey = @"Software\VibeAmbulanceTests\Value";
        const string testValName = "UnitTestValueToDelete";
        const string testValContent = "DeleteMe";

        // Create a real test key and value in HKCU
        using (var key = Registry.CurrentUser.CreateSubKey(testSubKey, writable: true))
        {
            key.SetValue(testValName, testValContent);
        }

        string testBackupDir = Path.Combine(Path.GetTempPath(), $"vibeambulance_fix_test_{Guid.NewGuid():N}");
        try
        {
            var backupService = new RegistryBackupService(testBackupDir);
            var fixer = new RegistryFixer(backupService);

            var issue = new RegistryIssue(
                Guid.NewGuid(),
                RegistryIssueCategory.MissingSharedDll,
                "Отсутствующие DLL",
                RegistryHive.CurrentUser,
                RegistryView.Default,
                testSubKey,
                testValName,
                RegistryTargetType.Value,
                "Тестовое удаление значения",
                testValContent);

            var result = await fixer.FixIssuesAsync(new[] { issue });

            Assert.Equal(1, result.FixedCount);
            Assert.Equal(0, result.FailedCount);
            Assert.NotNull(result.BackupPath);
            Assert.True(File.Exists(result.BackupPath));

            // Verify value was deleted from registry
            using (var key = Registry.CurrentUser.OpenSubKey(testSubKey, writable: false))
            {
                Assert.NotNull(key);
                Assert.Null(key.GetValue(testValName));
            }
        }
        finally
        {
            // Clean up test subkey
            try { Registry.CurrentUser.DeleteSubKeyTree(testSubKey, throwOnMissingSubKey: false); } catch { }
            if (Directory.Exists(testBackupDir))
            {
                try { Directory.Delete(testBackupDir, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public async Task RegistryFixer_SafelyDeletesDefaultValueAndKeyTree()
    {
        const string testParentKey = @"Software\VibeAmbulanceTests\Parent\Tree";
        const string testChildKey = @"Software\VibeAmbulanceTests\Parent\Tree\SubKey";

        // Create key with default (unnamed) value and a subkey
        using (var parent = Registry.CurrentUser.CreateSubKey(testParentKey, writable: true))
        {
            parent.SetValue("", "DefaultValueContent");
        }
        using (var child = Registry.CurrentUser.CreateSubKey(testChildKey, writable: true))
        {
            child.SetValue("SomeParam", 123);
        }

        string testBackupDir = Path.Combine(Path.GetTempPath(), $"vibeambulance_fix_tree_{Guid.NewGuid():N}");
        try
        {
            var backupService = new RegistryBackupService(testBackupDir);
            var fixer = new RegistryFixer(backupService);

            // 1. Delete default value
            var valIssue = new RegistryIssue(
                Guid.NewGuid(),
                RegistryIssueCategory.InvalidAppPath,
                "Битые пути",
                RegistryHive.CurrentUser,
                RegistryView.Default,
                testParentKey,
                "",
                RegistryTargetType.Value,
                "Тест удаления значения по умолчанию",
                "DefaultValueContent");

            var valResult = await fixer.FixIssuesAsync(new[] { valIssue });
            Assert.Equal(1, valResult.FixedCount);

            using (var key = Registry.CurrentUser.OpenSubKey(testParentKey))
            {
                Assert.NotNull(key);
                Assert.Null(key.GetValue(""));
            }

            // 2. Delete entire key tree
            var keyIssue = new RegistryIssue(
                Guid.NewGuid(),
                RegistryIssueCategory.ObsoleteFileAssociation,
                "Недействительные расширения",
                RegistryHive.CurrentUser,
                RegistryView.Default,
                testParentKey,
                string.Empty,
                RegistryTargetType.Key,
                "Тест удаления ветки",
                string.Empty);

            var keyResult = await fixer.FixIssuesAsync(new[] { keyIssue });
            Assert.Equal(1, keyResult.FixedCount);

            using (var key = Registry.CurrentUser.OpenSubKey(testParentKey))
            {
                Assert.Null(key);
            }
        }
        finally
        {
            try { Registry.CurrentUser.DeleteSubKeyTree(@"Software\VibeAmbulanceTests\Parent", throwOnMissingSubKey: false); } catch { }
            if (Directory.Exists(testBackupDir))
            {
                try { Directory.Delete(testBackupDir, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public void RegistryPermissionsHelper_ForceDeleteKeyTree_HandlesMissingKeyGracefully()
    {
        bool result = RegistryPermissionsHelper.ForceDeleteKeyTree(
            RegistryHive.CurrentUser,
            RegistryView.Default,
            @"Software\VibeAmbulanceTests\Missing_" + Guid.NewGuid().ToString("N"));

        Assert.False(result);
    }

    [Fact]
    public void RegistryPermissionsHelper_ForceDeleteKeyTree_DeletesKeyWithDenyDeleteAce()
    {
        string baseSubKey = @"Software\VibeAmbulanceTests\Deny_" + Guid.NewGuid().ToString("N");

        try
        {
            using (var parent = Registry.CurrentUser.CreateSubKey(baseSubKey))
            using (var child = parent.CreateSubKey("OpenWithProgids"))
            {
                // Add an explicit Deny Delete ACE for current user
                var sec = child.GetAccessControl();
                var userSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
                sec.AddAccessRule(new System.Security.AccessControl.RegistryAccessRule(
                    userSid,
                    System.Security.AccessControl.RegistryRights.Delete,
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit,
                    System.Security.AccessControl.PropagationFlags.None,
                    System.Security.AccessControl.AccessControlType.Deny));
                child.SetAccessControl(sec);
            }

            // Verify standard .NET delete fails on this key tree due to Deny Delete
            Assert.ThrowsAny<Exception>(() =>
            {
                using var p = Registry.CurrentUser.OpenSubKey(baseSubKey, writable: true);
                p?.DeleteSubKeyTree("OpenWithProgids");
            });

            // Now test our ForceDeleteKeyTree
            bool deleted = RegistryPermissionsHelper.ForceDeleteKeyTree(
                RegistryHive.CurrentUser,
                RegistryView.Default,
                baseSubKey);

            Assert.True(deleted);

            using var check = Registry.CurrentUser.OpenSubKey(baseSubKey);
            Assert.Null(check);
        }
        finally
        {
            try { RegistryPermissionsHelper.ForceDeleteKeyTree(RegistryHive.CurrentUser, RegistryView.Default, baseSubKey); } catch { }
        }
    }
}

using System.Security.AccessControl;
using System.Security.Principal;
using System.Windows.Threading;
using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.RegistryCleaner;
using VibeAmbulance.Features.RegistryCleaner.Engine;

namespace VibeAmbulance.Tests;

/// <summary>Everything here happens below one key of HKCU\Software\VibeAmbulanceTests and in one temporary folder.</summary>
[Collection("Operations")]
public sealed class RegistrySafetyTests : IDisposable
{
    private readonly string _root = @"Software\VibeAmbulanceTests\Safety_" + Guid.NewGuid().ToString("N");
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "wcp-reg-" + Guid.NewGuid().ToString("N"));
    private readonly RegistryKey _key;

    public RegistrySafetyTests() => _key = Registry.CurrentUser.CreateSubKey(_root);

    public void Dispose()
    {
        Confirm.AnswerInTests(null);
        _key.Dispose();
        Registry.CurrentUser.DeleteSubKeyTree(_root, throwOnMissingSubKey: false);
        TestRegistry.RemoveEmptyRoot();
        if (Directory.Exists(_folder)) Directory.Delete(_folder, recursive: true);
    }

    private RegistryIssue Issue(string subKey, string? valueName, RegistryTargetType type) => new(
        Guid.NewGuid(), RegistryIssueCategory.InvalidAppPath, "Тест", RegistryHive.CurrentUser, RegistryView.Default,
        subKey.Length == 0 ? _root : $@"{_root}\{subKey}", valueName, type, "Тест", "");

    private static string Sddl(RegistryKey key) =>
        key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Access);

    [Fact]
    public async Task DeletedTree_ComesBackFromBackup_WithEveryTypeAndSubkey()
    {
        using (var tree = _key.CreateSubKey(@"Tree\Дочерний ключ"))
        {
            tree.SetValue("", "по умолчанию");
            tree.SetValue("text", "C:\\Папка\\\"app\".exe");
            tree.SetValue("lines", "первая\r\nвторая");
            tree.SetValue("expand", @"%SystemRoot%\x.dll", RegistryValueKind.ExpandString);
            tree.SetValue("multi", new[] { "a", "б" }, RegistryValueKind.MultiString);
            tree.SetValue("dword", unchecked((int)0xFFFFFFFE), RegistryValueKind.DWord);
            tree.SetValue("qword", long.MinValue + 5, RegistryValueKind.QWord);
            tree.SetValue("binary", Enumerable.Range(0, 100).Select(i => (byte)i).ToArray(), RegistryValueKind.Binary);
            tree.SetValue("empty", Array.Empty<byte>(), RegistryValueKind.Binary);
            tree.SetValue("none", new byte[] { 1, 2 }, RegistryValueKind.None);
        }
        var before = Snapshot();
        var backups = new RegistryBackupService(_folder);

        var result = await new RegistryFixer(backups).FixIssuesAsync([Issue("Tree", null, RegistryTargetType.Key)]);

        Assert.Equal((1, 0), (result.FixedCount, result.FailedCount));
        Assert.DoesNotContain("Tree", _key.GetSubKeyNames());
        await backups.RestoreBackupAsync(result.BackupPath!);
        Assert.Equal(before, Snapshot());

        List<string> Snapshot()
        {
            using var tree = _key.OpenSubKey(@"Tree\Дочерний ключ")!;
            return tree.GetValueNames().Order().Select(name =>
            {
                object value = tree.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)!;
                string text = value switch { byte[] b => Convert.ToHexString(b), string[] a => string.Join("|", a), _ => value.ToString()! };
                return $"{name}:{tree.GetValueKind(name)}:{text}";
            }).ToList();
        }
    }

    [Fact]
    public async Task Backup_OfAbsentValue_RemovesItAgainOnRestore()
    {
        var backups = new RegistryBackupService(_folder);
        var backup = await backups.CreateBackupAsync([Issue("", "Policy", RegistryTargetType.Value)]);
        _key.SetValue("Policy", 1);

        await backups.RestoreBackupAsync(backup.FilePath!);

        Assert.Null(_key.GetValue("Policy"));
    }

    [Fact]
    public async Task Backup_Of32BitMachineKey_NamesItsRealPlace()
    {
        var issue = new RegistryIssue(Guid.NewGuid(), RegistryIssueCategory.DeadUninstallEntry, "Тест", RegistryHive.LocalMachine, RegistryView.Registry32,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WcpMissing", "x", RegistryTargetType.Value, "", "");

        var backup = await new RegistryBackupService(_folder).CreateBackupAsync([issue]);

        Assert.Contains(@"[HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\WcpMissing]", File.ReadAllText(backup.FilePath!));
    }

    [Fact]
    public async Task EntryThatCannotBeSaved_IsNotDeleted_AndTheOthersAre()
    {
        _key.SetValue("bad\nname", "stays");
        _key.SetValue("good", "goes");

        var result = await new RegistryFixer(new RegistryBackupService(_folder)).FixIssuesAsync(
            [Issue("", "bad\nname", RegistryTargetType.Value), Issue("", "good", RegistryTargetType.Value)]);

        Assert.Equal((1, 1), (result.FixedCount, result.FailedCount));
        Assert.Equal("stays", _key.GetValue("bad\nname"));
        Assert.Null(_key.GetValue("good"));
        Assert.Contains("резервную копию", Assert.Single(result.Errors));
    }

    [Fact]
    public async Task WhenBackupFolderIsNotWritable_NothingIsDeleted()
    {
        _key.SetValue("value", "stays");
        File.WriteAllText(_folder, "a file in place of the folder");
        try
        {
            var result = await new RegistryFixer(new RegistryBackupService(_folder)).FixIssuesAsync([Issue("", "value", RegistryTargetType.Value)]);

            Assert.Equal(0, result.FixedCount);
            Assert.NotEmpty(result.Errors);
            Assert.Equal("stays", _key.GetValue("value"));
        }
        finally { File.Delete(_folder); }
    }

    [Fact]
    public void ForceDeleteValue_OnDeniedKey_DeletesValueAndRestoresPermissions()
    {
        using var denied = _key.CreateSubKey("Denied");
        denied.SetValue("value", "x");
        Deny(denied, RegistryRights.SetValue);
        string before = Sddl(denied);

        Assert.True(RegistryPermissionsHelper.ForceDeleteValue(RegistryHive.CurrentUser, RegistryView.Default, $@"{_root}\Denied", "value"));

        using var after = _key.OpenSubKey("Denied")!;
        Assert.Null(after.GetValue("value"));
        Assert.Equal(before, Sddl(after));
    }

    [Fact]
    public void ForceDeleteKeyTree_WithDeniedChild_DeletesIt_AndLeavesTheParentAlone()
    {
        string before = Sddl(_key);
        using (var child = _key.CreateSubKey(@"Tree\Child")) Deny(child, RegistryRights.Delete);

        Assert.True(RegistryPermissionsHelper.ForceDeleteKeyTree(RegistryHive.CurrentUser, RegistryView.Default, $@"{_root}\Tree"));

        Assert.Empty(_key.GetSubKeyNames());
        Assert.Equal(before, Sddl(_key));
    }

    private static void Deny(RegistryKey key, RegistryRights rights)
    {
        var security = key.GetAccessControl();
        security.AddAccessRule(new RegistryAccessRule(WindowsIdentity.GetCurrent().User!, rights, AccessControlType.Deny));
        key.SetAccessControl(security);
    }

    [Theory]
    [InlineData(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")]
    [InlineData(@"software\wow6432node\microsoft\windows\currentversion\SideBySide\Winners")]
    [InlineData(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")]
    [InlineData(@"SYSTEM\CurrentControlSet\Services\wuauserv")]
    public void ServicingKeys_AreRefused(string path) => Assert.True(RegistryPermissionsHelper.IsServicingKey(RegistryHive.LocalMachine, path));

    [Theory]
    [InlineData(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU")]
    [InlineData(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App")]
    public void OrdinaryKeys_AreNotServicingKeys(string path) => Assert.False(RegistryPermissionsHelper.IsServicingKey(RegistryHive.LocalMachine, path));

    [Theory]
    [InlineData(@"\\server\share\app.exe")]
    [InlineData(@"%WcpUnknownVariable%\app.exe")]
    [InlineData(@"app.exe")]
    [InlineData(@"C:\Program Files\WindowsApps\Missing_1.0\app.exe")]
    [InlineData(@"C:\Windows\System32\kernel32.dll")]
    [InlineData(@"C:\Windows\Sysnative\kernel32.dll")]
    [InlineData(@"C:\Windows\System32\notepad")]
    [InlineData("")]
    public void PathsThatExistOrCannotBeJudged_AreNotMissing(string path) => Assert.False(RegistryScanner.IsCertainlyMissing(path));

    [Fact]
    public void MissingFile_OnFixedDrive_IsMissing_ButNotOnAbsentDrive()
    {
        Assert.True(RegistryScanner.IsCertainlyMissing(@"C:\WcpMissingFolder\app.exe"));

        char? absent = Enumerable.Range('D', 'Z' - 'D' + 1).Select(c => (char?)c).FirstOrDefault(c => !Directory.Exists($@"{c}:\") && new DriveInfo($"{c}").DriveType == DriveType.NoRootDirectory);
        if (absent != null) Assert.False(RegistryScanner.IsCertainlyMissing($@"{absent}:\app.exe"));
    }

    [Theory]
    [InlineData(@"""C:\WcpMissing\app.exe"" /arg", @"C:\WcpMissing\app.exe")]
    [InlineData(@"C:\WcpMissing Folder\app.exe /arg", @"C:\WcpMissing Folder\app.exe")]
    [InlineData(@"C:\WcpMissing.exe.files\app.exe", @"C:\WcpMissing.exe.files\app.exe")]
    [InlineData(@"C:\WcpMissing Folder\run.bat /arg", null)]
    [InlineData(@"rundll32.exe C:\WcpMissing\x.dll,Run", null)]
    [InlineData(null, null)]
    public void FindMissingProgram_ReportsOnlyWhatIsCertain(string? command, string? expected) =>
        Assert.Equal(expected, RegistryScanner.FindMissingProgram(command));

    [Fact]
    public void FileType_IsReportedOnlyWhenEveryCommandIsGone()
    {
        SetCommand("open", @"""C:\WcpMissing\app.exe"" ""%1""");
        Assert.Equal(@"C:\WcpMissing\app.exe", RegistryScanner.FindMissingHandler(_key));

        SetCommand("print", @"C:\Windows\System32\notepad.exe /p ""%1""");
        Assert.Null(RegistryScanner.FindMissingHandler(_key));

        _key.DeleteSubKeyTree(@"shell\print");
        using (var command = _key.CreateSubKey(@"shell\open\command")) command.SetValue("DelegateExecute", "{0}");
        Assert.Null(RegistryScanner.FindMissingHandler(_key));

        void SetCommand(string verb, string value)
        {
            using var key = _key.CreateSubKey($@"shell\{verb}\command");
            key.SetValue("", value);
        }
    }

    [Fact]
    public async Task Scan_NeverProposesToDeleteAnExtensionKey()
    {
        var issues = await new RegistryScanner().ScanAllAsync();

        Assert.DoesNotContain(issues, i => i.TargetType == RegistryTargetType.Key && i.KeyPath.Contains(@"Classes\.", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(issues, i => i.TargetType == RegistryTargetType.Key && RegistryFixer.IsProtectedRegistryKey(i.Hive, i.KeyPath));
        Assert.Equal(issues.Count, issues.DistinctBy(i => (i.Hive, i.View, i.KeyPath.ToUpperInvariant(), i.ValueName)).Count());
    }

    [Fact]
    public Task ViewModel_DeletesOnlyConfirmedVisibleSelection() => UiThread.RunAsync(async () =>
    {
        _key.SetValue("shown", "1");
        _key.SetValue("hidden", "1");
        var backups = new RegistryBackupService(_folder);
        var vm = new RegistryViewModel(fixer: new RegistryFixer(backups), backupService: backups);
        foreach (string name in new[] { "shown", "hidden" }) vm.Issues.Add(new RegistryIssueItemViewModel(Issue("", name, RegistryTargetType.Value)));
        Assert.Equal(0, vm.SelectedCount);

        vm.SelectAll();
        vm.SearchFilter = "shown";
        ConfirmRequest? asked = null;
        Confirm.AnswerInTests(r => { asked = r; return false; });
        await vm.FixSelectedAsync();
        Assert.NotNull(asked);
        Assert.Contains("shown", Assert.Single(asked.Details!));
        Assert.Contains("скрыто фильтром", asked.Message);
        Assert.Equal("1", _key.GetValue("shown"));

        Confirm.AnswerInTests(_ => true);
        await vm.FixSelectedAsync();
        Assert.Null(_key.GetValue("shown"));
        Assert.Equal("1", _key.GetValue("hidden"));
        Assert.Equal("", vm.FixErrors);
        Assert.False(vm.IsBusy);

        Confirm.AnswerInTests(_ => false);
        await vm.RestoreBackupAsync();
        Assert.Null(_key.GetValue("shown"));
        Confirm.AnswerInTests(_ => true);
        await vm.RestoreBackupAsync();
        Assert.Equal("", vm.FixErrors);
        Assert.StartsWith("Реестр восстановлен", vm.StatusMessage);
        Assert.Equal("1", _key.GetValue("shown"));
    });
}

/// <summary>The key all registry tests work below. Classes that use it belong to the "Operations" collection, so they never run at the same time.</summary>
internal static class TestRegistry
{
    public static void RemoveEmptyRoot()
    {
        using var root = Registry.CurrentUser.OpenSubKey(@"Software\VibeAmbulanceTests");
        if (root?.SubKeyCount == 0) Registry.CurrentUser.DeleteSubKey(@"Software\VibeAmbulanceTests", throwOnMissingSubKey: false);
    }
}

/// <summary>Lists bound to a view may change only on the thread that created them, as in the real window.</summary>
internal static class UiThread
{
    public static Task RunAsync(Func<Task> test)
    {
        var done = new TaskCompletionSource();
        var thread = new Thread(() =>
        {
            var dispatcher = Dispatcher.CurrentDispatcher;
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));
            dispatcher.InvokeAsync(async () =>
            {
                try
                {
                    await test();
                    done.SetResult();
                }
                catch (Exception ex) { done.SetException(ex); }
                finally { dispatcher.BeginInvokeShutdown(DispatcherPriority.Background); }
            });
            Dispatcher.Run();
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return done.Task;
    }
}

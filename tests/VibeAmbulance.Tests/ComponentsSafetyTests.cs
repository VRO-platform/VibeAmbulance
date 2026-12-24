using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Components;
using VibeAmbulance.Features.Components.Engine;

namespace VibeAmbulance.Tests;

/// <summary>Nothing here changes Windows: decisions, parsers and refusals only, files only in an own temporary folder.</summary>
[Collection("Operations")]
public sealed class ComponentsSafetyTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("wcp-components-").FullName;

    public void Dispose()
    {
        Confirm.AnswerInTests(null);
        Directory.Delete(_folder, recursive: true);
    }

    private static ProcessResult Exit(int code, string output = "") => new(code, output, "", false, TimeSpan.Zero);

    // ---------------------------------------------------------------- DISM

    [Theory]
    [InlineData("Enabled", FeatureState.Enabled)]
    [InlineData("Installed", FeatureState.Enabled)]
    [InlineData("Disabled", FeatureState.Disabled)]
    [InlineData("DisabledWithPayloadRemoved", FeatureState.Disabled)]
    [InlineData("NotPresent", FeatureState.Disabled)]
    [InlineData("EnablePending", FeatureState.EnablePending)]
    [InlineData("InstallPending", FeatureState.EnablePending)]
    [InlineData("DisablePending", FeatureState.DisablePending)]
    [InlineData("UninstallPending", FeatureState.DisablePending)]
    [InlineData("PartiallyInstalled", FeatureState.Unknown)]
    [InlineData(null, FeatureState.Unknown)]
    public void DismState_IsReadExactly(string? text, FeatureState expected) => Assert.Equal(expected, ComponentsManager.ParseState(text));

    private static async Task<ComponentsManager.DismStates> RunStatesScript(string capabilities)
    {
        // Functions with the names of the real commands take their place, so DISM itself is not started.
        string fakes = "function Get-WindowsOptionalFeature([switch]$Online) { @(@('SMB1Protocol','Disabled'),@('TelnetClient','DisablePending'),@('MicrosoftWindowsPowerShellV2','Enabled')) | ForEach-Object { [pscustomobject]@{ FeatureName=$_[0]; State=$_[1] } } }\n" +
            $"function Get-WindowsCapability([switch]$Online, [switch]$LimitAccess) {{ {capabilities} }}\n";
        var run = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", fakes + ComponentsManager.ListStatesScript],
            new ProcessRunOptions { Encoding = OutputEncodingMode.Utf8 });
        return ComponentsManager.DismStates.Parse(run.StdOut);
    }

    [Fact]
    public async Task DismStates_MissingFeatureIsNotCalledDisabled()
    {
        var states = await RunStatesScript("[pscustomobject]@{ Name='OpenSSH.Client~~~~0.0.1.0'; State='Installed' }");

        Assert.Null(states.Error);
        Assert.Equal(FeatureState.Disabled, states.Resolve("SMB1Protocol"));
        Assert.Equal(FeatureState.DisablePending, states.Resolve("TelnetClient"));
        Assert.Equal(FeatureState.Enabled, states.Resolve("MicrosoftWindowsPowerShellV2"));
        Assert.Equal(FeatureState.NotAvailable, states.Resolve("HypervisorPlatform"));
        Assert.Equal(FeatureState.Enabled, states.Resolve("OpenSSH.Client~~~~0.0.1.0"));
        Assert.Equal(FeatureState.NotAvailable, states.Resolve("OpenSSH.Server~~~~0.0.1.0"));
    }

    [Fact]
    public async Task DismStates_FailureIsUnknownNotDisabled()
    {
        var states = await RunStatesScript("throw [Runtime.InteropServices.COMException]::new('отказ', 0x800702E4)");
        Assert.Contains("права администратора", states.Error);
        Assert.Equal(FeatureState.Unknown, states.Resolve("WcpNoSuchFeature~~~~"));
        Assert.Equal(FeatureState.Disabled, states.Resolve("SMB1Protocol")); // the other list was read

        var nothing = ComponentsManager.DismStates.Parse("");
        Assert.NotNull(nothing.Error);
        Assert.Equal(FeatureState.Unknown, nothing.Resolve("SMB1Protocol"));
    }

    [Fact]
    public void DismCommands_MatchTheKindOfComponent()
    {
        Assert.Equal(["/English", "/online", "/enable-feature", "/featurename:NetFx3", "/all", "/norestart"], ComponentsManager.BuildChangeArguments("NetFx3", enable: true));
        Assert.Equal(["/English", "/online", "/disable-feature", "/featurename:SMB1Protocol", "/norestart"], ComponentsManager.BuildChangeArguments("SMB1Protocol", enable: false));
        Assert.Contains("/add-capability", ComponentsManager.BuildChangeArguments("OpenSSH.Client~~~~0.0.1.0", enable: true));
        Assert.Contains("/remove-capability", ComponentsManager.BuildChangeArguments("OpenSSH.Client~~~~0.0.1.0", enable: false));
        Assert.False(ComponentsManager.IsValidFeatureName("NetFx3\n"));
    }

    [Fact]
    public void FeatureChange_IsCheckedAndRestartIsMentioned()
    {
        var pending = ComponentsManager.DescribeChange("SMB 1.0", enable: false, rebootRequired: true, FeatureState.DisablePending);
        Assert.True(pending.Success);
        Assert.True(pending.NeedsRestart);
        Assert.Contains("перезагрузите", pending.Message);

        Assert.DoesNotContain("перезагрузите", ComponentsManager.DescribeChange("SMB 1.0", false, false, FeatureState.Disabled).Message);
        Assert.False(ComponentsManager.DescribeChange("SMB 1.0", enable: false, rebootRequired: false, FeatureState.Enabled).Success);
        Assert.False(ComponentsManager.DescribeChange("SMB 1.0", enable: false, rebootRequired: false, FeatureState.Unknown).Success);
    }

    [Theory]
    [InlineData(740, "права администратора")]
    [InlineData(unchecked((int)0x800F081F), "скачать файлы")]
    [InlineData(5, "0x00000005")]
    public void DismError_IsExplained(int code, string expected) => Assert.Contains(expected, ComponentsManager.DescribeDismError(code));

    // ---------------------------------------------------------------- built-in apps

    private static string Package(string family, bool nonRemovable = false)
        => JsonSerializer.Serialize(new { PackageFamilyName = family, PackageFullName = family.Replace("_", "_1.0_x64__"), NonRemovable = nonRemovable });

    [Fact]
    public void InstalledApps_AreMatchedByExactFamilyName()
    {
        string json = $"[{string.Join(",",
            Package("Microsoft.ZuneVideo_8wekyb3d8bbwe"),
            Package("Microsoft.ZuneMusic_otherpublisher"),                   // the same name signed by somebody else
            Package("Contoso.Microsoft.BingNews_8wekyb3d8bbwe"),             // only contains a known name
            Package("Microsoft.XboxGameCallableUI_cw5n1h2txyewy"),
            Package("Microsoft.XboxGamingOverlay_8wekyb3d8bbwe", nonRemovable: true))}]";

        var app = Assert.Single(ComponentsManager.ParseInstalledApps(json)!);
        Assert.Equal("Microsoft.ZuneVideo", app.PackageName);
        Assert.Equal("Microsoft.ZuneVideo_1.0_x64__8wekyb3d8bbwe", app.PackageFullName);
        Assert.True(app.IsInstalled);

        Assert.Empty(ComponentsManager.ParseInstalledApps("[]")!);
        Assert.Null(ComponentsManager.ParseInstalledApps(""));
        Assert.Null(ComponentsManager.ParseInstalledApps("{}"));
    }

    [Theory]
    [InlineData("Microsoft.WindowsStore")]
    [InlineData("Microsoft.Windows.ShellExperienceHost")]
    [InlineData("Microsoft.Windows.SecHealthUI")]
    [InlineData("Microsoft.DesktopAppInstaller")]
    [InlineData("Microsoft")]
    public async Task PackageOutsideTheCatalog_IsNeverRemoved(string name)
    {
        var result = await new ComponentsManager().RemoveAppxPackageAsync(name);
        Assert.False(result.Success);
        Assert.Contains("нельзя удалить", result.Message);
    }

    /// <summary>The functions below take the place of the real commands, so the script works on invented packages.</summary>
    private const string FakePackages = """
        $script:done = @()
        $script:packages = @('Microsoft.ZuneVideo_1_x64__8wekyb3d8bbwe','Microsoft.ZuneVideo_1_x64__stranger') | ForEach-Object {
            [pscustomobject]@{ Name='Microsoft.ZuneVideo'; PackageFullName=$_; PackageFamilyName=($_ -replace '_1_x64_',''); PackageUserInformation=@() } }
        function Get-AppxPackage([switch]$AllUsers, $Name) { $script:packages | Where-Object { $_.Name -eq $Name } }
        function Remove-AppxPackage($Package, [switch]$AllUsers) { if ($refuse) { throw 'занято' }; $script:done += $Package; $script:packages = @($script:packages | Where-Object { $_.PackageFullName -ne $Package }) }
        function Get-AppxProvisionedPackage([switch]$Online) { 'Microsoft.ZuneVideo','Microsoft.WindowsStore' | ForEach-Object { [pscustomobject]@{ DisplayName=$_; PackageName="new-$_" } } }
        function Remove-AppxProvisionedPackage([switch]$Online, $PackageName) { $script:done += $PackageName }

        """;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RemoveScript_RemovesOnlyTheChosenAppAndReportsWhatIsLeft(bool refuse)
    {
        string script = $"$refuse = ${refuse}\n{FakePackages}{ComponentsManager.BuildRemoveScript(new BloatwareAppItem { PackageName = "Microsoft.ZuneVideo" })}\n$script:done -join ','";
        var run = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script],
            new ProcessRunOptions { Encoding = OutputEncodingMode.Utf8 });

        string[] lines = run.StdOut.Trim().Split('\n', StringSplitOptions.TrimEntries);
        Assert.True(lines.Length == 2, run.StdOut + run.StdErr);
        var outcome = ComponentsManager.DescribeRemoval("Кино и ТВ", Exit(0, lines[0]));
        Assert.Equal(!refuse, outcome.Success);
        if (refuse) Assert.Contains("занято", outcome.Message);
        Assert.Equal(refuse ? "new-Microsoft.ZuneVideo" : "new-Microsoft.ZuneVideo,Microsoft.ZuneVideo_1_x64__8wekyb3d8bbwe", lines[1]);
    }

    [Fact]
    public void Removal_WithoutAnAnswerIsAFailure()
    {
        Assert.False(ComponentsManager.DescribeRemoval("Кино и ТВ", Exit(0)).Success);
        Assert.False(ComponentsManager.DescribeRemoval("Кино и ТВ", Exit(1, "{}")).Success);
        Assert.False(ComponentsManager.DescribeRemoval("Кино и ТВ", Exit(-1) with { TimedOut = true }).Success);
    }

    // ---------------------------------------------------------------- view model

    [Fact]
    public async Task BulkOperation_CountsHonestly()
    {
        var result = await ComponentsViewModel.RunEachAsync([1, 2, 3], "Удалено",
            i => Task.FromResult(new ComponentActionResult(i != 2, i == 2 ? "Второе: приложение осталось." : "удалено")), default);
        Assert.False(result.Success);
        Assert.StartsWith("Удалено 2 из 3.", result.Message);
        Assert.Contains("Второе: приложение осталось.", result.Message);
    }

    [Fact]
    public async Task BulkOperation_StopsBetweenItemsAndReportsFinishedOnes()
    {
        using var stop = new CancellationTokenSource();
        var result = await ComponentsViewModel.RunEachAsync([1, 2, 3], "Установлено", _ =>
        {
            stop.Cancel();
            return Task.FromResult(new ComponentActionResult(true, "") { NeedsRestart = true });
        }, stop.Token);
        Assert.False(result.Success);
        Assert.StartsWith("Установлено 1 из 3. Остальное остановлено", result.Message);
        Assert.Contains("Перезагрузите", result.Message);
    }

    [Fact]
    public async Task EveryChange_AsksFirstAndTheAnswerNoStopsIt()
    {
        var asked = new List<ConfirmRequest>();
        Confirm.AnswerInTests(request => { asked.Add(request); return false; });
        var vm = new ComponentsViewModel();
        var app = new BloatwareAppItem { DisplayName = "Кино и ТВ", PackageName = "VibeAmbulance.NoSuchApp", IsSelected = true };
        vm.AllBloatware.Add(app);

        await vm.EnableFeatureAsync(new OptionalFeatureItem { FeatureName = "WcpNoSuchFeature", DisplayName = "SMB 1.0", IsDangerous = true, CurrentState = FeatureState.Disabled });
        await vm.DisableFeatureAsync(new OptionalFeatureItem { FeatureName = "WcpNoSuchFeature", CurrentState = FeatureState.Enabled });
        await vm.RemoveBloatwareAsync(app);
        await vm.RemoveSelectedBloatwareAsync();
        await vm.InstallVcRuntimeAsync(new VcRuntimeItem("Visual C++ 2013", "x86", "-", "", false));
        await vm.InstallDownloadableComponentAsync(new DownloadableComponentItem { Id = "none", Name = "DirectX", CanInstall = true });

        Assert.Equal(6, asked.Count);
        Assert.Contains("ослабляет защиту", asked[0].Message);
        Assert.True(asked[0].IsDanger);
        Assert.Equal(["Кино и ТВ"], asked[3].Details);
        Assert.False(vm.ShowBanner);
        Assert.Contains(app, vm.AllBloatware);

        // Without a known state there is nothing to switch, so there is no question either.
        await vm.EnableFeatureAsync(new OptionalFeatureItem { FeatureName = "WcpNoSuchFeature" });
        Assert.Equal(6, asked.Count);
    }

    [Fact]
    public async Task Change_WaitsForAnotherOperation()
    {
        Confirm.AnswerInTests(_ => true);
        using var other = OperationTracker.TryBegin("очистка диска");
        Assert.NotNull(other);
        var vm = new ComponentsViewModel();
        var item = new OptionalFeatureItem { FeatureName = "WcpNoSuchFeature", DisplayName = "Проверка", CurrentState = FeatureState.Disabled };

        await vm.EnableFeatureAsync(item);

        Assert.Contains("очистка диска", vm.BannerMessage);
        Assert.False(vm.BannerIsSuccess);
        Assert.Equal(FeatureState.Disabled, item.CurrentState);
    }

    // ---------------------------------------------------------------- downloader

    [Fact]
    public async Task Installer_IsHeldWhileItRunsAndMustBeSignedByMicrosoft()
    {
        string unsigned = Path.Combine(_folder, "unsigned.exe");
        File.Copy(typeof(ComponentsSafetyTests).Assembly.Location, unsigned);
        Assert.Throws<InvalidDataException>(() => ComponentDownloaderService.OpenVerified(unsigned));
        File.Delete(unsigned); // the refused file is not left locked

        string signed = Path.Combine(_folder, "where.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), signed);
        using (ComponentDownloaderService.OpenVerified(signed))
        {
            Assert.Throws<IOException>(() => File.WriteAllText(signed, "replaced"));
            string other = Path.Combine(_folder, "other.exe");
            File.WriteAllText(other, "replacement");
            Assert.ThrowsAny<Exception>(() => File.Move(other, signed, overwrite: true));
            Assert.ThrowsAny<Exception>(() => File.Delete(signed));
            Assert.True((await ProcessRunner.RunAsync(signed, "/?")).Success);
        }
    }

    [Fact]
    public void DownloadFolder_IsOpenOnlyToAdministratorsAndWindows()
    {
        var security = ComponentDownloaderService.ProtectedFolder.BuildSecurity();
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();

        Assert.True(security.AreAccessRulesProtected);
        Assert.Equal("S-1-5-32-544", security.GetOwner(typeof(SecurityIdentifier))!.Value);
        Assert.Equal(["S-1-5-18", "S-1-5-32-544"],
            rules.Where(r => r.FileSystemRights == FileSystemRights.FullControl).Select(r => r.IdentityReference.Value).Order());
        // The owner keeps only the right to read the permissions, not to change them.
        var owner = Assert.Single(rules, r => r.FileSystemRights != FileSystemRights.FullControl);
        Assert.Equal("S-1-3-4", owner.IdentityReference.Value);
        Assert.Equal(FileSystemRights.ReadPermissions, owner.FileSystemRights & ~FileSystemRights.Synchronize);
    }

    [Theory]
    [InlineData(0, true, true, "установлено.")]
    [InlineData(3010, true, true, "Перезагрузите")]
    [InlineData(1638, true, true, "более новая версия")]
    [InlineData(0, false, false, "ничего не появилось")]
    [InlineData(1618, false, false, "другую программу")]
    [InlineData(1603, true, false, "1603")]
    public void InstallResult_DependsOnTheRealState(int code, bool isInstalled, bool success, string text)
    {
        var result = ComponentDownloaderService.DescribeInstall("DirectX", Exit(code), isInstalled);
        Assert.Equal(success, result.Success);
        Assert.Contains(text, result.Message);
    }

    private sealed class Percents : List<double>, IProgress<double>
    {
        public void Report(double value) => Add(value);
    }

    [Fact]
    public async Task Download_ReportsProgressAndFailsCleanly()
    {
        // A server on this computer that sends the whole file, or stops in the middle of it.
        using var server = new HttpListener();
        int port;
        using (var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0)) { probe.Start(); port = ((IPEndPoint)probe.LocalEndpoint).Port; }
        string root = $"http://localhost:{port}/";
        server.Prefixes.Add(root);
        server.Start();
        byte[] body = Encoding.ASCII.GetBytes(new string('x', 400_000));
        _ = Task.Run(async () =>
        {
            while (server.IsListening)
            {
                var context = await server.GetContextAsync();
                if (context.Request.Url!.AbsolutePath == "/missing") { context.Response.StatusCode = 404; context.Response.Close(); continue; }
                context.Response.ContentLength64 = body.Length;
                bool isWhole = context.Request.Url.AbsolutePath == "/whole";
                await context.Response.OutputStream.WriteAsync(isWhole ? body : body.AsMemory(0, 1000));
                await context.Response.OutputStream.FlushAsync();
                if (isWhole) context.Response.Close();
            }
        });

        using var client = new HttpClient();
        var progress = new Percents();
        string file = Path.Combine(_folder, "whole.bin");
        await ComponentDownloaderService.DownloadAsync(client, root + "whole", file, TimeSpan.FromSeconds(20), progress, default);
        Assert.Equal(body, File.ReadAllBytes(file));
        Assert.Contains(100, progress);
        Assert.Equal(progress.Where(p => !double.IsNaN(p)).Order(), progress.Where(p => !double.IsNaN(p)));
        Assert.True(double.IsNaN(progress[^1])); // the installer that follows has no percentage

        await Assert.ThrowsAsync<HttpRequestException>(() => ComponentDownloaderService.DownloadAsync(client, root + "missing", Path.Combine(_folder, "1"), TimeSpan.FromSeconds(20), null, default));
        await Assert.ThrowsAsync<TimeoutException>(() => ComponentDownloaderService.DownloadAsync(client, root + "half", Path.Combine(_folder, "2"), TimeSpan.FromMilliseconds(500), null, default));

        using var stop = new CancellationTokenSource(500);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ComponentDownloaderService.DownloadAsync(client, root + "half", Path.Combine(_folder, "3"), TimeSpan.FromMinutes(1), null, stop.Token));
    }
}

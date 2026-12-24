using System.IO;
using System.Text;
using VibeAmbulance.Core;
using VibeAmbulance.Features.AiAgents;
using VibeAmbulance.Features.AiAgents.Engine;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using VibeAmbulance.Features.SystemSecurity.Engine;
using VibeAmbulance.Features.SystemSecurity.Models;
using VibeAmbulance.Features.SystemTasks.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public sealed class AiAgentsTests : IDisposable
{
    // Built from parts, so that scanners of this repository do not take the samples for real keys
    private static readonly string AnthropicKey = "sk-" + "ant-api03-" + new string('A', 40);
    private static readonly string GitHubKey = "ghp" + "_" + new string('b', 36);

    private readonly string _root = Path.Combine(Path.GetTempPath(), "VibeAmbulanceAgents_" + Guid.NewGuid().ToString("N"));

    public AiAgentsTests() => Directory.CreateDirectory(_root);
    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Write(string relative, string text)
    {
        string path = Path.Combine(_root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return path;
    }

    private static Task<(bool Success, string Message)> Fix(SystemSecurityIssue issue) => new UnifiedRemediationEngine().RemediateAsync(issue);

    #region Agent rights

    [Fact]
    public async Task ClaudeBypassMode_IsFound_AndFixKeepsTheRestOfTheFile()
    {
        string path = Write(@".claude\settings.json", "{\r\n  \"model\": \"opus\",\r\n  \"permissions\": { \"defaultMode\": \"bypassPermissions\", \"allow\": [\"Bash(npm test)\"] }\r\n}\r\n");

        var issue = Assert.Single(AgentRightsCheck.Run(_root, _root));
        Assert.Equal(SecuritySeverity.Critical, issue.Severity);
        var (success, message) = await Fix(issue);

        Assert.True(success, message);
        Assert.Equal("{\r\n  \"model\": \"opus\",\r\n  \"permissions\": { \"defaultMode\": \"default\", \"allow\": [\"Bash(npm test)\"] }\r\n}\r\n", File.ReadAllText(path));
        Assert.Contains("bypassPermissions", File.ReadAllText(Assert.Single(Directory.GetFiles(Path.GetDirectoryName(path)!, "*.bak"))));
        Assert.Empty(AgentRightsCheck.Run(_root, _root));
    }

    [Theory]
    [InlineData("{\"permissions\":{\"allow\":[\"Bash\"]}}", true)]
    [InlineData("{\"permissions\":{\"allow\":[\"Bash(*)\"]}}", true)]
    [InlineData("{\"permissions\":{\"allow\":[\"Bash(npm run test:*)\",\"Read\"]}}", false)]
    [InlineData("{\"permissions\":{\"deny\":[\"Bash\"]}}", false)]
    [InlineData("not json", false)]
    [InlineData("[]", false)]
    public void ClaudeShellPermission_OnlyUnlimitedIsReported(string json, bool expected) =>
        Assert.Equal(expected, AgentRightsCheck.AllowsEveryShellCommand(json));

    [Theory]
    [InlineData("sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n", SecuritySeverity.Critical)]
    [InlineData("sandbox_mode = \"danger-full-access\"\n", SecuritySeverity.Warning)]
    [InlineData("sandbox_mode = \"workspace-write\"\napproval_policy = \"never\"\n", null)]
    [InlineData("# sandbox_mode = \"danger-full-access\"\n", null)]
    public async Task CodexSandbox_IsChecked(string config, SecuritySeverity? expected)
    {
        string path = Write(@".codex\config.toml", config);
        var issues = AgentRightsCheck.Run(_root, _root);
        Assert.Equal(expected, issues.SingleOrDefault()?.Severity);
        if (expected is null) return;

        Assert.True((await Fix(issues[0])).Success);
        Assert.Equal(config.Replace("danger-full-access", "workspace-write"), File.ReadAllText(path));
    }

    [Theory]
    [InlineData("{\n  // comment\n  \"chat.tools.autoApprove\": true,\n}", 1)]
    [InlineData("{ \"chat.tools.global.autoApprove\": true }", 1)]
    [InlineData("{\n  // \"chat.tools.autoApprove\": true\n}", 0)]
    [InlineData("{ \"chat.tools.autoApprove\": false }", 0)]
    public void VsCodeAutoApprove_IsChecked(string settings, int expected)
    {
        Write(@"Code\User\settings.json", settings);
        Assert.Equal(expected, AgentRightsCheck.Run(_root, _root).Count);
    }

    #endregion

    #region Secrets

    [Fact]
    public void Mask_HidesKeysPasswordsAndTokens()
    {
        string text = SecretPatterns.Mask($"node app.js --token abc123def --port 3000 {AnthropicKey} PASSWORD=qwerty https://me:pass1@example.com/x");
        Assert.Equal("node app.js --token *** --port 3000 *** PASSWORD=*** https://***@example.com/x", text);
    }

    [Theory]
    [InlineData("API_KEY=your-key-here", false)]
    [InlineData("API_KEY=", false)]
    [InlineData("PORT=3000", false)]
    [InlineData("DB_PASSWORD=Xk29dkq0Lz", true)]
    [InlineData("export AUTH_TOKEN='a8f3b1c9d2e7'", true)]
    public void FilledSecretLine_IgnoresPlaceholders(string line, bool expected) =>
        Assert.Equal(expected, SecretPatterns.HasFilledSecretLine(line));

    [Fact]
    public async Task HistoryLinesWithKeys_AreRemoved_AndNothingShowsTheKey()
    {
        string path = Write(@"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt", $"cd C:\\work\r\n$env:KEY='{AnthropicKey}'\r\nnpm run dev\r\n");
        var issue = Assert.Single(SecretsCheck.CheckHistories(_root, _root));
        Assert.Contains("Anthropic", issue.Title);
        Assert.DoesNotContain(AnthropicKey, $"{issue.Title}{issue.Target}{issue.Details}{string.Join("", ((AgentFix)issue.RawItem!).Changes)}");

        Assert.True((await Fix(issue)).Success);
        Assert.Equal("cd C:\\work\r\nnpm run dev\r\n", File.ReadAllText(path));
        Assert.Single(Directory.GetFiles(Path.GetDirectoryName(path)!)); // no copy with the key is left
    }

    /// <summary>Version 2 of the Git index with the given paths.</summary>
    private static byte[] GitIndex(params string[] paths)
    {
        var data = new List<byte>(Encoding.ASCII.GetBytes("DIRC"));
        data.AddRange([0, 0, 0, 2, 0, 0, 0, (byte)paths.Length]);
        foreach (string path in paths)
        {
            var entry = new byte[(62 + path.Length + 8) / 8 * 8];
            Encoding.UTF8.GetBytes(path).CopyTo(entry, 62);
            data.AddRange(entry);
        }
        return [.. data];
    }

    private void MakeRepository(string gitIgnore, params string[] tracked)
    {
        Directory.CreateDirectory(Path.Combine(_root, "app", ".git"));
        File.WriteAllBytes(Path.Combine(_root, "app", ".git", "index"), GitIndex(tracked));
        Write(@"app\.gitignore", gitIgnore);
    }

    private IReadOnlyList<SystemSecurityIssue> CheckProjects() => SecretsCheck.CheckProjects([_root], _root, CancellationToken.None);

    [Fact]
    public void EnvFileInGit_IsCritical_EvenInSubfolder()
    {
        MakeRepository("node_modules\n", "a.txt", "server/.env", "src/index.js");
        Write(@"app\server\.env", $"ANTHROPIC_API_KEY={AnthropicKey}");
        var issue = Assert.Single(CheckProjects());
        Assert.Equal(SecuritySeverity.Critical, issue.Severity);
        Assert.False(issue.CanFix);
    }

    [Fact]
    public async Task EnvFileWithoutIgnoreRule_IsReported_AndFixAddsTheRule()
    {
        MakeRepository("node_modules", "a.txt");
        Write(@"app\.env", $"KEY={GitHubKey}");
        var issue = Assert.Single(CheckProjects());
        Assert.Equal(SecuritySeverity.Warning, issue.Severity);
        Assert.True((await Fix(issue)).Success);
        Assert.Equal("node_modules\n.env\n", File.ReadAllText(Path.Combine(_root, "app", ".gitignore")));
        Assert.Empty(CheckProjects());
    }

    [Theory]
    [InlineData(".env\n", ".env", 0)]
    [InlineData(".env*\n", ".env.local", 0)]
    [InlineData("*.local\n", ".env.local", 0)]
    [InlineData(".env\n", ".env.production", 1)]
    [InlineData(".env*\n!.env\n", ".env", 1)]
    [InlineData("# .env\n", ".env", 1)]
    [InlineData("", ".env.example", 0)]
    [InlineData("config/\n", @"config\.env", 0)]
    public void IgnoreRules_AreUnderstood(string rules, string file, int expected)
    {
        MakeRepository(rules, "a.txt");
        Write(@"app\" + file, $"KEY={GitHubKey}");
        Assert.Equal(expected, CheckProjects().Count);
    }

    [Fact]
    public async Task TokenInRemoteAddress_IsRemoved_ButUserNameAloneIsNormal()
    {
        MakeRepository("", "a.txt");
        string config = Write(@"app\.git\config", $"[remote \"origin\"]\n\turl = https://x-access-token:{GitHubKey}@github.com/me/app.git\n[remote \"b\"]\n\turl = https://me@dev.azure.com/me/app\n");
        var issue = Assert.Single(CheckProjects());
        Assert.True((await Fix(issue)).Success);
        Assert.Equal("[remote \"origin\"]\n\turl = https://github.com/me/app.git\n[remote \"b\"]\n\turl = https://me@dev.azure.com/me/app\n", File.ReadAllText(config));
    }

    [Fact]
    public void ReadTrackedPaths_ReadsRealIndexOfThisRepository_AndRejectsGarbage()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (GitRepository.TryOpen(dir.FullName) is { } repository)
            {
                var tracked = GitRepository.ReadTrackedPaths(Path.Combine(repository.GitFolder, "index"));
                Assert.True(tracked is null || tracked.Contains("README.md"));
                break;
            }
        Assert.Null(GitRepository.ReadTrackedPaths(Write("broken", "DIRC this is not an index at all")));
        Assert.Empty(GitRepository.ReadTrackedPaths(Path.Combine(_root, "missing"))!);
    }

    [Fact]
    public async Task FileBehindLink_IsNotRewritten()
    {
        string target = Write("real.json", "{ \"defaultMode\": \"bypassPermissions\" }");
        string link = Path.Combine(_root, ".claude", "settings.json");
        Directory.CreateDirectory(Path.GetDirectoryName(link)!);
        try { File.CreateSymbolicLink(link, target); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; } // needs administrator rights or developer mode

        Assert.False((await Fix(Assert.Single(AgentRightsCheck.Run(_root, _root)))).Success);
        Assert.Contains("bypassPermissions", File.ReadAllText(target));
    }

    #endregion

    #region Open access

    private static PortInfo Port(int port, string process, string address = "0.0.0.0", FirewallReach reach = FirewallReach.Open, string? path = null, int pid = 5000) =>
        new("TCP", address, port, "0.0.0.0", 0, "LISTENING", pid, process, false, null, path) { Reach = reach, ProcessStartTime = new DateTime(2026, 1, 1) };

    [Theory]
    [InlineData(6379, "redis-server", FirewallReach.Open, SecuritySeverity.Critical)]
    [InlineData(5432, "postgres", FirewallReach.Open, SecuritySeverity.Warning)]
    [InlineData(3000, "node", FirewallReach.Limited, SecuritySeverity.Warning)]
    [InlineData(3000, "python3.12", FirewallReach.Unknown, SecuritySeverity.Recommendation)]
    [InlineData(3000, "node", FirewallReach.Blocked, null)]
    [InlineData(27036, "steam", FirewallReach.Open, null)]
    internal void OpenPort_IsJudgedByFirewallAndProgram(int port, string process, FirewallReach reach, SecuritySeverity? expected) =>
        Assert.Equal(expected, OpenAccessCheck.AssessPort(Port(port, process, reach: reach))?.Severity);

    [Fact]
    public void PortsOnThisComputerOnly_AreNotOpenAccess_AndTwoAddressesAreOneFinding()
    {
        Assert.Empty(OpenAccessCheck.CheckPorts([Port(3000, "node", "127.0.0.1"), Port(3001, "node", "::1")]));
        Assert.Single(OpenAccessCheck.CheckPorts([Port(3000, "node"), Port(3000, "node", "::")]));
    }

    [Theory]
    [InlineData("ssh", "ssh -R 80:localhost:3000 serveo.net", true)]
    [InlineData("ssh", "ssh -NR 8080:localhost:80 me@host", true)]
    [InlineData("ssh", "ssh me@host -L 5432:db:5432", false)]
    [InlineData("ssh", "ssh -oRemoteCommand=none me@host", false)]
    [InlineData("node", @"node C:\p\node_modules\localtunnel\bin\lt.js --port 3000", true)]
    [InlineData("node", "node server.js", false)]
    public void TunnelCommands_AreRecognised(string process, string command, bool expected) =>
        Assert.Equal(expected, OpenAccessCheck.IsTunnelCommand(process, command));

    [Fact]
    public void FirewallRules_OnlyOpenOnesForDevelopmentAreReported()
    {
        var rules = new[]
        {
            "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\\Program Files\\nodejs\\node.exe|Name=Node.js JavaScript Runtime|",
            "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=17|App=C:\\Program Files\\nodejs\\node.exe|Name=Node.js JavaScript Runtime|",
            "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3000|Name=Dev 3000|",
            "v2.30|Action=Allow|Active=TRUE|Dir=In|Name=Allow all|",
            "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=1|Name=Ping|",
            "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8080|RA4=LocalSubnet|Name=Only local|",
            "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=445|Name=@FirewallAPI.dll,-28502|",
            $"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App={Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)}\\Adobe\\node.exe|Name=Adobe|",
            "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\\Games\\game.exe|Name=Game|",
            "v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=3001|Name=Closed|",
        }.Select(text => FirewallRule.Parse(text, isFromPolicy: false)).OfType<FirewallRule>().ToList();

        var issues = OpenAccessCheck.CheckFirewallRules(rules, []).ToList();
        Assert.Equal(["Брандмауэр пускает из сети к программе node", "Правило брандмауэра открывает порт 3000", "Правило брандмауэра открывает все порты"], issues.Select(i => i.Title));
        Assert.Equal([SecuritySeverity.Warning, SecuritySeverity.Recommendation, SecuritySeverity.Critical], issues.Select(i => i.Severity));
        // The same rule matters more while something answers on its port
        Assert.Equal(SecuritySeverity.Warning, OpenAccessCheck.CheckFirewallRules(rules, [Port(3000, "app")]).ElementAt(1).Severity);
    }

    [Fact]
    public void PortProxy_IsParsed()
    {
        Assert.Equal(new OpenAccessCheck.PortProxy("v4tov4", "0.0.0.0", "3000", "172.20.1.5:3000"), OpenAccessCheck.ParsePortProxy("v4tov4", "0.0.0.0/3000", "172.20.1.5/3000"));
        Assert.Null(OpenAccessCheck.ParsePortProxy("v4tov4", "broken", ""));
    }

    #endregion

    #region Protection and leftovers

    [Fact]
    public void AntivirusExclusions_AreJudgedByWhatTheyOpen()
    {
        Assert.Equal(SecuritySeverity.Critical, ProtectionCheck.AssessPath(@"C:\").Severity);
        Assert.Equal(SecuritySeverity.Critical, ProtectionCheck.AssessPath("%USERPROFILE%").Severity);
        Assert.Equal(SecuritySeverity.Critical, ProtectionCheck.AssessPath(Path.GetTempPath()).Severity);
        Assert.Equal(SecuritySeverity.Recommendation, ProtectionCheck.AssessPath(@"D:\projects\app").Severity);
        Assert.Equal(SecuritySeverity.Critical, ProtectionCheck.AssessExtension(".exe").Severity);
        Assert.Equal(SecuritySeverity.Recommendation, ProtectionCheck.AssessExtension("log").Severity);
        Assert.Equal(SecuritySeverity.Warning, ProtectionCheck.AssessProcess(@"C:\Program Files\nodejs\node.exe").Severity);
        Assert.Equal(SecuritySeverity.Warning, ProtectionCheck.AssessProcess("powershell.exe").Severity);
    }

    [Theory]
    [InlineData("CN=mkcert PC\\me@PC, OU=PC\\me", true)]
    [InlineData("CN=mitmproxy, O=mitmproxy", true)]
    [InlineData("CN=DO_NOT_TRUST_FiddlerRoot", true)]
    [InlineData("CN=DigiCert Global Root CA, O=DigiCert Inc", false)]
    [InlineData("CN=Microsoft Root Certificate Authority 2011", false)]
    public void DevelopmentCertificates_AreRecognised(string subject, bool expected) =>
        Assert.Equal(expected, ProtectionCheck.IsDevelopmentAuthority(subject));

    [Fact]
    public void ForgottenServer_IsReported_WithoutItsSecrets()
    {
        string node = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "nodejs", "node.exe");
        var issue = LeftoversCheck.AssessServer(Port(5173, "node", "127.0.0.1", path: node), [5173], $"node vite --token {GitHubKey}", isService: false);
        Assert.NotNull(issue);
        Assert.Contains("5173", issue.Title);
        Assert.DoesNotContain(GitHubKey, issue.Target);
        Assert.IsType<PortInfo>(issue.RawItem);
    }

    [Fact]
    public void PartsOfInstalledPrograms_AreNotForgottenServers()
    {
        string adobe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Adobe", "node.exe");
        Assert.Null(LeftoversCheck.AssessServer(Port(15292, "node", "127.0.0.1", path: adobe), [15292], "node", isService: false));
        Assert.Null(LeftoversCheck.AssessServer(Port(5173, "node", "127.0.0.1"), [5173], "node", isService: true));
        Assert.Null(LeftoversCheck.AssessServer(Port(51234, "node", "127.0.0.1"), [51234], "node", isService: false));
        Assert.Null(LeftoversCheck.AssessServer(Port(9222, "chrome", "127.0.0.1"), [9222], "chrome.exe --flag", isService: false));
        Assert.Equal(SecuritySeverity.Warning, LeftoversCheck.AssessServer(Port(9222, "chrome", "127.0.0.1"), [9222], "chrome.exe --remote-debugging-port=9222", isService: false)?.Severity);
    }

    [Theory]
    [InlineData(@"powershell.exe -File C:\x.ps1", true)]
    [InlineData(@"""C:\Program Files\nodejs\node.exe"" server.js", true)]
    [InlineData(@"C:\Users\me\My Scripts\start.bat", true)]
    [InlineData(@"C:\Program Files\App\app.exe --run python", false)]
    [InlineData(@"""C:\Users\me\AppData\Local\Discord\Update.exe"" --processStart Discord.exe", false)]
    [InlineData("", false)]
    public void ScriptCommands_AreRecognised(string command, bool expected) =>
        Assert.Equal(expected, LeftoversCheck.RunsScript(command));

    [Fact]
    public void Tasks_WindowsOwnAreSkipped_AndHiddenCommandsAreWarnings()
    {
        ScheduledTaskInfoItem Task(string name, string action) => new(name, "Ready", true, "", action, "", false);
        var issues = LeftoversCheck.CheckTasks(
        [
            Task(@"\Microsoft\Windows\Defrag\Scheduled", "powershell.exe -File x.ps1"),
            Task(@"\agent-sync", @"node C:\work\sync.js"),
            Task(@"\updater", "powershell -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"),
        ]).ToList();
        Assert.Equal([SecuritySeverity.Recommendation, SecuritySeverity.Warning], issues.Select(i => i.Severity));
    }

    #endregion

    #region Page

    /// <summary>The page with two harmless steps in place of the real ones.</summary>
    private sealed class FakePage(string history, Func<IEnumerable<SystemSecurityIssue>> check) : AiAgentsViewModel(history)
    {
        protected override IReadOnlyList<Features.SystemSecurity.CheckStep> CreateSteps() =>
            [new("тест", new SecurityDirection("Тест", "", null, SystemSecurityCategory.AgentAccess), _ => Task.FromResult(check()))];
    }

    private static SystemSecurityIssue Finding(string title, SecuritySeverity severity = SecuritySeverity.Warning) =>
        new() { Category = SystemSecurityCategory.AgentAccess, Severity = severity, Title = title, Target = @"C:\secret-place" };

    [Fact]
    public async Task SecondCheck_MarksOnlyWhatIsNew_AndTheFileRevealsNothing()
    {
        string history = Path.Combine(_root, "check.json");
        await new FakePage(history, () => [Finding("старое")]).ScanAllAsync();
        string saved = File.ReadAllText(history);
        Assert.DoesNotContain("secret-place", saved);
        string otherLanguage = Path.Combine(_root, "check-en.json");
        File.WriteAllText(otherLanguage, saved.Replace("\"ru\"", "\"en\""));
        var afterChange = new FakePage(otherLanguage, () => [Finding("старое")]);
        await afterChange.ScanAllAsync();
        Assert.DoesNotContain(afterChange.AllIssues, i => i.IsNew); // titles changed, not the computer

        var page = new FakePage(history, () => [Finding("старое"), Finding("новое")]);
        await page.ScanAllAsync();
        Assert.Equal("новое", Assert.Single(page.AllIssues, i => i.IsNew).Title);
        Assert.Contains("Новых с прошлой проверки", page.StatusMessage);
    }

    [Fact]
    public async Task FailedCheck_DoesNotMakeOldFindingsNew()
    {
        string history = Path.Combine(_root, "check.json");
        await new FakePage(history, () => [Finding("старое")]).ScanAllAsync();
        var failed = new FakePage(history, () => throw new InvalidOperationException("нет доступа"));
        await failed.ScanAllAsync();
        Assert.True(failed.IsIncomplete);

        var page = new FakePage(history, () => [Finding("старое")]);
        await page.ScanAllAsync();
        Assert.DoesNotContain(page.AllIssues, i => i.IsNew);
    }

    [Fact]
    public async Task Tile_FiltersTheList_AndImportantFindingsComeFirst()
    {
        var page = new FakePage(Path.Combine(_root, "check.json"), () => [Finding("совет", SecuritySeverity.Recommendation), Finding("дыра", SecuritySeverity.Critical)]);
        await page.ScanAllAsync();
        Assert.Equal(["дыра", "совет"], page.FilteredIssues.Cast<SystemSecurityIssue>().Select(i => i.Title));

        page.OpenDirectionCommand.Execute(page.Directions[0]);
        Assert.Equal("Открытый доступ", page.SelectedCategoryFilter);
        page.OpenDirectionCommand.Execute(page.Directions[0]);
        Assert.Equal("Все разделы", page.SelectedCategoryFilter);
    }

    #endregion
}

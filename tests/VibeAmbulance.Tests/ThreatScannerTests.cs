using System.Diagnostics;
using VibeAmbulance.Features.SystemTasks.Engine;
using VibeAmbulance.Features.SystemTasks.Models;
using Xunit;

namespace VibeAmbulance.Tests;

public class ThreatScannerTests
{
    private readonly ThreatKnowledgeBase _kb = new();

    #region 1. Core System Binaries vs Masquerading Impostors

    [Theory]
    [InlineData("svchost.exe", @"C:\Windows\System32\svchost.exe")]
    [InlineData("csrss.exe", @"C:\Windows\System32\csrss.exe")]
    [InlineData("lsass.exe", @"C:\Windows\System32\lsass.exe")]
    [InlineData("services.exe", @"C:\Windows\System32\services.exe")]
    [InlineData("wininit.exe", @"C:\Windows\System32\wininit.exe")]
    [InlineData("dwm.exe", @"C:\Windows\System32\dwm.exe")]
    [InlineData("explorer.exe", @"C:\Windows\explorer.exe")]
    [InlineData("SearchHost.exe", @"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchHost.exe")]
    [InlineData("StartMenuExperienceHost.exe", @"C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe")]
    public void EvaluateProcess_LegitimateSystemBinary_EvaluatesAsSafe(string procName, string path)
    {
        var assessment = _kb.EvaluateProcess(100, procName, path, string.Empty, isElevated: true);

        Assert.Equal(ThreatLevel.Safe, assessment.Level);
        Assert.False(assessment.IsMasquerading);
        Assert.True(assessment.IsSafe);
        Assert.False(assessment.IsThreat);
        Assert.Equal("CoreWindowsSystem", assessment.MatchedCategory);
    }

    [Theory]
    [InlineData("svchost.exe", @"C:\Users\Test\AppData\Local\Temp\svchost.exe")]
    [InlineData("svchost.exe", @"C:\ProgramData\svchost.exe")]
    [InlineData("csrss.exe", @"C:\Users\Public\csrss.exe")]
    [InlineData("lsass.exe", @"C:\Windows\Temp\lsass.exe")]
    [InlineData("services.exe", @"C:\PerfLogs\services.exe")]
    [InlineData("explorer.exe", @"C:\Users\Test\AppData\Roaming\explorer.exe")]
    public void EvaluateProcess_MasqueradingCoreBinaryOutsideSystemDir_EvaluatesAsDangerous(string procName, string fakePath)
    {
        var assessment = _kb.EvaluateProcess(200, procName, fakePath, string.Empty, isElevated: false);

        Assert.Equal(ThreatLevel.Dangerous, assessment.Level);
        Assert.True(assessment.IsMasquerading);
        Assert.True(assessment.IsDangerous);
        Assert.True(assessment.IsThreat);
        Assert.Equal("MasqueradingSystemProcess", assessment.MatchedCategory);
        Assert.Contains("маскируется", assessment.Rationale, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("notepad.exe", @"C:\Windows\System32\notepad.exe")]
    [InlineData("calc.exe", @"C:\Windows\System32\calc.exe")]
    [InlineData("cmd.exe", @"C:\Windows\System32\cmd.exe")]
    public void EvaluateProcess_StandardWindowsTools_EvaluatesAsSafe(string procName, string path)
    {
        var assessment = _kb.EvaluateProcess(300, procName, path, string.Empty, isElevated: false);

        Assert.Equal(ThreatLevel.Safe, assessment.Level);
        Assert.False(assessment.IsMasquerading);
    }

    #endregion

    #region 2. Deceptive Double Extensions

    [Theory]
    [InlineData("Invoice_March.pdf.exe", "pdf")]
    [InlineData("Contract.docx.exe", "docx")]
    [InlineData("Report2026.xlsx.exe", "xlsx")]
    [InlineData("Photo_Holiday.jpg.exe", "jpg")]
    [InlineData("Archive.zip.scr", "zip")]
    public void HasDeceptiveDoubleExtension_FlaggedPositively(string fileName, string expectedDeceptiveExt)
    {
        bool isDeceptive = _kb.HasDoubleExtension(fileName, out string fakeExt);

        Assert.True(isDeceptive);
        Assert.Equal(expectedDeceptiveExt, fakeExt);

        var assessment = _kb.EvaluateProcess(400, fileName, $@"C:\Downloads\{fileName}", string.Empty, isElevated: false);
        Assert.Equal(ThreatLevel.Dangerous, assessment.Level);
        Assert.Equal("DoubleExtensionDeception", assessment.MatchedCategory);
        Assert.Contains(fakeExt, assessment.Rationale);
    }

    [Theory]
    [InlineData("VibeAmbulance.exe")]
    [InlineData("setup.v2.exe")]
    [InlineData("node.18.15.0.exe")]
    [InlineData("document.pdf")]
    [InlineData("archive.tar.gz")]
    public void HasDeceptiveDoubleExtension_LegitimateNames_ReturnsFalse(string fileName)
    {
        bool isDeceptive = _kb.HasDoubleExtension(fileName, out string fakeExt);

        Assert.False(isDeceptive);
        Assert.Empty(fakeExt);
    }

    #endregion

    #region 3. Unquoted Service Path Vulnerability (CWE-428)

    [Theory]
    [InlineData(@"C:\Program Files\My Service\service.exe", @"C:\Program Files\My Service\service.exe")]
    [InlineData(@"C:\Program Files (x86)\Vulnerable App\daemon.exe -arg1", @"C:\Program Files (x86)\Vulnerable App\daemon.exe")]
    [InlineData(@"C:\Custom Apps\Path With Space\tool.exe /service", @"C:\Custom Apps\Path With Space\tool.exe")]
    public void IsUnquotedServicePath_UnquotedPathWithSpaces_ReturnsTrue(string binaryPath, string unquotedExe)
    {
        bool isVulnerable = _kb.IsUnquotedServicePath(binaryPath, out string actualUnquoted);

        Assert.True(isVulnerable);
        Assert.Equal(unquotedExe, actualUnquoted);

        var svcAssessment = _kb.EvaluateService("TestSvc", "Test Display", binaryPath, isRunning: true);
        Assert.True(svcAssessment.HasUnquotedPathVulnerability);
        Assert.True(svcAssessment.IsVulnerable);
        Assert.Equal(ThreatLevel.Suspicious, svcAssessment.Level);
        Assert.Contains("CWE-428", svcAssessment.Rationale);
        Assert.Contains(unquotedExe, svcAssessment.RemediationSuggestion);
    }

    [Theory]
    [InlineData(@"""C:\Program Files\Test Service\svc.exe""")]
    [InlineData(@"""C:\Program Files\Test Service\svc.exe"" -run")]
    [InlineData(@"""C:\Program Files (x86)\Vendor\svc.exe"" /k")]
    [InlineData(@"C:\Windows\System32\svchost.exe -k netsvcs")]
    [InlineData(@"C:\Tools\agent.exe")]
    public void IsUnquotedServicePath_SafePaths_ReturnsFalse(string binaryPath)
    {
        bool isVulnerable = _kb.IsUnquotedServicePath(binaryPath, out string unquotedExe);

        Assert.False(isVulnerable);
        Assert.Empty(unquotedExe);

        var svcAssessment = _kb.EvaluateService("SafeSvc", "Safe Display", binaryPath, isRunning: true);
        Assert.False(svcAssessment.HasUnquotedPathVulnerability);
        Assert.Equal(ThreatLevel.Safe, svcAssessment.Level);
    }

    [Fact]
    public void EvaluateService_MasqueradingCoreBinary_FlaggedDangerous()
    {
        string fakeServicePath = @"C:\Users\Public\svchost.exe";
        var assessment = _kb.EvaluateService("FakeSvc", "Fake Windows Service", fakeServicePath, isRunning: true);

        Assert.Equal(ThreatLevel.Dangerous, assessment.Level);
        Assert.Contains("маскирующийся", assessment.Rationale, StringComparison.OrdinalIgnoreCase);
    }

    #endregion

    #region 4. Command Line Argument Analysis

    [Fact]
    public void AnalyzeCommandLine_EncodedPowerShell_DetectedWithPayloadInfo()
    {
        // Safe test payload for testing decoder without triggering AV heuristic
        string sampleCode = "Write-Host 'Diagnostics Test OK'";
        string base64Payload = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(sampleCode));
        string cmdLine = $"powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {base64Payload}";

        var level = _kb.AnalyzeCommandLine("powershell.exe", cmdLine, out string evidence);

        Assert.Equal(ThreatLevel.Suspicious, level);
        Assert.Contains(sampleCode, evidence);
        Assert.Contains("окно скрыто", evidence);

        var assessment = _kb.EvaluateProcess(444, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", cmdLine, false);
        Assert.Equal(ThreatLevel.Suspicious, assessment.Level);
        Assert.Equal("SuspiciousCommandLine", assessment.MatchedCategory);
    }

    [Theory]
    [InlineData("git.exe", "git.exe commit -m \"Fix threat detection bugs\"")]
    [InlineData("Code.exe", "Code.exe C:\\Projects\\VibeAmbulance")]
    [InlineData("cmd.exe", "cmd.exe /c echo Hello World")]
    public void AnalyzeCommandLine_NormalCommands_AreSafe(string process, string cmdLine)
    {
        Assert.Equal(ThreatLevel.Safe, _kb.AnalyzeCommandLine(process, cmdLine, out string evidence));
        Assert.Empty(evidence);
    }

    #endregion

    #region 5. Temporary Directory Execution & Verified Vendors

    [Theory]
    [InlineData(@"C:\Users\Test\AppData\Local\Temp\installer_tmp.exe")]
    [InlineData(@"C:\Windows\Temp\test_tool.exe")]
    public void EvaluateProcess_RunningFromTemp_FlaggedAsSuspicious(string path)
    {
        var assessment = _kb.EvaluateProcess(888, "installer_tmp.exe", path, string.Empty, false);

        Assert.Equal(ThreatLevel.Suspicious, assessment.Level);
        Assert.Equal("TempExecution", assessment.MatchedCategory);
    }

    #endregion

    #region 6. MemoryThreatScanner Behavioral & Memory Audits

    [Fact]
    public void MemoryThreatScanner_ParentProcessAnomaly_DetectsSpoofedLsass()
    {
        var scanner = new MemoryThreatScanner(_kb);

        var mockTree = new Dictionary<int, (string Name, int ParentPid)>
        {
            [400] = ("wininit.exe", 4),
            [500] = ("cmd.exe", 400),
            [600] = ("lsass.exe", 500) // Invalid parent!
        };

        var threats = scanner.ScanParentProcessAnomalies(mockTree);

        Assert.NotEmpty(threats);
        var lsassThreat = Assert.Single(threats, t => t.ProcessName.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(ActiveThreatType.ParentProcessAnomaly, lsassThreat.ThreatType);
        Assert.Equal(ThreatLevel.Dangerous, lsassThreat.Level);
        Assert.Contains("cmd.exe", lsassThreat.Evidence);
    }

    [Fact]
    public void MemoryThreatScanner_ParentProcessAnomaly_LegitimateHierarchyHasNoThreats()
    {
        var scanner = new MemoryThreatScanner(_kb);

        var mockTree = new Dictionary<int, (string Name, int ParentPid)>
        {
            [400] = ("wininit.exe", 4),
            [500] = ("services.exe", 400),
            [600] = ("lsass.exe", 400)
        };

        var threats = scanner.ScanParentProcessAnomalies(mockTree);
        Assert.Empty(threats);
    }

    [Fact]
    public void MemoryThreatScanner_ScanCurrentProcess_ExecutesGracefullyWithoutExceptions()
    {
        var scanner = new MemoryThreatScanner(_kb);
        int currentPid = Process.GetCurrentProcess().Id;
        string currentName = Process.GetCurrentProcess().ProcessName;

        var threats = scanner.ScanProcessMemory(currentPid, currentName);
        Assert.NotNull(threats);
    }

    [Fact]
    public void MemoryThreatScanner_NonExistentAndProtectedPids_HandledGracefully()
    {
        var scanner = new MemoryThreatScanner(_kb);

        var systemThreats = scanner.ScanProcessMemory(4, "System");
        Assert.Empty(systemThreats);

        var nonExistentThreats = scanner.ScanProcessMemory(99999999, "GhostProcess");
        Assert.Empty(nonExistentThreats);
    }

    [Fact]
    public async Task MemoryThreatScanner_ScanAllAsync_ReturnsStructuredReport()
    {
        var scanner = new MemoryThreatScanner(_kb);
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));

        var report = await scanner.ScanAllAsync(cts.Token);

        Assert.NotNull(report);
        foreach (var item in report.Items)
        {
            Assert.True(item.TargetPid > 0);
            Assert.False(string.IsNullOrWhiteSpace(item.ProcessName));
            Assert.False(string.IsNullOrWhiteSpace(item.Evidence));
            Assert.False(string.IsNullOrWhiteSpace(item.RecommendedAction));
        }
    }

    #endregion
}

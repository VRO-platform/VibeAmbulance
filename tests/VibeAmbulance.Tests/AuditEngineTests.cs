using VibeAmbulance.Core;
using VibeAmbulance.Features.Audit.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public class AuditEngineTests
{
    [Fact]
    public async Task SystemAuditCheck_ReturnsValidOsInfo()
    {
        var check = new SystemAuditCheck();
        var findings = await check.RunAsync(new Progress<string>(), CancellationToken.None);

        Assert.NotEmpty(findings);
        Assert.Contains(findings, f => f.Name.Contains("Версия") || f.Name.Contains("Windows"));
        Assert.Contains(findings, f => f.Name.Contains("сборки"));
    }

    [Fact]
    public async Task GroupPolicyAuditCheck_ReturnsPolicyFindings()
    {
        var check = new GroupPolicyAuditCheck();
        var findings = await check.RunAsync(new Progress<string>(), CancellationToken.None);

        Assert.NotEmpty(findings);
        Assert.Contains(findings, f => f.Name.Contains("телеметрии") || f.Name.Contains("UAC"));
        Assert.Contains(findings, f => f.Name.Contains("RDP") || f.Name.Contains("Удаленный рабочий стол"));
        Assert.Contains(findings, f => f.Name.Contains("PowerShell"));
        Assert.Contains(findings, f => f.Name.Contains("SmartScreen"));
        Assert.Contains(findings, f => f.Name.Contains("Автозапуск") || f.Name.Contains("USB"));
    }

    [Fact]
    public async Task WindowsComponentsAuditCheck_ReturnsComponentsFindings()
    {
        var check = new WindowsComponentsAuditCheck();
        var findings = await check.RunAsync(new Progress<string>(), CancellationToken.None);

        Assert.NotEmpty(findings);
        Assert.Contains(findings, f => f.Name.Contains("Edge") || f.Name.Contains("SMBv1"));
        Assert.Contains(findings, f => f.Name.Contains("Telnet"));
        Assert.Contains(findings, f => f.Name.Contains("TFTP"));
        Assert.Contains(findings, f => f.Name.Contains("DirectPlay"));
        Assert.Contains(findings, f => f.Name.Contains("Visual C++"));
    }

    [Theory]
    [InlineData("Windows 10 Pro", 26100, "Windows 11 Pro")]
    [InlineData("Windows 10 Pro", 19045, "Windows 10 Pro")]
    [InlineData("Windows Server 2025 Standard", 26100, "Windows Server 2025 Standard")]
    [InlineData(null, 26100, "Windows 11")]
    public void ProductName_FollowsTheBuildNumber(string? registryName, int build, string expected) =>
        Assert.Equal(expected, SystemAuditCheck.ProductName(registryName, build));

    [Theory]
    [InlineData("Enterprise", true)]
    [InlineData("EnterpriseS", true)]
    [InlineData("Education", true)]
    [InlineData("ServerStandard", true)]
    [InlineData("Professional", false)]
    [InlineData("Core", false)]
    [InlineData(null, false)]
    public void TelemetryOff_ExistsOnlyInSomeEditions(string? edition, bool supported) => Assert.Equal(supported, TelemetryPolicy.SupportsOff(edition));

    [Theory]
    [InlineData(null, 1, AuditStatus.Info, true)]
    [InlineData(3, 1, AuditStatus.Info, true)]
    [InlineData(1, 1, AuditStatus.Ok, false)]
    [InlineData(1, 0, AuditStatus.Info, true)]
    [InlineData(0, 1, AuditStatus.Ok, false)]
    public void TelemetryFinding_DependsOnWhatTheEditionApplies(int? level, int lowest, AuditStatus status, bool fixable)
    {
        var finding = GroupPolicyAuditCheck.Telemetry(level, lowest);

        Assert.Equal((status, fixable), (finding.Status, finding.IsRemediable));
        if (level == 0) Assert.Contains("действует как 1", finding.Value);
    }

    [Theory]
    [InlineData(400, 8000, AuditStatus.Ok)]
    [InlineData(10, 250, AuditStatus.Problem)]
    [InlineData(30, 250, AuditStatus.Warning)]
    [InlineData(100, 250, AuditStatus.Ok)]
    public void DiskSpace_CountsPercentAndSize(long freeGb, long totalGb, AuditStatus expected) =>
        Assert.Equal(expected, new IntegrityAndDisksAuditCheck().DiskSpace("Диск", "", freeGb << 30, totalGb << 30).Status);

    [Fact]
    public async Task Audit_StopsWhenCancelled()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new AuditRunner().RunAllAsync(null, includeSlow: false, cts.Token));
    }

    [Fact]
    public void HtmlReportExporter_GeneratesValidHtml()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"audit_report_test_{Guid.NewGuid():N}.html");
        try
        {
            var sampleFindings = new List<AuditFinding>
            {
                new("Система", "Тестовый параметр", "Значение", AuditStatus.Ok, "Все в порядке"),
                new("Безопасность", "Уязвимость", "Обнаружена", AuditStatus.Warning, "Требуется исправление", "Рекомендация")
            };

            HtmlReportExporter.ExportToHtml(sampleFindings, tempFile);

            Assert.True(File.Exists(tempFile));
            string html = File.ReadAllText(tempFile);
            Assert.Contains("VibeAmbulance", html);
            Assert.Contains("Тестовый параметр", html);
            Assert.Contains("Рекомендация", html);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }
}

using VibeAmbulance.Features.Audit.Engine;
using VibeAmbulance.Features.Components.Engine;
using VibeAmbulance.Features.SystemSecurity.Engine;
using VibeAmbulance.Features.SystemSecurity.Models;
using VibeAmbulance.Features.SystemTasks.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public class ComponentDownloaderAndWindowsUpdateTests
{
    [Fact]
    public void ComponentDownloader_GetDownloadableComponents_ReturnsRequiredRuntimes()
    {
        var service = new ComponentDownloaderService();
        var components = service.GetDownloadableComponents();

        Assert.NotNull(components);
        Assert.NotEmpty(components);

        // Required key runtimes for Windows
        Assert.Contains(components, c => c.Id == "directx");
        Assert.Contains(components, c => c.Id == "netfx3");
        Assert.Contains(components, c => c.Id == "msstore");

        foreach (var c in components)
        {
            Assert.False(string.IsNullOrWhiteSpace(c.Name));
            Assert.False(string.IsNullOrWhiteSpace(c.Description));
            Assert.False(string.IsNullOrWhiteSpace(c.Architecture));
        }
    }

    [Fact]
    public void ComponentsManager_VcRuntimes_ContainOfficialMicrosoftDownloadUrls()
    {
        var manager = new ComponentsManager();
        var runtimes = manager.GetInstalledVcRuntimes();

        Assert.Equal(12, runtimes.Count);

        foreach (var r in runtimes)
        {
            Assert.NotNull(r.DownloadUrl);
            Assert.StartsWith("https://", r.DownloadUrl, StringComparison.OrdinalIgnoreCase);
            Assert.True(r.DownloadUrl.Contains("microsoft.com") || r.DownloadUrl.Contains("aka.ms"));
            Assert.NotNull(r.SilentArgs);
        }
    }

    [Fact]
    public async Task WindowsUpdateRepairService_DiagnoseAsync_ReturnsValidDiagnosticResult()
    {
        var wuService = new WindowsUpdateRepairService();
        var result = await wuService.DiagnoseAsync(ct: CancellationToken.None);

        Assert.NotNull(result);
        Assert.NotNull(result.Issues);
        Assert.False(string.IsNullOrWhiteSpace(result.Summary));
    }

    [Fact]
    public async Task UnifiedRemediationEngine_RemediateAsync_ReportsFailureForMissingTask()
    {
        var engine = new UnifiedRemediationEngine();
        var taskItem = new ScheduledTaskInfoItem(
            // Neither real nor telemetry: the test must not disable anything on the computer that runs it.
            TaskName: @"\VibeAmbulanceTests\NoSuchTask",
            Status: "Ready",
            IsEnabled: true,
            NextRunTime: "N/A",
            Action: "nothing.exe",
            Author: "Microsoft",
            IsTelemetryTask: false);

        var issue = new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.TasksAndProcesses,
            Severity = SecuritySeverity.Warning,
            Title = "Задача: NoSuchTask",
            Target = taskItem.TaskName,
            Details = "Проверка сообщения об ошибке",
            ActionableAdvice = "Отключить задачу",
            CanVerify = true,
            CanFix = true,
            FixActionName = "Отключить задачу",
            RawItem = taskItem
        };

        var (success, message) = await engine.RemediateAsync(issue, CancellationToken.None);

        Assert.False(success);
        Assert.False(string.IsNullOrWhiteSpace(message));
    }

    private sealed class FakeWindowsUpdateRepairService : IWindowsUpdateRepairService
    {
        public bool RepairCalled { get; private set; }

        public Task<WindowsUpdateDiagnosticResult> DiagnoseAsync(IProgress<string>? log = null, CancellationToken ct = default)
        {
            return Task.FromResult(new WindowsUpdateDiagnosticResult(false, Array.Empty<WindowsUpdateDiagnosticIssue>(), "OK"));
        }

        public Task<WindowsUpdateRepairResult> RepairRollbackLoopAsync(IProgress<string>? log = null, CancellationToken ct = default)
        {
            RepairCalled = true;
            return Task.FromResult(new WindowsUpdateRepairResult(
                Success: true,
                Message: "Устранение причин циклического отката успешно выполнено!",
                StepsCompleted: new[] { "Step 1", "Step 2" },
                Errors: Array.Empty<string>()));
        }
    }

    [Fact]
    public async Task UnifiedRemediationEngine_RemediateAsync_HandlesWindowsUpdateRollbackIssue()
    {
        var fakeWu = new FakeWindowsUpdateRepairService();
        var engine = new UnifiedRemediationEngine(windowsUpdateRepair: fakeWu);
        var wuIssue = new WindowsUpdateDiagnosticIssue(
            Code: "PENDING_XML_TEST",
            Title: "Зависший файл транзакций CBS (pending.xml)",
            Description: "Тестовая проверка сбоя обновлений",
            IsCritical: true);

        var issue = new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.AuditAndPolicies,
            Severity = SecuritySeverity.Critical,
            Title = "Откат обновлений: pending.xml",
            Target = "Windows Update / CBS",
            Details = "Зависшие транзакции",
            ActionableAdvice = "Нейтрализовать сбой",
            CanVerify = true,
            CanFix = true,
            FixActionName = "Устранить откат",
            RawItem = wuIssue
        };

        var (success, message) = await engine.RemediateAsync(issue, CancellationToken.None);

        Assert.True(success, $"Remediation failed: {message}");
        Assert.True(fakeWu.RepairCalled);
        Assert.False(string.IsNullOrWhiteSpace(message));
    }
}

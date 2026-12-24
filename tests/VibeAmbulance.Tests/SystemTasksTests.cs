using VibeAmbulance.Features.SystemTasks.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public class SystemTasksTests
{
    [Fact]
    public async Task ProcessManager_ReturnsValidProcessList()
    {
        var manager = new ProcessManager();
        var procs = await manager.GetProcessesAsync(CancellationToken.None);

        Assert.NotEmpty(procs);
        Assert.Contains(procs, p => p.Pid > 0);
        Assert.Contains(procs, p => !string.IsNullOrEmpty(p.Name));
        Assert.All(procs, p =>
        {
            Assert.True(p.RamMb >= 0);
            Assert.True(p.CpuPercent >= 0);
        });
    }

    [Fact]
    public async Task ServicesManager_ReturnsServicesList()
    {
        var manager = new ServicesManager();
        var svcs = await manager.GetServicesAsync(CancellationToken.None);

        Assert.NotEmpty(svcs);
        // Common Windows services that exist on all Windows machines
        Assert.Contains(svcs, s => s.Name.Equals("wuauserv", StringComparison.OrdinalIgnoreCase) ||
                                  s.Name.Equals("LanmanServer", StringComparison.OrdinalIgnoreCase) ||
                                  s.Name.Equals("RpcSs", StringComparison.OrdinalIgnoreCase));

        // Check that at least some services are running and have Microsoft binary detection
        Assert.Contains(svcs, s => s.IsRunning);
        Assert.Contains(svcs, s => s.IsMicrosoftService);
    }

    [Fact]
    public async Task StartupManager_ReturnsStartupItems()
    {
        var manager = new StartupManager();
        var items = await manager.GetStartupItemsAsync(CancellationToken.None);

        Assert.NotNull(items);
        foreach (var item in items)
        {
            Assert.False(string.IsNullOrWhiteSpace(item.Name));
            Assert.False(string.IsNullOrWhiteSpace(item.Location));
        }
    }

    [Fact]
    public void TaskSchedulerManager_DetectsTelemetryTasks()
    {
        string telemetryTask = @"\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask";
        string normalTask = @"\Microsoft\Windows\Defrag\ScheduledDefrag";

        Assert.True(TaskSchedulerManager.IsTelemetryTask(telemetryTask, ""));
        Assert.True(TaskSchedulerManager.IsTelemetryTask(@"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser", "compattelrunner.exe"));
        Assert.False(TaskSchedulerManager.IsTelemetryTask(normalTask, "defrag.exe"));
    }

    [Fact]
    public void StartupInfoItem_FlagsNonExistentExecutableAsInvalid()
    {
        var invalidItem = new StartupInfoItem(
            "AF_counter_2139460",
            "1",
            "HKCU\\Run",
            "1",
            Exists: false,
            IsEnabled: true,
            StartupSourceType.RegistryHkcu);

        Assert.True(invalidItem.IsInvalidOrMissing);
        Assert.Contains("Недействительно", invalidItem.StatusBadgeText);
    }

    [Fact]
    public async Task TaskSchedulerManager_CanReadRealScheduledTasks()
    {
        var manager = new TaskSchedulerManager();
        var tasks = await manager.GetScheduledTasksAsync(CancellationToken.None);
        Assert.NotNull(tasks);
        Assert.NotEmpty(tasks);
    }

    [Fact]
    public void ProcessInfoItem_ReflectsThreatAssessmentCorrectly()
    {
        var safeAssessment = new VibeAmbulance.Features.SystemTasks.Models.ThreatAssessment(
            VibeAmbulance.Features.SystemTasks.Models.ThreatLevel.Safe,
            "explorer.exe",
            "Легитимный системный процесс ядра Windows.");

        var procItem = new ProcessInfoItem(
            100,
            "explorer.exe",
            120.5,
            1.2,
            "Microsoft Corporation",
            "Проводник Windows",
            @"C:\Windows\explorer.exe",
            IsElevated: false,
            IsSuspicious: false,
            SuspiciousReason: string.Empty,
            Threat: safeAssessment);

        Assert.True(procItem.IsSafeLevel);
        Assert.False(procItem.IsDangerous);
        Assert.Equal("Безопасно", procItem.SecurityBadgeText);
        Assert.Contains("Легитимный", procItem.SecurityTooltip);

        var dangerousAssessment = new VibeAmbulance.Features.SystemTasks.Models.ThreatAssessment(
            VibeAmbulance.Features.SystemTasks.Models.ThreatLevel.Dangerous,
            "svchost.exe",
            "Процесс маскируется под системный",
            IsMasquerading: true);

        var rogueItem = new ProcessInfoItem(
            999,
            "svchost.exe",
            15.0,
            50.0,
            "Unknown",
            "Impostor",
            @"C:\Users\User\AppData\Local\Temp\svchost.exe",
            IsElevated: true,
            IsSuspicious: true,
            SuspiciousReason: "Маскировка",
            Threat: dangerousAssessment);

        Assert.True(rogueItem.IsDangerous);
        Assert.Equal("ОПАСНОСТЬ", rogueItem.SecurityBadgeText);
    }

    [Fact]
    public void ServiceInfoItem_FlagsUnquotedServicePathVulnerability()
    {
        var unquotedAssessment = new VibeAmbulance.Features.SystemTasks.Models.ServiceThreatAssessment(
            VibeAmbulance.Features.SystemTasks.Models.ThreatLevel.Suspicious,
            "VulnerableSvc",
            "Vulnerable Test Service",
            @"C:\Program Files\Vulnerable Company\Service.exe",
            HasUnquotedPathVulnerability: true,
            VulnerableUnquotedPath: @"C:\Program Files\Vulnerable Company\Service.exe",
            Rationale: "Путь содержит пробелы и не заключен в кавычки");

        var svcItem = new ServiceInfoItem(
            "VulnerableSvc",
            "Vulnerable Test Service",
            "Работает",
            IsRunning: true,
            StartType: "Автоматически",
            BinaryPath: @"C:\Program Files\Vulnerable Company\Service.exe",
            IsMicrosoftService: false,
            Threat: unquotedAssessment);

        Assert.True(svcItem.HasUnquotedPathVulnerability);
        Assert.True(svcItem.HasSecurityIssue);
        Assert.Equal("Путь без кавычек", svcItem.SecurityBadgeText);
        Assert.Contains("пробелы", svcItem.SecurityTooltip);
    }

    [Fact]
    public void ActiveThreatItem_FormatsRussianTypeNamesProperly()
    {
        var threat = new VibeAmbulance.Features.SystemTasks.Models.ActiveThreatItem(
            VibeAmbulance.Features.SystemTasks.Models.ThreatLevel.Dangerous,
            VibeAmbulance.Features.SystemTasks.Models.ActiveThreatType.InjectedExecutableMemory,
            1234,
            "target.exe",
            "RWX memory committed without PE image backing",
            "Завершить процесс");

        Assert.True(threat.IsDangerous);
        Assert.Equal("ОПАСНОСТЬ", threat.LevelBadgeText);
        Assert.Equal("Посторонний код в памяти", threat.ThreatTypeName);
    }
}

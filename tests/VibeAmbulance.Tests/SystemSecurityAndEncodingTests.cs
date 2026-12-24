using System.IO;
using System.Security.Cryptography;
using System.Text;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Audit.Engine;
using VibeAmbulance.Features.SystemSecurity;
using VibeAmbulance.Features.SystemSecurity.Engine;
using VibeAmbulance.Features.SystemSecurity.Models;
using VibeAmbulance.Shell;
using Xunit;

namespace VibeAmbulance.Tests;

[Collection("Operations")]
public class SystemSecurityAndEncodingTests
{
    static SystemSecurityAndEncodingTests()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    #region Encoding & Mojibake Tests

    [Fact]
    public void EncodingSanitizer_Sanitize_NullOrWhitespace_ReturnsEmpty()
    {
        Assert.Equal(string.Empty, EncodingSanitizer.Sanitize(null));
        Assert.Equal(string.Empty, EncodingSanitizer.Sanitize(""));
        Assert.Equal(string.Empty, EncodingSanitizer.Sanitize("   \r\n\t  "));
    }

    [Fact]
    public void EncodingSanitizer_Sanitize_PreservesNormalRussianText()
    {
        string text = "Служба брандмауэра Windows включена и защищает систему";
        string result = EncodingSanitizer.Sanitize(text);
        Assert.Equal(text, result);
    }

    [Fact]
    public void EncodingSanitizer_Sanitize_RemovesNullBytesAndControlChars()
    {
        string textWithNulls = "Тест\0\x01\x05строки\r\n";
        string result = EncodingSanitizer.Sanitize(textWithNulls);
        Assert.False(result.Contains('\0'));
        Assert.Contains("Тест", result);
        Assert.Contains("строки", result);
    }

    [Fact]
    public void EncodingSanitizer_FixMojibake_UTF8In1251_RecoversRussian()
    {
        // "Пользователи" in UTF-8 bytes decoded mistakenly as Windows-1251 is:
        // "РџРѕР»СЊР·РѕРІР°С‚РµР»Рё"
        var utf8Bytes = Encoding.UTF8.GetBytes("Пользователи");
        var win1251 = Encoding.GetEncoding(1251);
        string broken = win1251.GetString(utf8Bytes);

        string fixedText = EncodingSanitizer.FixMojibake(broken);
        Assert.Equal("Пользователи", fixedText);
    }

    [Fact]
    public void EncodingSanitizer_FixMojibake_CP866In1251_RecoversRussian()
    {
        // "Срок действия" in CP866 bytes decoded mistakenly as Windows-1251
        var cp866 = Encoding.GetEncoding(866);
        var win1251 = Encoding.GetEncoding(1251);
        var cp866Bytes = cp866.GetBytes("Срок действия");
        string broken = win1251.GetString(cp866Bytes);

        string fixedText = EncodingSanitizer.FixMojibake(broken);
        Assert.Equal("Срок действия", fixedText);
    }

    [Fact]
    public void EncodingSanitizer_FixMojibake_CP866InCP437_RecoversRussian()
    {
        // "Срок" in CP866 bytes decoded mistakenly as CP437
        var cp866 = Encoding.GetEncoding(866);
        var cp437 = Encoding.GetEncoding(437);
        var cp866Bytes = cp866.GetBytes("Срок");
        string broken = cp437.GetString(cp866Bytes);

        string fixedText = EncodingSanitizer.FixMojibake(broken);
        Assert.Equal("Срок", fixedText);
    }

    [Fact]
    public void EncodingSanitizer_ResolveIndirectString_FallbackCleansProperly()
    {
        string indirect = @"@C:\Windows\System32\shell32.dll,-21787";
        string result = EncodingSanitizer.ResolveIndirectString(indirect);
        Assert.NotNull(result);
        Assert.NotEmpty(result);
        Assert.False(result.StartsWith('@'));
    }

    #endregion

    #region Security Verification Service Tests

    [Fact]
    public async Task SecurityVerificationService_NonExistentFile_ReturnsPhantomReport()
    {
        var service = new SecurityVerificationService();
        var report = await service.VerifyFileOrTargetAsync(@"C:\NonExistent_Path_12345\fake_app.exe");

        Assert.False(report.Exists);
        // A leftover entry is not a threat
        Assert.Equal(SecurityThreatVerdict.Unverified, report.Verdict);
        Assert.Contains(report.Findings, f => f.Contains("не найден на диске", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task SecurityVerificationService_RealFile_CalculatesHashesAndEntropy()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"sec_test_{Guid.NewGuid():N}.dat");
        try
        {
            File.WriteAllText(tempFile, "Testing security cryptographic hashes SHA256 and MD5 with VibeAmbulance");

            var service = new SecurityVerificationService();
            var report = await service.VerifyFileOrTargetAsync(tempFile);

            Assert.True(report.Exists);
            Assert.NotNull(report.Sha256Hash);
            Assert.Equal(64, report.Sha256Hash.Length);
            Assert.NotNull(report.Md5Hash);
            Assert.Equal(32, report.Md5Hash.Length);
            Assert.True(report.EntropyScore >= 0.0);
            Assert.False(report.IsPacked); // Plain text has low entropy (< 7.2)
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task SecurityVerificationService_HighEntropyData_DetectsPacked()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"sec_high_entropy_{Guid.NewGuid():N}.bin");
        try
        {
            byte[] randomBytes = new byte[64 * 1024];
            RandomNumberGenerator.Fill(randomBytes);
            File.WriteAllBytes(tempFile, randomBytes);

            var service = new SecurityVerificationService();
            var report = await service.VerifyFileOrTargetAsync(tempFile);

            Assert.True(report.Exists);
            Assert.True(report.EntropyScore > 7.0, $"Expected entropy > 7.0, got {report.EntropyScore}");
            Assert.True(report.IsPacked);
            Assert.Contains(report.Findings, f => f.Contains("Энтропия", StringComparison.OrdinalIgnoreCase) || f.Contains("упакован", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task SecurityVerificationService_MasqueradingFile_DetectsCritical()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"fake_sys_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var fakeSvchost = Path.Combine(tempDir, "svchost.exe");
        try
        {
            File.WriteAllText(fakeSvchost, "Fake svchost trojan test payload");

            var service = new SecurityVerificationService();
            var report = await service.VerifyFileOrTargetAsync(fakeSvchost);

            Assert.True(report.Exists);
            Assert.True(report.IsSystemMasquerading);
            Assert.Equal(SecurityThreatVerdict.Malicious, report.Verdict);
            Assert.Contains(report.Findings, f => f.Contains("маскировщик", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (File.Exists(fakeSvchost)) File.Delete(fakeSvchost);
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public async Task SecurityVerificationService_DoubleExtension_DetectsSuspiciousOrMalicious()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"invoice.pdf.exe");
        try
        {
            File.WriteAllText(tempFile, "Fake pdf executable payload");

            var service = new SecurityVerificationService();
            var report = await service.VerifyFileOrTargetAsync(tempFile);

            Assert.True(report.Exists);
            Assert.True(report.HasDoubleExtension);
            Assert.Equal(SecurityThreatVerdict.Malicious, report.Verdict);
            Assert.Contains(report.Findings, f => f.Contains("двойное расширение", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task SecurityVerificationService_SignedSystemFile_IsSafe()
    {
        string notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
        var report = await new SecurityVerificationService().VerifyFileOrTargetAsync($"\"{notepad}\" /p test.txt");

        Assert.Equal(notepad, report.FilePath, ignoreCase: true);
        Assert.Equal(SecurityThreatVerdict.Safe, report.Verdict);
        Assert.True(report.Signature!.IsMicrosoft);
    }

    [Fact]
    public async Task SecurityVerificationService_UnsignedFile_IsNotCalledSafe()
    {
        string folder = Path.Combine(AppContext.BaseDirectory, $"unsigned_{Guid.NewGuid():N}");
        Directory.CreateDirectory(folder);
        try
        {
            string file = Path.Combine(folder, "program.exe");
            File.WriteAllText(file, "not signed");
            var report = await new SecurityVerificationService().VerifyFileOrTargetAsync(file);
            Assert.NotEqual(SecurityThreatVerdict.Safe, report.Verdict);
            Assert.NotEqual(SecurityThreatVerdict.Malicious, report.Verdict);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void SecurityVerificationService_AuditPort_VulnerablePort_FlagsThreat()
    {
        var service = new SecurityVerificationService();

        // A port number alone is a reason to look closer, not proof of malware
        var reportMetasploit = service.VerifyNetworkPort(4444, "TCP", "unknown.exe", "0.0.0.0");
        Assert.Equal(SecurityThreatVerdict.Suspicious, reportMetasploit.Verdict);

        // The same port opened by a program with a trusted signature
        string notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
        Assert.Equal(SecurityThreatVerdict.Safe, service.VerifyNetworkPort(4444, "TCP", "notepad", "0.0.0.0", notepad).Verdict);

        // Safe loopback port
        var reportSafe = service.VerifyNetworkPort(8080, "TCP", "mydevapp.exe", "127.0.0.1");
        Assert.Equal(SecurityThreatVerdict.Safe, reportSafe.Verdict);
    }

    #endregion

    #region SystemSecurityViewModel & Navigation Tests

    [Fact]
    public void MainViewModel_SystemSecurityNavigation_WorksAsExpected()
    {
        var mainVm = new MainViewModel();
        Assert.True(mainVm.IsDashboardActive);
        Assert.False(mainVm.IsSystemSecurityActive);

        mainVm.Navigate("SystemSecurity");

        Assert.True(mainVm.IsSystemSecurityActive);
        Assert.False(mainVm.IsDashboardActive);
        Assert.Equal(mainVm.SystemSecurityVM, mainVm.CurrentView);
    }

    [Fact]
    public void SystemSecurityViewModel_IssueCategorizationAndFiltering()
    {
        var vm = new SystemSecurityViewModel();

        var issueReg = new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.Registry,
            Severity = SecuritySeverity.Warning,
            Title = "Битый ключ реестра",
            Target = "HKLM\\Software\\Test",
            Details = "Ключ не найден",
            ActionableAdvice = "Удалите ключ"
        };

        var issueNet = new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.Network,
            Severity = SecuritySeverity.Critical,
            Title = "Опасный открытый порт 4444",
            Target = "0.0.0.0:4444",
            Details = "Порт слушает внешние подключения",
            ActionableAdvice = "Заблокируйте порт"
        };

        var issueTask = new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.TasksAndProcesses,
            Severity = SecuritySeverity.Info,
            Title = "Телеметрия в планировщике",
            Target = "\\Microsoft\\Windows\\Customer Experience\\Consolidator",
            Details = "Сбор данных",
            ActionableAdvice = "Отключите задачу"
        };

        vm.AllIssues.Add(issueReg);
        vm.AllIssues.Add(issueNet);
        vm.AllIssues.Add(issueTask);

        // Default: all 3 visible
        Assert.Equal(3, vm.FilteredIssues.Cast<object>().Count());

        // Filter by Category Command: "Реестр"
        vm.FilterCategoryCommand.Execute("Реестр");
        Assert.Equal("Реестр", vm.SelectedCategoryFilter);
        Assert.Single(vm.FilteredIssues.Cast<object>());

        // Filter by Category Command: "Сеть"
        vm.FilterCategoryCommand.Execute("Сеть");
        Assert.Equal("Сеть", vm.SelectedCategoryFilter);
        Assert.Single(vm.FilteredIssues.Cast<object>());

        // Filter by Category Command: "Все"
        vm.FilterCategoryCommand.Execute("Все");
        Assert.Equal(3, vm.FilteredIssues.Cast<object>().Count());

        // Filter by Severity Command: "Критично"
        vm.FilterSeverityCommand.Execute("Критично");
        Assert.Equal("Критично", vm.SelectedSeverityFilter);
        var critItems = vm.FilteredIssues.Cast<SystemSecurityIssue>().ToList();
        Assert.Single(critItems);
        Assert.Equal(SecuritySeverity.Critical, critItems[0].Severity);

        // Filter by Severity Command: "Все"
        vm.FilterSeverityCommand.Execute("Все");
        Assert.Equal(3, vm.FilteredIssues.Cast<object>().Count());

        // Filter by Search Text
        vm.SearchText = "порт";
        var searchItems = vm.FilteredIssues.Cast<SystemSecurityIssue>().ToList();
        Assert.Single(searchItems);
        Assert.Equal("Опасный открытый порт 4444", searchItems[0].Title);
    }

    [Fact]
    public async Task SystemSecurityViewModel_RemediateIssue_ExecutesSuccessfully()
    {
        var vm = new SystemSecurityViewModel();

        // Testing remediation on unsupported finding produces a graceful message
        var finding = new AuditFinding("Система", "Неизвестный параметр", "1", AuditStatus.Warning, "Пояснение");
        var issue = new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.AuditAndPolicies,
            Severity = SecuritySeverity.Warning,
            Title = "Неизвестный параметр",
            Target = "Система",
            Details = "Пояснение",
            CanFix = true,
            RawItem = finding
        };

        vm.AllIssues.Add(issue);

        // Declined: nothing happens
        Confirm.AnswerInTests(_ => false);
        await vm.RemediateIssueCommand.ExecuteAsync(issue);
        Assert.Empty(issue.FixStatusMessage);

        Confirm.AnswerInTests(_ => true);
        await vm.RemediateIssueCommand.ExecuteAsync(issue);
        Assert.False(issue.IsFixed);
        Assert.NotEmpty(issue.FixStatusMessage);
        Assert.False(vm.IsBusy);
        Assert.Null(OperationTracker.Current);
    }

    [Fact]
    public async Task RemediateSelected_ListsEveryActionAndTouchesOnlyTickedItems()
    {
        var vm = new SystemSecurityViewModel();
        SystemSecurityIssue Make(string title, bool canFix) => new()
        {
            Category = SystemSecurityCategory.AuditAndPolicies,
            Severity = SecuritySeverity.Warning,
            Title = title,
            Target = "цель",
            CanFix = canFix,
            RawItem = new AuditFinding("Раздел", title, "1", AuditStatus.Warning, "")
        };
        var ticked = Make("Первый неизвестный параметр", canFix: true);
        var other = Make("Второй неизвестный параметр", canFix: true);
        var readOnly = Make("Третий", canFix: false);
        foreach (var issue in new[] { ticked, other, readOnly }) vm.AllIssues.Add(issue);

        Assert.All(vm.AllIssues, i => Assert.False(i.IsSelected));
        Assert.False(vm.CanFixSelected);

        vm.SelectVisibleCommand.Execute(null);
        Assert.Equal(2, vm.SelectedCount);
        other.IsSelected = false;
        Assert.Equal(1, vm.SelectedCount);
        Assert.True(vm.CanFixSelected);

        ConfirmRequest? shown = null;
        Confirm.AnswerInTests(r => { shown = r; return true; });
        await vm.RemediateSelectedCommand.ExecuteAsync(null);

        Assert.Contains("Первый неизвестный параметр", Assert.Single(shown!.Details!));
        Assert.NotEmpty(ticked.FixStatusMessage);
        Assert.Empty(other.FixStatusMessage);
    }

    [Fact]
    public async Task Remediate_WaitsForAnotherOperation()
    {
        var vm = new SystemSecurityViewModel();
        var issue = new SystemSecurityIssue { Title = "Параметр", CanFix = true, RawItem = new AuditFinding("Раздел", "Параметр", "1", AuditStatus.Warning, "") };
        vm.AllIssues.Add(issue);

        Confirm.AnswerInTests(_ => true);
        using (OperationTracker.TryBegin("другая работа"))
        {
            await vm.RemediateIssueCommand.ExecuteAsync(issue);

            Assert.Empty(issue.FixStatusMessage);
            Assert.Contains("другая работа", vm.StatusMessage);
        }
    }

    [Fact]
    public void EmptyText_ClaimsNoFindingsOnlyAfterACompleteCheck()
    {
        var vm = new SystemSecurityViewModel();
        Assert.Contains("Проверить систему", vm.EmptyText);
        Assert.All(vm.Directions, d => Assert.Equal("Не проверялось", d.StatusText));

        vm.IsIncomplete = true;
        Assert.Contains("не полностью", vm.EmptyText);
        vm.IsIncomplete = false;
        vm.HasScanned = true;
        Assert.Equal("Замечаний нет.", vm.EmptyText);

        vm.AllIssues.Add(new SystemSecurityIssue { Title = "Замечание" });
        Assert.Null(vm.EmptyText);
        vm.SearchText = "ничего похожего";
        Assert.Contains("ничего не подходит", vm.EmptyText);
    }

    [Fact]
    public async Task RemediateAll_RepairsWindowsUpdateOnceForAllItsFindings()
    {
        var repair = new CountingUpdateRepair();
        var issues = Enumerable.Range(1, 3).Select(i => new SystemSecurityIssue
        {
            Title = $"Причина {i}",
            CanFix = true,
            RawItem = new WindowsUpdateDiagnosticIssue($"CODE{i}", "Причина", "Описание", false)
        }).ToList();

        await new UnifiedRemediationEngine(windowsUpdateRepair: repair).RemediateAllAsync(issues);

        Assert.Equal(1, repair.Calls);
        Assert.All(issues, i => Assert.True(i.IsFixed));
    }

    private sealed class CountingUpdateRepair : IWindowsUpdateRepairService
    {
        public int Calls { get; private set; }

        public Task<WindowsUpdateDiagnosticResult> DiagnoseAsync(IProgress<string>? log = null, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<WindowsUpdateRepairResult> RepairRollbackLoopAsync(IProgress<string>? log = null, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(new WindowsUpdateRepairResult(true, "Готово", [], []));
        }
    }

    #endregion
}

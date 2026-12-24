using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Audit.Engine;

namespace VibeAmbulance.Features.Audit;

public partial class AuditViewModel : ObservableObject
{
    private readonly AuditRunner _runner;
    private readonly RemediationEngine _remediation;
    private readonly IWindowsUpdateRepairService _wuRepair;

    [ObservableProperty]
    private bool _isRunning;

    [ObservableProperty]
    private string _statusText = T("Нажмите «Запустить аудит», чтобы проверить настройки Windows. Проверка ничего не меняет.");

    /// <summary>What the last operation did and what it could not do, one line each.</summary>
    [ObservableProperty]
    private string _resultDetails = "";

    [ObservableProperty]
    private string _searchQuery = "";

    [ObservableProperty]
    private string _selectedSection = T("Все");

    [ObservableProperty]
    private bool _filterOnlyIssues;

    [ObservableProperty]
    private int _countOk;

    [ObservableProperty]
    private int _countWarning;

    [ObservableProperty]
    private int _countMissing;

    [ObservableProperty]
    private int _countError;

    [ObservableProperty]
    private int _countRemediable;

    [ObservableProperty]
    private bool _hasFindings;

    [ObservableProperty]
    private bool _showExportSuccess;

    [ObservableProperty]
    private string _exportSuccessMessage = "";

    public ObservableCollection<AuditFinding> AllFindings { get; } = new();

    public ICollectionView FilteredFindings { get; }

    public ObservableCollection<string> Sections { get; } = new()
    {
        T("Все"),
        T("Система"),
        T("Групповые политики и безопасность"),
        T("Компоненты Windows"),
        T("Обновления Windows"),
        T("Службы и автозагрузка"),
        T("Диски и целостность")
    };

    public AuditViewModel(AuditRunner? runner = null, RemediationEngine? remediation = null, IWindowsUpdateRepairService? wuRepair = null)
    {
        _runner = runner ?? new AuditRunner();
        _remediation = remediation ?? new RemediationEngine();
        _wuRepair = wuRepair ?? new WindowsUpdateRepairService();

        FilteredFindings = CollectionViewSource.GetDefaultView(AllFindings);
        FilteredFindings.Filter = FilterFinding;
    }

    partial void OnSearchQueryChanged(string value) => FilteredFindings.Refresh();
    partial void OnSelectedSectionChanged(string value) => FilteredFindings.Refresh();
    partial void OnFilterOnlyIssuesChanged(bool value) => FilteredFindings.Refresh();

    private bool FilterFinding(object obj)
    {
        if (obj is not AuditFinding f) return false;

        if (SelectedSection != T("Все") && !f.Section.Equals(SelectedSection, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (FilterOnlyIssues && (f.Status == AuditStatus.Ok || f.Status == AuditStatus.Info))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(SearchQuery))
        {
            string q = SearchQuery.Trim();
            bool match = f.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                         f.Value.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                         f.Section.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                         f.Explanation.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                         (f.Recommendation != null && f.Recommendation.Contains(q, StringComparison.OrdinalIgnoreCase));
            if (!match) return false;
        }

        return true;
    }

    private void UpdateFindingCounters()
    {
        CountOk = AllFindings.Count(f => f.Status == AuditStatus.Ok);
        CountWarning = AllFindings.Count(f => f.Status == AuditStatus.Warning);
        CountMissing = AllFindings.Count(f => f.Status == AuditStatus.Missing);
        CountError = AllFindings.Count(f => f.Status == AuditStatus.Error || f.Status == AuditStatus.Problem);
        CountRemediable = AllFindings.Count(IsFixableIssue);
        HasFindings = AllFindings.Count > 0;
        FilteredFindings.Refresh();
    }

    /// <summary>Optional settings (status "Info") and the restart are offered only one by one, never in the batch.</summary>
    private static bool IsFixableIssue(AuditFinding f) =>
        f.IsRemediable && f.FixId != AuditFixes.Reboot && f.Status is (AuditStatus.Warning or AuditStatus.Problem or AuditStatus.Error);

    private async Task RunAuditCoreAsync(bool preserveStatusText, CancellationToken ct)
    {
        string savedStatus = StatusText;
        if (!preserveStatusText)
        {
            StatusText = T("Выполняется аудит настроек Windows...");
        }

        var progress = preserveStatusText
            ? new Progress<string>(_ => { })
            : new Progress<string>(s => StatusText = s);

        var findings = await _runner.RunAllAsync(progress, includeSlow: false, ct).ConfigureAwait(true);

        // The result of the slow DISM check stays until that check runs again.
        if (AllFindings.FirstOrDefault(f => f.Name == IntegrityAndDisksAuditCheck.ComponentStoreName) is { } dism) findings = [.. findings, dism];
        AllFindings.Clear();
        foreach (var item in findings)
        {
            AllFindings.Add(item);
        }

        UpdateFindingCounters();

        StatusText = preserveStatusText
            ? savedStatus
            : T($"Аудит завершен. Проверено параметров: {AllFindings.Count}");
    }

    [RelayCommand(IncludeCancelCommand = true)]
    public async Task RunAuditAsync(CancellationToken ct = default)
    {
        if (IsRunning) return;
        await RunAsync(T("аудит"), changesSystem: false, () => RunAuditCoreAsync(preserveStatusText: false, ct));
    }

    [RelayCommand(IncludeCancelCommand = true)]
    public async Task RemediateFindingAsync(AuditFinding? finding, CancellationToken ct = default)
    {
        if (finding == null || IsRunning) return;

        if (finding.FixId == AuditFixes.Reboot)
        {
            if (!Confirm.Ask(T("Перезагрузить компьютер?"), T("Windows закончит установку обновлений. Сначала сохраните открытые документы: перезагрузка начнётся через 30 секунд."), T("Перезагрузить"))) return;
            await RunAsync(T("перезагрузка"), changesSystem: true, async () => StatusText = (await _remediation.RestartWindowsAsync()).Message);
            return;
        }

        await RemediateAsync([finding], $"{finding.RemediationTitle}?", $"{finding.Explanation} {finding.Recommendation}".Trim(), ct);
    }

    [RelayCommand(IncludeCancelCommand = true)]
    public async Task RemediateAllIssuesAsync(CancellationToken ct = default)
    {
        if (IsRunning) return;
        var remediable = AllFindings.Where(IsFixableIssue).ToList();
        if (remediable.Count == 0)
        {
            StatusText = HasFindings ? T("Нет проблем, которые программа может исправить сама.") : T("Сначала запустите аудит.");
            return;
        }

        await RemediateAsync(remediable, T("Исправить найденные проблемы?"), T($"Будет исправлено параметров: {remediable.Count}."), ct);
    }

    private async Task RemediateAsync(IReadOnlyList<AuditFinding> findings, string title, string message, CancellationToken ct)
    {
        List<string> changes;
        try
        {
            changes = findings.SelectMany(f => _remediation.DescribeChanges(f)).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            StatusText = T($"Не удалось прочитать текущие значения: {ex.Message}");
            return;
        }

        string undo = T("Изменится только то, что перечислено ниже. Прежние значения реестра сохраняются в файл .reg, " +
                            "вернуть их можно в окне «Реестр», в списке резервных копий.");
        if (!Confirm.Ask(title, $"{message}\n\n{undo}", T("Исправить"), changes)) return;

        await RunAsync(T("исправление параметров Windows"), changesSystem: true, async () =>
        {
            var results = await _remediation.RemediateBatchAsync(findings, new Progress<string>(s => StatusText = s), ct).ConfigureAwait(true);
            int done = results.Count(r => r.Success);
            StatusText = done == findings.Count
                ? T($"Готово. Исправлено параметров: {done}.")
                : T($"Исправлено параметров: {done} из {findings.Count}.");
            ResultDetails = string.Join("\n", results.Select(r => r.Message));
            // A repaired component store must not stay in the list as damaged; its own check shows the new state.
            foreach (var (finding, result) in findings.Zip(results))
                if (result.Success && finding.Name == IntegrityAndDisksAuditCheck.ComponentStoreName) AllFindings.Remove(finding);
            if (ct.IsCancellationRequested) ResultDetails += T("\nОстановлено, остальные параметры не изменены.");

            await RunAuditCoreAsync(preserveStatusText: true, CancellationToken.None);
        });
    }

    [RelayCommand(IncludeCancelCommand = true)]
    public async Task RunDismCheckAsync(CancellationToken ct = default)
    {
        if (IsRunning) return;
        await RunAsync(T("проверка DISM"), changesSystem: true, async () =>
        {
            var findings = await new IntegrityAndDisksAuditCheck(isSlow: true).RunAsync(new Progress<string>(s => StatusText = s), ct).ConfigureAwait(true);
            var result = findings.First(f => f.Name == IntegrityAndDisksAuditCheck.ComponentStoreName);
            if (AllFindings.FirstOrDefault(f => f.Name == result.Name) is { } existing) AllFindings.Remove(existing);
            AllFindings.Add(result);

            UpdateFindingCounters();
            StatusText = T($"Проверка DISM: {result.Explanation}");
        });
    }

    [RelayCommand(IncludeCancelCommand = true)]
    public async Task RepairWindowsUpdateRollbackAsync(CancellationToken ct = default)
    {
        if (IsRunning) return;

        WindowsUpdateDiagnosticResult? diagnosis = null;
        await RunAsync(T("диагностика обновлений"), changesSystem: false, async () =>
        {
            diagnosis = await _wuRepair.DiagnoseAsync(new Progress<string>(s => StatusText = s), ct).ConfigureAwait(true);
            StatusText = diagnosis.Summary;
            ResultDetails = string.Join("\n", diagnosis.Issues.Select(i => $"{i.Title}. {i.Description}"));
        });
        if (diagnosis == null) return;

        if (diagnosis.Issues.Any(i => i.Code == "REBOOT_PENDING"))
        {
            StatusText = $"{diagnosis.Summary} {PendingReboot.Advice}";
            return;
        }

        string message = diagnosis.HasRollbackLoopRisk
            ? diagnosis.Summary
            : T("Диагностика не нашла неисправностей. Восстановление имеет смысл, только если обновления не устанавливаются.");
        if (!Confirm.Ask(T("Восстановить Центр обновления?"), T($"{message}\n\nВыполняются только эти шаги:"), T("Восстановить"), WindowsUpdateRepairService.PlannedSteps)) return;

        await RunAsync(T("восстановление Центра обновления"), changesSystem: true, async () =>
        {
            var result = await _wuRepair.RepairRollbackLoopAsync(new Progress<string>(s => StatusText = s), ct).ConfigureAwait(true);
            StatusText = result.Success ? result.Message : T("Восстановление выполнено не полностью.");
            ResultDetails = string.Join("\n", result.StepsCompleted.Select(s => $"✓ {s}").Concat(result.Errors.Select(e => $"✕ {e}")));
            if (result.Success && AllFindings.FirstOrDefault(f => f.Name == IntegrityAndDisksAuditCheck.ComponentStoreName) is { } dism) AllFindings.Remove(dism);

            await RunAuditCoreAsync(preserveStatusText: true, CancellationToken.None);
        });
    }

    /// <summary>One «Стоп» button for whatever is running.</summary>
    [RelayCommand]
    public void Stop()
    {
        RunAuditCancelCommand.Execute(null);
        RemediateFindingCancelCommand.Execute(null);
        RemediateAllIssuesCancelCommand.Execute(null);
        RunDismCheckCancelCommand.Execute(null);
        RepairWindowsUpdateRollbackCancelCommand.Execute(null);
    }

    /// <param name="changesSystem">Such operations never overlap with those of other pages.</param>
    private async Task RunAsync(string name, bool changesSystem, Func<Task> action)
    {
        using var operation = changesSystem ? OperationTracker.TryBegin(name) : null;
        if (changesSystem && operation == null)
        {
            StatusText = OperationTracker.BusyMessage;
            return;
        }

        IsRunning = true;
        ShowExportSuccess = false;
        ResultDetails = "";
        try
        {
            await action();
        }
        catch (OperationCanceledException)
        {
            StatusText = T("Остановлено.");
        }
        catch (Exception ex)
        {
            StatusText = T($"Не удалось выполнить ({name}): {ex.Message}");
            FileLogger.Default.Error($"[AuditViewModel] {name}: {ex}");
        }
        finally
        {
            IsRunning = false;
        }
    }

    [RelayCommand]
    public void ExportHtmlReport()
    {
        if (AllFindings.Count == 0)
        {
            StatusText = T("Сначала запустите аудит для формирования данных отчета.");
            return;
        }

        try
        {
            string outDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            string fileName = $"VibeAmbulance_Audit_Report_{DateTime.Now:yyyyMMdd_HHmmss}.html";
            string fullPath = Path.Combine(outDir, fileName);

            HtmlReportExporter.ExportToHtml(AllFindings.ToList(), fullPath);

            ExportSuccessMessage = T($"Отчет успешно сохранен на Рабочий стол:\n{fileName}");
            ShowExportSuccess = true;
            StatusText = T($"Отчет экспортирован: {fullPath}");

            // Open in default browser
            Process.Start(new ProcessStartInfo(fullPath) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StatusText = T($"Ошибка экспорта отчета: {ex.Message}");
        }
    }
}

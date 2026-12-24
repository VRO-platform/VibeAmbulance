namespace VibeAmbulance.Features.Audit.Engine;

public enum AuditStatus { Ok, Info, Warning, Problem, Missing, Error }

/// <param name="FixId">The fix for this finding (<see cref="AuditFixes"/>); set only when there is something to fix.</param>
public sealed record AuditFinding(
    string Section,
    string Name,
    string Value,
    AuditStatus Status,
    string Explanation,
    string? Recommendation = null,
    string? FixId = null)
{
    public string StatusText => Status switch
    {
        AuditStatus.Ok => T("В норме"),
        AuditStatus.Info => T("Инфо"),
        AuditStatus.Warning => T("Внимание"),
        AuditStatus.Missing => T("Отсутствует"),
        AuditStatus.Problem => T("Проблема"),
        AuditStatus.Error => T("Ошибка"),
        _ => Status.ToString()
    };

    public bool HasRecommendation => !string.IsNullOrWhiteSpace(Recommendation);
    public string FormattedExplanation => HasRecommendation ? T($"{Explanation}\nСовет: {Recommendation}") : Explanation;
    public bool IsRemediable => RemediationEngine.CanRemediate(this);
    public string ActionText => FixId == AuditFixes.Reboot ? T("Перезагрузить…") : T("Исправить…");
    public string RemediationTitle => RemediationEngine.GetRemediationTitle(this);
}

/// <summary>A read-only audit check. Audit must never modify policies, registry or services.</summary>
public interface IAuditCheck
{
    /// <summary>"Система", "Обновления", "Групповые политики", "Компоненты", "Службы", "Автозагрузка", "Целостность и диски".</summary>
    string Section { get; }
    /// <summary>SFC/DISM — run only via a separate button.</summary>
    bool IsSlow { get; }
    Task<IReadOnlyList<AuditFinding>> RunAsync(IProgress<string> log, CancellationToken ct);
}

using CommunityToolkit.Mvvm.ComponentModel;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.SystemSecurity.Models;

/// <summary>
/// Major categories of system and security checks.
/// </summary>
public enum SystemSecurityCategory
{
    Registry,            // Реестр (неверные ключи, DLL, AppPaths, MUI)
    Network,             // Сеть и безопасность (порты, брандмауэр, hosts, общие папки)
    TasksAndProcesses,   // Планировщик задач и процессы
    ServicesAndStartup,  // Службы и автозагрузка
    AuditAndPolicies,    // Аудит Windows, целостность, UAC, обновления, Defender
    Components,          // Компоненты Windows и UWP-приложения
    AgentAccess,         // После ИИ-агентов: что доступно другим компьютерам
    AgentProtection,     // После ИИ-агентов: ослабленная защита Windows
    AgentRights,         // После ИИ-агентов: что агентам разрешено без вопросов
    AgentSecrets,        // После ИИ-агентов: ключи и пароли в открытом виде
    AgentLeftovers       // После ИИ-агентов: забытые программы, задачи и автозагрузка
}

/// <summary>
/// Severity / Risk level of a security finding.
/// </summary>
public enum SecuritySeverity
{
    Critical,        // Критично (опасность, открытые уязвимости, маскировка под систему)
    Warning,         // Предупреждение (подозрительный запуск, отключенный фаервол, недействительные ключи)
    Recommendation,  // Рекомендация (оптимизация, телеметрия, bloatware)
    Info             // Информационное замечание
}

/// <summary>
/// Result of checking one file or port.
/// </summary>
public enum SecurityThreatVerdict
{
    Safe,            // Подпись действительна или порт закрыт для сети
    Unverified,      // Издатель не подтверждён, но признаков угрозы нет
    Suspicious,      // Есть настораживающие признаки
    Malicious        // Явный обман: чужое системное имя, двойное расширение
}

/// <summary>
/// Report shown in the file check window.
/// </summary>
public sealed record SecurityVerificationReport
{
    public required string Target { get; init; }
    public string? FilePath { get; init; }
    public bool Exists { get; init; }
    public long FileSizeBytes { get; init; }
    public string? Sha256Hash { get; init; }
    public string? Md5Hash { get; init; }
    /// <summary>Null when there is no file to check.</summary>
    public SignatureInfo? Signature { get; init; }
    public bool IsSystemMasquerading { get; init; }
    public bool HasDoubleExtension { get; init; }
    public double EntropyScore { get; init; }
    public bool IsPacked { get; init; }
    public SecurityThreatVerdict Verdict { get; init; }
    public IReadOnlyList<string> Findings { get; init; } = [];
    public string ActionableAdvice { get; init; } = "";
}

/// <summary>
/// A single unified security/system issue presented to the user.
/// </summary>
public partial class SystemSecurityIssue : ObservableObject
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public SystemSecurityCategory Category { get; init; }
    public SecuritySeverity Severity { get; init; }
    public string Title { get; init; } = "";
    public string Target { get; init; } = "";
    public string Details { get; init; } = "";
    public string ActionableAdvice { get; init; } = "";
    public bool CanVerify { get; init; }
    public bool CanFix { get; init; }
    public string FixActionName { get; init; } = T("Исправить");
    public object? RawItem { get; init; }

    /// <summary>What «Подробнее» checks when it is not the thing that gets fixed.</summary>
    public object? VerifyItem { get; init; }

    /// <summary>Nothing is selected in advance: the user decides what to change.</summary>
    [ObservableProperty]
    private bool _isSelected;

    [ObservableProperty]
    private bool _isFixed;

    [ObservableProperty]
    private string _fixStatusMessage = "";

    /// <summary>Set when the same finding was not there at the previous check.</summary>
    [ObservableProperty]
    private bool _isNew;

    public string CategoryDisplayName => NameOf(Category);

    public static string NameOf(SystemSecurityCategory category) => category switch
    {
        SystemSecurityCategory.Registry => T("Реестр"),
        SystemSecurityCategory.Network => T("Сеть"),
        SystemSecurityCategory.TasksAndProcesses => T("Задачи и процессы"),
        SystemSecurityCategory.ServicesAndStartup => T("Службы и автозагрузка"),
        SystemSecurityCategory.AuditAndPolicies => T("Настройки Windows"),
        SystemSecurityCategory.Components => T("Компоненты"),
        SystemSecurityCategory.AgentAccess => T("Открытый доступ"),
        SystemSecurityCategory.AgentProtection => T("Защита Windows"),
        SystemSecurityCategory.AgentRights => T("Права агентов"),
        SystemSecurityCategory.AgentSecrets => T("Ключи и пароли"),
        SystemSecurityCategory.AgentLeftovers => T("Забытое"),
        _ => T("Система")
    };

    public string SeverityDisplayName => Severity switch
    {
        SecuritySeverity.Critical => T("Критично"),
        SecuritySeverity.Warning => T("Внимание"),
        SecuritySeverity.Recommendation => T("Совет"),
        _ => T("Инфо")
    };

    public string SeverityBadgeBrush => Severity switch
    {
        SecuritySeverity.Critical => "#FF8585",
        SecuritySeverity.Warning => "#FCE100",
        SecuritySeverity.Recommendation => "#4CC2FF",
        _ => "#A0A0A0"
    };
}

/// <summary>One area of the check, shown as a card that opens its tool.</summary>
public sealed partial class SecurityDirection(string title, string icon, string? tool, params SystemSecurityCategory[] categories) : ObservableObject
{
    public string Title { get; } = title;
    public string Icon { get; } = icon;
    /// <summary>Null: the tile has no separate tool and filters the list instead.</summary>
    public string? Tool { get; } = tool;
    public string Hint => Tool is null ? T("Показать только эти замечания") : T("Открыть инструмент в отдельном окне");
    public IReadOnlyList<SystemSecurityCategory> Categories { get; } = categories;

    /// <summary>Number of open findings; null until the area has been checked completely.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    [NotifyPropertyChangedFor(nameof(IsOk))]
    private int? _count;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    private bool _hasFailed;

    public bool? IsOk => Count is { } count ? count == 0 : null;

    public string StatusText => (HasFailed, Count) switch
    {
        (true, _) => T("Не удалось проверить"),
        (_, null) => T("Не проверялось"),
        (_, 0) => T("Замечаний нет"),
        _ => T($"Замечаний: {Count}")
    };
}

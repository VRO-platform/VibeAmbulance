using VibeAmbulance.Features.SystemTasks.Models;

namespace VibeAmbulance.Features.SystemTasks.Engine;

public sealed record ProcessInfoItem(
    int Pid,
    string Name,
    double RamMb,
    double CpuPercent,
    string Company,
    string Description,
    string Path,
    bool IsElevated,
    bool IsSuspicious,
    string SuspiciousReason,
    ThreatAssessment? Threat = null,
    DateTime? StartTime = null)
{
    public string DisplayRam => T($"{RamMb:F1} МБ");
    public string DisplayCpu => $"{CpuPercent:F1}%";

    public ThreatLevel ThreatLevel => Threat?.Level ?? (IsSuspicious ? ThreatLevel.Suspicious : ThreatLevel.Safe);
    public bool IsDangerous => ThreatLevel == ThreatLevel.Dangerous;
    public bool IsSuspiciousLevel => ThreatLevel == ThreatLevel.Suspicious;
    public bool IsVerifiedVendor => ThreatLevel == ThreatLevel.VerifiedVendor;
    public bool IsSafeLevel => ThreatLevel == ThreatLevel.Safe;
    public bool IsInfoLevel => ThreatLevel == ThreatLevel.Info;

    public string SecurityBadgeText => ThreatLevel switch
    {
        ThreatLevel.Dangerous => T("ОПАСНОСТЬ"),
        ThreatLevel.Suspicious => T("ПОДОЗРИТЕЛЬНЫЙ"),
        ThreatLevel.VerifiedVendor => T("ПРОВЕРЕН"),
        ThreatLevel.Info => T("Не проверен"),
        _ => T("Безопасно")
    };

    public string SecurityTooltip => !string.IsNullOrEmpty(Threat?.Rationale) ? Threat.Rationale : SuspiciousReason;
}

public sealed record ServiceInfoItem(
    string Name,
    string DisplayName,
    string Status,
    bool IsRunning,
    string StartType,
    string BinaryPath,
    bool IsMicrosoftService,
    ServiceThreatAssessment? Threat = null)
{
    public bool HasUnquotedPathVulnerability => Threat?.HasUnquotedPathVulnerability ?? false;
    public bool IsServiceDangerous => Threat?.Level == ThreatLevel.Dangerous;
    public bool HasSecurityIssue => Threat?.IsVulnerable ?? false;
    public bool IsServiceSuspicious => HasSecurityIssue && !IsServiceDangerous;

    /// <summary>Windows or its protection stops working without this service, so it cannot be stopped or disabled here.</summary>
    public bool IsProtected => ServicesManager.IsProtectedService(Name);

    public string SecurityBadgeText => Threat switch
    {
        { Level: ThreatLevel.Dangerous } => T("ОПАСНОСТЬ"),
        { HasUnquotedPathVulnerability: true } => T("Путь без кавычек"),
        { Level: ThreatLevel.Suspicious } => T("Подозрительная"),
        _ => T("Норма")
    };
    public string SecurityTooltip => !string.IsNullOrEmpty(Threat?.Rationale)
        ? Threat.Rationale
        : (HasUnquotedPathVulnerability ? Threat?.RemediationSuggestion ?? T("Путь службы записан без кавычек") : T("Замечаний нет"));
};

public enum StartupSourceType
{
    RegistryHkcu,
    RegistryHklm,
    UserStartupFolder,
    CommonStartupFolder
}

/// <param name="IsLegacyDisabled">Disabled by an old version of this program (Run-Disabled key or ".disabled" file), not by Windows.</param>
public sealed record StartupInfoItem(
    string Name,
    string Command,
    string Location,
    string ExePath,
    bool Exists,
    bool IsEnabled,
    StartupSourceType SourceType,
    bool IsLegacyDisabled = false)
{
    public string LocationText => SourceType switch
    {
        StartupSourceType.RegistryHkcu => T("Реестр, только для вас"),
        StartupSourceType.RegistryHklm => T("Реестр, для всех"),
        StartupSourceType.UserStartupFolder => T("Папка, только для вас"),
        _ => T("Папка, для всех")
    };

    /// <summary>Text of the button that switches the item.</summary>
    public string ToggleText => IsEnabled ? T("Отключить") : T("Включить");

    public bool IsInvalidOrMissing => !Exists;
    public string StatusBadgeText => !Exists ? T("Недействительно (файл не найден)") : (IsEnabled ? T("Включено") : T("Отключено"));
}

public sealed record ScheduledTaskInfoItem(
    string TaskName,
    string Status,
    bool IsEnabled,
    string NextRunTime,
    string Action,
    string Author,
    bool IsTelemetryTask)
{
    /// <summary>The name without its folder: most folders start with the same "\Microsoft\Windows\".</summary>
    public string ShortName => TaskName[(TaskName.LastIndexOf('\\') + 1)..];

    /// <summary>Text of the button that switches the task.</summary>
    public string ToggleText => IsEnabled ? T("Отключить") : T("Включить");
}

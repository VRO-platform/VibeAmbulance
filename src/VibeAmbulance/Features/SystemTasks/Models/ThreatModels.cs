namespace VibeAmbulance.Features.SystemTasks.Models;

/// <summary>
/// Threat severity classification for processes, services, memory, and scheduled items.
/// </summary>
public enum ThreatLevel
{
    /// <summary>
    /// Confirmed safe legitimate core Windows process or standard software.
    /// </summary>
    Safe,

    /// <summary>
    /// The file has a digital signature that Windows trusts.
    /// </summary>
    VerifiedVendor,

    /// <summary>
    /// Nothing bad was found, but the origin of the program is not proven (for example, no signature).
    /// </summary>
    Info,

    /// <summary>
    /// Suspicious behavior, path, configuration, or potential security risk requiring review.
    /// </summary>
    Suspicious,

    /// <summary>
    /// Confirmed high-risk indicator: masquerading core system binary, code injection, weaponized CLI, or trojan disguise.
    /// </summary>
    Dangerous
}

/// <summary>
/// Detailed evaluation result for an operating system process.
/// </summary>
public sealed record ThreatAssessment(
    ThreatLevel Level,
    string ProcessName,
    string Rationale,
    bool IsMasquerading = false,
    string MatchedCategory = "",
    string DetailedEvidence = "")
{
    public bool IsSafe => Level is ThreatLevel.Safe or ThreatLevel.VerifiedVendor;
    public bool IsThreat => Level is ThreatLevel.Suspicious or ThreatLevel.Dangerous;
    public bool IsDangerous => Level == ThreatLevel.Dangerous;
    public bool IsSuspicious => Level == ThreatLevel.Suspicious;
}

/// <summary>
/// Detailed evaluation result for a Windows service, including CWE-428 Unquoted Service Path detection.
/// </summary>
public sealed record ServiceThreatAssessment(
    ThreatLevel Level,
    string ServiceName,
    string DisplayName,
    string BinaryPath,
    bool HasUnquotedPathVulnerability,
    string VulnerableUnquotedPath,
    string Rationale,
    string RemediationSuggestion = "")
{
    public bool IsSafe => Level is ThreatLevel.Safe or ThreatLevel.VerifiedVendor;
    public bool IsVulnerable => HasUnquotedPathVulnerability || Level is ThreatLevel.Suspicious or ThreatLevel.Dangerous;
}

/// <summary>
/// Category of active in-memory, execution, or behavioral malware threat.
/// </summary>
public enum ActiveThreatType
{
    /// <summary>
    /// Executable memory that does not belong to any file, in a program that does not generate code itself.
    /// </summary>
    InjectedExecutableMemory,

    /// <summary>
    /// Abnormal parent-child process relationship (e.g. lsass.exe spawned by non-wininit or cmd/powershell).
    /// </summary>
    ParentProcessAnomaly,

    /// <summary>
    /// Obfuscated, encoded, or weaponized command line arguments (encoded PowerShell, hidden flags, download cradles).
    /// </summary>
    SuspiciousCommandLine,

    /// <summary>
    /// Core Windows system binary name running from an unauthorized non-system directory.
    /// </summary>
    MasqueradingSystemProcess,

    /// <summary>
    /// Headless process or masquerading system service establishing outbound network connections.
    /// </summary>
    SuspiciousNetworkOutbound,

    /// <summary>
    /// Service binary path with spaces not enclosed in quotes (CWE-428 Local Privilege Escalation).
    /// </summary>
    UnquotedServicePath,

    /// <summary>
    /// Executable file hiding behind deceptive double extension (e.g. document.pdf.exe).
    /// </summary>
    DoubleExtensionDeception,

    /// <summary>
    /// The main module in memory is not the file that the process was started from (process hollowing).
    /// </summary>
    ReplacedMainModule,

    /// <summary>
    /// The file itself raises questions: changed after signing or started from a temporary folder.
    /// </summary>
    UntrustedFile
}

/// <summary>
/// Structured incident item produced by active in-memory and behavioral scanners.
/// </summary>
public sealed record ActiveThreatItem(
    ThreatLevel Level,
    ActiveThreatType ThreatType,
    int TargetPid,
    string ProcessName,
    string Evidence,
    string RecommendedAction,
    DateTime DetectedAt = default,
    DateTime? ProcessStartTime = null)
{
    public DateTime Timestamp { get; init; } = DetectedAt == default ? DateTime.UtcNow : DetectedAt;

    public bool IsDangerous => Level == ThreatLevel.Dangerous;
    public bool IsSuspicious => Level == ThreatLevel.Suspicious;

    public string LevelBadgeText => Level switch
    {
        ThreatLevel.Dangerous => T("ОПАСНОСТЬ"),
        ThreatLevel.Suspicious => T("ПОДОЗРИТЕЛЬНО"),
        ThreatLevel.VerifiedVendor => T("ПРОВЕРЕН"),
        ThreatLevel.Safe => T("БЕЗОПАСНО"),
        _ => T("К СВЕДЕНИЮ")
    };

    public string ThreatTypeName => ThreatType switch
    {
        ActiveThreatType.InjectedExecutableMemory => T("Посторонний код в памяти"),
        ActiveThreatType.ParentProcessAnomaly => T("Необычный родительский процесс"),
        ActiveThreatType.SuspiciousCommandLine => T("Необычная команда запуска"),
        ActiveThreatType.MasqueradingSystemProcess => T("Маскировка под системный процесс"),
        ActiveThreatType.SuspiciousNetworkOutbound => T("Сетевое соединение"),
        ActiveThreatType.UnquotedServicePath => T("Путь службы без кавычек"),
        ActiveThreatType.DoubleExtensionDeception => T("Двойное расширение файла"),
        ActiveThreatType.ReplacedMainModule => T("Подмена программы в памяти"),
        ActiveThreatType.UntrustedFile => T("Файл программы"),
        _ => T("Другое")
    };
}

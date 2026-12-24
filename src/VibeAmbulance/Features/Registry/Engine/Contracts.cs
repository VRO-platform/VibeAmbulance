using Microsoft.Win32;

namespace VibeAmbulance.Features.RegistryCleaner.Engine;

public enum RegistryIssueCategory
{
    MissingSharedDll,
    InvalidAppPath,
    DeadUninstallEntry,
    ObsoleteStartup,
    ObsoleteFileAssociation,
    InvalidMuiCache,
    /// <summary>A setting changed by the audit; only used to save its previous value, never found by the scanner.</summary>
    PolicyChange
}

public enum RegistryTargetType
{
    Value,
    Key
}

public sealed record RegistryIssue(
    Guid Id,
    RegistryIssueCategory Category,
    string CategoryName,
    RegistryHive Hive,
    RegistryView View,
    string KeyPath,
    string? ValueName,
    RegistryTargetType TargetType,
    string Details,
    string OriginalValuePreview)
{
    public string HiveName => Hive switch
    {
        RegistryHive.LocalMachine => "HKLM",
        RegistryHive.CurrentUser => "HKCU",
        RegistryHive.ClassesRoot => "HKCR",
        _ => Hive.ToString()
    };

    public string FullKeyPath => $"{HiveName}\\{KeyPath}";

    public string DisplayTarget => TargetType == RegistryTargetType.Key
        ? FullKeyPath
        : $"{FullKeyPath} → {(string.IsNullOrEmpty(ValueName) ? T("(По умолчанию)") : $"«{ValueName}»")}";
}

/// <param name="BackupPath">The .reg file with everything that was deleted; null when nothing could be saved (and so nothing was changed).</param>
public sealed record RegistryFixResult(
    int FixedCount,
    int FailedCount,
    string? BackupPath,
    IReadOnlyList<string> Errors,
    IReadOnlySet<Guid>? FixedIssueIds = null);

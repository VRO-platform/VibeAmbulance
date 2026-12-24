using CommunityToolkit.Mvvm.ComponentModel;

namespace VibeAmbulance.Features.Components.Engine;

public enum FeatureState
{
    /// <summary>Windows did not report the state.</summary>
    Unknown,
    /// <summary>This edition of Windows does not have the feature.</summary>
    NotAvailable,
    Disabled,
    Enabled,
    /// <summary>Will be on after the restart.</summary>
    EnablePending,
    /// <summary>Will be off after the restart.</summary>
    DisablePending,
}

public partial class OptionalFeatureItem : ObservableObject
{
    public string FeatureName { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public string Description { get; init; } = "";
    public string Category { get; init; } = "";
    public bool IsDeprecated { get; init; }
    public bool IsDangerous { get; init; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEnabled), nameof(State), nameof(CanEnable), nameof(CanDisable))]
    private FeatureState _currentState;

    public bool IsEnabled => CurrentState is FeatureState.Enabled or FeatureState.EnablePending;
    public bool CanEnable => CurrentState == FeatureState.Disabled;
    public bool CanDisable => CurrentState == FeatureState.Enabled;

    public string State => CurrentState switch
    {
        FeatureState.Enabled => T("Включён"),
        FeatureState.Disabled => T("Отключён"),
        FeatureState.EnablePending => T("Включится после перезагрузки"),
        FeatureState.DisablePending => T("Отключится после перезагрузки"),
        FeatureState.NotAvailable => T("Нет в этой Windows"),
        _ => T("Не удалось определить"),
    };
}

public sealed record VcRuntimeItem(
    string Name,
    string Architecture,
    string Version,
    string Publisher,
    bool IsInstalled,
    string? InstallDate = null,
    string? DownloadUrl = null,
    string? SilentArgs = null)
{
    public bool CanDownload => !IsInstalled && !string.IsNullOrEmpty(DownloadUrl);
    public string StatusText => IsInstalled ? T("Установлена") : T("Не установлена");
}

public sealed class DownloadableComponentItem
{
    public string Id { get; init; } = "";
    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public string Architecture { get; init; } = "";
    public string SizeEstimate { get; init; } = "";
    public bool IsInstalled { get; init; }
    public bool CanInstall { get; init; }
    public string StatusText => IsInstalled ? T("Установлено") : T("Не установлено");
    public string ActionText => IsInstalled ? T("Установить заново") : T("Установить");
}

public partial class BloatwareAppItem : ObservableObject
{
    public string Id { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public string PackageName { get; init; } = "";
    /// <summary>Hash of the publisher that Windows adds to the package name; this one is Microsoft's own apps.</summary>
    public string PublisherId { get; init; } = "8wekyb3d8bbwe";
    public string PackageFamilyName => $"{PackageName}_{PublisherId}";
    public string? PackageFullName { get; init; }
    public string Category { get; init; } = "";
    public string Description { get; init; } = "";

    [ObservableProperty]
    private bool _isInstalled;

    [ObservableProperty]
    private bool _isSelected;
}

public sealed record ComponentActionResult(
    bool Success,
    string Message,
    string? Details = null)
{
    /// <summary>State of the Windows feature read again after the change.</summary>
    public FeatureState NewState { get; init; }
    public bool NeedsRestart { get; init; }
}


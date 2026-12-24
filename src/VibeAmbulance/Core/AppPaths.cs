namespace VibeAmbulance.Core;

/// <summary>Well-known application folders under %LOCALAPPDATA%\VibeAmbulance.</summary>
public static class AppPaths
{
    public static string DataDirectory { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VibeAmbulance");

    public static string LogsDirectory { get; } = Path.Combine(DataDirectory, "logs");

    public static string SettingsFile { get; } = Path.Combine(DataDirectory, "settings.json");

    public static string RegistryBackupsDirectory { get; } = Path.Combine(DataDirectory, "backups", "registry");
}


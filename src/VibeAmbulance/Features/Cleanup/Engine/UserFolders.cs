using Microsoft.Win32;

namespace VibeAmbulance.Features.Cleanup.Engine;

/// <summary>Personal folders of the user, at the place where Windows really keeps them (another disk, OneDrive…).</summary>
internal static class UserFolders
{
    public static string Downloads
    {
        get
        {
            try
            {
                // .NET has no SpecialFolder for Downloads; this is its known-folder GUID.
                if (Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
                        "{374DE290-123F-4565-9164-39C4925E467B}", null) is string moved && Path.IsPathFullyQualified(moved))
                    return moved;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }

            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        }
    }

    /// <summary>Downloads, Documents, Desktop, Videos, Music, Pictures: those that exist.</summary>
    public static IReadOnlyList<string> Existing => new[]
        {
            Downloads,
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.MyVideos),
            Environment.GetFolderPath(Environment.SpecialFolder.MyMusic),
            Environment.GetFolderPath(Environment.SpecialFolder.MyPictures)
        }
        .Where(Directory.Exists)
        .Select(p => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)))
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToList();
}

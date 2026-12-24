using System.Security.Principal;

namespace VibeAmbulance.Core;

public static class AdminHelper
{
    private static readonly Lazy<bool> Elevated = new(() =>
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    });

    /// <summary>True when the process runs with an elevated administrator token.</summary>
    public static bool IsElevated => Elevated.Value;
}

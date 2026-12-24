using System.Reflection;

namespace VibeAmbulance.Core;

/// <summary>The one source of the program version: &lt;Version&gt; in VibeAmbulance.csproj.</summary>
public static class AppInfo
{
    public static string Version { get; } =
        typeof(AppInfo).Assembly.GetName().Version is { } v ? v.ToString(3) : "—";

    public static string Copyright { get; } =
        typeof(AppInfo).Assembly.GetCustomAttribute<AssemblyCopyrightAttribute>()?.Copyright ?? "";
}

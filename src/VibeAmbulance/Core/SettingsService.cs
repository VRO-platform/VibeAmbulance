using System.Text.Json;
using System.Text.Json.Serialization;

namespace VibeAmbulance.Core;

public sealed class AppSettings
{
    /// <summary>
    /// Global exclusions. Entries may contain environment variables (%LOCALAPPDATA%) and are matched
    /// as path prefixes (the folder itself and everything below it).
    /// </summary>
    public List<string> Exclusions { get; set; } = [];

    /// <summary>"ru", "en" or null for the language of Windows.</summary>
    public string? Language { get; set; }

    /// <summary>Minimum age of files in Temp folders before they may be deleted (SPEC: 1 hour).</summary>
    public int TempMinAgeMinutes { get; set; } = 60;
}

/// <summary>Loads and saves <see cref="AppSettings"/> as JSON (default: %LOCALAPPDATA%\VibeAmbulance\settings.json).</summary>
public sealed class SettingsService
{
    /// <summary>Working folder of Claude Code: protected by default on computers that have it.</summary>
    public const string DefaultClaudeExclusion = @"%LOCALAPPDATA%\Temp\claude";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    private static readonly Lazy<SettingsService> DefaultInstance = new(() => new SettingsService(AppPaths.SettingsFile, FileLogger.Default));
    public static SettingsService Default => DefaultInstance.Value;

    private readonly object _sync = new();
    private readonly ILogger? _logger;

    public SettingsService(string filePath, ILogger? logger = null)
    {
        FilePath = filePath;
        _logger = logger;
        Current = Load();
    }

    public string FilePath { get; }

    public AppSettings Current { get; private set; }

    public event EventHandler? Changed;

    public static AppSettings CreateDefaults() => new()
    {
        Exclusions = Directory.Exists(Environment.ExpandEnvironmentVariables(DefaultClaudeExclusion)) ? [DefaultClaudeExclusion] : [],
    };

    /// <summary>Reads the file; returns defaults if it is missing or corrupt (a corrupt file is backed up as .bak).</summary>
    public AppSettings Load()
    {
        lock (_sync)
        {
            try
            {
                if (!File.Exists(FilePath))
                    return Current = CreateDefaults();

                var loaded = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath), JsonOptions) ?? CreateDefaults();
                loaded.Exclusions = Normalize(loaded.Exclusions ?? []);
                if (loaded.TempMinAgeMinutes < 0) loaded.TempMinAgeMinutes = 60;
                return Current = loaded;
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
            {
                _logger?.Warning(T($"Не удалось прочитать настройки {FilePath}, используются значения по умолчанию"), ex);
                try { if (File.Exists(FilePath)) File.Copy(FilePath, FilePath + ".bak", overwrite: true); } catch { /* best effort */ }
                return Current = CreateDefaults();
            }
        }
    }

    /// <summary>Returns false when the file could not be written; the new settings still apply until the program closes.</summary>
    public bool Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        bool saved = true;
        lock (_sync)
        {
            settings.Exclusions = Normalize(settings.Exclusions);
            Current = settings;
            try
            {
                string? dir = Path.GetDirectoryName(FilePath);
                if (!string.IsNullOrEmpty(dir))
                    Directory.CreateDirectory(dir);
                // Write to a temp file first so a crash never leaves a half-written settings.json.
                string tmp = FilePath + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(settings, JsonOptions));
                File.Move(tmp, FilePath, overwrite: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger?.Warning(T($"Не удалось сохранить настройки {FilePath}"), ex);
                saved = false;
            }
        }
        Changed?.Invoke(this, EventArgs.Empty);
        return saved;
    }

    /// <summary>Exclusions with environment variables expanded and full paths normalized, without trailing separators.</summary>
    public IReadOnlyList<string> GetExpandedExclusions() => ExpandExclusions(Current.Exclusions);

    public static IReadOnlyList<string> ExpandExclusions(IEnumerable<string> exclusions)
    {
        var result = new List<string>();
        foreach (var raw in exclusions)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            try
            {
                var full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(raw.Trim()));
                result.Add(Path.TrimEndingDirectorySeparator(full));
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                // Invalid entry — ignore it rather than failing the whole cleanup.
            }
        }
        return result.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>True if <paramref name="path"/> equals an exclusion or lies inside one (case-insensitive, segment-aware).</summary>
    public static bool IsExcluded(string path, IEnumerable<string> expandedExclusions)
    {
        if (string.IsNullOrEmpty(path)) return false;
        string full;
        try { full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)); }
        catch { return false; }

        foreach (var ex in expandedExclusions)
        {
            if (full.Equals(ex, StringComparison.OrdinalIgnoreCase)) return true;
            if (full.Length > ex.Length
                && full.StartsWith(ex, StringComparison.OrdinalIgnoreCase)
                && (full[ex.Length] == Path.DirectorySeparatorChar || ex.EndsWith(Path.DirectorySeparatorChar)))
                return true;
        }
        return false;
    }

    private static List<string> Normalize(IEnumerable<string> items) => items
        .Where(s => !string.IsNullOrWhiteSpace(s))
        .Select(s => s.Trim())
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToList();
}

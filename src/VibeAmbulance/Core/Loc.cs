using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Windows.Markup;

namespace VibeAmbulance.Core;

/// <summary>
/// Language of the interface. The code holds the Russian texts inside <c>T("…")</c>, Assets/en.json holds the English
/// ones under the same Russian text. LocalizationTests fail when a text has no translation.
/// </summary>
public static class Loc
{
    public const string Russian = "ru", English = "en";

    private static IReadOnlyDictionary<string, string> _translations = new Dictionary<string, string>();

    public static string Language { get; private set; } = Russian;

    /// <summary>Numbers and dates follow the language of the interface: "1,200" next to Russian words would read as 1.2</summary>
    public static CultureInfo Culture { get; private set; } = CultureInfo.GetCultureInfo("ru-RU");

    /// <summary>Called once, before the first window: texts already shown do not change.</summary>
    /// <param name="language">Null means the language of Windows.</param>
    public static void Use(string? language)
    {
        Language = Resolve(language);
        Culture = CultureInfo.GetCultureInfo(Language == Russian ? "ru-RU" : "en-US");
        _translations = Language == Russian ? new Dictionary<string, string>() : ReadTranslations();
    }

    internal static string Resolve(string? language) => language is Russian or English ? language
        : CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == Russian ? Russian : English;

    internal static Dictionary<string, string> ReadTranslations()
    {
        using var stream = typeof(Loc).Assembly.GetManifestResourceStream("en.json")!;
        return JsonSerializer.Deserialize<Dictionary<string, string>>(stream)!;
    }

    public static string T(string russian) => _translations.GetValueOrDefault(russian, russian);

    /// <summary>For <c>T($"Порт {port} открыт")</c>: the key is "Порт {0} открыт".</summary>
    public static string T(Template text) => string.Format(CultureInfo.CurrentCulture, T(text.Key), text.Values);

    [InterpolatedStringHandler]
    public readonly struct Template(int literalLength, int formattedCount)
    {
        private readonly StringBuilder _key = new(literalLength + formattedCount * 3);
        private readonly List<object?> _values = new(formattedCount);

        public string Key => _key.ToString();
        public object?[] Values => [.. _values];

        public void AppendLiteral(string text) => _key.Append(text.Replace("{", "{{").Replace("}", "}}"));

        public void AppendFormatted<TValue>(TValue value, string? format = null)
        {
            _key.Append('{').Append(_values.Count).Append(format is null ? "" : ":" + format).Append('}');
            _values.Add(value);
        }
    }
}

/// <summary>The same for XAML: <c>Text="{core:T 'Настройки'}"</c>.</summary>
public sealed class TExtension(string text) : MarkupExtension
{
    [ConstructorArgument("text")]
    public string Text { get; } = text;

    public override object ProvideValue(IServiceProvider serviceProvider) => Loc.T(Text);
}

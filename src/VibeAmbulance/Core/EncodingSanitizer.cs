using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace VibeAmbulance.Core;

/// <summary>
/// Eliminates mojibake, resolves Windows indirect resource strings (@dll,-id),
/// and repairs encodings (UTF-8 in 1251, CP866 in 1251, CP866 in CP437).
/// </summary>
public static class EncodingSanitizer
{
    private static readonly Encoding Windows1251;
    private static readonly Encoding Windows1251Strict;
    private static readonly Encoding Cp866;
    private static readonly Encoding Cp866Strict;
    private static readonly Encoding Cp437;
    private static readonly Encoding Cp437Strict;
    private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, throwOnInvalidBytes: true);

    static EncodingSanitizer()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        Windows1251 = Encoding.GetEncoding(1251);
        Windows1251Strict = Encoding.GetEncoding(1251, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
        Cp866 = Encoding.GetEncoding(866);
        Cp866Strict = Encoding.GetEncoding(866, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
        Cp437 = Encoding.GetEncoding(437);
        Cp437Strict = Encoding.GetEncoding(437, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
    }

    [DllImport("shlwapi.dll", BestFitMapping = false, CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = false, ThrowOnUnmappableChar = true)]
    private static extern int SHLoadIndirectString(string pszSource, StringBuilder pszOutBuf, int cchOutBuf, IntPtr ppvReserved);

    /// <summary>
    /// Master sanitization pipeline: fixes mojibake, indirect resource pointers,
    /// null bytes, and unprintable control characters.
    /// </summary>
    public static string Sanitize(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        string text = input.Trim('\0', '\uFEFF', ' ', '\r', '\n');
        if (text.Length == 0)
            return string.Empty;

        // 1. Resolve Windows indirect resource string (@%SystemRoot%\system32\... or @shell32.dll,-123)
        if (text.StartsWith('@'))
        {
            text = ResolveIndirectString(text);
        }

        // 2. Fix mojibake / corrupted Cyrillic sequences
        text = FixMojibake(text);

        // 3. Remove embedded nulls and control characters (except common punctuation and whitespace)
        text = text.Replace('\0', ' ');
        text = Regex.Replace(text, @"[\u0001-\u0008\u000B\u000C\u000E-\u001F]", " ").Trim();

        return text;
    }

    /// <summary>
    /// Attempts to resolve Windows indirect strings like @%SystemRoot%\system32\shell32.dll,-21787.
    /// Falls back to cleaned string if resolution fails.
    /// </summary>
    public static string ResolveIndirectString(string source)
    {
        if (string.IsNullOrWhiteSpace(source) || !source.StartsWith('@'))
            return source ?? string.Empty;

        try
        {
            var sb = new StringBuilder(1024);
            int hr = SHLoadIndirectString(source, sb, sb.Capacity, IntPtr.Zero);
            if (hr == 0 && sb.Length > 0)
            {
                return sb.ToString().Trim();
            }
        }
        catch
        {
            // Fallback
        }

        // Clean fallback: strip @ and resource id if possible
        int commaIdx = source.LastIndexOf(',');
        if (commaIdx > 1)
        {
            string candidate = source.Substring(1, commaIdx - 1).Trim();
            string fileName = Path.GetFileNameWithoutExtension(candidate);
            return !string.IsNullOrEmpty(fileName) ? fileName : source;
        }

        return source.TrimStart('@');
    }

    /// <summary>
    /// Detects and repairs corrupted text where Cyrillic was decoded using the wrong code page.
    /// Guarantees that already-valid Russian text (including punctuation like —, «, », №, ©, ®) is never corrupted.
    /// </summary>
    public static string FixMojibake(string text)
    {
        if (string.IsNullOrEmpty(text))
            return string.Empty;

        int origRussian = CountRussianLetters(text);

        // Case A: UTF-8 decoded as Windows-1251 (e.g. "РџРѕР»СЊР·РѕРІР°С‚РµР»Рё" -> "Пользователи")
        // Hallmark: Pairs of 'Р' (0xD0) or 'С' (0xD1) followed by 1251 bytes 0x80..0xBF
        int rCount = text.Count(c => c is 'Р' or 'С');
        if (rCount >= 2 || (rCount == 1 && text.Length <= 4))
        {
            try
            {
                byte[] bytes1251 = Windows1251Strict.GetBytes(text);
                string utf8Candidate = StrictUtf8.GetString(bytes1251);
                int rusCount = CountRussianLetters(utf8Candidate);
                if (rusCount >= 2 && rusCount >= utf8Candidate.Length / 3 && !ContainsMojibakeArtifacts(utf8Candidate))
                {
                    return utf8Candidate;
                }
            }
            catch
            {
                // Not strict UTF-8 in 1251
            }
        }

        // Case B: CP866 decoded as Windows-1251 (e.g. "‘а®Є \u00A0ЄвЁў\u00A0жЁЁ" -> "Срок активации")
        // Hallmark: CP866 Russian letters 0x80..0xAF decoded as 1251 produce specific symbols like '‘', '’', '®', 'Є', 'Ї', 'Ґ', '\u00A0', '¬'
        // Valid Russian text does NOT contain archaic Cyrillic ('Є', 'Ї', 'Ґ', 'Ђ', 'Ѓ', 'Ѕ', 'І', 'Ј', 'Љ', 'Њ', 'Ћ', 'Ќ', 'Ў', 'Џ')
        // or stray single curly quote '‘' adjacent to Cyrillic.
        if (HasCp866In1251Markers(text))
        {
            try
            {
                byte[] bytes1251 = Windows1251Strict.GetBytes(text);
                string cp866Candidate = Cp866.GetString(bytes1251);
                int rusCount = CountRussianLetters(cp866Candidate);
                // True CP866 Russian text when decoded as CP866 has ONLY valid Russian letters and no box-drawing or archaic Cyrillic
                if (rusCount > origRussian && rusCount >= cp866Candidate.Length / 3 && !ContainsMojibakeArtifacts(cp866Candidate))
                {
                    return cp866Candidate;
                }
            }
            catch
            {
                // Ignore
            }
        }

        // Case C: CP866 decoded as CP437 (e.g. "æα«¬ á¬Γ¿óáµ¿¿" -> "Срок активации")
        // Hallmark: Greek/accented math symbols like 'æ', 'α', '¬', 'á', 'Γ', '¿', 'ó', 'µ'
        if (text.Any(c => c is 'æ' or 'α' or '¬' or 'á' or 'Γ' or '¿' or 'ó' or 'µ' or 'δ' or 'ε' or 'τ' or 'Φ' or 'Θ' or 'Ω' or 'σ' or 'π'))
        {
            try
            {
                byte[] bytes437 = Cp437Strict.GetBytes(text);
                string cp866Candidate = Cp866.GetString(bytes437);
                int rusCount = CountRussianLetters(cp866Candidate);
                if (rusCount > origRussian && rusCount >= cp866Candidate.Length / 3 && !ContainsMojibakeArtifacts(cp866Candidate))
                {
                    return cp866Candidate;
                }
            }
            catch
            {
                // Ignore
            }
        }

        // Case D: UTF-8 or Windows-1251 decoded as CP866 (e.g. "╤В╨░╨║" -> "так")
        // Hallmark: CP866 box-drawing characters U+2550..U+256C ('╨', '╤', '═', '║', '╬', etc.) or shading blocks ('░', '▒', '▓')
        if (text.Any(c => (c >= '\u2550' && c <= '\u2593')))
        {
            try
            {
                byte[] bytes866 = Cp866Strict.GetBytes(text);
                // Try UTF-8 first
                try
                {
                    string utf8 = StrictUtf8.GetString(bytes866);
                    int rus = CountRussianLetters(utf8);
                    if (rus > origRussian && !ContainsMojibakeArtifacts(utf8)) return utf8;
                }
                catch { }

                // Try 1251
                string cand1251 = Windows1251.GetString(bytes866);
                int rus1251 = CountRussianLetters(cand1251);
                if (rus1251 > origRussian && !ContainsMojibakeArtifacts(cand1251)) return cand1251;
            }
            catch { }
        }

        return text;
    }

    private static bool HasCp866In1251Markers(string text)
    {
        foreach (char c in text)
        {
            // Non-Russian Cyrillic characters in Windows-1251 (0x80..0xBF) that represent Russian letters in CP866
            if (c is 'Ђ' or 'Ѓ' or 'Є' or 'Ѕ' or 'І' or 'Ї' or 'Ј' or 'Љ' or 'Њ' or 'Ћ' or 'Ќ' or 'Ў' or 'Џ' or 'Ґ'
                or 'ђ' or 'ѓ' or 'є' or 'ѕ' or 'і' or 'ї' or 'ј' or 'љ' or 'њ' or 'ћ' or 'ќ' or 'ў' or 'џ' or 'ґ'
                or '‘' or '’' or '˜' or '›' or '¬' or '¦' or '¨' or 'ª' or '¯')
            {
                return true;
            }
        }

        // Check for ® or © or \u00A0 immediately adjacent to Cyrillic letters (e.g. "‘а®Є", "Є®¬Ї")
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] is '®' or '©' or '\u00A0')
            {
                bool prevCyr = i > 0 && IsAnyCyrillic(text[i - 1]);
                bool nextCyr = i + 1 < text.Length && IsAnyCyrillic(text[i + 1]);
                if (prevCyr && nextCyr)
                    return true;
            }
        }

        return false;
    }

    private static bool ContainsMojibakeArtifacts(string candidate)
    {
        foreach (char c in candidate)
        {
            // Box drawing / block elements (U+2500..U+259F) or non-Russian Cyrillic (U+0402..U+040F, U+0452..U+045F)
            if ((c >= '\u2500' && c <= '\u259F') ||
                (c >= '\u0402' && c <= '\u040F') ||
                (c >= '\u0452' && c <= '\u045F') ||
                c is '√' or '¤')
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsAnyCyrillic(char c) => c >= '\u0400' && c <= '\u04FF';

    /// <summary>
    /// Counts standard Russian alphabet letters (А-Я, а-я, Ё, ё).
    /// </summary>
    public static int CountRussianLetters(string str)
    {
        if (string.IsNullOrEmpty(str)) return 0;
        int count = 0;
        foreach (char c in str)
        {
            if ((c >= 'А' && c <= 'я') || c == 'Ё' || c == 'ё')
            {
                count++;
            }
        }
        return count;
    }

    /// <summary>
    /// Counts Russian/Cyrillic characters in a string.
    /// </summary>
    public static int CountCyrillicLetters(string str) => CountRussianLetters(str);

    /// <summary>
    /// Decodes raw bytes choosing the best encoding (UTF-8, CP866, Windows-1251, CP437).
    /// </summary>
    public static string DecodeSmart(byte[] bytes)
    {
        if (bytes == null || bytes.Length == 0) return string.Empty;

        // 1. Strict UTF-8 check
        try
        {
            string utf8 = StrictUtf8.GetString(bytes);
            return Sanitize(utf8);
        }
        catch (DecoderFallbackException)
        {
            // Not valid UTF-8
        }

        // 2. Check CP866 vs Windows-1251 based on Russian letter density and absence of artifacts
        string text866 = Cp866.GetString(bytes);
        string text1251 = Windows1251.GetString(bytes);

        int count866 = CountRussianLetters(text866);
        int count1251 = CountRussianLetters(text1251);

        if (count866 > count1251 && count866 > 0)
        {
            return Sanitize(text866);
        }
        if (count1251 > count866 && count1251 > 0)
        {
            return Sanitize(text1251);
        }

        // Fallback: if culture is Russian, prefer 866 for console output, else 1251
        bool isRussian = CultureInfo.CurrentUICulture.Name.StartsWith("ru", StringComparison.OrdinalIgnoreCase) ||
                         CultureInfo.InstalledUICulture.Name.StartsWith("ru", StringComparison.OrdinalIgnoreCase);

        return Sanitize(isRussian ? text866 : text1251);
    }
}

using System.Globalization;

namespace VibeAmbulance.Core;

/// <summary>Human-readable byte sizes in the language of the interface: "1,5 ГБ" or "1.5 GB".</summary>
public static class ByteSize
{
    private static string[] Units => [T("Б"), T("КБ"), T("МБ"), T("ГБ"), T("ТБ"), T("ПБ")];

    public static string Format(long bytes) => Format(bytes, Loc.Culture);

    public static string Format(long bytes, IFormatProvider provider)
    {
        if (bytes < 0)
            return "-" + Format(bytes == long.MinValue ? long.MaxValue : -bytes, provider);

        if (bytes < 1024)
            return string.Format(provider, "{0} {1}", bytes, Units[0]);

        double value = bytes;
        int unit = 0;
        while (value >= 1024 && unit < Units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        // One decimal below 100 (1,5 ГБ / 23,4 МБ), integer from 100 up (230 МБ).
        string number = value < 100
            ? Math.Round(value, 1, MidpointRounding.AwayFromZero).ToString("0.#", provider)
            : Math.Round(value, 0, MidpointRounding.AwayFromZero).ToString("0", provider);

        // Rounding can produce "1024 КБ"; promote it to the next unit.
        if (number == "1024" && unit < Units.Length - 1)
            return string.Format(provider, "1 {0}", Units[unit + 1]);

        return string.Format(provider, "{0} {1}", number, Units[unit]);
    }
}

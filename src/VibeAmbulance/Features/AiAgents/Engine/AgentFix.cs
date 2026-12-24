using System.IO;
using System.Text.RegularExpressions;

namespace VibeAmbulance.Features.AiAgents.Engine;

/// <summary>A fix that belongs to one finding.</summary>
/// <param name="Changes">What will change, shown before the user agrees.</param>
/// <param name="ApplyAsync">Makes the change and looks at the result: success means the hole is closed.</param>
public sealed record AgentFix(IReadOnlyList<string> Changes, Func<CancellationToken, Task<(bool Success, string Message)>> ApplyAsync)
{
    public static AgentFix Sync(string change, Func<(bool, string)> apply) => new([change], ct => Task.Run(apply, ct));
}

/// <summary>Changes single places of a text file and leaves the rest, comments included, as it was.</summary>
internal static class TextFileEditor
{
    /// <summary>Settings and histories are small; a huge file is not one of them.</summary>
    private const long MaxBytes = 32 * 1024 * 1024;

    /// <summary>Null when the file is missing, not readable or too large.</summary>
    public static string? TryRead(string path)
    {
        try
        {
            var file = new FileInfo(path);
            if (!file.Exists || file.Length > MaxBytes) return null;
            using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            return reader.ReadToEnd();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Writes the changed text through a temporary file, so that a crash cannot leave half a file behind.</summary>
    /// <param name="keepCopy">Leaves the old file next to the new one. Never for secrets: the copy would keep them.</param>
    /// <returns>Path of the copy, or null.</returns>
    public static string? Rewrite(string path, Func<string, string> change, bool keepCopy)
    {
        // This program runs elevated: through a link it would write to a file the user did not see.
        if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)) throw new IOException(T("это ссылка на другой файл, измените его вручную"));

        byte[] bytes = File.ReadAllBytes(path);
        using var reader = new StreamReader(new MemoryStream(bytes), new System.Text.UTF8Encoding(false, throwOnInvalidBytes: true), detectEncodingFromByteOrderMarks: true);
        string text = reader.ReadToEnd();
        bool hasMark = bytes.Length >= 2 && (bytes is [0xEF, 0xBB, 0xBF, ..] or [0xFF, 0xFE, ..] or [0xFE, 0xFF, ..]);
        var encoding = hasMark ? reader.CurrentEncoding : new System.Text.UTF8Encoding(false);
        if (hasMark && encoding is System.Text.UTF8Encoding) encoding = new System.Text.UTF8Encoding(true);

        string temporary = path + ".vibeambulance-tmp";
        string? copy = keepCopy ? $"{path}.{DateTime.Now:yyyyMMdd-HHmmss}.bak" : null;
        try
        {
            File.WriteAllText(temporary, change(text), encoding);
            File.Replace(temporary, path, copy, ignoreMetadataErrors: true);
        }
        finally
        {
            File.Delete(temporary);
        }
        return copy;
    }

    /// <summary>A fix that replaces a dangerous value in a settings file and checks that it is gone.</summary>
    public static AgentFix ReplaceValue(string path, Regex pattern, string replacement, string change) => AgentFix.Sync(change, () =>
    {
        string? copy = Rewrite(path, text => pattern.Replace(text, replacement), keepCopy: true);
        return TryRead(path) is { } now && !pattern.IsMatch(now)
            ? (true, T($"Настройка изменена. Прежний файл: {Path.GetFileName(copy)}. Перезапустите агента, если он открыт."))
            : (false, T("Файл записан, но прежнее значение в нём осталось. Измените его вручную."));
    });
}

using System.IO;
using System.Net;
using System.Text;

namespace VibeAmbulance.Features.NetworkSecurity.Engine;

/// <summary>Reads, explains and edits the hosts file. Editing removes only the entries it is given.</summary>
internal static class HostsFile
{
    // Only the sites that malware redirects to stop protection or to steal money. A redirect of anything else is the user's own business.
    private static readonly string[] SensitiveDomains =
    [
        // Windows Update, Defender and the Microsoft sign-in
        "windowsupdate.com", "update.microsoft.com", "windowsupdate.microsoft.com", "delivery.mp.microsoft.com", "wdcp.microsoft.com",
        "smartscreen.microsoft.com", "definitionupdates.microsoft.com", "login.live.com", "login.microsoftonline.com",
        // Antivirus vendors
        "kaspersky.com", "kaspersky.ru", "kaspersky-labs.com", "drweb.com", "drweb.ru", "eset.com", "esetnod32.ru", "avast.com", "avg.com", "avira.com",
        "bitdefender.com", "malwarebytes.com", "mcafee.com", "norton.com", "symantec.com", "sophos.com", "trendmicro.com", "f-secure.com", "virustotal.com",
        // Banks, payments and state services
        "sberbank.ru", "sber.ru", "vtb.ru", "tinkoff.ru", "tbank.ru", "alfabank.ru", "gazprombank.ru", "raiffeisen.ru", "paypal.com",
        "gosuslugi.ru", "nalog.ru", "nalog.gov.ru",
    ];

    private static readonly string[] TelemetryMarks = ["telemetry", "vortex", "browser.pipe.aria", "watson", "activity.windows"];

    private static bool IsSensitive(string host)
        => SensitiveDomains.Any(domain => host.Equals(domain, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase));

    internal static HostsEntry Classify(string ip, string host, string? comment = null)
    {
        bool isAddress = IPAddress.TryParse(ip, out _);
        // Block lists send a site to the computer itself or to an empty address, so the site just stops opening.
        bool blocksSite = isAddress && (NetworkScanner.IsLoopback(ip) || NetworkScanner.IsWildcard(ip));

        if (!isAddress)
            return new HostsEntry(ip, host, false, null, comment) { Kind = T("Ошибка в записи"), Explanation = T("В начале строки не адрес, Windows пропускает такую запись.") };
        if (blocksSite && host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            return new HostsEntry(ip, host, false, null, comment) { Kind = T("Стандартная"), Explanation = T("Обычная запись Windows.") };
        if (blocksSite && IsSensitive(host))
            return new HostsEntry(ip, host, false, null, comment)
            {
                Kind = T("Блокировка сайта"),
                Explanation = T("Закрыт сайт обновлений, антивируса или банка. Если вы этого не настраивали и сайт нужен, отметьте запись и удалите."),
            };
        if (blocksSite)
            return new HostsEntry(ip, host, false, null, comment)
            {
                Kind = T("Блокировка сайта"),
                Explanation = TelemetryMarks.Any(mark => host.Contains(mark, StringComparison.OrdinalIgnoreCase))
                    ? T("Закрыта отправка диагностических данных. Так настраивают вручную или программами для приватности.")
                    : T("Сайт закрыт на этом компьютере. Так работают списки против рекламы."),
            };
        if (NetworkScanner.IsPrivateOrLocal(ip))
            return new HostsEntry(ip, host, false, null, comment) { Kind = T("Своя запись"), Explanation = T("Имя компьютера или устройства в вашей сети.") };
        if (!IsSensitive(host))
            return new HostsEntry(ip, host, false, null, comment) { Kind = T("Своя запись"), Explanation = T($"Сайт открывается по заданному адресу {ip}. Обычно такие записи добавляют сами.") };

        string reason = T($"Сайт обновлений, антивируса или банка открывается по постороннему адресу {ip}. Так подменяют сайты, чтобы украсть пароль или отключить защиту. Если эту запись добавили вы, её можно оставить.");
        return new HostsEntry(ip, host, true, reason, comment) { Kind = T("Подозрительная"), Explanation = reason };
    }

    /// <summary>Address and names of a line, or null for a comment, an empty or an incomplete line.</summary>
    private static (string Ip, string[] Hosts, string? Comment)? ParseLine(string line)
    {
        int hash = line.IndexOf('#');
        string? comment = hash >= 0 ? line[(hash + 1)..].Trim() : null;
        string[] parts = (hash >= 0 ? line[..hash] : line).Split([' ', '\t', '\r', '\uFEFF'], StringSplitOptions.RemoveEmptyEntries);
        return parts.Length < 2 ? null : (parts[0], parts[1..], comment);
    }

    internal static List<HostsEntry> ParseEntries(IEnumerable<string> lines)
        => lines.Select(ParseLine).OfType<(string Ip, string[] Hosts, string? Comment)>()
            .SelectMany(line => line.Hosts.Select(host => Classify(line.Ip, host, line.Comment))).ToList();

    /// <summary>Removes the names for which <paramref name="remove"/> says so. Other names on the same line, comments and all other lines stay as they are.</summary>
    internal static List<string> RemoveEntries(IEnumerable<string> lines, Func<string, string, bool> remove, out int removedCount)
    {
        removedCount = 0;
        var result = new List<string>();
        foreach (string line in lines)
        {
            var parsed = ParseLine(line);
            var kept = parsed?.Hosts.Where(host => !remove(parsed.Value.Ip, host)).ToArray();
            int removedHere = (parsed?.Hosts.Length ?? 0) - (kept?.Length ?? 0);
            removedCount += removedHere;

            if (removedHere == 0)
            {
                result.Add(line);
            }
            else if (kept!.Length > 0)
            {
                int hash = line.IndexOf('#');
                string tail = hash >= 0 ? " " + line[hash..] : line.EndsWith('\r') ? "\r" : "";
                result.Add($"{parsed!.Value.Ip} {string.Join(' ', kept)}{tail}");
            }
        }
        return result;
    }

    /// <summary>UTF-8 if the bytes are valid UTF-8, otherwise Latin-1, which gives back exactly the same bytes when it is saved.</summary>
    internal static (string Text, Encoding Encoding) Decode(byte[] bytes)
    {
        var strictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
        try { return (strictUtf8.GetString(bytes), strictUtf8); }
        catch (DecoderFallbackException) { return (Encoding.Latin1.GetString(bytes), Encoding.Latin1); }
    }

    public static string[] ReadLines(string path) => Decode(File.ReadAllBytes(path)).Text.Split('\n');

    /// <summary>Removes the given entries after making a backup next to the file.</summary>
    public static (int Removed, string BackupPath) Remove(string path, IReadOnlyCollection<(string Ip, string Host)> entries)
    {
        var (text, encoding) = Decode(File.ReadAllBytes(path));
        var unwanted = entries.Select(e => (e.Ip, e.Host.ToLowerInvariant())).ToHashSet();
        var lines = RemoveEntries(text.Split('\n'), (ip, host) => unwanted.Contains((ip, host.ToLowerInvariant())), out int removed);
        if (removed == 0) return (0, "");

        string backup = Backup(path);
        Write(path, encoding.GetBytes(string.Join('\n', lines)));
        return (removed, backup);
    }

    /// <summary>
    /// Copies the file next to itself. That folder can be changed only by administrators, so nobody else can plant a
    /// "backup" that this elevated program would later restore.
    /// </summary>
    private static string Backup(string path)
    {
        string backup = $"{path}.bak.{DateTime.Now:yyyyMMdd_HHmmss}";
        for (int i = 2; File.Exists(backup); i++) backup = $"{path}.bak.{DateTime.Now:yyyyMMdd_HHmmss}_{i}";
        File.Copy(path, backup);
        return backup;
    }

    /// <summary>The newest backup made here or by the common security scan.</summary>
    public static string? FindLatestBackup(string path)
        => Directory.Exists(Path.GetDirectoryName(path))
            ? new DirectoryInfo(Path.GetDirectoryName(path)!).GetFiles(Path.GetFileName(path) + ".bak*")
                .OrderByDescending(f => f.LastWriteTimeUtc < f.CreationTimeUtc ? f.CreationTimeUtc : f.LastWriteTimeUtc)
                .FirstOrDefault()?.FullName
            : null;

    /// <summary>Puts the backup back. The current file is saved first, so this step can be undone too.</summary>
    public static void Restore(string path, string backup)
    {
        byte[] content = File.ReadAllBytes(backup);
        if (File.Exists(path)) Backup(path);
        Write(path, content);
    }

    private static void Write(string path, byte[] content)
    {
        // Many programs mark hosts as read-only; writing in place keeps its access rights.
        var attributes = File.Exists(path) ? File.GetAttributes(path) : FileAttributes.Normal;
        if (attributes.HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
        try
        {
            File.WriteAllBytes(path, content);
            if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(content)) throw new IOException(T("Файл записан не полностью или его сразу изменила другая программа."));
        }
        finally
        {
            if (attributes.HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(path, attributes);
        }
    }
}

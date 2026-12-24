using System.IO;
using System.Security;
using System.Text;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.RegistryCleaner.Engine;

public sealed record RegistryBackupInfo(string FilePath, string FileName, DateTime CreatedAt, long SizeBytes)
{
    public string DisplayName => $"{CreatedAt:dd.MM.yyyy HH:mm:ss} · {FileName}";
}

/// <param name="FilePath">The .reg file, or null when not a single entry could be saved.</param>
/// <param name="Failures">Entries that could not be saved, with the reason. They must not be changed.</param>
public sealed record RegistryBackupResult(string? FilePath, IReadOnlyDictionary<Guid, string> Failures);

/// <summary>
/// Handles backing up registry keys before modification and restoring .reg files.
/// </summary>
public sealed class RegistryBackupService
{
    private readonly string _backupFolder;

    public string BackupFolder => _backupFolder;

    public RegistryBackupService(string? backupFolder = null)
    {
        _backupFolder = backupFolder ?? AppPaths.RegistryBackupsDirectory;
    }

    /// <summary>
    /// Saves the current state of every entry to one .reg file (Windows Registry Editor 5.00) before it is changed:
    /// a value with its exact type, a key with everything below it. A value that does not exist yet is written as
    /// "delete", so restoring the file always brings back the state of this moment.
    /// </summary>
    public async Task<RegistryBackupResult> CreateBackupAsync(
        IReadOnlyCollection<RegistryIssue> issues, string label = "registry", CancellationToken ct = default)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Windows Registry Editor Version 5.00");
        sb.AppendLine();
        sb.AppendLine(T($"; Создан VibeAmbulance: {DateTime.Now:yyyy-MM-dd HH:mm:ss}"));
        sb.AppendLine();

        var failures = new Dictionary<Guid, string>();
        await Task.Run(() =>
        {
            foreach (var issue in issues)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    sb.Append(DumpIssue(issue)).AppendLine();
                }
                catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException or NotSupportedException)
                {
                    failures[issue.Id] = ex.Message;
                    FileLogger.Default.Warning(T($"[RegistryBackup] Не удалось сохранить '{issue.DisplayTarget}': {ex.Message}"));
                }
            }
        }, ct);

        if (failures.Count == issues.Count) return new RegistryBackupResult(null, failures);

        Directory.CreateDirectory(_backupFolder);
        string path = Path.Combine(_backupFolder, $"backup_{DateTime.Now:yyyyMMdd_HHmmss}_{label}_{Guid.NewGuid().ToString("N")[..8]}.reg");
        // Unicode with BOM is the format of regedit itself.
        await File.WriteAllTextAsync(path, sb.ToString(), Encoding.Unicode, ct);
        FileLogger.Default.Info(T($"[RegistryBackup] Создан бэкап реестра: {path} (записей: {issues.Count - failures.Count})"));

        return new RegistryBackupResult(path, failures);
    }

    /// <summary>
    /// Restores a previously created .reg backup file. Throws <see cref="IOException"/> with the reason when Windows refuses.
    /// </summary>
    public async Task RestoreBackupAsync(string regFilePath, CancellationToken ct = default)
    {
        if (!File.Exists(regFilePath))
        {
            throw new FileNotFoundException(T("Файл резервной копии не найден."), regFilePath);
        }

        FileLogger.Default.Info(T($"[RegistryBackup] Восстановление из бэкапа: {regFilePath}"));
        string[] args = Environment.Is64BitOperatingSystem ? ["import", regFilePath, "/reg:64"] : ["import", regFilePath];
        var result = await ProcessRunner.RunAsync("reg.exe", args,
            new ProcessRunOptions { Timeout = TimeSpan.FromMinutes(2) }, ct);

        if (!result.Success)
        {
            string reason = result.TimedOut ? T("превышено время ожидания")
                : result.StartError ?? (string.IsNullOrWhiteSpace(result.StdErr) ? result.StdOut : result.StdErr).Trim();
            FileLogger.Default.Error(T($"[RegistryBackup] Ошибка восстановления реестра (код {result.ExitCode}): {reason}"));
            throw new IOException(reason);
        }

        FileLogger.Default.Info(T("[RegistryBackup] Реестр успешно восстановлен."));
    }

    /// <summary>
    /// Returns all available registry backup files sorted by date descending.
    /// </summary>
    public IReadOnlyList<RegistryBackupInfo> GetBackups()
    {
        if (!Directory.Exists(_backupFolder)) return Array.Empty<RegistryBackupInfo>();

        try
        {
            var dir = new DirectoryInfo(_backupFolder);
            return dir.GetFiles("backup_*.reg")
                .OrderByDescending(f => f.CreationTimeUtc)
                .Select(f => new RegistryBackupInfo(f.FullName, f.Name, f.CreationTime, f.Length))
                .ToList();
        }
        catch (Exception ex)
        {
            FileLogger.Default.Warning(T($"Ошибка получения списка бэкапов: {ex.Message}"));
            return Array.Empty<RegistryBackupInfo>();
        }
    }

    private static string GetFullKeyName(RegistryHive hive, RegistryView view, string subKey)
    {
        string hName = hive switch
        {
            RegistryHive.LocalMachine => "HKEY_LOCAL_MACHINE",
            RegistryHive.CurrentUser => "HKEY_CURRENT_USER",
            RegistryHive.ClassesRoot => "HKEY_CLASSES_ROOT",
            RegistryHive.Users => "HKEY_USERS",
            RegistryHive.CurrentConfig => "HKEY_CURRENT_CONFIG",
            _ => hive.ToString()
        };

        if (string.IsNullOrWhiteSpace(subKey)) return hName;

        string normalizedSubKey = subKey;
        if (Environment.Is64BitOperatingSystem &&
            view == RegistryView.Registry32 &&
            hive == RegistryHive.LocalMachine &&
            normalizedSubKey.StartsWith(@"SOFTWARE\", StringComparison.OrdinalIgnoreCase) &&
            !normalizedSubKey.StartsWith(@"SOFTWARE\WOW6432Node\", StringComparison.OrdinalIgnoreCase))
        {
            normalizedSubKey = @"SOFTWARE\WOW6432Node\" + normalizedSubKey["SOFTWARE\\".Length..];
        }

        return $"{hName}\\{normalizedSubKey}";
    }

    private static StringBuilder DumpIssue(RegistryIssue issue)
    {
        var sb = new StringBuilder();
        string fullKeyName = GetFullKeyName(issue.Hive, issue.View, issue.KeyPath);
        using var baseKey = RegistryKey.OpenBaseKey(issue.Hive, issue.View);
        using var key = baseKey.OpenSubKey(issue.KeyPath, writable: false);

        if (issue.TargetType == RegistryTargetType.Key)
        {
            if (key == null) throw new IOException(T("запись уже отсутствует в реестре"));
            DumpKeyTree(sb, key, fullKeyName);
            return sb;
        }

        string name = issue.ValueName ?? string.Empty;
        sb.AppendLine($"[{fullKeyName}]");
        sb.AppendLine(key != null && key.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase)
            ? FormatValue(key, name)
            : $"{FormatName(name)}=-");
        return sb;
    }

    private static void DumpKeyTree(StringBuilder sb, RegistryKey key, string fullKeyName)
    {
        sb.AppendLine($"[{fullKeyName}]");
        foreach (string name in key.GetValueNames()) sb.AppendLine(FormatValue(key, name));
        sb.AppendLine();

        foreach (string subName in key.GetSubKeyNames())
        {
            using var sub = key.OpenSubKey(subName, writable: false)
                ?? throw new IOException(T($"подраздел '{subName}' не читается"));
            DumpKeyTree(sb, sub, $"{fullKeyName}\\{subName}");
        }
    }

    private static string FormatName(string name)
    {
        if (name.Any(char.IsControl)) throw new NotSupportedException(T("имя значения содержит управляющие символы"));
        return name.Length == 0 ? "@" : $"\"{Escape(name)}\"";
    }

    private static string FormatValue(RegistryKey key, string name)
    {
        object? value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        string data = (key.GetValueKind(name), value) switch
        {
            // Line breaks and other control characters cannot be written between quotes.
            (RegistryValueKind.String, string text) when !text.Any(char.IsControl) => $"\"{Escape(text)}\"",
            (RegistryValueKind.String, string text) => Hex("hex(1)", Encoding.Unicode.GetBytes(text + '\0')),
            (RegistryValueKind.ExpandString, string text) => Hex("hex(2)", Encoding.Unicode.GetBytes(text + '\0')),
            (RegistryValueKind.MultiString, string[] lines) =>
                Hex("hex(7)", Encoding.Unicode.GetBytes(string.Concat(lines.Select(l => l + '\0')) + '\0')),
            (RegistryValueKind.DWord, int number) => $"dword:{number:x8}",
            (RegistryValueKind.QWord, long number) => Hex("hex(b)", BitConverter.GetBytes(number)),
            (RegistryValueKind.Binary, byte[] bytes) => Hex("hex", bytes),
            (RegistryValueKind.None, byte[] bytes) => Hex("hex(0)", bytes),
            var (kind, _) => throw new NotSupportedException(T($"значение '{name}' имеет неподдерживаемый тип ({kind})"))
        };
        return $"{FormatName(name)}={data}";
    }

    private static string Escape(string s) => s.Replace("\\", "\\\\").Replace("\"", "\\\"");

    private static string Hex(string type, byte[] bytes) =>
        $"{type}:" + string.Join(",\\\r\n  ", bytes.Chunk(25).Select(line => string.Join(',', line.Select(b => b.ToString("x2")))));
}

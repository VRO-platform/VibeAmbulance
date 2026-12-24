using System.IO;
using System.Security;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.RegistryCleaner.Engine;

/// <summary>
/// Safely deletes invalid registry keys and values after creating a mandatory .reg backup.
/// </summary>
public sealed class RegistryFixer
{
    private static readonly HashSet<string> ProtectedClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        "*", "AppID", "Applications", "CLSID", "Directory", "Drive", "Folder", "Interface", "Local Settings", "Protocols",
        "SystemFileAssociations", "TypeLib", "Unknown", "Wow6432Node", "batfile", "cmdfile", "comfile", "exefile", "lnkfile", "regfile"
    };

    private readonly RegistryBackupService _backupService;

    public RegistryFixer(RegistryBackupService? backupService = null)
    {
        _backupService = backupService ?? new RegistryBackupService();
    }

    public async Task<RegistryFixResult> FixIssuesAsync(
        IReadOnlyList<RegistryIssue> issues,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        if (issues == null || issues.Count == 0)
        {
            return new RegistryFixResult(0, 0, null, Array.Empty<string>());
        }

        var errors = new List<string>();
        var targets = new List<RegistryIssue>();
        foreach (var issue in issues)
        {
            // Guardrail: Block deletion of critical system keys
            if (issue.TargetType == RegistryTargetType.Key && IsProtectedRegistryKey(issue.Hive, issue.KeyPath))
                errors.Add(T($"[Защита реестра] Ключ защищен от удаления: {issue.DisplayTarget}"));
            else
                targets.Add(issue);
        }

        var fixedIds = new HashSet<Guid>();
        string? backupPath = null;
        if (targets.Count > 0)
        {
            progress?.Report(T("Создание резервной копии реестра (.reg)..."));
            IReadOnlyDictionary<Guid, string> backupFailures;
            try
            {
                (backupPath, backupFailures) = await _backupService.CreateBackupAsync(targets, ct: ct);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                FileLogger.Default.Error(T($"[RegistryFixer] Критическая ошибка создания бэкапа: {ex.Message}"));
                errors.Add(T($"Резервная копия не создана, поэтому ничего не изменено: {ex.Message}"));
                return new RegistryFixResult(0, issues.Count, null, errors);
            }

            await Task.Run(() =>
            {
                for (int i = 0; i < targets.Count; i++)
                {
                    var issue = targets[i];
                    if (ct.IsCancellationRequested)
                    {
                        errors.Add(T($"Остановлено. Не обработано записей: {targets.Count - i}"));
                        return;
                    }

                    progress?.Report(T($"Исправление ({i + 1}/{targets.Count}): {issue.CategoryName} — {issue.DisplayTarget}"));
                    if (backupFailures.TryGetValue(issue.Id, out string? reason))
                        errors.Add(T($"Запись не тронута, её не удалось сохранить в резервную копию: {issue.DisplayTarget} ({reason})"));
                    else if (FixSingleIssue(issue))
                        fixedIds.Add(issue.Id);
                    else
                        errors.Add(T($"Не удалось удалить (нет доступа или записи уже нет): {issue.DisplayTarget}"));
                }
            }, CancellationToken.None);
        }

        foreach (string error in errors) FileLogger.Default.Warning($"[RegistryFixer] {error}");
        FileLogger.Default.Info(T($"[RegistryFixer] Завершено. Исправлено: {fixedIds.Count} из {issues.Count}, бэкап: {backupPath}"));

        return new RegistryFixResult(fixedIds.Count, issues.Count - fixedIds.Count, backupPath, errors, fixedIds);
    }

    /// <summary>
    /// Checks whether the specified registry key is a protected Windows system key that must never be deleted.
    /// </summary>
    public static bool IsProtectedRegistryKey(RegistryHive hive, string? keyPath)
    {
        if (string.IsNullOrWhiteSpace(keyPath)) return true;

        string clean = keyPath.Trim('\\', ' ');
        if (string.IsNullOrEmpty(clean)) return true;

        var segments = clean.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        // Single segment (e.g. "SOFTWARE", "SYSTEM", "SAM") or two segments (e.g. "SOFTWARE\Microsoft") can never be deleted
        if (segments.Length <= 2) return true;

        // Any key under HKLM\SYSTEM or HKCU\SYSTEM is protected
        if (segments[0].Equals("SYSTEM", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // SAM, SECURITY, HARDWARE, BCD
        if (segments[0].Equals("SAM", StringComparison.OrdinalIgnoreCase) ||
            segments[0].Equals("SECURITY", StringComparison.OrdinalIgnoreCase) ||
            segments[0].Equals("HARDWARE", StringComparison.OrdinalIgnoreCase) ||
            segments[0].StartsWith("BCD", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Shared containers of file types and COM registrations
        if (segments.Length == 3 && segments[1].Equals("Classes", StringComparison.OrdinalIgnoreCase) &&
            ProtectedClasses.Contains(segments[2]))
        {
            return true;
        }

        // Policies can never be deleted
        if (clean.StartsWith(@"SOFTWARE\Policies", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Critical Windows / Microsoft paths
        if (clean.StartsWith(@"SOFTWARE\Microsoft", StringComparison.OrdinalIgnoreCase))
        {
            // Windows Defender, Cryptography, SystemCertificates, Windows NT
            if (clean.StartsWith(@"SOFTWARE\Microsoft\Windows Defender", StringComparison.OrdinalIgnoreCase) ||
                clean.StartsWith(@"SOFTWARE\Microsoft\Cryptography", StringComparison.OrdinalIgnoreCase) ||
                clean.StartsWith(@"SOFTWARE\Microsoft\SystemCertificates", StringComparison.OrdinalIgnoreCase) ||
                clean.StartsWith(@"SOFTWARE\Microsoft\Windows NT", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Exactly SOFTWARE\Microsoft\Windows or SOFTWARE\Microsoft\Windows\CurrentVersion
            if (clean.Equals(@"SOFTWARE\Microsoft\Windows", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals(@"SOFTWARE\Microsoft\Windows\CurrentVersion", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Under SOFTWARE\Microsoft\Windows\CurrentVersion:
            const string currentVersionPrefix = @"SOFTWARE\Microsoft\Windows\CurrentVersion\";
            if (clean.StartsWith(currentVersionPrefix, StringComparison.OrdinalIgnoreCase))
            {
                string rel = clean[currentVersionPrefix.Length..];
                // Allowed cleanable subkeys: child under App Paths or child under Uninstall
                if (rel.StartsWith(@"App Paths\", StringComparison.OrdinalIgnoreCase) && rel.Length > @"App Paths\".Length)
                {
                    return false; // Allowed: individual App Path subkey
                }
                if (rel.StartsWith(@"Uninstall\", StringComparison.OrdinalIgnoreCase) && rel.Length > @"Uninstall\".Length)
                {
                    return false; // Allowed: individual Uninstall subkey
                }

                // Any other subkey under CurrentVersion (Run, Explorer, Policies, etc.) is protected from key deletion
                return true;
            }

            // Any other Microsoft top-level key under SOFTWARE\Microsoft with depth <= 3 (e.g. SOFTWARE\Microsoft\Windows)
            if (segments.Length <= 3 && segments[1].Equals("Microsoft", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool FixSingleIssue(RegistryIssue issue)
    {
        if (issue.TargetType == RegistryTargetType.Value)
        {
            return RegistryPermissionsHelper.ForceDeleteValue(issue.Hive, issue.View, issue.KeyPath, issue.ValueName);
        }
        else // RegistryTargetType.Key
        {
            return RegistryPermissionsHelper.ForceDeleteKeyTree(issue.Hive, issue.View, issue.KeyPath);
        }
    }

    public static bool IssueStillExists(RegistryIssue issue)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(issue.Hive, issue.View);
            using var key = baseKey.OpenSubKey(issue.KeyPath, writable: false);
            return key != null && (issue.TargetType == RegistryTargetType.Key ||
                                   key.GetValueNames().Contains(issue.ValueName ?? string.Empty, StringComparer.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            return true; // not readable, so not known to be gone
        }
    }
}

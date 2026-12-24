using System.IO;
using System.Security;
using System.Text.Json;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.SystemTasks.Engine;

/// <summary>
/// Lists programs that start with Windows and switches them the way Task Manager does:
/// through Explorer\StartupApproved, without touching the entry itself.
/// </summary>
public sealed class StartupManager
{
    private const string CurrentVersion = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
    private const string Approved = CurrentVersion + @"\Explorer\StartupApproved\";
    private const string LegacySuffix = ".disabled";

    /// <param name="RunKey">Registry key with the entries; null for a Startup folder.</param>
    internal sealed record StartupLocation(
        StartupSourceType Type, string Label, RegistryHive Hive, RegistryView View, string? RunKey, string? Folder, string ApprovedKey)
    {
        /// <summary>Where old versions of this program moved disabled entries; Windows knows nothing about this key.</summary>
        public string? LegacyKey => RunKey is null ? null : RunKey + "-Disabled";

        /// <summary>The same in every language, unlike the label of a folder: a copy must find its place after a change of language.</summary>
        public string Id => RunKey is null ? Type.ToString() : Label;
    }

    /// <summary>Everything needed to put a deleted entry back. For a Startup folder the file itself lies next to this record.</summary>
    internal sealed record DeletedStartupItem(
        string Name, string LocationId, bool WasLegacyDisabled, string? ValueKind, string? Value, string? FileName, byte[]? ApprovedState);

    private readonly IReadOnlyList<StartupLocation> _locations;
    private readonly string _backupDirectory;

    public StartupManager() : this(
    [
        new(StartupSourceType.RegistryHkcu, "HKCU", RegistryHive.CurrentUser, RegistryView.Default, CurrentVersion + @"\Run", null, Approved + "Run"),
        new(StartupSourceType.RegistryHklm, "HKLM (64-bit)", RegistryHive.LocalMachine, RegistryView.Registry64, CurrentVersion + @"\Run", null, Approved + "Run"),
        new(StartupSourceType.RegistryHklm, "HKLM (32-bit)", RegistryHive.LocalMachine, RegistryView.Registry32, CurrentVersion + @"\Run", null, Approved + "Run32"),
        new(StartupSourceType.UserStartupFolder, T("Автозагрузка (Пользователь)"), RegistryHive.CurrentUser, RegistryView.Default, null,
            Environment.GetFolderPath(Environment.SpecialFolder.Startup), Approved + "StartupFolder"),
        new(StartupSourceType.CommonStartupFolder, T("Автозагрузка (Система)"), RegistryHive.LocalMachine, RegistryView.Registry64, null,
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), Approved + "StartupFolder"),
    ], Path.Combine(AppPaths.DataDirectory, "backups", "startup"))
    {
    }

    internal StartupManager(IReadOnlyList<StartupLocation> locations, string backupDirectory)
    {
        _locations = locations;
        _backupDirectory = backupDirectory;
    }

    public Task<IReadOnlyList<StartupInfoItem>> GetStartupItemsAsync(CancellationToken ct = default)
        => Task.Run<IReadOnlyList<StartupInfoItem>>(() =>
        {
            var items = new List<StartupInfoItem>();
            foreach (var location in _locations)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    if (location.RunKey is not null)
                    {
                        ReadKey(location, location.RunKey, isLegacy: false, items);
                        ReadKey(location, location.LegacyKey!, isLegacy: true, items);
                    }
                    else
                    {
                        ReadFolder(location, items);
                    }
                }
                catch (Exception ex) when (IsAccessError(ex))
                {
                    FileLogger.Default.Warning(T($"[StartupManager] Не удалось прочитать «{location.Label}»: {ex.Message}"));
                }
            }
            return items.OrderBy(i => i.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        }, ct);

    /// <summary>Returns true only when the new state is read back from Windows.</summary>
    public Task<bool> SetStartupItemEnabledAsync(StartupInfoItem item, bool enable, CancellationToken ct = default)
        => Task.Run(() => Attempt(T($"Не удалось {(enable ? T("включить") : T("отключить"))} автозапуск '{item.Name}'"), () =>
        {
            if (FindLocation(item) is not { } location) return false;
            string entry = EntryName(location, item);
            if (!EntryExists(location, item)) return false;

            if (item.IsLegacyDisabled)
            {
                if (!enable) return true;
                if (!MoveLegacyBack(location, item)) return false;
            }

            using (var approved = Open(location, approved: true).CreateSubKey(location.ApprovedKey, writable: true))
            {
                approved.SetValue(entry, BuildApprovedState(approved.GetValue(entry) as byte[], enable), RegistryValueKind.Binary);
            }

            bool changed = IsApproved(location, entry) == enable;
            if (changed) FileLogger.Default.Info(T($"[StartupManager] Автозапуск '{item.Name}' {(enable ? T("включён") : T("отключён"))}"));
            return changed;
        }), ct);

    /// <summary>Deletes the entry after saving a copy that <see cref="RestoreLastDeletedAsync"/> can put back.</summary>
    public Task<bool> DeleteStartupItemAsync(StartupInfoItem item, CancellationToken ct = default)
        => Task.Run(() => Attempt(T($"Не удалось удалить автозапуск '{item.Name}'"), () =>
        {
            if (FindLocation(item) is not { } location || !EntryExists(location, item)) return false;

            string entry = EntryName(location, item);
            using var approved = Open(location, approved: true).OpenSubKey(location.ApprovedKey, writable: true);
            var state = approved?.GetValue(entry) as byte[];

            Directory.CreateDirectory(_backupDirectory);
            string backup = Path.Combine(_backupDirectory, DateTime.Now.ToString("yyyyMMdd-HHmmss-fffffff") + ".json");

            if (location.RunKey is null)
            {
                File.Copy(item.Command, backup + ".file");
                Save(new DeletedStartupItem(item.Name, location.Id, item.IsLegacyDisabled, null, null, Path.GetFileName(item.Command), state));
                Remove(() => File.Delete(item.Command));
            }
            else
            {
                using var key = Open(location).OpenSubKey(item.IsLegacyDisabled ? location.LegacyKey! : location.RunKey, writable: true)!;
                var kind = key.GetValueKind(item.Name);
                object value = key.GetValue(item.Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)!;
                string? text = kind switch
                {
                    RegistryValueKind.String or RegistryValueKind.ExpandString => (string)value,
                    RegistryValueKind.DWord or RegistryValueKind.QWord => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture),
                    _ => null,
                };
                if (text is null)
                {
                    FileLogger.Default.Warning(T($"[StartupManager] Запись '{item.Name}' необычного типа {kind}: копию сделать нельзя, запись не удалена"));
                    return false;
                }
                Save(new DeletedStartupItem(item.Name, location.Id, item.IsLegacyDisabled, kind.ToString(), text, null, state));
                Remove(() => key.DeleteValue(item.Name, throwOnMissingValue: true));
            }

            approved?.DeleteValue(entry, throwOnMissingValue: false);
            FileLogger.Default.Info(T($"[StartupManager] Автозапуск '{item.Name}' удалён, копия: {backup}"));
            return true;

            void Save(DeletedStartupItem deleted) => File.WriteAllText(backup, JsonSerializer.Serialize(deleted));

            void Remove(Action delete)
            {
                try
                {
                    delete();
                }
                catch
                {
                    // The entry is still there, so there is nothing to restore later.
                    File.Delete(backup);
                    throw;
                }
            }
        }), ct);

    /// <summary>Name of the entry that <see cref="RestoreLastDeletedAsync"/> would put back, or null.</summary>
    public string? GetLastDeletedName()
    {
        try
        {
            return ReadLastDeleted()?.Item.Name;
        }
        catch (Exception ex) when (IsAccessError(ex) || ex is JsonException)
        {
            FileLogger.Default.Warning(T($"[StartupManager] Не удалось прочитать копии автозапуска: {ex.Message}"));
            return null;
        }
    }

    public Task<bool> RestoreLastDeletedAsync(CancellationToken ct = default)
        => Task.Run(() => Attempt(T("Не удалось вернуть удалённый автозапуск"), () =>
        {
            if (ReadLastDeleted() is not var (backup, deleted)) return false;
            var location = _locations.First(l => l.Id == deleted.LocationId);
            string entry = deleted.FileName ?? deleted.Name;

            if (location.RunKey is null)
            {
                // Without overwrite: a new entry with the same name must not be lost.
                File.Move(backup + ".file", Path.Combine(location.Folder!, Path.GetFileName(deleted.FileName!)));
            }
            else
            {
                using var key = Open(location).CreateSubKey(deleted.WasLegacyDisabled ? location.LegacyKey! : location.RunKey, writable: true);
                if (key.GetValue(deleted.Name) is not null)
                {
                    FileLogger.Default.Warning(T($"[StartupManager] '{deleted.Name}' уже есть в автозапуске, копия не восстановлена"));
                    return false;
                }
                var kind = Enum.Parse<RegistryValueKind>(deleted.ValueKind!);
                object value = kind switch
                {
                    RegistryValueKind.DWord => int.Parse(deleted.Value!, System.Globalization.CultureInfo.InvariantCulture),
                    RegistryValueKind.QWord => long.Parse(deleted.Value!, System.Globalization.CultureInfo.InvariantCulture),
                    _ => deleted.Value!,
                };
                key.SetValue(deleted.Name, value, kind);
            }

            if (deleted.ApprovedState is not null)
            {
                using var approved = Open(location, approved: true).CreateSubKey(location.ApprovedKey, writable: true);
                approved.SetValue(entry, deleted.ApprovedState, RegistryValueKind.Binary);
            }

            File.Delete(backup);
            FileLogger.Default.Info(T($"[StartupManager] Автозапуск '{deleted.Name}' возвращён"));
            return true;
        }), ct);

    private (string Path, DeletedStartupItem Item)? ReadLastDeleted()
    {
        if (!Directory.Exists(_backupDirectory)) return null;
        string? newest = Directory.GetFiles(_backupDirectory, "*.json").Max(StringComparer.Ordinal);
        return newest is null ? null : (newest, JsonSerializer.Deserialize<DeletedStartupItem>(File.ReadAllText(newest))!);
    }

    private static void ReadKey(StartupLocation location, string keyPath, bool isLegacy, List<StartupInfoItem> items)
    {
        using var key = Open(location).OpenSubKey(keyPath, writable: false);
        foreach (string name in key?.GetValueNames() ?? [])
        {
            if (string.IsNullOrWhiteSpace(name)) continue;
            string command = key!.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? "";
            string target = ResolveTarget(command);
            items.Add(new StartupInfoItem(
                name,
                command,
                $"{location.Label}\\{(isLegacy ? "Run-Disabled" : "Run")}",
                target,
                !IsCertainlyMissing(target),
                IsEnabled: !isLegacy && IsApproved(location, name),
                location.Type,
                isLegacy));
        }
    }

    private static void ReadFolder(StartupLocation location, List<StartupInfoItem> items)
    {
        if (!Directory.Exists(location.Folder)) return;
        foreach (string file in Directory.GetFiles(location.Folder))
        {
            string fileName = Path.GetFileName(file);
            if (fileName.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;

            bool isLegacy = fileName.EndsWith(LegacySuffix, StringComparison.OrdinalIgnoreCase);
            items.Add(new StartupInfoItem(
                Path.GetFileNameWithoutExtension(isLegacy ? fileName[..^LegacySuffix.Length] : fileName),
                file,
                location.Label,
                file,
                Exists: true,
                IsEnabled: !isLegacy && IsApproved(location, fileName),
                location.Type,
                isLegacy));
        }
    }

    private static bool MoveLegacyBack(StartupLocation location, StartupInfoItem item)
    {
        if (location.RunKey is null)
        {
            File.Move(item.Command, item.Command[..^LegacySuffix.Length]);
            return true;
        }

        using var source = Open(location).OpenSubKey(location.LegacyKey!, writable: true)!;
        using var target = Open(location).CreateSubKey(location.RunKey, writable: true);
        if (target.GetValue(item.Name) is not null)
        {
            FileLogger.Default.Warning(T($"[StartupManager] '{item.Name}' уже есть в автозапуске, старая запись оставлена как есть"));
            return false;
        }
        target.SetValue(item.Name, source.GetValue(item.Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)!, source.GetValueKind(item.Name));
        source.DeleteValue(item.Name);
        return true;
    }

    private StartupLocation? FindLocation(StartupInfoItem item)
        => _locations.FirstOrDefault(l => l.Type == item.SourceType && item.Location.StartsWith(l.Label, StringComparison.Ordinal));

    /// <summary>StartupApproved keeps files under their full name with the extension.</summary>
    private static string EntryName(StartupLocation location, StartupInfoItem item)
    {
        if (location.RunKey is not null) return item.Name;
        string fileName = Path.GetFileName(item.Command);
        return item.IsLegacyDisabled ? fileName[..^LegacySuffix.Length] : fileName;
    }

    private static bool EntryExists(StartupLocation location, StartupInfoItem item)
    {
        if (location.RunKey is null) return File.Exists(item.Command);
        using var key = Open(location).OpenSubKey(item.IsLegacyDisabled ? location.LegacyKey! : location.RunKey, writable: false);
        return key?.GetValue(item.Name) is not null;
    }

    private static RegistryKey Open(StartupLocation location, bool approved = false)
        => RegistryKey.OpenBaseKey(location.Hive, approved && location.Hive == RegistryHive.LocalMachine ? RegistryView.Registry64 : location.View);

    private static bool IsApproved(StartupLocation location, string entry)
    {
        using var key = Open(location, approved: true).OpenSubKey(location.ApprovedKey, writable: false);
        // Without a record the entry is enabled; the lowest bit of the first byte means "disabled".
        return key?.GetValue(entry) is not byte[] { Length: > 0 } state || (state[0] & 1) == 0;
    }

    internal static byte[] BuildApprovedState(byte[]? current, bool enable)
    {
        byte kind = current is { Length: > 0 } && current[0] > 1 ? current[0] : (byte)2;
        var state = new byte[12];
        state[0] = (byte)(enable ? kind & ~1 : kind | 1);
        // Task Manager stores the moment of switching off in the last eight bytes.
        if (!enable) BitConverter.TryWriteBytes(state.AsSpan(4), DateTime.UtcNow.ToFileTimeUtc());
        return state;
    }

    /// <summary>
    /// Finds the file that a startup command really runs. For rundll32 it is the DLL.
    /// When Windows itself could find a bare name in several ways, the name is returned as it is.
    /// </summary>
    internal static string ResolveTarget(string command)
    {
        string expanded = Environment.ExpandEnvironmentVariables(command).Trim();
        if (expanded.Length == 0) return "";

        string exe = SplitFirstFile(expanded, out string rest);
        string path = FindFile(exe);
        if (!Path.GetFileNameWithoutExtension(path).Equals("rundll32", StringComparison.OrdinalIgnoreCase) || rest.Length == 0) return path;

        string dll = rest[0] == '"' ? rest[1..].Split('"')[0] : rest.Split(',')[0].Trim();
        return dll.Length == 0 ? path : FindFile(dll);
    }

    private static string SplitFirstFile(string command, out string rest)
    {
        if (command[0] == '"')
        {
            int close = command.IndexOf('"', 1);
            if (close < 0) close = command.Length;
            rest = close + 1 < command.Length ? command[(close + 1)..].Trim() : "";
            return command[1..close].Trim();
        }

        // Without quotes Windows tries "C:\Program", then "C:\Program Files\App\app.exe" and so on.
        for (int space = command.IndexOf(' '); space > 0; space = command.IndexOf(' ', space + 1))
        {
            string candidate = command[..space];
            if (Path.IsPathRooted(candidate) && (File.Exists(candidate) || File.Exists(candidate + ".exe")))
            {
                rest = command[space..].Trim();
                return candidate;
            }
        }

        var match = System.Text.RegularExpressions.Regex.Match(command, @"^.+?\.(exe|com|bat|cmd|scr|vbs|js|lnk)(?=\s|$)", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        int end = match.Success ? match.Length : Path.IsPathRooted(command) || !command.Contains(' ') ? command.Length : command.IndexOf(' ');
        rest = command[end..].Trim();
        return command[..end];
    }

    private static string FindFile(string file)
    {
        if (Path.IsPathRooted(file)) return File.Exists(file) || !File.Exists(file + ".exe") ? file : file + ".exe";
        if (file.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return file;

        string name = Path.HasExtension(file) ? file : file + ".exe";
        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
            using var appPath = baseKey.OpenSubKey($@"{CurrentVersion}\App Paths\{name}");
            if (appPath?.GetValue(null) is string { Length: > 0 } registered) return Environment.ExpandEnvironmentVariables(registered).Trim('"');
        }

        return new[] { Environment.SystemDirectory, Environment.GetFolderPath(Environment.SpecialFolder.Windows) }
            .Concat((Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Select(folder => Path.Combine(folder.Trim('"'), name))
            .FirstOrDefault(File.Exists) ?? file;
    }

    /// <summary>A network path, a removable disk, a bare name or a folder without access is "unknown", not "missing".</summary>
    internal static bool IsCertainlyMissing(string path)
    {
        try
        {
            if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal)) return false;
            if (new DriveInfo(path) is not { DriveType: DriveType.Fixed, IsReady: true }) return false;
            File.GetAttributes(path);
            return false;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return true;
        }
        catch (Exception ex) when (IsAccessError(ex) || ex is ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    private static bool Attempt(string failure, Func<bool> change)
    {
        try
        {
            return change();
        }
        catch (Exception ex) when (IsAccessError(ex) || ex is JsonException or ArgumentException or InvalidOperationException)
        {
            FileLogger.Default.Error($"[StartupManager] {failure}: {ex.Message}");
            return false;
        }
    }

    private static bool IsAccessError(Exception ex) => ex is IOException or UnauthorizedAccessException or SecurityException;
}

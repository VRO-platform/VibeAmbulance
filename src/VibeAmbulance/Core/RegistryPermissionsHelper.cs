using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace VibeAmbulance.Core;

/// <summary>
/// Deletes registry keys and values. The ordinary deletion always comes first; only when Windows denies access
/// are owner and permissions changed, for exactly the keys being deleted. Whatever still exists afterwards
/// gets its original owner and permissions back.
/// </summary>
public static class RegistryPermissionsHelper
{
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID_AND_ATTRIBUTES
    {
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privilege;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern bool LookupPrivilegeValue(string? lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr TokenHandle,
        bool DisableAllPrivileges,
        ref TOKEN_PRIVILEGES NewState,
        uint BufferLengthInBytes,
        IntPtr PreviousState,
        IntPtr ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    /// <summary>Roots and trees Windows services itself with. Nothing below them is ever deleted or unlocked.</summary>
    private static readonly string[] ServicingTrees =
    [
        "SYSTEM", "SAM", "SECURITY", "HARDWARE", "COMPONENTS", "DRIVERS", "BCD00000000",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate"
    ];

    private static bool _privilegesEnabled;
    private static readonly object _syncLock = new();

    /// <summary>
    /// Enables SeTakeOwnershipPrivilege, SeRestorePrivilege, and SeBackupPrivilege on the current process token.
    /// </summary>
    public static void EnableRequiredPrivileges()
    {
        if (_privilegesEnabled) return;
        lock (_syncLock)
        {
            if (_privilegesEnabled) return;

            string[] privileges = ["SeTakeOwnershipPrivilege", "SeRestorePrivilege", "SeBackupPrivilege"];
            using var currentProc = Process.GetCurrentProcess();
            if (!OpenProcessToken(currentProc.Handle, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out IntPtr hToken)) return;
            try
            {
                foreach (var priv in privileges)
                {
                    if (!LookupPrivilegeValue(null, priv, out LUID luid)) continue;
                    var tp = new TOKEN_PRIVILEGES
                    {
                        PrivilegeCount = 1,
                        Privilege = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = SE_PRIVILEGE_ENABLED }
                    };
                    AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                }
                _privilegesEnabled = true;
            }
            finally
            {
                CloseHandle(hToken);
            }
        }
    }

    /// <summary>True for machine keys that belong to Windows servicing and must never be touched.</summary>
    public static bool IsServicingKey(RegistryHive hive, string keyPath)
    {
        if (hive != RegistryHive.LocalMachine) return false;

        string clean = string.Join('\\', keyPath.Split('\\', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        const string wow = @"SOFTWARE\WOW6432Node\";
        if (clean.StartsWith(wow, StringComparison.OrdinalIgnoreCase)) clean = @"SOFTWARE\" + clean[wow.Length..];

        return ServicingTrees.Any(tree =>
            clean.Equals(tree, StringComparison.OrdinalIgnoreCase) ||
            clean.StartsWith(tree + "\\", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Deletes a key with everything below it. False when it does not exist, is protected or could not be deleted.</summary>
    public static bool ForceDeleteKeyTree(RegistryHive hive, RegistryView view, string keyPath)
    {
        return Delete(hive, view, keyPath, wholeTree: true,
            exists: baseKey => KeyExists(baseKey, keyPath),
            delete: baseKey => baseKey.DeleteSubKeyTree(keyPath, throwOnMissingSubKey: false));
    }

    /// <summary>Deletes one value; null or an empty name is the default value. The key itself always stays.</summary>
    public static bool ForceDeleteValue(RegistryHive hive, RegistryView view, string keyPath, string? valueName)
    {
        string name = valueName ?? string.Empty;
        return Delete(hive, view, keyPath, wholeTree: false,
            exists: baseKey =>
            {
                using var key = baseKey.OpenSubKey(keyPath, writable: false);
                return key != null && key.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase);
            },
            delete: baseKey =>
            {
                using var key = baseKey.OpenSubKey(keyPath, writable: true);
                key?.DeleteValue(name, throwOnMissingValue: false);
            });
    }

    private static bool Delete(
        RegistryHive hive, RegistryView view, string keyPath, bool wholeTree,
        Func<RegistryKey, bool> exists, Action<RegistryKey> delete)
    {
        if (string.IsNullOrWhiteSpace(keyPath)) return false;
        if (IsServicingKey(hive, keyPath))
        {
            FileLogger.Default.Warning(T($"[RegistryPermissionsHelper] Отказ: '{keyPath}' относится к обслуживанию Windows."));
            return false;
        }

        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            try
            {
                if (!exists(baseKey)) return false;
                delete(baseKey);
                if (!exists(baseKey)) return true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
            {
                // Access denied: handled below.
            }

            FileLogger.Default.Info(T($"[RegistryPermissionsHelper] Обычное удаление '{keyPath}' запрещено, временно меняются права только на эту запись."));
            EnableRequiredPrivileges();
            var originals = new List<OriginalSecurity>();
            try
            {
                if (!Unlock(baseKey, keyPath, wholeTree, originals)) return false;
                delete(baseKey);
                return !exists(baseKey);
            }
            finally
            {
                // Parents first: permissions inherited by the children follow from them.
                foreach (var original in originals) Restore(baseKey, original);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            FileLogger.Default.Warning(T($"[RegistryPermissionsHelper] Не удалось удалить '{keyPath}': {ex.Message}"));
            return false;
        }
    }

    private static bool KeyExists(RegistryKey baseKey, string keyPath)
    {
        using var key = baseKey.OpenSubKey(keyPath, writable: false);
        return key != null;
    }

    private sealed record OriginalSecurity(string KeyPath, byte[] Descriptor)
    {
        public bool OwnerChanged { get; set; }
    }

    /// <summary>Remembers the security of the key (and its subkeys) and gives the current user access to it. The parent is never touched.</summary>
    private static bool Unlock(RegistryKey baseKey, string keyPath, bool wholeTree, List<OriginalSecurity> originals)
    {
        OriginalSecurity original;
        try
        {
            using var key = baseKey.OpenSubKey(keyPath, RegistryKeyPermissionCheck.ReadSubTree, RegistryRights.ReadPermissions);
            if (key == null) return true;
            original = new OriginalSecurity(keyPath,
                key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access).GetSecurityDescriptorBinaryForm());
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            // Without the original permissions there would be nothing to restore.
            FileLogger.Default.Warning(T($"[RegistryPermissionsHelper] Права '{keyPath}' не читаются, запись не изменяется: {ex.Message}"));
            return false;
        }
        originals.Add(original);

        try
        {
            GrantAccess(baseKey, keyPath);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            using (var key = baseKey.OpenSubKey(keyPath, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.TakeOwnership))
            {
                var owner = new RegistrySecurity();
                owner.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
                key?.SetAccessControl(owner);
            }
            original.OwnerChanged = true;
            GrantAccess(baseKey, keyPath);
        }

        if (!wholeTree) return true;

        using var parent = baseKey.OpenSubKey(keyPath, writable: false);
        return parent == null || parent.GetSubKeyNames().All(name => Unlock(baseKey, $@"{keyPath}\{name}", wholeTree, originals));
    }

    private static void GrantAccess(RegistryKey baseKey, string keyPath)
    {
        using var key = baseKey.OpenSubKey(keyPath, RegistryKeyPermissionCheck.ReadWriteSubTree,
            RegistryRights.ChangePermissions | RegistryRights.ReadPermissions);
        if (key == null) return;

        var security = key.GetAccessControl(AccessControlSections.Access);
        foreach (RegistryAccessRule rule in security.GetAccessRules(true, false, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Deny) security.RemoveAccessRuleSpecific(rule);
        }
        security.AddAccessRule(new RegistryAccessRule(
            WindowsIdentity.GetCurrent().User!, RegistryRights.FullControl, AccessControlType.Allow));
        key.SetAccessControl(security);
    }

    private static void Restore(RegistryKey baseKey, OriginalSecurity original)
    {
        try
        {
            var sections = AccessControlSections.Access;
            var rights = RegistryRights.ChangePermissions | RegistryRights.ReadPermissions;
            if (original.OwnerChanged)
            {
                sections |= AccessControlSections.Owner;
                rights |= RegistryRights.TakeOwnership;
            }

            using var key = baseKey.OpenSubKey(original.KeyPath, RegistryKeyPermissionCheck.ReadWriteSubTree, rights);
            if (key == null) return; // deleted, nothing to restore

            var security = new RegistrySecurity();
            security.SetSecurityDescriptorBinaryForm(original.Descriptor, sections);
            key.SetAccessControl(security);
        }
        catch (Exception ex)
        {
            FileLogger.Default.Error(T($"[RegistryPermissionsHelper] Не удалось вернуть исходные права '{original.KeyPath}': {ex.Message}"));
        }
    }
}

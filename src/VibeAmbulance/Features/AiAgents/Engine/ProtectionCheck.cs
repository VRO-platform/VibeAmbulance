using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.SystemSecurity.Models;

namespace VibeAmbulance.Features.AiAgents.Engine;

/// <summary>Windows protection that is often weakened "so that it works": antivirus exclusions and extra trusted certificates.</summary>
internal static partial class ProtectionCheck
{
    #region Antivirus exclusions

    private const string ExclusionsKey = @"SOFTWARE\Microsoft\Windows Defender\Exclusions";

    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
        { "exe", "dll", "sys", "com", "scr", "msi", "ps1", "psm1", "bat", "cmd", "vbs", "js", "jse", "wsf", "hta", "lnk", "jar", "py" };

    /// <summary>Reading needs administrator rights; without them Windows answers with an exception, not with an empty list.</summary>
    public static IEnumerable<SystemSecurityIssue> CheckExclusions() =>
        ReadExclusions("Paths").Select(v => Exclusion("ExclusionPath", "Paths", v, AssessPath(v)))
            .Concat(ReadExclusions("Extensions").Select(v => Exclusion("ExclusionExtension", "Extensions", v, AssessExtension(v))))
            .Concat(ReadExclusions("Processes").Select(v => Exclusion("ExclusionProcess", "Processes", v, AssessProcess(v))));

    private static IReadOnlyList<string> ReadExclusions(string kind)
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"{ExclusionsKey}\{kind}");
        return key?.GetValueNames().Where(n => n.Length > 0).ToList() ?? [];
    }

    internal static (SecuritySeverity Severity, string Details) AssessPath(string path)
    {
        string full = Path.TrimEndingDirectorySeparator(Environment.ExpandEnvironmentVariables(path).TrimEnd('*').TrimEnd());
        string root = Path.GetPathRoot(full) ?? "";
        if (full.Length <= 3 || full.Equals(Path.TrimEndingDirectorySeparator(root), StringComparison.OrdinalIgnoreCase))
            return (SecuritySeverity.Critical, T("Антивирус не проверяет целый диск."));

        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string[] entrances =
        [
            profile, Path.GetDirectoryName(profile) ?? profile, Path.Combine(profile, "Downloads"), Path.Combine(profile, "Desktop"),
            Path.Combine(profile, "AppData"), local, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), Path.Combine(local, "Temp"),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"),
            Environment.GetFolderPath(Environment.SpecialFolder.System), Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        ];
        return entrances.Contains(full, StringComparer.OrdinalIgnoreCase)
            ? (SecuritySeverity.Critical, T("Антивирус не проверяет папку, куда чаще всего попадают вредоносные файлы."))
            : (SecuritySeverity.Recommendation, T("Антивирус не проверяет эту папку. Так ускоряют сборку проектов, но скачанные пакеты и файлы в ней тоже остаются без проверки."));
    }

    internal static (SecuritySeverity Severity, string Details) AssessExtension(string extension) =>
        ExecutableExtensions.Contains(extension.TrimStart('*', '.'))
            ? (SecuritySeverity.Critical, T("Антивирус не проверяет все файлы этого типа, а в них как раз и бывают вирусы."))
            : (SecuritySeverity.Recommendation, T("Антивирус не проверяет файлы этого типа ни в одной папке."));

    internal static (SecuritySeverity Severity, string Details) AssessProcess(string process)
    {
        string name = Path.GetFileNameWithoutExtension(process);
        bool runsAnything = OpenAccessCheck.DevelopmentProgram().IsMatch(name) || LeftoversCheck.ScriptHost().IsMatch(name) || name is "git" or "npm" or "*";
        return (runsAnything ? SecuritySeverity.Warning : SecuritySeverity.Recommendation, runsAnything
            ? T("Антивирус не проверяет файлы, которые открывает эта программа, а она запускает любые скрипты.")
            : T("Антивирус не проверяет файлы, которые открывает эта программа."));
    }

    private static SystemSecurityIssue Exclusion(string parameter, string kind, string value, (SecuritySeverity Severity, string Details) assessment) => new()
    {
        Category = SystemSecurityCategory.AgentProtection,
        Severity = assessment.Severity,
        Title = T("Исключение антивируса"),
        Target = value,
        Details = assessment.Details,
        ActionableAdvice = T("Удалите исключение, если не помните, зачем оно. Антивирус снова начнёт проверять эти файлы."),
        CanFix = true,
        FixActionName = T("Удалить исключение"),
        RawItem = new AgentFix([T($"Из исключений Microsoft Defender будет удалено: {value}")], async ct =>
        {
            var result = await ProcessRunner.RunAsync("powershell.exe",
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", $"Remove-MpPreference -{parameter} {ProcessRunner.QuoteForPowerShell(value)} -ErrorAction Stop"], ct: ct);
            return ReadExclusions(kind).Contains(value, StringComparer.OrdinalIgnoreCase)
                ? (false, T($"Исключение осталось: {(result.StartError ?? result.StdErr).Trim()}"))
                : (true, T("Исключение удалено, антивирус снова проверяет эти файлы."));
        }),
    };

    #endregion

    #region Trusted certificates

    /// <summary>Tools for local HTTPS and for reading traffic add their own authority, and its key lies in a file on this computer.</summary>
    [GeneratedRegex(@"mkcert|mitmproxy|DO_NOT_TRUST|Fiddler|Charles Proxy|PortSwigger|OWASP|\bZAP\b|Proxyman|HTTP Toolkit|Caddy Local Authority|Requestly", RegexOptions.IgnoreCase)]
    private static partial Regex DevelopmentAuthority();

    internal static bool IsDevelopmentAuthority(string subject) => DevelopmentAuthority().IsMatch(subject);

    public static IEnumerable<SystemSecurityIssue> CheckCertificates()
    {
        // The user's list also shows the certificates of the whole computer, so each is taken once, where it really lies
        var seen = new HashSet<string>();
        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            using var store = new X509Store(StoreName.Root, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (var certificate in store.Certificates)
            {
                using (certificate)
                {
                    if (!IsDevelopmentAuthority(certificate.Subject) || !seen.Add(certificate.Thumbprint)) continue;
                    yield return Certificate(location, certificate.Thumbprint, certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false));
                }
            }
        }
    }

    private static SystemSecurityIssue Certificate(StoreLocation location, string thumbprint, string name) => new()
    {
        Category = SystemSecurityCategory.AgentProtection,
        Severity = SecuritySeverity.Warning,
        Title = T($"Windows доверяет сертификату для разработки: {name}"),
        Target = T($"Корневые сертификаты, {(location == StoreLocation.LocalMachine ? T("для всех") : T("только для вас"))}, {thumbprint}"),
        Details = T("Его ставят для локального HTTPS или просмотра трафика. Ключ лежит в файле на этом компьютере: кто его получит, сможет подделать для вас любой сайт."),
        ActionableAdvice = T("Удалите, если сейчас им не пользуетесь. Вернуть можно той же программой, например командой mkcert -install."),
        CanFix = true,
        FixActionName = T("Удалить сертификат"),
        RawItem = AgentFix.Sync(T($"Из доверенных корневых сертификатов будет удалён «{name}»."), () =>
        {
            using var store = new X509Store(StoreName.Root, location);
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            try
            {
                store.RemoveRange(store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false));
            }
            catch (CryptographicException ex)
            {
                // For the user's own list Windows asks once more, and the answer may be "no"
                return (false, T($"Сертификат остался: {ex.Message}"));
            }
            return store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false).Count == 0
                ? (true, T("Сертификат удалён из доверенных."))
                : (false, T("Сертификат остался в списке доверенных."));
        }),
    };

    #endregion
}

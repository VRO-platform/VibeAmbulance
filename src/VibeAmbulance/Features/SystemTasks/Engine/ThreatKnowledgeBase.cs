using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using VibeAmbulance.Core;
using VibeAmbulance.Features.SystemTasks.Models;

namespace VibeAmbulance.Features.SystemTasks.Engine;

/// <summary>
/// The only place that decides how dangerous a process or a service is; the process list, the service list
/// and the memory scanner all ask it, so they cannot contradict each other.
/// The word "danger" is used only for facts that have no ordinary explanation. A trusted signature counts as proof
/// of origin; a company name or a folder does not, because anybody can choose them.
/// </summary>
public sealed partial class ThreatKnowledgeBase
{
    /// <summary>
    /// Known Windows Core System process names that are essential to OS operation.
    /// Strict rule: These MUST reside in protected Windows system folders.
    /// If running from outside system folders, they are classified as DANGEROUS masquerading impostors.
    /// </summary>
    private static readonly HashSet<string> CoreSystemProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe",
        "csrss.exe",
        "smss.exe",
        "lsass.exe",
        "services.exe",
        "wininit.exe",
        "winlogon.exe",
        "explorer.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "taskhostw.exe",
        "SearchHost.exe",
        "StartMenuExperienceHost.exe",
        "ctfmon.exe",
        "RuntimeBroker.exe",
        "smartscreen.exe",
        "conhost.exe"
    };

    /// <summary>
    /// File extensions frequently used in double-extension attacks to deceive users (e.g. invoice.pdf.exe).
    /// </summary>
    private static readonly HashSet<string> DeceptiveSecondaryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        "pdf", "docx", "doc", "xlsx", "xls", "pptx", "ppt", "txt", "rtf", "csv",
        "jpg", "jpeg", "png", "gif", "bmp", "svg", "webp",
        "mp3", "mp4", "avi", "mkv", "mov", "wav",
        "zip", "rar", "7z", "tar", "gz", "iso"
    };

    /// <summary>
    /// Executable target extensions targeted by double-extension deceptions.
    /// </summary>
    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".pif", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".hta", ".cpl", ".com"
    };

    /// <summary>
    /// Programs that run a command given to them as text. The same words in the arguments of any other program
    /// (a commit message, a search query) mean nothing.
    /// </summary>
    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"
    };

    [GeneratedRegex(@"[-/]e(?:c|nc\w*)?\s+([A-Za-z0-9+/=]{8,})", RegexOptions.IgnoreCase)]
    private static partial Regex EncodedCommandRegex();

    [GeneratedRegex(@"[-/]w\w*\s+h\w*", RegexOptions.IgnoreCase)]
    private static partial Regex HiddenWindowRegex();

    [GeneratedRegex(@"\b(?:DownloadString|DownloadData|DownloadFile|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|curl|wget)\b", RegexOptions.IgnoreCase)]
    private static partial Regex DownloadRegex();

    [GeneratedRegex(@"\b(?:iex|Invoke-Expression)\b|Reflection\.Assembly\]::Load", RegexOptions.IgnoreCase)]
    private static partial Regex ExecuteTextRegex();

    [GeneratedRegex(@"\bmshta(?:\.exe)?""?\s+""?(?:https?:|javascript:|vbscript:)|\bregsvr32\b.*/i:""?https?:", RegexOptions.IgnoreCase)]
    private static partial Regex RemoteScriptRegex();

    [GeneratedRegex(@"\bcertutil\b.*[-/]urlcache\b.*https?:|\bbitsadmin\b.*/transfer\b.*https?:", RegexOptions.IgnoreCase)]
    private static partial Regex ToolDownloadRegex();

    private readonly string _winDir;
    private readonly string _sys32Dir;
    private readonly string _sysWow64Dir;
    private readonly string _sysAppsDir;
    private readonly string _tempDir;
    private readonly string _userTempDir;

    public ThreatKnowledgeBase()
    {
        _winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        _sys32Dir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        _sysWow64Dir = Path.Combine(_winDir, "SysWOW64");
        _sysAppsDir = Path.Combine(_winDir, "SystemApps");
        _tempDir = Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        _userTempDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp");
    }

    /// <summary>
    /// Determines whether the given process name is a recognized Windows Core system binary.
    /// </summary>
    public bool IsCoreSystemProcess(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        string name = EnsureExeExtension(processName);
        return CoreSystemProcessNames.Contains(name);
    }

    /// <summary>
    /// Verifies if a process resides strictly within its authorized legitimate system directories.
    /// </summary>
    public bool IsLegitimateSystemPath(string processName, string? processPath)
    {
        if (string.IsNullOrWhiteSpace(processPath)) return false;

        string normalizedName = EnsureExeExtension(processName);
        string normalizedPath = NormalizePath(processPath);

        // Explorer.exe resides in C:\Windows\ or C:\Windows\SysWOW64\
        if (normalizedName.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
        {
            return IsPathInDirectory(normalizedPath, _winDir, allowSubdirectories: false) ||
                   IsPathInDirectory(normalizedPath, _sys32Dir, allowSubdirectories: false) ||
                   IsPathInDirectory(normalizedPath, _sysWow64Dir, allowSubdirectories: false) ||
                   normalizedPath.Equals(Path.Combine(_winDir, "explorer.exe"), StringComparison.OrdinalIgnoreCase) ||
                   normalizedPath.Equals(Path.Combine(_sysWow64Dir, "explorer.exe"), StringComparison.OrdinalIgnoreCase);
        }

        // Modern Windows App components like SearchHost and StartMenuExperienceHost reside in SystemApps
        if (normalizedName.Equals("SearchHost.exe", StringComparison.OrdinalIgnoreCase) ||
            normalizedName.Equals("StartMenuExperienceHost.exe", StringComparison.OrdinalIgnoreCase))
        {
            return IsPathInDirectory(normalizedPath, _sysAppsDir, allowSubdirectories: true) ||
                   normalizedPath.Contains(@"\SystemApps\", StringComparison.OrdinalIgnoreCase);
        }

        // RuntimeBroker can be in System32, SysWOW64, or SystemApps
        if (normalizedName.Equals("RuntimeBroker.exe", StringComparison.OrdinalIgnoreCase))
        {
            return IsPathInDirectory(normalizedPath, _sys32Dir, allowSubdirectories: false) ||
                   IsPathInDirectory(normalizedPath, _sysWow64Dir, allowSubdirectories: false) ||
                   IsPathInDirectory(normalizedPath, _sysAppsDir, allowSubdirectories: true) ||
                   normalizedPath.Contains(@"\SystemApps\", StringComparison.OrdinalIgnoreCase);
        }

        // Standard core binaries (svchost, csrss, lsass, services, wininit, winlogon, dwm, etc.)
        // MUST reside strictly in System32 or SysWOW64
        return IsPathInDirectory(normalizedPath, _sys32Dir, allowSubdirectories: false) ||
               IsPathInDirectory(normalizedPath, _sysWow64Dir, allowSubdirectories: false);
    }

    /// <summary>
    /// Detects deceptive double extension patterns (e.g. invoice.pdf.exe, photo.jpg.exe, table.xlsx.exe).
    /// </summary>
    public bool HasDoubleExtension(string fileNameOrPath, out string disguisedExtension)
    {
        disguisedExtension = string.Empty;
        if (string.IsNullOrWhiteSpace(fileNameOrPath)) return false;

        string fileName = Path.GetFileName(fileNameOrPath);
        string currentExt = Path.GetExtension(fileName);

        if (!ExecutableExtensions.Contains(currentExt))
        {
            return false;
        }

        string withoutExt = Path.GetFileNameWithoutExtension(fileName);
        string secondaryExt = Path.GetExtension(withoutExt);

        if (string.IsNullOrEmpty(secondaryExt))
        {
            return false;
        }

        string trimmedSecExt = secondaryExt.TrimStart('.');
        if (DeceptiveSecondaryExtensions.Contains(trimmedSecExt))
        {
            disguisedExtension = trimmedSecExt;
            return true;
        }

        return false;
    }

    /// <summary>
    /// Checks if a path is located within a temporary directory (%TEMP%, Windows\Temp, AppData\Local\Temp).
    /// </summary>
    public bool IsTempDirectory(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;

        string norm = NormalizePath(path);
        if (norm.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains(@"\Temporary Internet Files\", StringComparison.OrdinalIgnoreCase) ||
            IsPathInDirectory(norm, _tempDir, allowSubdirectories: true) ||
            IsPathInDirectory(norm, _userTempDir, allowSubdirectories: true))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Checks service binary paths for the CWE-428 Unquoted Service Path vulnerability.
    /// An unquoted binary path containing spaces allows local privilege escalation.
    /// </summary>
    public bool IsUnquotedServicePath(string? binaryPath, out string unquotedExePath)
    {
        unquotedExePath = string.Empty;
        if (string.IsNullOrWhiteSpace(binaryPath)) return false;

        string trimmed = binaryPath.Trim();

        // If the path begins with an opening double quote, it is safely enclosed
        if (trimmed.StartsWith('"'))
        {
            return false;
        }

        // Locate executable extension (.exe)
        int exeIndex = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIndex >= 0)
        {
            string exePart = trimmed.Substring(0, exeIndex + 4).Trim();
            if (exePart.Contains(' '))
            {
                unquotedExePath = exePart;
                return true;
            }
        }
        else
        {
            // For batch/cmd service files
            int batIndex = trimmed.IndexOf(".bat", StringComparison.OrdinalIgnoreCase);
            if (batIndex < 0) batIndex = trimmed.IndexOf(".cmd", StringComparison.OrdinalIgnoreCase);

            if (batIndex >= 0)
            {
                string scriptPart = trimmed.Substring(0, batIndex + 4).Trim();
                if (scriptPart.Contains(' '))
                {
                    unquotedExePath = scriptPart;
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Looks for commands that fetch and run foreign code. Single flags such as -NoProfile, -ExecutionPolicy Bypass
    /// or an encoded command are normal for installers and developer tools and are not reported on their own.
    /// </summary>
    public ThreatLevel AnalyzeCommandLine(string processName, string? commandLine, out string evidence)
    {
        evidence = string.Empty;
        if (string.IsNullOrWhiteSpace(commandLine) || !ScriptHosts.Contains(EnsureExeExtension(processName))) return ThreatLevel.Safe;

        var signs = new List<string>();
        string text = commandLine;

        string? payload = EncodedCommandRegex().Match(commandLine) is { Success: true } match ? TryDecodePowerShellBase64(match.Groups[1].Value) : null;
        if (payload is not null)
        {
            signs.Add(T($"команда закодирована, внутри: {(payload.Length > 80 ? payload[..77] + "..." : payload)}"));
            text += " " + payload;
        }

        bool hidden = HiddenWindowRegex().IsMatch(commandLine);
        if (hidden) signs.Add(T("окно скрыто от пользователя"));

        bool downloadsAndRuns = DownloadRegex().IsMatch(text) && ExecuteTextRegex().IsMatch(text);
        if (downloadsAndRuns) signs.Add(T("скачивает код из интернета и сразу выполняет его"));

        bool remoteScript = RemoteScriptRegex().IsMatch(text);
        if (remoteScript) signs.Add(T("выполняет код прямо с веб-страницы"));

        bool toolDownload = ToolDownloadRegex().IsMatch(text);
        if (toolDownload) signs.Add(T("скачивает файл служебной программой Windows, которой обычно для этого не пользуются"));

        bool concealed = hidden || payload is not null;
        var level = remoteScript || (downloadsAndRuns && concealed) ? ThreatLevel.Dangerous
            : downloadsAndRuns || toolDownload || (hidden && payload is not null) ? ThreatLevel.Suspicious
            : ThreatLevel.Safe;
        if (level != ThreatLevel.Safe) evidence = string.Join("; ", signs);
        return level;
    }

    /// <param name="signature">Result of <see cref="AuthenticodeVerifier"/> for the file, or null when it was not checked.</param>
    public ThreatAssessment EvaluateProcess(int pid, string name, string path, string commandLine, bool isElevated, SignatureInfo? signature = null)
    {
        string procName = EnsureExeExtension(name);
        string normalizedPath = NormalizePath(path);
        bool isTrusted = signature is { IsTrusted: true };
        string signatureText = signature?.StatusText ?? T("Подпись файла не проверялась");

        ThreatAssessment Result(ThreatLevel level, string category, string rationale, bool masquerading = false)
            => new(level, procName, rationale, masquerading, category, $"PID {pid}, {(normalizedPath.Length > 0 ? normalizedPath : T("путь недоступен"))}");

        if (normalizedPath.Length == 0)
        {
            // Idle, System, Registry and Memory Compression are parts of the kernel and have no file at all.
            return CriticalProcesses.Contains(name)
                ? Result(ThreatLevel.Safe, "CoreWindowsSystem", T("Системный процесс Windows. Он защищён, поэтому путь к файлу не показывается."))
                : Result(ThreatLevel.Info, "NoAccess", T("Windows не дала прочитать путь к файлу, поэтому проверить программу нельзя."));
        }

        bool isCore = IsCoreSystemProcess(procName);
        if (isCore && !IsLegitimateSystemPath(procName, normalizedPath))
        {
            return signature is { IsMicrosoft: true }
                ? Result(ThreatLevel.Suspicious, "MasqueradingSystemProcess",
                    T($"Настоящий файл Microsoft «{procName}», но запущен не из системной папки: {normalizedPath}. Проверьте, какая программа его туда скопировала."))
                : Result(ThreatLevel.Dangerous, "MasqueradingSystemProcess",
                    T($"Программа маскируется под системный процесс «{procName}»: настоящий находится в папке Windows, а этот запущен из {normalizedPath}."), masquerading: true);
        }

        if (HasDoubleExtension(procName, out string disguisedExt) || HasDoubleExtension(normalizedPath, out disguisedExt))
        {
            return Result(isTrusted ? ThreatLevel.Suspicious : ThreatLevel.Dangerous, "DoubleExtensionDeception",
                T($"Программа выдаёт себя за документ: в имени файла два расширения (.{disguisedExt} и настоящее). {signatureText}."), masquerading: true);
        }

        var commandLevel = AnalyzeCommandLine(procName, commandLine, out string commandEvidence);
        if (commandLevel != ThreatLevel.Safe)
        {
            return Result(commandLevel, "SuspiciousCommandLine", T($"Необычная команда запуска: {commandEvidence}.")) with { DetailedEvidence = commandLine };
        }

        if (signature is { Status: SignatureStatus.Tampered })
        {
            return Result(ThreatLevel.Suspicious, "TamperedFile", T("Файл программы изменён после того, как его подписал разработчик. Переустановите программу с официального сайта."));
        }

        if (IsTempDirectory(normalizedPath))
        {
            return isTrusted
                ? Result(ThreatLevel.Info, "TempExecution", T($"Запущен из временной папки, обычно это установщик. {signatureText}."))
                : Result(ThreatLevel.Suspicious, "TempExecution",
                    T($"Программа без проверенной подписи запущена из временной папки: {normalizedPath}. Если вы сейчас ничего не устанавливаете, проверьте её антивирусом."));
        }

        if (IsPathInDirectory(normalizedPath, _winDir, allowSubdirectories: true) && (signature is null || signature.IsMicrosoft))
        {
            return Result(ThreatLevel.Safe, isCore ? "CoreWindowsSystem" : "WindowsComponent", T($"Компонент Windows. {signatureText}."));
        }

        return isTrusted
            ? Result(ThreatLevel.VerifiedVendor, $"VerifiedVendor:{signature!.SignerName}", $"{signatureText}.")
            : Result(ThreatLevel.Info, "UnverifiedPublisher", T($"{signatureText}. Так бывает у небольших программ и инструментов разработчика; само по себе это не угроза."));
    }

    /// <param name="signature">Signature of the file with the code of the service (for svchost.exe it is the DLL), or null when not checked.</param>
    public ServiceThreatAssessment EvaluateService(string name, string displayName, string binaryPath, bool isRunning, SignatureInfo? signature = null)
    {
        string exePath = NormalizePath(ExtractExecutableFromServicePath(NormalizePath(binaryPath, keepQuotes: true)));
        if (exePath.Length > 0 && !Path.IsPathFullyQualified(exePath)) exePath = Path.Combine(_sys32Dir, exePath);
        string exeName = Path.GetFileName(exePath);

        ServiceThreatAssessment Result(ThreatLevel level, string rationale, string suggestion = "", string unquotedPath = "")
            => new(level, name, displayName, binaryPath, unquotedPath.Length > 0, unquotedPath, rationale, suggestion);

        if (IsCoreSystemProcess(exeName) && !IsLegitimateSystemPath(exeName, exePath))
        {
            return Result(ThreatLevel.Dangerous,
                T($"Файл службы, маскирующийся под системный «{exeName}», лежит вне папки Windows: {exePath}."),
                T("Проверьте компьютер антивирусом, затем остановите и отключите службу."));
        }

        if (HasDoubleExtension(exeName, out string disguisedExt))
        {
            return Result(ThreatLevel.Dangerous,
                T($"Файл службы выдаёт себя за документ: в имени два расширения (.{disguisedExt} и настоящее)."),
                T("Проверьте компьютер антивирусом, затем остановите и отключите службу."));
        }

        if (IsTempDirectory(exePath))
        {
            return Result(ThreatLevel.Suspicious,
                T($"Служба запускается из временной папки: {exePath}. Обычные программы так не делают."),
                T("Выясните, какая программа создала службу."));
        }

        // For Store applications Windows itself writes the path this way, and nobody else can create files in that folder.
        if (!exePath.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) && IsUnquotedServicePath(binaryPath, out string unquotedPath))
        {
            return Result(ThreatLevel.Suspicious,
                T($"Путь к файлу службы содержит пробелы, но записан без кавычек: {unquotedPath}. Windows может запустить вместо него чужой файл, если кто-то положит его по более короткому пути. Это ошибка установщика программы (CWE-428), а не вирус."),
                T($"Обновите или переустановите программу. Правильная запись в реестре: HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}, ImagePath = \"{unquotedPath}\""),
                unquotedPath);
        }

        return signature switch
        {
            null => Result(ThreatLevel.Safe, T("Замечаний нет.")),
            { Status: SignatureStatus.Tampered } => Result(ThreatLevel.Suspicious, T("Файл службы изменён после того, как его подписал разработчик."), T("Переустановите программу, которой принадлежит служба.")),
            { IsMicrosoft: true } => Result(ThreatLevel.Safe, T($"Служба Microsoft. {signature.StatusText}.")),
            { IsTrusted: true } => Result(ThreatLevel.VerifiedVendor, $"{signature.StatusText}."),
            { Status: SignatureStatus.Unknown } => Result(ThreatLevel.Info, T("Файл службы не найден или недоступен: возможно, программа уже удалена.")),
            _ => Result(ThreatLevel.Info, T($"{signature.StatusText}. Само по себе это не угроза.")),
        };
    }

    #region Helper Methods

    private static string EnsureExeExtension(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return string.Empty;
        return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name : name + ".exe";
    }

    /// <param name="keepQuotes">Keeps the quotes and the arguments of a service command as they are.</param>
    internal static string NormalizePath(string? path, bool keepQuotes = false)
    {
        if (string.IsNullOrWhiteSpace(path)) return string.Empty;
        string result = Environment.ExpandEnvironmentVariables(path.Trim());
        if (!keepQuotes) result = result.Trim('"').Replace('/', '\\');
        if (result.StartsWith(@"\??\", StringComparison.Ordinal)) result = result[4..];

        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (result.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) return Path.Combine(windows, result[12..]);
        if (result.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) return Path.Combine(windows, result);
        return result;
    }

    private static bool IsPathInDirectory(string path, string targetDirectory, bool allowSubdirectories)
    {
        // A relative path would be resolved against the current folder of this program and could look like a system one.
        if (!Path.IsPathFullyQualified(path) || string.IsNullOrWhiteSpace(targetDirectory)) return false;

        string normPath = Path.GetFullPath(path).TrimEnd('\\');
        string normTarget = Path.GetFullPath(targetDirectory).TrimEnd('\\');

        if (allowSubdirectories)
        {
            return normPath.StartsWith(normTarget + "\\", StringComparison.OrdinalIgnoreCase) ||
                   normPath.Equals(normTarget, StringComparison.OrdinalIgnoreCase);
        }
        else
        {
            string? dir = Path.GetDirectoryName(normPath);
            return dir != null && dir.Equals(normTarget, StringComparison.OrdinalIgnoreCase);
        }
    }

    internal static string ExtractExecutableFromServicePath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return string.Empty;
        string trimmed = rawPath.Trim();

        if (trimmed.StartsWith('"'))
        {
            int closeQuote = trimmed.IndexOf('"', 1);
            if (closeQuote > 1)
            {
                return trimmed.Substring(1, closeQuote - 1);
            }
        }

        int exeIdx = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx >= 0)
        {
            return trimmed.Substring(0, exeIdx + 4).Trim();
        }

        int firstSpace = trimmed.IndexOf(' ');
        return firstSpace > 0 ? trimmed.Substring(0, firstSpace) : trimmed;
    }

    private static string? TryDecodePowerShellBase64(string base64String)
    {
        try
        {
            string decoded = Encoding.Unicode.GetString(Convert.FromBase64String(base64String));
            return Regex.Replace(decoded, @"\s+", " ").Trim();
        }
        catch (FormatException)
        {
            return null;
        }
    }

    #endregion
}

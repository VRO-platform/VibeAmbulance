using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using VibeAmbulance.Features.SystemSecurity.Models;
using VibeAmbulance.Features.SystemTasks.Engine;

namespace VibeAmbulance.Features.AiAgents.Engine;

/// <summary>Programs that still run after the work, and those that will start by themselves again.</summary>
internal static partial class LeftoversCheck
{
    /// <summary>Windows gives ports from here on to programs that do not care about the number, so nobody typed them into a config.</summary>
    private const int FirstRandomPort = 49152;

    [GeneratedRegex(@"^(node|deno|bun|pythonw?|python\d[\d.]*|py|ruby|php|php-cgi|uvicorn|streamlit|jupyter[\w-]*)$", RegexOptions.IgnoreCase)]
    private static partial Regex ScriptRuntime();

    /// <summary>Windows programs that run a script or a command given to them.</summary>
    [GeneratedRegex(@"^(powershell|pwsh|cmd|wscript|cscript|mshta|bash|wsl|sh)$", RegexOptions.IgnoreCase)]
    internal static partial Regex ScriptHost();

    [GeneratedRegex(@"^(chrome|msedge|brave|vivaldi|opera|chromium|browser)$", RegexOptions.IgnoreCase)]
    private static partial Regex Browser();

    /// <summary>A hidden command: encoded text, or a script that is downloaded and run at once.</summary>
    [GeneratedRegex(@"\s-e(nc\w*)?\s+[A-Za-z0-9+/=]{16,}|\biex\b|Invoke-Expression|DownloadString|FromBase64String", RegexOptions.IgnoreCase)]
    private static partial Regex HiddenCommand();

    #region Running programs

    /// <param name="ports">Ports open for the network belong to the open access check and are passed over here.</param>
    public static IEnumerable<SystemSecurityIssue> CheckServers(IEnumerable<PortInfo> ports) =>
        ports.Where(p => p is { IsListening: true, Protocol: "TCP" } && (NetworkScanner.IsLoopback(p.LocalAddress) || p.Reach == FirewallReach.Blocked))
            .GroupBy(p => p.ProcessId)
            .Select(g => (Ports: g.Select(p => p.LocalPort).Distinct().Order().ToList(), Port: g.First()))
            .Select(x => AssessServer(x.Port, x.Ports, ProcessInspector.Read(x.Port.ProcessId).CommandLine, IsServiceProcess(x.Port.ProcessId)))
            .OfType<SystemSecurityIssue>();

    internal static SystemSecurityIssue? AssessServer(PortInfo port, IReadOnlyList<int> ports, string commandLine, bool isService)
    {
        if (isService || !port.CanTerminate) return null;
        string started = port.ProcessStartTime is { } time ? T($"Запущен {time:d MMMM, HH:mm}. ") : "";

        if (Browser().IsMatch(port.ProcessName) && commandLine.Contains("--remote-debugging-port", StringComparison.OrdinalIgnoreCase))
        {
            return Running(port, ports, SecuritySeverity.Warning, T($"Браузер открыт для управления: {port.ProcessName}"), port.ProcessPath ?? port.ProcessName,
                started + T("Любая программа на этом компьютере может читать страницы этого окна и заходить на сайты от вашего имени."),
                T("Закройте это окно браузера, когда агент закончит работу. Обычный запуск браузера такого доступа не даёт."));
        }

        if (!ScriptRuntime().IsMatch(port.ProcessName) || IsBundled(port.ProcessPath) || ports[0] >= FirstRandomPort) return null;
        string command = SecretPatterns.Mask(commandLine.Trim());
        return Running(port, ports, SecuritySeverity.Recommendation, T($"Сервер разработки всё ещё работает: {port.ProcessName}, порт {string.Join(", ", ports.Take(5))}"),
            command.Length == 0 ? port.ProcessPath ?? port.ProcessName : command.Length > 200 ? command[..200] + "…" : command,
            started + T("Доступен только с этого компьютера, но занимает память и порт."),
            T("Завершите его, если работа закончена."));
    }

    private static SystemSecurityIssue Running(PortInfo port, IReadOnlyList<int> ports, SecuritySeverity severity, string title, string target, string details, string advice) => new()
    {
        Category = SystemSecurityCategory.AgentLeftovers,
        Severity = severity,
        Title = title,
        Target = target,
        Details = details,
        ActionableAdvice = advice,
        CanVerify = true,
        CanFix = port.ProcessStartTime is not null,
        FixActionName = T("Завершить программу"),
        RawItem = port,
    };

    /// <summary>Adobe, for example, ships its own node.exe: that is a part of an installed program, not somebody's server.</summary>
    internal static bool IsBundled(string? path)
    {
        if (path is null) return false;
        foreach (var folder in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonApplicationData })
        {
            string root = Environment.GetFolderPath(folder) + "\\";
            if (path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                return !RuntimeFolder().IsMatch(path[root.Length..]);
        }
        return false;
    }

    [GeneratedRegex(@"^(nodejs|python|pyenv|deno|bun|ruby|php|chocolatey|scoop|nvm|fnm|volta|miniconda|anaconda|mambaforge|miniforge)", RegexOptions.IgnoreCase)]
    private static partial Regex RuntimeFolder();

    private static bool IsServiceProcess(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return process.SessionId == 0;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return true; // It has ended in the meantime
        }
    }

    #endregion

    #region Tasks and startup

    public static IEnumerable<SystemSecurityIssue> CheckTasks(IEnumerable<ScheduledTaskInfoItem> tasks) => tasks
        .Where(t => t.IsEnabled && !t.TaskName.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase) && RunsScript(t.Action))
        .Select(t => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.AgentLeftovers,
            Severity = HiddenCommand().IsMatch(t.Action) ? SecuritySeverity.Warning : SecuritySeverity.Recommendation,
            Title = T($"Задача по расписанию запускает скрипт: {t.ShortName}"),
            Target = SecretPatterns.Mask(t.Action),
            Details = (HiddenCommand().IsMatch(t.Action) ? T("Команда записана в скрытом виде или скачивает код из интернета. ") : "")
                + (string.IsNullOrWhiteSpace(t.Author) ? T($"Задача {t.TaskName}.") : T($"Задача {t.TaskName}, автор: {t.Author}.")),
            ActionableAdvice = T("Если вы не просили агента запускать это регулярно, отключите задачу. Включить её обратно можно в окне «Задачи и службы»."),
            CanFix = true,
            FixActionName = T("Отключить задачу"),
            RawItem = t,
        });

    public static IEnumerable<SystemSecurityIssue> CheckStartup(IEnumerable<StartupInfoItem> items) => items
        .Where(s => s is { IsEnabled: true, Exists: true } && RunsScript(s.Command))
        .Select(s => new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.AgentLeftovers,
            Severity = HiddenCommand().IsMatch(s.Command) ? SecuritySeverity.Warning : SecuritySeverity.Recommendation,
            Title = T($"Вместе с Windows запускается скрипт: {s.Name}"),
            Target = SecretPatterns.Mask(s.Command),
            Details = T($"Автозагрузка: {s.LocationText.ToLowerInvariant()}."),
            ActionableAdvice = T("Если это осталось от проекта, отключите автозапуск. Включить его обратно можно в окне «Задачи и службы»."),
            CanFix = true,
            FixActionName = T("Отключить автозапуск"),
            RawItem = s,
        });

    /// <summary>True when the command starts a script or an interpreter rather than an ordinary program.</summary>
    internal static bool RunsScript(string command)
    {
        string text = Environment.ExpandEnvironmentVariables(command).Trim();
        string program = text.StartsWith('"') ? text[1..].Split('"')[0]
            : ExecutablePath().Match(text) is { Success: true } match ? match.Value
            : text.Split(' ')[0];
        string name = Path.GetFileNameWithoutExtension(program), extension = Path.GetExtension(program).ToLowerInvariant();
        return extension is ".ps1" or ".bat" or ".cmd" or ".vbs" or ".js" or ".py" or ".sh"
            || ScriptHost().IsMatch(name)
            || ScriptRuntime().IsMatch(name) && !IsBundled(program);
    }

    /// <summary>A path without quotes may have spaces; it ends at the first known extension.</summary>
    [GeneratedRegex(@"^.+?\.(exe|com|ps1|bat|cmd|vbs|js|py|sh)(?=\s|$)", RegexOptions.IgnoreCase)]
    private static partial Regex ExecutablePath();

    #endregion
}

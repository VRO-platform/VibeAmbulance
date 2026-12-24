using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;
using VibeAmbulance.Features.SystemSecurity.Models;

namespace VibeAmbulance.Features.AiAgents.Engine;

/// <summary>Settings of the agents themselves that let them run any command without asking.</summary>
internal static partial class AgentRightsCheck
{
    public static IReadOnlyList<SystemSecurityIssue> Run() => Run(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));

    internal static IReadOnlyList<SystemSecurityIssue> Run(string profile, string roaming)
    {
        var issues = new List<SystemSecurityIssue>();
        CheckClaude(Path.Combine(profile, ".claude", "settings.json"), issues);
        CheckCodex(Path.Combine(profile, ".codex", "config.toml"), issues);
        foreach (string editor in new[] { "Code", "Code - Insiders", "VSCodium" })
            CheckVsCode(Path.Combine(roaming, editor, "User", "settings.json"), editor, issues);
        return issues;
    }

    private static void CheckClaude(string path, List<SystemSecurityIssue> issues)
    {
        if (TextFileEditor.TryRead(path) is not { } text) return;
        if (ClaudeBypass().IsMatch(text))
        {
            issues.Add(Issue(SecuritySeverity.Critical, T("Claude Code выполняет любые команды без вопросов"), path,
                T("В настройках включён режим bypassPermissions для всех проектов. Ошибка агента или чужой текст с командой внутри сразу сработает на вашем компьютере."),
                T("Верните обычный режим. Включать полный доступ лучше на один запуск и в отдельной виртуальной машине."),
                TextFileEditor.ReplaceValue(path, ClaudeBypass(), "$1\"default\"", T($"{path}: defaultMode станет «default», агент снова будет спрашивать"))));
        }

        if (AllowsEveryShellCommand(text))
        {
            issues.Add(Issue(SecuritySeverity.Warning, T("Claude Code может запускать любую команду без вопроса"), path,
                T("В списке разрешений есть Bash без ограничений. Другие разрешения рядом с ним ничего не меняют."),
                T("Откройте файл и замените «Bash» на нужные команды, например «Bash(npm run test:*)»."), fix: null));
        }
    }

    internal static bool AllowsEveryShellCommand(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            return document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("permissions", out var permissions) && permissions.ValueKind == JsonValueKind.Object
                && permissions.TryGetProperty("allow", out var allow) && allow.ValueKind == JsonValueKind.Array
                && allow.EnumerateArray().Any(rule => rule.ValueKind == JsonValueKind.String
                    && rule.GetString() is "Bash" or "Bash(*)" or "Bash(:*)" or "PowerShell" or "PowerShell(*)");
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static void CheckCodex(string path, List<SystemSecurityIssue> issues)
    {
        if (TextFileEditor.TryRead(path) is not { } text || !CodexFullAccess().IsMatch(text)) return;
        bool asksNothing = CodexNeverAsks().IsMatch(text);
        issues.Add(Issue(asksNothing ? SecuritySeverity.Critical : SecuritySeverity.Warning,
            asksNothing ? T("Codex выполняет любые команды без песочницы и без вопросов") : T("Codex работает без песочницы"), path,
            T("В настройках выбран режим danger-full-access: агент может менять любые файлы компьютера и свободно выходить в сеть")
                + (asksNothing ? T(", а подтверждения выключены.") : "."),
            T("Верните песочницу: агент сможет менять файлы только в папке проекта."),
            TextFileEditor.ReplaceValue(path, CodexFullAccess(), "$1\"workspace-write\"", T($"{path}: sandbox_mode станет «workspace-write»"))));
    }

    private static void CheckVsCode(string path, string editor, List<SystemSecurityIssue> issues)
    {
        if (TextFileEditor.TryRead(path) is not { } text || !VsCodeAutoApprove().IsMatch(text)) return;
        issues.Add(Issue(SecuritySeverity.Critical, T($"Агент в {(editor == "Code" ? "VS Code" : editor)} выполняет всё без вопросов"), path,
            T("Включено автоматическое подтверждение всех инструментов: команды, правка файлов и запросы в сеть идут без вашего согласия."),
            T("Выключите общее подтверждение. Отдельные команды можно разрешить по одной."),
            TextFileEditor.ReplaceValue(path, VsCodeAutoApprove(), "$1false", T($"{path}: автоматическое подтверждение будет выключено"))));
    }

    private static SystemSecurityIssue Issue(SecuritySeverity severity, string title, string path, string details, string advice, AgentFix? fix) => new()
    {
        Category = SystemSecurityCategory.AgentRights,
        Severity = severity,
        Title = title,
        Target = path,
        Details = details,
        ActionableAdvice = advice,
        CanFix = fix is not null,
        FixActionName = T("Вернуть вопросы"),
        RawItem = fix,
    };

    [GeneratedRegex(@"(""defaultMode""\s*:\s*)""bypassPermissions""")]
    private static partial Regex ClaudeBypass();

    [GeneratedRegex(@"^(\s*sandbox_mode\s*=\s*)[""']danger-full-access[""']", RegexOptions.Multiline)]
    private static partial Regex CodexFullAccess();

    [GeneratedRegex(@"^\s*approval_policy\s*=\s*[""']never[""']", RegexOptions.Multiline)]
    private static partial Regex CodexNeverAsks();

    // A line that starts with // is a comment in this file.
    [GeneratedRegex(@"^((?!\s*//).*""chat\.tools\.(?:global\.)?autoApprove""\s*:\s*)true\b", RegexOptions.Multiline)]
    private static partial Regex VsCodeAutoApprove();
}

using System.Text.RegularExpressions;

namespace VibeAmbulance.Features.AiAgents.Engine;

/// <summary>
/// Recognises keys by the fixed form their services give them. A found value never leaves this class: callers get
/// only the kind of the key, so it cannot reach the screen, a report or the log.
/// </summary>
internal static partial class SecretPatterns
{
    private static readonly (string Kind, Regex Pattern)[] Known =
    [
        ("Anthropic", Anthropic()),
        ("OpenRouter", OpenRouter()),
        ("OpenAI", OpenAi()),
        ("GitHub", GitHub()),
        ("GitLab", GitLab()),
        ("AWS", Aws()),
        ("Google", Google()),
        ("Slack", Slack()),
        ("Hugging Face", HuggingFace()),
        ("Stripe", Stripe()),
        ("npm", Npm()),
        (T("бот Telegram"), Telegram()),
        (T("закрытый ключ"), PrivateKey()),
    ];

    /// <summary>Services whose keys are in the text.</summary>
    public static IReadOnlyList<string> FindKinds(string text) => Known.Where(k => k.Pattern.IsMatch(text)).Select(k => k.Kind).ToList();

    public static bool HasSecret(string text) => Known.Any(k => k.Pattern.IsMatch(text));

    /// <summary>A filled in PASSWORD=, TOKEN=, SECRET= or KEY= line, for files that exist to keep secrets.</summary>
    public static bool HasFilledSecretLine(string text) => HasSecret(text) || SecretLine().IsMatch(text);

    /// <summary>The same text with keys, passwords and tokens replaced by asterisks.</summary>
    public static string Mask(string text)
    {
        foreach (var (_, pattern) in Known) text = pattern.Replace(text, "***");
        text = UrlCredentials().Replace(text, "${start}***@");
        return NamedValue().Replace(text, "${name}***");
    }

    /// <summary>"https://user:token@host" or "https://token@host" in a repository address.</summary>
    [GeneratedRegex(@"(?<start>https?://)[^/\s:@]+(?::[^/\s@]*)?@", RegexOptions.IgnoreCase)]
    public static partial Regex UrlCredentials();

    [GeneratedRegex(@"(?<name>[\w-]*(?:token|secret|password|passwd|pwd|api[_-]?key)[\w-]*(?:\s*[=:]\s*|\s+))(?:""[^""]*""|'[^']*'|[^\s""']+)", RegexOptions.IgnoreCase)]
    private static partial Regex NamedValue();

    // Placeholders such as "your-key-here", "changeme" or "<token>" are not secrets.
    [GeneratedRegex(@"^\s*(?:export\s+)?[\w.]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD)[\w.]*\s*=\s*[""']?(?!your|my[-_]|change|example|placeholder|xxx|todo|test|none|null|true|false|<|\$|\*)[^\s""'#]{8,}", RegexOptions.IgnoreCase | RegexOptions.Multiline)]
    private static partial Regex SecretLine();

    [GeneratedRegex(@"\bsk-ant-[A-Za-z0-9_-]{20,}")] private static partial Regex Anthropic();
    [GeneratedRegex(@"\bsk-or-v1-[a-f0-9]{32,}")] private static partial Regex OpenRouter();
    [GeneratedRegex(@"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{32,})")] private static partial Regex OpenAi();
    [GeneratedRegex(@"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")] private static partial Regex GitHub();
    [GeneratedRegex(@"\bglpat-[\w-]{20,}")] private static partial Regex GitLab();
    [GeneratedRegex(@"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")] private static partial Regex Aws();
    [GeneratedRegex(@"\bAIza[\w-]{35}")] private static partial Regex Google();
    [GeneratedRegex(@"\bxox[abprs]-[\w-]{10,}")] private static partial Regex Slack();
    [GeneratedRegex(@"\bhf_[A-Za-z0-9]{30,}")] private static partial Regex HuggingFace();
    [GeneratedRegex(@"\b[sr]k_live_[A-Za-z0-9]{20,}")] private static partial Regex Stripe();
    [GeneratedRegex(@"\bnpm_[A-Za-z0-9]{36}")] private static partial Regex Npm();
    [GeneratedRegex(@"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")] private static partial Regex Telegram();
    [GeneratedRegex(@"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")] private static partial Regex PrivateKey();
}

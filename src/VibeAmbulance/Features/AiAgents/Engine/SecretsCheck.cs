using System.IO;
using System.IO.Enumeration;
using System.Text;
using System.Text.RegularExpressions;
using VibeAmbulance.Features.SystemSecurity.Models;

namespace VibeAmbulance.Features.AiAgents.Engine;

/// <summary>Keys and passwords that lie in the open. Only the place and the kind of a key are reported, never its value.</summary>
internal static partial class SecretsCheck
{
    private static string ReplaceKeyAdvice => T("Сам ключ лучше заменить на сайте сервиса: старый уже мог прочитать кто-то ещё.");

    #region Command history, variables, saved passwords

    public static IEnumerable<SystemSecurityIssue> CheckHistories(string profile, string roaming)
    {
        var files = new List<string> { Path.Combine(profile, ".bash_history") };
        string powerShell = Path.Combine(roaming, "Microsoft", "Windows", "PowerShell", "PSReadLine");
        if (Directory.Exists(powerShell)) files.AddRange(Directory.EnumerateFiles(powerShell, "*_history.txt"));

        foreach (string path in files)
        {
            if (TextFileEditor.TryRead(path) is not { } text) continue;
            var lines = text.Split('\n').Where(SecretPatterns.HasSecret).ToList();
            if (lines.Count == 0) continue;
            yield return new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.AgentSecrets,
                Severity = SecuritySeverity.Warning,
                Title = T($"Ключи в истории команд: {string.Join(", ", SecretPatterns.FindKinds(string.Join('\n', lines)))}"),
                Target = path,
                Details = T($"Строк с ключами: {lines.Count}. Историю может прочитать любая программа и любой агент, которого вы запустите."),
                ActionableAdvice = T("Удалите эти строки. ") + ReplaceKeyAdvice,
                CanFix = true,
                FixActionName = T("Удалить строки"),
                RawItem = AgentFix.Sync(T($"{path}: будет удалено строк: {lines.Count}. Остальная история сохранится. Копия не создаётся, иначе ключи остались бы в ней."), () =>
                {
                    TextFileEditor.Rewrite(path, t => string.Join('\n', t.Split('\n').Where(line => !SecretPatterns.HasSecret(line))), keepCopy: false);
                    return TextFileEditor.TryRead(path) is { } now && !SecretPatterns.HasSecret(now)
                        ? (true, T("Строки с ключами удалены из истории. Открытые окна терминала помнят их до закрытия."))
                        : (false, T("В истории остались строки с ключами. Закройте терминалы и повторите."));
                }),
            };
        }
    }

    public static IEnumerable<SystemSecurityIssue> CheckEnvironment(params EnvironmentVariableTarget[] targets)
    {
        foreach (var target in targets)
        {
            var names = Environment.GetEnvironmentVariables(target).Cast<System.Collections.DictionaryEntry>()
                .Where(v => v.Value is string value && SecretPatterns.HasSecret(value))
                .Select(v => (string)v.Key).Order(StringComparer.OrdinalIgnoreCase).ToList();
            if (names.Count == 0) continue;
            yield return new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.AgentSecrets,
                Severity = SecuritySeverity.Recommendation,
                Title = T($"Ключи в переменных среды: {names.Count}"),
                Target = $"{(target == EnvironmentVariableTarget.User ? T("Ваши переменные") : T("Переменные для всех"))}: {string.Join(", ", names)}",
                Details = T("Их видит каждая программа, которую вы запускаете, в том числе любой пакет из npm или pip."),
                ActionableAdvice = T("Удалите те, которыми не пользуетесь: «Пуск» → «Изменение переменных среды». Ключи проекта лучше держать в его файле .env."),
            };
        }
    }

    public static IEnumerable<SystemSecurityIssue> CheckGitCredentials(string profile)
    {
        string path = Path.Combine(profile, ".git-credentials");
        if (TextFileEditor.TryRead(path) is not { } text || !UrlWithPassword().IsMatch(text)) yield break;
        yield return new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.AgentSecrets,
            Severity = SecuritySeverity.Warning,
            Title = T("Пароли Git сохранены открытым текстом"),
            Target = path,
            Details = T("Git записал сюда логины и токены без шифрования. С ними можно менять ваши репозитории."),
            ActionableAdvice = T("Выполните git config --global credential.helper manager, войдите заново и удалите этот файл. ") + ReplaceKeyAdvice,
        };
    }

    #endregion

    #region Projects

    private const int MaxDepth = 5;

    private static readonly HashSet<string> SkippedFolders = new(StringComparer.OrdinalIgnoreCase)
        { "node_modules", "bin", "obj", "dist", "build", "target", "vendor", "venv", "env", "site-packages", "__pycache__" };

    [GeneratedRegex(@"^(?:\.env(?!.*(?:example|sample|template|dist|default|schema|vault))(?:\..+)?|.*service[-_]?account.*\.json|credentials\.json|secrets\.json)$", RegexOptions.IgnoreCase)]
    private static partial Regex SecretFileName();

    /// <summary>A name alone ("https://name@dev.azure.com") is normal; a password after it is not.</summary>
    [GeneratedRegex(@"(?<start>https?://)[^/\s:@]+:[^/\s@]+@", RegexOptions.IgnoreCase)]
    private static partial Regex UrlWithPassword();

    public static IReadOnlyList<SystemSecurityIssue> CheckProjects(IEnumerable<string> roots, string profile, CancellationToken ct)
    {
        var issues = new List<SystemSecurityIssue>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var globalIgnores = new[] { Path.Combine(profile, ".config", "git", "ignore"), Path.Combine(profile, ".gitignore_global"), Path.Combine(profile, ".gitignore") };
        foreach (string root in roots) Walk(root, 0, null);
        return issues;

        void Walk(string dir, int depth, GitRepository? repository)
        {
            ct.ThrowIfCancellationRequested();
            if (depth > MaxDepth || !seen.Add(dir)) return;

            if (GitRepository.TryOpen(dir) is { } own)
            {
                repository = own;
                CheckRemotes(own, issues);
            }

            try
            {
                var info = new DirectoryInfo(dir);
                if (repository is not null)
                    foreach (var file in info.EnumerateFiles().Where(f => SecretFileName().IsMatch(f.Name)))
                        CheckSecretFile(repository, file.FullName, globalIgnores, issues);

                foreach (var sub in info.EnumerateDirectories())
                    if (!sub.Name.StartsWith('.') && !SkippedFolders.Contains(sub.Name) && !sub.Attributes.HasFlag(FileAttributes.ReparsePoint))
                        Walk(sub.FullName, depth + 1, repository);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The folder is closed for reading or has just been deleted
            }
        }
    }

    private static void CheckSecretFile(GitRepository repository, string path, IReadOnlyList<string> globalIgnores, List<SystemSecurityIssue> issues)
    {
        if (TextFileEditor.TryRead(path) is not { } text || !SecretPatterns.HasFilledSecretLine(text)) return;
        var kinds = SecretPatterns.FindKinds(text);
        string what = kinds.Count > 0 ? T($"Внутри есть ключи: {string.Join(", ", kinds)}.") : T("Внутри есть заполненные пароли или ключи.");
        string name = Path.GetFileName(path);

        if (repository.IsTracked(path) == true)
        {
            issues.Add(new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.AgentSecrets,
                Severity = kinds.Count > 0 ? SecuritySeverity.Critical : SecuritySeverity.Warning,
                Title = T($"Файл с ключами добавлен в Git: {name}"),
                Target = path,
                Details = what + T(" Он хранится в истории проекта и попадёт на GitHub вместе с кодом, если уже не попал."),
                ActionableAdvice = T($"Сначала замените ключи на сайтах сервисов. Потом выполните в проекте git rm --cached {name} и добавьте файл в .gitignore. Из старых коммитов он сам не исчезнет."),
            });
        }
        else if (!repository.IsIgnored(path, globalIgnores))
        {
            issues.Add(new SystemSecurityIssue
            {
                Category = SystemSecurityCategory.AgentSecrets,
                Severity = SecuritySeverity.Warning,
                Title = T($"Файл с ключами не закрыт от Git: {name}"),
                Target = path,
                Details = what + T(" Файла нет в .gitignore, поэтому следующая команда git add . отправит его в проект. Агенты делают это часто."),
                ActionableAdvice = T("Добавьте файл в .gitignore. На работу проекта это не повлияет."),
                CanFix = true,
                FixActionName = T("Добавить в .gitignore"),
                RawItem = AgentFix.Sync(T($"{Path.Combine(repository.Root, ".gitignore")}: новая строка «{name}»"), () =>
                {
                    repository.AddToIgnore(name);
                    return repository.IsIgnored(path, globalIgnores)
                        ? (true, T($"Строка «{name}» добавлена в .gitignore."))
                        : (false, T("Строка добавлена, но другое правило в .gitignore снова разрешает этот файл. Проверьте его вручную."));
                }),
            });
        }
    }

    private static void CheckRemotes(GitRepository repository, List<SystemSecurityIssue> issues)
    {
        string path = Path.Combine(repository.GitFolder, "config");
        if (TextFileEditor.TryRead(path) is not { } text || !UrlWithPassword().IsMatch(text)) return;
        issues.Add(new SystemSecurityIssue
        {
            Category = SystemSecurityCategory.AgentSecrets,
            Severity = SecuritySeverity.Warning,
            Title = T("Токен записан в адресе репозитория"),
            Target = path,
            Details = T("Его видит каждый, кто выполнит git remote -v или скопирует папку проекта."),
            ActionableAdvice = T("Уберите токен из адреса: при следующей отправке Git попросит войти. ") + ReplaceKeyAdvice,
            CanFix = true,
            FixActionName = T("Убрать токен"),
            RawItem = AgentFix.Sync(T($"{path}: из адресов будут убраны логин и токен, сами адреса останутся. Копия не создаётся, иначе токен остался бы в ней."), () =>
            {
                TextFileEditor.Rewrite(path, t => UrlWithPassword().Replace(t, "${start}"), keepCopy: false);
                return TextFileEditor.TryRead(path) is { } now && !UrlWithPassword().IsMatch(now)
                    ? (true, T("Токен убран из адреса репозитория."))
                    : (false, T("Токен в файле остался. Измените адрес командой git remote set-url."));
            }),
        });
    }

    #endregion
}

/// <summary>
/// Reads what Git knows about a project straight from its files. Git itself is not started: this program runs elevated,
/// and the settings of a foreign project can make Git run their commands.
/// </summary>
internal sealed class GitRepository
{
    private readonly Lazy<HashSet<string>?> _tracked;

    public string Root { get; }
    public string GitFolder { get; }

    private GitRepository(string root, string gitFolder)
    {
        Root = root;
        GitFolder = gitFolder;
        _tracked = new(() => ReadTrackedPaths(Path.Combine(gitFolder, "index")));
    }

    public static GitRepository? TryOpen(string dir)
    {
        string git = Path.Combine(dir, ".git");
        if (Directory.Exists(git)) return new GitRepository(dir, git);
        // In a worktree or a submodule .git is a file that names the real folder
        if (TextFileEditor.TryRead(git)?.Trim() is not { } text || !text.StartsWith("gitdir:", StringComparison.Ordinal)) return null;
        string real = Path.GetFullPath(Path.Combine(dir, text["gitdir:".Length..].Trim()));
        return Directory.Exists(real) ? new GitRepository(dir, real) : null;
    }

    /// <summary>Null when the list of files cannot be read.</summary>
    public bool? IsTracked(string path) => _tracked.Value?.Contains(Relative(path));

    private string Relative(string path) => Path.GetRelativePath(Root, path).Replace('\\', '/');

    /// <summary>Paths from the index, format versions 2 and 3; version 4 shortens the paths and is rare.</summary>
    internal static HashSet<string>? ReadTrackedPaths(string indexFile)
    {
        try
        {
            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!File.Exists(indexFile)) return paths;
            byte[] data = File.ReadAllBytes(indexFile);
            int Number(int at) => System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(at));
            if (data.Length < 12 || Encoding.ASCII.GetString(data, 0, 4) != "DIRC" || Number(4) is not (2 or 3)) return null;

            int position = 12;
            for (int left = Number(8); left > 0; left--)
            {
                const int fixedPart = 62, extendedFlag = 0x40;
                int nameStart = position + fixedPart + ((data[position + 60] & extendedFlag) != 0 ? 2 : 0);
                int nameEnd = Array.IndexOf(data, (byte)0, nameStart);
                if (nameEnd < 0) return null;
                paths.Add(Encoding.UTF8.GetString(data, nameStart, nameEnd - nameStart));
                position += (nameEnd - position + 8) / 8 * 8; // one to eight zero bytes up to a multiple of eight
            }
            return paths;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or IndexOutOfRangeException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// Compares the names in the path with the last part of every ignore pattern; a later rule wins. Simpler than Git:
    /// a pattern for another folder also counts, so a file may be missed here but is not reported for nothing.
    /// </summary>
    public bool IsIgnored(string path, IEnumerable<string> globalFiles)
    {
        string[] names = Relative(path).Split('/');
        var files = globalFiles.Append(Path.Combine(GitFolder, "info", "exclude")).ToList();
        string folder = Root;
        files.Add(Path.Combine(folder, ".gitignore"));
        foreach (string name in names.SkipLast(1)) files.Add(Path.Combine(folder = Path.Combine(folder, name), ".gitignore"));

        bool ignored = false;
        foreach (string line in files.Select(TextFileEditor.TryRead).OfType<string>().SelectMany(text => text.Split('\n')))
        {
            string rule = line.Trim();
            if (rule.Length == 0 || rule[0] == '#') continue;
            bool allows = rule[0] == '!';
            string pattern = rule.TrimStart('!');
            if (pattern.EndsWith("/**", StringComparison.Ordinal)) pattern = pattern[..^3];
            pattern = pattern.TrimEnd('/');
            pattern = pattern[(pattern.LastIndexOf('/') + 1)..];
            if (pattern.Length > 0 && names.Any(name => FileSystemName.MatchesSimpleExpression(pattern, name))) ignored = !allows;
        }
        return ignored;
    }

    public void AddToIgnore(string name)
    {
        string path = Path.Combine(Root, ".gitignore");
        if (!File.Exists(path))
        {
            File.WriteAllText(path, name + "\n");
            return;
        }
        TextFileEditor.Rewrite(path, text =>
        {
            string newLine = text.Contains("\r\n") ? "\r\n" : "\n";
            return text + (text.Length == 0 || text.EndsWith('\n') ? "" : newLine) + name + newLine;
        }, keepCopy: false);
    }
}

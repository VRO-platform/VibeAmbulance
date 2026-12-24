using System.IO;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using VibeAmbulance.Core;

namespace VibeAmbulance.Tests;

/// <summary>Every Russian text of the program goes through T() and has an English translation.</summary>
public partial class LocalizationTests
{
    [GeneratedRegex("[А-Яа-яЁё]")] private static partial Regex Cyrillic();
    [GeneratedRegex(@"\{\d+(?::[^}]*)?\}")] private static partial Regex Placeholder();
    [GeneratedRegex(@"\{\w+:T '((?:[^'\\]|\\.)*)'\}")] private static partial Regex XamlText();

    /// <summary>Russian letters here are data, not texts of the interface.</summary>
    private static readonly string[] NotTexts = ["EncodingSanitizer.cs"];

    private static string SourceRoot([CallerFilePath] string thisFile = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(thisFile)!, "..", "..", "src", "VibeAmbulance"));

    private static IEnumerable<string> Sources(string pattern) => Directory.EnumerateFiles(SourceRoot(), pattern, SearchOption.AllDirectories)
        .Where(f => !f.Contains(@"\obj\") && !f.Contains(@"\bin\") && !NotTexts.Contains(Path.GetFileName(f)));

    /// <summary>The key that T() sees when the program runs.</summary>
    private static string? KeyOf(ExpressionSyntax text)
    {
        int count = 0;
        return Build(text);

        string? Build(ExpressionSyntax e) => e switch
        {
            LiteralExpressionSyntax l when l.IsKind(SyntaxKind.StringLiteralExpression) => l.Token.ValueText,
            BinaryExpressionSyntax b when b.IsKind(SyntaxKind.AddExpression) => Build(b.Left) + Build(b.Right),
            InterpolatedStringExpressionSyntax i => string.Concat(i.Contents.Select(c => c switch
            {
                InterpolatedStringTextSyntax t => t.TextToken.ValueText.Replace("{{", "{").Replace("}}", "}").Replace("{", "{{").Replace("}", "}}"),
                InterpolationSyntax hole => $"{{{count++}{hole.FormatClause}}}",
                _ => "",
            })),
            _ => null,
        };
    }

    internal static (List<(string File, string Key)> Texts, List<string> Bare) ReadTexts()
    {
        var texts = new List<(string, string)>();
        var bare = new List<string>();
        foreach (string file in Sources("*.cs"))
        {
            string name = Path.GetFileName(file);
            var root = CSharpSyntaxTree.ParseText(File.ReadAllText(file), new CSharpParseOptions(LanguageVersion.Preview)).GetRoot();
            foreach (var node in root.DescendantNodes())
            {
                if (node is InvocationExpressionSyntax { Expression: IdentifierNameSyntax { Identifier.Text: "T" }, ArgumentList.Arguments: [var argument] }
                    && KeyOf(argument.Expression) is { } key)
                    texts.Add((name, key));

                bool isRussian = node is LiteralExpressionSyntax literal && Cyrillic().IsMatch(literal.Token.ValueText)
                    || node is InterpolatedStringTextSyntax part && Cyrillic().IsMatch(part.TextToken.ValueText);
                if (!isRussian || node.Ancestors().OfType<AttributeSyntax>().Any()) continue;
                // Only the text itself may stand between the literal and T(): an argument of another call needs its own T()
                var parent = node.Ancestors().First(a => a is not (InterpolatedStringExpressionSyntax or BinaryExpressionSyntax or ArgumentSyntax or ArgumentListSyntax));
                if (parent is not InvocationExpressionSyntax { Expression: IdentifierNameSyntax { Identifier.Text: "T" } })
                    bare.Add($"{name}:{node.GetLocation().GetLineSpan().StartLinePosition.Line + 1} {node}");
            }
        }
        foreach (string file in Sources("*.xaml"))
        {
            string name = Path.GetFileName(file), xaml = Regex.Replace(File.ReadAllText(file), "<!--.*?-->", "", RegexOptions.Singleline);
            foreach (Match m in XamlText().Matches(xaml))
                texts.Add((name, System.Net.WebUtility.HtmlDecode(Regex.Replace(m.Groups[1].Value, @"\\(.)", "$1"))));
            bare.AddRange(XamlText().Replace(xaml, "").Split('\n').Where(line => Cyrillic().IsMatch(line)).Select(line => $"{name}: {line.Trim()}"));
        }
        return (texts, bare);
    }

    [Fact]
    public void EveryTextIsTranslated()
    {
        var (texts, bare) = ReadTexts();
        var translations = Loc.ReadTranslations();
        var keys = texts.Select(t => t.Key).ToHashSet();

        Assert.True(texts.Count > 1000);
        Assert.Empty(bare);
        Assert.Equal([], keys.Where(k => Cyrillic().IsMatch(k)).Except(translations.Keys));
        Assert.Equal([], translations.Keys.Except(keys));
    }

    [Fact]
    public void TranslationsAreEnglishAndKeepTheValues()
    {
        var translations = Loc.ReadTranslations();
        Assert.Empty(translations.Where(t => Cyrillic().IsMatch(t.Value) || string.IsNullOrEmpty(t.Value)).Select(t => t.Key));
        Assert.Empty(translations.Where(t => !Values(t.Key).SetEquals(Values(t.Value))).Select(t => t.Key));

        static HashSet<string> Values(string text) => Placeholder().Matches(text.Replace("{{", "").Replace("}}", "")).Select(m => m.Value).ToHashSet();
    }

    [Fact]
    public void TextWithValuesBecomesOneKey()
    {
        int port = 6379;
        Assert.Equal("Порт {0} {{x}} за {1:0.0} с", new Func<Loc.Template, string>(t => t.Key)($"Порт {port} {{x}} за {1.25:0.0} с"));
        Assert.Equal("Порт 6379 {x}", Loc.T($"Порт {port} {{x}}"));
    }
}

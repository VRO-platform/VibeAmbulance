using System.Diagnostics;
using VibeAmbulance.Core;

namespace VibeAmbulance.Tests;

public class CoreFoundationTests
{
    private static readonly string System32 = Environment.GetFolderPath(Environment.SpecialFolder.System);

    [Fact]
    public void Authenticode_WindowsFileSignedThroughCatalog_IsTrustedMicrosoft()
    {
        var info = AuthenticodeVerifier.Verify(Path.Combine(System32, "notepad.exe"));

        Assert.Equal(SignatureStatus.Trusted, info.Status);
        Assert.True(info.IsMicrosoft);
    }

    [Fact]
    public void Authenticode_FileWithEmbeddedSignature_IsTrusted_AndChangedCopyIsNot()
    {
        // The .NET host is signed inside the file on every machine that can run these tests.
        string source = Process.GetCurrentProcess().MainModule!.FileName;
        string? signed = new[] { source, Path.Combine(Path.GetDirectoryName(typeof(object).Assembly.Location)!, "coreclr.dll") }
            .FirstOrDefault(p => AuthenticodeVerifier.Verify(p) is { IsTrusted: true, IsCatalogSigned: false });
        Assert.NotNull(signed);

        string copy = Path.Combine(Path.GetTempPath(), $"wcp-{Guid.NewGuid():N}.dll");
        try
        {
            byte[] bytes = File.ReadAllBytes(signed);
            bytes[bytes.Length / 2] ^= 0xFF;
            File.WriteAllBytes(copy, bytes);

            var info = AuthenticodeVerifier.Verify(copy);

            Assert.Equal(SignatureStatus.Tampered, info.Status);
            Assert.False(info.IsMicrosoft);
        }
        finally { File.Delete(copy); }
    }

    [Fact]
    public void Authenticode_UnsignedAndMissingFiles()
    {
        Assert.Equal(SignatureStatus.Unsigned, AuthenticodeVerifier.Verify(typeof(CoreFoundationTests).Assembly.Location).Status);
        Assert.Equal(SignatureStatus.Unknown, AuthenticodeVerifier.Verify(@"C:\no\such\file.exe").Status);
    }

    [Fact]
    public void ResolveExecutable_UsesOnlyWindowsFolders()
    {
        Assert.Equal(Path.Combine(System32, "sc.exe"), ProcessRunner.ResolveExecutable("sc"), ignoreCase: true);
        Assert.EndsWith(@"WindowsPowerShell\v1.0\powershell.exe", ProcessRunner.ResolveExecutable("powershell.exe"), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(@"D:\tools\x.exe", ProcessRunner.ResolveExecutable(@"D:\tools\x.exe"));
        Assert.Null(ProcessRunner.ResolveExecutable("no-such-tool.exe"));
    }

    [Fact]
    public async Task RunAsync_UnknownTool_ReturnsStartErrorInsteadOfSearchingPath()
    {
        var result = await ProcessRunner.RunAsync("no-such-tool.exe", Array.Empty<string>());
        Assert.False(result.Started);
    }

    [Theory]
    [InlineData("plain", "'plain'")]
    [InlineData("a'; calc; '", "'a''; calc; '''")]
    [InlineData("a\u2019b", "'a\u2019\u2019b'")]
    public void QuoteForPowerShell_KeepsValueInsideOneLiteral(string value, string expected)
        => Assert.Equal(expected, ProcessRunner.QuoteForPowerShell(value));

    [Theory]
    [InlineData("LSASS.exe", true)]
    [InlineData("svchost", true)]
    [InlineData("chrome.exe", false)]
    [InlineData("", false)]
    public void CriticalProcesses_MatchesWithAndWithoutExtension(string name, bool expected)
        => Assert.Equal(expected, CriticalProcesses.Contains(name));

    [Fact]
    public void Confirm_WithoutMainWindow_IsNo() => Assert.False(Confirm.Ask("t", "m", "ok"));
}

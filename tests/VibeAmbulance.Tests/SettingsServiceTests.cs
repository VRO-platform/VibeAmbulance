using VibeAmbulance.Core;
using Xunit;

namespace VibeAmbulance.Tests;

public class SettingsServiceTests : IDisposable
{
    private readonly string _tempFile;

    public SettingsServiceTests()
    {
        _tempFile = Path.Combine(Path.GetTempPath(), $"settings_test_{Guid.NewGuid():N}.json");
    }

    public void Dispose()
    {
        if (File.Exists(_tempFile)) File.Delete(_tempFile);
        if (File.Exists(_tempFile + ".bak")) File.Delete(_tempFile + ".bak");
    }

    [Fact]
    public void Load_DefaultSettings_ProtectsClaudeFolderOnlyWhereItExists()
    {
        var service = new SettingsService(_tempFile);
        bool exists = Directory.Exists(Environment.ExpandEnvironmentVariables(SettingsService.DefaultClaudeExclusion));
        Assert.Equal(exists, service.Current.Exclusions.Contains(SettingsService.DefaultClaudeExclusion));
    }

    [Fact]
    public void IsExcluded_MatchesFolderAndSubpaths()
    {
        var tempFolder = Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar);
        var exclusions = new[] { tempFolder };

        Assert.True(SettingsService.IsExcluded(tempFolder, exclusions));
        Assert.True(SettingsService.IsExcluded(Path.Combine(tempFolder, "subfolder"), exclusions));
        Assert.True(SettingsService.IsExcluded(Path.Combine(tempFolder, "subfolder", "file.tmp"), exclusions));
    }

    [Fact]
    public void IsExcluded_DoesNotMatchUnrelatedPath()
    {
        var tempFolder = Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar);
        var exclusions = new[] { tempFolder };

        Assert.False(SettingsService.IsExcluded(@"C:\Windows\System32", exclusions));
    }

    [Fact]
    public void SaveAndReload_PersistsCustomExclusion()
    {
        var service = new SettingsService(_tempFile);
        var custom = @"C:\CustomExcludedFolder";
        service.Current.Exclusions.Add(custom);
        service.Save(service.Current);

        var service2 = new SettingsService(_tempFile);
        Assert.Contains(custom, service2.Current.Exclusions);
    }
}

using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public class SafeDeleterTests : IDisposable
{
    private readonly string _testRoot;

    public SafeDeleterTests()
    {
        _testRoot = Path.Combine(Path.GetTempPath(), $"safedeleter_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_testRoot);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_testRoot)) Directory.Delete(_testRoot, recursive: true); } catch { }
    }

    [Fact]
    public async Task DeleteItemsAsync_DoesNotDeleteExcludedFile()
    {
        var testFile = Path.Combine(_testRoot, "important.tmp");
        File.WriteAllText(testFile, "critical data");

        var settings = new AppSettings { Exclusions = [testFile] };
        var ctx = new CleanupContext(settings, [testFile], FileLogger.Default, isAdmin: false);

        var item = new CleanupItem(testFile, 100, false);
        var result = await SafeDeleter.DeleteItemsAsync([item], ctx, null, CancellationToken.None);

        Assert.True(File.Exists(testFile));
        Assert.Equal(1, result.SkippedCount);
        Assert.Equal(0, result.DeletedCount);
    }

    [Fact]
    public async Task DeleteItemsAsync_SkipsRecentTempFiles()
    {
        var recentFile = Path.Combine(_testRoot, "recent.tmp");
        File.WriteAllText(recentFile, "active session data");
        // Fresh file has current timestamp (younger than default 60 min cutoff)

        var settings = new AppSettings { TempMinAgeMinutes = 60 };
        var ctx = new CleanupContext(settings, [], FileLogger.Default, isAdmin: false);

        var item = new CleanupItem(recentFile, 100, false);
        var result = await SafeDeleter.DeleteItemsAsync([item], ctx, null, CancellationToken.None);

        Assert.True(File.Exists(recentFile));
        Assert.Equal(1, result.SkippedCount);
        Assert.Equal(0, result.DeletedCount);
    }

    [Fact]
    public async Task DeleteItemsAsync_DeletesOldTempFile()
    {
        var oldFile = Path.Combine(_testRoot, "old.tmp");
        File.WriteAllBytes(oldFile, new byte[1024]);
        // Set timestamp to 2 hours ago
        File.SetLastWriteTimeUtc(oldFile, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(oldFile, DateTime.UtcNow.AddHours(-2));

        var settings = new AppSettings { TempMinAgeMinutes = 60 };
        var ctx = new CleanupContext(settings, [], FileLogger.Default, isAdmin: false);

        var item = new CleanupItem(oldFile, 1024, false);
        var result = await SafeDeleter.DeleteItemsAsync([item], ctx, null, CancellationToken.None);

        Assert.False(File.Exists(oldFile));
        Assert.Equal(1, result.DeletedCount);
        Assert.Equal(1024, result.FreedBytes);
    }
}

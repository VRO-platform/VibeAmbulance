using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using Microsoft.Win32;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup.Duplicates;
using VibeAmbulance.Features.Cleanup.Engine;
using VibeAmbulance.Features.NetworkSecurity.Engine;
using VibeAmbulance.Features.RegistryCleaner.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public class StressAndEdgeCaseTests : IDisposable
{
    private readonly string _testRoot;

    public StressAndEdgeCaseTests()
    {
        _testRoot = Path.Combine(Path.GetTempPath(), $"stress_edge_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_testRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_testRoot))
            {
                Directory.Delete(_testRoot, recursive: true);
            }
        }
        catch { }
    }

    #region 1. File locked / in-use handling during SafeDelete

    [Fact]
    public async Task SafeDeleter_WhenFileIsLocked_SkipsGracefullyAndDeletesOtherFiles()
    {
        var lockedFile = Path.Combine(_testRoot, "locked.tmp");
        var freeFile = Path.Combine(_testRoot, "free.tmp");

        File.WriteAllBytes(lockedFile, new byte[1024]);
        File.WriteAllBytes(freeFile, new byte[1024]);

        // Age files past minAgeCutoff
        File.SetLastWriteTimeUtc(lockedFile, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(lockedFile, DateTime.UtcNow.AddHours(-2));
        File.SetLastWriteTimeUtc(freeFile, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(freeFile, DateTime.UtcNow.AddHours(-2));

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 60 }, [], FileLogger.Default, isAdmin: false);
        var lockedItem = new CleanupItem(lockedFile, 1024, false);
        var freeItem = new CleanupItem(freeFile, 1024, false);

        // Lock file with exclusive access (FileShare.None)
        using (var lockStream = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var result = await SafeDeleter.DeleteItemsAsync([lockedItem, freeItem], ctx, null, CancellationToken.None);

            // Locked file must be skipped and logged in Errors
            Assert.True(File.Exists(lockedFile));
            Assert.Equal(1, result.SkippedCount);
            Assert.NotEmpty(result.Errors);
            Assert.Contains(result.Errors, e => e.Contains("locked.tmp"));

            // Free file must be deleted
            Assert.False(File.Exists(freeFile));
            Assert.Equal(1, result.DeletedCount);
            Assert.Equal(1024, result.FreedBytes);
        }

        // Once lock is disposed, cleanup is allowed
        File.Delete(lockedFile);
        Assert.False(File.Exists(lockedFile));
    }

    [Fact]
    public async Task SafeDeleter_DirectoryWithLockedFile_SkipsLockedFileAndContinues()
    {
        var subDir = Path.Combine(_testRoot, "SubWithLock");
        Directory.CreateDirectory(subDir);

        var lockedFile = Path.Combine(subDir, "locked_in_dir.tmp");
        var freeFile = Path.Combine(subDir, "free_in_dir.tmp");

        File.WriteAllBytes(lockedFile, new byte[512]);
        File.WriteAllBytes(freeFile, new byte[512]);

        File.SetLastWriteTimeUtc(lockedFile, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(lockedFile, DateTime.UtcNow.AddHours(-2));
        File.SetLastWriteTimeUtc(freeFile, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(freeFile, DateTime.UtcNow.AddHours(-2));

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 60 }, [], FileLogger.Default, isAdmin: false);
        var dirItem = new CleanupItem(subDir, 1024, true);

        using (var lockStream = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var result = await SafeDeleter.DeleteItemsAsync([dirItem], ctx, null, CancellationToken.None);

            Assert.True(File.Exists(lockedFile));
            Assert.False(File.Exists(freeFile));
            Assert.True(Directory.Exists(subDir)); // folder not deleted because locked file remains
            Assert.True(result.SkippedCount >= 1);
            Assert.True(result.DeletedCount >= 1);
            Assert.NotEmpty(result.Errors);
        }

        File.Delete(lockedFile);
        Directory.Delete(subDir, true);
    }

    [Fact]
    public async Task SafeDeleter_FileWithReadOnlyAttribute_ClearsReadOnlyAndDeletes()
    {
        var readOnlyFile = Path.Combine(_testRoot, "readonly_test.tmp");
        File.WriteAllBytes(readOnlyFile, new byte[256]);
        File.SetAttributes(readOnlyFile, FileAttributes.ReadOnly);
        File.SetLastWriteTimeUtc(readOnlyFile, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(readOnlyFile, DateTime.UtcNow.AddHours(-2));

        Assert.True(new FileInfo(readOnlyFile).IsReadOnly);

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 60 }, [], FileLogger.Default, isAdmin: false);
        var item = new CleanupItem(readOnlyFile, 256, false);

        var result = await SafeDeleter.DeleteItemsAsync([item], ctx, null, CancellationToken.None);

        Assert.False(File.Exists(readOnlyFile));
        Assert.Equal(1, result.DeletedCount);
        Assert.Equal(256, result.FreedBytes);
    }

    #endregion

    #region 2. Reparse point / junction loops avoidance

    [Fact]
    public async Task LargeFilesScanner_AvoidsJunctionLoopsAndNeverHangs()
    {
        var rootDir = Path.Combine(_testRoot, "JunctionTestRoot");
        Directory.CreateDirectory(rootDir);

        var largeFile = Path.Combine(rootDir, "valid_large_file.dat");
        File.WriteAllBytes(largeFile, new byte[5000]);

        var subDir = Path.Combine(rootDir, "SubFolder");
        Directory.CreateDirectory(subDir);

        var linkPath = Path.Combine(subDir, "LoopLink");
        bool junctionCreated = TryCreateJunction(linkPath, rootDir);

        try
        {
            var ctx = new CleanupContext(new AppSettings(), [], FileLogger.Default, isAdmin: false);
            var scanner = new LargeFilesScanner();

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var results = await scanner.ScanDirectoryAsync(rootDir, ctx, minSizeBytes: 1000, null, cts.Token);

            // Must terminate quickly without infinite loop or PathTooLongException
            Assert.Single(results);
            Assert.Equal(largeFile, results[0].Path);
            Assert.Equal(5000, results[0].SizeBytes);
        }
        finally
        {
            if (junctionCreated) RemoveJunction(linkPath);
        }
    }

    [Fact]
    public async Task DuplicateScanner_AvoidsJunctionLoops()
    {
        var rootDir = Path.Combine(_testRoot, "DupJunctionRoot");
        Directory.CreateDirectory(rootDir);

        var f1 = Path.Combine(rootDir, "f1.dat");
        var f2 = Path.Combine(rootDir, "f2.dat");
        var data = new byte[2048];
        Random.Shared.NextBytes(data);
        File.WriteAllBytes(f1, data);
        File.WriteAllBytes(f2, data);

        var subDir = Path.Combine(rootDir, "LoopSub");
        Directory.CreateDirectory(subDir);
        var linkPath = Path.Combine(subDir, "LoopLink");
        bool junctionCreated = TryCreateJunction(linkPath, rootDir);

        try
        {
            var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 0 }, [], FileLogger.Default, isAdmin: false);
            var scanner = new DuplicateScanner();

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var duplicates = await scanner.FindExactDuplicatesAsync([rootDir], ctx, null, cts.Token);

            Assert.Single(duplicates);
            Assert.Equal(2, duplicates[0].Files.Count);
        }
        finally
        {
            if (junctionCreated) RemoveJunction(linkPath);
        }
    }

    [Fact]
    public async Task SafeDeleter_OnJunctionPoint_DeletesOnlyJunctionLinkNotTarget()
    {
        var targetDir = Path.Combine(_testRoot, "RealTargetFolder");
        Directory.CreateDirectory(targetDir);
        var preciousFile = Path.Combine(targetDir, "do_not_delete.txt");
        File.WriteAllText(preciousFile, "Vital application data");

        var containerDir = Path.Combine(_testRoot, "ContainerFolder");
        Directory.CreateDirectory(containerDir);
        var junctionLink = Path.Combine(containerDir, "JunctionToTarget");
        bool created = TryCreateJunction(junctionLink, targetDir);

        if (!created) return;

        try
        {
            var ctx = new CleanupContext(new AppSettings(), [], FileLogger.Default, isAdmin: false);
            var item = new CleanupItem(junctionLink, 100, true);

            var result = await SafeDeleter.DeleteItemsAsync([item], ctx, null, CancellationToken.None);

            Assert.Equal(1, result.DeletedCount);
            // The link itself is deleted
            Assert.False(Directory.Exists(junctionLink));

            // The target directory and its contents MUST be untouched
            Assert.True(Directory.Exists(targetDir));
            Assert.True(File.Exists(preciousFile));
            Assert.Equal("Vital application data", File.ReadAllText(preciousFile));
        }
        finally
        {
            RemoveJunction(junctionLink);
        }
    }

    #endregion

    #region 3. Duplicate scanner: 0-byte files, small files, and permission errors

    [Fact]
    public async Task DuplicateScanner_IgnoresZeroByteFiles()
    {
        var dir = Path.Combine(_testRoot, "ZeroByteTest");
        Directory.CreateDirectory(dir);

        var z1 = Path.Combine(dir, "zero1.txt");
        var z2 = Path.Combine(dir, "zero2.txt");
        var z3 = Path.Combine(dir, "zero3.txt");

        File.WriteAllBytes(z1, Array.Empty<byte>());
        File.WriteAllBytes(z2, Array.Empty<byte>());
        File.WriteAllBytes(z3, Array.Empty<byte>());

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 0 }, [], FileLogger.Default, isAdmin: false);
        var scanner = new DuplicateScanner();

        var duplicates = await scanner.FindExactDuplicatesAsync([dir], ctx, null, CancellationToken.None);

        // 0-byte files have 0 wasted space and are not considered duplicate candidates
        Assert.Empty(duplicates);
    }

    [Fact]
    public async Task DuplicateScanner_DetectsIdenticalSmallFiles_EvenBelow4KB()
    {
        var dir = Path.Combine(_testRoot, "SmallFilesTest");
        Directory.CreateDirectory(dir);

        var f1 = Path.Combine(dir, "small1.bin");
        var f2 = Path.Combine(dir, "small2.bin");
        var f3 = Path.Combine(dir, "small_diff.bin");

        var content = new byte[128];
        Random.Shared.NextBytes(content);

        var diffContent = (byte[])content.Clone();
        diffContent[0] = (byte)(diffContent[0] ^ 0xFF);

        File.WriteAllBytes(f1, content);
        File.WriteAllBytes(f2, content);
        File.WriteAllBytes(f3, diffContent);

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 0 }, [], FileLogger.Default, isAdmin: false);
        var scanner = new DuplicateScanner();

        var duplicates = await scanner.FindExactDuplicatesAsync([dir], ctx, null, CancellationToken.None);

        Assert.Single(duplicates);
        var group = duplicates[0];
        Assert.Equal(128, group.FileSizeBytes);
        Assert.Equal(2, group.Files.Count);
        Assert.Equal(128, group.TotalWastedBytes);
        Assert.Contains(group.Files, f => f.Path == f1);
        Assert.Contains(group.Files, f => f.Path == f2);
    }

    [Fact]
    public async Task DuplicateScanner_WhenFileIsLocked_SkipsWithoutThrowing()
    {
        var dir = Path.Combine(_testRoot, "LockedDupTest");
        Directory.CreateDirectory(dir);

        var d1 = Path.Combine(dir, "dup1.bin");
        var d2 = Path.Combine(dir, "dup2.bin");
        var dLocked = Path.Combine(dir, "dup_locked.bin");

        var bytes = new byte[1024];
        Random.Shared.NextBytes(bytes);

        File.WriteAllBytes(d1, bytes);
        File.WriteAllBytes(d2, bytes);
        File.WriteAllBytes(dLocked, bytes);

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 0 }, [], FileLogger.Default, isAdmin: false);
        var scanner = new DuplicateScanner();

        using (var lockStream = new FileStream(dLocked, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var duplicates = await scanner.FindExactDuplicatesAsync([dir], ctx, null, CancellationToken.None);

            // Should safely scan d1 and d2 without crashing on dLocked
            Assert.Single(duplicates);
            Assert.Equal(2, duplicates[0].Files.Count);
            Assert.Contains(duplicates[0].Files, f => f.Path == d1);
            Assert.Contains(duplicates[0].Files, f => f.Path == d2);
            Assert.DoesNotContain(duplicates[0].Files, f => f.Path == dLocked);
        }
    }

    #endregion

    #region 4. Registry fixer with read-only / protected / missing keys

    [Fact]
    public async Task RegistryFixer_WhenKeyIsProtectedOrNonExistent_HandlesGracefully()
    {
        var backupDir = Path.Combine(Path.GetTempPath(), $"reg_fix_edge_{Guid.NewGuid():N}");
        try
        {
            var backupService = new RegistryBackupService(backupDir);
            var fixer = new RegistryFixer(backupService);

            // 1. Completely non-existent key
            var nonExistentIssue = new RegistryIssue(
                Guid.NewGuid(),
                RegistryIssueCategory.InvalidAppPath,
                "Неверные пути",
                RegistryHive.CurrentUser,
                RegistryView.Default,
                @"Software\DefinitelyNonExistentVibeAmbulanceKey_12345",
                "NonExistentValue",
                RegistryTargetType.Value,
                "Отсутствует",
                "None");

            // 2. Protected/system key where standard user has no write access
            var protectedKeyIssue = new RegistryIssue(
                Guid.NewGuid(),
                RegistryIssueCategory.DeadUninstallEntry,
                "Защищенный ключ",
                RegistryHive.LocalMachine,
                RegistryView.Registry64,
                @"SAM\SAM",
                null,
                RegistryTargetType.Key,
                "Защищено системой",
                "Protected");

            var result = await fixer.FixIssuesAsync([nonExistentIssue, protectedKeyIssue]);

            // Must NOT throw unhandled exceptions; must report failures
            Assert.Equal(0, result.FixedCount);
            Assert.Equal(2, result.FailedCount);
            Assert.NotEmpty(result.Errors);
            Assert.NotNull(result.BackupPath);
            Assert.True(File.Exists(result.BackupPath));
        }
        finally
        {
            if (Directory.Exists(backupDir)) Directory.Delete(backupDir, true);
        }
    }

    #endregion

    #region 5. LargeFilesScanner with empty folders and excluded paths

    [Fact]
    public async Task LargeFilesScanner_WithEmptyFolders_ReturnsEmptyList()
    {
        var emptyRoot = Path.Combine(_testRoot, "EmptyFolderTest");
        Directory.CreateDirectory(emptyRoot);
        Directory.CreateDirectory(Path.Combine(emptyRoot, "Sub1"));
        Directory.CreateDirectory(Path.Combine(emptyRoot, "Sub1", "Sub2"));

        var ctx = new CleanupContext(new AppSettings(), [], FileLogger.Default, isAdmin: false);
        var scanner = new LargeFilesScanner();

        var results = await scanner.ScanDirectoryAsync(emptyRoot, ctx, minSizeBytes: 100);

        Assert.Empty(results);
    }

    [Fact]
    public async Task LargeFilesScanner_WithExcludedPaths_ExcludesFilesAndFolders()
    {
        var scanDir = Path.Combine(_testRoot, "LargeFilesExclusions");
        Directory.CreateDirectory(scanDir);

        var allowedFile = Path.Combine(scanDir, "allowed_large.dat");
        var excludedFile = Path.Combine(scanDir, "excluded_large.dat");

        var excludedSubFolder = Path.Combine(scanDir, "ExcludedSub");
        Directory.CreateDirectory(excludedSubFolder);
        var fileInExcludedSub = Path.Combine(excludedSubFolder, "sub_large.dat");

        File.WriteAllBytes(allowedFile, new byte[2000]);
        File.WriteAllBytes(excludedFile, new byte[2000]);
        File.WriteAllBytes(fileInExcludedSub, new byte[2000]);

        var settings = new AppSettings
        {
            Exclusions = [excludedFile, excludedSubFolder]
        };
        var ctx = new CleanupContext(settings, [excludedFile, excludedSubFolder], FileLogger.Default, isAdmin: false);
        var scanner = new LargeFilesScanner();

        var results = await scanner.ScanDirectoryAsync(scanDir, ctx, minSizeBytes: 1000);

        Assert.Single(results);
        Assert.Equal(allowedFile, results[0].Path);
        Assert.DoesNotContain(results, r => r.Path == excludedFile);
        Assert.DoesNotContain(results, r => r.Path == fileInExcludedSub);
    }

    #endregion

    #region 6. Cancellation Tests

    [Fact]
    public async Task CleanupScanner_Cancellation_ThrowsOperationCanceledException()
    {
        var scanner = new CleanupScanner();
        var ctx = CleanupContext.CreateDefault();

        using var cts = new CancellationTokenSource();
        cts.Cancel(); // Pre-cancel

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await scanner.ScanAllAsync(ctx, null, cts.Token);
        });
    }

    [Fact]
    public async Task SafeDeleter_Cancellation_ThrowsOperationCanceledException()
    {
        var testFile = Path.Combine(_testRoot, "cancel_test.tmp");
        File.WriteAllBytes(testFile, new byte[100]);
        var item = new CleanupItem(testFile, 100, false);
        var ctx = CleanupContext.CreateDefault();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await SafeDeleter.DeleteItemsAsync([item], ctx, null, cts.Token);
        });

        Assert.True(File.Exists(testFile)); // was not deleted
    }

    [Fact]
    public async Task DuplicateScanner_Cancellation_ThrowsOperationCanceledException()
    {
        var scanner = new DuplicateScanner();
        var ctx = CleanupContext.CreateDefault();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await scanner.FindExactDuplicatesAsync([_testRoot], ctx, null, cts.Token);
        });
    }

    [Fact]
    public async Task NetworkScanner_Cancellation_ThrowsOperationCanceledException()
    {
        var scanner = new NetworkScanner();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await scanner.GetActivePortsAsync(cts.Token);
        });
    }

    #endregion

    #region Helpers

    private static bool TryCreateJunction(string linkPath, string targetPath)
    {
        try
        {
            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{linkPath}\" \"{targetPath}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false
            };
            using var p = Process.Start(psi);
            p?.WaitForExit(3000);
            return Directory.Exists(linkPath) &&
                   File.GetAttributes(linkPath).HasFlag(FileAttributes.ReparsePoint);
        }
        catch
        {
            return false;
        }
    }

    private static void RemoveJunction(string linkPath)
    {
        try
        {
            if (Directory.Exists(linkPath))
            {
                Directory.Delete(linkPath);
            }
        }
        catch { }
    }

    #endregion
}

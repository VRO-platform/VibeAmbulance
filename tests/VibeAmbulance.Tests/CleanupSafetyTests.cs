using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup;
using VibeAmbulance.Features.Cleanup.Duplicates;
using VibeAmbulance.Features.Cleanup.Engine;

namespace VibeAmbulance.Tests;

/// <summary>What the cleaning must never do. Works only with files in its own temp folder.</summary>
[Collection("Operations")]
public sealed class CleanupSafetyTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"wcp_cleanup_{Guid.NewGuid():N}");
    private readonly CleanupContext _ctx = new(new AppSettings { TempMinAgeMinutes = 0 }, [], FileLogger.Default, isAdmin: false);

    public CleanupSafetyTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        Confirm.AnswerInTests(null);
        Directory.Delete(_root, recursive: true);
    }

    private string NewFile(string name, int size = 100, byte fill = 0)
    {
        var path = Path.Combine(_root, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, Enumerable.Repeat(fill, size).ToArray());
        File.SetCreationTimeUtc(path, DateTime.UtcNow.AddHours(-3));
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddHours(-3));
        return path;
    }

    private DuplicateFileEntry Entry(string path, bool selected) =>
        new(path, new FileInfo(path).Length, File.GetLastWriteTimeUtc(path), "H", "H", selected);

    private sealed class PatternCategory : CategoryBase
    {
        public override string Id => "test";
        public override string Group => "test";
        public override string Title => "test";
        public override string Description => "test";
        public override RiskLevel Risk => RiskLevel.Safe;
        public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) => throw new NotSupportedException();
        public static IReadOnlyList<CleanupItem> Scan(string dir, CleanupContext ctx, string pattern) =>
            ScanDirectoryItems(dir, ctx, pattern, ct: CancellationToken.None);
    }

    private sealed class SyncProgress(Action onReport) : IProgress<CleanupProgress>
    {
        public void Report(CleanupProgress value) => onReport();
    }

    [Fact]
    public void ScanByFilePattern_DoesNotOfferFoldersNextToTheFiles()
    {
        // <Game>\Saved holds shader caches and, next to them, the folder with the game saves
        NewFile(@"Saved\a.ushaderprecache");
        NewFile(@"Saved\SaveGames\slot1.sav");

        var items = PatternCategory.Scan(Path.Combine(_root, "Saved"), _ctx, "*.ushaderprecache");

        Assert.Equal(["a.ushaderprecache"], items.Select(i => Path.GetFileName(i.Path)));
    }

    [Fact]
    public async Task Duplicates_AllTicked_OneCopyStays()
    {
        var files = new[] { NewFile("a.bin"), NewFile("b.bin"), NewFile("c.bin") };

        var result = await DuplicateScanner.DeleteSelectedDuplicatesAsync(files.Select(f => Entry(f, true)), _ctx);

        Assert.Single(files, File.Exists);
        Assert.Equal(2, result.DeletedCount);
        Assert.Equal(1, result.SkippedCount);
    }

    [Fact]
    public async Task Duplicates_KeptCopyDisappearedAfterSearch_LastOneIsNotDeleted()
    {
        string keep = NewFile("keep.bin"), copy = NewFile("copy.bin");
        var entries = new[] { Entry(keep, false), Entry(copy, true) };
        File.Delete(keep);

        var result = await DuplicateScanner.DeleteSelectedDuplicatesAsync(entries, _ctx);

        Assert.True(File.Exists(copy));
        Assert.Equal(0, result.DeletedCount);
    }

    [Fact]
    public async Task Duplicates_FileChangedAfterSearch_IsNotDeleted()
    {
        string keep = NewFile("keep.bin"), copy = NewFile("copy.bin");
        var entries = new[] { Entry(keep, false), Entry(copy, true) };
        File.WriteAllText(copy, "new text of the user");

        var result = await DuplicateScanner.DeleteSelectedDuplicatesAsync(entries, _ctx);

        Assert.True(File.Exists(copy));
        Assert.Equal(1, result.SkippedCount);
    }

    [Fact]
    public async Task VersionsAndLargeFiles_AreNeverTickedInAdvance()
    {
        NewFile("report_2024.docx", 200);
        NewFile("report_2025.docx", 300);
        NewFile("photo.jpg", 200, 1);
        NewFile("photo (1).jpg", 300, 2);

        var versions = await new DuplicateScanner().FindVersionCandidatesAsync([_root], _ctx, null, CancellationToken.None);

        Assert.Equal(2, versions.Count);
        Assert.DoesNotContain(versions.SelectMany(g => g.Versions), v => v.IsSelected);
        Assert.False(new LargeFileItemViewModel(new LargeFileInfo(@"D:\a.iso", 1, ".iso", DateTime.UtcNow)).IsSelected);
    }

    [Fact]
    public async Task TempAge_CountsCreationTime()
    {
        // An archive unpacked a minute ago keeps the old write time of its files
        var file = NewFile("unpacked.dll");
        File.SetCreationTimeUtc(file, DateTime.UtcNow);
        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 60 }, [], FileLogger.Default, isAdmin: false);

        await SafeDeleter.DeleteItemsAsync([new CleanupItem(file, 100, false)], ctx, null, CancellationToken.None);

        Assert.True(File.Exists(file));
    }

    [Fact]
    public async Task StoppedDeletion_ReportsWhatWasDone()
    {
        var items = Enumerable.Range(0, 5).Select(i => new CleanupItem(NewFile($"{i}.tmp"), 100, false)).ToList();
        using var cts = new CancellationTokenSource();

        var result = await SafeDeleter.DeleteItemsAsync(items, _ctx, new SyncProgress(cts.Cancel), cts.Token);

        Assert.True(result.WasCancelled);
        Assert.Equal(1, result.DeletedCount);
        Assert.Equal(4, items.Count(i => File.Exists(i.Path)));
    }

    [Fact]
    public void ProtectedPaths_CoverProgramsAndPersonalFolders()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        Assert.True(SafeDeleter.IsProtectedPath(Path.Combine(programFiles, "SomeApp", "app.exe")));
        Assert.True(SafeDeleter.IsProtectedPath(Path.Combine(programFilesX86, "Steam", "steamapps")));
        Assert.True(SafeDeleter.IsProtectedPath(local));
        Assert.True(SafeDeleter.IsProtectedPath(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)));
        Assert.True(SafeDeleter.IsProtectedPath(AppContext.BaseDirectory));
        Assert.True(SafeDeleter.IsProtectedPath(Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory))));

        Assert.False(SafeDeleter.IsProtectedPath(Path.Combine(programFilesX86, "Steam", "appcache", "httpcache", "x")));
        Assert.False(SafeDeleter.IsProtectedPath(Path.Combine(local, "Temp", "x.tmp")));
    }

    [Theory]
    [InlineData(@"C:\", false)]
    [InlineData(@"C:\Users\Public\Documents\", false)]
    [InlineData(@"C:\Templates\", false)]
    [InlineData(@"D:\Temp\", true)]
    [InlineData(@"D:\Work\tmp", true)]
    public void TempFolder_IsTakenOnlyWhenItIsNamedSo(string temp, bool accepted)
    {
        var expected = accepted
            ? Path.TrimEndingDirectorySeparator(temp)
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp");

        Assert.Equal(expected, SystemTempCategory.ResolveTempFolder(temp));
    }

    [Fact]
    public void ProjectScan_TakesOnlyFoldersThatTheProjectBuildsItself()
    {
        const int size = 600 * 1024;
        NewFile(@"App\App.csproj");
        NewFile(@"App\bin\App.dll", size);
        NewFile(@"Tools\bin\tool.exe", size);           // no project next to it
        NewFile(@"Notes\build\plan.docx", size);        // just a folder with this name
        NewFile(@"Web\package.json");
        NewFile(@"Web\build\sources.js", size);         // not in .gitignore: may be source code
        NewFile(@"Site\package.json");
        File.WriteAllText(NewFile(@"Site\.gitignore"), "node_modules\n/build\n");
        NewFile(@"Site\build\index.js", size);

        var items = new List<CleanupItem>();
        ProjectBuildArtifactsCategory.ScanProjects(_root, 0, items, _ctx, CancellationToken.None);

        Assert.Equal([@"App\bin", @"Site\build"], items.Select(i => Path.GetRelativePath(_root, i.Path)).Order());
    }

    [Fact]
    public void BuildFolderKeptInGit_IsNotOffered()
    {
        NewFile(@"Repo\App.csproj");
        NewFile(@"Repo\bin\important.dll");
        var bin = Path.Combine(_root, "Repo", "bin");
        Assert.True(ProjectBuildArtifactsCategory.IsBuildOutput(bin));

        var index = NewFile(@"Repo\.git\index");
        File.WriteAllBytes(index, [.. "DIRC"u8, 0, 0, 0, 2, .. "App.csproj\0bin/important.dll\0"u8]);

        Assert.False(ProjectBuildArtifactsCategory.IsBuildOutput(bin));
    }

    [Fact]
    public void ItemWithNote_IsTickedOnlyByHand()
    {
        var category = new CategoryItemViewModel(new SpotifyCacheCategory());
        category.UpdateItems([new CleanupItem(@"C:\cache", 10, true), new CleanupItem(@"C:\offline", 1000, true, true, "Скачанные треки")]);

        Assert.Equal([@"C:\cache"], category.GetSelectedItems().Select(i => i.Path));

        category.IsSelected = false;
        category.IsSelected = true;
        Assert.Equal([@"C:\cache"], category.GetSelectedItems().Select(i => i.Path));

        category.Items.First(i => i.Note is not null).IsSelected = true;
        Assert.Equal(2, category.GetSelectedItems().Count);
    }

    [Fact]
    public void LongList_IsCutOnlyOnTheScreen()
    {
        var category = new CategoryItemViewModel(new SystemTempCategory());
        category.UpdateItems(Enumerable.Range(1, 700).Select(i => new CleanupItem($@"C:\{i}", 1, false)).ToList());

        Assert.Equal(500, category.Items.Count);
        Assert.True(category.HasHiddenItems);
        Assert.Equal(700, category.GetSelectedItems().Count);
    }

    [Fact]
    public void WhatCannotBeRestored_IsNotTickedByDefault()
    {
        var ticked = new CleanupViewModel().Categories.Where(c => c.IsSelected).Select(c => c.Category.GetType()).ToHashSet();

        Assert.DoesNotContain(typeof(RecycleBinCategory), ticked);
        Assert.DoesNotContain(typeof(DownloadsLargeFilesCategory), ticked);
        Assert.DoesNotContain(typeof(ProjectBuildArtifactsCategory), ticked);
        Assert.DoesNotContain(typeof(MavenCacheCategory), ticked);
        Assert.Contains(typeof(SystemTempCategory), ticked);
    }

    [Fact]
    public async Task ScanWithFilter_LooksOnlyIntoChosenCategories()
    {
        var scanner = new CleanupScanner();
        Assert.Empty(await scanner.ScanAllAsync(CleanupContext.CreateDefault(), null, CancellationToken.None, _ => false));

        var chosen = await scanner.ScanAllAsync(CleanupContext.CreateDefault(), null, CancellationToken.None, c => c is SpotifyCacheCategory);
        Assert.IsType<SpotifyCacheCategory>(Assert.Single(chosen).Category);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Clean_DeletesOnlyAfterConfirmation(bool answer)
    {
        var file = NewFile("mine.tmp", 1024);
        var vm = new CleanupViewModel();
        vm.Categories.First(c => c.Category is SpotifyCacheCategory).UpdateItems([new CleanupItem(file, 1024, false)]);
        ConfirmRequest? asked = null;
        Confirm.AnswerInTests(r => { asked = r; return answer; });

        await vm.RequestCleanAsync();

        Assert.NotNull(asked);
        Assert.Contains(asked.Details!, d => d.Contains("Spotify"));
        Assert.Equal(!answer, File.Exists(file));
        Assert.Equal(answer, vm.ShowResultBanner);
        if (answer) Assert.Equal(CleanupOutcome.Success, vm.ResultOutcome);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public async Task Clean_WaitsForAnotherOperation()
    {
        var file = NewFile("mine.tmp");
        var vm = new CleanupViewModel();
        vm.Categories.First(c => c.Category is SpotifyCacheCategory).UpdateItems([new CleanupItem(file, 100, false)]);
        Confirm.AnswerInTests(_ => true);

        using (OperationTracker.TryBegin("другая операция"))
            await vm.RequestCleanAsync();

        Assert.True(File.Exists(file));
        Assert.Equal(CleanupOutcome.Nothing, vm.ResultOutcome);
    }

    [Fact]
    public void Banner_SeparatesFreedRecycledAndNothing()
    {
        var recycled = CleanupViewModel.DescribeResult(new CleanupResult { RecycledBytes = 2048, DeletedCount = 1 });
        Assert.Equal(CleanupOutcome.Success, recycled.Outcome);
        Assert.Contains("Перемещено в Корзину", recycled.Text);
        Assert.DoesNotContain("Освобождено", recycled.Text);

        var skipped = new CleanupResult();
        skipped.Skip("нет доступа", "C:\\a: нет доступа");
        var nothing = CleanupViewModel.DescribeResult(skipped);
        Assert.Equal(CleanupOutcome.Nothing, nothing.Outcome);
        Assert.Contains("нет доступа — 1", nothing.Text);

        skipped.DeletedCount = 3;
        Assert.Equal(CleanupOutcome.Partial, CleanupViewModel.DescribeResult(skipped).Outcome);
    }
}

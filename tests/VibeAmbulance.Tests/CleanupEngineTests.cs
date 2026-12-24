using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup;
using VibeAmbulance.Features.Cleanup.Duplicates;
using VibeAmbulance.Features.Cleanup.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public class CleanupEngineTests : IDisposable
{
    private readonly string _testRoot;

    public CleanupEngineTests()
    {
        _testRoot = Path.Combine(Path.GetTempPath(), $"cleanup_engine_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_testRoot);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_testRoot)) Directory.Delete(_testRoot, recursive: true); } catch { }
    }

    [Fact]
    public void CleanupItem_And_ViewModel_Selection_Works()
    {
        var item = new CleanupItem(@"C:\test\sample.log", 2048, false, true);
        Assert.True(item.IsSelected);
        Assert.Equal(2048, item.SizeBytes);

        bool callbackFired = false;
        var vm = new CleanupItemViewModel(item, () => callbackFired = true, isSelected: true);

        Assert.True(vm.IsSelected);
        Assert.Equal(@"C:\test\sample.log", vm.Path);
        Assert.Equal(2048, vm.SizeBytes);
        Assert.False(vm.IsDirectory);

        vm.IsSelected = false;
        Assert.True(callbackFired);

        var updatedModel = vm.ToModel();
        Assert.False(updatedModel.IsSelected);
    }

    [Fact]
    public void CategoryItemViewModel_Recalculates_On_ItemSelectionChanged()
    {
        var category = new SystemTempCategory();
        bool categoryChangedNotified = false;
        var catVm = new CategoryItemViewModel(category, () => categoryChangedNotified = true);

        var items = new List<CleanupItem>
        {
            new(@"C:\test\file1.tmp", 1000, false),
            new(@"C:\test\file2.tmp", 2000, false),
            new(@"C:\test\file3.tmp", 3000, false)
        };

        catVm.UpdateItems(items);

        Assert.True(catVm.IsSelected);
        Assert.Equal(6000, catVm.TotalSizeBytes);
        Assert.Equal(3, catVm.ItemCount);
        Assert.Equal(3, catVm.Items.Count);

        // Deselect item 2 (2000 bytes)
        categoryChangedNotified = false;
        catVm.Items[1].IsSelected = false;

        Assert.True(categoryChangedNotified);
        Assert.Equal(4000, catVm.TotalSizeBytes);
        Assert.Equal(2, catVm.ItemCount);
        Assert.True(catVm.IsSelected); // still has selected items

        var selected = catVm.GetSelectedItems();
        Assert.Equal(2, selected.Count);
        Assert.DoesNotContain(selected, i => i.Path == @"C:\test\file2.tmp");

        // Deselect all items
        catVm.Items[0].IsSelected = false;
        catVm.Items[2].IsSelected = false;

        Assert.Equal(0, catVm.TotalSizeBytes);
        Assert.Equal(0, catVm.ItemCount);
        Assert.False(catVm.IsSelected);

        // Re-check category: selects all child items
        catVm.IsSelected = true;
        Assert.Equal(6000, catVm.TotalSizeBytes);
        Assert.Equal(3, catVm.ItemCount);
        Assert.All(catVm.Items, i => Assert.True(i.IsSelected));
    }

    [Fact]
    public async Task SafeDeleter_OnlyDeletes_SelectedItems()
    {
        var file1 = Path.Combine(_testRoot, "file1.tmp");
        var file2 = Path.Combine(_testRoot, "file2.tmp");

        File.WriteAllBytes(file1, new byte[512]);
        File.WriteAllBytes(file2, new byte[512]);

        File.SetLastWriteTimeUtc(file1, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(file1, DateTime.UtcNow.AddHours(-2));
        File.SetLastWriteTimeUtc(file2, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(file2, DateTime.UtcNow.AddHours(-2));

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 60 }, [], FileLogger.Default, isAdmin: false);

        var item1 = new CleanupItem(file1, 512, false, IsSelected: true);
        var item2 = new CleanupItem(file2, 512, false, IsSelected: false);

        var result = await SafeDeleter.DeleteItemsAsync([item1, item2], ctx, null, CancellationToken.None);

        Assert.False(File.Exists(file1)); // selected -> deleted
        Assert.True(File.Exists(file2));  // unselected -> preserved
        Assert.Equal(1, result.DeletedCount);
        Assert.Equal(512, result.FreedBytes);
    }

    [Fact]
    public async Task CategoryBase_CleanAsync_PassesOnlySelectedItems()
    {
        var file1 = Path.Combine(_testRoot, "cat_file1.tmp");
        var file2 = Path.Combine(_testRoot, "cat_file2.tmp");

        File.WriteAllBytes(file1, new byte[256]);
        File.WriteAllBytes(file2, new byte[256]);

        File.SetLastWriteTimeUtc(file1, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(file1, DateTime.UtcNow.AddHours(-2));
        File.SetLastWriteTimeUtc(file2, DateTime.UtcNow.AddHours(-2));
        File.SetCreationTimeUtc(file2, DateTime.UtcNow.AddHours(-2));

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 60 }, [], FileLogger.Default, isAdmin: false);
        var category = new SystemTempCategory();

        var item1 = new CleanupItem(file1, 256, false, IsSelected: true);
        var item2 = new CleanupItem(file2, 256, false, IsSelected: false);

        var result = await category.CleanAsync([item1, item2], ctx, new Progress<CleanupProgress>(), CancellationToken.None);

        Assert.False(File.Exists(file1));
        Assert.True(File.Exists(file2));
        Assert.Equal(1, result.DeletedCount);
    }

    [Fact]
    public void ExpandedCategories_Instantiate_With_ValidProperties()
    {
        var categories = new ICleanupCategory[]
        {
            new WindowsErrorReportingCategory(),
            new CbsDismLogsCategory(),
            new FontCacheCategory(),
            new CryptnetUrlCacheCategory(),
            new PrefetchCategory(),
            new FirefoxCacheCategory(),
            new OperaCacheCategory(),
            new BraveCacheCategory(),
            new VivaldiCacheCategory(),
            new NuGetCacheCategory(),
            new GradleCacheCategory(),
            new MavenCacheCategory(),
            new CargoCacheCategory(),
            new JetBrainsCacheCategory(),
            new TelegramCacheCategory(),
            new DiscordCacheCategory(),
            new SpotifyCacheCategory(),
            new SlackCacheCategory(),
            new XdgCliCachesCategory(),
            new VibeAmbulanceAppLogsCategory(),
            new AiAgentsCachesCategory(),
            new TestHarnessesCachesCategory()
        };

        foreach (var cat in categories)
        {
            Assert.False(string.IsNullOrWhiteSpace(cat.Id));
            Assert.False(string.IsNullOrWhiteSpace(cat.Group));
            Assert.False(string.IsNullOrWhiteSpace(cat.Title));
            Assert.False(string.IsNullOrWhiteSpace(cat.Description));
        }

        var defaultCats = CleanupScanner.CreateDefaultCategories();
        foreach (var cat in categories)
        {
            Assert.Contains(defaultCats, c => c.Id == cat.Id);
        }
    }

    [Fact]
    public void AllDefaultCategories_Have_UniqueIds_And_NonNullFields()
    {
        var cats = CleanupScanner.CreateDefaultCategories();
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var c in cats)
        {
            Assert.False(string.IsNullOrWhiteSpace(c.Id));
            Assert.False(string.IsNullOrWhiteSpace(c.Group));
            Assert.False(string.IsNullOrWhiteSpace(c.Title));
            Assert.False(string.IsNullOrWhiteSpace(c.Description));
            Assert.True(ids.Add(c.Id), $"Duplicate category Id found: {c.Id}");
        }
    }

    [Fact]
    public async Task NewCategories_Scan_Without_Exceptions()
    {
        var ctx = new CleanupContext(new AppSettings(), [], FileLogger.Default, isAdmin: false);
        var xdgCat = new XdgCliCachesCategory();
        var logsCat = new VibeAmbulanceAppLogsCategory();
        var aiCat = new AiAgentsCachesCategory();
        var harnessCat = new TestHarnessesCachesCategory();

        var xdgItems = await xdgCat.ScanAsync(ctx, CancellationToken.None);
        var logsItems = await logsCat.ScanAsync(ctx, CancellationToken.None);
        var aiItems = await aiCat.ScanAsync(ctx, CancellationToken.None);
        var harnessItems = await harnessCat.ScanAsync(ctx, CancellationToken.None);

        Assert.NotNull(xdgItems);
        Assert.NotNull(logsItems);
        Assert.NotNull(aiItems);
        Assert.NotNull(harnessItems);
    }

    [Fact]
    public async Task LargeFilesScanner_Finds_And_Filters_LargeFiles()
    {
        var subDir = Path.Combine(_testRoot, "LargeFiles");
        Directory.CreateDirectory(subDir);

        var smallFile = Path.Combine(subDir, "small.txt");
        var midFile = Path.Combine(subDir, "mid.bin");
        var bigFile = Path.Combine(subDir, "big.iso");

        File.WriteAllBytes(smallFile, new byte[50]);
        File.WriteAllBytes(midFile, new byte[1500]);
        File.WriteAllBytes(bigFile, new byte[3500]);

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 0 }, [], FileLogger.Default, isAdmin: false);
        var scanner = new LargeFilesScanner();

        // Scan with threshold = 1000 bytes
        var found = await scanner.ScanDirectoryAsync(subDir, ctx, minSizeBytes: 1000, progress: null, CancellationToken.None);

        Assert.Equal(2, found.Count);
        Assert.Equal(bigFile, found[0].Path); // sorted descending by size
        Assert.Equal(midFile, found[1].Path);
        Assert.Equal(".iso", found[0].Extension);
        Assert.Equal(3500, found[0].SizeBytes);

        // Delete only bigFile
        var toDelete = new List<LargeFileInfo>
        {
            found[0] with { IsSelected = true },
            found[1] with { IsSelected = false }
        };

        var cleanResult = await LargeFilesScanner.DeleteSelectedAsync(toDelete, ctx, null, CancellationToken.None);

        Assert.False(File.Exists(bigFile));
        Assert.True(File.Exists(midFile));
        Assert.True(File.Exists(smallFile));
        Assert.Equal(1, cleanResult.DeletedCount);
        Assert.Equal(3500, cleanResult.FreedBytes);
    }

    [Fact]
    public async Task DuplicateScanner_ExactDuplicateSearch_ThreePass()
    {
        var subDir = Path.Combine(_testRoot, "Duplicates");
        Directory.CreateDirectory(subDir);

        var contentA = new byte[8192];
        Array.Fill(contentA, (byte)'A');

        var contentB = new byte[8192];
        Array.Fill(contentB, (byte)'B');

        var f1 = Path.Combine(subDir, "copy1.dat");
        var f2 = Path.Combine(subDir, "copy2.dat");
        var f3 = Path.Combine(subDir, "diff_content_same_size.dat");
        var f4 = Path.Combine(subDir, "unique_size.dat");

        File.WriteAllBytes(f1, contentA);
        File.WriteAllBytes(f2, contentA); // identical to f1
        File.WriteAllBytes(f3, contentB); // same size, different content
        File.WriteAllBytes(f4, new byte[256]); // unique size

        // Give f2 slightly later timestamp so f1 is treated as original
        File.SetLastWriteTimeUtc(f1, DateTime.UtcNow.AddMinutes(-10));
        File.SetLastWriteTimeUtc(f2, DateTime.UtcNow.AddMinutes(-5));

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 0 }, [], FileLogger.Default, isAdmin: false);
        var scanner = new DuplicateScanner();

        var duplicates = await scanner.FindExactDuplicatesAsync([subDir], ctx, null, CancellationToken.None);

        Assert.Single(duplicates);
        var group = duplicates[0];
        Assert.Equal(8192, group.FileSizeBytes);
        Assert.Equal(2, group.Files.Count);
        Assert.Equal(8192, group.TotalWastedBytes);

        var original = group.Files.First(f => !f.IsSelected);
        var duplicateCopy = group.Files.First(f => f.IsSelected);

        Assert.Equal(f1, original.Path);
        Assert.Equal(f2, duplicateCopy.Path);

        // Delete redundant duplicate copy
        var deleteResult = await DuplicateScanner.DeleteSelectedDuplicatesAsync(group.Files, ctx, null, CancellationToken.None);

        Assert.True(File.Exists(f1));  // original intact
        Assert.False(File.Exists(f2)); // duplicate removed
        Assert.True(File.Exists(f3));  // diff content intact
        Assert.True(File.Exists(f4));  // unique size intact
        Assert.Equal(1, deleteResult.DeletedCount);
        Assert.Equal(8192, deleteResult.FreedBytes);
    }

    [Fact]
    public async Task DuplicateScanner_VersionDetector_Identifies_Revisions()
    {
        var subDir = Path.Combine(_testRoot, "Versions");
        Directory.CreateDirectory(subDir);

        var v1Path = Path.Combine(subDir, "setup_v1.exe");
        var v2Path = Path.Combine(subDir, "setup_v2.exe");
        var docPath = Path.Combine(subDir, "report.docx");
        var docCopyPath = Path.Combine(subDir, "report (1).docx");

        File.WriteAllBytes(v1Path, new byte[1000]);
        File.WriteAllBytes(v2Path, new byte[1200]);
        File.WriteAllBytes(docPath, new byte[500]);
        File.WriteAllBytes(docCopyPath, new byte[600]);

        File.SetLastWriteTimeUtc(v1Path, DateTime.UtcNow.AddDays(-3));
        File.SetLastWriteTimeUtc(v2Path, DateTime.UtcNow.AddDays(-1));
        File.SetLastWriteTimeUtc(docPath, DateTime.UtcNow.AddDays(-5));
        File.SetLastWriteTimeUtc(docCopyPath, DateTime.UtcNow.AddDays(-2));

        var ctx = new CleanupContext(new AppSettings { TempMinAgeMinutes = 0 }, [], FileLogger.Default, isAdmin: false);
        var scanner = new DuplicateScanner();

        var versionGroups = await scanner.FindVersionCandidatesAsync([subDir], ctx, null, CancellationToken.None);

        Assert.Equal(2, versionGroups.Count);

        var setupGroup = versionGroups.First(g => g.BaseName.Equals("setup", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, setupGroup.Versions.Count);
        Assert.Equal(v2Path, setupGroup.Newest.Path);
        Assert.False(setupGroup.Newest.IsSelected);

        var olderSetup = setupGroup.OlderVersions.First();
        Assert.Equal(v1Path, olderSetup.Path);
        Assert.False(olderSetup.IsSelected); // different contents: only the user decides

        var reportGroup = versionGroups.First(g => g.BaseName.Equals("report", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, reportGroup.Versions.Count);
        Assert.Equal(docCopyPath, reportGroup.Newest.Path);
        Assert.False(reportGroup.Newest.IsSelected);

        var olderReport = reportGroup.OlderVersions.First();
        Assert.Equal(docPath, olderReport.Path);
        Assert.False(olderReport.IsSelected);

        // Tick the older versions by hand and delete them
        var allEntries = setupGroup.Versions.Concat(reportGroup.Versions).Select(v => v with { IsSelected = !v.IsNewest }).ToList();
        var deleteResult = await DuplicateScanner.DeleteSelectedVersionsAsync(allEntries, ctx, null, CancellationToken.None);

        Assert.False(File.Exists(v1Path)); // older setup deleted
        Assert.True(File.Exists(v2Path));  // newest setup kept
        Assert.False(File.Exists(docPath)); // older report deleted
        Assert.True(File.Exists(docCopyPath)); // newest report kept
        Assert.Equal(2, deleteResult.DeletedCount);
        Assert.Equal(1500, deleteResult.FreedBytes);
    }

    [Theory]
    [InlineData("setup_v1.exe", "setup")]
    [InlineData("setup_v2.exe", "setup")]
    [InlineData("setup_v2.3.exe", "setup")]
    [InlineData("report (1).docx", "report")]
    [InlineData("report (2).docx", "report")]
    [InlineData("archive_2025.zip", "archive")]
    [InlineData("document - Copy.pdf", "document")]
    public void DuplicateScanner_ExtractBaseNameAndToken_ParsesAccurately(string fileName, string expectedBase)
    {
        var (baseName, token) = DuplicateScanner.ExtractBaseNameAndToken(fileName);
        Assert.Equal(expectedBase, baseName, ignoreCase: true);
        Assert.False(string.IsNullOrWhiteSpace(token));
    }

    [Fact]
    public void CleanupViewModel_TabNavigation_And_State_Work()
    {
        var vm = new CleanupViewModel();

        Assert.Equal("Categories", vm.ActiveTab);
        Assert.True(vm.IsCategoriesTab);
        Assert.False(vm.IsDuplicatesTab);
        Assert.False(vm.IsLargeFilesTab);

        vm.SwitchTab("Duplicates");
        Assert.Equal("Duplicates", vm.ActiveTab);
        Assert.False(vm.IsCategoriesTab);
        Assert.True(vm.IsDuplicatesTab);
        Assert.False(vm.IsLargeFilesTab);

        vm.SwitchTab("LargeFiles");
        Assert.Equal("LargeFiles", vm.ActiveTab);
        Assert.False(vm.IsCategoriesTab);
        Assert.False(vm.IsDuplicatesTab);
        Assert.True(vm.IsLargeFilesTab);

        // Filters and targets collections populated
        Assert.Contains(">= 100 МБ", vm.LargeFileFilters);
        Assert.Contains("Все жёсткие диски", vm.LargeFileTargets);
        Assert.Contains("Все жёсткие диски", vm.DuplicateScanTargets);
        Assert.NotNull(vm.FilteredLargeFiles);
    }

    [Fact]
    public void DuplicateGroupViewModel_Selection_Works()
    {
        var files = new List<DuplicateFileEntry>
        {
            new(@"C:\dir\file1.dat", 4096, DateTime.UtcNow.AddMinutes(-5), QuickHash: "H1", FullHash: "H1", IsSelected: false),
            new(@"C:\dir\file2.dat", 4096, DateTime.UtcNow, QuickHash: "H1", FullHash: "H1", IsSelected: true)
        };

        var group = new DuplicateGroup("H1", 4096, files);
        var groupVm = new DuplicateGroupViewModel(group);

        Assert.Equal(2, groupVm.FileCount);
        Assert.Equal(4096, groupVm.TotalWastedBytes);

        var selected = groupVm.GetSelectedEntries().ToList();
        Assert.Single(selected);
        Assert.Equal(@"C:\dir\file2.dat", selected[0].Path);

        // Deselect
        groupVm.Files[1].IsSelected = false;
        Assert.Empty(groupVm.GetSelectedEntries());
    }

    [Fact]
    public async Task ProjectBuildArtifactsCategory_ScansAndIdentifiesBuildJunk()
    {
        var category = new ProjectBuildArtifactsCategory();
        Assert.Equal("dev.project.builds", category.Id);
        Assert.Equal("Разработка", category.Group);
        Assert.Equal(RiskLevel.Moderate, category.Risk);

        var ctx = new CleanupContext(new AppSettings(), [], FileLogger.Default, isAdmin: false);
        var items = await category.ScanAsync(ctx, CancellationToken.None);

        Assert.NotNull(items);
        foreach (var item in items)
        {
            Assert.True(item.SizeBytes > 0);
            Assert.True(item.IsDirectory);
            Assert.False(string.IsNullOrWhiteSpace(item.Path));
        }
    }

    [Fact]
    public async Task AppUpdatersPendingCategory_ScansCorrectly()
    {
        var category = new AppUpdatersPendingCategory();
        Assert.Equal("apps.electron.updaters", category.Id);
        Assert.Equal("Приложения", category.Group);
        Assert.Equal(RiskLevel.Safe, category.Risk);

        var ctx = new CleanupContext(new AppSettings(), [], FileLogger.Default, isAdmin: false);
        var items = await category.ScanAsync(ctx, CancellationToken.None);

        Assert.NotNull(items);
        foreach (var item in items)
        {
            Assert.True(item.SizeBytes > 0);
            Assert.True(item.IsDirectory);
            Assert.Contains("updater", item.Path, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void CleanupScanner_Includes_All_New_Categories()
    {
        var categories = CleanupScanner.CreateDefaultCategories();
        Assert.Contains(categories, c => c is ProjectBuildArtifactsCategory);
        Assert.Contains(categories, c => c is AppUpdatersPendingCategory);
        Assert.Contains(categories, c => c is AiAgentsCachesCategory);
        Assert.Contains(categories, c => c is TestHarnessesCachesCategory);
    }
}



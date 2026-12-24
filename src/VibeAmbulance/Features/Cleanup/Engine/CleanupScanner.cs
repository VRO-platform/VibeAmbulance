using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Cleanup.Engine;

public sealed record ScannedCategoryResult(
    ICleanupCategory Category,
    IReadOnlyList<CleanupItem> Items,
    long TotalSizeBytes,
    bool IsSelected,
    string? Error = null);

public sealed class CleanupScanner
{
    public IReadOnlyList<ICleanupCategory> Categories { get; }

    public CleanupScanner(IEnumerable<ICleanupCategory>? categories = null)
    {
        Categories = (categories ?? CreateDefaultCategories()).ToList();
    }

    public static IReadOnlyList<ICleanupCategory> CreateDefaultCategories() => new ICleanupCategory[]
    {
        // Система
        new SystemTempCategory(),
        new WindowsTempCategory(),
        new WindowsUpdateCacheCategory(),
        new DeliveryOptimizationCategory(),
        new CrashDumpsCategory(),
        new WindowsErrorReportingCategory(),
        new CbsDismLogsCategory(),
        new FontCacheCategory(),
        new CryptnetUrlCacheCategory(),
        new PrefetchCategory(),
        new ShaderCachesCategory(),
        new ThumbnailsCategory(),
        new RecycleBinCategory(),
        new VibeAmbulanceAppLogsCategory(),

        // Браузеры
        new BrowserCachesCategory(),
        new FirefoxCacheCategory(),
        new OperaCacheCategory(),
        new BraveCacheCategory(),
        new VivaldiCacheCategory(),

        // Разработка
        new ProjectBuildArtifactsCategory(),
        new DeveloperCachesCategory(),
        new XdgCliCachesCategory(),
        new NuGetCacheCategory(),
        new GradleCacheCategory(),
        new MavenCacheCategory(),
        new CargoCacheCategory(),
        new JetBrainsCacheCategory(),

        // ИИ и агенты, тестовые харнесы
        new AiAgentsCachesCategory(),
        new TestHarnessesCachesCategory(),

        // Мессенджеры и приложения
        new TelegramCacheCategory(),
        new DiscordCacheCategory(),
        new SpotifyCacheCategory(),
        new SlackCacheCategory(),
        new NvidiaAppInstallerCacheCategory(),
        new AppUpdatersPendingCategory(),

        // Игры и лаунчеры
        new GameLeftoversCategory(),

        // Загрузки
        new DownloadsLargeFilesCategory()
    };

    public async Task<IReadOnlyList<ScannedCategoryResult>> ScanAllAsync(
        CleanupContext ctx,
        IProgress<(string CategoryTitle, int Current, int Total)>? progress,
        CancellationToken ct,
        Func<ICleanupCategory, bool>? only = null)
    {
        var results = new List<ScannedCategoryResult>();
        var categories = Categories.Where(c => only is null || only(c)).ToList();
        int total = categories.Count;
        int current = 0;

        foreach (var category in categories)
        {
            ct.ThrowIfCancellationRequested();
            current++;
            progress?.Report((category.Title, current, total));

            try
            {
                var scan = Task.Run(() => category.ScanAsync(ctx, ct), ct);
                while (await Task.WhenAny(scan, Task.Delay(500, CancellationToken.None)).ConfigureAwait(false) != scan)
                    progress?.Report((T($"{category.Title}. Просмотрено файлов: {ctx.FilesSeen:N0}"), current, total));
                var items = await scan.ConfigureAwait(false);
                long size = items.Sum(i => i.SizeBytes);
                bool defaultSelected = category.Risk == RiskLevel.Safe;
                results.Add(new ScannedCategoryResult(category, items, size, defaultSelected));
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                ctx.Logger.Warning(T($"Ошибка при сканировании категории {category.Title}: {ex.Message}"));
                results.Add(new ScannedCategoryResult(category, Array.Empty<CleanupItem>(), 0, false, ex.Message));
            }
        }

        return results;
    }
}

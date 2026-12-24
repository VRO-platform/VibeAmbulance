using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Cleanup.Engine;

// Safe = ticked by default: only what programs create again by themselves and nobody misses.
// Something that costs a long download, a setting or the user's work is Moderate/Caution,
// or an item with a Note inside a safe category (then it is ticked only by hand).

public sealed class SystemTempCategory : CategoryBase
{
    public override string Id => "sys.temp.user";
    public override string Group => T("Система");
    public override string Title => T("Временные файлы пользователя (Temp)");
    public override string Description => T("Остатки установщиков, временные файлы и журналы программ в папке Temp. Новые файлы и папки из списка исключений не трогаются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) =>
        Found(ScanDirectoryItems(ResolveTempFolder(Path.GetTempPath()), ctx, topDirectoryOnly: true, ct: ct, filterTempAge: true));

    /// <summary>TEMP may point anywhere (a disk root, Documents). Only a folder that is named Temp/Tmp is taken as one.</summary>
    internal static string ResolveTempFolder(string temp)
    {
        temp = Path.TrimEndingDirectorySeparator(temp);
        bool looksLikeTemp = temp.Split(Path.DirectorySeparatorChar).Any(name =>
            name.Equals("Temp", StringComparison.OrdinalIgnoreCase) || name.Equals("Tmp", StringComparison.OrdinalIgnoreCase));
        return looksLikeTemp && !SafeDeleter.IsProtectedPath(temp) ? temp : Path.Combine(Local, "Temp");
    }
}

public sealed class WindowsTempCategory : CategoryBase
{
    public override string Id => "sys.temp.windows";
    public override string Group => T("Система");
    public override string Title => T("Системный Temp Windows");
    public override string Description => T("Временные файлы системных служб и драйверов в C:\\Windows\\Temp. Новые файлы не трогаются.");
    public override RiskLevel Risk => RiskLevel.Safe;
    public override bool RequiresAdmin => true;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) =>
        Found(ScanDirectoryItems(Path.Combine(WindowsDir, "Temp"), ctx, topDirectoryOnly: true, ct: ct, filterTempAge: true));
}

public sealed class WindowsUpdateCacheCategory : CategoryBase
{
    public override string Id => "sys.update.cache";
    public override string Group => T("Система");
    public override string Title => T("Кэш обновлений Windows");
    public override string Description => T("Скачанные пакеты Центра обновления в SoftwareDistribution\\Download. Если обновление ещё не установлено, Windows скачает его снова.");
    public override RiskLevel Risk => RiskLevel.Safe;
    public override bool RequiresAdmin => true;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) =>
        Found(ScanDirectoryItems(Path.Combine(WindowsDir, "SoftwareDistribution", "Download"), ctx, topDirectoryOnly: true, ct: ct));
}

public sealed class DeliveryOptimizationCategory : CategoryBase
{
    public override string Id => "sys.delivery.opt";
    public override string Group => T("Система");
    public override string Title => T("Кэш оптимизации доставки (Delivery Optimization)");
    public override string Description => T("Копии обновлений Windows для раздачи другим компьютерам в локальной сети.");
    public override RiskLevel Risk => RiskLevel.Safe;
    public override bool RequiresAdmin => true;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) =>
        Found(ScanDirectoryItems(
            Path.Combine(WindowsDir, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
            ctx, topDirectoryOnly: true, ct: ct));
}

public sealed class CrashDumpsCategory : CategoryBase
{
    public override string Id => "sys.dumps";
    public override string Group => T("Система");
    public override string Title => T("Дампы памяти и сбоев (Crash Dumps)");
    public override string Description => T("Снимки памяти после сбоев Windows, программ и игр. Нужны только для поиска причины сбоя: если вы её сейчас ищете, снимите галочку.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        string[] dumpDirs =
        [
            Path.Combine(Local, "CrashDumps"),
            Path.Combine(WindowsDir, "Minidump"),
            Path.Combine(WindowsDir, "LiveKernelReports"),
            Path.Combine(Roaming, "Code", "Crashpad"),
            Path.Combine(Local, "Riot Games", "Riot Client", "Data", "Crashes")
        ];
        foreach (var dir in dumpDirs)
            items.AddRange(ScanDirectoryItems(dir, ctx, ct: ct));

        items.AddRange(ScanDirectoryItems(WindowsDir, ctx, "MEMORY.DMP", ct: ct));

        // Unreal Engine game crash folders: %LOCALAPPDATA%\<Game>\Saved\Crashes
        foreach (var appDir in SubFolders(Local))
            AddFolder(items, Path.Combine(appDir, "Saved", "Crashes"), ctx, ct);

        // Crash dumps and reports of Arma 3 lie next to its settings
        var armaDir = Path.Combine(Local, "Arma 3");
        items.AddRange(ScanDirectoryItems(armaDir, ctx, "*.mdmp", ct: ct));
        items.AddRange(ScanDirectoryItems(armaDir, ctx, "*.rpt", ct: ct));

        return Found(items);
    }
}

public sealed class ShaderCachesCategory : CategoryBase
{
    public override string Id => "sys.shaders";
    public override string Group => T("Система");
    public override string Title => T("Кэш шейдеров видеокарт и игр (DirectX / NVIDIA / AMD / UE)");
    public override string Description => T("Подготовленные видеокартой шейдеры. Игры создадут их снова: первый запуск после очистки может быть дольше и с рывками.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        string[] paths =
        [
            Path.Combine(Local, "D3DSCache"),
            Path.Combine(Local, "NVIDIA", "DXCache"),
            Path.Combine(Local, "NVIDIA", "GLCache"),
            Path.Combine(Roaming, "NVIDIA", "ComputeCache"),
            Path.Combine(Local, "AMD", "DxCache"),
            Path.Combine(Local, "Intel", "ShaderCache")
        ];
        foreach (var p in paths)
            items.AddRange(ScanDirectoryItems(p, ctx, topDirectoryOnly: false, ct: ct));

        foreach (var app in new[] { "NVIDIA app", "NVIDIA Overlay" })
        {
            var cef = Path.Combine(Local, "NVIDIA Corporation", app, "CefCache");
            AddChromiumCaches(items, cef, ctx, ct);
            AddChromiumProfiles(items, cef, ctx, ct);
        }

        // Unreal Engine shader precaches; the "Saved" folder next to them also holds settings and game saves
        foreach (var appDir in SubFolders(Local))
            items.AddRange(ScanDirectoryItems(Path.Combine(appDir, "Saved"), ctx, "*.ushaderprecache", ct: ct));

        items.AddRange(ScanDirectoryItems(Path.Combine(ProgramData, "NVIDIA"), ctx, "MessageBus_*.log*", ct: ct));

        return Found(items);
    }
}

public sealed class BrowserCachesCategory : CategoryBase
{
    public override string Id => "browsers.cache";
    public override string Group => T("Браузеры");
    public override string Title => T("Кэш браузеров (Chrome, Edge, Yandex, INetCache)");
    public override string Description => T("Сохранённые копии картинок и страниц во всех профилях. Пароли, история, cookies и открытые сеансы не затрагиваются. Лучше сначала закрыть браузер.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddChromiumProfiles(items, Path.Combine(Local, "Google", "Chrome", "User Data"), ctx, ct);
        AddChromiumProfiles(items, Path.Combine(Local, "Microsoft", "Edge", "User Data"), ctx, ct);
        AddChromiumProfiles(items, Path.Combine(Local, "Yandex", "YandexBrowser", "User Data"), ctx, ct);
        AddChromiumProfiles(items, Path.Combine(Local, "BitTorrent.WebView2", "EBWebView"), ctx, ct);
        foreach (var instance in SubFolders(Path.Combine(Local, "Microsoft", "VisualStudio", "WebView2Cache")))
            AddChromiumProfiles(items, Path.Combine(instance, "EBWebView"), ctx, ct);

        // Outlook and Office open attachments from INetCache\Content.*; people edit and save them right there
        foreach (var dir in SubFolders(Path.Combine(Local, "Microsoft", "Windows", "INetCache")))
        {
            bool attachments = Path.GetFileName(dir).StartsWith("Content.", StringComparison.OrdinalIgnoreCase);
            AddFolder(items, dir, ctx, ct, attachments ? T("Вложения, открытые из Outlook и Office: в них могут быть ваши правки") : null);
        }

        return Found(items);
    }
}

public sealed class DeveloperCachesCategory : CategoryBase
{
    private static string ToolsNote => T("Здесь лежат и установленные инструменты: их придётся скачать и поставить снова");

    public override string Id => "dev.caches";
    public override string Group => T("Разработка");
    public override string Title => T("Кэши сред разработки (npm, pnpm, uv, Dart Pub, Go, VS Code)");
    public override string Description => T("Скачанные пакеты и кэши npm, uv, pnpm, pip, Yarn, Go, node-gyp и VS Code. Нужное скачается снова при следующей установке. Установленные программы не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        string[] caches =
        [
            Path.Combine(Local, "npm-cache"),
            Path.Combine(Local, "uv", "cache"),
            Path.Combine(Local, "pnpm", "store"),
            Path.Combine(Local, "pnpm-cache"),
            Path.Combine(Local, "pip", "cache"),
            Path.Combine(Local, "go-build"),
            Path.Combine(Local, "node-gyp", "Cache"),
            Path.Combine(Local, "Yarn", "Cache"),
            Path.Combine(Local, ".dartServer"),
            Path.Combine(Roaming, "Code", "CachedExtensionVSIXs"),
            Path.Combine(Roaming, "Code", "CachedData"),
            Path.Combine(Roaming, "Code", "logs")
        ];
        foreach (var p in caches)
            AddFolder(items, p, ctx, ct);
        AddChromiumCaches(items, Path.Combine(Roaming, "Code"), ctx, ct);

        AddFolder(items, Path.Combine(Local, "Pub", "Cache"), ctx, ct, ToolsNote);
        AddFolder(items, Path.Combine(Local, "AzureFunctionsTools", "Releases"), ctx, ct, ToolsNote);

        // VS Code CLI servers: the newest release stays
        foreach (var oldServer in SubFolders(Path.Combine(Profile, ".vscode", "cli", "servers"))
                     .OrderByDescending(Directory.GetLastWriteTimeUtc).Skip(1))
            AddFolder(items, oldServer, ctx, ct);

        return Found(items);
    }
}

public sealed class GameLeftoversCategory : CategoryBase
{
    public override string Id => "games.leftovers";
    public override string Group => T("Игры и лаунчеры");
    public override string Title => T("Остатки лаунчеров и кэши игр");
    public override string Description => T("Веб-кэши и журналы лаунчеров (Wargaming, Epic Games, Steam, Battle.net, 4game, Riot, Unity Hub, Hydra, BlueStacks, Roblox, Arma 3). Игры, сохранения и вход в аккаунт не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        var wot = Path.Combine(Roaming, "Wargaming.net", "WorldOfTanks");
        var steam = FindSteamFolder();
        string[] caches =
        [
            Path.Combine(wot, "profile_cef_cache"),
            Path.Combine(Local, "EpicGamesLauncher", "Saved", "Logs"),
            Path.Combine(Local, "Battle.net", "Cache"),
            Path.Combine(Local, "Battle.net", "Logs"),
            Path.Combine(steam, "appcache", "httpcache"),
            Path.Combine(steam, "dumps"),
            Path.Combine(Local, "Riot Games", "Riot Client", "Logs"),
            Path.Combine(Roaming, "riot-client-ux", "Cache"),
            Path.Combine(Roaming, "UnityHub", "graphqlCache"),
            Path.Combine(Roaming, "UnityHub", "logs"),
            Path.Combine(Local, "HD-Player", "cache"),
            Path.Combine(Local, "Roblox", "logs"),
            Path.Combine(Local, "Arma 3", "AnimDataCache"),
            Path.Combine(Local, "Arma 3", "SteamPreviewCache"),
            Path.Combine(Local, "Arma 3", "DataCache")
        ];
        foreach (var p in caches)
            AddFolder(items, p, ctx, ct);

        string[] chromiumProfiles =
        [
            Path.Combine(Local, "Innova", "4game", "CEF", "global"),
            Path.Combine(Roaming, "UnityHub"),
            Path.Combine(Roaming, "hydralauncher"),
            Path.Combine(Roaming, "bluestacks-services")
        ];
        foreach (var p in chromiumProfiles)
            AddChromiumCaches(items, p, ctx, ct);

        // Epic Games Launcher and Unreal Engine games: %LOCALAPPDATA%\<App>\Saved\webcache*. Cookies lie beside the caches.
        foreach (var appDir in SubFolders(Local))
            foreach (var webcache in SubFolders(Path.Combine(appDir, "Saved"), "webcache*"))
                AddChromiumCaches(items, webcache, ctx, ct);

        AddFolder(items, Path.Combine(wot, "custom_data"), ctx, ct, T("Данные игры World of Tanks: могут пропасть ваши настройки и загруженные материалы"));
        AddFolder(items, Path.Combine(ProgramData, "Wargaming.net", "GameCenter", "utt"), ctx, ct, T("Служебные данные Game Center: закройте его перед удалением"));

        return Found(items);
    }

    private static string FindSteamFolder()
    {
        foreach (var (key, value) in new[]
                 {
                     (@"HKEY_CURRENT_USER\Software\Valve\Steam", "SteamPath"),
                     (@"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath")
                 })
        {
            try
            {
                if (Registry.GetValue(key, value, null) is string path && Path.IsPathFullyQualified(path)) return Path.GetFullPath(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        }
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Steam");
    }
}

public sealed class NvidiaAppInstallerCacheCategory : CategoryBase
{
    public override string Id => "apps.nvidia.ota";
    public override string Group => T("Приложения");
    public override string Title => T("Кэш установщиков драйверов NVIDIA App");
    public override string Description => T("Скачанные установщики драйверов в NVIDIA app\\UpdateFramework\\ota-artifacts. Установленный драйвер не затрагивается.");
    public override RiskLevel Risk => RiskLevel.Safe;
    public override bool RequiresAdmin => true;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddFolder(items, Path.Combine(ProgramData, "NVIDIA Corporation", "NVIDIA app", "UpdateFramework", "ota-artifacts"), ctx, ct);
        return Found(items);
    }
}

public sealed class ThumbnailsCategory : CategoryBase
{
    public override string Id => "sys.thumbnails";
    public override string Group => T("Система");
    public override string Title => T("Кэш эскизов Проводника (Thumbnails)");
    public override string Description => T("Уменьшенные картинки для папок (thumbcache_*.db). Проводник создаст их снова. Часть файлов может быть занята самим Проводником.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) =>
        Found(ScanDirectoryItems(Path.Combine(Local, "Microsoft", "Windows", "Explorer"), ctx, "thumbcache_*.db", ct: ct));
}

public sealed class RecycleBinCategory : CategoryBase
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SHQUERYRBINFO
    {
        public uint cbSize;
        public long i64Size;
        public long i64NumItems;
    }

    [DllImport("Shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHQueryRecycleBin(string pszRootPath, ref SHQUERYRBINFO info);

    [DllImport("Shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHEmptyRecycleBin(IntPtr hwnd, string pszRootPath, uint dwFlags);

    private const uint SHERB_NOCONFIRMATION = 0x00000001;
    private const uint SHERB_NOPROGRESSUI = 0x00000002;
    private const uint SHERB_NOSOUND = 0x00000004;

    public override string Id => "sys.recyclebin";
    public override string Group => T("Система");
    public override string Title => T("Корзина Windows");
    public override string Description => T("Ваши удалённые файлы, отдельно по каждому диску. После очистки вернуть их уже нельзя, поэтому по умолчанию не отмечено.");
    public override RiskLevel Risk => RiskLevel.Moderate;

    /// <summary>Size and number of objects the current user has in the bin of this drive.</summary>
    private static (long Bytes, long Count) Query(string driveRoot)
    {
        var info = new SHQUERYRBINFO { cbSize = (uint)Marshal.SizeOf<SHQUERYRBINFO>() };
        return SHQueryRecycleBin(driveRoot, ref info) == 0 ? (info.i64Size, info.i64NumItems) : (0, 0);
    }

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
        {
            ct.ThrowIfCancellationRequested();
            var binPath = Path.Combine(drive.RootDirectory.FullName, "$Recycle.Bin");
            if (ctx.IsExcluded(binPath)) continue;
            var (bytes, count) = Query(drive.RootDirectory.FullName);
            if (count > 0) items.Add(new CleanupItem(binPath, bytes, true));
        }
        return Found(items);
    }

    public override async Task<CleanupResult> CleanAsync(IReadOnlyList<CleanupItem> items, CleanupContext ctx, IProgress<CleanupProgress> p, CancellationToken ct)
    {
        var result = new CleanupResult();
        await Task.Run(() =>
        {
            foreach (var item in items.Where(i => i.IsSelected))
            {
                if (ct.IsCancellationRequested)
                {
                    result.WasCancelled = true;
                    break;
                }

                if (Path.GetPathRoot(item.Path) is not { Length: > 0 } root) continue;
                var before = Query(root);
                int hr = SHEmptyRecycleBin(IntPtr.Zero, root, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
                var after = Query(root);

                result.FreedBytes += Math.Max(0, before.Bytes - after.Bytes);
                result.DeletedCount += (int)Math.Max(0, before.Count - after.Count);
                if (after.Count > 0)
                {
                    ctx.Logger.Warning(T($"Корзина {root}: осталось {after.Count}, код 0x{hr:X8}"));
                    result.Skip(T("остались в Корзине"), T($"Корзина {root}: не удалось удалить объектов: {after.Count}"));
                }
                else
                {
                    ctx.Logger.Info(T($"Корзина {root} очищена: {before.Count} объектов, {ByteSize.Format(before.Bytes)}"));
                }
            }
        }, ct).ConfigureAwait(false);

        return result;
    }
}

public sealed class DownloadsLargeFilesCategory : CategoryBase
{
    public override string Id => "user.downloads.large";
    public override string Group => T("Загрузки");
    public override string Title => T("Крупные архивы и инсталляторы в Загрузках (>100 МБ)");
    public override string Description => T("Ваши архивы, образы и установщики больше 100 МБ из папки «Загрузки». По умолчанию не отмечено, при очистке файлы перемещаются в Корзину.");
    public override RiskLevel Risk => RiskLevel.Caution;

    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase) { ".zip", ".7z", ".rar", ".iso", ".exe", ".msi" };

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) =>
        Found(ScanDirectoryItems(UserFolders.Downloads, ctx, "*.*", ct: ct)
            .Where(i => i.SizeBytes >= 100 * 1024 * 1024 && Extensions.Contains(Path.GetExtension(i.Path)))
            .ToList());

    public override Task<CleanupResult> CleanAsync(IReadOnlyList<CleanupItem> items, CleanupContext ctx, IProgress<CleanupProgress> p, CancellationToken ct) =>
        SafeDeleter.DeleteItemsAsync(items, ctx, p, ct, sendToRecycleBin: true);
}

public sealed class WindowsErrorReportingCategory : CategoryBase
{
    public override string Id => "sys.wer";
    public override string Group => T("Система");
    public override string Title => T("Отчеты об ошибках Windows (WER)");
    public override string Description => T("Отчёты о сбоях программ, которые Windows собирает для Microsoft. На работу системы не влияют.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        foreach (var root in new[] { Local, ProgramData })
            foreach (var sub in new[] { "ReportArchive", "ReportQueue", "Temp", "ERC" })
                items.AddRange(ScanDirectoryItems(Path.Combine(root, "Microsoft", "Windows", "WER", sub), ctx, topDirectoryOnly: false, ct: ct));
        return Found(items);
    }
}

public sealed class CbsDismLogsCategory : CategoryBase
{
    public override string Id => "sys.cbs.dism";
    public override string Group => T("Система");
    public override string Title => T("Логи обслуживания системы и компонентов (CBS, DISM, Windows Update, USO)");
    public override string Description => T("Журналы проверки системы (SFC/DISM), Центра обновления и установки Windows. Нужны только для разбора ошибок обновления.");
    public override RiskLevel Risk => RiskLevel.Safe;
    public override bool RequiresAdmin => true;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        string[] logDirs =
        [
            Path.Combine(WindowsDir, "Logs", "CBS"),
            Path.Combine(WindowsDir, "Logs", "DISM"),
            Path.Combine(WindowsDir, "Logs", "WindowsUpdate"),
            Path.Combine(WindowsDir, "Logs", "waasmedic"),
            Path.Combine(WindowsDir, "Logs", "NetSetup"),
            Path.Combine(WindowsDir, "Logs", "MoSetup"),
            Path.Combine(WindowsDir, "Panther", "UnattendGC"),
            Path.Combine(ProgramData, "USOShared", "Logs")
        ];
        foreach (var dir in logDirs)
            items.AddRange(ScanDirectoryItems(dir, ctx, topDirectoryOnly: false, ct: ct));
        return Found(items);
    }
}

public sealed class FontCacheCategory : CategoryBase
{
    public override string Id => "sys.fontcache";
    public override string Group => T("Система");
    public override string Title => T("Кэш шрифтов Windows");
    public override string Description => T("Подготовленные данные шрифтов. Windows создаст их снова, сами шрифты не удаляются.");
    public override RiskLevel Risk => RiskLevel.Safe;
    public override bool RequiresAdmin => true;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) =>
        Found(ScanDirectoryItems(Path.Combine(WindowsDir, "ServiceProfiles", "LocalService", "AppData", "Local", "FontCache"), ctx, topDirectoryOnly: false, ct: ct));
}

public sealed class CryptnetUrlCacheCategory : CategoryBase
{
    public override string Id => "sys.cryptnet";
    public override string Group => T("Система");
    public override string Title => T("Кэш сертификатов Cryptnet (CryptnetUrlCache)");
    public override string Description => T("Скачанные списки отозванных сертификатов. Windows скачает их снова, ваши сертификаты не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) =>
        Found(ScanDirectoryItems(Path.Combine(Local, "Microsoft", "CryptnetUrlCache"), ctx, topDirectoryOnly: false, ct: ct));
}

public sealed class PrefetchCategory : CategoryBase
{
    public override string Id => "sys.prefetch";
    public override string Group => T("Система");
    public override string Title => T("Файлы предварительной загрузки (Prefetch)");
    public override string Description => T("Данные для быстрого запуска программ (*.pf). Места занимают мало, а после очистки программы несколько раз запускаются медленнее.");
    public override RiskLevel Risk => RiskLevel.Moderate;
    public override bool RequiresAdmin => true;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct) =>
        Found(ScanDirectoryItems(Path.Combine(WindowsDir, "Prefetch"), ctx, "*.pf", ct: ct));
}

public sealed class FirefoxCacheCategory : CategoryBase
{
    public override string Id => "browsers.firefox.cache";
    public override string Group => T("Браузеры");
    public override string Title => T("Кэш Mozilla Firefox");
    public override string Description => T("Сохранённые копии страниц и картинок Firefox. История, пароли и cookies не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        foreach (var profile in SubFolders(Path.Combine(Local, "Mozilla", "Firefox", "Profiles")))
        {
            AddFolder(items, Path.Combine(profile, "cache2"), ctx, ct);
            AddFolder(items, Path.Combine(profile, "jumpListCache"), ctx, ct);
        }
        return Found(items);
    }
}

public sealed class OperaCacheCategory : CategoryBase
{
    public override string Id => "browsers.opera.cache";
    public override string Group => T("Браузеры");
    public override string Title => T("Кэш Opera и Opera GX");
    public override string Description => T("Сохранённые копии страниц и картинок Opera и Opera GX. Пароли, история и cookies не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        foreach (var edition in new[] { "Opera Stable", "Opera GX Stable" })
        {
            // Older versions keep the cache right in the edition folder, newer ones in Default
            AddChromiumCaches(items, Path.Combine(Local, "Opera Software", edition), ctx, ct);
            AddChromiumProfiles(items, Path.Combine(Local, "Opera Software", edition), ctx, ct);
        }
        return Found(items);
    }
}

public sealed class BraveCacheCategory : CategoryBase
{
    public override string Id => "browsers.brave.cache";
    public override string Group => T("Браузеры");
    public override string Title => T("Кэш Brave Browser");
    public override string Description => T("Сохранённые копии страниц и картинок Brave. Пароли, история и cookies не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddChromiumProfiles(items, Path.Combine(Local, "BraveSoftware", "Brave-Browser", "User Data"), ctx, ct);
        return Found(items);
    }
}

public sealed class VivaldiCacheCategory : CategoryBase
{
    public override string Id => "browsers.vivaldi.cache";
    public override string Group => T("Браузеры");
    public override string Title => T("Кэш Vivaldi");
    public override string Description => T("Сохранённые копии страниц и картинок Vivaldi. Пароли, история и cookies не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddChromiumProfiles(items, Path.Combine(Local, "Vivaldi", "User Data"), ctx, ct);
        return Found(items);
    }
}

public sealed class NuGetCacheCategory : CategoryBase
{
    public override string Id => "dev.nuget.cache";
    public override string Group => T("Разработка");
    public override string Title => T("Кэш пакетов .NET (NuGet)");
    public override string Description => T("Кэш запросов NuGet. Папку скачанных пакетов (.nuget\\packages) отметьте сами, если готовы скачать их снова.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddFolder(items, Path.Combine(Local, "NuGet", "v3-cache"), ctx, ct);
        AddFolder(items, Path.Combine(Profile, ".nuget", "packages"), ctx, ct, T("Пакеты всех проектов: без интернета проекты не соберутся, пакеты из закрытых источников могут не вернуться"));
        return Found(items);
    }
}

public sealed class GradleCacheCategory : CategoryBase
{
    public override string Id => "dev.gradle.cache";
    public override string Group => T("Разработка");
    public override string Title => T("Кэш сборщика Gradle");
    public override string Description => T("Скачанные библиотеки, версии Gradle и его журналы в .gradle. Следующая сборка скачает всё снова: нужен интернет и время.");
    public override RiskLevel Risk => RiskLevel.Moderate;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddFolder(items, Path.Combine(Profile, ".gradle", "caches"), ctx, ct);
        AddFolder(items, Path.Combine(Profile, ".gradle", "wrapper", "dists"), ctx, ct);
        AddFolder(items, Path.Combine(Profile, ".gradle", "daemon"), ctx, ct);
        return Found(items);
    }
}

public sealed class MavenCacheCategory : CategoryBase
{
    public override string Id => "dev.maven.cache";
    public override string Group => T("Разработка");
    public override string Title => T("Кэш зависимостей Maven (.m2)");
    public override string Description => T("Локальное хранилище библиотек Java в .m2\\repository. Библиотеки, которые вы установили сами командой mvn install, из интернета не вернутся.");
    public override RiskLevel Risk => RiskLevel.Moderate;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddFolder(items, Path.Combine(Profile, ".m2", "repository"), ctx, ct);
        return Found(items);
    }
}

public sealed class CargoCacheCategory : CategoryBase
{
    public override string Id => "dev.cargo.cache";
    public override string Group => T("Разработка");
    public override string Title => T("Кэш пакетов Rust (Cargo)");
    public override string Description => T("Архивы скачанных пакетов в .cargo\\registry\\cache. Cargo скачает нужные снова.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddFolder(items, Path.Combine(Profile, ".cargo", "registry", "cache"), ctx, ct);
        return Found(items);
    }
}

public sealed class JetBrainsCacheCategory : CategoryBase
{
    public override string Id => "dev.jetbrains.cache";
    public override string Group => T("Разработка");
    public override string Title => T("Кэши сред разработки JetBrains и Android Studio");
    public override string Description => T("Индексы IDEA, Rider, PyCharm, CLion и Android Studio. Среда построит их снова при открытии проекта. Настройки и локальная история не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        foreach (var ide in SubFolders(Path.Combine(Local, "JetBrains")).Concat(SubFolders(Path.Combine(Local, "Google"), "AndroidStudio*")))
            AddFolder(items, Path.Combine(ide, "caches"), ctx, ct);
        return Found(items);
    }
}

public sealed class XdgCliCachesCategory : CategoryBase
{
    public override string Id => "dev.xdg.cache";
    public override string Group => T("Разработка");
    public override string Title => T("Кэш инструментов CLI (~/.cache)");
    public override string Description => T("Кэши Firebase и Scapy в папке .cache. Скачанные модели HuggingFace показаны отдельно: отметьте их сами, если они не нужны.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        var dotCache = Path.Combine(Profile, ".cache");
        AddFolder(items, Path.Combine(dotCache, "firebase"), ctx, ct);
        AddFolder(items, Path.Combine(dotCache, "scapy"), ctx, ct);
        foreach (var model in SubFolders(Path.Combine(dotCache, "huggingface", "hub")))
            AddFolder(items, model, ctx, ct, T("Скачанная модель или набор данных: чтобы пользоваться снова, придётся скачать заново"));
        return Found(items);
    }
}

public sealed class AiAgentsCachesCategory : CategoryBase
{
    public override string Id => "ai.agents.cache";
    public override string Group => T("ИИ и агенты");
    public override string Title => T("Кэши и журналы ИИ-помощников");
    public override string Description => T("Только кэш и журналы программ Codex, Claude, Antigravity, Agent Zero, LM Studio и похожих. Переписка, рабочие папки, история файлов, плагины и настройки не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        string[] caches =
        [
            Path.Combine(Profile, ".codex", ".tmp"),
            Path.Combine(Profile, ".codex", "cache"),
            Path.Combine(Local, "Claude", "Logs"),
            Path.Combine(Profile, ".claude", "cache"),
            Path.Combine(Profile, ".gemini", "antigravity", "cache"),
            Path.Combine(Roaming, "Antigravity", "logs"),
            Path.Combine(Profile, ".lmstudio", "server-logs"),
            Path.Combine(Profile, ".dsh", "logs"),
            Path.Combine(Profile, ".openclaw-autoclaw", ".compile-cache"),
            Path.Combine(Profile, ".openclaw-autoclaw", "logs")
        ];
        foreach (var p in caches)
            AddFolder(items, p, ctx, ct);

        AddChromiumCaches(items, Path.Combine(Roaming, "Antigravity"), ctx, ct);
        AddChromiumCaches(items, Path.Combine(Roaming, "a0-launcher"), ctx, ct);

        // Replaced runtimes and unfinished installs of Codex; the one in use has another name
        foreach (var pattern in new[] { "codex-primary-runtime.previous-*", "codex-runtime-install-*" })
            foreach (var dir in SubFolders(Path.Combine(Profile, ".cache", "codex-runtimes"), pattern))
                AddFolder(items, dir, ctx, ct);

        // Previous versions of the WakaTime program that its updater leaves behind
        items.AddRange(ScanDirectoryItems(Path.Combine(Profile, ".wakatime"), ctx, "*.backup", ct: ct));

        return Found(items);
    }
}

public sealed class TestHarnessesCachesCategory : CategoryBase
{
    public override string Id => "dev.harnesses.cache";
    public override string Group => T("ИИ и агенты");
    public override string Title => T("Тестовые харнесы и кэши автоматизации (Puppeteer, Playwright, MCP, Cypress)");
    public override string Description => T("Браузеры, скачанные для автоматических тестов. Без них тесты и автоматизация не запустятся, пока вы не скачаете браузеры снова.");
    public override RiskLevel Risk => RiskLevel.Moderate;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddFolder(items, Path.Combine(Profile, ".cache", "puppeteer"), ctx, ct);
        AddFolder(items, Path.Combine(Profile, ".cache", "chrome-devtools-mcp"), ctx, ct);
        AddFolder(items, Path.Combine(Local, "ms-playwright"), ctx, ct);
        AddFolder(items, Path.Combine(Local, "Cypress", "Cache"), ctx, ct);
        return Found(items);
    }
}

public sealed class VibeAmbulanceAppLogsCategory : CategoryBase
{
    public override string Id => "apps.vibeambulance.logs";
    public override string Group => T("Система");
    public override string Title => T("Старые журналы VibeAmbulance");
    public override string Description => T("Журналы этой программы старше 7 дней. В них записано, что и когда было удалено, поэтому по умолчанию не отмечено.");
    public override RiskLevel Risk => RiskLevel.Moderate;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var cutoff = DateTime.UtcNow.AddDays(-7);
        return Found(ScanDirectoryItems(AppPaths.LogsDirectory, ctx, "*.log", ct: ct)
            .Where(i => File.GetLastWriteTimeUtc(i.Path) < cutoff)
            .ToList());
    }
}

public sealed class TelegramCacheCategory : CategoryBase
{
    public override string Id => "apps.telegram.cache";
    public override string Group => T("Приложения");
    public override string Title => T("Кэш Telegram Desktop");
    public override string Description => T("Просмотренные картинки и видео. Telegram скачает их снова, когда вы откроете чат. Переписка и вход в аккаунт не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        // user_data, user_data#2, … : one per account
        foreach (var account in SubFolders(Path.Combine(Roaming, "Telegram Desktop", "tdata"), "user_data*"))
        {
            AddFolder(items, Path.Combine(account, "cache"), ctx, ct);
            AddFolder(items, Path.Combine(account, "media_cache"), ctx, ct);
        }
        return Found(items);
    }
}

public sealed class DiscordCacheCategory : CategoryBase
{
    public override string Id => "apps.discord.cache";
    public override string Group => T("Приложения");
    public override string Title => T("Кэш Discord");
    public override string Description => T("Просмотренные картинки и видео Discord. Вход в аккаунт и настройки не затрагиваются.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddChromiumCaches(items, Path.Combine(Roaming, "discord"), ctx, ct);
        return Found(items);
    }
}

public sealed class SpotifyCacheCategory : CategoryBase
{
    public override string Id => "apps.spotify.cache";
    public override string Group => T("Приложения");
    public override string Title => T("Кэш треков Spotify");
    public override string Description => T("Прослушанные треки и обложки. Папку Storage отметьте сами: в ней могут быть треки, скачанные для прослушивания без интернета.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddFolder(items, Path.Combine(Local, "Spotify", "Data"), ctx, ct);
        AddFolder(items, Path.Combine(Local, "Spotify", "Storage"), ctx, ct, T("Здесь же лежат треки, скачанные для прослушивания без интернета"));
        return Found(items);
    }
}

public sealed class SlackCacheCategory : CategoryBase
{
    public override string Id => "apps.slack.cache";
    public override string Group => T("Приложения");
    public override string Title => T("Кэш рабочего пространства Slack");
    public override string Description => T("Просмотренные картинки и веб-кэш Slack. Переписка хранится на сервере и не затрагивается.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        AddChromiumCaches(items, Path.Combine(Roaming, "Slack"), ctx, ct);
        return Found(items);
    }
}

public sealed class AppUpdatersPendingCategory : CategoryBase
{
    public override string Id => "apps.electron.updaters";
    public override string Group => T("Приложения");
    public override string Title => T("Кэши автообновлений приложений (App-Updater)");
    public override string Description => T("Скачанные обновления программ в папках AppData\\Local\\*-updater\\pending. Если обновление ещё не установлено, программа скачает его снова.");
    public override RiskLevel Risk => RiskLevel.Safe;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        foreach (var updater in SubFolders(Local, "*-updater"))
            AddFolder(items, Path.Combine(updater, "pending"), ctx, ct);
        return Found(items);
    }
}

public sealed class ProjectBuildArtifactsCategory : CategoryBase
{
    private const int MaxDepth = 4;
    private const long MinBytes = 512 * 1024;

    private static readonly HashSet<string> SkippedRoots = new(LargeFilesScanner.SystemFoldersToSkip, StringComparer.OrdinalIgnoreCase)
    {
        "Users", "PerfLogs", "Documents and Settings", "Intel", "inetpub", "Temp", "Tmp", "Games", "SteamLibrary", "XboxGames", "SDK", "flutter"
    };

    private static readonly HashSet<string> UsualProjectFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "source", "src", "repos", "projects", "dev", "code", "workspace", "git", "github"
    };

    public override string Id => "dev.project.builds";
    public override string Group => T("Разработка");
    public override string Title => T("Артефакты сборки проектов (.next, build, bin/obj, .dart_tool)");
    public override string Description => T("Результаты сборки в папках ваших проектов. Их можно собрать заново, но готовые программы из bin пропадут. Папки, которые хранятся в Git, не показываются.");
    public override RiskLevel Risk => RiskLevel.Moderate;

    public override Task<IReadOnlyList<CleanupItem>> ScanAsync(CleanupContext ctx, CancellationToken ct)
    {
        var items = new List<CleanupItem>();
        foreach (var root in FindProjectRoots().Distinct(StringComparer.OrdinalIgnoreCase))
            ScanProjects(root, 0, items, ctx, ct);
        return Found(items);
    }

    /// <summary>Folders in the root of each disk, and the usual or Git-controlled folders in the user profile.</summary>
    internal static IEnumerable<string> FindProjectRoots()
    {
        foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
            foreach (var dir in SubFolders(drive.RootDirectory.FullName))
                if (!SkippedRoots.Contains(Path.GetFileName(dir)) &&
                    (File.GetAttributes(dir) & (FileAttributes.Hidden | FileAttributes.System)) == 0 &&
                    !File.Exists(Path.Combine(dir, "python.exe"))) // an installed Python, not a project
                    yield return dir;

        foreach (var dir in SubFolders(Profile))
        {
            var name = Path.GetFileName(dir);
            if (!name.StartsWith('.') && (UsualProjectFolders.Contains(name) ||
                                          name.EndsWith("Projects", StringComparison.OrdinalIgnoreCase) ||
                                          Path.Exists(Path.Combine(dir, ".git"))))
                yield return dir;
        }

        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "GitHub");
    }

    internal static void ScanProjects(string dir, int depth, List<CleanupItem> items, CleanupContext ctx, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (depth > MaxDepth || ctx.IsExcluded(dir)) return;

        foreach (var sub in SubFolders(dir))
        {
            var name = Path.GetFileName(sub);
            if (IsBuildOutput(sub))
            {
                if (!SafeDeleter.IsProtectedPath(sub)) AddFolder(items, sub, ctx, ct, minBytes: MinBytes);
            }
            else if (!name.StartsWith('.') && !name.Equals("node_modules", StringComparison.OrdinalIgnoreCase))
            {
                ScanProjects(sub, depth + 1, items, ctx, ct);
            }
        }
    }

    /// <summary>
    /// The name alone proves nothing: a folder counts as build output only when the project file that creates it
    /// lies next to it, and Git does not keep the folder.
    /// </summary>
    internal static bool IsBuildOutput(string dir)
    {
        if (Path.GetDirectoryName(dir) is not { } parent) return false;

        bool Has(params string[] patterns)
        {
            try { return patterns.Any(p => Directory.EnumerateFiles(parent, p).Any()); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
        }

        bool looksLikeOutput = Path.GetFileName(dir).ToLowerInvariant() switch
        {
            "bin" or "obj" => Has("*.csproj", "*.fsproj", "*.vbproj"),
            ".vs" => Has("*.sln", "*.slnx", "*.*proj"),
            "target" => Has("Cargo.toml", "pom.xml"),
            ".next" or ".turbo" or ".parcel-cache" => Has("package.json"),
            ".dart_tool" => Has("pubspec.yaml"),
            "__pycache__" or ".pytest_cache" => true,
            "build" => Has("pubspec.yaml", "build.gradle", "build.gradle.kts")
                       || (Has("CMakeLists.txt") && File.Exists(Path.Combine(dir, "CMakeCache.txt")))
                       || (Has("package.json") && IsBuildInGitIgnore(parent)),
            // Installed packages come back with one command, but only an archived project can do without them
            "node_modules" => dir.Split(Path.DirectorySeparatorChar).Any(n => n.Equals("archive", StringComparison.OrdinalIgnoreCase) || n.Equals("archives", StringComparison.OrdinalIgnoreCase))
                              && Has("package.json") && Has("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"),
            _ => false
        };
        return looksLikeOutput && !IsKeptInGit(dir);
    }

    private static bool IsBuildInGitIgnore(string projectDir)
    {
        try
        {
            var file = Path.Combine(projectDir, ".gitignore");
            return File.Exists(file) && File.ReadLines(file).Any(line => line.Trim().Trim('/') == "build");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>True when the Git index lists files of this folder, or when the index cannot be read.</summary>
    private static bool IsKeptInGit(string dir)
    {
        try
        {
            for (var root = Path.GetDirectoryName(dir); root is not null; root = Path.GetDirectoryName(root))
            {
                var git = Path.Combine(root, ".git");
                if (File.Exists(git))
                {
                    // A worktree or a submodule: the file says where the real folder is
                    var text = File.ReadAllText(git).Trim();
                    if (!text.StartsWith("gitdir:", StringComparison.Ordinal)) return true;
                    git = Path.GetFullPath(Path.Combine(root, text["gitdir:".Length..].Trim()));
                }
                else if (!Directory.Exists(git))
                {
                    continue;
                }

                var index = Path.Combine(git, "index");
                if (!File.Exists(index)) return false;
                var bytes = File.ReadAllBytes(index);
                // Index version 4 shortens the paths, so they cannot be searched for
                if (bytes.Length < 8 || bytes[7] >= 4) return true;
                var relative = Path.GetRelativePath(root, dir).Replace('\\', '/') + "/";
                return bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(relative)) >= 0;
            }
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }
}

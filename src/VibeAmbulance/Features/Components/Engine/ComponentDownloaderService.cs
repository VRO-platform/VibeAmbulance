using System.IO;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Components.Engine;

/// <summary>
/// Downloads and installs Microsoft runtimes: Visual C++ 2005-2022, DirectX (June 2010), .NET Framework 3.5 and
/// Microsoft Store. A downloaded file is started only when Windows trusts its signature and the signer is Microsoft.
/// Only the download can be stopped: an installer that is killed halfway leaves the program broken.
/// </summary>
public sealed class ComponentDownloaderService
{
    private const string DirectXUrl = "https://download.microsoft.com/download/8/4/A/84A35BF1-DAFE-4AE8-82AF-AD2AE20B6B14/directx_Jun2010_redist.exe";

    /// <summary>The download fails when the server sends nothing for this long.</summary>
    private static readonly TimeSpan StallTimeout = TimeSpan.FromMinutes(1);

    private static readonly HttpClient Client = CreateClient();

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"VibeAmbulance/{AppInfo.Version}");
        return client;
    }

    /// <param name="progress">Percent of the download, or NaN while there is nothing to measure.</param>
    public Task<ComponentActionResult> InstallVcRuntimeAsync(
        VcRuntimeItem item,
        IProgress<string>? log = null,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        string title = $"{item.Name} {item.Architecture}";
        if (string.IsNullOrEmpty(item.DownloadUrl))
            return Task.FromResult(new ComponentActionResult(false, T($"{title}: нет ссылки на скачивание.")));

        return InstallAsync(title, item.DownloadUrl,
            installer => RunVerifiedAsync(installer, item.SilentArgs ?? "/install /quiet /norestart"),
            () => new ComponentsManager().GetInstalledVcRuntimes().Any(r => r.Name == item.Name && r.Architecture == item.Architecture && r.IsInstalled),
            log, progress, ct);
    }

    /// <param name="progress">Percent of the download, or NaN while there is nothing to measure.</param>
    public Task<ComponentActionResult> InstallDirectXAsync(
        IProgress<string>? log = null,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
        => InstallAsync("DirectX (June 2010)", DirectXUrl, async archive =>
        {
            string folder = Path.Combine(Path.GetDirectoryName(archive)!, "files");
            Directory.CreateDirectory(folder);
            var unpacked = await RunVerifiedAsync(archive, $"/Q \"/T:{folder}\"").ConfigureAwait(false);
            string setup = Path.Combine(folder, "DXSETUP.exe");
            return File.Exists(setup)
                ? await RunVerifiedAsync(setup, "/silent").ConfigureAwait(false)
                : unpacked with { StartError = unpacked.StartError ?? T($"архив не распаковался, код {unpacked.ExitCode}") };
        }, CheckDirectXInstalled, log, progress, ct);

    public Task<ComponentActionResult> InstallNetFx3Async(IProgress<string>? log = null, CancellationToken ct = default)
        => new ComponentsManager().EnableFeatureAsync("NetFx3", log, ct);

    /// <summary>Asks Windows to install Microsoft Store (LTSC comes without it) and waits until it appears.</summary>
    public async Task<ComponentActionResult> InstallMicrosoftStoreAsync(IProgress<string>? log = null, CancellationToken ct = default)
    {
        if (CheckStoreInstalled()) return new ComponentActionResult(true, T("Microsoft Store уже установлен."));
        log?.Report(T("Windows готовит установку Microsoft Store..."));

        // When another user already has the Store, it only has to be registered for this one.
        const string register = "$ErrorActionPreference='Stop'; Get-AppxPackage -AllUsers -Name Microsoft.WindowsStore | Select-Object -First 1 | " +
            "ForEach-Object { Add-AppxPackage -DisableDevelopmentMode -Register (Join-Path $_.InstallLocation 'AppxManifest.xml') }";
        var options = new ProcessRunOptions { Timeout = TimeSpan.FromMinutes(2) };
        var result = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", register], options, ct).ConfigureAwait(false);
        if (!CheckStoreInstalled())
            result = await ProcessRunner.RunAsync("wsreset.exe", ["-i"], options, ct).ConfigureAwait(false);
        if (result.StartError is not null)
            return new ComponentActionResult(false, T($"Установить Microsoft Store не удалось. {result.StartError}"));

        log?.Report(T("Windows загружает Microsoft Store, это может занять несколько минут..."));
        var deadline = DateTime.UtcNow.AddMinutes(3);
        while (!CheckStoreInstalled() && DateTime.UtcNow < deadline)
            await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);

        return CheckStoreInstalled()
            ? new ComponentActionResult(true, T("Microsoft Store установлен. Он появился в меню «Пуск»."))
            : new ComponentActionResult(false, T("Windows получила запрос, но Microsoft Store пока не появился. Загрузка могла продолжиться в фоне: проверьте меню «Пуск» через несколько минут."));
    }

    private static async Task<ComponentActionResult> InstallAsync(
        string title,
        string url,
        Func<string, Task<ProcessResult>> install,
        Func<bool> isInstalled,
        IProgress<string>? log,
        IProgress<double>? progress,
        CancellationToken ct)
    {
        if (!AdminHelper.IsElevated)
            return new ComponentActionResult(false, T($"{title}: для установки нужны права администратора."));

        try
        {
            using var folder = ProtectedFolder.Create();
            string installer = Path.Combine(folder.FullPath, Path.GetFileName(new Uri(url).LocalPath));
            log?.Report(T($"Загружается {title}..."));
            FileLogger.Default.Info(T($"[ComponentDownloader] Загрузка {url}"));
            await DownloadAsync(Client, url, installer, StallTimeout, progress, ct).ConfigureAwait(false);

            ct.ThrowIfCancellationRequested();
            log?.Report(T($"Устанавливается {title}, прерывать установку нельзя..."));
            var result = await install(installer).ConfigureAwait(false);
            FileLogger.Default.Info(T($"[ComponentDownloader] {title}: код установщика {result.ExitCode}"));
            return DescribeInstall(title, result, isInstalled());
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException or TimeoutException)
        {
            FileLogger.Default.Error($"[ComponentDownloader] {title}", ex);
            string reason = ex is HttpRequestException ? T("Файл не загрузился с сервера Microsoft, проверьте интернет.") : ex.Message;
            return new ComponentActionResult(false, T($"{title}: установить не удалось. {reason}"), ex.Message);
        }
    }

    internal static ComponentActionResult DescribeInstall(string title, ProcessResult result, bool isInstalled)
    {
        bool needsRestart = result.ExitCode is 3010 or 1641;
        if (result.StartError is not null)
            return new ComponentActionResult(false, T($"{title}: установщик не запустился: {result.StartError}."));
        if (isInstalled && result.ExitCode is 0 or 3010 or 1641 or 1638)
        {
            string done = result.ExitCode == 1638 ? T("эта или более новая версия уже установлена.") : T("установлено.");
            return new ComponentActionResult(true, $"{title}: {done}{(needsRestart ? T(" Перезагрузите компьютер.") : "")}") { NeedsRestart = needsRestart };
        }

        string reason = result.ExitCode switch
        {
            0 => T("установщик закончил работу, но в системе ничего не появилось."),
            3010 or 1641 => T("установка закончится после перезагрузки компьютера."),
            1602 => T("установка отменена."),
            1618 => T("Windows уже устанавливает другую программу. Повторите позже."),
            _ => T($"установщик сообщил об ошибке, код {result.ExitCode}."),
        };
        return new ComponentActionResult(false, $"{title}: {reason}") { NeedsRestart = needsRestart };
    }

    internal static async Task DownloadAsync(
        HttpClient client,
        string url,
        string path,
        TimeSpan stallTimeout,
        IProgress<double>? progress,
        CancellationToken ct)
    {
        progress?.Report(double.NaN);
        using var stall = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stall.CancelAfter(stallTimeout);
        try
        {
            using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, stall.Token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            long total = response.Content.Headers.ContentLength ?? 0;
            await using var source = await response.Content.ReadAsStreamAsync(stall.Token).ConfigureAwait(false);
            await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);

            var buffer = new byte[81920];
            long done = 0, percent = -1;
            int read;
            while ((read = await source.ReadAsync(buffer, stall.Token).ConfigureAwait(false)) > 0)
            {
                stall.CancelAfter(stallTimeout);
                await file.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                done += read;
                if (total > 0 && done * 100 / total > percent) progress?.Report(percent = done * 100 / total);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException(T("Сервер не отвечает, проверьте интернет."));
        }
        progress?.Report(double.NaN);
    }

    /// <summary>There is no time limit: a slow computer may need many minutes, and killing an installer breaks the program.</summary>
    private static async Task<ProcessResult> RunVerifiedAsync(string path, string arguments)
    {
        using var guard = OpenVerified(path);
        return await ProcessRunner.RunAsync(path, arguments,
            new ProcessRunOptions { Timeout = Timeout.InfiniteTimeSpan, WorkingDirectory = Path.GetDirectoryName(path) }).ConfigureAwait(false);
    }

    /// <summary>While the returned stream is open, nobody can change, replace or delete the file that was checked.</summary>
    internal static FileStream OpenVerified(string path)
    {
        var guard = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var signature = AuthenticodeVerifier.Verify(path);
        if (signature.IsMicrosoft) return guard;

        guard.Dispose();
        throw new InvalidDataException(T($"Файл не запущен, потому что его подписала не Microsoft. {signature.StatusText}."));
    }

    public IReadOnlyList<DownloadableComponentItem> GetDownloadableComponents()
    {
        bool hasDirectX = CheckDirectXInstalled(), hasNetFx3 = CheckNetFx3Installed(), hasStore = CheckStoreInstalled();
        return
        [
            new DownloadableComponentItem
            {
                Id = "directx",
                Name = "DirectX (June 2010)",
                Description = T("Библиотеки DirectX 9, 10 и 11 для старых игр и 3D-программ. Новый DirectX 12 они не затрагивают."),
                Architecture = T("x86 и x64"),
                SizeEstimate = T("около 96 МБ"),
                IsInstalled = hasDirectX,
                CanInstall = true,
            },
            new DownloadableComponentItem
            {
                Id = "netfx3",
                Name = ".NET Framework 3.5",
                Description = T("Нужен старым программам и утилитам времён Windows XP и Windows 7. Включает версии 2.0 и 3.0."),
                Architecture = T("x86 и x64"),
                SizeEstimate = T("около 70 МБ"),
                IsInstalled = hasNetFx3,
                CanInstall = !hasNetFx3,
            },
            new DownloadableComponentItem
            {
                Id = "msstore",
                Name = "Microsoft Store",
                Description = T("Магазин приложений Microsoft. В Windows LTSC его нет, Windows загрузит и установит его сама."),
                Architecture = "x64",
                SizeEstimate = T("около 40 МБ"),
                IsInstalled = hasStore,
                CanInstall = !hasStore,
            },
        ];
    }

    private static bool CheckDirectXInstalled()
    {
        string[] folders = [Environment.GetFolderPath(Environment.SpecialFolder.System), Environment.GetFolderPath(Environment.SpecialFolder.SystemX86)];
        string[] libraries = ["d3dx9_43.dll", "d3dx10_43.dll", "d3dx11_43.dll"];
        return folders.All(folder => libraries.All(library => File.Exists(Path.Combine(folder, library))));
    }

    internal static bool CheckNetFx3Installed()
        => Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5", "Install", 0) is 1;

    /// <summary>Looks at the packages registered for the current user: files may stay on the disk after a removal.</summary>
    private static bool CheckStoreInstalled()
    {
        using var packages = Registry.CurrentUser.OpenSubKey(
            @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages");
        return packages?.GetSubKeyNames().Any(name => name.StartsWith("Microsoft.WindowsStore_", StringComparison.OrdinalIgnoreCase)
            && name.EndsWith("_8wekyb3d8bbwe", StringComparison.OrdinalIgnoreCase)) == true;
    }

    /// <summary>
    /// A folder with a random name that only administrators and Windows can use, deleted at the end. The installers run
    /// with full rights, so an ordinary program must not be able to replace them or to put a library next to them.
    /// </summary>
    internal sealed class ProtectedFolder : IDisposable
    {
        public string FullPath { get; } = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), $"VibeAmbulance-{Guid.NewGuid():N}");

        private ProtectedFolder() { }

        public static ProtectedFolder Create()
        {
            var folder = new ProtectedFolder();
            // The rights are set in the same call that creates the folder, so it is never open to others.
            BuildSecurity().CreateDirectory(folder.FullPath);
            return folder;
        }

        internal static DirectorySecurity BuildSecurity()
        {
            const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            // The owner may normally change the rights; this entry takes that away from a program without administrator rights.
            var owner = new SecurityIdentifier("S-1-3-4");

            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.SetOwner(administrators);
            security.AddAccessRule(new FileSystemAccessRule(administrators, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.ReadPermissions, inherit, PropagationFlags.None, AccessControlType.Allow));
            return security;
        }

        public void Dispose()
        {
            // The antivirus often still holds a fresh installer for a moment.
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    Directory.Delete(FullPath, recursive: true);
                    return;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (attempt == 5)
                    {
                        FileLogger.Default.Warning(T($"[ComponentDownloader] Временная папка {FullPath} не удалена: {ex.Message}"));
                        return;
                    }
                    Thread.Sleep(500);
                }
            }
        }
    }
}

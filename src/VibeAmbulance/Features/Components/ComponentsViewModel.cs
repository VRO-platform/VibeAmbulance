using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Components.Engine;

namespace VibeAmbulance.Features.Components;

public partial class ComponentsViewModel : ObservableObject
{
    private static string NotChecked => T("Не проверялось");
    private static string NotKnown => T("Не удалось определить");

    private readonly ComponentsManager _manager = new();
    private readonly ComponentDownloaderService _downloader = new();
    private readonly IProgress<string> _log;
    private readonly IProgress<double> _percent;
    private CancellationTokenSource? _stop;

    /// <summary>Reading the lists or changing the system; only one of these runs at a time.</summary>
    [ObservableProperty]
    private bool _isBusy;

    /// <summary>False while DISM or a single installer works: stopping them halfway would damage Windows or the program.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StopCommand))]
    private bool _canStop;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsProgressUnknown), nameof(ProgressValue))]
    private double _progress = double.NaN;

    [ObservableProperty]
    private string _statusMessage = T("Проверка ещё не запускалась");

    [ObservableProperty]
    private string _featuresFilterCategory = T("Все");

    [ObservableProperty]
    private string _featuresSearchQuery = "";

    [ObservableProperty]
    private string _bloatwareSearchQuery = "";

    [ObservableProperty]
    private string _featuresSummary = NotChecked;

    [ObservableProperty]
    private string _featuresNote = T("Состояние появится после проверки");

    [ObservableProperty]
    private bool _hasDangerousFeatures;

    [ObservableProperty]
    private string _vcSummary = NotChecked;

    [ObservableProperty]
    private string _appsSummary = NotChecked;

    /// <summary>What to show in place of an empty list of apps.</summary>
    [ObservableProperty]
    private string _appsEmptyText = T("Список появится после проверки.");

    [ObservableProperty]
    private bool _showBanner;

    [ObservableProperty]
    private string _bannerMessage = "";

    [ObservableProperty]
    private bool _bannerIsSuccess;

    public bool IsProgressUnknown => double.IsNaN(Progress);
    public double ProgressValue => IsProgressUnknown ? 0 : Progress;

    public ObservableCollection<OptionalFeatureItem> AllFeatures { get; } = new();
    public ICollectionView FilteredFeatures { get; }

    public ObservableCollection<VcRuntimeItem> VcRuntimes { get; } = new();

    public ObservableCollection<DownloadableComponentItem> DownloadableComponents { get; } = new();

    public ObservableCollection<BloatwareAppItem> AllBloatware { get; } = new();
    public ICollectionView FilteredBloatware { get; }

    public ObservableCollection<string> FeatureCategories { get; } = new()
    {
        T("Все"),
        T("Система"),
        T("Разработка"),
        T("Виртуализация"),
        T("Безопасность"),
        T("Устаревшие"),
        T("Мультимедиа"),
        T("Инструменты"),
        T("Игры")
    };

    public ComponentsViewModel()
    {
        _log = new Progress<string>(text => StatusMessage = text);
        _percent = new Progress<double>(value => Progress = value);

        FilteredFeatures = CollectionViewSource.GetDefaultView(AllFeatures);
        FilteredFeatures.Filter = FilterFeatureItem;

        FilteredBloatware = CollectionViewSource.GetDefaultView(AllBloatware);
        FilteredBloatware.Filter = FilterBloatwareItem;
    }

    partial void OnFeaturesFilterCategoryChanged(string value) => FilteredFeatures.Refresh();
    partial void OnFeaturesSearchQueryChanged(string value) => FilteredFeatures.Refresh();
    partial void OnBloatwareSearchQueryChanged(string value) => FilteredBloatware.Refresh();

    private bool FilterFeatureItem(object obj)
        => obj is OptionalFeatureItem f
            && (FeaturesFilterCategory == T("Все") || f.Category.Equals(FeaturesFilterCategory, StringComparison.OrdinalIgnoreCase))
            && Matches(FeaturesSearchQuery, f.DisplayName, f.FeatureName, f.Description);

    private bool FilterBloatwareItem(object obj)
        => obj is BloatwareAppItem b && Matches(BloatwareSearchQuery, b.DisplayName, b.PackageName, b.Description, b.Category);

    private static bool Matches(string query, params string[] fields)
        => string.IsNullOrWhiteSpace(query) || fields.Any(field => field.Contains(query.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <param name="operation">What changes the system, for the program-wide lock; null for reading only.</param>
    private async Task RunAsync(string? operation, bool canStop, Func<CancellationToken, Task> work)
    {
        if (IsBusy) return;
        using var scope = operation is null ? null : OperationTracker.TryBegin(operation);
        if (operation is not null && scope is null)
        {
            ShowNoticeBanner(OperationTracker.BusyMessage, isSuccess: false);
            return;
        }

        using var stop = new CancellationTokenSource();
        _stop = stop;
        Progress = double.NaN;
        IsBusy = true;
        CanStop = canStop;
        DismissBanner();
        try
        {
            await work(stop.Token);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            StatusMessage = T("Остановлено");
        }
        catch (Exception ex)
        {
            FileLogger.Default.Error($"[ComponentsViewModel] {operation ?? T("проверка компонентов")}", ex);
            StatusMessage = T("Не завершено");
            ShowNoticeBanner(T($"Не получилось: {ex.Message}"), isSuccess: false);
        }
        finally
        {
            _stop = null;
            CanStop = false;
            IsBusy = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void Stop()
    {
        CanStop = false;
        StatusMessage = T("Останавливается. Начатая установка или удаление сначала закончится...");
        _stop?.Cancel();
    }

    [RelayCommand]
    public Task LoadAllComponentsAsync() => RunAsync(null, canStop: true, async ct =>
    {
        StatusMessage = T("Читается список компонентов и приложений...");
        RefreshVcRuntimes();
        RefreshDownloadableComponents();

        var featuresTask = _manager.ReadFeaturesAsync(_log, ct);
        var (apps, appsError) = await _manager.ReadInstalledAppsAsync(ct);
        Replace(AllBloatware, apps);
        AppsEmptyText = appsError ?? T("Лишних встроенных приложений нет.");
        AppsSummary = appsError is null ? T($"Установлено: {apps.Count}") : NotKnown;

        var (features, featuresError) = await featuresTask;
        Replace(AllFeatures, features);
        UpdateFeaturesSummary();

        StatusMessage = T($"Проверено в {DateTime.Now:HH:mm}");
        string errors = string.Join(" ", new[] { featuresError, appsError }.OfType<string>());
        if (errors.Length > 0) ShowNoticeBanner(errors, isSuccess: false);
    });

    private static void Replace<TItem>(ObservableCollection<TItem> target, IEnumerable<TItem> items)
    {
        target.Clear();
        foreach (var item in items) target.Add(item);
    }

    private void UpdateFeaturesSummary()
    {
        int unknown = AllFeatures.Count(f => f.CurrentState == FeatureState.Unknown);
        var dangerous = AllFeatures.Where(f => f.IsDangerous && f.IsEnabled).ToList();
        FeaturesSummary = unknown == AllFeatures.Count ? NotKnown : T($"Включено: {AllFeatures.Count(f => f.IsEnabled)} из {AllFeatures.Count}");
        HasDangerousFeatures = dangerous.Count > 0;
        FeaturesNote = HasDangerousFeatures ? T($"Небезопасных включено: {dangerous.Count}")
            : unknown > 0 ? T($"Неизвестно: {unknown}")
            : T("Небезопасных среди них нет");
    }

    private void RefreshVcRuntimes()
    {
        Replace(VcRuntimes, _manager.GetInstalledVcRuntimes());
        VcSummary = T($"Установлено: {VcRuntimes.Count(r => r.IsInstalled)} из {VcRuntimes.Count}");
    }

    private void RefreshDownloadableComponents() => Replace(DownloadableComponents, _downloader.GetDownloadableComponents());

    [RelayCommand]
    public Task EnableFeatureAsync(OptionalFeatureItem? item) => SetFeatureAsync(item, enable: true);

    [RelayCommand]
    public Task DisableFeatureAsync(OptionalFeatureItem? item) => SetFeatureAsync(item, enable: false);

    private async Task SetFeatureAsync(OptionalFeatureItem? item, bool enable)
    {
        if (item is null || IsBusy || !(enable ? item.CanEnable : item.CanDisable)) return;

        string time = T("Это займёт несколько минут, прервать работу будет нельзя. Может понадобиться перезагрузка.");
        bool agreed = enable
            ? Confirm.Ask(T($"Включить «{item.DisplayName}»?"),
                (item.IsDangerous ? T("Этот компонент ослабляет защиту компьютера. Включайте его, только если без него не работает нужная программа или устройство. ") : T("Windows может скачать недостающие файлы из интернета. ")) + time,
                T("Включить"), [item.Description], isDanger: item.IsDangerous)
            : Confirm.Ask(T($"Отключить «{item.DisplayName}»?"),
                T("Программы, которым нужен этот компонент, перестанут работать. Включить его обратно можно здесь же. ") + time,
                T("Отключить"), [item.Description]);
        if (!agreed) return;

        await RunAsync(T($"{(enable ? T("включение") : T("отключение"))} компонента «{item.DisplayName}»"), canStop: false, async _ =>
        {
            var result = enable
                ? await _manager.EnableFeatureAsync(item.FeatureName, _log)
                : await _manager.DisableFeatureAsync(item.FeatureName, _log);
            if (result.NewState != FeatureState.Unknown) item.CurrentState = result.NewState;
            UpdateFeaturesSummary();
            RefreshDownloadableComponents();
            ShowResult(result);
        });
    }

    [RelayCommand]
    public Task InstallVcRuntimeAsync(VcRuntimeItem? item) => InstallVcRuntimesAsync(item is null ? [] : [item]);

    [RelayCommand]
    public async Task InstallAllMissingVcAsync()
    {
        if (IsBusy) return;
        RefreshVcRuntimes();
        if (VcRuntimes.Any(r => r.CanDownload)) await InstallVcRuntimesAsync(VcRuntimes.Where(r => r.CanDownload).ToList());
        else ShowNoticeBanner(T("Все библиотеки Visual C++ уже установлены."), isSuccess: true);
    }

    private async Task InstallVcRuntimesAsync(IReadOnlyList<VcRuntimeItem> items)
    {
        if (items.Count == 0 || IsBusy) return;
        if (!Confirm.Ask(T("Установить библиотеки Visual C++?"),
            T("Файлы загрузятся с сайта Microsoft. Перед запуском программа проверит их подпись."),
            T("Установить"), items.Select(i => $"{i.Name} {i.Architecture}").ToList(), isDanger: false)) return;

        await RunAsync(T("установка библиотек Visual C++"), canStop: true, async ct =>
        {
            var result = await RunEachAsync(items, T("Установлено"), i => _downloader.InstallVcRuntimeAsync(i, _log, _percent, ct), ct);
            RefreshVcRuntimes();
            ShowResult(result);
        });
    }

    [RelayCommand]
    public async Task InstallDownloadableComponentAsync(DownloadableComponentItem? item)
    {
        if (item is not { CanInstall: true } || IsBusy) return;
        if (!Confirm.Ask(T($"Установить {item.Name}?"),
            item.Id == "directx"
                ? T("Файл загрузится с сайта Microsoft. Перед запуском программа проверит его подпись.")
                : T("Windows сама загрузит нужные файлы и установит их. Это может занять несколько минут."),
            T("Установить"), [T($"Размер загрузки: {item.SizeEstimate}")], isDanger: false)) return;

        await RunAsync(T($"установка {item.Name}"), canStop: item.Id != "netfx3", async ct =>
        {
            var result = item.Id switch
            {
                "directx" => await _downloader.InstallDirectXAsync(_log, _percent, ct),
                "netfx3" => await _downloader.InstallNetFx3Async(_log, ct),
                "msstore" => await _downloader.InstallMicrosoftStoreAsync(_log, ct),
                _ => new ComponentActionResult(false, T("Неизвестный компонент.")),
            };
            if (result.NewState != FeatureState.Unknown && AllFeatures.FirstOrDefault(f => f.FeatureName == "NetFx3") is { } feature)
            {
                feature.CurrentState = result.NewState;
                UpdateFeaturesSummary();
            }
            RefreshDownloadableComponents();
            ShowResult(result);
        });
    }

    [RelayCommand]
    public Task RemoveBloatwareAsync(BloatwareAppItem? item) => RemoveAppsAsync(item is null ? [] : [item]);

    [RelayCommand]
    public async Task RemoveSelectedBloatwareAsync()
    {
        var selected = AllBloatware.Where(b => b.IsSelected).ToList();
        if (selected.Count > 0) await RemoveAppsAsync(selected);
        else ShowNoticeBanner(T("Сначала отметьте приложения галочками."), isSuccess: false);
    }

    private async Task RemoveAppsAsync(IReadOnlyList<BloatwareAppItem> apps)
    {
        if (apps.Count == 0 || IsBusy) return;
        if (!Confirm.Ask(apps.Count == 1 ? T($"Удалить «{apps[0].DisplayName}»?") : T($"Удалить приложения ({apps.Count})?"),
            T("Они удалятся у всех пользователей этого компьютера вместе со своими настройками. Поставить их снова можно из Microsoft Store."),
            T("Удалить"), apps.Select(a => a.DisplayName).ToList())) return;

        await RunAsync(T("удаление встроенных приложений"), canStop: apps.Count > 1, async ct =>
        {
            var result = await RunEachAsync(apps, T("Удалено"), async app =>
            {
                var removal = await _manager.RemoveAppxPackageAsync(app.PackageName, _log, ct);
                if (removal.Success) AllBloatware.Remove(app);
                return removal;
            }, ct);
            AppsSummary = T($"Установлено: {AllBloatware.Count}");
            ShowResult(result);
        });
    }

    /// <summary>Goes through the items until the end or until stopped, and tells what was done and what was not.</summary>
    internal static async Task<ComponentActionResult> RunEachAsync<TItem>(
        IReadOnlyList<TItem> items, string doneWord, Func<TItem, Task<ComponentActionResult>> action, CancellationToken ct)
    {
        var results = new List<ComponentActionResult>();
        try
        {
            foreach (var item in items)
            {
                ct.ThrowIfCancellationRequested();
                results.Add(await action(item));
            }
            if (results.Count == 1) return results[0];
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested && results.Count > 0)
        {
            // What was finished before the stop is still reported below.
        }

        int done = results.Count(r => r.Success);
        bool needsRestart = results.Any(r => r.NeedsRestart);
        var parts = new List<string> { T($"{doneWord} {done} из {items.Count}.") };
        if (results.Count < items.Count) parts.Add(T("Остальное остановлено по вашей команде."));
        if (needsRestart) parts.Add(T("Перезагрузите компьютер."));
        parts.AddRange(results.Where(r => !r.Success).Select(r => r.Message));
        return new ComponentActionResult(done == items.Count, string.Join(" ", parts)) { NeedsRestart = needsRestart };
    }

    private void ShowResult(ComponentActionResult result)
    {
        StatusMessage = result.Success ? T("Готово") : T("Завершено не полностью");
        ShowNoticeBanner(result.Message, result.Success);
    }

    private void ShowNoticeBanner(string message, bool isSuccess)
    {
        BannerMessage = message;
        BannerIsSuccess = isSuccess;
        ShowBanner = true;
    }

    [RelayCommand]
    public void DismissBanner()
    {
        ShowBanner = false;
        BannerMessage = "";
    }
}

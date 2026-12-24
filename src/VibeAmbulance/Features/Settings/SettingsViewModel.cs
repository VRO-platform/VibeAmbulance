using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeAmbulance.Core;

namespace VibeAmbulance.Features.Settings;

/// <param name="Code">Null means the language of Windows.</param>
public sealed record LanguageOption(string? Code, string Name)
{
    public override string ToString() => Name;
}

public partial class SettingsViewModel : ObservableObject
{
    private readonly SettingsService _settingsService;

    [ObservableProperty]
    private string _newExclusionInput = "";

    [ObservableProperty]
    private int _tempMinAge;

    [ObservableProperty]
    private string _saveMessage = "";

    [ObservableProperty]
    private bool _showSaveSuccess;

    [ObservableProperty]
    private bool _isSaveSuccessful = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsRestartNeeded))]
    private LanguageOption _selectedLanguage;

    public ObservableCollection<string> Exclusions { get; } = new();

    public IReadOnlyList<LanguageOption> Languages { get; } =
        [new(null, T("Как в Windows")), LanguageNamed(Loc.English), LanguageNamed(Loc.Russian)];

    /// <summary>Texts already on the screen do not change, so a new language needs a new start.</summary>
    public bool IsRestartNeeded => Loc.Resolve(SelectedLanguage.Code) != Loc.Language;

    public string AppVersion => $"VibeAmbulance {AppInfo.Version}";
    public string LogDirectoryPath => AppPaths.LogsDirectory;

    public SettingsViewModel(SettingsService? settingsService = null)
    {
        _settingsService = settingsService ?? SettingsService.Default;
        _tempMinAge = _settingsService.Current.TempMinAgeMinutes;
        _selectedLanguage = Languages.FirstOrDefault(l => l.Code == _settingsService.Current.Language) ?? Languages[0];

        foreach (var ex in _settingsService.Current.Exclusions)
        {
            Exclusions.Add(ex);
        }
    }

    private bool _isResetting;

    partial void OnTempMinAgeChanged(int value)
    {
        if (!_isResetting)
        {
            SaveSettings();
        }
    }

    /// <summary>Each language is called by its own name, so that everyone finds theirs.</summary>
    private static LanguageOption LanguageNamed(string code)
    {
        var culture = CultureInfo.GetCultureInfo(code);
        return new(code, culture.TextInfo.ToTitleCase(culture.NativeName));
    }

    partial void OnSelectedLanguageChanged(LanguageOption value)
    {
        _settingsService.Current.Language = value.Code;
        SaveSettings();
    }

    [RelayCommand]
    public void Restart()
    {
        if (OperationTracker.Current is not null)
        {
            ShowError(OperationTracker.BusyMessage);
            return;
        }
        try
        {
            Process.Start(Environment.ProcessPath!);
            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            ShowError(T($"Не удалось перезапустить программу: {ex.Message}"));
        }
    }

    private void ShowError(string message)
    {
        IsSaveSuccessful = false;
        SaveMessage = message;
        ShowSaveSuccess = true;
    }

    [RelayCommand]
    public void BrowseFolder()
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog
        {
            Title = T("Выберите папку для добавления в исключения")
        };
        if (dlg.ShowDialog() == true)
        {
            NewExclusionInput = dlg.FolderName;
        }
    }

    [RelayCommand]
    public void AddExclusion()
    {
        if (string.IsNullOrWhiteSpace(NewExclusionInput)) return;
        string path = NewExclusionInput.Trim();
        if (!Exclusions.Contains(path, StringComparer.OrdinalIgnoreCase))
        {
            Exclusions.Add(path);
            SaveSettings();
            NewExclusionInput = "";
        }
    }

    [RelayCommand]
    public void RemoveExclusion(string item)
    {
        if (Exclusions.Remove(item))
        {
            SaveSettings();
        }
    }

    [RelayCommand]
    public void ResetDefaults()
    {
        if (!Confirm.Ask(T("Сбросить настройки?"),
                T("Ваш список исключений будет очищен, а защита новых временных файлов вернётся к 60 минутам."),
                T("Сбросить"), Exclusions.ToList()))
            return;

        _isResetting = true;
        try
        {
            Exclusions.Clear();
            var defaults = SettingsService.CreateDefaults();
            foreach (var item in defaults.Exclusions) Exclusions.Add(item);
            TempMinAge = defaults.TempMinAgeMinutes;
        }
        finally
        {
            _isResetting = false;
        }
        SaveSettings();
    }

    [RelayCommand]
    public void SaveSettings()
    {
        _settingsService.Current.Exclusions = Exclusions.ToList();
        _settingsService.Current.TempMinAgeMinutes = TempMinAge;
        IsSaveSuccessful = _settingsService.Save(_settingsService.Current);

        SaveMessage = IsSaveSuccessful
            ? T("Настройки успешно сохранены")
            : T("Не удалось записать файл настроек: изменения действуют только до закрытия программы");
        ShowSaveSuccess = true;
    }

    [RelayCommand]
    public void DismissSaveMessage()
    {
        ShowSaveSuccess = false;
    }

    [RelayCommand]
    public void OpenLogsFolder()
    {
        try
        {
            Directory.CreateDirectory(AppPaths.LogsDirectory);
            Process.Start(new ProcessStartInfo
            {
                FileName = AppPaths.LogsDirectory,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            ShowError(T($"Не удалось открыть папку журналов: {ex.Message}"));
        }
    }
}

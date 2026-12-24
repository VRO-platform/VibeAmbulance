using System.Globalization;
using System.Windows;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Audit.Engine;
using VibeAmbulance.Features.Cleanup;
using VibeAmbulance.Features.Cleanup.Engine;
using VibeAmbulance.Features.Settings;
using VibeAmbulance.Shell;
using Xunit;

namespace VibeAmbulance.Tests;

public class PolishAndQaTests
{
    [Fact]
    public void CleanupItem_FormattedSize_FormatsBytesCorrectly()
    {
        var item1 = new CleanupItem(@"C:\temp\file1.log", 1024 * 1024 * 15, false);
        Assert.Contains("МБ", item1.FormattedSize);

        var item2 = new CleanupItem(@"C:\temp\folder", 1024L * 1024 * 1024 * 3, true);
        Assert.Contains("ГБ", item2.FormattedSize);
    }

    [Fact]
    public void AuditFinding_StatusText_And_Recommendation_Formatting()
    {
        var finding1 = new AuditFinding("Система", "Тест", "Значение", AuditStatus.Ok, "Пояснение");
        Assert.Equal("В норме", finding1.StatusText);
        Assert.False(finding1.HasRecommendation);
        Assert.Equal("Пояснение", finding1.FormattedExplanation);

        var finding2 = new AuditFinding("Безопасность", "UAC", "Отключен", AuditStatus.Warning, "UAC выключен", "Включите UAC");
        Assert.Equal("Внимание", finding2.StatusText);
        Assert.True(finding2.HasRecommendation);
        Assert.Contains("Совет: Включите UAC", finding2.FormattedExplanation);

        var finding3 = new AuditFinding("Компоненты", "Store", "Отсутствует", AuditStatus.Missing, "Нет магазина");
        Assert.Equal("Отсутствует", finding3.StatusText);

        var finding4 = new AuditFinding("Диски", "Сбой", "Ошибка", AuditStatus.Error, "Ошибка диска");
        Assert.Equal("Ошибка", finding4.StatusText);
    }

    [Fact]
    public void Converters_WorkAsExpected()
    {
        var invBool = new InverseBooleanConverter();
        Assert.Equal(false, invBool.Convert(true, typeof(bool), null, CultureInfo.InvariantCulture));
        Assert.Equal(true, invBool.Convert(false, typeof(bool), null, CultureInfo.InvariantCulture));

        var invVis = new InverseBoolToVisibilityConverter();
        Assert.Equal(Visibility.Collapsed, invVis.Convert(true, typeof(Visibility), null, CultureInfo.InvariantCulture));
        Assert.Equal(Visibility.Visible, invVis.Convert(false, typeof(Visibility), null, CultureInfo.InvariantCulture));

        var statusText = new AuditStatusToTextConverter();
        Assert.Equal("В норме", statusText.Convert(AuditStatus.Ok, typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("Внимание", statusText.Convert(AuditStatus.Warning, typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("Отсутствует", statusText.Convert(AuditStatus.Missing, typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("Ошибка", statusText.Convert(AuditStatus.Error, typeof(string), null, CultureInfo.InvariantCulture));
    }

    [Fact]
    public void MainViewModel_Navigation_SynchronizesActiveProperties()
    {
        var vm = new MainViewModel();
        Assert.True(vm.IsDashboardActive);
        Assert.False(vm.IsCleanupActive);
        Assert.False(vm.IsAuditActive);
        Assert.False(vm.IsSettingsActive);

        vm.Navigate("Cleanup");
        Assert.False(vm.IsDashboardActive);
        Assert.True(vm.IsCleanupActive);
        Assert.Equal(vm.CleanupVM, vm.CurrentView);

        vm.Navigate("Audit");
        Assert.True(vm.IsAuditActive);
        Assert.False(vm.IsCleanupActive);
        Assert.Equal(vm.AuditVM, vm.CurrentView);

        vm.Navigate("NetworkSecurity");
        Assert.True(vm.IsNetworkSecurityActive);
        Assert.False(vm.IsDashboardActive);
        Assert.Equal(vm.NetworkSecurityVM, vm.CurrentView);

        vm.Navigate("Components");
        Assert.True(vm.IsComponentsActive);
        Assert.False(vm.IsNetworkSecurityActive);
        Assert.Equal(vm.ComponentsVM, vm.CurrentView);

        vm.Navigate("Settings");
        Assert.True(vm.IsSettingsActive);
        Assert.Equal(vm.SettingsVM, vm.CurrentView);
    }

    [Fact]
    public void CleanupViewModel_DismissResultBanner_HidesBanner()
    {
        var vm = new CleanupViewModel
        {
            ShowResultBanner = true,
            ResultBannerText = "Очистка завершена"
        };

        Assert.True(vm.ShowResultBanner);
        vm.DismissResultBanner();
        Assert.False(vm.ShowResultBanner);
    }

    [Fact]
    public void SettingsViewModel_SaveSettings_And_Dismiss_Works()
    {
        var tempSettingsFile = Path.Combine(Path.GetTempPath(), $"settings_qa_{Guid.NewGuid():N}.json");
        try
        {
            var svc = new SettingsService(tempSettingsFile);
            var vm = new SettingsViewModel(svc);

            vm.NewExclusionInput = @"C:\TestExclusion";
            vm.AddExclusion();

            Assert.Contains(@"C:\TestExclusion", vm.Exclusions);
            Assert.True(vm.ShowSaveSuccess);
            Assert.Equal("Настройки успешно сохранены", vm.SaveMessage);

            vm.DismissSaveMessage();
            Assert.False(vm.ShowSaveSuccess);
        }
        finally
        {
            if (File.Exists(tempSettingsFile)) File.Delete(tempSettingsFile);
        }
    }

    [Fact]
    public void LanguageChoiceIsSavedAndKeptByOtherSettings()
    {
        string file = Path.Combine(Path.GetTempPath(), $"settings_lang_{Guid.NewGuid():N}.json");
        try
        {
            var vm = new SettingsViewModel(new SettingsService(file));
            Assert.Null(vm.SelectedLanguage.Code); // the language of Windows until the user chooses
            Assert.Equal(["Как в Windows", "English", "Русский"], vm.Languages.Select(l => l.ToString()));

            vm.SelectedLanguage = vm.Languages[1];
            Assert.True(vm.IsRestartNeeded); // tests run in Russian
            vm.TempMinAge = 90;

            var reopened = new SettingsViewModel(new SettingsService(file));
            Assert.Equal(Loc.English, reopened.SelectedLanguage.Code);
            Assert.Equal(90, reopened.TempMinAge);

            reopened.SelectedLanguage = reopened.Languages[2];
            Assert.False(reopened.IsRestartNeeded);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void ControlsTheme_ContainsRequiredStyles_ComboBox_TextBox_DataGrid()
    {
        string baseDir = AppContext.BaseDirectory;
        // Search upwards for src/VibeAmbulance/Themes/Controls.xaml
        var dir = new DirectoryInfo(baseDir);
        string? controlsXaml = null;
        while (dir != null)
        {
            string candidate = Path.Combine(dir.FullName, "src", "VibeAmbulance", "Themes", "Controls.xaml");
            if (File.Exists(candidate))
            {
                controlsXaml = candidate;
                break;
            }
            dir = dir.Parent;
        }

        Assert.NotNull(controlsXaml);
        string xaml = File.ReadAllText(controlsXaml);
        Assert.Contains("x:Key=\"ComboBoxStyle\"", xaml);
        Assert.Contains("x:Key=\"TextBoxStyle\"", xaml);
        Assert.Contains("x:Key=\"DataGridStyle\"", xaml);
    }
}

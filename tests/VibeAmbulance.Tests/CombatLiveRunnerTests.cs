using System.Windows;
using System.Windows.Controls;
using VibeAmbulance.Core;
using VibeAmbulance.Features.Cleanup;
using VibeAmbulance.Features.RegistryCleaner;
using VibeAmbulance.Features.SystemTasks;
using Xunit;

namespace VibeAmbulance.Tests;

public class CombatLiveRunnerTests
{
    private static void RunInSta(Action action)
    {
        Exception? threadEx = null;
        var thread = new Thread(() =>
        {
            try
            {
                if (Application.Current == null)
                {
                    var app = new Application();
                    app.Resources.MergedDictionaries.Add(new ResourceDictionary
                    {
                        Source = new Uri("pack://application:,,,/VibeAmbulance;component/Themes/Colors.xaml", UriKind.Absolute)
                    });
                    app.Resources.MergedDictionaries.Add(new ResourceDictionary
                    {
                        Source = new Uri("pack://application:,,,/VibeAmbulance;component/Themes/Controls.xaml", UriKind.Absolute)
                    });
                    app.Resources.Add("BoolToVisConverter", new BooleanToVisibilityConverter());
                    app.Resources.Add("InverseBoolConverter", new InverseBooleanConverter());
                    app.Resources.Add("InverseBoolToVisConverter", new InverseBoolToVisibilityConverter());
                    app.Resources.Add("AuditStatusToTextConverter", new AuditStatusToTextConverter());
                    app.Resources.Add("AuditStatusToForegroundBrushConverter", new AuditStatusToForegroundBrushConverter());
                    app.Resources.Add("AuditStatusToBackgroundBrushConverter", new AuditStatusToBackgroundBrushConverter());
                    app.Resources.Add("NullToVisConverter", new NullToVisibilityConverter());
                    app.Resources.Add("InverseNullToVisConverter", new InverseNullToVisibilityConverter());
                    app.Resources.Add("BoolToBrushConverter", new BoolToBrushConverter());
                    app.Resources.Add("NotNullToBoolConverter", new NotNullToBoolConverter());
                }

                action();
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true; // a stuck test must not keep the whole run alive
        thread.Start();
        bool finished = thread.Join(TimeSpan.FromMinutes(2));
        Assert.True(finished, "Тест в STA-потоке не закончился за 2 минуты");

        if (threadEx != null)
        {
            throw new InvalidOperationException($"Исключение в STA потоке: {threadEx.Message}", threadEx);
        }
    }

    [Fact]
    public void Combat_SystemTasksView_RendersTasksTabWithoutCrashing()
    {
        RunInSta(() =>
        {
            var vm = new SystemTasksViewModel();
            var view = new SystemTasksView { DataContext = vm };

            var window = new Window
            {
                Content = view,
                Width = 1200,
                Height = 800
            };

            // Switch to Tasks tab
            SystemTasksSafetyTests.Pump(() => vm.SwitchTabAsync("Tasks"));

            // Force layout pass (this is what triggers XAML template evaluation and crashes if XAML is invalid)
            window.Measure(new Size(1200, 800));
            window.Arrange(new Rect(0, 0, 1200, 800));
            window.UpdateLayout();

            Assert.True(vm.IsTasksTab);
            Assert.NotEmpty(vm.Tasks);
        });
    }

    [Fact]
    public void Combat_SystemTasksView_RendersAllTabsAndThreats()
    {
        RunInSta(() =>
        {
            var vm = new SystemTasksViewModel();
            var view = new SystemTasksView { DataContext = vm };

            var window = new Window
            {
                Content = view,
                Width = 1200,
                Height = 800
            };

            // 1. Processes tab
            SystemTasksSafetyTests.Pump(() => vm.SwitchTabAsync("Processes"));
            window.Measure(new Size(1200, 800));
            window.Arrange(new Rect(0, 0, 1200, 800));
            window.UpdateLayout();
            Assert.True(vm.IsProcessesTab);
            Assert.NotEmpty(vm.Processes);

            // 2. Services tab
            SystemTasksSafetyTests.Pump(() => vm.SwitchTabAsync("Services"));
            window.Measure(new Size(1200, 800));
            window.Arrange(new Rect(0, 0, 1200, 800));
            window.UpdateLayout();
            Assert.True(vm.IsServicesTab);
            Assert.NotEmpty(vm.Services);

            // 3. Startup tab
            SystemTasksSafetyTests.Pump(() => vm.SwitchTabAsync("Startup"));
            window.Measure(new Size(1200, 800));
            window.Arrange(new Rect(0, 0, 1200, 800));
            window.UpdateLayout();
            Assert.True(vm.IsStartupTab);

            // 4. Threats tab
            SystemTasksSafetyTests.Pump(() => vm.SwitchTabAsync("Threats"));
            window.Measure(new Size(1200, 800));
            window.Arrange(new Rect(0, 0, 1200, 800));
            window.UpdateLayout();
            Assert.True(vm.IsThreatsTab);
        });
    }

    [Fact]
    public void Combat_CleanupView_RendersOverhauledSubpages()
    {
        RunInSta(() =>
        {
            var vm = new CleanupViewModel();
            var view = new CleanupView { DataContext = vm };

            var window = new Window
            {
                Content = view,
                Width = 1200,
                Height = 800
            };

            // Switch to Large files subtab
            vm.SwitchTab("LargeFiles");
            window.Measure(new Size(1200, 800));
            window.Arrange(new Rect(0, 0, 1200, 800));
            window.UpdateLayout();
            Assert.True(vm.IsLargeFilesTab);

            // Switch to Duplicates subtab
            vm.SwitchTab("Duplicates");
            window.Measure(new Size(1200, 800));
            window.Arrange(new Rect(0, 0, 1200, 800));
            window.UpdateLayout();
            Assert.True(vm.IsDuplicatesTab);
        });
    }

    [Fact]
    public void Combat_RegistryView_RendersWithoutErrors()
    {
        RunInSta(() =>
        {
            var vm = new RegistryViewModel();
            var view = new RegistryCleanerView { DataContext = vm };

            var window = new Window
            {
                Content = view,
                Width = 1200,
                Height = 800
            };

            window.Measure(new Size(1200, 800));
            window.Arrange(new Rect(0, 0, 1200, 800));
            window.UpdateLayout();
            Assert.NotNull(vm.Issues);
        });
    }
}

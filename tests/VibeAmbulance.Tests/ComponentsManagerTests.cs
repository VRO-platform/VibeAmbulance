using VibeAmbulance.Features.Components;
using VibeAmbulance.Features.Components.Engine;
using Xunit;

namespace VibeAmbulance.Tests;

public class ComponentsManagerTests
{
    [Fact]
    public async Task ComponentsManager_GetOptionalFeaturesAsync_ReturnsCatalogWithKeyFeatures()
    {
        var manager = new ComponentsManager();
        var features = await manager.GetOptionalFeaturesAsync(null, CancellationToken.None);

        Assert.NotNull(features);
        Assert.NotEmpty(features);

        // Check required features from spec
        Assert.Contains(features, f => f.FeatureName == "NetFx3");
        Assert.Contains(features, f => f.FeatureName == "Microsoft-Windows-Subsystem-Linux");
        Assert.Contains(features, f => f.FeatureName == "VirtualMachinePlatform");
        Assert.Contains(features, f => f.FeatureName == "Containers-DisposableClientVM");
        Assert.Contains(features, f => f.FeatureName.StartsWith("OpenSSH.Client", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(features, f => f.FeatureName == "TelnetClient");
        Assert.Contains(features, f => f.FeatureName == "SMB1Protocol");
        Assert.Contains(features, f => f.FeatureName == "DirectPlay");
        Assert.Contains(features, f => f.FeatureName == "XPS-Foundation-XPS-Viewer");
        Assert.Contains(features, f => f.FeatureName == "TFTP");
        Assert.Contains(features, f => f.FeatureName == "IIS-WebServerRole");
        Assert.Contains(features, f => f.FeatureName == "MicrosoftWindowsPowerShellV2");
        Assert.Contains(features, f => f.FeatureName == "HypervisorPlatform");
    }

    [Fact]
    public void ComponentsManager_GetInstalledVcRuntimes_Returns12ArchitectureMatrix()
    {
        var manager = new ComponentsManager();
        var runtimes = manager.GetInstalledVcRuntimes();

        Assert.NotNull(runtimes);
        Assert.Equal(12, runtimes.Count);

        // Verify versions are covered
        Assert.Contains(runtimes, r => r.Name.Contains("2005") && r.Architecture == "x86");
        Assert.Contains(runtimes, r => r.Name.Contains("2005") && r.Architecture == "x64");
        Assert.Contains(runtimes, r => r.Name.Contains("2008") && r.Architecture == "x86");
        Assert.Contains(runtimes, r => r.Name.Contains("2010") && r.Architecture == "x64");
        Assert.Contains(runtimes, r => r.Name.Contains("2012") && r.Architecture == "x86");
        Assert.Contains(runtimes, r => r.Name.Contains("2013") && r.Architecture == "x64");
        
        var vc2022x64 = runtimes.FirstOrDefault(r => r.Name.Contains("2015-2022") && r.Architecture == "x64");
        Assert.NotNull(vc2022x64);
        // On this test machine, VC++ 14.x x64 is installed in the registry
        Assert.True(vc2022x64.IsInstalled);
    }

    [Fact]
    public async Task ComponentsManager_GetBloatwareAppsAsync_ReturnsOnlyInstalledApps()
    {
        var (apps, error) = await new ComponentsManager().ReadInstalledAppsAsync(CancellationToken.None);

        Assert.Null(error);
        Assert.All(apps, a =>
        {
            Assert.True(a.IsInstalled);
            Assert.StartsWith(a.PackageName + "_", a.PackageFullName);
        });
    }

    [Fact]
    public void ComponentsViewModel_FilterFeatures_FiltersByCategoryAndSearch()
    {
        var vm = new ComponentsViewModel();

        var feat1 = new OptionalFeatureItem { FeatureName = "NetFx3", DisplayName = ".NET 3.5", Category = "Система", Description = "CLR" };
        var feat2 = new OptionalFeatureItem { FeatureName = "WSL", DisplayName = "WSL Linux", Category = "Разработка", Description = "Bash" };
        var feat3 = new OptionalFeatureItem { FeatureName = "HyperV", DisplayName = "Hyper-V", Category = "Виртуализация", Description = "VM" };

        vm.AllFeatures.Add(feat1);
        vm.AllFeatures.Add(feat2);
        vm.AllFeatures.Add(feat3);

        // Filter by category
        vm.FeaturesFilterCategory = "Разработка";
        var list = vm.FilteredFeatures.Cast<OptionalFeatureItem>().ToList();
        Assert.Single(list);
        Assert.Equal("WSL", list[0].FeatureName);

        // Filter by search query
        vm.FeaturesFilterCategory = "Все";
        vm.FeaturesSearchQuery = "Hyper";
        list = vm.FilteredFeatures.Cast<OptionalFeatureItem>().ToList();
        Assert.Single(list);
        Assert.Equal("HyperV", list[0].FeatureName);
    }
}

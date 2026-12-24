using CommunityToolkit.Mvvm.ComponentModel;
using VibeAmbulance.Features.RegistryCleaner.Engine;

namespace VibeAmbulance.Features.RegistryCleaner;

public partial class RegistryIssueItemViewModel : ObservableObject
{
    public RegistryIssue Issue { get; }

    [ObservableProperty]
    private bool _isSelected;

    public string CategoryName => Issue.CategoryName;
    public string Details => VibeAmbulance.Core.EncodingSanitizer.Sanitize(Issue.Details);
    public string DisplayTarget => VibeAmbulance.Core.EncodingSanitizer.Sanitize(Issue.DisplayTarget);
    public string OriginalValuePreview => VibeAmbulance.Core.EncodingSanitizer.Sanitize(Issue.OriginalValuePreview);

    public RegistryIssueItemViewModel(RegistryIssue issue)
    {
        Issue = issue;
    }
}

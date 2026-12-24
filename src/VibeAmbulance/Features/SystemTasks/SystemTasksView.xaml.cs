using System.Windows.Controls;

namespace VibeAmbulance.Features.SystemTasks;

public partial class SystemTasksView : UserControl
{
    public SystemTasksView()
    {
        InitializeComponent();
        Loaded += async (_, _) =>
        {
            if (DataContext is SystemTasksViewModel vm) await vm.EnsureLoadedAsync();
        };
    }
}

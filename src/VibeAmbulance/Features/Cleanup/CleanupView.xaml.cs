using System.Globalization;
using System.Windows.Controls;
using System.Windows.Data;

namespace VibeAmbulance.Features.Cleanup;

public partial class CleanupView : UserControl
{
    public CleanupView()
    {
        InitializeComponent();
    }
}

[ValueConversion(typeof(string), typeof(bool))]
public sealed class StringEqualsConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return value is bool b && b ? parameter?.ToString() ?? string.Empty : Binding.DoNothing;
    }
}

using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using VibeAmbulance.Features.Audit.Engine;

namespace VibeAmbulance.Core;

[ValueConversion(typeof(bool), typeof(bool))]
public sealed class InverseBooleanConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return value is bool b ? !b : false;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return value is bool b ? !b : false;
    }
}

[ValueConversion(typeof(bool), typeof(Visibility))]
public sealed class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return value is bool b && b ? Visibility.Collapsed : Visibility.Visible;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return value is Visibility v ? v != Visibility.Visible : false;
    }
}

[ValueConversion(typeof(AuditStatus), typeof(string))]
public sealed class AuditStatusToTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not AuditStatus status) return "";

        return status switch
        {
            AuditStatus.Ok => T("В норме"),
            AuditStatus.Info => T("Инфо"),
            AuditStatus.Warning => T("Внимание"),
            AuditStatus.Missing => T("Отсутствует"),
            AuditStatus.Problem => T("Проблема"),
            AuditStatus.Error => T("Ошибка"),
            _ => status.ToString()
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

[ValueConversion(typeof(AuditStatus), typeof(Brush))]
public sealed class AuditStatusToForegroundBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush OkBrush = new((Color)ColorConverter.ConvertFromString("#6CCB5F"));
    private static readonly SolidColorBrush WarningBrush = new((Color)ColorConverter.ConvertFromString("#FCE100"));
    private static readonly SolidColorBrush MissingBrush = new((Color)ColorConverter.ConvertFromString("#C3A3FF"));
    private static readonly SolidColorBrush ErrorBrush = new((Color)ColorConverter.ConvertFromString("#FF8585"));
    private static readonly SolidColorBrush InfoBrush = new((Color)ColorConverter.ConvertFromString("#4CC2FF"));

    static AuditStatusToForegroundBrushConverter()
    {
        OkBrush.Freeze();
        WarningBrush.Freeze();
        MissingBrush.Freeze();
        ErrorBrush.Freeze();
        InfoBrush.Freeze();
    }

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is int count)
            return count > 0 ? WarningBrush : OkBrush;

        if (value is not AuditStatus status) return InfoBrush;

        return status switch
        {
            AuditStatus.Ok => OkBrush,
            AuditStatus.Warning => WarningBrush,
            AuditStatus.Missing => MissingBrush,
            AuditStatus.Error or AuditStatus.Problem => ErrorBrush,
            _ => InfoBrush
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

[ValueConversion(typeof(AuditStatus), typeof(Brush))]
public sealed class AuditStatusToBackgroundBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush OkSubtle = new(Color.FromArgb(38, 108, 203, 95));
    private static readonly SolidColorBrush WarningSubtle = new(Color.FromArgb(33, 252, 225, 0));
    private static readonly SolidColorBrush MissingSubtle = new(Color.FromArgb(38, 179, 136, 255));
    private static readonly SolidColorBrush ErrorSubtle = new(Color.FromArgb(38, 255, 107, 107));
    private static readonly SolidColorBrush InfoSubtle = new(Color.FromArgb(36, 76, 194, 255));

    static AuditStatusToBackgroundBrushConverter()
    {
        OkSubtle.Freeze();
        WarningSubtle.Freeze();
        MissingSubtle.Freeze();
        ErrorSubtle.Freeze();
        InfoSubtle.Freeze();
    }

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not AuditStatus status) return InfoSubtle;

        return status switch
        {
            AuditStatus.Ok => OkSubtle,
            AuditStatus.Warning => WarningSubtle,
            AuditStatus.Missing => MissingSubtle,
            AuditStatus.Error or AuditStatus.Problem => ErrorSubtle,
            _ => InfoSubtle
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

[ValueConversion(typeof(object), typeof(Visibility))]
public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is string s)
            return !string.IsNullOrWhiteSpace(s) ? Visibility.Visible : Visibility.Collapsed;
        return value != null ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

[ValueConversion(typeof(object), typeof(Visibility))]
public sealed class InverseNullToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is string s)
            return string.IsNullOrWhiteSpace(s) ? Visibility.Visible : Visibility.Collapsed;
        return value == null ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

[ValueConversion(typeof(object), typeof(bool))]
public sealed class NotNullToBoolConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is bool b) return b;
        if (value is string s) return !string.IsNullOrWhiteSpace(s);
        return value != null;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

[ValueConversion(typeof(bool), typeof(Brush))]
public sealed class BoolToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush DefaultTrueBrush = CreateFrozen("#6CCB5F");
    private static readonly SolidColorBrush DefaultFalseBrush = CreateFrozen("#FF8585");

    private static SolidColorBrush CreateFrozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }

    public Brush TrueBrush { get; set; } = DefaultTrueBrush;
    public Brush FalseBrush { get; set; } = DefaultFalseBrush;

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is bool b)
            return b ? TrueBrush : FalseBrush;
        if (value is int count)
            return count == 0 ? TrueBrush : FalseBrush;
        return FalseBrush;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}


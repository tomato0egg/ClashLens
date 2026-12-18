using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Runtime.InteropServices;
using ClashLens.Desktop.Core;

namespace ClashLens.Desktop;

internal static class ThemeResources
{
    public static void Apply(Window window, AppearanceTheme theme)
    {
        var resources = Application.Current.Resources;
        void Set(object key, string color)
        {
            var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(color));
            brush.Freeze();
            resources[key] = brush;
        }
        Set("WindowBrush", theme.Window);
        Set("PanelBrush", theme.Panel);
        Set("PanelRaisedBrush", theme.Raised);
        Set("BorderBrush", theme.Border);
        Set("TextBrush", theme.Text);
        Set("MutedBrush", theme.Muted);
        Set("AccentBrush", theme.Accent);
        Set("AccentSoftBrush", theme.Selection);
        Set("AccentOnBrush", theme.AccentOn);
        Set("HoverBrush", theme.Hover);
        Set("ScrollBrush", theme.Scroll);
        Set("SuccessBrush", theme.Success);
        Set("ErrorBrush", theme.Error);
        Set("ErrorSoftBrush", theme.ErrorSoft);
        Set("WarningBrush", theme.Muted);
        Set("WarningSoftBrush", theme.WarningSoft);
        Set(SystemColors.HighlightBrushKey, theme.Selection);
        Set(SystemColors.HighlightTextBrushKey, theme.Text);
        Set(SystemColors.InactiveSelectionHighlightBrushKey, theme.Selection);
        Set(SystemColors.InactiveSelectionHighlightTextBrushKey, theme.Text);
        ApplyTitleBar(window, theme);
    }

    public static void ApplyTitleBar(Window window, AppearanceTheme theme)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763) || SystemParameters.HighContrast) return;
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return;
        var value = theme.Dark ? 1 : 0;
        // Older Windows 10 builds used attribute 19; the current attribute is 20.
        if (DwmSetWindowAttribute(hwnd, 20, ref value, sizeof(int)) != 0)
            _ = DwmSetWindowAttribute(hwnd, 19, ref value, sizeof(int));
        if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
        {
            var caption = ColorRef(theme.Raised);
            var text = ColorRef(theme.Text);
            _ = DwmSetWindowAttribute(hwnd, 35, ref caption, sizeof(int)); // DWMWA_CAPTION_COLOR
            _ = DwmSetWindowAttribute(hwnd, 36, ref text, sizeof(int)); // DWMWA_TEXT_COLOR
        }
    }

    private static int ColorRef(string cssColor)
    {
        var color = (Color)ColorConverter.ConvertFromString(cssColor);
        return color.R | (color.G << 8) | (color.B << 16);
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int valueSize);
}

using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace ClashLens.Desktop;

internal static class ApplicationIcons
{
    private static readonly Dictionary<string, ImageSource?> Cache = new(StringComparer.OrdinalIgnoreCase);

    public static ImageSource? Get(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal)) return null;
        if (Cache.TryGetValue(path, out var cached)) return cached;
        ImageSource? source = null;
        try
        {
            if (SHGetFileInfo(path, 0, out var info, (uint)Marshal.SizeOf<ShellFileInfo>(), 0x100 | 0x1) != IntPtr.Zero && info.Icon != IntPtr.Zero)
            {
                try
                {
                    source = Imaging.CreateBitmapSourceFromHIcon(info.Icon, Int32Rect.Empty, BitmapSizeOptions.FromWidthAndHeight(24, 24));
                    source.Freeze();
                }
                finally { DestroyIcon(info.Icon); }
            }
        }
        catch (Exception error) when (error is ArgumentException or IOException or System.ComponentModel.Win32Exception) { }
        if (Cache.Count > 1024) Cache.Clear();
        Cache[path] = source;
        return source;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShellFileInfo
    {
        public IntPtr Icon;
        public int IconIndex;
        public uint Attributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string DisplayName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)] public string TypeName;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfo(string path, uint attributes, out ShellFileInfo info, uint size, uint flags);
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr icon);
}

public sealed class ApplicationIconConverter : System.Windows.Data.IValueConverter
{
    private static readonly ImageSource Fallback = CreateFallback();

    private static ImageSource CreateFallback()
    {
        var geometry = Geometry.Parse("M 1 2 H 15 V 14 H 1 Z M 2 5 H 14");
        var ink = new SolidColorBrush(Color.FromRgb(120, 144, 170));
        var drawing = new GeometryDrawing(null, new Pen(ink, 1.4), geometry);
        var result = new DrawingImage(drawing);
        result.Freeze();
        return result;
    }

    public object? Convert(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture) =>
        value is string path && ApplicationIcons.Get(path) is { } icon ? icon : Fallback;

    public object ConvertBack(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture) =>
        System.Windows.Data.Binding.DoNothing;
}

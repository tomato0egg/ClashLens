using System.Diagnostics;
using System.IO;

namespace ClashLens.Desktop;

internal static class ApplicationNames
{
    private static readonly Dictionary<string, string> Cache = new(StringComparer.OrdinalIgnoreCase);

    public static string Get(string path, string fallback)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal)) return fallback;
        if (Cache.TryGetValue(path, out var cached)) return cached.Length > 0 ? cached : fallback;
        var name = "";
        try
        {
            var info = FileVersionInfo.GetVersionInfo(path);
            var product = string.IsNullOrWhiteSpace(info.ProductName) ? info.FileDescription : info.ProductName;
            if (product is not null && product.Trim().Length is > 0 and <= 100 && !product.Any(char.IsControl)) name = product.Trim();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or System.ComponentModel.Win32Exception) { }
        if (Cache.Count > 1024) Cache.Clear();
        Cache[path] = name;
        return name.Length > 0 ? name : fallback;
    }
}

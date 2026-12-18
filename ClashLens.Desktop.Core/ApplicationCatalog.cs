using System.Text.Json;

namespace ClashLens.Desktop.Core;

// A descriptive label only. Neither socket ownership nor policy evaluation uses this catalog.
public sealed record KnownApplication(string Id, string Name, string Category,
    string[] Executables, string[] Aliases, string? RequiredFolder = null)
{
    public bool MatchesQuery(string query) =>
        Name.Contains(query, StringComparison.OrdinalIgnoreCase)
        || Category.Contains(query, StringComparison.OrdinalIgnoreCase)
        || Aliases.Any(alias => alias.Contains(query, StringComparison.OrdinalIgnoreCase));
}

public static class ApplicationCatalog
{
    private sealed record CatalogFile(int SchemaVersion, KnownApplication[] Apps);
    private static readonly IReadOnlyList<KnownApplication> Entries = Load();
    private static readonly Dictionary<string, KnownApplication[]> ByExecutable = Entries
        .SelectMany(static entry => entry.Executables.Select(executable => (Executable: executable, Entry: entry)))
        .GroupBy(static pair => pair.Executable, StringComparer.OrdinalIgnoreCase)
        .ToDictionary(static group => group.Key, static group => group.Select(item => item.Entry).ToArray(), StringComparer.OrdinalIgnoreCase);

    public static int Count => Entries.Count;

    public static KnownApplication? Resolve(string? observedName, string? processPath)
    {
        var path = (processPath ?? "").Trim().Trim('"').Replace('\\', '/');
        var slash = path.LastIndexOf('/');
        var pathName = slash >= 0 ? path[(slash + 1)..] : path;
        var label = (observedName ?? "").Trim();
        var executable = pathName.Length > 0 ? pathName : label;
        if (executable.Length == 0 || !ByExecutable.TryGetValue(executable, out var candidates))
            return null;

        // A folder rule is more specific than an executable-only fallback.
        // Require an entire parent directory segment; do not use substrings.
        if (slash > 0)
        {
            var parents = path[..slash].Split('/', StringSplitOptions.RemoveEmptyEntries);
            var qualified = candidates.Where(entry => entry.RequiredFolder is { } folder
                && parents.Contains(folder, StringComparer.OrdinalIgnoreCase)).ToArray();
            if (qualified.Length > 0) return qualified.Length == 1 ? qualified[0] : null;
        }

        var generic = candidates.Where(static entry => entry.RequiredFolder is null).ToArray();
        return generic.Length == 1 ? generic[0] : null;
    }

    private static IReadOnlyList<KnownApplication> Load()
    {
        using var source = typeof(ApplicationCatalog).Assembly.GetManifestResourceStream("ClashLens.ApplicationCatalog.json");
        if (source is null) return [];
        try
        {
            var file = JsonSerializer.Deserialize<CatalogFile>(source, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (file?.SchemaVersion != 1 || file.Apps is null) return [];
            return Array.AsReadOnly(file.Apps.Where(static entry =>
                entry is not null && !string.IsNullOrWhiteSpace(entry.Id) && !string.IsNullOrWhiteSpace(entry.Name)
                && !string.IsNullOrWhiteSpace(entry.Category) && entry.ExecMatchesAreValid()
                && entry.Aliases is not null && entry.Aliases.All(static alias => !string.IsNullOrWhiteSpace(alias))
                && (entry.RequiredFolder is null || (entry.RequiredFolder.Length > 0 && entry.RequiredFolder.IndexOfAny(['/', '\\']) == -1)))
                .DistinctBy(static entry => entry.Id, StringComparer.OrdinalIgnoreCase).ToArray());
        }
        catch (JsonException) { return []; }
        catch (IOException) { return []; }
    }

    private static bool ExecMatchesAreValid(this KnownApplication entry) =>
        entry.Executables is { Length: > 0 } && entry.Executables.All(static name => !string.IsNullOrWhiteSpace(name)
            && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && name.IndexOfAny(['/', '\\', '*', '?']) == -1)
        && entry.Executables.Distinct(StringComparer.OrdinalIgnoreCase).Count() == entry.Executables.Length;
}

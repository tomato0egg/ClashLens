using System.Collections.ObjectModel;

namespace ClashLens.Desktop.Core;

public static class StableCollection
{
    // Keep existing objects and positions. Only absent IDs are removed and
    // new IDs appended, so live byte counters never reset selection or scroll.
    public static void Reconcile<T>(ObservableCollection<T> current, IEnumerable<T> desired, Func<T, string> key, Action<T, T> update)
    {
        var incoming = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in desired) incoming.TryAdd(key(item), item);
        for (var index = current.Count - 1; index >= 0; index--)
        {
            var id = key(current[index]);
            if (!incoming.Remove(id, out var value)) current.RemoveAt(index);
            else if (!ReferenceEquals(current[index], value)) update(current[index], value);
        }
        foreach (var value in incoming.Values) current.Add(value);
    }
}

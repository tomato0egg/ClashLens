using System.Reflection;
using System.Xml.Linq;
using ClashLens.Desktop.Core;

internal static class WpfBindingContractChecks
{
    public static void ValidateConnectionCellBindings()
    {
        using var source = Assembly.GetExecutingAssembly().GetManifestResourceStream("MainWindow.xaml")
            ?? throw new InvalidOperationException("Actual window markup was not included in the checks.");
        var document = XDocument.Load(source);
        XNamespace wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
        foreach (var run in document.Descendants(wpf + "Run"))
        {
            var expression = run.Attribute("Text")?.Value;
            if (expression is null || !expression.StartsWith("{Binding ", StringComparison.Ordinal)) continue;
            var clauses = expression[9..^1].Split(',', StringSplitOptions.TrimEntries);
            var path = clauses[0].Replace("Path=", "", StringComparison.Ordinal);
            var property = typeof(ConnectionRow).GetProperty(path)
                ?? throw new InvalidOperationException($"Unknown connection property {path}.");
            // WPF Run.Text registers FrameworkPropertyMetadataOptions.
            // BindsTwoWayByDefault. Its read-only source therefore requires an
            // explicit read-only binding mode, unlike TextBlock.Text.
            var mode = clauses.FirstOrDefault(static clause => clause.StartsWith("Mode=", StringComparison.Ordinal))?[5..] ?? "TwoWay";
            if (property.SetMethod is null && mode is not ("OneWay" or "OneTime"))
                throw new InvalidOperationException($"Run.Text attempts {mode} binding to read-only ConnectionRow.{path}; realizing the connection cell throws in WPF.");
        }
    }
}

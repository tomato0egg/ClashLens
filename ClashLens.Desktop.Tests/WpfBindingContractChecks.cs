using System.Reflection;
using System.Xml.Linq;
using ClashLens.Desktop.Core;

internal static class WpfBindingContractChecks
{
    public static void ValidateFLayout()
    {
        using var source = Assembly.GetExecutingAssembly().GetManifestResourceStream("MainWindow.xaml")
            ?? throw new InvalidOperationException("Missing window markup.");
        var document = XDocument.Load(source);
        XNamespace wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        var table = document.Descendants(wpf + "DataGrid").Single(node => (string?)node.Attribute(x + "Name") == "ConnectionsGrid");
        var columns = table.Element(wpf + "DataGrid.Columns")!.Elements().Select(column => (string?)column.Attribute("Header"));
        if (!columns.SequenceEqual(new[] { "应用程序", "目标地址", "连接方式", "代理节点", "下载", "上传" }))
            throw new InvalidOperationException("The connection table no longer matches the six-column F layout.");
        var details = document.Descendants(wpf + "Border").Single(node => (string?)node.Attribute(x + "Name") == "DetailsPane");
        if ((string?)details.Attribute("Grid.Row") != "5" ||
            !new[] { "访问目标", "代理路径", "流量" }.All(label => details.Descendants(wpf + "TextBlock").Any(node => (string?)node.Attribute("Text") == label)))
            throw new InvalidOperationException("The three-group details dock must remain below the table.");
        if (!document.Descendants(wpf + "Popup").Any(node => (string?)node.Attribute(x + "Name") == "MorePopup"
                && node.Descendants(wpf + "ComboBox").Any(control => (string?)control.Attribute(x + "Name") == "RouteFilter")))
            throw new InvalidOperationException("Advanced filters should not occupy a permanent toolbar row.");
    }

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

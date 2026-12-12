using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using ClashLens.Desktop.Core;

namespace ClashLens.Desktop;

public sealed class DiagnosticsDialog : Window
{
    private readonly TextBox _report;

    public DiagnosticsDialog(ViewSnapshot snapshot)
    {
        Title = "采集与数据源诊断";
        Width = 820;
        Height = 660;
        MinWidth = 600;
        MinHeight = 420;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = (Brush)FindResource("WindowBrush");
        Foreground = (Brush)FindResource("TextBrush");
        FontFamily = new FontFamily("Segoe UI, Microsoft YaHei UI");
        var layout = new DockPanel { Margin = new Thickness(24) };
        var heading = new StackPanel { Margin = new Thickness(0, 0, 0, 18) };
        heading.Children.Add(new TextBlock { Text = "采集状态", FontSize = 22, FontWeight = FontWeights.SemiBold });
        heading.Children.Add(new TextBlock { Text = "区分进程识别、流量采集和代理节点数据源。这里显示当前真实状态。", FontSize = 13, Margin = new Thickness(0, 8, 0, 0), TextWrapping = TextWrapping.Wrap });
        DockPanel.SetDock(heading, Dock.Top);
        layout.Children.Add(heading);
        var actions = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
        var copy = new Button { Content = "复制诊断", Style = (Style)FindResource("ActionButton"), Margin = new Thickness(0, 0, 8, 0) };
        copy.Click += (_, _) => { try { Clipboard.SetText(_report!.Text); } catch (System.Runtime.InteropServices.COMException) { } };
        var close = new Button { Content = "关闭", Style = (Style)FindResource("PrimaryButton") };
        close.Click += (_, _) => Close();
        actions.Children.Add(copy);
        actions.Children.Add(close);
        DockPanel.SetDock(actions, Dock.Bottom);
        layout.Children.Add(actions);
        _report = new TextBox
        {
            IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Cascadia Mono, Consolas, Microsoft YaHei UI"),
            FontSize = 13,
            Padding = new Thickness(16),
            Background = (Brush)FindResource("PanelBrush"),
            Foreground = (Brush)FindResource("TextBrush"),
            BorderBrush = (Brush)FindResource("BorderBrush")
        };
        layout.Children.Add(_report);
        Content = layout;
        Update(snapshot);
    }

    public void Update(ViewSnapshot snapshot)
    {
        var rows = snapshot.Rows.Where(static row => row.Active).ToList();
        var identified = rows.Count(static row => row.HasApplicationIdentity);
        var primary = rows.Count(ConnectionPresentation.IsPrimary);
        var lines = new List<string>
        {
            $"ClashLens {typeof(App).Assembly.GetName().Version} · {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}",
            $"当前连接 {rows.Count} 条 · 已关联应用 {identified} 条 · 未关联 {rows.Count - identified} 条",
            $"主列表访问 / 对端 {primary} 条 · 可展开本机 / 底层连接 {rows.Count - primary} 条",
            "",
            $"Windows 进程连接表  [{snapshot.Native.State}]",
            snapshot.Native.Message,
            $"端点 {snapshot.Native.Count} 条 · 进程信息受限 {snapshot.Native.Limited} 个",
            "",
            $"WinDivert 流量采集  [{snapshot.Capture.State}]",
            snapshot.Capture.Message,
            $"实际采集 {snapshot.Capture.Packets:N0} 个包 · 观察接口：{string.Join("、", snapshot.Capture.Interfaces)}"
        };
        lines.AddRange(snapshot.Capture.Diagnostics);
        lines.Add("");
        lines.Add($"自动发现  [{snapshot.Discovery.State}]");
        lines.Add(snapshot.Discovery.Message);
        lines.Add("");
        if (snapshot.Controllers.Count == 0) lines.Add("尚未发现提供节点信息的本机 Clash / Mihomo 控制器。");
        foreach (var source in snapshot.Controllers)
        {
            lines.Add($"{source.Endpoint}  [{source.State}]  {source.Version}");
            lines.Add($"  {source.Source} · {source.Message} · {source.Connections} 条连接");
        }
        lines.Add("");
        lines.Add("已识别应用不等于已取得代理节点。没有代理 API 证据时，程序显示连接和接口，不把它猜成直连。");
        var text = string.Join(Environment.NewLine, lines);
        if (_report.Text != text) _report.Text = text;
    }
}

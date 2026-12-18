using System.Collections.ObjectModel;
using System.IO;
using System.ComponentModel;
using System.Globalization;
using System.Net.Http;
using System.Windows;
using System.Windows.Controls;
using ClashLens.Desktop.Core;

namespace ClashLens.Desktop;

public partial class NetworkTestDialog : Window
{
    private readonly UserPreferences _preferences;
    private readonly Func<CancellationToken, Task<ViewSnapshot>>? _snapshot;
    private readonly bool _demo;
    private readonly ObservableCollection<ProbeRow> _rows;
    private CancellationTokenSource? _running;
    private bool _closed;

    internal NetworkTestDialog(UserPreferences preferences, Func<CancellationToken, Task<ViewSnapshot>>? snapshot, bool demo)
    {
        _preferences = preferences;
        _snapshot = snapshot;
        _demo = demo;
        _rows = new ObservableCollection<ProbeRow>(new[] { NetworkTest.ReferenceTarget }.Concat(NetworkTest.Presets).Concat(
            (preferences.CustomNetworkTargets ?? []).Where(static item => item is not null && NetworkTest.TryTarget(item.Url, out _))
                .Select(static item => new NetworkTestTarget(item.Name, item.Url)))
            .Select(target => new ProbeRow(target)));
        InitializeComponent();
        var theme = AppearanceTheme.Resolve(preferences.ThemeId);
        SourceInitialized += (_, _) => ThemeResources.ApplyTitleBar(this, theme);
        if (demo) LoadDemo();
        ResultsGrid.ItemsSource = _rows;
        ResultsGrid.SelectedIndex = demo ? 2 : 0;
        RefreshSummary();
        SetRunning(false);
    }

    private void LoadDemo()
    {
        for (var i = 0; i < 7; i++)
        {
            var ip = i switch { 0 or 1 => new NetworkEgress("192.0.2.12", "CN"), 3 => null, _ => new NetworkEgress("203.0.113.47", "JP") };
            var route = i == 0 ? null : i == 1 ? new NetworkRouteEvidence("direct", "示例规则", "", "")
                : new NetworkRouteEvidence("proxy", "示例规则", "", "日本 · 示例节点");
            _rows[i].Complete(new(200, TimeSpan.FromMilliseconds(32 + i * 19), "演示响应", ip), route);
        }
        TestStatus.Text = "演示数据，仅用于预览布局，不会发出真实请求。";
    }

    private void ModePicker_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ModeHint is null || ProxyAddress is null || ModePicker is null) return;
        ProxyAddress.Visibility = ModePicker.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
        ProxyAddress.IsEnabled = ModePicker.SelectedIndex == 1 && _running is null;
        foreach (var row in _rows) row.Reset("待检测");
        RefreshSummary();
        RefreshDetails();
        ModeHint.Text = ModePicker.SelectedIndex switch
        {
            1 => "只接受本机 HTTP / Mixed 地址，例如 127.0.0.1:7897。代理端口不是控制器端口。",
            2 => "不使用显式 HTTP 代理；TUN、VPN 或系统路由仍可能接管。这不等于确认直连。",
            _ => "使用系统代理设置；测试请求直接发往列表中的站点。"
        };
    }

    private void ProxyAddress_Changed(object sender, TextChangedEventArgs e)
    {
        if (ModePicker?.SelectedIndex != 1 || _running is not null) return;
        foreach (var row in _rows) row.Reset("待检测");
        RefreshSummary();
        RefreshDetails();
        if (TestStatus is not null) TestStatus.Text = "代理地址已更改，请重新检测。";
    }

    private void ToggleCustom_Click(object sender, RoutedEventArgs e)
    {
        CustomPane.Visibility = CustomPane.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
        if (CustomPane.Visibility == Visibility.Visible) CustomName.Focus();
    }

    private void SaveCustom_Click(object sender, RoutedEventArgs e)
    {
        if (_running is not null) return;
        var name = CustomName.Text.Trim();
        if (name.Length is 0 or > 36 || name.Any(char.IsControl) || !NetworkTest.TryTarget(CustomUrl.Text, out var uri))
        {
            TestStatus.Text = "请输入名称和有效网址，只接受标准 HTTP/HTTPS 端口，不接受账号、查询参数或片段。";
            return;
        }
        var target = new NetworkTestTarget(name, uri!.AbsoluteUri);
        var previous = _preferences.CustomNetworkTargets ?? [];
        var index = previous.FindIndex(item => item is not null && string.Equals(item.Url, target.Url, StringComparison.Ordinal));
        if (index < 0 && previous.Count >= 100)
        {
            TestStatus.Text = "自定义网址最多 100 条。";
            return;
        }
        var next = new List<NetworkTestTarget>(previous);
        if (index < 0) next.Add(target);
        else next[index] = target;
        try
        {
            _preferences.CustomNetworkTargets = next;
            PreferencesStore.Save(_preferences);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            _preferences.CustomNetworkTargets = previous;
            TestStatus.Text = "未能保存网址：" + error.Message;
            return;
        }
        var existing = _rows.FirstOrDefault(row => row.Target.Group == "自定义" && row.Target.Url == target.Url);
        var added = new ProbeRow(target);
        if (existing is null) _rows.Add(added);
        else _rows[_rows.IndexOf(existing)] = added;
        ResultsGrid.SelectedItem = added;
        ResultsGrid.ScrollIntoView(added);
        CustomPane.Visibility = Visibility.Collapsed;
        RefreshSummary();
        TestStatus.Text = _demo ? "演示数据 · 自定义网站已保存；不会发请求。" : "自定义网站已保存，可单独测试或随列表一起检测。";
    }

    private void SetRunning(bool running)
    {
        StartButton.IsEnabled = !_demo && !running;
        SingleButton.IsEnabled = !_demo && !running && ResultsGrid.SelectedItem is ProbeRow;
        CancelButton.IsEnabled = running;
        CustomToggle.IsEnabled = !running;
        CustomPane.IsEnabled = !running;
        ModePicker.IsEnabled = !running;
        ProxyAddress.IsEnabled = !running && ModePicker.SelectedIndex == 1;
    }

    private async void Start_Click(object sender, RoutedEventArgs e) => await RunAsync(_rows.ToArray());
    private async void Single_Click(object sender, RoutedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is ProbeRow row) await RunAsync([row]);
    }

    private async Task RunAsync(ProbeRow[] rows)
    {
        if (_demo || _running is not null) return;
        var mode = ModePicker.SelectedIndex switch { 1 => NetworkTestMode.LocalHttpProxy, 2 => NetworkTestMode.NoHttpProxy, _ => NetworkTestMode.SystemProxy };
        Uri? proxy = null;
        if (mode == NetworkTestMode.LocalHttpProxy && !NetworkTest.TryLocalProxy(ProxyAddress.Text, out proxy))
        {
            TestStatus.Text = "请输入回环地址和 HTTP/Mixed 端口，例如 127.0.0.1:7897。";
            ProxyAddress.Focus();
            return;
        }
        using var run = new CancellationTokenSource();
        _running = run;
        SetRunning(true);
        foreach (var row in rows) row.Reset("排队中");
        RefreshSummary();
        TestStatus.Text = $"正在检测 · 0/{rows.Length}";
        var completed = 0;
        try
        {
            using var slots = new SemaphoreSlim(5);
            // Requests to the same host are serialized so route evidence is not attributed to a sibling probe.
            await Task.WhenAll(rows.GroupBy(row => row.Uri.IdnHost, StringComparer.OrdinalIgnoreCase).Select(async group =>
            {
                foreach (var row in group)
                {
                    await slots.WaitAsync(run.Token);
                    try
                    {
                        row.Reset("检测中");
                        await ProbeRowAsync(row, mode, proxy, run.Token);
                        if (_closed) return;
                        TestStatus.Text = $"正在检测 · {++completed}/{rows.Length}";
                        RefreshSummary();
                        RefreshDetails();
                    }
                    finally { slots.Release(); }
                }
            }));
            if (!_closed) TestStatus.Text = $"本次完成 {completed} 项 · 其中 {rows.Count(row => row.Result?.Egress is not null)} 项回报出口 IP";
        }
        catch (OperationCanceledException) when (run.IsCancellationRequested)
        {
            if (!_closed)
            {
                foreach (var row in rows.Where(row => row.Pending)) row.Reset("已取消");
                TestStatus.Text = $"已取消 · 已完成 {completed}/{rows.Length} 项";
                RefreshSummary();
                RefreshDetails();
            }
        }
        finally
        {
            _running = null;
            if (!_closed) SetRunning(false);
        }
    }

    private async Task ProbeRowAsync(ProbeRow row, NetworkTestMode mode, Uri? proxy, CancellationToken token)
    {
        try
        {
            var baseline = await TrySnapshotAsync(token);
            var start = DateTimeOffset.UtcNow;
            using var observe = CancellationTokenSource.CreateLinkedTokenSource(token);
            var probe = NetworkTest.ProbeAsync(row.Uri, mode, proxy, token,
                baseline is null ? null : TimeSpan.FromMilliseconds(950), readTrace: row.Target.ReportsEgress);
            var evidence = baseline is null
                ? Task.FromResult<NetworkRouteEvidence?>(null)
                : ObserveRouteAsync(row.Uri, start, baseline.Rows.Select(entry => entry.Id).ToHashSet(StringComparer.Ordinal), observe.Token);
            try
            {
                var result = await probe;
                observe.CancelAfter(TimeSpan.FromMilliseconds(800));
                var route = await evidence;
                token.ThrowIfCancellationRequested();
                if (!_closed) row.Complete(result, route);
            }
            finally
            {
                observe.Cancel();
                await evidence;
            }
        }
        catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException or ArgumentException)
        {
            if (!_closed) row.Complete(new(null, TimeSpan.Zero, "本次请求未完成，请检查网络或代理地址。"), null);
        }
    }

    private void ResultsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SingleButton is not null) SingleButton.IsEnabled = !_demo && _running is null && ResultsGrid.SelectedItem is ProbeRow;
        RefreshDetails();
    }

    private void MaskIp_Changed(object sender, RoutedEventArgs e) => RefreshSummary();

    private void RefreshSummary()
    {
        if (SummaryList is null || MaskIp is null) return;
        var masked = MaskIp.IsChecked == true;
        foreach (var row in _rows) row.SetMask(masked);
        var reference = _rows[0];
        ReferenceIp.Text = reference.Ip;
        ReferenceRegion.Text = reference.Result?.Egress is not null ? reference.Location : "当前所选网络方式";
        var groups = _rows.Where(row => row.Result?.Egress is not null)
            .GroupBy(row => row.Result!.Egress!.Address, StringComparer.Ordinal)
            .OrderByDescending(group => group.Count()).ThenBy(group => group.Key, StringComparer.Ordinal)
            .Select((group, index) =>
            {
                var regions = group.Select(row => row.Location).Where(region => region != "未知").Distinct().ToArray();
                var location = regions.Length == 1 ? $"  ·  {regions[0]}" : regions.Length > 1 ? "  ·  地区不一致" : "";
                return $"{(masked ? $"出口 {index + 1}" : group.Key)}{location}  ·  {group.Count()} 项";
            }).ToArray();
        SummaryTitle.Text = groups.Length == 0 ? "分流出口 IP 汇总" : $"分流出口 IP 汇总 · {groups.Length} 个";
        SummaryList.ItemsSource = groups.Length == 0 ? new[] { "等待站点回报出口 IP" } : groups;
    }

    private void RefreshDetails()
    {
        if (RowDetails is null) return;
        if (ResultsGrid.SelectedItem is not ProbeRow row)
        {
            RowDetails.Text = "选择一行查看测试网址和命中的 Clash 规则。";
            return;
        }
        RowDetails.Text = string.Join("   ·   ", new[]
        {
            row.Uri.AbsoluteUri,
            row.Result?.Description,
            row.Result is null ? null : row.Target.ReportsEgress
                ? row.Result.Egress is null ? "本次没有取得出口 IP" : "出口 IP 由该站点的诊断端点回报"
                : "此网址仅测连通性，不回报出口 IP",
            row.Route is null || string.IsNullOrWhiteSpace(row.Route.Rule) ? null : "规则：" + row.Route.Rule,
            row.Route is null || string.IsNullOrWhiteSpace(row.Route.Route) ? null : "路径：" + row.Route.Route
        }.OfType<string>());
    }

    public sealed class ProbeRow(NetworkTestTarget target) : INotifyPropertyChanged
    {
        private string _state = "待检测";
        private bool _mask;
        public event PropertyChangedEventHandler? PropertyChanged;
        public NetworkTestTarget Target { get; } = target;
        public Uri Uri { get; } = new(target.Url);
        public string Name => Target.Name + "  ·  " + Target.Group;
        public NetworkTestResult? Result { get; private set; }
        public NetworkRouteEvidence? Route { get; private set; }
        public bool Pending => _state is "排队中" or "检测中";
        public string Ip => Result is null ? "—" : Result.Egress is null ? "未知" : _mask ? "已隐藏" : Result.Egress.Address;
        public string Location => Result is null ? "—" : CountryName(Result.Egress?.CountryCode);
        public string Http => Result is null ? _state : Result.StatusCode is int status
            ? $"{status}  ·  {Result.Elapsed.TotalMilliseconds:0} ms" : "未收到响应";
        public string Path => Result is null ? "—" : Route?.Kind switch
        {
            "proxy" => string.IsNullOrWhiteSpace(Route.Route) ? "代理" : Route.Route,
            "direct" => "直连",
            "reject" => "拒绝",
            _ => "未确认"
        };
        private static string CountryName(string? code)
        {
            if (string.IsNullOrEmpty(code)) return "未知";
            try { return new RegionInfo(code).DisplayName; }
            catch (ArgumentException) { return code; }
        }
        private void Notify() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
        public void SetMask(bool value) { if (_mask != value) { _mask = value; Notify(); } }
        public void Reset(string state) { Result = null; Route = null; _state = state; Notify(); }
        public void Complete(NetworkTestResult result, NetworkRouteEvidence? route)
        { Result = result; Route = route; _state = "完成"; Notify(); }
    }

    private async Task<ViewSnapshot?> TrySnapshotAsync(CancellationToken token)
    {
        if (_snapshot is null) return null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromMilliseconds(1100));
        try { return await _snapshot(deadline.Token); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return null; }
        catch (Exception error) when (error is HttpRequestException or IOException or System.Text.Json.JsonException) { return null; }
    }

    private async Task<NetworkRouteEvidence?> ObserveRouteAsync(Uri uri, DateTimeOffset start, ISet<string> baselineIds, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var snapshot = await TrySnapshotAsync(token);
                if (snapshot is not null && NetworkTest.FindRoute(snapshot, uri, Environment.ProcessId, start, baselineIds) is { } evidence)
                    return evidence;
                await Task.Delay(500, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        return null;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => _running?.Cancel();

    protected override void OnClosed(EventArgs e)
    {
        _closed = true;
        _running?.Cancel();
        base.OnClosed(e);
    }
}

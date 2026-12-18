using System.Collections.ObjectModel;
using System.IO;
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
    private readonly ObservableCollection<NetworkTestTarget> _targets;
    private CancellationTokenSource? _running;
    private bool _closed;

    internal NetworkTestDialog(UserPreferences preferences, Func<CancellationToken, Task<ViewSnapshot>>? snapshot, bool demo)
    {
        _preferences = preferences;
        _snapshot = snapshot;
        _demo = demo;
        _targets = new ObservableCollection<NetworkTestTarget>(NetworkTest.Presets.Concat(
            (preferences.CustomNetworkTargets ?? []).Where(static item => item is not null && NetworkTest.TryTarget(item.Url, out _))));
        InitializeComponent();
        var theme = AppearanceTheme.Resolve(preferences.ThemeId);
        SourceInitialized += (_, _) => ThemeResources.ApplyTitleBar(this, theme);
        TargetPicker.ItemsSource = _targets;
        TargetPicker.SelectedIndex = 0;
        if (demo)
        {
            StartButton.IsEnabled = false;
            TestStatus.Text = "演示模式不发出真实网络请求。正常启动后可测试。";
        }
    }

    private void TargetPicker_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (TargetAddress is not null)
            TargetAddress.Text = (TargetPicker.SelectedItem as NetworkTestTarget)?.Url ?? "";
    }

    private void ModePicker_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ModeHint is null || ProxyAddress is null || ModePicker is null) return;
        ProxyAddress.IsEnabled = ModePicker.SelectedIndex == 1 && _running is null;
        ModeHint.Text = ModePicker.SelectedIndex switch
        {
            1 => "只接受本机 HTTP / Mixed 地址，例如 127.0.0.1:7897。代理端口不是控制器端口。",
            2 => "不使用显式 HTTP 代理；TUN、VPN 或系统路由仍可能接管。这不等于确认直连。",
            _ => "使用本机系统代理设置；系统可能对部分站点绕过代理。"
        };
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
        var existing = _targets.FirstOrDefault(item => item.Group == "自定义" && string.Equals(item.Url, target.Url, StringComparison.Ordinal));
        if (existing is null) _targets.Add(target);
        else _targets[_targets.IndexOf(existing)] = target;
        TargetPicker.SelectedItem = target;
        CustomPane.Visibility = Visibility.Collapsed;
        TestStatus.Text = _demo ? "网址已保存；演示模式不发出实际请求。" : "自定义网址已保存，可以开始测试。";
    }

    private void SetRunning(bool running)
    {
        StartButton.IsEnabled = !_demo && !running;
        CancelButton.IsEnabled = running;
        ModePicker.IsEnabled = !running;
        TargetPicker.IsEnabled = !running;
        ProxyAddress.IsEnabled = !running && ModePicker.SelectedIndex == 1;
    }

    private async void Start_Click(object sender, RoutedEventArgs e)
    {
        if (_demo || _running is not null) return;
        if (TargetPicker.SelectedItem is not NetworkTestTarget selected || !NetworkTest.TryTarget(selected.Url, out var uri))
        {
            TestStatus.Text = "请选择一个有效测试网址。";
            return;
        }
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
        HttpResult.Text = RouteResult.Text = "测试中";
        HttpDetail.Text = RouteDetail.Text = "";
        TestStatus.Text = $"正在从本机访问 {uri!.Host}…";
        try
        {
            var baseline = await TrySnapshotAsync(run.Token);
            var start = DateTimeOffset.UtcNow;
            var probe = NetworkTest.ProbeAsync(uri, mode, proxy, run.Token, baseline is null ? null : TimeSpan.FromMilliseconds(1300));
            var baselineIds = baseline?.Rows.Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
            var evidence = baselineIds is null
                ? Task.FromResult<NetworkRouteEvidence?>(null)
                : ObserveRouteAsync(uri, start, baselineIds, run.Token);
            var output = await probe;
            if (_closed) return;
            HttpResult.Text = output.StatusCode is int status ? $"HTTP {status} · {output.Elapsed.TotalMilliseconds:0} ms" : "未收到响应";
            HttpDetail.Text = output.Description;
            var route = await evidence;
            if (_closed) return;
            if (route is null)
            {
                RouteResult.Text = "未确认路径";
                RouteDetail.Text = "没有匹配本次进程、目标和时间的 Clash/Mihomo 记录。这个结果不等于直连，也不等于未使用代理。";
            }
            else
            {
                RouteResult.Text = route.Kind switch { "proxy" => "Clash 记录为代理", "direct" => "Clash 记录为直连", _ => "Clash 记录为拒绝" };
                RouteDetail.Text = string.Join("\n", new[]
                {
                    string.IsNullOrWhiteSpace(route.Rule) ? null : "规则：" + route.Rule,
                    string.IsNullOrWhiteSpace(route.Route) ? null : "路径：" + route.Route,
                    string.IsNullOrWhiteSpace(route.Controller) ? null : "控制器：" + route.Controller
                }.OfType<string>());
            }
            TestStatus.Text = $"测试完成：{selected.Name}";
        }
        catch (OperationCanceledException) when (run.IsCancellationRequested)
        {
            if (!_closed)
            {
                TestStatus.Text = "测试已取消。";
                if (HttpResult.Text == "测试中") HttpResult.Text = "已取消";
                if (RouteResult.Text == "测试中") RouteResult.Text = "未确认路径";
            }
        }
        catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException or ArgumentException)
        {
            if (!_closed)
            {
                HttpResult.Text = "测试失败";
                HttpDetail.Text = "本次请求未完成，请检查网络或代理配置。";
                RouteResult.Text = "未确认路径";
                TestStatus.Text = "测试未完成。";
            }
        }
        finally
        {
            run.Cancel();
            _running = null;
            if (!_closed) SetRunning(false);
        }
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
        var window = System.Diagnostics.Stopwatch.StartNew();
        while (window.Elapsed < TimeSpan.FromSeconds(10))
        {
            var snapshot = await TrySnapshotAsync(token);
            if (snapshot is not null && NetworkTest.FindRoute(snapshot, uri, Environment.ProcessId, start, baselineIds) is { } evidence)
                return evidence;
            await Task.Delay(650, token);
        }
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

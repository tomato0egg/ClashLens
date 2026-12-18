using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using System.Windows.Threading;
using ClashLens.Desktop.Core;
using Microsoft.Win32;

namespace ClashLens.Desktop;

public partial class MainWindow : Window, INotifyPropertyChanged
{
    private readonly bool _demo;
    private readonly CoreProcess _core = new();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly DispatcherTimer _timer;
    private readonly UserPreferences _preferences = PreferencesStore.Load();
    private MonitorApi? _api;
    private ViewSnapshot? _snapshot;
    private AppNavigationItem? _selectedApp;
    private ConnectionRow? _selectedConnection;
    private bool _alertsOnly;
    private bool _paused;
    private bool _refreshing;
    private bool _updatingAppList;
    private bool _updatingConnections;
    private EgressDialog? _egressDialog;
    private NetworkTestDialog? _networkTestDialog;
    private DiagnosticsDialog? _diagnosticsDialog;
    private bool _detailsOpen;
    private double _detailsHeight = 214;
    private string[] _displayedRouteSteps = [];
    private sealed record RouteStep(string Prefix, string Label);
    private bool _monitoringStopped;
    private bool _resettingFilters;
    private EmptyConnectionAction _emptyAction;

    public ObservableCollection<AppNavigationItem> Applications { get; } = [];
    public ObservableCollection<ConnectionRow> FilteredConnections { get; } = [];

    public AppNavigationItem? SelectedApp
    {
        get => _selectedApp;
        set
        {
            if (ReferenceEquals(_selectedApp, value)) return;
            _selectedApp = value;
            OnPropertyChanged();
            if (_updatingAppList) return;
            UpdateHeader();
            RefreshConnections();
        }
    }

    public ConnectionRow? SelectedConnection
    {
        get => _selectedConnection;
        set
        {
            if (ReferenceEquals(_selectedConnection, value)) return;
            _selectedConnection = value;
            OnPropertyChanged();
            UpdateDetails(value);
            if (!_updatingConnections && _detailsOpen) SetDetailsVisible(value is not null);
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public MainWindow(bool demo)
    {
        _demo = demo;
        InitializeComponent();
        DataContext = this;
        var theme = AppearanceTheme.Resolve(_preferences.ThemeId);
        ThemePicker.ItemsSource = AppearanceTheme.All;
        ThemePicker.SelectedValue = theme.Id;
        ThemeResources.Apply(this, theme);
        SourceInitialized += (_, _) => ThemeResources.ApplyTitleBar(this, AppearanceTheme.Resolve(_preferences.ThemeId));
        var interval = new[] { 1, 3, 5, 10 }.Contains(_preferences.RefreshSeconds) ? _preferences.RefreshSeconds : 5;
        _timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromSeconds(interval) };
        RefreshInterval.SelectedValue = interval.ToString();
        _timer.Tick += async (_, _) => await RefreshSnapshotAsync(_lifetime.Token);
        if (_demo) DemoBadge.Visibility = Visibility.Visible;
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            ConnectionStateText.Text = "启动本地监控核心";
            var handshake = await _core.StartAsync(_demo, _lifetime.Token);
            _api = new MonitorApi(handshake);
            if (!_demo && !string.IsNullOrWhiteSpace(_preferences.Endpoint))
            {
                try
                {
                    await _api.ConnectAsync(_preferences.Endpoint, "", _lifetime.Token);
                }
                catch { /* System capture remains useful when the optional controller is unavailable. */ }
            }
            await RefreshSnapshotAsync(_lifetime.Token);
            _timer.Start();
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
        catch (Exception error)
        {
            _core.Stop();
            var path = App.SaveError(error, "monitor core startup");
            ConnectionStateText.Text = "监控核心未启动";
            StatusBannerText.Text = error.Message;
            StatusBannerDot.Fill = (Brush)FindResource("ErrorBrush");
            MessageBox.Show(this, error.Message + (path is null ? "\n错误日志写入失败。" : $"\n\n错误详情已保存到：\n{path}"), "ClashLens 启动失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async Task OpenSettingsAsync(string? initialError = null)
    {
        if (_api is null) return;
        var endpoint = _snapshot?.Controllers.FirstOrDefault(static source => source.State == "auth-required")?.Endpoint
            ?? _snapshot?.Controllers.FirstOrDefault(static source => source.State == "connected")?.Endpoint
            ?? _preferences.Endpoint;
        var dialog = new SettingsDialog(endpoint) { Owner = this };
        dialog.Connector = async (endpoint, secret) =>
        {
            await _api.ConnectAsync(endpoint, secret, _lifetime.Token);
            _preferences.Endpoint = endpoint;
            PreferencesStore.Save(_preferences);
        };
        if (initialError is not null) dialog.ShowError(initialError);
        if (dialog.ShowDialog() == true)
        {
            StatusBannerText.Text = "Clash 控制器已连接，正在读取应用连接…";
            await RefreshSnapshotAsync(_lifetime.Token);
        }
    }

    private async Task RefreshSnapshotAsync(CancellationToken cancellationToken)
    {
        if (_api is null || _refreshing || _paused) return;
        _refreshing = true;
        try
        {
            var snapshot = await _api.SnapshotAsync(cancellationToken);
            ApplySnapshot(snapshot);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception error)
        {
            ConnectionStateText.Text = "本机核心连接中断";
            ConnectionDot.Fill = (Brush)FindResource("ErrorBrush");
            StatusBannerDot.Fill = (Brush)FindResource("ErrorBrush");
            StatusBannerText.Text = error.Message;
        }
        finally { _refreshing = false; }
    }

    private void ApplySnapshot(ViewSnapshot snapshot)
    {
        _snapshot = snapshot;
        _egressDialog?.Update(snapshot.Inventory);
        _diagnosticsDialog?.Update(snapshot);
        var visibleRows = snapshot.Rows.Where(row => ShowTransportCheck.IsChecked == true || ConnectionPresentation.IsPrimary(row)).ToList();
        var activeRows = visibleRows.Where(static row => row.Active).ToList();
        foreach (var row in snapshot.Rows) row.Assessment = Assessment.For(row, PolicyFor(row.AppKey));
        var appKey = SelectedApp?.Summary.Key;
        _updatingAppList = true;
        var navigationItems = new List<AppNavigationItem>();
        var navigationRows = visibleRows.Where(row => row.Active || row.AppKey == appKey || row.LastSeen >= snapshot.Updated.AddMinutes(-2));
        foreach (var summary in AppSummary.FromRows(navigationRows))
        {
            var worst = summary.Rows.Where(static row => row.Active).Select(static row => row.Assessment.Level).OrderByDescending(LevelRank).FirstOrDefault() ?? "info";
            var attention = summary.Rows.Count(static row => row.Active && row.Assessment.Level is "error" or "review");
            navigationItems.Add(new AppNavigationItem
            {
                Summary = summary,
                HealthLevel = worst,
                HealthLabel = summary.ActiveCount == 0 ? "近期无活动" : worst == "error" ? $"{attention} 异常" : worst == "review" ? $"{attention} 策略未验证"
                    : summary.ProxyCount > 0 ? $"{summary.ProxyCount} 代理" : summary.DirectCount > 0 ? $"{summary.DirectCount} 直连"
                    : summary.Rows.Any(static row => row.HasApplicationIdentity) ? "已识别" : "应用待识别"
            });
        }
        StableCollection.Reconcile(Applications, navigationItems, static app => app.Summary.Key, static (target, source) => target.UpdateFrom(source));
        if (appKey is not null) SelectedApp = Applications.FirstOrDefault(app => app.Summary.Key.Equals(appKey, StringComparison.OrdinalIgnoreCase));
        else UpdateHeader();
        AppList.SelectedItem = SelectedApp;
        _updatingAppList = false;
        UpdateHeader();

        ActiveCountText.Text = activeRows.Count.ToString();
        ProxyCountText.Text = activeRows.Count(static row => !row.Stale && row.Route.Kind == "proxy").ToString();
        DirectCountText.Text = activeRows.Count(static row => !row.Stale && row.Route.Kind == "direct").ToString();
        AttentionCountText.Text = activeRows.Count(static row => row.Assessment.Level is "error" or "review").ToString();
        AppCountText.Text = Applications.Count.ToString();
        UpdateConnectionStatus(snapshot);
        RefreshConnections();
        UpdatedText.Text = "更新于 " + snapshot.Updated.ToLocalTime().ToString("HH:mm:ss");
        VersionText.Text = snapshot.Demo ? "演示数据 · 不代表真实连接"
            : snapshot.Connected ? $"已接入 {snapshot.Controllers.Count(static source => source.State == "connected")} 个代理数据源"
            : "自动发现本机数据源 · 本地监控";
        VersionText.Text += $" · 每 {_timer.Interval.TotalSeconds:0} 秒刷新 · 后台持续采集";
    }

    private void UpdateConnectionStatus(ViewSnapshot snapshot)
    {
        var native = snapshot.Native;
        var capture = snapshot.Capture;
        var accent = (Brush)FindResource("AccentBrush");
        var warning = (Brush)FindResource("WarningBrush");
        var error = (Brush)FindResource("ErrorBrush");
        ConnectionDot.Fill = capture.State == "complete" ? accent : capture.State == "partial" ? warning : error;
        if (snapshot.Demo)
        {
            ConnectionStateText.Text = "演示模式";
            StatusBannerText.Text = "示例数据仅用于预览界面，不代表真实连接。";
            StatusBannerDot.Fill = warning;
        }
        else
        {
            ConnectionStateText.Text = capture.State switch
            {
                "complete" => "系统抓包运行中",
                "partial" => "系统采集部分可用",
                "starting" => "系统监控启动中",
                _ => "系统抓包不可用"
            };
            StatusBannerDot.Fill = capture.State == "complete" ? accent : capture.State == "partial" ? warning : error;
            var identified = snapshot.Rows.Where(row => row.Active && row.HasApplicationIdentity && (ShowTransportCheck.IsChecked == true || ConnectionPresentation.IsPrimary(row))).Select(static row => row.AppKey).Distinct().Count();
            var controller = snapshot.Connected ? $"{snapshot.Controllers.Count(static source => source.State == "connected")} 个代理数据源已接入"
                : snapshot.Discovery.Message.Length > 0 ? snapshot.Discovery.Message : "正在自动发现代理数据源";
            var captureText = capture.State == "complete" ? "流量采集中" : capture.State == "partial" ? "部分流量采集可用"
                : native.Supported ? "进程连接表可用 · 抓包不可用，点击诊断查看原因" : "采集不可用，点击诊断查看原因";
            StatusBannerText.Text = string.IsNullOrWhiteSpace(snapshot.Error)
                ? $"已识别 {identified} 个应用 · {captureText} · {controller}"
                : $"{controller} · {captureText} · Clash: {snapshot.Error}";
        }
        var interfaces = capture.Interfaces.Count == 0 ? "尚未观察到出口接口" : string.Join("、", capture.Interfaces);
        NativeStatusText.Text = native.Supported ? $"Windows 端点 {native.Count:N0} 条 · {native.Message}" : native.Message;
        NativeStatusText.Foreground = native.State == "complete" ? accent : native.State == "partial" ? warning : error;
        CaptureStatusText.Text = capture.Supported
            ? $"已观察 {capture.Packets:N0} 个包 · {interfaces}"
            : capture.Message.Length > 0 ? capture.Message : native.Message;
        CaptureStatusText.Foreground = capture.State == "complete" ? accent : capture.State == "partial" ? warning : error;
        DemoBadge.Visibility = snapshot.Demo ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateHeader()
    {
        AllAppsButton.Tag = _alertsOnly ? null : "selected";
        AlertsButton.Tag = _alertsOnly ? "selected" : null;
        if (SelectedApp is null)
        {
            PageTitle.Text = _alertsOnly ? "需要关注" : "全部连接";
            PageSubtitle.Text = "按应用查看目标、出口和流量，点一行展开详情";
            return;
        }
        PageTitle.Text = SelectedApp.Name;
        PageSubtitle.Text = string.IsNullOrWhiteSpace(SelectedApp.Path) ? "进程路径暂不可用" : SelectedApp.Path;
    }

    private void RefreshConnections()
    {
        if (_snapshot is null || _resettingFilters) return;
        var previousId = SelectedConnection?.Id;
        var query = SearchInput.Text.Trim();
        var route = RouteFilter.SelectedValue as string ?? "all";
        var rows = _snapshot.Rows.Where(row => ClosedCheck.IsChecked == true || row.Active);
        if (ShowTransportCheck.IsChecked != true) rows = rows.Where(ConnectionPresentation.IsPrimary);
        if (SelectedApp is not null) rows = rows.Where(row => row.AppKey.Equals(SelectedApp.Summary.Key, StringComparison.OrdinalIgnoreCase));
        if (route != "all") rows = rows.Where(row => row.Route.Kind == route);
        if (AlertsOnlyCheck.IsChecked == true || _alertsOnly) rows = rows.Where(static row => row.Assessment.Level is "error" or "review");
        if (query.Length > 0)
        {
            rows = rows.Where(row => row.CatalogApplication?.MatchesQuery(query) == true || string.Join(' ', new[]
            {
                row.App, row.ProcessPath, row.Pid.ToString(), row.Destination, row.Metadata.DestinationIp,
                row.Metadata.InboundName, row.Metadata.InboundPort, row.Metadata.Network, row.Metadata.Type,
                row.Route.Node, row.Route.Interface, row.Confidence, string.Join(' ', row.Route.Chains)
            }).Contains(query, StringComparison.OrdinalIgnoreCase));
        }
        var filtered = rows.OrderByDescending(static row => row.Active).ThenBy(static row => !row.HasApplicationIdentity)
            .ThenByDescending(static row => row.FirstSeen).ThenBy(static row => row.Id, StringComparer.Ordinal).ToList();
        var detailsWereOpen = _detailsOpen;
        _updatingConnections = true;
        StableCollection.Reconcile(FilteredConnections, filtered, static row => row.Id, static (target, source) => target.UpdateFrom(source));
        var hidden = _snapshot.Rows.Count(row => (ClosedCheck.IsChecked == true || row.Active)
            && (SelectedApp is null || row.AppKey.Equals(SelectedApp.Summary.Key, StringComparison.OrdinalIgnoreCase))
            && !ConnectionPresentation.IsPrimary(row));
        VisibleConnectionCountText.Text = ShowTransportCheck.IsChecked == true || hidden == 0 ? $"{filtered.Count} 条" : $"{filtered.Count} 条 · 已折叠 {hidden} 条本机 / 底层连接";
        EmptyState.Visibility = filtered.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ConnectionsGrid.Visibility = filtered.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        var empty = ConnectionEmptyState.For(_snapshot, query.Length > 0 || SelectedApp is not null
            || route != "all" || AlertsOnlyCheck.IsChecked == true || _alertsOnly, hidden > 0 && ShowTransportCheck.IsChecked != true);
        _emptyAction = empty.Action;
        EmptyActionButton.Visibility = empty.Action == EmptyConnectionAction.None ? Visibility.Collapsed : Visibility.Visible;
        EmptyActionButton.Content = empty.ActionLabel;
        EmptyTitle.Text = empty.Title;
        EmptyDescription.Text = empty.Description;
        SelectedConnection = previousId is null ? null : FilteredConnections.FirstOrDefault(row => row.Id == previousId);
        UpdateDetails(SelectedConnection);
        _updatingConnections = false;
        SetDetailsVisible(detailsWereOpen && SelectedConnection is not null);
    }

    private void UpdateDetails(ConnectionRow? row)
    {
        if (row is null)
        {
            DetailIndex.Text = "—";
            DetailDestination.Text = "选择一条连接查看细节";
            DetailAddress.Text = "域名、目标 IP 和端口将在这里显示";
            DetailStatusText.Text = "仅观察";
            DetailReason.Text = "";
            DetailNode.Text = "等待连接记录";
            DetailChain.Text = "Clash 返回的完整 chains 顺序";
            DetailRule.Text = "命中规则待提供";
            DetailApp.Text = "—";
            DetailApp.ToolTip = null;
            DetailNetwork.Text = "—";
            DetailInbound.Text = "—";
            DetailProtocol.Text = "—";
            DetailTraffic.Text = "";
            DetailDownload.Text = "—";
            DetailUpload.Text = "—";
            SetRouteSteps([]);
            DetailSpeed.Text = "—";
            DetailTime.Text = "—";
            DetailPath.Text = "—";
            DetailEvidence.Text = "—";
            return;
        }
        var assessment = row.Assessment;
        DetailIndex.Text = row.Active ? "活动" : "历史";
        DetailDestination.Text = row.Destination;
        DetailAddress.Text = row.DestinationAddress.Length > 0 ? row.DestinationAddress : row.Metadata.Network == "udp" ? "UDP 目标地址未提供" : "目标 IP 未提供";
        DetailStatusText.Text = assessment.Label;
        DetailReason.Text = assessment.Reason;
        var levelBrush = assessment.Level switch
        {
            "error" => (Brush)FindResource("ErrorBrush"),
            "review" => (Brush)FindResource("WarningBrush"),
            "info" => (Brush)FindResource("MutedBrush"),
            _ => (Brush)FindResource("AccentBrush")
        };
        DetailStatusText.Foreground = levelBrush;
        DetailStatusBadge.BorderBrush = levelBrush;
        DetailStatusBadge.Background = (Brush)FindResource(assessment.Level switch
        {
            "error" => "ErrorSoftBrush",
            "review" => "WarningSoftBrush",
            _ => "AccentSoftBrush"
        });
        DetailNode.Text = row.RouteSummary;
        DetailNode.Foreground = row.Source == "clash" ? (Brush)FindResource("AccentBrush") : (Brush)FindResource("TextBrush");
        DetailChain.Text = row.Route.Chains.Count > 0 ? string.Join("  →  ", row.Route.Chains)
            : row.Route.Interface.Length > 0 ? $"观察接口：{row.Route.Interface} · 未确认代理节点"
            : row.Route.Kind == "local-proxy-candidate" ? "连接到了本机候选服务，尚未确认它是否为代理"
            : "未取得可确认的实际代理链路";
        SetRouteSteps(row.Source == "clash" ? row.Route.Chains : []);
        DetailRule.Text = string.Join(" · ", new[] { row.Rule, row.RulePayload }.Where(static item => item.Length > 0));
        if (DetailRule.Text.Length == 0) DetailRule.Text = "命中规则未提供";
        DetailApp.Text = row.Pid == 0 ? row.DisplayApp : $"{row.DisplayApp}  ·  PID {row.Pid}";
        DetailApp.ToolTip = row.ApplicationDescription;
        DetailNetwork.Text = string.Join(" · ", new[] { row.Metadata.Network.ToUpperInvariant(), row.Metadata.Type }.Where(static item => item.Length > 0));
        DetailInbound.Text = string.Join("  ", new[] { row.Metadata.InboundName, row.Metadata.InboundPort.Length > 0 ? ":" + row.Metadata.InboundPort : "" }.Where(static item => item.Length > 0));
        if (DetailInbound.Text.Length == 0) DetailInbound.Text = "未提供";
        DetailProtocol.Text = row.Route.Protocol.Length > 0 ? row.Route.Protocol : "—";
        DetailDownload.Text = row.Source == "windows" ? "—" : ConnectionRow.FormatBytes(row.Download);
        DetailUpload.Text = row.Source == "windows" ? "—" : ConnectionRow.FormatBytes(row.Upload);
        DetailTraffic.Text = row.Source == "windows" ? "来源：系统连接表，无流量计数" : "累计流量 · 从开始观测计";
        DetailSpeed.Text = row.Source == "windows" ? "—" : $"{ConnectionRow.FormatBytes(row.DownloadSpeed)}/s ↓ / {ConnectionRow.FormatBytes(row.UploadSpeed)}/s ↑";
        DetailTime.Text = row.LastSeen == default ? "—" : row.LastSeen.ToLocalTime().ToString("HH:mm:ss");
        DetailPath.Text = string.IsNullOrWhiteSpace(row.ProcessPath) ? "进程路径暂不可用" : row.ProcessPath;
        DetailEvidence.Text = $"{row.DestinationKind} · {row.DirectionLabel} · {row.EvidenceLabel}\n本地：{ConnectionPresentation.Address(row.Metadata.SourceIp, row.Metadata.SourcePort)}";
        if (row.Controller.Length > 0) DetailEvidence.Text += $"\n代理数据源：{row.Controller}";
        if (row.RelatedConnectionIds.Count > 0) DetailEvidence.Text += $"\n已关联 {row.RelatedConnectionIds.Count} 条 Clash 访问；此行是底层传输，不重复统计为访问目标。";
    }

    private void SetRouteSteps(IEnumerable<string> chain)
    {
        var steps = chain.Where(name => !string.IsNullOrWhiteSpace(name)).ToArray();
        if (_displayedRouteSteps.SequenceEqual(steps, StringComparer.Ordinal)) return;
        _displayedRouteSteps = steps;
        RouteSteps.ItemsSource = steps.Select((name, index) => new RouteStep(index == 0 ? "" : "→", name)).ToArray();
    }

    private void ThemePicker_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || ThemePicker.SelectedValue is not string themeId) return;
        var theme = AppearanceTheme.Resolve(themeId);
        if (_preferences.ThemeId == theme.Id) return;
        ThemeResources.Apply(this, theme);
        _preferences.ThemeId = theme.Id;
        if (_snapshot is not null) UpdateConnectionStatus(_snapshot);
        UpdateDetails(SelectedConnection);
        try { PreferencesStore.Save(_preferences); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            StatusBannerText.Text = "配色已切换，但保存失败：" + error.Message;
        }
    }

    private RoutePolicy? PolicyFor(string appKey) => _preferences.Policies.GetValueOrDefault(appKey);

    private int LevelRank(string level) => level switch { "error" => 3, "review" => 2, "info" => 1, _ => 0 };

    private void AllAppsButton_Click(object sender, RoutedEventArgs e)
    {
        _alertsOnly = false;
        AlertsOnlyCheck.IsChecked = false;
        AppList.SelectedItem = null;
        SelectedApp = null;
        UpdateHeader();
        RefreshConnections();
    }

    private void AlertsButton_Click(object sender, RoutedEventArgs e)
    {
        _alertsOnly = true;
        AlertsOnlyCheck.IsChecked = true;
        AppList.SelectedItem = null;
        SelectedApp = null;
        UpdateHeader();
        RefreshConnections();
    }

    private void AppList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_updatingAppList || AlertsOnlyCheck is null || AppList.SelectedItem is not AppNavigationItem app) return;
        _alertsOnly = false;
        AlertsOnlyCheck.IsChecked = false;
        SelectedApp = app;
        UpdateHeader();
        RefreshConnections();
    }

    private void SearchInput_TextChanged(object sender, TextChangedEventArgs e) => RefreshConnections();
    private void Filter_Changed(object sender, RoutedEventArgs e) => RefreshConnections();
    private void Filter_Changed(object sender, SelectionChangedEventArgs e) => RefreshConnections();
    private void TransportFilter_Changed(object sender, RoutedEventArgs e)
    {
        if (_snapshot is not null) ApplySnapshot(_snapshot);
    }

    private void RefreshInterval_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_timer is null || !int.TryParse(RefreshInterval.SelectedValue as string, out var seconds) || seconds is not (1 or 3 or 5 or 10)) return;
        _timer.Interval = TimeSpan.FromSeconds(seconds);
        _preferences.RefreshSeconds = seconds;
        try { PreferencesStore.Save(_preferences); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { StatusBannerText.Text = "刷新间隔已更新，设置保存失败：" + error.Message; }
    }
    private void AlertsOnly_Changed(object sender, RoutedEventArgs e)
    {
        _alertsOnly = AlertsOnlyCheck.IsChecked == true;
        if (PageTitle is not null) UpdateHeader();
        RefreshConnections();
    }

    private async void EmptyActionButton_Click(object sender, RoutedEventArgs e)
    {
        switch (_emptyAction)
        {
            case EmptyConnectionAction.ResetFilters:
                _resettingFilters = true;
                try
                {
                    SearchInput.Clear();
                    RouteFilter.SelectedValue = "all";
                    _alertsOnly = false;
                    AlertsOnlyCheck.IsChecked = false;
                    AppList.SelectedItem = null;
                    SelectedApp = null;
                }
                finally { _resettingFilters = false; }
                UpdateHeader();
                RefreshConnections();
                SearchInput.Focus();
                break;
            case EmptyConnectionAction.ShowTransport:
                ShowTransportCheck.IsChecked = true;
                break;
            case EmptyConnectionAction.OpenDiagnostics:
                DiagnosticsButton_Click(sender, e);
                break;
            case EmptyConnectionAction.OpenDataSources:
                await OpenSettingsAsync();
                break;
        }
    }

    private async void SettingsButton_Click(object sender, RoutedEventArgs e) => await OpenSettingsAsync();

    private async void RescanButton_Click(object sender, RoutedEventArgs e)
    {
        if (_api is null) return;
        try
        {
            await _api.RescanAsync(_lifetime.Token);
            StatusBannerText.Text = "正在重新扫描本机控制器、配置和监听服务…";
            await RefreshSnapshotAsync(_lifetime.Token);
        }
        catch (Exception error) when (error is not OperationCanceledException) { StatusBannerText.Text = error.Message; }
    }

    private void DiagnosticsButton_Click(object sender, RoutedEventArgs e)
    {
        if (_diagnosticsDialog is not null) { _diagnosticsDialog.Activate(); return; }
        _diagnosticsDialog = new DiagnosticsDialog(_snapshot ?? new ViewSnapshot()) { Owner = this };
        _diagnosticsDialog.Closed += (_, _) => _diagnosticsDialog = null;
        _diagnosticsDialog.Show();
    }

    private void ConnectionsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_updatingConnections && e.AddedItems.Count > 0)
            SetDetailsVisible(true);
    }

    private void ConnectionsGrid_PreviewMouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        var element = e.OriginalSource as DependencyObject;
        while (element is not null && element is not DataGridRow)
            element = element is FrameworkContentElement content ? content.Parent : VisualTreeHelper.GetParent(element);
        if (element is DataGridRow { Item: ConnectionRow row })
        {
            SelectedConnection = row;
            SetDetailsVisible(true);
        }
    }

    private void SetDetailsVisible(bool visible)
    {
        if (_detailsOpen == visible) return;
        _detailsOpen = visible;
        if (visible)
        {
            DetailsRow.MinHeight = 130;
            DetailsRow.Height = new GridLength(_detailsHeight);
            DetailsSplitter.Visibility = Visibility.Visible;
            DetailsPane.Visibility = Visibility.Visible;
        }
        else
        {
            if (DetailsRow.ActualHeight > 0) _detailsHeight = Math.Clamp(DetailsRow.ActualHeight, 130, 400);
            DetailsSplitter.Visibility = Visibility.Collapsed;
            DetailsPane.Visibility = Visibility.Collapsed;
            DetailsRow.MinHeight = 0;
            DetailsRow.Height = new GridLength(0);
        }
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.F && Keyboard.Modifiers == ModifierKeys.Control)
        {
            SearchInput.Focus();
            SearchInput.SelectAll();
            e.Handled = true;
        }
        else if (e.Key == Key.Escape && _detailsOpen && !MorePopup.IsOpen && !AppList.IsDropDownOpen && !ThemePicker.IsDropDownOpen && !RefreshInterval.IsDropDownOpen)
        {
            SetDetailsVisible(false);
            ConnectionsGrid.Focus();
            e.Handled = true;
        }
    }

    private void MoreButton_Click(object sender, RoutedEventArgs e) => MorePopup.IsOpen = !MorePopup.IsOpen;

    private void CloseDetailsButton_Click(object sender, RoutedEventArgs e) => SetDetailsVisible(false);

    private void NetworkTest_Click(object sender, RoutedEventArgs e)
    {
        if (_networkTestDialog is not null) { _networkTestDialog.Activate(); return; }
        _networkTestDialog = new NetworkTestDialog(_preferences, _api is null ? null : _api.SnapshotAsync, _demo) { Owner = this };
        _networkTestDialog.Closed += (_, _) => _networkTestDialog = null;
        _networkTestDialog.Show();
    }

    private void EgressButton_Click(object sender, RoutedEventArgs e)
    {
        if (_egressDialog is not null) { _egressDialog.Activate(); return; }
        _egressDialog = new EgressDialog(_snapshot?.Inventory ?? new EgressInventory()) { Owner = this };
        _egressDialog.Closed += (_, _) => _egressDialog = null;
        _egressDialog.Show();
    }

    private void PolicyButton_Click(object sender, RoutedEventArgs e)
    {
        MorePopup.IsOpen = false;
        var app = SelectedApp?.Summary;
        if (app is null && SelectedConnection is not null)
            app = AppSummary.FromRows([SelectedConnection]).FirstOrDefault();
        if (app is null)
        {
            MessageBox.Show(this, "请先从左侧选择一个应用。", "路径期望", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var current = PolicyFor(app.Key) ?? new RoutePolicy();
        var dialog = new PolicyDialog(app, current, _snapshot?.ProxyNames ?? []) { Owner = this };
        if (dialog.ShowDialog() == true)
        {
            _preferences.Policies[app.Key] = dialog.Policy;
            PreferencesStore.Save(_preferences);
            if (_snapshot is not null) ApplySnapshot(_snapshot);
        }
    }

    private void ExportButton_Click(object sender, RoutedEventArgs e)
    {
        MorePopup.IsOpen = false;
        var dialog = new SaveFileDialog
        {
            Title = "导出当前连接",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"ClashLens-{DateTime.Now:yyyyMMdd-HHmmss}.csv",
            AddExtension = true,
            DefaultExt = ".csv"
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            File.WriteAllText(dialog.FileName, CsvExporter.Export(FilteredConnections, row => PolicyFor(row.AppKey)), new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            StatusBannerText.Text = $"已导出 {FilteredConnections.Count} 条连接。";
        }
        catch (Exception error)
        {
            MessageBox.Show(this, error.Message, "CSV 导出失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void PauseButton_Click(object sender, RoutedEventArgs e)
    {
        _paused = !_paused;
        if (_paused)
        {
            _timer.Stop();
            PauseButton.Content = "恢复刷新";
            UpdatedText.Text += " · 已暂停";
        }
        else
        {
            PauseButton.Content = "暂停刷新";
            _timer.Start();
            _ = RefreshSnapshotAsync(_lifetime.Token);
        }
    }

    private void Window_Closing(object? sender, CancelEventArgs e) => StopMonitoring();

    internal void StopMonitoring()
    {
        if (_monitoringStopped) return;
        _monitoringStopped = true;
        _timer?.Stop();
        _lifetime.Cancel();
        _api?.Dispose();
        _core.Dispose();
        _lifetime.Dispose();
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}

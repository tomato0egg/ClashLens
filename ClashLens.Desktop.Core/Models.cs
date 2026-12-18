using System.Text.Json.Serialization;
using System.ComponentModel;

namespace ClashLens.Desktop.Core;

public sealed class ViewSnapshot
{
    public List<ConnectionRow> Rows { get; set; } = [];
    public bool Connected { get; set; }
    public bool Configured { get; set; }
    public string Endpoint { get; set; } = "";
    public string Version { get; set; } = "";
    public string Error { get; set; } = "";
    public NativeStatus Native { get; set; } = new();
    public CaptureStatus Capture { get; set; } = new();
    public EgressInventory Inventory { get; set; } = new();
    public DateTimeOffset Updated { get; set; }
    public DateTimeOffset LastSuccess { get; set; }
    public bool Demo { get; set; }
    public List<string> ProxyNames { get; set; } = [];
    public List<ControllerStatus> Controllers { get; set; } = [];
    public DiscoveryStatus Discovery { get; set; } = new();
}

public sealed class DiscoveryStatus
{
    public string State { get; set; } = "idle";
    public string Message { get; set; } = "";
    public DateTimeOffset CheckedAt { get; set; }
}

public sealed class ControllerStatus
{
    public string Endpoint { get; set; } = "";
    public string Source { get; set; } = "";
    public string State { get; set; } = "";
    public string Message { get; set; } = "";
    public string Version { get; set; } = "";
    public int Connections { get; set; }
}

public sealed class EgressInventory
{
    public bool Supported { get; set; }
    public string Message { get; set; } = "";
    public List<EgressInterface> Interfaces { get; set; } = [];
    public List<EgressDefaultRoute> DefaultRoutes { get; set; } = [];
    public List<EgressSystemProxy> SystemProxies { get; set; } = [];
    public List<EgressLocalService> LocalServices { get; set; } = [];
}

public sealed class EgressInterface
{
    public int Index { get; set; }
    public string Name { get; set; } = "";
    public bool Up { get; set; }
    public List<string> Addresses { get; set; } = [];
    public string StateLabel => Up ? "已启用" : "未启用";
    public string AddressLabel => string.Join("  ·  ", Addresses);
}

public sealed class EgressDefaultRoute
{
    public string Family { get; set; } = "";
    public string Destination { get; set; } = "";
    public string Gateway { get; set; } = "";
    public uint InterfaceIndex { get; set; }
    public string InterfaceName { get; set; } = "";
    public uint Metric { get; set; }
    public string Source { get; set; } = "";
}

public sealed class EgressSystemProxy
{
    public string Kind { get; set; } = "";
    public string Type { get; set; } = "";
    public string Address { get; set; } = "";
    public ushort Port { get; set; }
    public bool Enabled { get; set; }
    public string Source { get; set; } = "";
    public string TypeLabel => Kind switch
    {
        "pac" => "PAC 自动配置", "autodetect" => "自动检测（WPAD）",
        _ => Type.Length > 0 ? $"手动 · {Type.ToUpperInvariant()}" : "手动代理"
    };
    public string StateLabel => Enabled ? "配置已启用" : "未启用";
    public string PortLabel => Port == 0 ? "—" : Port.ToString();
}

public sealed class EgressLocalService
{
    public string Network { get; set; } = "";
    public string LocalIp { get; set; } = "";
    public ushort LocalPort { get; set; }
    public uint Pid { get; set; }
    public string Process { get; set; } = "";
    public string Path { get; set; } = "";
    public bool ProxyCandidate { get; set; }
    public string ProcessLabel => Process.Length > 0 ? Process : Pid == 0 ? "未识别进程" : $"进程 PID {Pid}";
    public string CandidateLabel => ProxyCandidate ? "名称疑似代理 · 未确认" : "监听服务";
}

public sealed class CaptureStatus
{
    public bool Supported { get; set; }
    public string State { get; set; } = "unavailable";
    public string Message { get; set; } = "";
    public List<string> Interfaces { get; set; } = [];
    public long Packets { get; set; }
    public bool PermissionRequired { get; set; }
    public long EvictedFlows { get; set; }
    public List<string> Diagnostics { get; set; } = [];
}

public sealed class NativeStatus
{
    public bool Supported { get; set; }
    public string State { get; set; } = "unavailable";
    public string Message { get; set; } = "";
    public int Count { get; set; }
    public int Limited { get; set; }
}

public sealed class ConnectionRow : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    private List<string> _relatedConnectionIds = [];
    public string Id { get; set; } = "";
    public string AppKey { get; set; } = "";
    public string App { get; set; } = "";
    public string ProcessPath { get; set; } = "";
    public uint Pid { get; set; }
    public string Identification { get; set; } = "";
    public ConnectionMetadata Metadata { get; set; } = new();
    public RouteInfo Route { get; set; } = new();
    public string Rule { get; set; } = "";
    public string RulePayload { get; set; } = "";
    public long Upload { get; set; }
    public long Download { get; set; }
    public long UploadSpeed { get; set; }
    public long DownloadSpeed { get; set; }
    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }
    public bool Active { get; set; }
    public bool Stale { get; set; }
    public string Source { get; set; } = "";
    public string Confidence { get; set; } = "";
    public string Direction { get; set; } = "";
    public string ObservationState { get; set; } = "";
    public List<string> RelatedConnectionIds { get => _relatedConnectionIds; set => _relatedConnectionIds = value ?? []; }
    public string TransportRole { get; set; } = "";

    [JsonIgnore]
    public bool HasApplicationIdentity => Identification is not ("unknown" or "pid-only") && !string.IsNullOrWhiteSpace(App);

    public void UpdateFrom(ConnectionRow source)
    {
        Id = source.Id;
        AppKey = source.AppKey;
        App = source.App;
        ProcessPath = source.ProcessPath;
        Pid = source.Pid;
        Identification = source.Identification;
        Metadata = source.Metadata;
        Route = source.Route;
        Rule = source.Rule;
        RulePayload = source.RulePayload;
        Upload = source.Upload;
        Download = source.Download;
        UploadSpeed = source.UploadSpeed;
        DownloadSpeed = source.DownloadSpeed;
        FirstSeen = source.FirstSeen;
        LastSeen = source.LastSeen;
        Active = source.Active;
        Stale = source.Stale;
        Source = source.Source;
        Confidence = source.Confidence;
        Direction = source.Direction;
        ObservationState = source.ObservationState;
        RelatedConnectionIds = source.RelatedConnectionIds;
        TransportRole = source.TransportRole;
        Controller = source.Controller;
        Assessment = source.Assessment;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
    }

    [JsonIgnore]
    public string DirectionLabel => Direction switch
    {
        "outbound" => "出站连接", "inbound" => "入站连接", _ => "方向待确认"
    };

    [JsonIgnore]
    public string EvidenceLabel => Confidence switch
    {
        "packet+socket" => "抓包 + Windows 连接表",
        "packet+flow-event" => "抓包 + 进程流事件",
        "packet+tcp-lifetime" => "抓包 + TCP 创建时间核对",
        "packet" => "抓包 · 应用归属待确认",
        "socket" => "Windows 连接表",
        _ => Source == "clash" ? "Clash API" : "待确认"
    };

    [JsonIgnore]
    public AssessmentResult Assessment { get; set; } = new("review", "待检查", "路径尚未检查。");

    [JsonIgnore]
    public string Destination => !string.IsNullOrWhiteSpace(Metadata.Host) ? Metadata.Host
        : !string.IsNullOrWhiteSpace(Metadata.SniffHost) ? Metadata.SniffHost
        : !string.IsNullOrWhiteSpace(Metadata.RemoteDestination) && Metadata.RemoteDestination != "<nil>" ? Metadata.RemoteDestination
        : !string.IsNullOrWhiteSpace(Metadata.DestinationIp) ? Metadata.DestinationIp
        : Metadata.Network.Equals("udp", StringComparison.OrdinalIgnoreCase) ? "UDP 本地端点（目标未知）"
        : "目标未提供";

    [JsonIgnore]
    public string DestinationAddress => ConnectionPresentation.Address(
        string.IsNullOrWhiteSpace(Metadata.DestinationIp) || Metadata.DestinationIp == "<nil>" ? Metadata.RemoteDestination : Metadata.DestinationIp,
        Metadata.DestinationPort);

    [JsonIgnore]
    public string DestinationKind => Source == "clash" ? "Clash 访问目标"
        : RelatedConnectionIds.Count > 0 ? "已关联底层连接"
        : ConnectionPresentation.IsLoopback(Metadata.DestinationIp) ? "本机通信"
        : TransportRole == "proxy-core" ? "代理核心连接"
        : Direction == "inbound" ? "入站对端" : "系统观察对端";

    [JsonIgnore]
    public string ApplicationDetail => Identification == "pid-only" ? "仅 PID · 应用名未读取"
        : Pid > 0 ? $"PID {Pid}" : Identification == "unknown" ? "进程未关联" : "进程名来自 Clash";

    [JsonIgnore]
    public string RouteLabel => Route.Kind switch
    {
        "proxy" => "代理", "direct" => "直连", "reject" => "拒绝",
        "unobserved" => "系统连接", "unknown" => "系统采集",
        "direction-unknown" => "Windows 连接",
        "observed-interface" => "网络接口",
        "observed-tunnel" => "隧道接口线索",
        "local-proxy-candidate" => "本机代理候选",
        _ => "系统连接"
    };

    [JsonIgnore]
    public string RouteSummary => Route.Kind switch
    {
        "proxy" => string.IsNullOrWhiteSpace(Route.Node) ? "代理" : Route.Node,
        "direct" => "DIRECT · 直连",
        "reject" => "连接已拒绝",
        "local-proxy-candidate" => Route.Interface.Length > 0 ? Route.Interface : $"本机服务 :{Metadata.DestinationPort}",
        "observed-interface" or "observed-tunnel" => Route.Interface.Length > 0 ? Route.Interface : "已采集流量",
        _ => Source == "clash" ? "代理 API · 未提供节点" : "本机连接"
    };

    [JsonIgnore]
    public string RouteDetail => Source == "clash"
        ? string.Join(" · ", new[] { Route.Protocol, Rule }.Where(static value => value.Length > 0))
        : Route.Kind is "observed-interface" or "observed-tunnel" ? "抓包观察 · 节点需代理数据源"
        : Route.Kind == "local-proxy-candidate" ? "已关联本机监听服务"
        : EvidenceLabel;

    [JsonIgnore]
    public string NodeLabel => Source == "clash" && Route.Kind is "proxy" or "direct" or "reject"
        ? Route.Node : "数据源未提供节点";

    [JsonIgnore]
    public string TransferSpeed => Source == "windows" ? "—" : $"↓ {FormatBytes(DownloadSpeed)}/s   ↑ {FormatBytes(UploadSpeed)}/s";

    [JsonIgnore]
    public string TransferTotal => Source == "windows" ? "连接表无流量计数" : $"累计 ↓ {FormatBytes(Download)}  ↑ {FormatBytes(Upload)}";

    public string Controller { get; set; } = "";

    [JsonIgnore]
    public string ProtocolLabel => string.Join(" · ", new[]
        { Metadata.Network.ToUpperInvariant(), Route.Protocol, Metadata.Type }
        .Where(static value => !string.IsNullOrWhiteSpace(value)).Distinct(StringComparer.OrdinalIgnoreCase));

    [JsonIgnore]
    public string ProxyNodeDisplay => Source == "clash" && !Stale && Route.Kind == "proxy" && !string.IsNullOrWhiteSpace(Route.Node) ? Route.Node : "—";
    [JsonIgnore]
    public string DownloadDisplay => Source == "windows" ? "—" : FormatBytes(Download);
    [JsonIgnore]
    public string UploadDisplay => Source == "windows" ? "—" : FormatBytes(Upload);

    [JsonIgnore]
    public KnownApplication? CatalogApplication => ApplicationCatalog.Resolve(App, ProcessPath);

    [JsonIgnore]
    public string DisplayApp => CatalogApplication?.Name ?? App;

    [JsonIgnore]
    public string ApplicationDescription
    {
        get
        {
            var labels = new List<string>();
            if (CatalogApplication is { } known) labels.Add($"{known.Category} · 本地识别库标签");
            if (!string.IsNullOrWhiteSpace(App)) labels.Add($"原始进程：{App}");
            if (Pid > 0) labels.Add($"PID：{Pid}");
            if (!string.IsNullOrWhiteSpace(ProcessPath)) labels.Add(ProcessPath);
            return string.Join("\n", labels);
        }
    }

    [JsonIgnore]
    public string TrafficDown => Source == "windows" ? "—" : "↓ " + FormatBytes(Download);

    [JsonIgnore]
    public string TrafficUp => Source == "windows" ? "系统表无流量计数" : "↑ " + FormatBytes(Upload);

    [JsonIgnore]
    public string StateLabel => Stale ? "数据过期" : Active ? "活动中"
        : ObservationState == "IDLE" ? "近期无流量"
        : ObservationState == "CLOSED" ? "已关闭" : "未再观察";

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return Math.Max(0, bytes) + " B";
        var value = (double)bytes;
        var units = new[] { "KB", "MB", "GB", "TB" };
        var index = -1;
        do { value /= 1024; index++; } while (value >= 1024 && index < units.Length - 1);
        return $"{value.ToString(value >= 10 ? "0.0" : "0.00", System.Globalization.CultureInfo.InvariantCulture)} {units[index]}";
    }
}

public sealed class ConnectionMetadata
{
    public string Network { get; set; } = "";
    public string Type { get; set; } = "";
    public string SourceIp { get; set; } = "";
    public string SourcePort { get; set; } = "";
    public string DestinationIp { get; set; } = "";
    public string DestinationPort { get; set; } = "";
    public string Host { get; set; } = "";
    public string SniffHost { get; set; } = "";
    public string Process { get; set; } = "";
    public string ProcessPath { get; set; } = "";
    public string InboundName { get; set; } = "";
    public string InboundIp { get; set; } = "";
    public string InboundPort { get; set; } = "";
    public string SpecialProxy { get; set; } = "";
    public string RemoteDestination { get; set; } = "";
}

public sealed class RouteInfo
{
    private List<string> _chains = [];
    public string Kind { get; set; } = "unknown";
    public string Node { get; set; } = "";
    public string Protocol { get; set; } = "";
    public List<string> Chains { get => _chains; set => _chains = value ?? []; }
    public string Interface { get; set; } = "";
}

public sealed class RoutePolicy
{
    public string Mode { get; set; } = "any";
    public string Target { get; set; } = "";

    [JsonIgnore]
    public string Label => Mode switch
    {
        "proxy" => "必须代理", "direct" => "期望直连",
        "target" => $"指定 · {Target}", _ => "仅观察"
    };
}

public sealed class AppSummary
{
    public string Key { get; init; } = "";
    public string Name { get; init; } = "";
    public string Path { get; init; } = "";
    public List<ConnectionRow> Rows { get; init; } = [];
    public int ActiveCount => Rows.Count(static row => row.Active);
    public int ProxyCount => Rows.Count(static row => row.Active && !row.Stale && row.Route.Kind == "proxy");
    public int DirectCount => Rows.Count(static row => row.Active && !row.Stale && row.Route.Kind == "direct");

    public static IReadOnlyList<AppSummary> FromRows(IEnumerable<ConnectionRow> rows) => rows
        .GroupBy(static row => string.IsNullOrWhiteSpace(row.AppKey) ? row.App.ToLowerInvariant() : row.AppKey, StringComparer.OrdinalIgnoreCase)
        .Select(static group => new AppSummary
        {
            Key = group.Key,
            Name = group.First().App,
            Path = group.First().ProcessPath,
            Rows = group.OrderByDescending(static row => row.Active).ThenByDescending(static row => row.LastSeen).ToList()
        })
        .OrderBy(static app => app.Name, StringComparer.CurrentCultureIgnoreCase)
        .ToList();
}

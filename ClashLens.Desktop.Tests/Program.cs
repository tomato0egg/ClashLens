using ClashLens.Desktop.Core;
using System.Text.Json;
using System.Collections.ObjectModel;

var ok = 0;
Check("network test presets and manual URLs are constrained HTTP targets", () =>
{
    Assert(NetworkTest.Presets.Count == 31);
    Assert(NetworkTest.Presets.All(item => NetworkTest.TryTarget(item.Url, out _)));
    Assert(NetworkTest.TryTarget("example.com/path", out var address) && address!.Scheme == "https");
    Assert(!NetworkTest.TryTarget("https://user:secret@example.com/", out _));
    Assert(!NetworkTest.TryTarget("https://example.com/?token=hidden", out _));
    Assert(!NetworkTest.TryTarget("https://example.com:9090/", out _));
    Assert(!NetworkTest.TryTarget("file:///C:/Windows/System32", out _));
    Assert(NetworkTest.TryLocalProxy("127.0.0.1:7897", out var local) && local!.Port == 7897);
    Assert(NetworkTest.TryLocalProxy("[::1]:7897", out _));
    Assert(!NetworkTest.TryLocalProxy("192.0.2.1:7897", out _));
    Assert(!NetworkTest.TryLocalProxy("127.0.0.1", out _));
});
Check("HTTP measurement uses loopback only in tests, does not follow redirects, and respects explicit proxy", () =>
{
    var direct = MeasureNetworkFixture(useProxy: false).GetAwaiter().GetResult();
    Assert(direct.Result.StatusCode == 302 && direct.Request.StartsWith("GET /sample ", StringComparison.Ordinal));
    var proxy = MeasureNetworkFixture(useProxy: true).GetAwaiter().GetResult();
    Assert(proxy.Result.StatusCode == 302 && proxy.Request.StartsWith("GET http://example.test/sample ", StringComparison.Ordinal));
});
Check("trace only accepts a single valid peer IP for the exact diagnostic host", () =>
{
    Assert(NetworkTest.ReferenceTarget.ReportsEgress);
    Assert(NetworkTest.Presets.Count(x => x.ReportsEgress) == 13);
    Assert(!new NetworkTestTarget("HTTP", "http://example.test/cdn-cgi/trace").ReportsEgress);
    Assert(!new NetworkTestTarget("Home", "https://example.test/").ReportsEgress);
    Assert(NetworkTest.ParseTrace("h=Example.test\r\nip=203.0.113.8\r\nloc=JP\r\ncolo=NRT", "example.test") == new NetworkEgress("203.0.113.8", "JP"));
    Assert(NetworkTest.ParseTrace("h=example.test\nip=2001:0db8::2\nloc=XX", "example.test") == new NetworkEgress("2001:db8::2", ""));
    Assert(NetworkTest.ParseTrace("h=example.test\nip=::ffff:203.0.113.8", "example.test")?.Address == "203.0.113.8");
    Assert(NetworkTest.ParseTrace("h=other.test\nip=203.0.113.8", "example.test") is null);
    Assert(NetworkTest.ParseTrace("h=example.test\nip=127.0.0.1", "example.test") is null);
    Assert(NetworkTest.ParseTrace("h=example.test\nip=10.0.0.1", "example.test") is null);
    Assert(NetworkTest.ParseTrace("h=example.test\nip=203.0.113.8\nip=203.0.113.9", "example.test") is null);
    Assert(NetworkTest.ParseTrace("h=example.test\nip=not-an-ip", "example.test") is null);
});
Check("an HTTP fixture measures traces without confusing HTTP success with an egress IP", () =>
{
    const string trace = "h=example.test\nip=203.0.113.8\nloc=JP\n";
    var seen = MeasureNetworkFixture(true, trace, true).GetAwaiter().GetResult();
    Assert(seen.Result.StatusCode == 200 && seen.Result.Egress == new NetworkEgress("203.0.113.8", "JP"));
    Assert(MeasureNetworkFixture(true, trace, false).GetAwaiter().GetResult().Result.Egress is null);
    var large = MeasureNetworkFixture(true, trace + new string('x', 4100), true).GetAwaiter().GetResult();
    Assert(large.Result.StatusCode == 200 && large.Result.Egress is null);
    var html = MeasureNetworkFixture(true, trace, true, "text/html").GetAwaiter().GetResult();
    Assert(html.Result.StatusCode == 200 && html.Result.Egress is null);
});
Check("route evidence requires a new matching request from this process and never uses demo data", () =>
{
    var start = DateTimeOffset.UtcNow;
    var row = Row("proxy", ["JP01"]);
    row.Id = "new-id";
    row.Source = "clash";
    row.Pid = 1254;
    row.FirstSeen = start.AddSeconds(1);
    row.Metadata.Host = "example.com";
    row.Metadata.DestinationPort = "443";
    var snapshot = new ViewSnapshot { Rows = [row] };
    var target = new Uri("https://example.com/");
    Assert(NetworkTest.FindRoute(snapshot, target, 1254, start, new HashSet<string>())?.Route == "JP01");
    Assert(NetworkTest.FindRoute(snapshot, target, 1253, start, new HashSet<string>()) is null);
    Assert(NetworkTest.FindRoute(snapshot, new Uri("https://sub.example.com/"), 1254, start, new HashSet<string>()) is null);
    Assert(NetworkTest.FindRoute(snapshot, target, 1254, start, new HashSet<string> { row.Id }) is null);
    row.FirstSeen = start.AddSeconds(-1);
    Assert(NetworkTest.FindRoute(snapshot, target, 1254, start, new HashSet<string>()) is null);
    row.FirstSeen = start.AddSeconds(1);
    snapshot.Demo = true;
    Assert(NetworkTest.FindRoute(snapshot, target, 1254, start, new HashSet<string>()) is null);
});

Check("built-in application catalog resolves exact names and aliases without guessing", () =>
{
    Assert(ApplicationCatalog.Count == 52);
    var anti = ApplicationCatalog.Resolve("Antigravity.exe", @"C:\Demo\Antigravity\ANTIGRAVITY.EXE");
    Assert(anti is { Name: "Antigravity", Category: "AI 与开发" } && anti.MatchesQuery("反重力"));
    Assert(ApplicationCatalog.Resolve("magpie.exe", null)?.Name == "Magpie");
    Assert(ApplicationCatalog.Resolve("antigravity-helper.exe", null) is null);
    Assert(ApplicationCatalog.Resolve("反重力", null) is null);
    Assert(ApplicationCatalog.Resolve("antigravity.exe", @"C:\Demo\other.exe") is null);
    Assert(ApplicationCatalog.Resolve("", "") is null);
    Assert(ApplicationCatalog.Resolve("msedgewebview2.exe", null)?.Category == "Windows 组件");
});
Check("application catalog uses full folder evidence for browser variants", () =>
{
    Assert(ApplicationCatalog.Resolve("sunbrowser.exe", @"C:\AdsPower\Browser\sunbrowser.exe")?.Name == "AdsPower SunBrowser");
    Assert(ApplicationCatalog.Resolve("SUNBROWSER.EXE", @"C:\not-AdsPower\sunbrowser.exe")?.Name == "SunBrowser");
    Assert(ApplicationCatalog.Resolve("sunbrowser.exe", "")?.Name == "SunBrowser");
    var r = Row("proxy", ["JP01"]);
    r.App = "Antigravity.exe";
    r.ProcessPath = @"C:\Demo\Antigravity.exe";
    r.AppKey = "connection-owner-a";
    r.Pid = 123;
    Assert(r.DisplayApp == "Antigravity" && r.ApplicationDescription.Contains("原始进程：Antigravity.exe"));
    Assert(r.App == "Antigravity.exe" && r.AppKey == "connection-owner-a" && r.Pid == 123);
    var second = Row("proxy", ["JP01"]);
    second.App = r.App;
    second.ProcessPath = @"D:\Another\Antigravity.exe";
    second.AppKey = "connection-owner-b";
    Assert(AppSummary.FromRows([r,second]).Count == 2);
});

Check("approved F window keeps six columns and a three-group detail dock", WpfBindingContractChecks.ValidateFLayout);
Check("compact cells avoid guessing unconfirmed nodes or missing byte counts", () =>
{
    var row = Row("proxy", ["JP01"]);
    row.Route.Node = "JP01";
    row.Source = "clash";
    Assert(row.ProxyNodeDisplay == "JP01");
    row.Stale = true;
    Assert(row.ProxyNodeDisplay == "—");
    row.Source = "windows";
    Assert(row.DownloadDisplay == "—" && row.UploadDisplay == "—");
});
Check("seven appearance themes have stable IDs and a safe default", () =>
{
    Assert(AppearanceTheme.All.Count == 7);
    Assert(AppearanceTheme.All.Select(theme => theme.Id).Distinct(StringComparer.Ordinal).Count() == 7);
    Assert(AppearanceTheme.Resolve("unknown").Id == "mist-blue");
    Assert(AppearanceTheme.Resolve(null).Id == "mist-blue");
    Assert(AppearanceTheme.Resolve("graphite").Dark && AppearanceTheme.Resolve("ink").Dark);
    Assert(!AppearanceTheme.Resolve("pine").Dark && AppearanceTheme.Resolve("pine").Name == "松绿");
});

Check("actual WPF connection cells never write to read-only display properties", WpfBindingContractChecks.ValidateConnectionCellBindings);
Check("unexpected direct is an error for proxy-only policy", () =>
{
    var row = Row("direct", ["DIRECT"]);
    Assert(Assessment.For(row, new RoutePolicy { Mode = "proxy" }).Level == "error");
});
Check("allowed group is matched against the observed chain", () =>
{
    var row = Row("proxy", ["US01", "ASP-muse-USA"]);
    Assert(Assessment.For(row, new RoutePolicy { Mode = "target", Target = "ASP-muse-USA" }).Level == "ok");
    Assert(Assessment.For(row, new RoutePolicy { Mode = "target", Target = "JP01" }).Level == "error");
});
Check("unavailable routing evidence blocks an explicit proxy policy", () =>
{
    Assert(Assessment.For(Row("unknown", []), new RoutePolicy { Mode = "proxy" }).Level == "review");
    var stale = Row("proxy", ["US01"]);
    stale.Stale = true;
    Assert(Assessment.For(stale).Level == "review");
    Assert(Assessment.For(Row("observed-interface", []), new RoutePolicy { Mode = "proxy" }).Level == "review");
});
Check("applications group by executable path, not display name", () =>
{
    var apps = AppSummary.FromRows([
        Row("proxy", ["US01"], "C:\\One\\browser.exe"),
        Row("direct", ["DIRECT"], "D:\\Two\\browser.exe")
    ]);
    Assert(apps.Count == 2);
});
Check("CSV neutralizes formula cells and escapes quotes", () =>
{
    Assert(CsvExporter.Cell("=1+1") == "\"'=1+1\"");
    Assert(CsvExporter.Cell("a,\"b\"") == "\"a,\"\"b\"\"\"");
});
Check("snapshot DTO reads Mihomo process and chain fields", () =>
{
    const string json = "{\"connected\":true,\"capture\":{\"supported\":true,\"state\":\"complete\",\"packets\":12,\"interfaces\":[\"Wi-Fi\"]},\"native\":{\"state\":\"complete\",\"supported\":true},\"rows\":[{\"id\":\"c1\",\"app\":\"browser.exe\",\"metadata\":{\"sourceIP\":\"127.0.0.1\",\"destinationIP\":\"1.1.1.1\",\"inboundPort\":\"10001\"},\"route\":{\"kind\":\"proxy\",\"interface\":\"Wi-Fi\",\"chains\":[\"US01\",\"ASP-muse-USA\"]}}]}";
    var snapshot = JsonSerializer.Deserialize<ViewSnapshot>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
    Assert(snapshot is { Connected: true, Native.State: "complete", Capture.State: "complete", Capture.Packets: 12 });
    Assert(snapshot!.Rows[0].Metadata.SourceIp == "127.0.0.1");
    Assert(snapshot.Rows[0].Metadata.DestinationIp == "1.1.1.1");
    Assert(snapshot.Rows[0].Route.Chains.SequenceEqual(["US01", "ASP-muse-USA"]));
    Assert(snapshot.Rows[0].Route.Interface == "Wi-Fi");
});
Check("incoming connections and unknown evidence never pass a proxy policy", () =>
{
    var inbound = Row("observed-interface", []);
    inbound.Direction = "inbound";
    Assert(inbound.DirectionLabel == "入站连接");
    Assert(Assessment.For(inbound, new RoutePolicy { Mode = "proxy" }).Level == "review");
    var unknown = Row("direction-unknown", []);
    Assert(unknown.DirectionLabel == "方向待确认");
    Assert(Assessment.For(unknown, new RoutePolicy { Mode = "proxy" }).Level == "review");
});
Check("unavailable capture retains empty real data", () =>
{
    const string json = "{\"connected\":false,\"demo\":false,\"rows\":[],\"capture\":{\"state\":\"unavailable\",\"interfaces\":[]}}";
    var snapshot = JsonSerializer.Deserialize<ViewSnapshot>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
    Assert(snapshot.Rows.Count == 0 && !snapshot.Demo && !snapshot.Connected);
    Assert(snapshot.Capture.State == "unavailable");
});
Check("empty table offers a fix specific to the cause", () =>
{
    var snapshot = new ViewSnapshot();
    Assert(ConnectionEmptyState.For(snapshot, false, false).Action == EmptyConnectionAction.OpenDiagnostics);
    snapshot.Capture.State = "starting";
    Assert(ConnectionEmptyState.For(snapshot, false, false).Action == EmptyConnectionAction.None);
    snapshot.Native.Supported = true;
    Assert(ConnectionEmptyState.For(snapshot, false, false).Action == EmptyConnectionAction.OpenDataSources);
    Assert(ConnectionEmptyState.For(snapshot, false, true).Action == EmptyConnectionAction.ShowTransport);
    snapshot.Connected = true;
    Assert(ConnectionEmptyState.For(snapshot, false, false).Action == EmptyConnectionAction.None);
    snapshot.Demo = true;
    snapshot.Rows.Add(Row("proxy", ["demo"]));
    Assert(ConnectionEmptyState.For(snapshot, true, false).Action == EmptyConnectionAction.ResetFilters);
    Assert(ConnectionEmptyState.For(snapshot, false, false).Action == EmptyConnectionAction.None);
});
Check("system rows without a proxy chain remain inspectable and exportable", () =>
{
    const string json = "{\"source\":\"windows\",\"route\":{\"kind\":\"direction-unknown\",\"chains\":null}}";
    var row = JsonSerializer.Deserialize<ConnectionRow>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
    Assert(row.Route.Chains.Count == 0);
    Assert(Assessment.For(row, new RoutePolicy { Mode = "proxy" }).Level == "review");
    Assert(CsvExporter.Export([row], _ => null).Contains("方向待确认"));
});
Check("an identified application without a node is observed without an alert", () =>
{
    foreach (var kind in new[] { "direction-unknown", "observed-interface", "observed-tunnel", "local-proxy-candidate", "unobserved" })
    {
        var row = Row(kind, []);
        row.Identification = "windows";
        var result = Assessment.For(row);
        Assert(result.Level == "info");
        Assert(result.Label != "路径待确认");
    }
});
Check("direction uncertainty never hides the actual destination", () =>
{
    var row = Row("direction-unknown", []);
    row.Metadata.DestinationIp = "203.0.113.5";
    row.Metadata.DestinationPort = "443";
    Assert(row.Destination == "203.0.113.5");
    row.Metadata.Host = "api.example.com";
    Assert(row.Destination == "api.example.com");
});
Check("controller remoteDestination remains visible when host and destinationIP are absent", () =>
{
    var row = Row("proxy", ["US01"]);
    row.Source = "clash";
    row.Metadata.RemoteDestination = "api.example.com";
    row.Metadata.DestinationPort = "443";
    Assert(row.Destination == "api.example.com");
    Assert(row.DestinationAddress == "api.example.com:443");
    row.Metadata.DestinationIp = "2001:db8::20";
    Assert(row.DestinationAddress == "[2001:db8::20]:443");
});
Check("normal view separates local transport from real controller visits", () =>
{
    const string json = "{\"rows\":[{\"id\":\"logical\",\"source\":\"clash\",\"metadata\":{\"sourceIP\":\"127.0.0.1\",\"destinationIP\":\"198.51.100.20\",\"host\":\"api.example.com\"}},{\"id\":\"paired\",\"source\":\"windows\",\"relatedConnectionIds\":[\"logical\"],\"metadata\":{\"destinationIP\":\"198.51.100.20\"}},{\"id\":\"local\",\"source\":\"capture\",\"metadata\":{\"destinationIP\":\"::ffff:127.0.0.1\"}},{\"id\":\"upstream\",\"source\":\"capture\",\"transportRole\":\"proxy-core\",\"metadata\":{\"destinationIP\":\"203.0.113.5\"}},{\"id\":\"other-app\",\"source\":\"windows\",\"metadata\":{\"destinationIP\":\"203.0.113.99\"}}]}";
    var snapshot = JsonSerializer.Deserialize<ViewSnapshot>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
    Assert(snapshot.Rows.Where(static row => ConnectionPresentation.IsPrimary(row)).Select(static row => row.Id).SequenceEqual(["logical", "other-app"]));
    Assert(snapshot.Rows[2].DestinationKind == "本机通信");
    Assert(snapshot.Rows[2].Destination.Contains("127.0.0.1"));
    Assert(snapshot.Rows[0].DestinationKind == "Clash 访问目标");
    Assert(snapshot.Rows[1].RelatedConnectionIds.SequenceEqual(["logical"]));
});
Check("counter refresh keeps row object identity and its existing order", () =>
{
    var a = new ConnectionRow { Id = "a", Download = 10 };
    var b = new ConnectionRow { Id = "b", Download = 20 };
    var current = new ObservableCollection<ConnectionRow> { a, b };
    var events = new List<System.Collections.Specialized.NotifyCollectionChangedAction>();
    current.CollectionChanged += (_, e) => events.Add(e.Action);
    var changed = false;
    a.PropertyChanged += (_, _) => changed = true;
    StableCollection.Reconcile(current, new[] { new ConnectionRow { Id = "b", Download = 25 }, new ConnectionRow { Id = "a", Download = 30 } }, static row => row.Id, static (target, source) => target.UpdateFrom(source));
    Assert(ReferenceEquals(current[0], a) && ReferenceEquals(current[1], b));
    Assert(a.Download == 30 && b.Download == 25 && changed);
    Assert(events.Count == 0);
    StableCollection.Reconcile(current, new[] { new ConnectionRow { Id = "b", Download = 27 }, new ConnectionRow { Id = "c" } }, static row => row.Id, static (target, source) => target.UpdateFrom(source));
    Assert(current.Select(static row => row.Id).SequenceEqual(["b", "c"]));
    Assert(ReferenceEquals(current[0], b) && b.Download == 27);
});
Check("Mihomo null addresses do not crash primary-view filtering", () =>
{
    const string json = "{\"source\":\"windows\",\"metadata\":{\"destinationIP\":null},\"relatedConnectionIds\":null}";
    var row = JsonSerializer.Deserialize<ConnectionRow>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
    Assert(ConnectionPresentation.IsPrimary(row));
    Assert(row.RelatedConnectionIds.Count == 0);
});
Check("reported remote destinations do not acquire a duplicate port", () =>
{
    var row = Row("proxy", ["US01"]);
    row.Metadata.RemoteDestination = "api.example.com:443";
    row.Metadata.DestinationPort = "443";
    Assert(row.DestinationAddress == "api.example.com:443");
});
Check("a numeric PID alone never counts as an identified application", () =>
{
    var row = Row("observed-interface", []);
    row.Identification = "pid-only";
    row.Pid = 55;
    row.App = "进程 PID 55";
    Assert(!row.HasApplicationIdentity);
    Assert(Assessment.For(row).Label == "进程未关联");
});
Check("recent application counts exclude completed and stale routing records", () =>
{
    var completed = Row("proxy", ["US01"]);
    completed.Active = false;
    var stale = Row("direct", ["DIRECT"]);
    stale.Stale = true;
    var current = Row("proxy", ["JP01"]);
    var summary = AppSummary.FromRows([completed, stale, current]).Single();
    Assert(summary.ActiveCount == 2 && summary.ProxyCount == 1 && summary.DirectCount == 0);
});
Console.WriteLine($"{ok} desktop logic checks passed");

void Check(string name, Action action)
{
    action();
    ok++;
    Console.WriteLine($"PASS {name}");
}
static void Assert(bool value)
{
    if (!value) throw new InvalidOperationException("Assertion failed");
}
static ConnectionRow Row(string kind, string[] chains, string path = @"C:\Apps\browser.exe") => new()
{
    App = "browser.exe", AppKey = path.ToLowerInvariant(), ProcessPath = path,
    Active = true, Route = new RouteInfo { Kind = kind, Chains = chains.ToList() }
};

static async Task<(NetworkTestResult Result, string Request)> MeasureNetworkFixture(bool useProxy, string? trace = null, bool readTrace = false, string media = "text/plain")
{
    using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
    listener.Start();
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
    var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
    var receiver = Task.Run(async () =>
    {
        using var client = await listener.AcceptTcpClientAsync(deadline.Token);
        using var stream = client.GetStream();
        using var reader = new StreamReader(stream);
        var line = await reader.ReadLineAsync(deadline.Token) ?? "";
        string? header;
        do { header = await reader.ReadLineAsync(deadline.Token); } while (!string.IsNullOrEmpty(header));
        var reply = trace is null
            ? "HTTP/1.1 302 Found\r\nLocation: http://example.invalid/should-not-be-contacted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            : $"HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {trace.Length}\r\nConnection: close\r\n\r\n{trace}";
        await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(reply), deadline.Token);
        return line;
    }, deadline.Token);
    var loopback = new Uri($"http://127.0.0.1:{port}");
    var target = useProxy ? new Uri("http://example.test/sample") : new Uri(loopback, "/sample");
    var result = await NetworkTest.ProbeAsync(target, useProxy ? NetworkTestMode.LocalHttpProxy : NetworkTestMode.NoHttpProxy,
        useProxy ? loopback : null, deadline.Token, readTrace: readTrace);
    return (result, await receiver);
}

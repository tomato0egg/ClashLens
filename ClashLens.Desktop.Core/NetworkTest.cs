using System.Diagnostics;
using System.Net;

namespace ClashLens.Desktop.Core;

public sealed record NetworkTestTarget(string Name, string Url, string Group = "自定义")
{
    public string DisplayName => $"{Group} · {Name}";
    public bool ReportsEgress => Uri.TryCreate(Url, UriKind.Absolute, out var uri)
        && uri.Scheme == "https" && uri.AbsolutePath == "/cdn-cgi/trace";
}

public enum NetworkTestMode { SystemProxy, LocalHttpProxy, NoHttpProxy }

public sealed record NetworkEgress(string Address, string CountryCode);
public sealed record NetworkTestResult(int? StatusCode, TimeSpan Elapsed, string Description, NetworkEgress? Egress = null);
public sealed record NetworkRouteEvidence(string Kind, string Rule, string Controller, string Route);

public static class NetworkTest
{
    public static NetworkTestTarget ReferenceTarget { get; } =
        new("Cloudflare 参考出口", "https://www.cloudflare.com/cdn-cgi/trace", "参考");
    public static IReadOnlyList<NetworkTestTarget> Presets { get; } = Array.AsReadOnly<NetworkTestTarget>([
        new("高通中国", "https://www.qualcomm.cn/cdn-cgi/trace", "国内"),
        new("ChatGPT", "https://chatgpt.com/cdn-cgi/trace", "AI"),
        new("Anthropic", "https://anthropic.com/cdn-cgi/trace", "AI"),
        new("Perplexity", "https://www.perplexity.ai/cdn-cgi/trace", "AI"),
        new("Poe", "https://poe.com/cdn-cgi/trace", "AI"),
        new("X", "https://x.com/cdn-cgi/trace", "国际"),
        new("Medium", "https://medium.com/cdn-cgi/trace", "国际"),
        new("Quora", "https://quora.com/cdn-cgi/trace", "国际"),
        new("Signal", "https://signal.org/cdn-cgi/trace", "国际"),
        new("GitLab", "https://gitlab.com/cdn-cgi/trace", "国际"),
        new("Node.js", "https://nodejs.org/cdn-cgi/trace", "国际"),
        new("UNPKG", "https://unpkg.com/cdn-cgi/trace", "国际"),
        new("cdnjs", "https://cdnjs.cloudflare.com/cdn-cgi/trace", "国际"),
        new("百度", "https://www.baidu.com/", "国内"),
        new("哔哩哔哩", "https://www.bilibili.com/", "国内"),
        new("淘宝", "https://www.taobao.com/", "国内"),
        new("微信", "https://weixin.qq.com/", "国内"),
        new("QQ", "https://im.qq.com/", "国内"),
        new("飞书", "https://www.feishu.cn/", "国内"),
        new("钉钉", "https://www.dingtalk.com/", "国内"),
        new("知乎", "https://www.zhihu.com/", "国内"),
        new("Google", "https://www.google.com/", "国际"),
        new("Google Fonts", "https://fonts.googleapis.com/", "国际"),
        new("Antigravity 官网", "https://antigravity.google/", "国际"),
        new("YouTube", "https://www.youtube.com/", "国际"),
        new("GitHub", "https://github.com/", "国际"),
        new("Microsoft", "https://www.microsoft.com/", "国际"),
        new("Slack", "https://slack.com/", "国际"),
        new("Discord", "https://discord.com/", "国际"),
        new("Spotify", "https://www.spotify.com/", "国际"),
        new("Steam", "https://store.steampowered.com/", "国际")
    ]);

    public static bool TryTarget(string? input, out Uri? target)
    {
        target = null;
        var text = input?.Trim() ?? "";
        if (text.Length is 0 or > 300 || text.Any(char.IsWhiteSpace)) return false;
        if (!text.Contains("://", StringComparison.Ordinal)) text = "https://" + text;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https")
            || !uri.IsDefaultPort || !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment) || uri.HostNameType == UriHostNameType.Unknown) return false;
        target = uri;
        return true;
    }

    public static bool TryLocalProxy(string? input, out Uri? proxy)
    {
        proxy = null;
        var text = input?.Trim() ?? "";
        if (text.Length is 0 or > 100 || text.Any(char.IsWhiteSpace)) return false;
        if (!text.Contains("://", StringComparison.Ordinal)) text = "http://" + text;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme != "http" || !uri.IsLoopback
            || uri.Port is <= 0 or > 65535 || uri.AbsolutePath != "/" || uri.UserInfo.Length != 0
            || uri.Query.Length != 0 || uri.Fragment.Length != 0) return false;
        // Require an explicit port, including when the user deliberately chooses the default port 80.
        var authority = text[(text.IndexOf("://", StringComparison.Ordinal) + 3)..].TrimEnd('/');
        var boundary = authority.LastIndexOf(':');
        if (boundary < 0 || !int.TryParse(authority[(boundary + 1)..], out var port) || port != uri.Port) return false;
        proxy = uri;
        return true;
    }

    public static async Task<NetworkTestResult> ProbeAsync(Uri target, NetworkTestMode mode, Uri? localProxy,
        CancellationToken cancellationToken, TimeSpan? holdResponse = null, bool readTrace = false)
    {
        if (mode == NetworkTestMode.LocalHttpProxy && (localProxy is null || !TryLocalProxy(localProxy.OriginalString, out _)))
            throw new ArgumentException("请指定本机 HTTP 或 Mixed 代理端口。", nameof(localProxy));

        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = mode != NetworkTestMode.NoHttpProxy,
            Proxy = mode == NetworkTestMode.LocalHttpProxy ? new WebProxy(localProxy!, false) : null,
            MaxResponseDrainSize = 0,
            ConnectTimeout = TimeSpan.FromSeconds(5)
        };
        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        using var request = new HttpRequestMessage(HttpMethod.Get, target);
        request.Headers.UserAgent.ParseAdd("ClashLens-Network-Test/1.0");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        var clock = Stopwatch.StartNew();
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            var elapsed = clock.Elapsed;
            var status = (int)response.StatusCode;
            NetworkEgress? egress = null;
            if (readTrace && status == 200 && response.Content.Headers.ContentType?.MediaType == "text/plain")
            {
                try { egress = await ReadTraceAsync(response.Content, target.IdnHost, deadline.Token); }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
                catch (Exception error) when (error is IOException or HttpRequestException) { }
            }
            if (holdResponse is { } hold && hold > TimeSpan.Zero) await Task.Delay(hold, cancellationToken);
            return new(status, elapsed, status switch
            {
                >= 200 and < 300 => "收到成功响应",
                >= 300 and < 400 => "收到重定向，未继续访问跳转目标",
                407 => "代理要求身份验证（本测试不提供凭据）",
                >= 400 => "收到错误响应，不能据此判断服务完整可用",
                _ => "收到 HTTP 响应"
            }, egress);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new(null, clock.Elapsed, "测试超时，未收到响应");
        }
        catch (HttpRequestException error)
        {
            return new(null, clock.Elapsed, error.HttpRequestError switch
            {
                HttpRequestError.NameResolutionError => "域名解析失败",
                HttpRequestError.SecureConnectionError => "TLS 握手或证书验证失败",
                HttpRequestError.ProxyTunnelError => "指定代理未能建立隧道",
                HttpRequestError.ConnectionError => "连接失败，检查网络与代理端口",
                _ => "未收到有效 HTTP 响应"
            });
        }
    }

    private const int TraceLimit = 4096;

    private static async Task<NetworkEgress?> ReadTraceAsync(HttpContent content, string host, CancellationToken token)
    {
        if (content.Headers.ContentLength > TraceLimit) return null;
        using var stream = await content.ReadAsStreamAsync(token);
        var buffer = new byte[TraceLimit + 1];
        var count = 0;
        while (count < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(count), token);
            if (n == 0) return ParseTrace(System.Text.Encoding.ASCII.GetString(buffer, 0, count), host);
            count += n;
        }
        return null;
    }

    public static NetworkEgress? ParseTrace(string body, string expectedHost)
    {
        if (body.Length > TraceLimit) return null;
        string? address = null;
        string? host = null;
        string? region = null;
        foreach (var line in body.Split('\n'))
        {
            var value = line.TrimEnd('\r');
            if (value.StartsWith("ip=", StringComparison.Ordinal))
            {
                if (address is not null) return null;
                address = value[3..];
            }
            else if (value.StartsWith("h=", StringComparison.Ordinal))
            {
                if (host is not null) return null;
                host = value[2..];
            }
            else if (value.StartsWith("loc=", StringComparison.Ordinal))
            {
                if (region is not null) return null;
                region = value[4..];
            }
        }
        if (!string.Equals(host, expectedHost, StringComparison.OrdinalIgnoreCase)
            || address is null || address.Contains('%') || !IPAddress.TryParse(address, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            && !string.Equals(address, ip.ToString(), StringComparison.Ordinal) && !address.Contains(':')) return null;
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)
            || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal || ip.IsIPv6UniqueLocal) return null;
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var bytes = ip.GetAddressBytes();
            if (bytes[0] is 0 or 10 or >= 224 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31
                || bytes[0] == 192 && bytes[1] == 168 || bytes[0] == 169 && bytes[1] == 254
                || bytes[0] == 100 && bytes[1] is >= 64 and <= 127) return null;
        }
        var country = region is { Length: 2 } && region.All(static c => c is >= 'A' and <= 'Z') && region != "XX"
            ? region : "";
        return new(ip.ToString(), country);
    }

    public static NetworkRouteEvidence? FindRoute(ViewSnapshot snapshot, Uri target, int pid,
        DateTimeOffset startedAt, ISet<string> baselineIds)
    {
        if (snapshot.Demo || pid <= 0) return null;
        var host = target.IdnHost.TrimEnd('.');
        var port = target.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var found = snapshot.Rows.Where(row => row.Pid == pid && row.Source == "clash" && !row.Stale
            && row.FirstSeen >= startedAt && !string.IsNullOrWhiteSpace(row.Id) && !baselineIds.Contains(row.Id)
            && row.Route.Kind is "proxy" or "direct" or "reject"
            && row.Metadata.DestinationPort == port
            && (row.Metadata.Host.TrimEnd('.').Equals(host, StringComparison.OrdinalIgnoreCase)
                || row.Metadata.SniffHost.TrimEnd('.').Equals(host, StringComparison.OrdinalIgnoreCase)
                || (target.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6
                    && row.Metadata.DestinationIp.Equals(host, StringComparison.OrdinalIgnoreCase))))
            .Select(row => new NetworkRouteEvidence(row.Route.Kind, string.Join(" · ",
                new[] { row.Rule, row.RulePayload }.Where(static value => value.Length > 0)),
                row.Controller, row.Route.Chains.Count > 0 ? string.Join("  →  ", row.Route.Chains) : row.Route.Node))
            .Distinct().Take(2).ToArray();
        return found.Length == 1 ? found[0] : null;
    }
}

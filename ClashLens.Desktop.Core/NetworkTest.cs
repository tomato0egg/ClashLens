using System.Diagnostics;
using System.Net;

namespace ClashLens.Desktop.Core;

public sealed record NetworkTestTarget(string Name, string Url, string Group = "自定义")
{
    public string DisplayName => $"{Group} · {Name}";
}

public enum NetworkTestMode { SystemProxy, LocalHttpProxy, NoHttpProxy }

public sealed record NetworkTestResult(int? StatusCode, TimeSpan Elapsed, string Description);
public sealed record NetworkRouteEvidence(string Kind, string Rule, string Controller, string Route);

public static class NetworkTest
{
    public static IReadOnlyList<NetworkTestTarget> Presets { get; } = Array.AsReadOnly<NetworkTestTarget>([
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
        new("Steam", "https://store.steampowered.com/", "国际"),
        new("ChatGPT", "https://chatgpt.com/", "国际")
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
        CancellationToken cancellationToken, TimeSpan? holdResponse = null)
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
            if (holdResponse is { } hold && hold > TimeSpan.Zero) await Task.Delay(hold, cancellationToken);
            return new(status, elapsed, status switch
            {
                >= 200 and < 300 => "收到成功响应",
                >= 300 and < 400 => "收到重定向，未继续访问跳转目标",
                407 => "代理要求身份验证（本测试不提供凭据）",
                >= 400 => "收到错误响应，不能据此判断服务完整可用",
                _ => "收到 HTTP 响应"
            });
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

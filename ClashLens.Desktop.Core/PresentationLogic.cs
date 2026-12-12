namespace ClashLens.Desktop.Core;

public sealed record AssessmentResult(string Level, string Label, string Reason);

public static class Assessment
{
    public static AssessmentResult For(ConnectionRow row, RoutePolicy? policy = null)
    {
        policy ??= new RoutePolicy();
        var kind = row.Route.Kind;
        if (row.Stale) return new("review", "数据过期", "Clash API 暂不可用，这不是当前路径的确认结果。");
        if (policy.Mode == "any" && kind is not ("proxy" or "direct" or "reject"))
            return !row.HasApplicationIdentity
                ? new("info", "进程未关联", "已记录真实连接；当前没有足够证据关联所属应用。")
                : new("info", "已识别连接", "应用和连接已识别。出口信息见连接详情；尚无数据源提供具体代理节点。");
        if (row.Direction == "inbound") return new("review", "入站连接", "这是本机接收的连接；发送响应数据不代表应用主动访问了这个远端。");
        if (kind == "unobserved") return new("review", "路径待确认", "Windows 发现了端点，但未与 Clash 的连接记录关联，无法确认是否绕过。");
        if (kind == "direction-unknown") return new("review", "方向待确认", "Windows 连接表没有方向字段；此 TCP 端点可能是应用发起的连接，也可能是本机服务收到的连接。");
        if (kind == "unknown") return new("review", "链路未知", "当前数据没有提供可确认的实际出站链路。");
        if (kind is "observed-interface" or "observed-tunnel" or "local-proxy-candidate")
            return new("review", "路径待确认", "系统抓包只确认了观察到的网络接口或本机服务；代理节点和完整转发链路尚未证实。");
        if (kind == "reject") return new("review", "已拒绝", "Clash 显示此连接由拒绝策略处理。");
        if (kind is not ("proxy" or "direct"))
            return new("review", "链路未知", "当前数据源没有提供可确认的代理或直连结论。");
        if (policy.Mode is "proxy" or "target" && kind == "direct")
            return new("error", "意外直连", "应用期望走代理，实际链路为 DIRECT。");
        if (policy.Mode == "direct" && kind == "proxy")
            return new("error", "路径不符", "应用期望直连，实际连接经过代理。");
        if (policy.Mode == "target")
        {
            var expected = policy.Target.Split([',', '，', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (expected.Length == 0 || !expected.Any(name => row.Route.Chains.Contains(name, StringComparer.Ordinal)))
                return new("error", "节点不符", $"实际链路未经过指定节点或代理组：{policy.Target}");
        }
        if (!row.HasApplicationIdentity) return new("review", "应用待识别", "连接所属应用尚未识别；数字 PID 本身不能确认可执行文件。");
        return new("ok", kind == "direct" ? "直连" : "正常", policy.Mode == "any" ? "当前仅观察，尚未设置路径约束。" : "实际链路符合应用期望。");
    }
}

public static class CsvExporter
{
    private static readonly string[] Columns =
    [
        "应用", "PID", "进程路径", "域名", "对端IP", "对端端口", "传输协议", "观察接口", "识别依据", "连接方向", "接入类型", "入口名称", "入口端口",
        "路径类型", "实际节点", "节点协议", "完整链路", "规则", "上传字节", "下载字节", "状态", "关注原因", "最近观察"
    ];

    public static string Cell(string? value)
    {
        var text = value ?? "";
        if (text.Length > 0 && text[0] is '=' or '+' or '-' or '@' or '\t' or '\r') text = "'" + text;
        return "\"" + text.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }

    public static string Export(IEnumerable<ConnectionRow> rows, Func<ConnectionRow, RoutePolicy?> policyFor)
    {
        var output = new List<string> { string.Join(',', Columns.Select(Cell)) };
        output.AddRange(rows.Select(row =>
        {
            var assessment = Assessment.For(row, policyFor(row));
            var metadata = row.Metadata;
            var cells = new[]
            {
                row.App, row.Pid == 0 ? "" : row.Pid.ToString(), row.ProcessPath,
                string.IsNullOrWhiteSpace(metadata.Host) ? metadata.SniffHost : metadata.Host,
                metadata.DestinationIp, metadata.DestinationPort, metadata.Network, row.Route.Interface, row.EvidenceLabel, row.DirectionLabel, metadata.Type,
                metadata.InboundName, metadata.InboundPort, row.RouteLabel, row.Route.Node,
                row.Route.Protocol, string.Join(" ← ", row.Route.Chains),
                string.Join(" · ", new[] { row.Rule, row.RulePayload }.Where(static x => x.Length > 0)),
                row.Source == "windows" ? "" : row.Upload.ToString(), row.Source == "windows" ? "" : row.Download.ToString(),
                row.StateLabel, assessment.Reason,
                row.LastSeen.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
            };
            return string.Join(',', cells.Select(Cell));
        }));
        return "\ufeff" + string.Join("\r\n", output);
    }
}

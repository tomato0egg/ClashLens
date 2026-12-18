namespace ClashLens.Desktop.Core;

public enum EmptyConnectionAction
{
    None,
    ResetFilters,
    ShowTransport,
    OpenDiagnostics,
    OpenDataSources
}

public sealed record ConnectionEmptyState(string Title, string Description, string ActionLabel, EmptyConnectionAction Action)
{
    public static ConnectionEmptyState For(ViewSnapshot snapshot, bool hasFilters, bool hasHiddenTransport)
    {
        if (hasFilters && snapshot.Rows.Count > 0)
            return new("没有符合筛选的连接", "清除搜索、应用、路径和关注筛选后再查看。", "清除筛选", EmptyConnectionAction.ResetFilters);
        if (snapshot.Demo)
            return new("暂无演示连接", "演示模式只显示示例，不读取本机的真实连接。", "", EmptyConnectionAction.None);
        if (hasHiddenTransport)
            return new("本机连接已折叠", "可以查看原始端点；本机代理入口不等于最终访问目标。", "显示本机 / 底层连接", EmptyConnectionAction.ShowTransport);
        if (!snapshot.Connected && !snapshot.Native.Supported && !snapshot.Capture.Supported)
        {
            if (snapshot.Native.State == "starting" || snapshot.Capture.State == "starting")
                return new("正在启动采集", "系统采集还没就绪，请稍候。", "", EmptyConnectionAction.None);
            return new("暂无可用的数据源", "未接入代理控制器，系统连接表和抓包也不可用。请在诊断中查看原因。", "打开诊断", EmptyConnectionAction.OpenDiagnostics);
        }
        return new("暂未观察到活动连接", "请用目标应用发起一次网络请求。旧连接可能在「显示历史 / 空闲连接」中。",
            snapshot.Connected ? "" : "查看数据源", snapshot.Connected ? EmptyConnectionAction.None : EmptyConnectionAction.OpenDataSources);
    }
}

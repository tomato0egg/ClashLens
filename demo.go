package main

import "time"

func demoData(elapsed time.Duration, started time.Time) (*ClashSnapshot, map[string]ProxyInfo, []Socket) {
	proxies := map[string]ProxyInfo{"US01 0.20x": {Type: "Vless"}, "JP01 0.20x": {Type: "Trojan"}, "HK02": {Type: "Shadowsocks"}, "DIRECT": {Type: "Direct"}, "ASP-muse-USA": {Type: "Selector", Now: "US01 0.20x"}, "asp-random-JP": {Type: "Selector", Now: "JP01 0.20x"}, "节点选择": {Type: "Selector", Now: "HK02"}}
	n := int64(elapsed.Seconds())
	start := started.Add(-5 * time.Minute).Format(time.RFC3339)
	makeConn := func(id, app, path, host, ip, src string, chain []string, inbound string, port Port, netw string, up, down int64) ClashConnection {
		return ClashConnection{ID: id, Metadata: Metadata{Process: app, ProcessPath: path, Host: host, DestinationIP: ip, DestinationPort: "443", SourceIP: "127.0.0.1", SourcePort: Port(src), Network: netw, Type: "HTTP", InboundName: inbound, InboundIP: "127.0.0.1", InboundPort: port}, Chains: chain, Rule: "DomainSuffix", RulePayload: host, Upload: up + n*800, Download: down + n*12000, Start: start}
	}
	connections := []ClashConnection{
		// Synthetic example for alias search. No request is sent to this host.
		makeConn("antigravity-font", "Antigravity.exe", `C:\Demo\Antigravity\Antigravity.exe`, "fonts.googleapis.com", "203.0.113.27", "55009", []string{"JP01 0.20x", "asp-random-JP"}, "mixed-in", "7897", "tcp", 2600, 11670),
		makeConn("magpie-api", "Magpie.exe", `C:\Users\User\AppData\Local\Magpie\Magpie.exe`, "api.openai.com", "104.18.1.10", "51001", []string{"US01 0.20x", "ASP-muse-USA"}, "mixed-in", "7897", "tcp", 82000, 2400000),
		makeConn("magpie-direct", "Magpie.exe", `C:\Users\User\AppData\Local\Magpie\Magpie.exe`, "api.example.com", "203.0.113.15", "51002", []string{"DIRECT"}, "mixed-in", "7897", "tcp", 16000, 92000),
		makeConn("magpie-wrong", "Magpie.exe", `C:\Users\User\AppData\Local\Magpie\Magpie.exe`, "generativelanguage.googleapis.com", "142.250.1.1", "51003", []string{"JP01 0.20x", "asp-random-JP"}, "mixed-in", "7897", "tcp", 25000, 190000),
		makeConn("asp-muse", "", "", "muse.ai", "104.18.2.2", "52001", []string{"US01 0.20x", "ASP-muse-USA"}, "asp-muse-in", "10001", "tcp", 52000, 502000),
		makeConn("asp-random", "", "", "www.youtube.com", "142.250.2.2", "52002", []string{"JP01 0.20x", "asp-random-JP"}, "asp-random-in", "10002", "tcp", 134000, 9800000),
		makeConn("edge", "msedge.exe", `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, "github.com", "140.82.114.4", "53001", []string{"HK02", "节点选择"}, "mixed-in", "7897", "tcp", 125000, 1200000),
		makeConn("wechat", "Weixin.exe", `C:\Program Files\Tencent\Weixin\Weixin.exe`, "weixin.qq.com", "183.3.1.1", "54001", []string{"DIRECT"}, "mixed-in", "7897", "tcp", 8000, 62000),
		makeConn("unknown", "", "", "updates.example.org", "203.0.113.18", "55001", []string{"US01 0.20x", "节点选择"}, "Tun", "0", "udp", 1000, 5000),
	}
	sockets := []Socket{
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 52001, RemoteIP: "127.0.0.1", RemotePort: 10001, PID: 9001, Process: "SunBrowser.exe", Path: `C:\AdsPower\SunBrowser\SunBrowser.exe`, State: "ESTABLISHED"},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 52002, RemoteIP: "127.0.0.1", RemotePort: 10002, PID: 9002, Process: "SunBrowser.exe", Path: `C:\AdsPower\SunBrowser\SunBrowser.exe`, State: "ESTABLISHED"},
		{Network: "tcp", LocalIP: "192.168.1.10", LocalPort: 56112, RemoteIP: "203.0.113.20", RemotePort: 443, PID: 3500, Process: "OneDrive.exe", Path: `C:\Program Files\Microsoft OneDrive\OneDrive.exe`, State: "ESTABLISHED"},
	}
	return &ClashSnapshot{Connections: connections}, proxies, sockets
}

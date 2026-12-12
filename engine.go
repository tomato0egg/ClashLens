package main

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

func isGroup(t string) bool {
	switch strings.ToLower(t) {
	case "selector", "urltest", "url-test", "fallback", "loadbalance", "load-balance", "relay":
		return true
	}
	return false
}

func routeOf(chains []string, proxies map[string]ProxyInfo) Route {
	r := Route{Kind: "unknown", Chains: append([]string{}, chains...)}
	for _, name := range chains {
		info := proxies[name]
		if isGroup(info.Type) {
			continue
		}
		switch strings.ToLower(info.Type) {
		case "direct":
			r.Kind, r.Node, r.Protocol = "direct", name, info.Type
		case "reject", "rejectdrop":
			r.Kind, r.Node, r.Protocol = "reject", name, info.Type
		case "":
			switch name {
			case "DIRECT":
				r.Kind, r.Node = "direct", name
			case "REJECT", "REJECT-DROP":
				r.Kind, r.Node = "reject", name
			default:
				r.Kind, r.Node = "proxy", name
			}
		case "ss", "ssr", "shadowsocks", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "socks5", "http", "snell", "wireguard", "ssh", "mieru", "anytls", "shadowtls", "tor", "tailscale", "trusttunnel":
			r.Kind, r.Node, r.Protocol = "proxy", name, info.Type
		default:
			// The chain contains a name, but an unrecognized adapter type does not
			// prove that traffic was sent through a proxy node.
			return r
		}
		return r
	}
	return r
}

func sameIP(a, b string) bool {
	x, err := netip.ParseAddr(a)
	if err != nil {
		return a != "" && a == b
	}
	y, err := netip.ParseAddr(b)
	return err == nil && x.Unmap() == y.Unmap()
}

func ownerOf(m Metadata, sockets []Socket) (Socket, bool) {
	// A UDP endpoint table has no remote or creation time. The current
	// binding cannot prove who generated a controller's earlier datagram.
	if strings.EqualFold(m.Network, "udp") {
		return Socket{}, false
	}
	port, err := strconv.Atoi(string(m.SourcePort))
	if err != nil || port == 0 {
		return Socket{}, false
	}
	best := -1
	owners := map[string]Socket{}
	for _, s := range sockets {
		if s.State == "CLOSED" || s.State == "IDLE" || s.PID == 0 {
			continue
		}
		if !strings.EqualFold(s.Network, m.Network) || int(s.LocalPort) != port {
			continue
		}
		if !sameIP(s.LocalIP, m.SourceIP) && !(strings.EqualFold(s.Network, "udp") && (s.LocalIP == "0.0.0.0" || s.LocalIP == "::")) {
			continue
		}
		score := 1
		if strings.EqualFold(s.Network, "tcp") {
			if m.InboundPort != "" && int(s.RemotePort) == portNumber(m.InboundPort) && (isLoopback(s.RemoteIP) || sameIP(s.RemoteIP, m.InboundIP)) {
				score = 4
			} else if int(s.RemotePort) == portNumber(m.DestinationPort) && sameIP(s.RemoteIP, m.DestinationIP) {
				score = 3
			} else if m.InboundPort == "" && isExplicitProxyType(m.Type) && isLoopback(s.RemoteIP) && knownProxyListener(s, sockets) {
				// Older cores omit inboundPort. The exact client source
				// tuple and an actual local core listener still identify
				// the client when there is only one possible owner.
				score = 2
			} else {
				continue
			}
		}
		if score > best {
			best = score
			owners = map[string]Socket{}
		}
		if score == best {
			owners[socketID(s)] = s
		}
	}
	if len(owners) == 1 {
		for _, s := range owners {
			return s, true
		}
	}
	return Socket{}, false
}

func isExplicitProxyType(kind string) bool {
	switch strings.ToLower(kind) {
	case "http", "https", "http(s)", "socks", "socks4", "socks5", "mixed":
		return true
	}
	return false
}

func knownProxyListener(client Socket, sockets []Socket) bool {
	for _, listener := range sockets {
		if listener.State != "LISTEN" || listener.LocalPort != client.RemotePort || !strings.EqualFold(listener.Network, client.Network) || !isLikelyProxyProcess(listener.Process) {
			continue
		}
		if listener.LocalIP == "" || listener.LocalIP == "0.0.0.0" || listener.LocalIP == "::" || sameIP(listener.LocalIP, client.RemoteIP) {
			return true
		}
	}
	return false
}

func portNumber(p Port) int { n, _ := strconv.Atoi(string(p)); return n }
func isLoopback(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Unmap().IsLoopback()
}
func socketID(s Socket) string {
	epoch := strconv.FormatUint(s.FlowEpoch, 10)
	creation := s.NativeCreatedAt
	if creation.IsZero() && !s.Captured {
		creation = s.FirstSeen
	}
	if !creation.IsZero() {
		epoch = "t" + strconv.FormatInt(creation.UnixNano(), 10)
	} else if s.FlowEpoch == 0 && !s.FirstSeen.IsZero() {
		epoch = "t" + strconv.FormatInt(s.FirstSeen.UnixNano(), 10)
	} else if s.FlowEpoch == 0 {
		epoch = "owner:" + strings.ToLower(canonicalProcessPath(s.Path)) + "|" + strings.ToLower(s.Process)
		if !s.ProcessStartedAt.IsZero() {
			epoch += "|" + strconv.FormatInt(s.ProcessStartedAt.UnixNano(), 10)
		}
	}
	return fmt.Sprintf("os:%s|%d|%s", packetFlowKey(PacketObservation{Network: s.Network, LocalIP: s.LocalIP, LocalPort: s.LocalPort, RemoteIP: s.RemoteIP, RemotePort: s.RemotePort}), s.PID, epoch)
}

func identify(r *Row, name, path string, pid uint32, source string) {
	path = canonicalProcessPath(path)
	if path == "" && (strings.Contains(name, `\`) || strings.Contains(name, "/")) {
		path = canonicalProcessPath(name)
	}
	if path != "" && (name == "" || strings.ContainsAny(name, `\/`)) {
		name = executableName(path)
	}
	if name == "" {
		if pid != 0 {
			name = fmt.Sprintf("进程 PID %d", pid)
		} else {
			name = "未识别应用"
		}
	}
	r.App, r.ProcessPath, r.PID, r.Identification = name, path, pid, source
	r.AppKey = strings.ToLower(path)
	if r.AppKey == "" {
		r.AppKey = strings.ToLower(name)
		if pid != 0 {
			r.AppKey = fmt.Sprintf("pid:%d|%s", pid, r.AppKey)
		}
	}
	if path == "" && pid != 0 && name == fmt.Sprintf("进程 PID %d", pid) {
		r.Identification = "pid-only"
	}
	if pid == 0 && path == "" && (name == "未识别应用" || name == "待识别应用") {
		r.Identification = "unknown"
		r.App, r.AppKey = "未识别应用", "unknown"
	}
}

type Engine struct{ rows map[string]Row }

func NewEngine() *Engine { return &Engine{rows: map[string]Row{}} }

func (e *Engine) Update(now time.Time, snap *ClashSnapshot, proxies map[string]ProxyInfo, sockets []Socket, healthy bool) []Row {
	return e.update(now, snap, proxies, sockets, healthy, true)
}

// UpdateController keeps only logical controller connections. Native socket
// rows are merged once by the monitor after controller records are known;
// otherwise each proxy core's listener and upstream transport appears as a
// second visit in every controller's engine.
func (e *Engine) UpdateController(now time.Time, snap *ClashSnapshot, proxies map[string]ProxyInfo, sockets []Socket, healthy bool) []Row {
	return e.update(now, snap, proxies, sockets, healthy, false)
}

func (e *Engine) update(now time.Time, snap *ClashSnapshot, proxies map[string]ProxyInfo, sockets []Socket, healthy bool, includeSockets bool) []Row {
	seen := map[string]bool{}
	matched := map[string]bool{}
	if healthy && snap != nil {
		for _, c := range snap.Connections {
			id := "clash:" + c.ID
			if c.ID == "" {
				continue
			}
			prev, exists := e.rows[id]
			r := Row{ID: id, Metadata: c.Metadata, Route: routeOf(c.Chains, proxies), Rule: c.Rule, RulePayload: c.RulePayload, Upload: c.Upload, Download: c.Download, FirstSeen: now, LastSeen: now, SampledAt: now, Active: true, Source: "clash", Direction: "outbound"}
			if t, err := time.Parse(time.RFC3339Nano, c.Start); err == nil {
				r.FirstSeen = t
			}
			if exists {
				r.FirstSeen = prev.FirstSeen
				dt := now.Sub(prev.SampledAt).Seconds()
				if dt > 0 && prev.Active && !prev.Stale {
					r.UploadSpeed = max(0, int64(float64(c.Upload-prev.Upload)/dt))
					r.DownloadSpeed = max(0, int64(float64(c.Download-prev.Download)/dt))
				}
			}
			identify(&r, c.Metadata.Process, c.Metadata.ProcessPath, 0, "clash")
			if exists {
				// A controller ID identifies one connection's history. Never
				// relabel that history using a later port/PID owner.
				r.PID = prev.PID
				if prev.Identification != "unknown" && (prev.ProcessPath != "" || prev.PID != 0) {
					identify(&r, prev.App, prev.ProcessPath, prev.PID, prev.Identification)
				}
			}
			if s, ok := supplementClashIdentity(&r, prev, exists, sockets); ok {
				matched[socketID(s)] = true
			}
			if r.App == "未识别应用" {
				r.Identification = "unknown"
			}
			e.rows[id] = r
			seen[id] = true
		}
	}
	if includeSockets {
		for _, s := range sockets {
			id := socketID(s)
			if matched[id] {
				delete(e.rows, id)
				continue
			}
			// A system listener is not an outbound connection. UDP needs a captured packet to establish a remote target.
			if s.Network == "tcp" && (s.RemotePort == 0 || s.State == "LISTEN" || s.State == "TIME_WAIT" || (s.State == "CLOSED" && !s.Captured)) {
				continue
			}
			if s.Network == "udp" && !s.Captured {
				continue
			}
			if s.PID == 0 && !s.Captured {
				continue
			}
			firstSeen, lastSeen := now, now
			if !s.FirstSeen.IsZero() {
				firstSeen = s.FirstSeen
			}
			if !s.ObservedAt.IsZero() {
				lastSeen = s.ObservedAt
			}
			active := s.State != "CLOSED" && s.State != "IDLE"
			routeKind := s.RouteKind
			if routeKind == "" {
				routeKind = "unobserved"
				if !s.Captured && s.Network == "tcp" && s.State != "SYN_SENT" {
					routeKind = "direction-unknown"
				}
			}
			routeNode := ""
			switch routeKind {
			case "unobserved":
				routeNode = "系统连接 · 路径待确认"
			case "observed-interface":
				routeNode = "观察到网卡出口"
			case "observed-tunnel":
				routeNode = "接口名称疑似隧道"
			case "local-proxy-candidate":
				routeNode = "本机代理候选"
			case "unknown":
				routeNode = "链路未知"
			case "direction-unknown":
				routeNode = "TCP 端点 · 方向待确认"
			}
			source, confidence := "windows", "socket"
			if s.Captured {
				source, confidence = "capture", s.Confidence
			}
			connectionType := "系统连接"
			if s.Captured {
				connectionType = "系统抓包"
			} else if routeKind == "direction-unknown" {
				connectionType = "Windows TCP 端点（方向待确认）"
			}
			direction := s.Direction
			if direction == "" && s.State == "SYN_SENT" {
				direction = "outbound"
			}
			r := Row{ID: id, Metadata: Metadata{Network: s.Network, Type: connectionType, SourceIP: s.LocalIP, SourcePort: Port(strconv.Itoa(int(s.LocalPort))), DestinationIP: s.RemoteIP, DestinationPort: Port(strconv.Itoa(int(s.RemotePort)))}, Route: Route{Kind: routeKind, Node: routeNode, Interface: s.Interface, Chains: []string{}}, Upload: s.Upload, Download: s.Download, FirstSeen: firstSeen, LastSeen: lastSeen, SampledAt: now, Active: active, Source: source, Confidence: confidence, Direction: direction}
			r.ObservationState = s.State
			if old, ok := e.rows[id]; ok {
				r.FirstSeen = old.FirstSeen
				if compatibleApplication(old, s) && (s.FlowEpoch != 0 || !s.FirstSeen.IsZero() || !s.NativeCreatedAt.IsZero()) {
					r.RelatedConnectionIDs = old.RelatedConnectionIDs
					r.TransportRole = old.TransportRole
				}
				if s.Captured {
					dt := now.Sub(old.SampledAt).Seconds()
					if dt > 0 {
						r.UploadSpeed = max(0, int64(float64(s.Upload-old.Upload)/dt))
						r.DownloadSpeed = max(0, int64(float64(s.Download-old.Download)/dt))
					}
				}
			}
			identify(&r, s.Process, s.Path, s.PID, "windows")
			if s.PID == 0 {
				r.Identification = "unknown"
			}
			e.rows[id] = r
			seen[id] = true
		}
	}
	for id, r := range e.rows {
		if !seen[id] {
			if !includeSockets && r.Source != "clash" {
				delete(e.rows, id)
				continue
			}
			if r.Source == "clash" && !healthy {
				r.Stale = true
				r.UploadSpeed = 0
				r.DownloadSpeed = 0
			} else {
				r.Active = false
				r.ObservationState = "NOT_OBSERVED"
				r.Stale = false
				r.UploadSpeed = 0
				r.DownloadSpeed = 0
			}
			e.rows[id] = r
		}
		if now.Sub(r.LastSeen) > 10*time.Minute {
			delete(e.rows, id)
		}
	}
	result := make([]Row, 0, len(e.rows))
	for _, r := range e.rows {
		result = append(result, r)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Active != result[j].Active {
			return result[i].Active
		}
		if !result[i].FirstSeen.Equal(result[j].FirstSeen) {
			return result[i].FirstSeen.After(result[j].FirstSeen)
		}
		if !result[i].LastSeen.Equal(result[j].LastSeen) {
			return result[i].LastSeen.After(result[j].LastSeen)
		}
		return result[i].ID < result[j].ID
	})
	if len(result) > 5000 {
		for _, r := range result[5000:] {
			delete(e.rows, r.ID)
		}
		result = result[:5000]
	}
	return result
}

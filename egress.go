package main

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// OS endpoint and interface inventory provide useful evidence even when the
// packet driver is unavailable. A source address is not an observed route.
func annotateNativeConnections(sockets []Socket, inventory EgressInventory) {
	for i := range sockets {
		s := &sockets[i]
		if s.State == "LISTEN" || s.Captured {
			continue
		}
		if isLoopback(s.RemoteIP) {
			for _, listener := range sockets {
				if listener.State != "LISTEN" || listener.LocalPort != s.RemotePort || !strings.EqualFold(listener.Network, s.Network) {
					continue
				}
				if listener.LocalIP != "0.0.0.0" && listener.LocalIP != "::" && listener.LocalIP != "" && !sameIP(listener.LocalIP, s.RemoteIP) {
					continue
				}
				if isLikelyProxyProcess(listener.Process) {
					s.RouteKind = "local-proxy-candidate"
					s.Interface = "本机入口 → " + listener.Process + " :" + strconv.Itoa(int(listener.LocalPort))
				} else if listener.Process != "" {
					s.Interface = "本机服务 → " + listener.Process
				}
				break
			}
			continue
		}
		for _, iface := range inventory.Interfaces {
			for _, address := range iface.Addresses {
				if prefix, err := netip.ParsePrefix(address); err == nil && sameIP(s.LocalIP, prefix.Addr().String()) {
					s.Interface = "本地地址属于 " + iface.Name
					break
				}
			}
			if s.Interface != "" {
				break
			}
		}
	}
}

func mergePacketFlows(sockets []Socket, flows []PacketFlow, process func(uint32) (string, string)) []Socket {
	result := append([]Socket{}, sockets...)
	for _, flow := range flows {
		if flow.Network == "" || flow.LocalPort == 0 || flow.RemotePort == 0 {
			continue
		}
		matches := make([]int, 0, 1)
		if strings.EqualFold(flow.Network, "udp") {
			matches = nil
		} else {
			for i := range result {
				s := result[i]
				// An old/unknown packet has no proof of belonging to the
				// socket currently using this tuple. Never reassign it later.
				if flow.Closed || flow.PID == 0 || (s.FlowEpoch != 0 && s.FlowEpoch != flow.FlowEpoch) {
					continue
				}
				if flow.FlowEpoch != 0 && s.FlowEpoch == 0 && (s.ProcessStartedAt.IsZero() || flow.FirstSeen.IsZero()) {
					// Without process lifetime evidence, an unversioned OS
					// row cannot establish that this is still the same PID.
					continue
				}
				if !s.Captured && !s.FirstSeen.IsZero() && !flow.FirstSeen.IsZero() && s.FirstSeen.After(flow.FirstSeen) {
					// A current TCP socket cannot own packets captured before
					// its OWNER_MODULE creation time, even within the same PID.
					continue
				}
				if (flow.Path != "" && s.Path != "" && !strings.EqualFold(flow.Path, s.Path)) || (flow.Process != "" && s.Process != "" && !strings.EqualFold(flow.Process, s.Process)) || (!s.ProcessStartedAt.IsZero() && !flow.FirstSeen.IsZero() && s.ProcessStartedAt.After(flow.FirstSeen)) {
					continue
				}
				if !strings.EqualFold(s.Network, flow.Network) || s.LocalPort != flow.LocalPort || !sameIP(s.LocalIP, flow.LocalIP) {
					continue
				}
				if strings.EqualFold(flow.Network, "tcp") && (!sameIP(s.RemoteIP, flow.RemoteIP) || s.RemotePort != flow.RemotePort) {
					continue
				}
				if flow.PID != 0 && s.PID != 0 && s.PID != flow.PID {
					continue
				}
				matches = append(matches, i)
			}
		}
		if len(matches) == 1 {
			s := &result[matches[0]]
			if !s.Captured && !s.FirstSeen.IsZero() {
				s.NativeCreatedAt = s.FirstSeen
			}
			if s.PID == 0 {
				s.PID = flow.PID
			}
			s.Bytes += flow.Bytes
			s.Upload += flow.Upload
			s.Download += flow.Download
			s.Packets += flow.Packets
			s.Interface = flow.InterfaceName
			s.Confidence = "packet+socket"
			s.Captured = true
			s.FlowEpoch = flow.FlowEpoch
			s.Direction = flow.Direction
			if flow.LastSeen.After(s.ObservedAt) {
				s.ObservedAt = flow.LastSeen
			}
			if s.FirstSeen.IsZero() || (!flow.FirstSeen.IsZero() && flow.FirstSeen.Before(s.FirstSeen)) {
				s.FirstSeen = flow.FirstSeen
			}
			if s.RouteKind == "" {
				s.RouteKind, s.Interface = classifyFlowEgress(flow, sockets)
			}
			continue
		}
		// Preserve the identity recorded at capture time; querying an old
		// PID now could return an unrelated process after PID reuse.
		name, path := flow.Process, flow.Path
		if name == "" {
			if flow.PID == 0 {
				name = "待识别应用"
			} else {
				name = fmt.Sprintf("进程 PID %d", flow.PID)
			}
		}
		state := "CAPTURED"
		if flow.Closed {
			state = "CLOSED"
		} else if time.Since(flow.LastSeen) > 15*time.Second {
			state = "IDLE"
		}
		routeKind, interfaceName := classifyFlowEgress(flow, sockets)
		confidence := "packet"
		if flow.PID != 0 && flow.FlowEpoch != 0 {
			confidence = "packet+flow-event"
		}
		if flow.PID != 0 && flow.OwnerEvidence == "tcp-lifetime" {
			confidence = "packet+tcp-lifetime"
		}
		result = append(result, Socket{
			Network: flow.Network, LocalIP: flow.LocalIP, LocalPort: flow.LocalPort,
			RemoteIP: flow.RemoteIP, RemotePort: flow.RemotePort, PID: flow.PID,
			Process: name, Path: path, State: state, Bytes: flow.Bytes, Upload: flow.Upload,
			Download: flow.Download, Packets: flow.Packets,
			Confidence: confidence, Captured: true, ObservedAt: flow.LastSeen,
			FirstSeen: flow.FirstSeen, FlowEpoch: flow.FlowEpoch, Direction: flow.Direction,
			RouteKind: routeKind, Interface: interfaceName,
		})
	}
	return result
}

func excludeMonitorTraffic(sockets []Socket, monitorPID uint32, controlPort uint16) []Socket {
	result := make([]Socket, 0, len(sockets))
	for _, socket := range sockets {
		if monitorPID != 0 && socket.PID == monitorPID {
			continue
		}
		if controlPort != 0 && (isLoopback(socket.LocalIP) || isLoopback(socket.RemoteIP)) &&
			(socket.LocalPort == controlPort || socket.RemotePort == controlPort) {
			continue
		}
		result = append(result, socket)
	}
	return result
}

func classifyEgress(interfaceName, destination string) string {
	name := strings.ToLower(interfaceName)
	for _, marker := range []string{"wintun", "wireguard", "tun", "tap", "vpn", "clash", "mihomo", "tailscale", "zerotier", "openvpn", "anyconnect", "proton", "nordlynx", "warp"} {
		if strings.Contains(name, marker) {
			return "observed-tunnel"
		}
	}
	if address, err := netip.ParseAddr(strings.TrimSpace(destination)); err == nil && address.IsLoopback() {
		return "unknown"
	}
	if interfaceName == "" {
		return "unknown"
	}
	// Seeing a physical interface proves where the packet was observed, but
	// cannot prove that the application did not use another proxy first.
	return "observed-interface"
}

func classifyFlowEgress(flow PacketFlow, sockets []Socket) (string, string) {
	if isLoopback(flow.RemoteIP) {
		for _, candidate := range sockets {
			if candidate.State != "LISTEN" || candidate.LocalPort != flow.RemotePort || !isLikelyProxyProcess(candidate.Process) {
				continue
			}
			if !strings.EqualFold(candidate.Network, flow.Network) || (candidate.LocalIP != "" && !sameIP(candidate.LocalIP, flow.RemoteIP) && candidate.LocalIP != "0.0.0.0" && candidate.LocalIP != "::") {
				continue
			}
			return "local-proxy-candidate", "本机入口 → " + candidate.Process
		}
		return "unknown", "本机服务（未确认是代理）"
	}
	return classifyEgress(flow.InterfaceName, flow.RemoteIP), flow.InterfaceName
}

func relatedSocketIDs(row Row, sockets []Socket) map[string]bool {
	ids := map[string]bool{}
	metadata := row.Metadata
	owner, ok := ownerOf(metadata, sockets)
	if !ok || row.PID == 0 || owner.PID != row.PID || !compatibleApplication(row, owner) || owner.ProcessStartedAt.After(row.FirstSeen) || (!owner.FirstSeen.IsZero() && owner.FirstSeen.After(row.FirstSeen)) {
		return ids
	}
	ids[socketID(owner)] = true
	if !strings.EqualFold(metadata.Network, "tcp") || !isLoopback(owner.LocalIP) || !isLoopback(owner.RemoteIP) {
		return ids
	}
	candidates := make([]Socket, 0, 2)
	for _, socket := range sockets {
		if socket.State == "LISTEN" || socket.State == "CLOSED" || socket.State == "IDLE" || socket.LocalPort != owner.RemotePort || socket.RemotePort != owner.LocalPort || socket.PID == 0 || !strings.EqualFold(socket.Network, owner.Network) {
			continue
		}
		if !sameIP(socket.LocalIP, owner.RemoteIP) || !sameIP(socket.RemoteIP, owner.LocalIP) || (!socket.FirstSeen.IsZero() && socket.FirstSeen.After(row.FirstSeen)) {
			continue
		}
		candidates = append(candidates, socket)
	}
	if len(candidates) == 1 {
		ids[socketID(candidates[0])] = true
	}
	return ids
}

func proxyCorePIDs(endpoint string, sockets []Socket) map[uint32]bool {
	result := map[uint32]bool{}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Port() == "" {
		return result
	}
	port := portNumber(Port(parsed.Port()))
	for _, socket := range sockets {
		if socket.State == "LISTEN" && int(socket.LocalPort) == port && socket.PID != 0 && isMihomoCoreProcess(socket.Process) {
			result[socket.PID] = true
		}
	}
	return result
}

func isLikelyProxyProcess(name string) bool {
	name = strings.ToLower(name)
	for _, marker := range []string{"clash", "mihomo", "sing-box", "singbox", "xray", "v2ray", "hysteria", "sslocal", "shadowsocks", "nekoray", "gost", "proxy", "trojan"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

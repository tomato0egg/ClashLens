package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// EgressInventory is local configuration evidence, not an assertion about any
// connection's actual egress, proxy protocol, or selected upstream node.
type EgressInventory struct {
	Supported     bool                 `json:"supported"`
	Message       string               `json:"message"`
	Interfaces    []EgressInterface    `json:"interfaces"`
	DefaultRoutes []EgressDefaultRoute `json:"defaultRoutes"`
	SystemProxies []EgressSystemProxy  `json:"systemProxies"`
	LocalServices []EgressLocalService `json:"localServices"`
}

type EgressInterface struct {
	Index     int      `json:"index"`
	Name      string   `json:"name"`
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses"`
}

type EgressDefaultRoute struct {
	Family         string `json:"family"`
	Destination    string `json:"destination"`
	Gateway        string `json:"gateway"`
	InterfaceIndex uint32 `json:"interfaceIndex"`
	InterfaceName  string `json:"interfaceName"`
	// Metric is the route metric; the interface metric is not included.
	Metric uint32 `json:"metric"`
	Source string `json:"source"`
}

type EgressSystemProxy struct {
	Kind string `json:"kind"`
	// Type is a configuration label or URI scheme, not a verified protocol.
	Type    string `json:"type"`
	Address string `json:"address"`
	// Port is zero when no explicit port was configured.
	Port    uint16 `json:"port"`
	Enabled bool   `json:"enabled"`
	Source  string `json:"source"`
}

type EgressLocalService struct {
	Network        string `json:"network"`
	LocalIP        string `json:"localIP"`
	LocalPort      uint16 `json:"localPort"`
	PID            uint32 `json:"pid"`
	Process        string `json:"process"`
	Path           string `json:"path"`
	ProxyCandidate bool   `json:"proxyCandidate"`
}

const (
	inventoryMaxTableBytes = 4 * 1024 * 1024
	inventoryProxySource   = "WinHttpGetIEProxyConfigForCurrentUser"
	// Windows SDK ipmib.h: DWORD count followed by 14-DWORD rows.
	inventoryIPv4HeaderSize = 4
	inventoryIPv4RowSize    = 56
	// Windows SDK netioapi.h: NET_LUID gives the row and table 8-byte
	// alignment, even on Win32. Do not derive this ABI using Go structs.
	inventoryIPv6HeaderSize = 8
	inventoryIPv6RowSize    = 104
)

func emptyEgressInventory() EgressInventory {
	return EgressInventory{
		Interfaces: []EgressInterface{}, DefaultRoutes: []EgressDefaultRoute{},
		SystemProxies: []EgressSystemProxy{}, LocalServices: []EgressLocalService{},
	}
}

func inventoryLocalServices(sockets []Socket) []EgressLocalService {
	result := make([]EgressLocalService, 0)
	seen := make(map[EgressLocalService]bool)
	for _, socket := range sockets {
		if !strings.EqualFold(socket.Network, "tcp") || socket.State != "LISTEN" || socket.LocalPort == 0 || socket.RemotePort != 0 {
			continue
		}
		local, err := netip.ParseAddr(socket.LocalIP)
		if err != nil {
			continue
		}
		if socket.RemoteIP != "" {
			remote, err := netip.ParseAddr(socket.RemoteIP)
			if err != nil || !remote.IsUnspecified() {
				continue
			}
		}
		service := EgressLocalService{
			Network: "tcp", LocalIP: local.String(), LocalPort: socket.LocalPort,
			PID: socket.PID, Process: socket.Process, Path: socket.Path,
			ProxyCandidate: isLikelyProxyProcess(socket.Process),
		}
		if !seen[service] {
			seen[service] = true
			result = append(result, service)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.LocalPort != b.LocalPort {
			return a.LocalPort < b.LocalPort
		}
		if a.LocalIP != b.LocalIP {
			return a.LocalIP < b.LocalIP
		}
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		if a.Process != b.Process {
			return a.Process < b.Process
		}
		return a.Path < b.Path
	})
	return result
}

func inventoryInterface(iface net.Interface, addresses []net.Addr) EgressInterface {
	result := EgressInterface{Index: iface.Index, Name: iface.Name, Up: iface.Flags&net.FlagUp != 0, Addresses: []string{}}
	for _, address := range addresses {
		if address != nil {
			result.Addresses = append(result.Addresses, address.String())
		}
	}
	sort.Strings(result.Addresses)
	return result
}

func inventoryRouteCount(data []byte, header, row int) (int, error) {
	if len(data) < header || len(data) > inventoryMaxTableBytes {
		return 0, errors.New("默认路由表大小无效或超出 4 MiB 上限")
	}
	count := binary.LittleEndian.Uint32(data[:4])
	// Check before converting to int, which is 32 bits on GOARCH=386.
	if uint64(count) > uint64((len(data)-header)/row) {
		return 0, errors.New("默认路由表已截断")
	}
	return int(count), nil
}

func decodeInventoryIPv4Routes(data []byte) ([]EgressDefaultRoute, error) {
	count, err := inventoryRouteCount(data, inventoryIPv4HeaderSize, inventoryIPv4RowSize)
	if err != nil {
		return nil, err
	}
	result := make([]EgressDefaultRoute, 0)
	for i := 0; i < count; i++ {
		r := data[inventoryIPv4HeaderSize+i*inventoryIPv4RowSize:][:inventoryIPv4RowSize]
		kind := binary.LittleEndian.Uint32(r[20:24])
		index := binary.LittleEndian.Uint32(r[16:20])
		if binary.LittleEndian.Uint32(r[:4]) != 0 || binary.LittleEndian.Uint32(r[4:8]) != 0 || (kind != 3 && kind != 4) || index == 0 {
			continue
		}
		result = append(result, EgressDefaultRoute{
			Family: "ipv4", Destination: "0.0.0.0/0",
			Gateway:        netip.AddrFrom4([4]byte(r[12:16])).String(),
			InterfaceIndex: index, Metric: binary.LittleEndian.Uint32(r[36:40]),
			Source: "GetIpForwardTable",
		})
	}
	return result, nil
}

func decodeInventoryIPv6Routes(data []byte) ([]EgressDefaultRoute, error) {
	count, err := inventoryRouteCount(data, inventoryIPv6HeaderSize, inventoryIPv6RowSize)
	if err != nil {
		return nil, err
	}
	result := make([]EgressDefaultRoute, 0)
	for i := 0; i < count; i++ {
		r := data[inventoryIPv6HeaderSize+i*inventoryIPv6RowSize:][:inventoryIPv6RowSize]
		index := binary.LittleEndian.Uint32(r[8:12])
		// DestinationPrefix begins at 12; its SOCKADDR_IN6 address at 20,
		// prefix length at 40. NextHop begins at 44, address at 52, scope
		// at 68. ValidLifetime is at 76, Metric at 84, Loopback at 92.
		if binary.LittleEndian.Uint16(r[12:14]) != 23 || r[40] != 0 ||
			!netip.AddrFrom16([16]byte(r[20:36])).IsUnspecified() ||
			binary.LittleEndian.Uint16(r[44:46]) != 23 || index == 0 ||
			binary.LittleEndian.Uint32(r[76:80]) == 0 || r[92] != 0 {
			continue
		}
		gateway := netip.AddrFrom16([16]byte(r[52:68]))
		if scope := binary.LittleEndian.Uint32(r[68:72]); scope != 0 {
			gateway = gateway.WithZone(strconv.FormatUint(uint64(scope), 10))
		}
		result = append(result, EgressDefaultRoute{
			Family: "ipv6", Destination: "::/0", Gateway: gateway.String(),
			InterfaceIndex: index, Metric: binary.LittleEndian.Uint32(r[84:88]),
			Source: "GetIpForwardTable2",
		})
	}
	return result, nil
}

func inventorySystemProxies(proxy, pac string, autodetect bool) []EgressSystemProxy {
	result := make([]EgressSystemProxy, 0)
	seen := make(map[EgressSystemProxy]bool)
	for _, entry := range inventoryManualProxyEntries(proxy) {
		configType := ""
		if key, value, found := strings.Cut(entry, "="); found && !strings.ContainsAny(key, ":/@?#") {
			if !inventoryProxyType(key) {
				continue
			}
			configType, entry = strings.ToLower(key), value
		}
		scheme, address, port, ok := inventoryProxyEndpoint(entry)
		if !ok {
			continue
		}
		if configType == "" {
			configType = scheme
		}
		item := EgressSystemProxy{Kind: "manual", Type: configType, Address: address, Port: port, Enabled: true, Source: inventoryProxySource}
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	if scheme, address, port, ok := inventoryProxyEndpoint(strings.TrimSpace(pac)); ok && scheme != "" {
		result = append(result, EgressSystemProxy{Kind: "pac", Type: scheme, Address: address, Port: port, Enabled: true, Source: inventoryProxySource})
	}
	if autodetect {
		result = append(result, EgressSystemProxy{Kind: "autodetect", Enabled: true, Source: inventoryProxySource})
	}
	return result
}

func inventoryManualProxyEntries(proxy string) []string {
	const separators = "; \t\r\n"
	// A delimiter inside userinfo is ambiguous with the Windows proxy-list
	// grammar. Reject the list before splitting so no credential fragment
	// can become a purported hostname. Encoded userinfo remains supported.
	for rest := proxy; ; {
		at := strings.IndexByte(rest, '@')
		if at < 0 {
			break
		}
		userinfo := rest[:at]
		if start := strings.LastIndex(userinfo, "://"); start >= 0 {
			userinfo = userinfo[start+3:]
		}
		if strings.ContainsAny(userinfo, separators) {
			return nil
		}
		rest = rest[at+1:]
	}
	entries := strings.FieldsFunc(proxy, func(r rune) bool { return strings.ContainsRune(separators, r) })
	if strings.ContainsAny(proxy, separators) {
		for _, entry := range entries {
			if start := strings.Index(entry, "://"); start >= 0 {
				entry = entry[start+3:]
			}
			if strings.ContainsAny(entry, "/?#") {
				// Manual proxy lists have no URL-suffix grammar. Fail closed
				// rather than reinterpret a path/query/fragment as a server.
				return nil
			}
		}
	}
	return entries
}

func inventoryProxyType(value string) bool {
	switch strings.ToLower(value) {
	case "http", "https", "ftp", "socks", "socks4", "socks4a", "socks5", "socks5h":
		return true
	}
	return false
}

// Return only structured host/port/type fields. Never return a raw URI or URL
// parse error: either can disclose userinfo, a PAC path, query, or fragment.
func inventoryProxyEndpoint(value string) (scheme, address string, port uint16, ok bool) {
	if value == "" {
		return
	}
	input := value
	if !strings.Contains(input, "://") {
		input = "//" + input
	}
	u, err := url.Parse(input)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "" && !inventoryProxyType(scheme) {
		return "", "", 0, false
	}
	address = u.Hostname()
	if address == "" || strings.ContainsAny(address, "\\/@?#;= \t\r\n") {
		return "", "", 0, false
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", "", 0, false
	}
	if strings.Contains(address, ":") || strings.HasPrefix(u.Host, "[") {
		if _, err := netip.ParseAddr(address); err != nil {
			return "", "", 0, false
		}
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", "", 0, false
		}
		port = uint16(n)
	}
	return scheme, address, port, true
}

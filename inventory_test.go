package main

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"reflect"
	"runtime"
	"testing"
)

func TestInventoryLocalServicesRequireObservedTCPListeners(t *testing.T) {
	sockets := []Socket{
		{Network: "tcp", LocalIP: "0.0.0.0", LocalPort: 8080, State: "LISTEN", PID: 60, Process: "web.exe", Path: `C:\web.exe`},
		{Network: "TCP", LocalIP: "127.0.0.1", LocalPort: 1080, State: "LISTEN", PID: 42, Process: "mihomo.exe", Path: `C:\mihomo.exe`},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 7890, State: "ESTABLISHED", PID: 42, Process: "mihomo.exe"},
		{Network: "udp", LocalIP: "0.0.0.0", LocalPort: 5353, State: "UDP_ENDPOINT", PID: 60},
		{Network: "udp", LocalIP: "0.0.0.0", LocalPort: 7891, State: "LISTEN", PID: 42},
		{Network: "tcp", LocalPort: 7892, State: "LISTEN", PID: 42},
		{Network: "tcp", LocalIP: "not-an-address", LocalPort: 7893, State: "LISTEN", PID: 42},
		{Network: "tcp", LocalIP: "127.0.0.1", State: "LISTEN", PID: 42},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 7894, RemoteIP: "198.51.100.1", RemotePort: 443, State: "LISTEN", PID: 42},
	}
	want := []EgressLocalService{
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 1080, PID: 42, Process: "mihomo.exe", Path: `C:\mihomo.exe`, ProxyCandidate: true},
		{Network: "tcp", LocalIP: "0.0.0.0", LocalPort: 8080, PID: 60, Process: "web.exe", Path: `C:\web.exe`},
	}
	if got := inventoryLocalServices(sockets); !reflect.DeepEqual(got, want) {
		t.Fatalf("only OS TCP listeners are service evidence:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestInventoryLocalServicesPreserveBindAndOwnerIdentity(t *testing.T) {
	sockets := []Socket{
		{Network: "tcp", LocalIP: "0:0:0:0:0:0:0:0", LocalPort: 1080, State: "LISTEN", PID: 7, Process: "proxy.exe"},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 1080, State: "LISTEN", PID: 8},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 1080, State: "LISTEN", PID: 7, Process: "proxy.exe"},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 1080, State: "LISTEN", PID: 7, Process: "proxy.exe"},
		{Network: "tcp", LocalIP: "192.0.2.9", LocalPort: 7890, State: "LISTEN", PID: 0, Path: `C:\unreadable-name.exe`},
	}
	original := append([]Socket(nil), sockets...)
	want := []EgressLocalService{
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 1080, PID: 7, Process: "proxy.exe", ProxyCandidate: true},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 1080, PID: 8},
		{Network: "tcp", LocalIP: "::", LocalPort: 1080, PID: 7, Process: "proxy.exe", ProxyCandidate: true},
		{Network: "tcp", LocalIP: "192.0.2.9", LocalPort: 7890, Path: `C:\unreadable-name.exe`},
	}
	got := inventoryLocalServices(sockets)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("binds and owners must remain distinct, missing metadata must stay missing:\n got: %+v\nwant: %+v", got, want)
	}
	if !reflect.DeepEqual(sockets, original) {
		t.Fatal("inventory changed the shared socket snapshot")
	}
	for i, j := 0, len(sockets)-1; i < j; i, j = i+1, j-1 {
		sockets[i], sockets[j] = sockets[j], sockets[i]
	}
	if reversed := inventoryLocalServices(sockets); !reflect.DeepEqual(reversed, got) {
		t.Fatalf("service order depends on socket enumeration: %+v", reversed)
	}
}

func TestInventoryInterfaceKeepsRealAddressesAndUpFlag(t *testing.T) {
	iface := net.Interface{Index: 7, Name: "Ethernet", Flags: net.FlagUp | net.FlagBroadcast}
	addresses := []net.Addr{
		&net.IPNet{IP: net.ParseIP("2001:db8::7"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("192.0.2.7"), Mask: net.CIDRMask(24, 32)},
	}
	want := EgressInterface{Index: 7, Name: "Ethernet", Up: true, Addresses: []string{"192.0.2.7/24", "2001:db8::7/64"}}
	if got := inventoryInterface(iface, addresses); !reflect.DeepEqual(got, want) {
		t.Fatalf("incorrect interface evidence: %+v", got)
	}
	down := inventoryInterface(net.Interface{Index: 9, Name: "Disconnected"}, nil)
	if down.Up || down.Addresses == nil || len(down.Addresses) != 0 {
		t.Fatalf("down interface must not acquire an address or up flag: %+v", down)
	}
}

func TestInventoryIPv4RoutesFilterDefaultPrefixAndDecodeNetworkOrder(t *testing.T) {
	// SDK MIB_IPFORWARDTABLE: 4-byte count, then 56-byte DWORD rows.
	b := make([]byte, 4+5*56)
	binary.LittleEndian.PutUint32(b, 5)
	for i := 0; i < 5; i++ {
		r := b[4+i*56 : 4+(i+1)*56]
		binary.LittleEndian.PutUint32(r[16:20], uint32(7+i))
		binary.LittleEndian.PutUint32(r[20:24], 4)
	}
	// 0.0.0.0/8 is not a default route.
	b[4+4] = 255
	r := b[4+56 : 4+2*56]
	copy(r[12:16], []byte{192, 0, 2, 1})
	binary.LittleEndian.PutUint32(r[16:20], 70000)
	binary.LittleEndian.PutUint32(r[36:40], 50)
	r = b[4+2*56 : 4+3*56]
	binary.LittleEndian.PutUint32(r[20:24], 3) // Valid on-link route.
	binary.LittleEndian.PutUint32(r[36:40], 10)
	r = b[4+3*56 : 4+4*56]
	binary.LittleEndian.PutUint32(r[20:24], 2) // Invalid route.
	r = b[4+4*56 : 4+5*56]
	binary.LittleEndian.PutUint32(r[16:20], 0) // No usable interface identity.
	got, err := decodeInventoryIPv4Routes(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []EgressDefaultRoute{
		{Family: "ipv4", Destination: "0.0.0.0/0", Gateway: "192.0.2.1", InterfaceIndex: 70000, Metric: 50, Source: "GetIpForwardTable"},
		{Family: "ipv4", Destination: "0.0.0.0/0", Gateway: "0.0.0.0", InterfaceIndex: 9, Metric: 10, Source: "GetIpForwardTable"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("IPv4 default route evidence is incorrect:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestInventoryIPv6RoutesRespectSDKAlignmentAndScopedGateway(t *testing.T) {
	// NET_LUID aligns Table[0] to byte 8. Rows are 104 bytes on Windows,
	// including Win32, irrespective of Go's uint64 alignment on 386.
	b := make([]byte, 8+7*104)
	binary.LittleEndian.PutUint32(b, 7)
	copy(b[4:8], []byte{0xde, 0xad, 0xbe, 0xef})
	for i := 0; i < 7; i++ {
		r := b[8+i*104 : 8+(i+1)*104]
		binary.LittleEndian.PutUint64(r[0:8], 0x1122334455667788)
		binary.LittleEndian.PutUint32(r[8:12], uint32(6+i))
		binary.LittleEndian.PutUint16(r[12:14], 23) // Destination SOCKADDR_INET.
		binary.LittleEndian.PutUint16(r[44:46], 23) // Next-hop SOCKADDR_INET.
		binary.LittleEndian.PutUint32(r[76:80], 0xffffffff)
	}
	b[8+40] = 64 // ::/64 must not be called a default route.
	r := b[8+104 : 8+2*104]
	copy(r[52:68], net.ParseIP("fe80::1").To16())
	binary.LittleEndian.PutUint32(r[68:72], 7)
	binary.LittleEndian.PutUint32(r[84:88], 25)
	r = b[8+2*104 : 8+3*104]
	binary.LittleEndian.PutUint32(r[84:88], 10)
	r = b[8+3*104 : 8+4*104]
	binary.LittleEndian.PutUint32(r[76:80], 0) // Expired route.
	r = b[8+4*104 : 8+5*104]
	binary.LittleEndian.PutUint16(r[12:14], 2) // Wrong address family.
	r = b[8+5*104 : 8+6*104]
	r[92] = 1 // Loopback route.
	r = b[8+6*104 : 8+7*104]
	binary.LittleEndian.PutUint16(r[44:46], 2) // Not an IPv6 next hop.
	got, err := decodeInventoryIPv6Routes(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []EgressDefaultRoute{
		{Family: "ipv6", Destination: "::/0", Gateway: "fe80::1%7", InterfaceIndex: 7, Metric: 25, Source: "GetIpForwardTable2"},
		{Family: "ipv6", Destination: "::/0", Gateway: "::", InterfaceIndex: 8, Metric: 10, Source: "GetIpForwardTable2"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("IPv6 ABI, scope or metric was decoded incorrectly:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestInventoryRouteDecodersRejectTruncatedAndOverflowingTables(t *testing.T) {
	tests := []struct {
		name   string
		decode func([]byte) ([]EgressDefaultRoute, error)
		header int
		row    int
	}{
		{"ipv4", decodeInventoryIPv4Routes, 4, 56},
		{"ipv6", decodeInventoryIPv6Routes, 8, 104},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			empty := make([]byte, tt.header)
			if got, err := tt.decode(empty); err != nil || got == nil || len(got) != 0 {
				t.Fatalf("empty native table must produce []: %+v, %v", got, err)
			}
			truncated := make([]byte, tt.header+tt.row-1)
			binary.LittleEndian.PutUint32(truncated, 1)
			overflow := make([]byte, tt.header)
			binary.LittleEndian.PutUint32(overflow, 0xffffffff)
			for _, b := range [][]byte{nil, empty[:tt.header-1], truncated, overflow} {
				if got, err := tt.decode(b); err == nil || len(got) != 0 {
					t.Fatalf("invalid table produced evidence: %+v, %v", got, err)
				}
			}
		})
	}
}

func TestInventorySystemProxiesExposeOnlyConfiguredHostPortAndType(t *testing.T) {
	proxy := "http=http://alice:password@127.0.0.1:7890;https=[::1]:7891;socks=socks5://bob:password@192.0.2.1:1080"
	pac := "https://alice:password@config.example:8443/token-in-path/proxy.pac?token=secret#secret"
	want := []EgressSystemProxy{
		{Source: "WinHttpGetIEProxyConfigForCurrentUser", Kind: "manual", Type: "http", Address: "127.0.0.1", Port: 7890, Enabled: true},
		{Source: "WinHttpGetIEProxyConfigForCurrentUser", Kind: "manual", Type: "https", Address: "::1", Port: 7891, Enabled: true},
		{Source: "WinHttpGetIEProxyConfigForCurrentUser", Kind: "manual", Type: "socks", Address: "192.0.2.1", Port: 1080, Enabled: true},
		{Source: "WinHttpGetIEProxyConfigForCurrentUser", Kind: "pac", Type: "https", Address: "config.example", Port: 8443, Enabled: true},
		{Source: "WinHttpGetIEProxyConfigForCurrentUser", Kind: "autodetect", Enabled: true},
	}
	if got := inventorySystemProxies(proxy, pac, true); !reflect.DeepEqual(got, want) {
		t.Fatalf("proxy evidence must redact credentials and URL tokens without guessing endpoints or protocol:\n got: %+v\nwant: %+v", got, want)
	}
	if got := inventorySystemProxies("", "", false); got == nil || len(got) != 0 {
		t.Fatalf("disabled configuration must produce zero entries: %+v", got)
	}
	want = []EgressSystemProxy{{Source: "WinHttpGetIEProxyConfigForCurrentUser", Kind: "pac", Type: "https", Address: "config.example", Enabled: true}}
	if got := inventorySystemProxies("", "https://config.example/pac?token=secret", false); !reflect.DeepEqual(got, want) {
		t.Fatalf("PAC must not imply a discovered proxy server or default port: %+v", got)
	}
}

func TestInventoryProxyRedactionRejectsInvalidEndpointsAndKeepsExplicitPorts(t *testing.T) {
	tests := []struct {
		name  string
		proxy string
		pac   string
		want  []EgressSystemProxy
	}{
		{"bare host", "proxy.example", "", []EgressSystemProxy{{Kind: "manual", Address: "proxy.example", Enabled: true, Source: "WinHttpGetIEProxyConfigForCurrentUser"}}},
		{"URI type", "socks5://user:secret@proxy.example:1080", "", []EgressSystemProxy{{Kind: "manual", Type: "socks5", Address: "proxy.example", Port: 1080, Enabled: true, Source: "WinHttpGetIEProxyConfigForCurrentUser"}}},
		{"IPv6 and URL secret", "http://user:secret@[2001:db8::1]:8080/?api_key=secret", "", []EgressSystemProxy{{Kind: "manual", Type: "http", Address: "2001:db8::1", Port: 8080, Enabled: true, Source: "WinHttpGetIEProxyConfigForCurrentUser"}}},
		{"multiple fallback hosts", "proxy1.example:8080 proxy2.example:8081", "", []EgressSystemProxy{
			{Kind: "manual", Address: "proxy1.example", Port: 8080, Enabled: true, Source: "WinHttpGetIEProxyConfigForCurrentUser"},
			{Kind: "manual", Address: "proxy2.example", Port: 8081, Enabled: true, Source: "WinHttpGetIEProxyConfigForCurrentUser"},
		}},
		{"invalid port", "http=proxy.example:65536;https=proxy.example:password", "", []EgressSystemProxy{}},
		{"invalid URI", "http://user:secret@[broken:8080", "https://user:secret@[broken/token", []EgressSystemProxy{}},
		{"credential without host", "http://user:secret@/path?token=secret", "", []EgressSystemProxy{}},
		{"invalid assignment", "secret-token=proxy.example:8080", "", []EgressSystemProxy{}},
		{"semicolon in credentials", "http://alice:private;credential@proxy.example:8080", "", []EgressSystemProxy{}},
		{"URL query is not another proxy", "http://proxy.example:8080/?token=private;credential", "", []EgressSystemProxy{}},
		{"URL path is not another proxy", "http://proxy.example:8080/private;credential", "", []EgressSystemProxy{}},
		{"URL fragment is not another proxy", "http://proxy.example:8080/#token private-credential", "", []EgressSystemProxy{}},
		{"brackets require IPv6", "http://[invalid]:8080", "", []EgressSystemProxy{}},
		{"empty explicit port", "proxy.example:", "", []EgressSystemProxy{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := inventorySystemProxies(tt.proxy, tt.pac, false); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("only valid configured endpoint fields may escape redaction:\n got: %+v\nwant: %+v", got, tt.want)
			}
		})
	}
}

func TestInventoryNonWindowsIsUnsupportedWithJSONArrayFields(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("non-Windows contract")
	}
	got := nativeEgressInventory([]Socket{{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 1080, State: "LISTEN", Process: "proxy.exe"}})
	if got.Supported || got.Message == "" {
		t.Fatalf("unsupported platform must be explicit: %+v", got)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"interfaces", "defaultRoutes", "systemProxies", "localServices"} {
		if string(fields[key]) != "[]" {
			t.Fatalf("%s must serialize as an empty array, got %s", key, b)
		}
	}
}

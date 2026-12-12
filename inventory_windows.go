//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

var (
	inventoryIPHelper         = syscall.NewLazyDLL("iphlpapi.dll")
	inventoryGetForwardTable  = inventoryIPHelper.NewProc("GetIpForwardTable")
	inventoryGetForwardTable2 = inventoryIPHelper.NewProc("GetIpForwardTable2")
	inventoryFreeMIBTable     = inventoryIPHelper.NewProc("FreeMibTable")
	inventoryGetIEProxyConfig = syscall.NewLazyDLL("winhttp.dll").NewProc("WinHttpGetIEProxyConfigForCurrentUser")
	inventoryKernel           = syscall.NewLazyDLL("kernel32.dll")
	inventoryGlobalFree       = inventoryKernel.NewProc("GlobalFree")
	inventoryGlobalSize       = inventoryKernel.NewProc("GlobalSize")
)

func nativeEgressInventory(sockets []Socket) EgressInventory {
	result := emptyEgressInventory()
	result.Supported = true
	result.LocalServices = inventoryLocalServices(sockets)
	issues := make([]string, 0)
	interfaces, err := net.Interfaces()
	if err != nil {
		issues = append(issues, "网络接口采集失败："+err.Error())
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			issues = append(issues, fmt.Sprintf("接口 %d 地址采集失败", iface.Index))
		}
		result.Interfaces = append(result.Interfaces, inventoryInterface(iface, addresses))
	}
	sort.Slice(result.Interfaces, func(i, j int) bool { return result.Interfaces[i].Index < result.Interfaces[j].Index })
	for _, query := range []struct {
		family string
		read   func() ([]EgressDefaultRoute, error)
	}{{"IPv4", inventoryWindowsIPv4Routes}, {"IPv6", inventoryWindowsIPv6Routes}} {
		routes, err := query.read()
		if err != nil {
			issues = append(issues, query.family+" 默认路由："+err.Error())
			continue
		}
		result.DefaultRoutes = append(result.DefaultRoutes, routes...)
	}
	names := make(map[uint32]string, len(result.Interfaces))
	for _, iface := range result.Interfaces {
		if iface.Index > 0 {
			names[uint32(iface.Index)] = iface.Name
		}
	}
	for i := range result.DefaultRoutes {
		result.DefaultRoutes[i].InterfaceName = names[result.DefaultRoutes[i].InterfaceIndex]
	}
	sort.Slice(result.DefaultRoutes, func(i, j int) bool {
		a, b := result.DefaultRoutes[i], result.DefaultRoutes[j]
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		if a.InterfaceIndex != b.InterfaceIndex {
			return a.InterfaceIndex < b.InterfaceIndex
		}
		if a.Metric != b.Metric {
			return a.Metric < b.Metric
		}
		return a.Gateway < b.Gateway
	})
	proxies, err := inventoryWindowsSystemProxies()
	if proxies != nil {
		result.SystemProxies = proxies
	}
	if err != nil {
		issues = append(issues, "当前用户系统代理配置："+err.Error())
	}
	result.Message = "Windows 本机配置证据；不确认连接实际走向、代理协议或节点"
	if len(issues) > 0 {
		result.Message = "partial：" + strings.Join(issues, "；") + "；" + result.Message
	}
	return result
}

func inventoryWindowsIPv4Routes() ([]EgressDefaultRoute, error) {
	if err := inventoryGetForwardTable.Find(); err != nil {
		return nil, errors.New("GetIpForwardTable 不可用")
	}
	var size uint32
	status, _, _ := inventoryGetForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if status != 0 && status != 122 { // ERROR_INSUFFICIENT_BUFFER
		return nil, fmt.Errorf("GetIpForwardTable 错误 %d", status)
	}
	for attempt := 0; attempt < 3; attempt++ {
		if size < inventoryIPv4HeaderSize || size > inventoryMaxTableBytes {
			return nil, errors.New("默认路由表大小无效或超出 4 MiB 上限")
		}
		buf := make([]byte, int(size))
		status, _, _ = inventoryGetForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if status == 122 {
			continue
		}
		if status != 0 {
			return nil, fmt.Errorf("GetIpForwardTable 错误 %d", status)
		}
		if uint64(size) > uint64(len(buf)) {
			return nil, errors.New("GetIpForwardTable 返回大小无效")
		}
		return decodeInventoryIPv4Routes(buf[:int(size)])
	}
	return nil, errors.New("默认路由表连续变化，已达到 3 次读取上限")
}

func inventoryWindowsIPv6Routes() ([]EgressDefaultRoute, error) {
	if err := inventoryFreeMIBTable.Find(); err != nil {
		return nil, errors.New("FreeMibTable 不可用")
	}
	if err := inventoryGetForwardTable2.Find(); err != nil {
		return nil, errors.New("GetIpForwardTable2 不可用")
	}
	var table unsafe.Pointer
	status, _, _ := inventoryGetForwardTable2.Call(23, uintptr(unsafe.Pointer(&table))) // AF_INET6
	if table != nil {
		defer inventoryFreeMIBTable.Call(uintptr(table))
	}
	if status != 0 {
		return nil, fmt.Errorf("GetIpForwardTable2 错误 %d", status)
	}
	if table == nil {
		return nil, errors.New("GetIpForwardTable2 返回空指针")
	}
	count := binary.LittleEndian.Uint32(unsafe.Slice((*byte)(table), 4))
	if uint64(count) > uint64((inventoryMaxTableBytes-inventoryIPv6HeaderSize)/inventoryIPv6RowSize) {
		return nil, errors.New("IPv6 默认路由表超出 4 MiB 上限")
	}
	size := inventoryIPv6HeaderSize + int(count)*inventoryIPv6RowSize
	return decodeInventoryIPv6Routes(unsafe.Slice((*byte)(table), size))
}

// BOOL is 4 bytes. Go inserts the required padding before pointer fields on
// 64-bit Windows; on Win32 the structure is 16 bytes, on Win64 32 bytes.
type inventoryIEProxyConfig struct {
	AutoDetect    int32
	AutoConfigURL *uint16
	Proxy         *uint16
	ProxyBypass   *uint16
}

func inventoryWindowsSystemProxies() ([]EgressSystemProxy, error) {
	for _, proc := range []*syscall.LazyProc{inventoryGetIEProxyConfig, inventoryGlobalFree, inventoryGlobalSize} {
		if err := proc.Find(); err != nil {
			return nil, errors.New("WinHTTP 配置 API 或全局内存 API 不可用")
		}
	}
	var config inventoryIEProxyConfig
	ok, _, lastError := inventoryGetIEProxyConfig.Call(uintptr(unsafe.Pointer(&config)))
	// The API allocates each non-null string separately; this includes the
	// bypass list, whose contents are deliberately never returned or logged.
	defer func() {
		for _, value := range []*uint16{config.AutoConfigURL, config.Proxy, config.ProxyBypass} {
			if value != nil {
				inventoryGlobalFree.Call(uintptr(unsafe.Pointer(value)))
			}
		}
	}()
	if ok == 0 {
		return nil, fmt.Errorf("WinHttpGetIEProxyConfigForCurrentUser 失败（%v）", lastError)
	}
	proxy, proxyError := inventoryWindowsProxyString(config.Proxy)
	pac, pacError := inventoryWindowsProxyString(config.AutoConfigURL)
	result := inventorySystemProxies(proxy, pac, config.AutoDetect != 0)
	manualFound, pacFound := false, false
	for _, item := range result {
		manualFound = manualFound || item.Kind == "manual"
		pacFound = pacFound || item.Kind == "pac"
	}
	if strings.TrimSpace(proxy) != "" && !manualFound {
		proxyError = errors.New("手动代理地址格式不支持或存在歧义，已省略")
	}
	if strings.TrimSpace(pac) != "" && !pacFound {
		pacError = errors.New("PAC 地址无法安全表示，已省略")
	}
	return result, errors.Join(proxyError, pacError)
}

func inventoryWindowsProxyString(value *uint16) (string, error) {
	if value == nil {
		return "", nil
	}
	// GlobalSize prevents slicing beyond the allocation. Cap UTF-16 input at
	// 32 Ki code units; fail closed rather than truncate a credential or URL.
	size, _, _ := inventoryGlobalSize.Call(uintptr(unsafe.Pointer(value)))
	if size < 2 || size > 32768*2 || size%2 != 0 {
		return "", errors.New("代理配置字符串大小无效或超出上限")
	}
	units := unsafe.Slice(value, int(size/2))
	for i, unit := range units {
		if unit == 0 {
			return syscall.UTF16ToString(units[:i]), nil
		}
	}
	return "", errors.New("代理配置字符串缺少终止符")
}

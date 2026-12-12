//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	windivertLayerNetwork          = 0
	windivertLayerFlow             = 2
	windivertFlagSniff             = 0x0001
	windivertFlagReadOnly          = 0x0004
	windivertEventFlowEstablished  = 1
	windivertEventFlowDeleted      = 2
	windivertOutboundMask          = 1 << 17
	windivertIPv6Mask              = 1 << 20
	windivertErrorOperationAborted = syscall.Errno(995)
	windivertErrorInvalidHandle    = syscall.Errno(6)
)

type windivertAddress struct {
	Timestamp int64
	Flags     uint32
	Reserved  uint32
	Data      [64]byte
}

type windivertDLL struct {
	dll      *syscall.DLL
	open     *syscall.Proc
	recv     *syscall.Proc
	shutdown *syscall.Proc
	close    *syscall.Proc
}

type windivertCollector struct {
	mu          sync.RWMutex
	dll         *windivertDLL
	network     uintptr
	flow        uintptr
	aggregator  *FlowAggregator
	owners      *FlowOwners
	pending     *PendingPackets
	resolveStop chan struct{}
	status      CaptureStatus
	started     bool
	stopOnce    sync.Once
	receivers   sync.WaitGroup
	packets     atomic.Int64
}

func newPacketCollector() PacketCollector {
	return &windivertCollector{
		aggregator:  NewFlowAggregator(10 * time.Minute),
		owners:      NewFlowOwners(),
		pending:     NewPendingPackets(150*time.Millisecond, 8192),
		resolveStop: make(chan struct{}),
		status:      CaptureStatus{State: "starting", Interfaces: []string{}},
	}
}

func (c *windivertCollector) Start(ctx context.Context) CaptureStatus {
	c.mu.Lock()
	if c.started {
		status := c.status
		c.mu.Unlock()
		return status
	}
	c.started = true
	c.mu.Unlock()
	dll, err := loadWinDivertDLL()
	if err != nil {
		c.setStatus(CaptureStatus{State: "unavailable", Message: err.Error(), Interfaces: []string{}, PermissionRequired: false})
		return c.Status()
	}
	// SNIFF keeps the original packet in the normal network path. READ_ONLY
	// alone would still make a NETWORK handle divert and consume packets.
	network, networkErr := openWinDivert(dll, "true", windivertLayerNetwork, windivertFlagSniff|windivertFlagReadOnly)
	flow, flowErr := openWinDivert(dll, "true", windivertLayerFlow, windivertFlagSniff|windivertFlagReadOnly)
	if networkErr != nil && flowErr != nil {
		message, permission := windivertErrorMessage(networkErr, flowErr)
		c.setStatus(CaptureStatus{State: "unavailable", Message: message, Interfaces: []string{}, PermissionRequired: permission, Diagnostics: windivertDiagnostics()})
		if dll.dll != nil {
			_ = dll.dll.Release()
		}
		return c.Status()
	}
	c.mu.Lock()
	c.dll, c.network, c.flow = dll, network, flow
	c.mu.Unlock()
	status := CaptureStatus{Supported: true, State: "partial", Message: "系统抓包已启动，正在关联应用和出口", Interfaces: []string{}}
	if networkErr == nil && flowErr == nil {
		status.State = "complete"
		status.Message = "系统级流量采集已启动；仅显示连接元数据和流量统计"
	} else if networkErr != nil {
		status.Message = "流量包采集不可用，当前只关联连接建立事件：" + networkErr.Error()
	} else {
		status.Message = "应用进程关联不可用，流量仍会显示但应用可能待识别：" + flowErr.Error()
	}
	if networkErr != nil || flowErr != nil {
		status.Diagnostics = windivertDiagnostics()
	}
	c.setStatus(status)
	if networkErr == nil {
		c.receivers.Add(2)
		go c.receiveNetwork(ctx)
		go c.resolvePackets(ctx)
	}
	if flowErr == nil {
		c.receivers.Add(1)
		go c.receiveFlow(ctx)
	}
	return c.Status()
}

func (c *windivertCollector) Snapshot() ([]PacketFlow, CaptureStatus) {
	c.mu.RLock()
	status := c.status
	c.mu.RUnlock()
	flows := c.aggregator.Snapshot(time.Now(), interfaceNameMap())
	observedInterfaces := make(map[string]bool)
	for i := range flows {
		if flows[i].Upload > 0 && flows[i].InterfaceName != "" {
			observedInterfaces[flows[i].InterfaceName] = true
		}
	}
	status.Packets = c.packets.Load()
	status.EvictedFlows = c.aggregator.Evicted()
	if status.EvictedFlows > 0 {
		if status.State == "complete" {
			status.State = "partial"
		}
		status.Message += fmt.Sprintf("；流量记录达到容量上限，已淘汰 %d 条较旧记录以保留新连接", status.EvictedFlows)
	}
	status.Interfaces = make([]string, 0, len(observedInterfaces))
	for name := range observedInterfaces {
		status.Interfaces = append(status.Interfaces, name)
	}
	sort.Strings(status.Interfaces)
	return flows, status
}

func (c *windivertCollector) Status() CaptureStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	status := c.status
	status.Interfaces = append([]string{}, status.Interfaces...)
	return status
}

func (c *windivertCollector) Stop() {
	c.stopOnce.Do(func() {
		close(c.resolveStop)
		c.mu.RLock()
		dll, network, flow := c.dll, c.network, c.flow
		c.mu.RUnlock()
		if dll == nil {
			return
		}
		for _, handle := range []uintptr{network, flow} {
			if handle != 0 && handle != ^uintptr(0) {
				_, _, _ = dll.shutdown.Call(handle, 1)
			}
		}
		c.receivers.Wait()
		for _, handle := range []uintptr{network, flow} {
			if handle != 0 && handle != ^uintptr(0) {
				_, _, _ = dll.close.Call(handle)
			}
		}
		if dll.dll != nil {
			_ = dll.dll.Release()
		}
	})
}

func (c *windivertCollector) setStatus(status CaptureStatus) {
	c.mu.Lock()
	c.status = status
	c.mu.Unlock()
}

func loadWinDivertDLL() (*windivertDLL, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("无法确定 WinDivert 运行目录：%w", err)
	}
	path := filepath.Join(filepath.Dir(executable), "WinDivert.dll")
	dll, err := syscall.LoadDLL(path)
	if err != nil {
		return nil, fmt.Errorf("未找到系统抓包运行时 WinDivert.dll（%s）；请重新解压完整安装包", path)
	}
	find := func(name string) (*syscall.Proc, error) {
		proc, findErr := dll.FindProc(name)
		if findErr != nil {
			_ = dll.Release()
			return nil, fmt.Errorf("WinDivert.dll 缺少 %s：%w", name, findErr)
		}
		return proc, nil
	}
	open, err := find("WinDivertOpen")
	if err != nil {
		return nil, err
	}
	recv, err := find("WinDivertRecv")
	if err != nil {
		return nil, err
	}
	shutdown, err := find("WinDivertShutdown")
	if err != nil {
		return nil, err
	}
	closeProc, err := find("WinDivertClose")
	if err != nil {
		return nil, err
	}
	return &windivertDLL{dll: dll, open: open, recv: recv, shutdown: shutdown, close: closeProc}, nil
}

func openWinDivert(dll *windivertDLL, filter string, layer, flags uint32) (uintptr, error) {
	filterPtr, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return 0, err
	}
	handle, _, callErr := dll.open.Call(uintptr(unsafe.Pointer(filterPtr)), uintptr(layer), 0, uintptr(flags))
	if handle != 0 && handle != ^uintptr(0) {
		return handle, nil
	}
	if callErr == nil || callErr == syscall.Errno(0) {
		callErr = syscall.GetLastError()
	}
	return 0, callErr
}

func (c *windivertCollector) receiveNetwork(ctx context.Context) {
	defer c.receivers.Done()
	buffer := make([]byte, 65535)
	consecutiveErrors := 0
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		c.mu.RLock()
		dll, handle := c.dll, c.network
		c.mu.RUnlock()
		if dll == nil || handle == 0 {
			return
		}
		var length uint32
		var address windivertAddress
		ok, _, callErr := dll.recv.Call(handle, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), uintptr(unsafe.Pointer(&length)), uintptr(unsafe.Pointer(&address)))
		if ok == 0 {
			if isStopError(callErr) {
				return
			}
			c.recordError(callErr)
			consecutiveErrors++
			if consecutiveErrors >= 10 {
				return
			}
			if consecutiveErrors >= 3 {
				time.Sleep(time.Duration(min(consecutiveErrors, 10)) * 10 * time.Millisecond)
			}
			continue
		}
		consecutiveErrors = 0
		outbound := address.Flags&windivertOutboundMask != 0
		interfaceIndex := binary.LittleEndian.Uint32(address.Data[:4])
		if observation, parsed := parseIPPacket(buffer[:length], outbound, interfaceIndex); parsed {
			c.packets.Add(1)
			observation.CaptureTick = address.Timestamp
			loopback := address.Flags&(1<<18) != 0
			if !c.pending.Add(observation, loopback, time.Now()) {
				// Preserve real traffic under sustained load. It may remain
				// unassociated rather than blocking the driver's receive loop.
				for _, endpoint := range c.owners.Observe(observation, loopback) {
					c.aggregator.Add(endpoint)
				}
			}
		}
	}
}

func (c *windivertCollector) resolvePackets(ctx context.Context) {
	defer c.receivers.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.resolveStop:
			return
		case now := <-ticker.C:
			for _, observation := range c.pending.Drain(now, c.owners, nativeTCPPacketOwners) {
				c.aggregator.Add(observation)
			}
		}
	}
}

func (c *windivertCollector) receiveFlow(ctx context.Context) {
	defer c.receivers.Done()
	consecutiveErrors := 0
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		c.mu.RLock()
		dll, handle := c.dll, c.flow
		c.mu.RUnlock()
		if dll == nil || handle == 0 {
			return
		}
		var length uint32
		var address windivertAddress
		ok, _, callErr := dll.recv.Call(handle, 0, 0, uintptr(unsafe.Pointer(&length)), uintptr(unsafe.Pointer(&address)))
		if ok == 0 {
			if isStopError(callErr) {
				return
			}
			c.recordError(callErr)
			consecutiveErrors++
			if consecutiveErrors >= 10 {
				return
			}
			if consecutiveErrors >= 3 {
				time.Sleep(time.Duration(min(consecutiveErrors, 10)) * 10 * time.Millisecond)
			}
			continue
		}
		consecutiveErrors = 0
		if address.Flags&0xff != windivertLayerFlow {
			continue
		}
		event := (address.Flags >> 8) & 0xff
		flow, parsed := decodeWinDivertFlow(address)
		if !parsed {
			continue
		}
		if event == windivertEventFlowDeleted {
			flow.CaptureTick = address.Timestamp
			c.owners.Delete(flow)
			c.aggregator.Close(flow)
		} else if event == windivertEventFlowEstablished {
			flow.CaptureTick = address.Timestamp
			flow.Process, flow.Path = nativeProcessInfoAt(flow.PID, flow.CaptureTick)
			c.owners.Set(flow)
		}
	}
}

func decodeWinDivertFlow(address windivertAddress) (PacketObservation, bool) {
	return decodeWinDivertFlowData(address.Flags, address.Data[:])
}

func interfaceNames() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return []string{}
	}
	result := make([]string, 0, len(interfaces))
	for _, iface := range interfaces {
		result = append(result, fmt.Sprintf("%d · %s", iface.Index, iface.Name))
	}
	return result
}

func interfaceNameMap() map[uint32]string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return map[uint32]string{}
	}
	result := make(map[uint32]string, len(interfaces))
	for _, iface := range interfaces {
		result[uint32(iface.Index)] = iface.Name
	}
	return result
}

func (c *windivertCollector) recordError(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	if c.status.State == "complete" || c.status.State == "partial" {
		c.status.State = "partial"
		c.status.Message = "系统抓包接收出现错误：" + err.Error()
	}
	c.mu.Unlock()
}

func isStopError(err error) bool {
	return errors.Is(err, windivertErrorOperationAborted) || errors.Is(err, windivertErrorInvalidHandle) || strings.Contains(strings.ToLower(fmt.Sprint(err)), "operation aborted")
}

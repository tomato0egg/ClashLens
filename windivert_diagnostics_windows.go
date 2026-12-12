//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// All queries are read-only. In particular, a shared WinDivert service is
// never stopped, deleted, or reconfigured as an automatic repair.
func windivertDiagnostics() []string {
	lines := []string{}
	if executable, err := os.Executable(); err == nil {
		directory := filepath.Dir(executable)
		lines = append(lines, "运行时目录："+directory)
		for _, name := range []string{"WinDivert.dll", "WinDivert64.sys"} {
			if info, err := os.Stat(filepath.Join(directory, name)); err == nil && info.Mode().IsRegular() {
				lines = append(lines, fmt.Sprintf("%s：存在，%d 字节", name, info.Size()))
			} else {
				lines = append(lines, fmt.Sprintf("%s：无法读取（%v）", name, err))
			}
		}
	}
	var token syscall.Token
	process, processErr := syscall.GetCurrentProcess()
	if err := syscall.OpenProcessToken(process, syscall.TOKEN_QUERY, &token); processErr == nil && err == nil {
		var elevated, size uint32
		err = syscall.GetTokenInformation(token, 20, (*byte)(unsafe.Pointer(&elevated)), 4, &size) // TokenElevation
		token.Close()
		if err == nil {
			lines = append(lines, fmt.Sprintf("当前核心已提升权限：%t", elevated != 0))
		}
	}
	deviceQuery := syscall.NewLazyDLL("kernel32.dll").NewProc("QueryDosDeviceW")
	if deviceQuery.Find() == nil {
		name, _ := syscall.UTF16PtrFromString("WinDivert")
		buffer := make([]uint16, 4096)
		size, _, err := deviceQuery.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
		if size == 0 {
			lines = append(lines, "WinDivert 设备映射不可读："+windivertErrorDetail(err))
		} else {
			lines = append(lines, "WinDivert 设备映射："+syscall.UTF16ToString(buffer))
		}
	}
	advapi := syscall.NewLazyDLL("advapi32.dll")
	managerOpen := advapi.NewProc("OpenSCManagerW")
	serviceOpen := advapi.NewProc("OpenServiceW")
	query := advapi.NewProc("QueryServiceStatusEx")
	closeHandle := advapi.NewProc("CloseServiceHandle")
	for _, proc := range []*syscall.LazyProc{managerOpen, serviceOpen, query, closeHandle} {
		if err := proc.Find(); err != nil {
			return append(lines, "服务查询 API 不可用："+err.Error())
		}
	}
	manager, _, err := managerOpen.Call(0, 0, 1) // SC_MANAGER_CONNECT
	if manager == 0 {
		return append(lines, "无法读取服务管理器："+windivertErrorDetail(err))
	}
	defer closeHandle.Call(manager)
	for _, name := range []string{"WinDivert", "BFE"} {
		serviceName, _ := syscall.UTF16PtrFromString(name)
		service, _, err := serviceOpen.Call(manager, uintptr(unsafe.Pointer(serviceName)), 4) // SERVICE_QUERY_STATUS
		if service == 0 {
			lines = append(lines, name+" 服务无法读取："+windivertErrorDetail(err))
			continue
		}
		var status [9]uint32 // SERVICE_STATUS_PROCESS
		var size uint32
		ok, _, err := query.Call(service, 0, uintptr(unsafe.Pointer(&status[0])), unsafe.Sizeof(status), uintptr(unsafe.Pointer(&size)))
		closeHandle.Call(service)
		if ok == 0 {
			lines = append(lines, name+" 服务状态读取失败："+windivertErrorDetail(err))
		} else {
			states := map[uint32]string{1: "STOPPED", 2: "START_PENDING", 3: "STOP_PENDING", 4: "RUNNING", 5: "CONTINUE_PENDING", 6: "PAUSE_PENDING", 7: "PAUSED"}
			lines = append(lines, fmt.Sprintf("%s 服务：%s (%d)，Win32ExitCode=%d，ServiceExitCode=%d", name, states[status[1]], status[1], status[3], status[4]))
		}
	}
	keyPath, _ := syscall.UTF16PtrFromString(`SYSTEM\CurrentControlSet\Services\WinDivert`)
	var key syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, keyPath, 0, syscall.KEY_QUERY_VALUE, &key); err == nil {
		defer syscall.RegCloseKey(key)
		valueName, _ := syscall.UTF16PtrFromString("ImagePath")
		var kind, size uint32
		if syscall.RegQueryValueEx(key, valueName, nil, &kind, nil, &size) == nil && size > 0 && size <= 32768 && size%2 == 0 && (kind == syscall.REG_SZ || kind == syscall.REG_EXPAND_SZ) {
			value := make([]uint16, size/2)
			if syscall.RegQueryValueEx(key, valueName, nil, &kind, (*byte)(unsafe.Pointer(&value[0])), &size) == nil {
				lines = append(lines, "WinDivert 服务 ImagePath："+syscall.UTF16ToString(value))
			}
		}
	}
	return lines
}

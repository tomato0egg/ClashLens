//go:build !windows

package main

func nativeCollect() ([]Socket, NativeStatus) {
	return nil, NativeStatus{Supported: false, State: "unavailable", Message: "此构建仅提供 Clash API 观察；系统进程关联需要 Windows 版"}
}

func nativeProcessInfo(uint32) (string, string) { return "", "" }

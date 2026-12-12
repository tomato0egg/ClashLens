//go:build !windows

package main

func nativeProcessInfoAt(pid uint32, captureTick int64) (string, string) {
	return nativeProcessInfo(pid)
}

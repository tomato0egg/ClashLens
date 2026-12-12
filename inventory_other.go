//go:build !windows

package main

func nativeEgressInventory(sockets []Socket) EgressInventory {
	result := emptyEgressInventory()
	result.Message = "本机构建不支持 Windows 出口配置清单"
	return result
}

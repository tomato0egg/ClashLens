package main

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
)

func windivertErrorMessage(networkErr, flowErr error) (string, bool) {
	details := []string{}
	permission := false
	seen := map[syscall.Errno]bool{}
	for _, err := range []error{networkErr, flowErr} {
		var code syscall.Errno
		if !errors.As(err, &code) || seen[code] {
			continue
		}
		seen[code] = true
		switch code {
		case 5:
			permission = true
			details = append(details, "ERROR_ACCESS_DENIED：访问被拒绝，请确认管理员权限及系统访问策略")
		case 2, 3:
			details = append(details, "驱动文件或服务路径不存在，请核对完整运行时目录与服务 ImagePath")
		case 55, 433, 1167:
			details = append(details, "驱动设备不存在或未就绪；仅凭此错误无法确定原因，请核对下方驱动服务状态及 Windows 系统/CodeIntegrity 事件")
		case 577:
			details = append(details, "ERROR_INVALID_IMAGE_HASH：Windows 未接受驱动签名，请查看 CodeIntegrity 事件")
		case 654:
			details = append(details, "ERROR_DRIVER_FAILED_PRIOR_UNLOAD：已加载的 WinDivert 驱动版本不兼容，请核对其他使用它的软件")
		case 1275:
			details = append(details, "ERROR_DRIVER_BLOCKED：系统阻止驱动加载，请查看安全软件或系统策略记录")
		case 1753:
			details = append(details, "EPT_S_NOT_REGISTERED：请核对 Base Filtering Engine（BFE）服务是否运行")
		}
	}
	if len(details) == 0 {
		details = append(details, "请按原始错误编号核对驱动与 Windows 系统事件")
	}
	return fmt.Sprintf("系统抓包启动失败：网络层：%s；进程流层：%s。%s。", windivertErrorDetail(networkErr), windivertErrorDetail(flowErr), strings.Join(details, "；")), permission
}

func windivertErrorDetail(err error) string {
	if err == nil {
		return "可用"
	}
	var code syscall.Errno
	if !errors.As(err, &code) {
		return err.Error()
	}
	names := map[syscall.Errno]string{5: "ERROR_ACCESS_DENIED", 55: "ERROR_DEV_NOT_EXIST", 433: "ERROR_NO_SUCH_DEVICE", 577: "ERROR_INVALID_IMAGE_HASH", 654: "ERROR_DRIVER_FAILED_PRIOR_UNLOAD", 1167: "ERROR_DEVICE_NOT_CONNECTED", 1275: "ERROR_DRIVER_BLOCKED", 1753: "EPT_S_NOT_REGISTERED"}
	return fmt.Sprintf("%v（Win32 %d %s）", err, uint32(code), names[code])
}

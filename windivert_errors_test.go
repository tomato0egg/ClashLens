package main

import (
	"fmt"
	"strings"
	"syscall"
	"testing"
)

func TestWinDivertMissingDeviceReportsCodeWithoutClaimingPermissionFailure(t *testing.T) {
	message, permission := windivertErrorMessage(syscall.Errno(433), fmt.Errorf("flow open: %w", syscall.Errno(433)))
	if permission || !strings.Contains(message, "433") || !strings.Contains(message, "ERROR_NO_SUCH_DEVICE") || !strings.Contains(message, "设备") {
		t.Fatalf("missing device must retain its code and distinguish it from access denied: %q, permission=%v", message, permission)
	}
	if strings.Contains(message, "请以管理员身份运行") {
		t.Fatalf("device failure must not be diagnosed as lack of elevation: %q", message)
	}
}

func TestWinDivertAccessDeniedUsesErrorCodeRatherThanMessageLanguage(t *testing.T) {
	message, permission := windivertErrorMessage(fmt.Errorf("open: %w", syscall.Errno(5)), syscall.Errno(5))
	if !permission || !strings.Contains(message, "ERROR_ACCESS_DENIED") || !strings.Contains(message, "管理员") {
		t.Fatalf("access-denied code must identify permission requirement in every OS language: %q, permission=%v", message, permission)
	}
}

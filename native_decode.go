package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

func decodeTable(data []byte, family int, udp bool) ([]Socket, error) {
	if len(data) < 4 {
		return nil, errors.New("系统连接表头不完整")
	}
	size := 24
	if udp {
		size = 12
	}
	if family == 23 {
		size = 56
		if udp {
			size = 28
		}
	}
	count := int(binary.LittleEndian.Uint32(data))
	if count > (len(data)-4)/size {
		return nil, errors.New("系统连接表已截断")
	}
	rows := make([]Socket, 0, count)
	u32 := func(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
	port := func(b []byte) uint16 { return binary.BigEndian.Uint16(b[:2]) }
	for i := 0; i < count; i++ {
		r := data[4+i*size : 4+(i+1)*size]
		s := Socket{Network: "tcp"}
		if udp {
			s.Network = "udp"
			s.State = "UDP_ENDPOINT"
		}
		if family == 2 {
			a := 0
			if !udp {
				a = 4
			}
			s.LocalIP = netip.AddrFrom4([4]byte(r[a : a+4])).String()
			s.LocalPort = port(r[a+4:])
			if udp {
				s.PID = u32(r[8:])
			} else {
				s.RemoteIP = netip.AddrFrom4([4]byte(r[12:16])).String()
				s.RemotePort = port(r[16:])
				s.PID = u32(r[20:])
				s.State = tcpState(u32(r))
			}
		} else if family == 23 {
			s.LocalIP = netip.AddrFrom16([16]byte(r[:16])).String()
			s.LocalPort = port(r[20:])
			if udp {
				s.PID = u32(r[24:])
			} else {
				s.RemoteIP = netip.AddrFrom16([16]byte(r[24:40])).String()
				s.RemotePort = port(r[44:])
				s.State = tcpState(u32(r[48:]))
				s.PID = u32(r[52:])
			}
		} else {
			return nil, errors.New("不支持的地址族")
		}
		rows = append(rows, s)
	}
	return rows, nil
}

func tcpState(n uint32) string {
	states := []string{"UNKNOWN", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"}
	if int(n) < len(states) {
		return states[n]
	}
	return "UNKNOWN"
}

type NativeStatus struct {
	Supported bool   `json:"supported"`
	State     string `json:"state"`
	Message   string `json:"message"`
	Count     int    `json:"count"`
	Limited   int    `json:"limited"`
}

func summarizeNativeStatus(expected, succeeded, limited int, errs []string) NativeStatus {
	status := NativeStatus{Limited: limited}
	switch {
	case succeeded == 0:
		status.State = "unavailable"
		status.Message = strings.Join(errs, "；")
		if status.Message == "" {
			status.Message = "Windows 连接表不可用"
		}
	case succeeded < expected || limited > 0:
		status.Supported = true
		status.State = "partial"
		status.Message = strings.Join(errs, "；")
		if limited > 0 {
			if status.Message != "" {
				status.Message += "；"
			}
			status.Message += "部分进程路径不可读，可尝试以管理员身份运行"
		}
		if status.Message == "" {
			status.Message = "部分 Windows 连接表不可用"
		}
	default:
		status.Supported = true
		status.State = "complete"
		status.Message = "Windows TCP / UDP 连接表已接入"
	}
	return status
}

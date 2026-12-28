//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	maxNetstatRows          = 4096
	afInet                  = 2
	afInet6                 = 23
	tcpTableOwnerPidAll     = 5
	udpTableOwnerPid        = 1
	errorInsufficientBuffer = 122
)

var (
	netIphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = netIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = netIphlpapi.NewProc("GetExtendedUdpTable")
)

func runNetstat(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	procCache := make(map[uint32]string)
	var conns []*pb.ConnectionInfo
	truncated := false
	add := func(rows []*pb.ConnectionInfo) {
		for _, c := range rows {
			if len(conns) >= maxNetstatRows {
				truncated = true
				return
			}
			c.ProcessName = windowsProcessName(c.GetPid(), procCache)
			conns = append(conns, c)
		}
	}
	if buf, err := readIPHelperTable(procGetExtendedTcpTable, afInet, tcpTableOwnerPidAll); err == nil {
		add(parseWindowsTCP4(buf))
	}
	if buf, err := readIPHelperTable(procGetExtendedTcpTable, afInet6, tcpTableOwnerPidAll); err == nil {
		add(parseWindowsTCP6(buf))
	}
	if buf, err := readIPHelperTable(procGetExtendedUdpTable, afInet, udpTableOwnerPid); err == nil {
		add(parseWindowsUDP4(buf))
	}
	if buf, err := readIPHelperTable(procGetExtendedUdpTable, afInet6, udpTableOwnerPid); err == nil {
		add(parseWindowsUDP6(buf))
	}
	sort.SliceStable(conns, func(i, j int) bool {
		if conns[i].GetProtocol() != conns[j].GetProtocol() {
			return conns[i].GetProtocol() < conns[j].GetProtocol()
		}
		if conns[i].GetLocalPort() != conns[j].GetLocalPort() {
			return conns[i].GetLocalPort() < conns[j].GetLocalPort()
		}
		return conns[i].GetRemoteAddress() < conns[j].GetRemoteAddress()
	})
	return capabilityResult{
		msg:      &pb.NetstatResult{Connections: conns, Truncated: truncated},
		typeName: "cyberstrike.v1.NetstatResult",
	}, nil
}

func readIPHelperTable(proc *windows.LazyProc, af, tableClass uint32) ([]byte, error) {
	var size uint32
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(tableClass), 0)
	if r != errorInsufficientBuffer && r != 0 {
		return nil, syscall.Errno(r)
	}
	if size == 0 {
		return nil, nil
	}
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		r, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0,
			uintptr(af), uintptr(tableClass), 0)
		if r == 0 {
			return buf[:size], nil
		}
		if r != errorInsufficientBuffer {
			return nil, syscall.Errno(r)
		}
	}
	return nil, errors.New("iphlpapi table size kept growing")
}

// Layouts (all fields little-endian DWORDs; addresses are raw network-order
// bytes and ports are network-order 16-bit values in the first two bytes):
//
//	MIB_TCPROW_OWNER_PID:    state(0) localAddr(4) localPort(8) remoteAddr(12) remotePort(16) pid(20)          size 24
//	MIB_TCP6ROW_OWNER_PID:   localAddr(0..15) localScope(16) localPort(20) remoteAddr(24..39) remoteScope(40) remotePort(44) state(48) pid(52)  size 56
//	MIB_UDPROW_OWNER_PID:    localAddr(0) localPort(4) pid(8)                                                    size 12
//	MIB_UDP6ROW_OWNER_PID:   localAddr(0..15) localScope(16) localPort(20) pid(24)                               size 28

func parseWindowsTCP4(buf []byte) []*pb.ConnectionInfo {
	const rowSize = 24
	if len(buf) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	var out []*pb.ConnectionInfo
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]
		out = append(out, &pb.ConnectionInfo{
			Protocol:      "tcp",
			LocalAddress:  net.IP(row[4:8]).String(),
			LocalPort:     uint32(binary.BigEndian.Uint16(row[8:10])),
			RemoteAddress: net.IP(row[12:16]).String(),
			RemotePort:    uint32(binary.BigEndian.Uint16(row[16:18])),
			State:         windowsTCPState(binary.LittleEndian.Uint32(row[0:4])),
			Pid:           binary.LittleEndian.Uint32(row[20:24]),
		})
	}
	return out
}

func parseWindowsTCP6(buf []byte) []*pb.ConnectionInfo {
	const rowSize = 56
	if len(buf) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	var out []*pb.ConnectionInfo
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]
		out = append(out, &pb.ConnectionInfo{
			Protocol:      "tcp6",
			LocalAddress:  net.IP(row[0:16]).String(),
			LocalPort:     uint32(binary.BigEndian.Uint16(row[20:22])),
			RemoteAddress: net.IP(row[24:40]).String(),
			RemotePort:    uint32(binary.BigEndian.Uint16(row[44:46])),
			State:         windowsTCPState(binary.LittleEndian.Uint32(row[48:52])),
			Pid:           binary.LittleEndian.Uint32(row[52:56]),
		})
	}
	return out
}

func parseWindowsUDP4(buf []byte) []*pb.ConnectionInfo {
	const rowSize = 12
	if len(buf) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	var out []*pb.ConnectionInfo
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]
		out = append(out, &pb.ConnectionInfo{
			Protocol:      "udp",
			LocalAddress:  net.IP(row[0:4]).String(),
			LocalPort:     uint32(binary.BigEndian.Uint16(row[4:6])),
			RemoteAddress: "0.0.0.0",
			State:         "UNCONN",
			Pid:           binary.LittleEndian.Uint32(row[8:12]),
		})
	}
	return out
}

func parseWindowsUDP6(buf []byte) []*pb.ConnectionInfo {
	const rowSize = 28
	if len(buf) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	var out []*pb.ConnectionInfo
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]
		out = append(out, &pb.ConnectionInfo{
			Protocol:      "udp6",
			LocalAddress:  net.IP(row[0:16]).String(),
			LocalPort:     uint32(binary.BigEndian.Uint16(row[20:22])),
			RemoteAddress: "::",
			State:         "UNCONN",
			Pid:           binary.LittleEndian.Uint32(row[24:28]),
		})
	}
	return out
}

func windowsTCPState(state uint32) string {
	switch state {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTEN"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RECV"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	case 12:
		return "DELETE_TCB"
	default:
		return "UNKNOWN"
	}
}

func windowsProcessName(pid uint32, cache map[uint32]string) string {
	if pid == 0 {
		return ""
	}
	if name, ok := cache[pid]; ok {
		return name
	}
	name := ""
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == nil {
		buf := make([]uint16, 512)
		size := uint32(len(buf))
		if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err == nil {
			full := windows.UTF16ToString(buf[:size])
			if idx := strings.LastIndexAny(full, `\/`); idx >= 0 {
				full = full[idx+1:]
			}
			name = full
		}
		_ = windows.CloseHandle(h)
	}
	cache[pid] = name
	return name
}

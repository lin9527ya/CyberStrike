//go:build linux

package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const maxNetstatRows = 4096

type procNetRow struct {
	protocol   string
	localIP    string
	localPort  uint32
	remoteIP   string
	remotePort uint32
	state      string
	inode      string
}

type socketOwner struct {
	pid  uint32
	name string
}

func runNetstat(ctx context.Context) (capabilityResult, error) {
	sources := []struct{ path, protocol string }{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp6"},
		{"/proc/net/udp", "udp"},
		{"/proc/net/udp6", "udp6"},
	}
	var rows []procNetRow
	for _, src := range sources {
		if err := ctx.Err(); err != nil {
			return capabilityResult{}, err
		}
		data, err := os.ReadFile(src.path)
		if err != nil {
			continue
		}
		rows = append(rows, parseProcNet(string(data), src.protocol)...)
	}
	inodes := make(map[string]struct{})
	for _, r := range rows {
		if r.inode != "" && r.inode != "0" {
			inodes[r.inode] = struct{}{}
		}
	}
	owners := mapSocketOwners(ctx, inodes)

	conns := make([]*pb.ConnectionInfo, 0, len(rows))
	truncated := false
	for _, r := range rows {
		if len(conns) >= maxNetstatRows {
			truncated = true
			break
		}
		c := &pb.ConnectionInfo{
			Protocol: r.protocol, LocalAddress: r.localIP, LocalPort: r.localPort,
			RemoteAddress: r.remoteIP, RemotePort: r.remotePort, State: r.state,
		}
		if owner, ok := owners[r.inode]; ok {
			c.Pid = owner.pid
			c.ProcessName = owner.name
		}
		conns = append(conns, c)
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

// parseProcNet parses a /proc/net/{tcp,tcp6,udp,udp6} table. Addresses in
// these files are hex words in host (little-endian) byte order per 32-bit
// group; ports are big-endian hex.
func parseProcNet(content, protocol string) []procNetRow {
	var out []procNetRow
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		if fields[0] == "sl" {
			continue
		}
		localIP, localPort, ok := parseProcNetAddr(fields[1])
		if !ok {
			continue
		}
		remoteIP, remotePort, ok := parseProcNetAddr(fields[2])
		if !ok {
			continue
		}
		out = append(out, procNetRow{
			protocol: protocol, localIP: localIP, localPort: localPort,
			remoteIP: remoteIP, remotePort: remotePort,
			state: procNetState(protocol, fields[3]), inode: fields[9],
		})
	}
	return out
}

func parseProcNetAddr(field string) (string, uint32, bool) {
	addrHex, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return "", 0, false
	}
	port64, err := strconv.ParseUint(portHex, 16, 32)
	if err != nil {
		return "", 0, false
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil {
		return "", 0, false
	}
	switch len(raw) {
	case 4:
		reverseBytes(raw)
	case 16:
		for i := 0; i < 16; i += 4 {
			reverseBytes(raw[i : i+4])
		}
	default:
		return "", 0, false
	}
	return net.IP(raw).String(), uint32(port64), true
}

func reverseBytes(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

func procNetState(protocol, code string) string {
	if strings.HasPrefix(protocol, "udp") && code == "07" {
		return "UNCONN"
	}
	v, err := strconv.ParseUint(code, 16, 32)
	if err != nil {
		return strings.ToUpper(code)
	}
	switch v {
	case 0x01:
		return "ESTABLISHED"
	case 0x02:
		return "SYN_SENT"
	case 0x03:
		return "SYN_RECV"
	case 0x04:
		return "FIN_WAIT1"
	case 0x05:
		return "FIN_WAIT2"
	case 0x06:
		return "TIME_WAIT"
	case 0x07:
		return "CLOSE"
	case 0x08:
		return "CLOSE_WAIT"
	case 0x09:
		return "LAST_ACK"
	case 0x0A:
		return "LISTEN"
	case 0x0B:
		return "CLOSING"
	case 0x0C:
		return "NEW_SYN_RECV"
	default:
		return fmt.Sprintf("0x%02X", v)
	}
}

// mapSocketOwners resolves socket inodes to owning PIDs by scanning
// /proc/<pid>/fd/* symlinks. Unreadable processes (different user, exited)
// are simply skipped.
func mapSocketOwners(ctx context.Context, inodes map[string]struct{}) map[string]socketOwner {
	owners := make(map[string]socketOwner)
	if len(inodes) == 0 {
		return owners
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	scanned := 0
	for _, entry := range entries {
		if len(owners) >= len(inodes) {
			break
		}
		if err := ctx.Err(); err != nil {
			return owners
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		scanned++
		if scanned > 8192 {
			break
		}
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		name := ""
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inode := link[len("socket:[") : len(link)-1]
			if _, wanted := inodes[inode]; !wanted {
				continue
			}
			if _, exists := owners[inode]; exists {
				continue
			}
			if name == "" {
				if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
					name = strings.TrimSpace(string(raw))
				}
			}
			owners[inode] = socketOwner{pid: uint32(pid), name: name}
		}
	}
	return owners
}

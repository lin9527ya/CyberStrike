//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func platformProcessList(ctx context.Context) (capabilityResult, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return capabilityResult{}, err
	}
	var procs []*pb.ProcessInfo
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return capabilityResult{}, err
		}
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		info, err := readProcess(pid)
		if err != nil {
			continue
		}
		procs = append(procs, info)
		if len(procs) >= 4096 {
			break
		}
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].GetPid() < procs[j].GetPid() })
	return capabilityResult{
		msg: &pb.ProcessListResult{Processes: procs}, typeName: "cyberstrike.v1.ProcessListResult",
	}, nil
}

func readProcess(pid int) (*pb.ProcessInfo, error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil, err
	}
	s := string(stat)
	open := strings.IndexByte(s, '(')
	closeIdx := strings.LastIndexByte(s, ')')
	if open < 0 || closeIdx <= open {
		return nil, errors.New("malformed /proc stat")
	}
	name := s[open+1 : closeIdx]
	rest := strings.Fields(s[closeIdx+1:])
	if len(rest) < 2 {
		return nil, errors.New("malformed /proc stat fields")
	}
	ppid, _ := strconv.Atoi(rest[1])

	var uid uint32
	if status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					v, _ := strconv.Atoi(fields[1])
					uid = uint32(v)
				}
				break
			}
		}
	}
	cmdline := ""
	if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		cmdline = strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " "))
		if len(cmdline) > 512 {
			cmdline = cmdline[:512]
		}
	}
	return &pb.ProcessInfo{
		Pid: uint32(pid), Ppid: uint32(ppid), Name: name, Uid: uid, Cmdline: cmdline,
	}, nil
}

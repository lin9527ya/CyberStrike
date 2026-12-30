package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/capability"
)

func runProcessControl(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	action, err := stringParam(params, "action", "")
	if err != nil {
		return capabilityResult{}, err
	}
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "kill", "force_kill", "suspend", "resume":
	default:
		return capabilityResult{}, fmt.Errorf("%w: unsupported process action %q", errInvalidParams, action)
	}
	pid, err := int64Param(params, "pid", 0)
	if err != nil {
		return capabilityResult{}, err
	}
	if pid < 1 || pid > 0x7fffffff {
		return capabilityResult{}, fmt.Errorf("%w: pid must be a positive 32-bit integer", errInvalidParams)
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return processControlPlatform(ctx, uint32(pid), action)
}

func runServiceEnum(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return serviceEnumPlatform(ctx)
}

func runRegistryWrite(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	hive, err := stringParam(params, "hive", "")
	if err != nil {
		return capabilityResult{}, err
	}
	regPath, err := stringParam(params, "path", "")
	if err != nil {
		return capabilityResult{}, err
	}
	name, err := stringParam(params, "name", "")
	if err != nil {
		return capabilityResult{}, err
	}
	value, err := stringParam(params, "value", "")
	if err != nil {
		return capabilityResult{}, err
	}
	valueType, err := stringParam(params, "value_type", "string")
	if err != nil {
		return capabilityResult{}, err
	}
	hive = strings.ToUpper(strings.TrimSpace(hive))
	regPath = strings.TrimSpace(regPath)
	name = strings.TrimSpace(name)
	valueType = strings.ToLower(strings.TrimSpace(valueType))
	if valueType == "" {
		valueType = "string"
	}
	if hive != "HKLM" && hive != "HKCU" {
		return capabilityResult{}, fmt.Errorf("%w: hive must be HKLM or HKCU", errInvalidParams)
	}
	if regPath == "" || len(regPath) > 512 || strings.ContainsAny(regPath, "\x00\r\n") {
		return capabilityResult{}, fmt.Errorf("%w: invalid registry path", errInvalidParams)
	}
	if name == "" || len(name) > 255 || strings.ContainsAny(name, "\x00\r\n\\") {
		return capabilityResult{}, fmt.Errorf("%w: invalid registry value name", errInvalidParams)
	}
	if len(value) > 65535 || strings.ContainsRune(value, 0) {
		return capabilityResult{}, fmt.Errorf("%w: invalid registry value", errInvalidParams)
	}
	switch valueType {
	case "string", "expand_string":
	case "dword":
		if _, err := strconv.ParseUint(strings.TrimSpace(value), 0, 32); err != nil {
			return capabilityResult{}, fmt.Errorf("%w: dword value must parse as uint32", errInvalidParams)
		}
	case "qword":
		if _, err := strconv.ParseUint(strings.TrimSpace(value), 0, 64); err != nil {
			return capabilityResult{}, fmt.Errorf("%w: qword value must parse as uint64", errInvalidParams)
		}
	default:
		return capabilityResult{}, fmt.Errorf("%w: unsupported value_type %q", errInvalidParams, valueType)
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return registryWritePlatform(ctx, hive, regPath, name, valueType, value)
}

func runRegistryDelete(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	hive, err := stringParam(params, "hive", "")
	if err != nil {
		return capabilityResult{}, err
	}
	regPath, err := stringParam(params, "path", "")
	if err != nil {
		return capabilityResult{}, err
	}
	name, err := stringParam(params, "name", "")
	if err != nil {
		return capabilityResult{}, err
	}
	hive = strings.ToUpper(strings.TrimSpace(hive))
	regPath = strings.TrimSpace(regPath)
	name = strings.TrimSpace(name)
	if hive != "HKLM" && hive != "HKCU" {
		return capabilityResult{}, fmt.Errorf("%w: hive must be HKLM or HKCU", errInvalidParams)
	}
	if regPath == "" || len(regPath) > 512 || strings.ContainsAny(regPath, "\x00\r\n") {
		return capabilityResult{}, fmt.Errorf("%w: invalid registry path", errInvalidParams)
	}
	if name == "" || len(name) > 255 || strings.ContainsAny(name, "\x00\r\n\\") {
		return capabilityResult{}, fmt.Errorf("%w: invalid registry value name", errInvalidParams)
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return registryDeletePlatform(ctx, hive, regPath, name)
}

func runPortScan(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	cidr, err := stringParam(params, "cidr", "")
	if err != nil {
		return capabilityResult{}, err
	}
	portsSpec, err := stringParam(params, "ports", "")
	if err != nil {
		return capabilityResult{}, err
	}
	timeoutMs, err := int64Param(params, "timeout_ms", 300)
	if err != nil {
		return capabilityResult{}, err
	}
	if timeoutMs < 50 {
		timeoutMs = 50
	}
	if timeoutMs > 3000 {
		timeoutMs = 3000
	}
	concurrency, err := int64Param(params, "concurrency", 8)
	if err != nil {
		return capabilityResult{}, err
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > 32 {
		concurrency = 32
	}
	maxHosts, err := int64Param(params, "max_hosts", 16)
	if err != nil {
		return capabilityResult{}, err
	}
	if maxHosts < 1 {
		maxHosts = 1
	}
	if maxHosts > capability.MaxScanHosts {
		maxHosts = capability.MaxScanHosts
	}
	hosts, err := capability.ExpandScanTargets(cidr, int(maxHosts))
	if err != nil {
		return capabilityResult{}, fmt.Errorf("%w: %v", errInvalidParams, err)
	}
	ports, err := capability.ParsePortSpec(portsSpec)
	if err != nil {
		return capabilityResult{}, fmt.Errorf("%w: %v", errInvalidParams, err)
	}
	type scanJob struct {
		host string
		port uint16
	}
	jobs := make([]scanJob, 0, len(hosts)*len(ports))
	for _, h := range hosts {
		for _, p := range ports {
			jobs = append(jobs, scanJob{host: h, port: p})
		}
	}
	open := make([]bool, len(jobs))
	jobCh := make(chan int)
	var wg sync.WaitGroup
	workers := int(concurrency)
	if workers > len(jobs) {
		workers = len(jobs)
	}
	started := time.Now()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobCh {
				if ctx.Err() != nil {
					return
				}
				job := jobs[idx]
				dialCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
				conn, derr := (&net.Dialer{}).DialContext(dialCtx, "tcp", net.JoinHostPort(job.host, strconv.Itoa(int(job.port))))
				cancel()
				if derr == nil && conn != nil {
					open[idx] = true
					_ = conn.Close()
				}
			}
		}()
	}
	for idx := range jobs {
		if ctx.Err() != nil {
			break
		}
		select {
		case jobCh <- idx:
		case <-ctx.Done():
		}
	}
	close(jobCh)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	results := make([]map[string]any, 0)
	for idx, isOpen := range open {
		if isOpen {
			results = append(results, map[string]any{"host": jobs[idx].host, "port": int(jobs[idx].port)})
		}
	}
	sort.Slice(results, func(i, j int) bool {
		hi, _ := results[i]["host"].(string)
		hj, _ := results[j]["host"].(string)
		if hi == hj {
			pi, _ := results[i]["port"].(int)
			pj, _ := results[j]["port"].(int)
			return pi < pj
		}
		return hi < hj
	})
	return bytesPayloadResult("port_scan", map[string]any{
		"supported":       true,
		"cidr":            strings.TrimSpace(cidr),
		"hosts_scanned":   len(hosts),
		"ports_scanned":   len(ports),
		"attempts":        len(jobs),
		"open":            results,
		"count":           len(results),
		"timeout_ms":      timeoutMs,
		"concurrency":     int(concurrency),
		"duration_ms":     time.Since(started).Milliseconds(),
		"bounded_targets": hosts,
	})
}

func runScreenshot(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	maxW, err := int64Param(params, "max_width", 1280)
	if err != nil {
		return capabilityResult{}, err
	}
	maxH, err := int64Param(params, "max_height", 720)
	if err != nil {
		return capabilityResult{}, err
	}
	if maxW < 160 {
		maxW = 160
	}
	if maxW > 1920 {
		maxW = 1920
	}
	if maxH < 120 {
		maxH = 120
	}
	if maxH > 1080 {
		maxH = 1080
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return screenshotPlatform(ctx, int(maxW), int(maxH))
}

func runClipboard(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	action, err := stringParam(params, "action", "")
	if err != nil {
		return capabilityResult{}, err
	}
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "get" && action != "set" {
		return capabilityResult{}, fmt.Errorf("%w: action must be get or set", errInvalidParams)
	}
	text, err := stringParam(params, "text", "")
	if err != nil {
		return capabilityResult{}, err
	}
	if action == "set" {
		if text == "" || len(text) > 65536 || strings.ContainsRune(text, 0) {
			return capabilityResult{}, fmt.Errorf("%w: text must be 1..65536 bytes without NUL", errInvalidParams)
		}
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return clipboardPlatform(ctx, action, text)
}

func runTokenImpersonate(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	pid, err := int64Param(params, "pid", 0)
	if err != nil {
		return capabilityResult{}, err
	}
	if pid < 1 || pid > 0x7fffffff {
		return capabilityResult{}, fmt.Errorf("%w: pid must be a positive 32-bit integer", errInvalidParams)
	}
	action, err := stringParam(params, "action", "impersonate")
	if err != nil {
		return capabilityResult{}, err
	}
	action = strings.ToLower(strings.TrimSpace(action))
	if action == "" {
		action = "impersonate"
	}
	if action != "impersonate" && action != "revert" {
		return capabilityResult{}, fmt.Errorf("%w: action must be impersonate or revert", errInvalidParams)
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return tokenImpersonatePlatform(ctx, uint32(pid), action)
}

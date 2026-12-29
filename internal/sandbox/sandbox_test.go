//go:build linux

package sandbox

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSandboxSuccessTimeoutAndCrash(t *testing.T) {
	ctx := context.Background()
	res := Run(ctx, Options{Path: "/bin/sh", Args: []string{"-c", "echo sandbox-ok"}, Timeout: 2 * time.Second,
		NetworkIsolate: true, CPUSeconds: 2, OpenFiles: 32, CoreLimitZero: true})
	if !res.Passed() || !strings.Contains(string(res.Stdout), "sandbox-ok") || !res.NetworkNS || !res.RlimitsApplied {
		t.Fatalf("success run = %+v", res)
	}

	crash := Run(ctx, Options{Path: "/bin/sh", Args: []string{"-c", "echo boom >&2; kill -SEGV $$"}, Timeout: 2 * time.Second})
	if crash.Passed() || crash.Signal == 0 {
		t.Fatalf("crash not detected: %+v", crash)
	}
	diag := crash.Diagnostic()
	if !strings.Contains(diag, "signal") || !strings.Contains(diag, "boom") {
		t.Fatalf("crash diagnostic = %q", diag)
	}

	timeout := Run(ctx, Options{Path: "/bin/sh", Args: []string{"-c", "sleep 5"}, Timeout: 150 * time.Millisecond})
	if !timeout.TimedOut || timeout.Passed() {
		t.Fatalf("timeout not detected: %+v", timeout)
	}
	if !strings.Contains(timeout.Diagnostic(), "timeout") {
		t.Fatalf("timeout diagnostic = %q", timeout.Diagnostic())
	}
}

func TestSandboxFailsClosedWithoutIsolationHelpers(t *testing.T) {
	origPath := os.Getenv("PATH")
	t.Cleanup(func() { _ = os.Setenv("PATH", origPath) })
	if err := os.Setenv("PATH", "/nonexistent-sandbox-tools"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res := Run(ctx, Options{Path: "/bin/true", NetworkIsolate: true, Timeout: time.Second})
	if res.Passed() || !strings.Contains(res.StartError, "unshare not found") {
		t.Fatalf("missing unshare did not fail closed: %+v", res)
	}
	res = Run(ctx, Options{Path: "/bin/true", CPUSeconds: 1, Timeout: time.Second})
	if res.Passed() || !strings.Contains(res.StartError, "prlimit not found") {
		t.Fatalf("missing prlimit did not fail closed: %+v", res)
	}
}

func TestSandboxNetworkIsolationHasNoExternalInterfaces(t *testing.T) {
	res := Run(context.Background(), Options{
		Path: "/bin/sh", Args: []string{"-c", "cat /proc/net/dev"}, Timeout: 2 * time.Second,
		NetworkIsolate: true, CPUSeconds: 2, OpenFiles: 32, CoreLimitZero: true,
	})
	if !res.Passed() || !res.NetworkNS {
		t.Fatalf("network-isolated run failed: %+v", res)
	}
	out := string(res.Stdout)
	if !strings.Contains(out, "lo:") {
		t.Fatalf("loopback missing from isolated namespace: %s", out)
	}
	for _, iface := range []string{"eth0", "eth1", "ens", "enp", "wlan", "docker", "veth"} {
		if strings.Contains(out, iface) {
			t.Fatalf("isolated namespace still exposes external interface %q: %s", iface, out)
		}
	}
}

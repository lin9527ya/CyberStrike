//go:build linux && amd64

package main

import (
	"bytes"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestProtectTextRangesSleepEncryptsAndRestores(t *testing.T) {
	page := unix.Getpagesize()
	length := page * 2
	mem, err := unix.Mmap(-1, 0, length, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	defer unix.Munmap(mem)
	original := bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3}, length/4)
	copy(mem, original)
	base := uintptr(unsafe.Pointer(&mem[0]))
	done := make(chan error, 1)
	go func() {
		done <- protectTextRangesSleep([]textRange{{start: base, length: uintptr(length)}}, 120)
	}()
	time.Sleep(40 * time.Millisecond)
	// While the protected sleep is in progress the page must be read-only
	// ciphertext, not the original code bytes.
	mid := unsafe.Slice((*byte)(unsafe.Pointer(base)), 16)
	if bytes.Equal(mid, original[:16]) {
		t.Fatalf("text range was not encrypted during protected sleep")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("protectTextRangesSleep: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("protected sleep timed out")
	}
	after := unsafe.Slice((*byte)(unsafe.Pointer(base)), length)
	if !bytes.Equal(after, original) {
		t.Fatalf("text range was not restored after protected sleep")
	}
	// Restored page must be executable again (PROT_READ|PROT_EXEC).
	if err := unix.Mprotect(mem, unix.PROT_READ|unix.PROT_EXEC); err != nil {
		t.Fatalf("restored text range is not executable/RX: %v", err)
	}
}

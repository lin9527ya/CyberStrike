//go:build linux

// Package memlock allocates byte buffers outside the Go heap, locks them in
// RAM and wipes them on destroy. It is used for KEK/DEK material so the bytes
// are not copied by the garbage collector and cannot be swapped or coredumped.
package memlock

import (
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// Buffer is a page-aligned locked memory region.
type Buffer struct {
	mem  []byte // full mapping, page-aligned length
	n    int    // requested logical length
	dead bool
}

// New allocates a locked buffer of at least n bytes (rounded up to a page).
func New(n int) (*Buffer, error) {
	if n <= 0 {
		return nil, errors.New("memlock: size must be positive")
	}
	page := os.Getpagesize()
	if n > math.MaxInt-page {
		return nil, errors.New("memlock: size overflow")
	}
	size := (n + page - 1) &^ (page - 1)
	mem, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("memlock: mmap: %w", err)
	}
	if err := unix.Mlock(mem); err != nil {
		_ = unix.Munmap(mem)
		return nil, fmt.Errorf("memlock: mlock: %w", err)
	}
	// Best effort: keep locked pages out of core dumps.
	_ = unix.Madvise(mem, unix.MADV_DONTDUMP)
	return &Buffer{mem: mem, n: n}, nil
}

// Bytes returns the locked slice. Callers must not retain it past Destroy.
func (b *Buffer) Bytes() []byte {
	if b == nil || b.dead {
		return nil
	}
	return b.mem[:b.n]
}

// Zero wipes the buffer contents in place.
func (b *Buffer) Zero() {
	if b == nil || b.dead {
		return
	}
	clear(b.mem[:b.n])
	runtime.KeepAlive(b.mem)
}

// Destroy wipes, unlocks and unmaps the buffer.
func (b *Buffer) Destroy() error {
	if b == nil || b.dead {
		return nil
	}
	clear(b.mem[:b.n])
	runtime.KeepAlive(b.mem)
	b.dead = true
	// b.mem starts at the page-aligned mapping base; Munmap only needs that
	// address and rounds the length up to a page.
	if err := unix.Munmap(b.mem); err != nil {
		return fmt.Errorf("memlock: munmap: %w", err)
	}
	b.mem = nil
	return nil
}

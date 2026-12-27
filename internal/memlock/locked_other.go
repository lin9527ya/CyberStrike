//go:build !linux

// Package memlock provides a portable fallback that wipes heap buffers. It
// cannot lock pages on platforms without the Linux mmap/mlock implementation.
package memlock

import (
	"errors"
	"runtime"
)

// Buffer is a wipeable byte buffer.
type Buffer struct {
	mem  []byte
	dead bool
}

// New allocates a wipeable buffer.
func New(n int) (*Buffer, error) {
	if n <= 0 {
		return nil, errors.New("memlock: size must be positive")
	}
	return &Buffer{mem: make([]byte, n)}, nil
}

// Bytes returns the buffer contents.
func (b *Buffer) Bytes() []byte {
	if b == nil || b.dead {
		return nil
	}
	return b.mem
}

// Zero wipes the buffer in place.
func (b *Buffer) Zero() {
	if b == nil || b.dead {
		return
	}
	clear(b.mem)
	runtime.KeepAlive(b.mem)
}

// Destroy wipes and drops the buffer.
func (b *Buffer) Destroy() error {
	if b == nil || b.dead {
		return nil
	}
	clear(b.mem)
	runtime.KeepAlive(b.mem)
	b.mem = nil
	b.dead = true
	return nil
}

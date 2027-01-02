//go:build linux && amd64

package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/unix"
)

const (
	maxProtectedRanges = 8
	maxProtectedBytes  = 128 << 20
)

type textRange struct {
	start  uintptr
	length uintptr
}

type sealedTextRange struct {
	base   uintptr
	length int
	nonce  []byte
	tag    []byte
}

// protectTextRangesSleep encrypts the supplied page-aligned executable ranges
// in place, drops their permissions to read-only, sleeps for sleepMs, then
// decrypts and restores read/execute permissions. The AEAD key/nonce/tag live
// only in Go heap memory for the duration of the sleep; a failed authentication
// on wake is fatal so corrupted code is never executed.
func protectTextRangesSleep(ranges []textRange, sleepMs uint64) error {
	if len(ranges) == 0 || len(ranges) > maxProtectedRanges {
		return fmt.Errorf("invalid protected range count %d", len(ranges))
	}
	page := uintptr(unix.Getpagesize())
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("text protect random: %w", err)
	}
	defer zeroBytes(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return err
	}
	sealed := make([]sealedTextRange, 0, len(ranges))
	total := uintptr(0)
	// Validate all ranges before touching any page.
	for _, r := range ranges {
		if r.start == 0 || r.length == 0 || r.start%page != 0 || r.length%page != 0 {
			return fmt.Errorf("text protect range not page aligned: 0x%x+0x%x", r.start, r.length)
		}
		if r.length > maxProtectedBytes || total+r.length > maxProtectedBytes {
			return fmt.Errorf("text protect range too large")
		}
		if uintptr(^uintptr(0))-r.start < r.length {
			return fmt.Errorf("text protect range overflow")
		}
		total += r.length
	}
	rollback := func() {
		for i := len(sealed) - 1; i >= 0; i-- {
			sr := &sealed[i]
			ptr := uintptrSlice(sr.base, uintptr(sr.length))
			if unix.Mprotect(ptr, unix.PROT_READ|unix.PROT_WRITE) == nil {
				plain := unsafeBytes(ptr)
				combined := make([]byte, sr.length+len(sr.tag))
				copy(combined, plain)
				copy(combined[sr.length:], sr.tag)
				if dec, err := aead.Open(nil, sr.nonce, combined, nil); err == nil && len(dec) == sr.length {
					copy(plain, dec)
					zeroBytes(dec)
				}
				zeroBytes(combined)
			}
			_ = unix.Mprotect(ptr, unix.PROT_READ|unix.PROT_EXEC)
		}
		cleanupSealed(sealed)
		sealed = nil
	}
	for _, r := range ranges {
		ptr := uintptrSlice(r.start, r.length)
		if err := unix.Mprotect(ptr, unix.PROT_READ|unix.PROT_WRITE); err != nil {
			rollback()
			return fmt.Errorf("text protect mprotect rw: %w", err)
		}
		plain := unsafeBytes(ptr)
		nonce := make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			_ = unix.Mprotect(ptr, unix.PROT_READ|unix.PROT_EXEC)
			rollback()
			return fmt.Errorf("text protect nonce: %w", err)
		}
		out := aead.Seal(nil, nonce, plain, nil)
		n := len(plain)
		if len(out) != n+aead.Overhead() {
			_ = unix.Mprotect(ptr, unix.PROT_READ|unix.PROT_EXEC)
			zeroBytes(out)
			zeroBytes(nonce)
			rollback()
			return errors.New("text protect seal length mismatch")
		}
		copy(plain, out[:n])
		tag := make([]byte, aead.Overhead())
		copy(tag, out[n:])
		if err := unix.Mprotect(ptr, unix.PROT_READ); err != nil {
			// Restore this range from the sealed output before rolling back
			// previously protected ranges.
			if dec, derr := aead.Open(nil, nonce, out, nil); derr == nil && len(dec) == n {
				_ = unix.Mprotect(ptr, unix.PROT_READ|unix.PROT_WRITE)
				copy(plain, dec)
				zeroBytes(dec)
			}
			_ = unix.Mprotect(ptr, unix.PROT_READ|unix.PROT_EXEC)
			zeroBytes(out)
			zeroBytes(nonce)
			zeroBytes(tag)
			rollback()
			return fmt.Errorf("text protect mprotect ro: %w", err)
		}
		zeroBytes(out)
		sealed = append(sealed, sealedTextRange{base: r.start, length: n, nonce: nonce, tag: tag})
	}
	if sleepMs > 0 {
		maxSleepMs := uint64(24 * time.Hour / time.Millisecond)
		if sleepMs > maxSleepMs {
			sleepMs = maxSleepMs
		}
		time.Sleep(time.Duration(sleepMs) * time.Millisecond)
	}
	for i := range sealed {
		sr := &sealed[i]
		ptr := uintptrSlice(sr.base, uintptr(sr.length))
		if err := unix.Mprotect(ptr, unix.PROT_READ|unix.PROT_WRITE); err != nil {
			// Cannot safely continue decrypting; exit rather than returning
			// into non-executable/corrupted core code.
			unix.Exit(2)
		}
		plain := unsafeBytes(ptr)
		combined := make([]byte, sr.length+len(sr.tag))
		copy(combined, plain)
		copy(combined[sr.length:], sr.tag)
		dec, err := aead.Open(nil, sr.nonce, combined, nil)
		if err != nil || len(dec) != sr.length {
			unix.Exit(3)
		}
		copy(plain, dec)
		zeroBytes(dec)
		zeroBytes(combined)
		if err := unix.Mprotect(ptr, unix.PROT_READ|unix.PROT_EXEC); err != nil {
			unix.Exit(4)
		}
	}
	return nil
}

func uintptrSlice(base, length uintptr) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(base)), int(length))
}

func unsafeBytes(b []byte) []byte { return b }

func cleanupSealed(ranges []sealedTextRange) {
	for i := range ranges {
		r := &ranges[i]
		if len(r.nonce) > 0 {
			zeroBytes(r.nonce)
		}
		if len(r.tag) > 0 {
			zeroBytes(r.tag)
		}
	}
}

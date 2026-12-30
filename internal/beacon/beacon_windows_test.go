//go:build windows && amd64

package beacon

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestBeaconFormatAndDataParserCompatibility(t *testing.T) {
	c := New()
	defer c.Close()
	// Data parser layout: uint32 length + int32 + uint16 + bytes.
	payload := make([]byte, 0, 64)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], 7)
	payload = append(payload, lenBuf[:]...)
	var intBuf [4]byte
	binary.LittleEndian.PutUint32(intBuf[:], uint32(0xfffffff0)) // -16 as int32
	payload = append(payload, intBuf[:]...)
	payload = append(payload, 0x34, 0x12)
	payload = append(payload, 'o', 'k')

	parser := make([]byte, 32)
	parserPtr := uintptr(unsafe.Pointer(&parser[0]))
	bufPtr := uintptr(unsafe.Pointer(&payload[0]))
	c.beaconDataParse(parserPtr, bufPtr, uintptr(len(payload)))
	if got := int32(c.beaconDataInt(parserPtr)); got != -16 {
		t.Fatalf("BeaconDataInt = %d, want -16", got)
	}
	if got := int16(c.beaconDataShort(parserPtr)); got != 0x1234 {
		t.Fatalf("BeaconDataShort = %#x, want 0x1234", got)
	}
	if got := uintptr(c.beaconDataPtr(parserPtr, 1)); got != bufPtr+uintptr(4+4+2) {
		t.Fatalf("BeaconDataPtr = %#x", got)
	}
	if got := c.OutputString(); got != "" {
		t.Fatalf("unexpected initial output %q", got)
	}

	// Format buffer round-trip and output helpers.
	fmtBuf := make([]byte, 32)
	fmtPtr := uintptr(unsafe.Pointer(&fmtBuf[0]))
	c.beaconFormatAlloc(fmtPtr, 1024)
	text := []byte("abc")
	c.beaconFormatAppend(fmtPtr, uintptr(unsafe.Pointer(&text[0])), uintptr(len(text)))
	// BeaconFormatInt appends a big-endian uint32.
	c.beaconFormatInt(fmtPtr, 0x01020304)
	var size uint32
	outPtr := c.beaconFormatToString(fmtPtr, uintptr(unsafe.Pointer(&size)))
	if size != 7 || outPtr == 0 {
		t.Fatalf("BeaconFormatToString size=%d ptr=%#x", size, outPtr)
	}
	got := unsafe.Slice((*byte)(beaconPointerFromUintptr(outPtr)), int(size))
	if string(got[:3]) != "abc" || got[3] != 0x01 || got[6] != 0x04 {
		t.Fatalf("formatted bytes = %v", got)
	}
	c.beaconFormatFree(fmtPtr)

	c.beaconOutput(0, uintptr(unsafe.Pointer(&text[0])), uintptr(len(text)))
	key := []byte("k\x00")
	c.beaconAddValue(uintptr(unsafe.Pointer(&key[0])), 0x4242)
	if got := c.beaconGetValue(uintptr(unsafe.Pointer(&key[0]))); got != 0x4242 {
		t.Fatalf("BeaconGetValue = %#x", got)
	}
	c.beaconRemoveValue(uintptr(unsafe.Pointer(&key[0])))
	if got := c.beaconGetValue(uintptr(unsafe.Pointer(&key[0]))); got != 0 {
		t.Fatalf("BeaconGetValue after remove = %#x", got)
	}
	if c.OutputString() != "abc" {
		t.Fatalf("output = %q, want abc", c.OutputString())
	}
	// Token helpers must not panic without a token.
	if got := c.beaconUseToken(0); got != 0 {
		t.Fatalf("BeaconUseToken(0) = %d, want 0", got)
	}
	c.beaconRevertToken()
	if windows.GetCurrentProcessToken() == 0 {
		t.Fatal("unreachable")
	}
}

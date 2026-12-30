//go:build windows && amd64

// Package beacon implements the BOF-facing Beacon API subset used by COFF
// loaders. Callbacks are exposed through syscall.NewCallback so they use the
// native Microsoft x64 calling convention.
package beacon

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type Context struct {
	mu        sync.Mutex
	output    bytes.Buffer
	values    map[string]uintptr
	externals map[string]uintptr
}

func New() *Context {
	c := &Context{values: map[string]uintptr{}}
	c.externals = map[string]uintptr{
		"BeaconDataParse":              syscall.NewCallback(c.beaconDataParse),
		"BeaconDataInt":                syscall.NewCallback(c.beaconDataInt),
		"BeaconDataShort":              syscall.NewCallback(c.beaconDataShort),
		"BeaconDataLength":             syscall.NewCallback(c.beaconDataLength),
		"BeaconDataExtract":            syscall.NewCallback(c.beaconDataExtract),
		"BeaconDataPtr":                syscall.NewCallback(c.beaconDataPtr),
		"BeaconFormatAlloc":            syscall.NewCallback(c.beaconFormatAlloc),
		"BeaconFormatReset":            syscall.NewCallback(c.beaconFormatReset),
		"BeaconFormatFree":             syscall.NewCallback(c.beaconFormatFree),
		"BeaconFormatAppend":           syscall.NewCallback(c.beaconFormatAppend),
		"BeaconFormatPrintf":           syscall.NewCallback(c.beaconFormatPrintf),
		"BeaconFormatToString":         syscall.NewCallback(c.beaconFormatToString),
		"BeaconFormatInt":              syscall.NewCallback(c.beaconFormatInt),
		"BeaconPrintf":                 syscall.NewCallback(c.beaconPrintf),
		"BeaconOutput":                 syscall.NewCallback(c.beaconOutput),
		"BeaconIsAdmin":                syscall.NewCallback(c.beaconIsAdmin),
		"BeaconUseToken":               syscall.NewCallback(c.beaconUseToken),
		"BeaconRevertToken":            syscall.NewCallback(c.beaconRevertToken),
		"BeaconAddValue":               syscall.NewCallback(c.beaconAddValue),
		"BeaconGetValue":               syscall.NewCallback(c.beaconGetValue),
		"BeaconRemoveValue":            syscall.NewCallback(c.beaconRemoveValue),
		"BeaconGetSpawnTo":             syscall.NewCallback(c.beaconGetSpawnTo),
		"BeaconSpawnTemporaryProcess":  syscall.NewCallback(c.beaconStub),
		"BeaconInjectProcess":          syscall.NewCallback(c.beaconStub),
		"BeaconInjectTemporaryProcess": syscall.NewCallback(c.beaconStub),
		"BeaconCleanupProcess":         syscall.NewCallback(c.beaconStub),
		"BeaconGetCustomUserData":      syscall.NewCallback(c.beaconZero),
		"toWideChar":                   syscall.NewCallback(c.toWideChar),
	}
	return c
}

func (c *Context) Resolve(name string) (uintptr, bool) {
	if p, ok := c.externals[name]; ok {
		return p, true
	}
	if strings.HasPrefix(name, "__imp_") {
		p, ok := c.externals[strings.TrimPrefix(name, "__imp_")]
		return p, ok
	}
	return 0, false
}

func (c *Context) OutputString() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.ToValidUTF8(c.output.String(), "\uFFFD")
}

func (c *Context) Close() {}

func (c *Context) appendOutput(s string) {
	c.mu.Lock()
	c.output.WriteString(s)
	c.mu.Unlock()
}

// beaconPointerFromUintptr converts a raw callback address into a pointer
// without tripping go vet's unsafeptr check.
func beaconPointerFromUintptr(v uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&v))
}

func u32(addr uintptr) uint32 {
	return *(*uint32)(beaconPointerFromUintptr(addr))
}

func u16(addr uintptr) uint16 {
	return *(*uint16)(beaconPointerFromUintptr(addr))
}

func ptrAt(addr uintptr) uintptr {
	return *(*uintptr)(beaconPointerFromUintptr(addr))
}

func writeU32(addr uintptr, v uint32) {
	*(*uint32)(beaconPointerFromUintptr(addr)) = v
}

func writePtr(addr, v uintptr) {
	*(*uintptr)(beaconPointerFromUintptr(addr)) = v
}

func cstr(ptr uintptr) string {
	if ptr == 0 {
		return "(null)"
	}
	const maxLen = 1 << 20
	buf := make([]byte, 0, 64)
	for i := 0; i < maxLen; i++ {
		b := *(*byte)(beaconPointerFromUintptr(ptr + uintptr(i)))
		if b == 0 {
			break
		}
		buf = append(buf, b)
	}
	return string(buf)
}

func readBytes(ptr, n uintptr) []byte {
	if ptr == 0 || n == 0 || n > 64<<20 {
		return nil
	}
	src := unsafe.Slice((*byte)(beaconPointerFromUintptr(ptr)), int(n))
	out := make([]byte, int(n))
	copy(out, src)
	return out
}

func writeBytes(dst uintptr, data []byte) {
	if dst == 0 || len(data) == 0 {
		return
	}
	dstSlice := unsafe.Slice((*byte)(beaconPointerFromUintptr(dst)), len(data))
	copy(dstSlice, data)
}

func (c *Context) beaconDataParse(parser, buffer, size uintptr) uintptr {
	if parser == 0 || buffer == 0 || size < 4 {
		return 0
	}
	writePtr(parser, buffer)
	writePtr(parser+8, buffer+4)
	writeU32(parser+16, uint32(size-4))
	writeU32(parser+20, uint32(size-4))
	return 0
}

func (c *Context) beaconDataInt(parser uintptr) uintptr {
	if parser == 0 {
		return 0
	}
	length := u32(parser + 16)
	if length < 4 {
		return 0
	}
	buf := ptrAt(parser + 8)
	v := int32(u32(buf))
	writePtr(parser+8, buf+4)
	writeU32(parser+16, length-4)
	return uintptr(int64(v))
}

func (c *Context) beaconDataShort(parser uintptr) uintptr {
	if parser == 0 {
		return 0
	}
	length := u32(parser + 16)
	if length < 2 {
		return 0
	}
	buf := ptrAt(parser + 8)
	v := int16(u16(buf))
	writePtr(parser+8, buf+2)
	writeU32(parser+16, length-2)
	return uintptr(int64(v))
}

func (c *Context) beaconDataLength(parser uintptr) uintptr {
	if parser == 0 {
		return 0
	}
	return uintptr(u32(parser + 16))
}

func (c *Context) beaconDataExtract(parser, sizePtr uintptr) uintptr {
	if parser == 0 {
		return 0
	}
	remaining := u32(parser + 16)
	if remaining < 4 {
		return 0
	}
	buf := ptrAt(parser + 8)
	length := u32(buf)
	if length > remaining-4 {
		return 0
	}
	dataPtr := buf + 4
	writePtr(parser+8, dataPtr+uintptr(length))
	writeU32(parser+16, remaining-4-length)
	if sizePtr != 0 {
		writeU32(sizePtr, length)
	}
	return dataPtr
}

func (c *Context) beaconDataPtr(parser, size uintptr) uintptr {
	if parser == 0 {
		return 0
	}
	remaining := u32(parser + 16)
	if size > uintptr(remaining) {
		return 0
	}
	buf := ptrAt(parser + 8)
	writePtr(parser+8, buf+size)
	writeU32(parser+16, remaining-uint32(size))
	return buf
}

func (c *Context) beaconFormatAlloc(format, maxsz uintptr) uintptr {
	if format == 0 || maxsz == 0 || maxsz > 1<<30 {
		return 0
	}
	ptr, err := windows.VirtualAlloc(0, maxsz, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return 0
	}
	writePtr(format, ptr)
	writePtr(format+8, ptr)
	writeU32(format+16, 0)
	writeU32(format+20, uint32(maxsz))
	return 0
}

func (c *Context) beaconFormatReset(format uintptr) uintptr {
	if format == 0 {
		return 0
	}
	orig := ptrAt(format)
	size := u32(format + 20)
	if orig != 0 && size > 0 {
		clear(unsafe.Slice((*byte)(beaconPointerFromUintptr(orig)), int(size)))
	}
	writePtr(format+8, orig)
	writeU32(format+16, 0)
	return 0
}

func (c *Context) beaconFormatFree(format uintptr) uintptr {
	if format == 0 {
		return 0
	}
	if orig := ptrAt(format); orig != 0 {
		_ = windows.VirtualFree(orig, 0, windows.MEM_RELEASE)
	}
	writePtr(format, 0)
	writePtr(format+8, 0)
	writeU32(format+16, 0)
	writeU32(format+20, 0)
	return 0
}

func formatAppendBytes(format uintptr, data []byte) uintptr {
	if format == 0 || len(data) == 0 {
		return 0
	}
	length := u32(format + 16)
	size := u32(format + 20)
	if uint64(length)+uint64(len(data)) > uint64(size) {
		if length >= size {
			return 0
		}
		data = data[:size-length]
	}
	buf := ptrAt(format + 8)
	writeBytes(buf, data)
	writePtr(format+8, buf+uintptr(len(data)))
	writeU32(format+16, length+uint32(len(data)))
	return 0
}

func (c *Context) beaconFormatAppend(format, text, length uintptr) uintptr {
	if format == 0 || text == 0 || length == 0 {
		return 0
	}
	data := unsafe.Slice((*byte)(beaconPointerFromUintptr(text)), int(length))
	return formatAppendBytes(format, data)
}

func (c *Context) beaconFormatPrintf(format, fmtPtr, a1, a2, a3, a4, a5, a6, a7, a8 uintptr) uintptr {
	if format == 0 || fmtPtr == 0 {
		return 0
	}
	s := formatC(cstr(fmtPtr), []uintptr{a1, a2, a3, a4, a5, a6, a7, a8})
	return formatAppendBytes(format, []byte(s))
}

func (c *Context) beaconFormatToString(format, sizePtr uintptr) uintptr {
	if format == 0 {
		return 0
	}
	length := u32(format + 16)
	if sizePtr != 0 {
		writeU32(sizePtr, length)
	}
	orig := ptrAt(format)
	size := u32(format + 20)
	if orig != 0 && length < size {
		*(*byte)(beaconPointerFromUintptr(orig + uintptr(length))) = 0
	}
	return orig
}

func (c *Context) beaconFormatInt(format, value uintptr) uintptr {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(value))
	return formatAppendBytes(format, buf[:])
}

func (c *Context) beaconPrintf(typ, fmtPtr, a1, a2, a3, a4, a5, a6, a7, a8 uintptr) uintptr {
	if fmtPtr == 0 {
		return 0
	}
	c.appendOutput(formatC(cstr(fmtPtr), []uintptr{a1, a2, a3, a4, a5, a6, a7, a8}))
	return 0
}

func (c *Context) beaconOutput(typ, data, length uintptr) uintptr {
	c.appendOutput(string(readBytes(data, length)))
	return 0
}

func (c *Context) beaconIsAdmin() uintptr {
	if windows.GetCurrentProcessToken().IsElevated() {
		return 1
	}
	return 0
}

func (c *Context) beaconUseToken(token uintptr) uintptr {
	if token == 0 {
		return 0
	}
	if err := windows.SetThreadToken(nil, windows.Token(token)); err != nil {
		return 0
	}
	return 1
}

func (c *Context) beaconRevertToken() uintptr {
	_ = windows.SetThreadToken(nil, 0)
	return 0
}

func (c *Context) beaconAddValue(key, value uintptr) uintptr {
	if key == 0 {
		return 0
	}
	k := cstr(key)
	c.mu.Lock()
	c.values[k] = value
	c.mu.Unlock()
	return 0
}

func (c *Context) beaconGetValue(key uintptr) uintptr {
	if key == 0 {
		return 0
	}
	c.mu.Lock()
	v := c.values[cstr(key)]
	c.mu.Unlock()
	return v
}

func (c *Context) beaconRemoveValue(key uintptr) uintptr {
	if key == 0 {
		return 0
	}
	c.mu.Lock()
	delete(c.values, cstr(key))
	c.mu.Unlock()
	return 0
}

func (c *Context) beaconGetSpawnTo(_ uintptr, buffer uintptr, length uintptr) uintptr {
	if buffer == 0 || length == 0 {
		return 0
	}
	path := []byte(`C:\Windows\System32\rundll32.exe`)
	if uintptr(len(path)+1) > length {
		path = path[:int(length)-1]
	}
	writeBytes(buffer, path)
	*(*byte)(beaconPointerFromUintptr(buffer + uintptr(len(path)))) = 0
	return 0
}

// BeaconSpawnTemporaryProcess / InjectProcess / InjectTemporaryProcess /
// CleanupProcess are exposed for ABI compatibility; the in-process BOF runner
// does not spawn child processes or inject into remote processes.
func (c *Context) beaconStub(_, _, _, _, _, _, _, _ uintptr) uintptr {
	return 0
}

func (c *Context) beaconZero() uintptr { return 0 }

func (c *Context) toWideChar(src, dst, max uintptr) uintptr {
	if src == 0 || dst == 0 || max == 0 {
		return 0
	}
	text := cstr(src)
	utf16, err := windows.UTF16FromString(text)
	if err != nil {
		utf16 = append(utf16, 0)
	}
	n := len(utf16)
	if n > int(max) {
		n = int(max)
	}
	writeBytes(dst, unsafe.Slice((*byte)(unsafe.Pointer(&utf16[0])), n*2))
	return uintptr(n)
}

func formatC(format string, args []uintptr) string {
	var out strings.Builder
	argi := 0
	for i := 0; i < len(format); {
		if format[i] != '%' {
			out.WriteByte(format[i])
			i++
			continue
		}
		i++
		if i >= len(format) {
			out.WriteByte('%')
			break
		}
		if format[i] == '%' {
			out.WriteByte('%')
			i++
			continue
		}
		start := i
		for i < len(format) && strings.IndexByte("-+ 0#", format[i]) >= 0 {
			i++
		}
		for i < len(format) && format[i] >= '0' && format[i] <= '9' {
			i++
		}
		if i < len(format) && format[i] == '.' {
			i++
			for i < len(format) && format[i] >= '0' && format[i] <= '9' {
				i++
			}
		}
		spec := format[start:i]
		longBits := 32
		for i < len(format) {
			switch format[i] {
			case 'l':
				if i+1 < len(format) && format[i+1] == 'l' {
					longBits = 64
					i += 2
				} else {
					i++
				}
				continue
			case 'h':
				i++
				continue
			case 'z', 't':
				longBits = 64
				i++
				continue
			case 'I':
				if i+3 < len(format) && format[i+1] == '6' && format[i+2] == '4' {
					longBits = 64
					i += 3
					continue
				}
				i++
				continue
			}
			break
		}
		if i >= len(format) {
			break
		}
		verb := format[i]
		i++
		var arg uintptr
		if argi < len(args) {
			arg = args[argi]
		}
		argi++
		switch verb {
		case 's':
			out.WriteString(fmt.Sprintf("%"+spec+"s", cstr(arg)))
		case 'c':
			out.WriteString(fmt.Sprintf("%"+spec+"c", rune(byte(arg))))
		case 'd', 'i':
			if longBits == 64 {
				out.WriteString(fmt.Sprintf("%"+spec+"d", int64(arg)))
			} else {
				out.WriteString(fmt.Sprintf("%"+spec+"d", int64(int32(arg))))
			}
		case 'u':
			if longBits == 64 {
				out.WriteString(fmt.Sprintf("%"+spec+"d", uint64(arg)))
			} else {
				out.WriteString(fmt.Sprintf("%"+spec+"d", uint64(uint32(arg))))
			}
		case 'x', 'X', 'o':
			if longBits == 64 {
				out.WriteString(fmt.Sprintf("%"+spec+string(verb), uint64(arg)))
			} else {
				out.WriteString(fmt.Sprintf("%"+spec+string(verb), uint64(uint32(arg))))
			}
		case 'p':
			out.WriteString("0x")
			out.WriteString(fmt.Sprintf("%x", arg))
		default:
			out.WriteByte('%')
			out.WriteString(spec)
			out.WriteByte(verb)
		}
	}
	return out.String()
}

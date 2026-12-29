//go:build windows && amd64

package coffload

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	scnMemExecute = 0x20000000
	scnMemWrite   = 0x80000000
)

type section struct {
	name         string
	virtualSize  uint32
	sizeRaw      uint32
	ptrRaw       uint32
	ptrReloc     uint32
	numReloc     uint16
	characterics uint32
	offset       uint32
}

type symbol struct {
	index        int
	name         string
	value        uint32
	section      int16
	storageClass uint8
}

type Module struct {
	base     uintptr
	size     uintptr
	symbols  map[string]uintptr
	sections []section
	slots    []uintptr
	closed   bool
}

var (
	dllMu     sync.Mutex
	dllCache  = make(map[string]*windows.DLL)
	procCache = make(map[string]uintptr)
)

func Load(data []byte) (*Module, error) { return LoadWithResolver(data, nil) }

func LoadWithResolver(data []byte, resolve Resolver) (*Module, error) {
	if len(data) < fileHeaderSize {
		return nil, errors.New("coffload: file too short")
	}
	if machine := le16(data[0:2]); machine != machineAMD64 {
		return nil, fmt.Errorf("coffload: unsupported machine 0x%x", machine)
	}
	numSections := int(le16(data[2:4]))
	ptrSym := int(le32(data[8:12]))
	numSym := int(le32(data[12:16]))
	sizeOpt := int(le16(data[16:18]))
	if numSections <= 0 {
		return nil, errors.New("coffload: no sections")
	}
	secTable := fileHeaderSize + sizeOpt
	if secTable+numSections*sectionHeaderSize > len(data) {
		return nil, errors.New("coffload: section table out of bounds")
	}
	sections := make([]section, numSections)
	for i := 0; i < numSections; i++ {
		raw := data[secTable+i*sectionHeaderSize : secTable+(i+1)*sectionHeaderSize]
		sh := section{
			name:         parseCOFFName(raw[0:8], nil),
			virtualSize:  le32(raw[8:12]),
			sizeRaw:      le32(raw[16:20]),
			ptrRaw:       le32(raw[20:24]),
			ptrReloc:     le32(raw[24:28]),
			numReloc:     le16(raw[32:34]),
			characterics: le32(raw[36:40]),
		}
		if sh.sizeRaw > 0 && int(sh.ptrRaw)+int(sh.sizeRaw) > len(data) {
			return nil, fmt.Errorf("coffload: section %q raw data out of bounds", sh.name)
		}
		if sh.numReloc > 0 && int(sh.ptrReloc)+int(sh.numReloc)*relocSize > len(data) {
			return nil, fmt.Errorf("coffload: section %q relocations out of bounds", sh.name)
		}
		sections[i] = sh
	}

	var cursor uint32
	for i := range sections {
		align := sectionAlignment(sections[i].characterics)
		if align < 4096 {
			align = 4096
		}
		if align > 1 {
			cursor = (cursor + align - 1) &^ (align - 1)
		}
		sections[i].offset = cursor
		size := sections[i].sizeRaw
		if sections[i].virtualSize > size {
			size = sections[i].virtualSize
		}
		cursor += size
	}
	if cursor == 0 {
		return nil, errors.New("coffload: empty object")
	}
	base, err := windows.VirtualAlloc(0, uintptr(cursor), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return nil, fmt.Errorf("coffload: VirtualAlloc: %w", err)
	}
	success := false
	var slots []uintptr
	defer func() {
		if !success {
			for _, slot := range slots {
				_ = windows.VirtualFree(slot, 0, windows.MEM_RELEASE)
			}
			_ = windows.VirtualFree(base, 0, windows.MEM_RELEASE)
		}
	}()
	mem := unsafe.Slice((*byte)(unsafe.Pointer(base)), int(cursor))
	for i := range sections {
		sh := &sections[i]
		if sh.sizeRaw == 0 {
			continue
		}
		copy(mem[sh.offset:sh.offset+sh.sizeRaw], data[sh.ptrRaw:sh.ptrRaw+sh.sizeRaw])
	}

	if ptrSym <= 0 || numSym <= 0 || ptrSym+numSym*symbolSize > len(data) {
		return nil, errors.New("coffload: symbol table out of bounds")
	}
	strtabStart := ptrSym + numSym*symbolSize
	var strtab []byte
	if strtabStart+4 <= len(data) {
		size := int(le32(data[strtabStart : strtabStart+4]))
		if size >= 4 && strtabStart+size <= len(data) {
			strtab = data[strtabStart : strtabStart+size]
		}
	}
	syms := make([]symbol, 0, numSym)
	byIndex := make(map[int]int, numSym)
	for i := 0; i < numSym; {
		raw := data[ptrSym+i*symbolSize : ptrSym+(i+1)*symbolSize]
		syms = append(syms, symbol{
			index: i, name: parseCOFFName(raw[0:8], strtab), value: le32(raw[8:12]),
			section: int16(le16(raw[12:14])), storageClass: raw[16],
		})
		byIndex[i] = len(syms) - 1
		aux := int(raw[17])
		if aux < 0 || i+1+aux > numSym {
			return nil, errors.New("coffload: malformed auxiliary symbol count")
		}
		i += 1 + aux
	}

	resolveSymbol := func(name string) (uintptr, bool) {
		if resolve != nil {
			if addr, ok := resolve(name); ok {
				return addr, true
			}
		}
		if addr, ok := resolveDLLProc(name); ok {
			return addr, true
		}
		return 0, false
	}
	externalSlots := make(map[string]uintptr)
	slotFor := func(name string, addr uintptr) (uintptr, error) {
		if slot, ok := externalSlots[name]; ok {
			return slot, nil
		}
		slot, err := windows.VirtualAlloc(0, 8, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
		if err != nil {
			return 0, fmt.Errorf("coffload: allocate import slot: %w", err)
		}
		*(*uintptr)(unsafe.Pointer(slot)) = addr
		externalSlots[name] = slot
		slots = append(slots, slot)
		return slot, nil
	}

	symbolAddr := func(index int) (uintptr, error) {
		si, exists := byIndex[index]
		if !exists {
			return 0, fmt.Errorf("coffload: unknown symbol index %d", index)
		}
		s := syms[si]
		switch {
		case s.section > 0 && int(s.section) <= len(sections):
			return base + uintptr(sections[s.section-1].offset) + uintptr(s.value), nil
		case s.section == 0:
			if strings.HasPrefix(s.name, "__imp_") {
				short := strings.TrimPrefix(s.name, "__imp_")
				if slot, ok := externalSlots[short]; ok {
					return slot, nil
				}
				addr, ok := resolveSymbol(short)
				if !ok {
					return 0, fmt.Errorf("coffload: undefined external symbol %q", s.name)
				}
				return slotFor(short, addr)
			}
			addr, ok := resolveSymbol(s.name)
			if !ok {
				return 0, fmt.Errorf("coffload: undefined external symbol %q", s.name)
			}
			return addr, nil
		case s.section == -1:
			return uintptr(s.value), nil
		default:
			return 0, fmt.Errorf("coffload: unsupported symbol section %d", s.section)
		}
	}

	for i := range sections {
		sh := &sections[i]
		for r := 0; r < int(sh.numReloc); r++ {
			ro := int(sh.ptrReloc) + r*relocSize
			va := le32(data[ro : ro+4])
			symIndex := int(le32(data[ro+4 : ro+8]))
			relType := le16(data[ro+8 : ro+10])
			target, err := symbolAddr(symIndex)
			if err != nil {
				return nil, err
			}
			patch := int(sh.offset + va)
			if patch < 0 || patch+8 > len(mem) {
				return nil, fmt.Errorf("coffload: relocation patch out of bounds in %q", sh.name)
			}
			switch {
			case relType == relAddr64:
				addend := binary.LittleEndian.Uint64(mem[patch : patch+8])
				binary.LittleEndian.PutUint64(mem[patch:patch+8], uint64(target)+addend)
			case relType == relAddr32:
				addend := uint64(binary.LittleEndian.Uint32(mem[patch : patch+4]))
				binary.LittleEndian.PutUint32(mem[patch:patch+4], uint32(uint64(target)+addend))
			case relType >= relRel32 && relType <= relRel325:
				addend := int64(int32(binary.LittleEndian.Uint32(mem[patch : patch+4])))
				p := int64(base + uintptr(patch))
				disp := int64(target) + addend - p - int64(relType)
				binary.LittleEndian.PutUint32(mem[patch:patch+4], uint32(int32(disp)))
			default:
				return nil, fmt.Errorf("coffload: unsupported relocation type %d", relType)
			}
		}
	}

	// Map sections initially RW only for copying and relocations; executable
	// sections are switched to RX/RWX only after patches are applied (W^X).
	for i := range sections {
		sh := &sections[i]
		size := sh.sizeRaw
		if sh.virtualSize > size {
			size = sh.virtualSize
		}
		if size == 0 {
			continue
		}
		protect := uint32(windows.PAGE_READWRITE)
		var old uint32
		if err := windows.VirtualProtect(base+uintptr(sh.offset), uintptr(size), protect, &old); err != nil {
			return nil, fmt.Errorf("coffload: VirtualProtect %q: %w", sh.name, err)
		}
	}

	// Apply final W^X protections after relocations are written. Sections that
	// are both executable and writable remain RWX only because BOF data may be
	// patched at runtime; executable-only sections are RX and data sections RW.
	for i := range sections {
		sh := &sections[i]
		size := sh.sizeRaw
		if sh.virtualSize > size {
			size = sh.virtualSize
		}
		if size == 0 {
			continue
		}
		exec := sh.characterics&scnMemExecute != 0
		write := sh.characterics&scnMemWrite != 0
		protect := uint32(windows.PAGE_READONLY)
		switch {
		case exec && write:
			protect = windows.PAGE_EXECUTE_READWRITE
		case exec:
			protect = windows.PAGE_EXECUTE_READ
		case write:
			protect = windows.PAGE_READWRITE
		}
		var old uint32
		if err := windows.VirtualProtect(base+uintptr(sh.offset), uintptr(size), protect, &old); err != nil {
			return nil, fmt.Errorf("coffload: VirtualProtect %q: %w", sh.name, err)
		}
	}

	mod := &Module{base: base, size: uintptr(cursor), symbols: make(map[string]uintptr), sections: sections, slots: slots}
	for _, s := range syms {
		if s.name == "" || s.section <= 0 || int(s.section) > len(sections) {
			continue
		}
		if _, exists := mod.symbols[s.name]; exists {
			continue
		}
		mod.symbols[s.name] = base + uintptr(sections[s.section-1].offset) + uintptr(s.value)
	}
	success = true
	return mod, nil
}

func (m *Module) CallBOF(entry string, args []byte) (ret uintptr, err error) {
	if m == nil || m.closed {
		return 0, errors.New("coffload: module is closed")
	}
	fn, exists := m.symbols[entry]
	if !exists {
		return 0, fmt.Errorf("coffload: entry symbol %q not found", entry)
	}
	// BOF entry points are native code; a panic inside the loader wrapper or
	// memory fault outside the BOF's own SEH is converted into a recoverable
	// error instead of crashing the implant process.
	defer func() {
		if r := recover(); r != nil {
			ret = 0
			err = fmt.Errorf("coffload: plugin crashed: %v", r)
		}
	}()
	var argsPtr uintptr
	if len(args) > 0 {
		argsPtr = uintptr(unsafe.Pointer(&args[0]))
	}
	r1, _, _ := syscall.SyscallN(fn, argsPtr, uintptr(len(args)))
	runtime.KeepAlive(args)
	return r1, nil
}

func (m *Module) Close() error {
	if m == nil || m.closed {
		return nil
	}
	m.closed = true
	for _, slot := range m.slots {
		_ = windows.VirtualFree(slot, 0, windows.MEM_RELEASE)
	}
	m.slots = nil
	// Clear module memory before release so patched code/data or loaded BOF
	// constants are not retained in freed heap pages.
	if m.base != 0 && m.size > 0 {
		_ = windows.VirtualProtect(m.base, m.size, windows.PAGE_READWRITE, new(uint32))
		mem := unsafe.Slice((*byte)(unsafe.Pointer(m.base)), int(m.size))
		for i := range mem {
			mem[i] = 0
		}
		// FlushInstructionCache is on the raw Win32 API; use LazyDLL to avoid
		// relying on x/sys/windows having the wrapper in older versions.
		kernel32 := windows.NewLazySystemDLL("kernel32.dll")
		flushICache := kernel32.NewProc("FlushInstructionCache")
		_, _, _ = flushICache.Call(uintptr(windows.CurrentProcess()), m.base, m.size)
	}
	return windows.VirtualFree(m.base, 0, windows.MEM_RELEASE)
}

func resolveDLLProc(symbol string) (uintptr, bool) {
	idx := strings.IndexByte(symbol, '$')
	if idx <= 0 || idx == len(symbol)-1 {
		return 0, false
	}
	dllName, funcName := symbol[:idx], symbol[idx+1:]
	if at := strings.IndexByte(funcName, '@'); at >= 0 {
		funcName = funcName[:at]
	}
	key := strings.ToLower(dllName) + "$" + funcName
	dllMu.Lock()
	defer dllMu.Unlock()
	if addr, ok := procCache[key]; ok {
		return addr, true
	}
	dllKey := strings.ToLower(dllName)
	dll := dllCache[dllKey]
	if dll == nil {
		loaded, err := windows.LoadDLL(dllName)
		if err != nil && !strings.Contains(dllName, ".") {
			loaded, err = windows.LoadDLL(dllName + ".dll")
		}
		if err != nil {
			return 0, false
		}
		dll = loaded
		dllCache[dllKey] = dll
	}
	proc, err := dll.FindProc(funcName)
	if err != nil {
		return 0, false
	}
	addr := proc.Addr()
	procCache[key] = addr
	return addr, true
}

func le16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

func parseCOFFName(raw []byte, strtab []byte) string {
	if len(strtab) > 0 && le32(raw[0:4]) == 0 {
		off := int(le32(raw[4:8]))
		if off >= 4 && off < len(strtab) {
			end := off
			for end < len(strtab) && strtab[end] != 0 {
				end++
			}
			return string(strtab[off:end])
		}
		return ""
	}
	return strings.TrimRight(string(raw), "\x00")
}

func sectionAlignment(characteristics uint32) uint32 {
	bits := (characteristics >> 20) & 0xF
	if bits >= 1 && bits <= 14 {
		return 1 << (bits - 1)
	}
	return 16
}

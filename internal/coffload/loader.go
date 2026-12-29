//go:build linux && amd64

// Package coffload loads a small x86-64 COFF object (the container used by
// BOFs) into executable memory, applies COFF relocations and invokes an entry
// point with the Microsoft x64 calling convention.
//
// This is the M2 core loader: it supports the relocation types emitted for
// pure-code objects and does not provide Windows API or Beacon API stubs.
package coffload

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// callMS is implemented in call_amd64.s.
func callMS(fn, args, n uintptr) uintptr

const scnMemWrite = 0x80000000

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

// Module owns the executable mapping of one COFF object.
type Module struct {
	mem      []byte
	base     uintptr
	symbols  map[string]uintptr
	sections []section
	closed   bool
}

// Load parses data, maps sections into executable memory, applies
// relocations and returns a callable module.
func Load(data []byte) (*Module, error) { return LoadWithResolver(data, nil) }

// LoadWithResolver is Load with an external symbol resolver.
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
		if align > 1 {
			masked := (cursor + align - 1) &^ (align - 1)
			if masked < cursor {
				return nil, errors.New("coffload: section layout overflow")
			}
			cursor = masked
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
	mem, err := syscall.Mmap(-1, 0, int(cursor), syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return nil, fmt.Errorf("coffload: mmap: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = syscall.Munmap(mem)
		}
	}()
	for i := range sections {
		sh := &sections[i]
		if sh.sizeRaw == 0 {
			continue
		}
		copy(mem[sh.offset:sh.offset+sh.sizeRaw], data[sh.ptrRaw:sh.ptrRaw+sh.sizeRaw])
	}
	base := uintptr(unsafe.Pointer(&mem[0]))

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
			if resolve != nil {
				if addr, ok := resolve(s.name); ok {
					return addr, nil
				}
				if strings.HasPrefix(s.name, "__imp_") {
					if addr, ok := resolve(strings.TrimPrefix(s.name, "__imp_")); ok {
						return addr, nil
					}
				}
			}
			return 0, fmt.Errorf("coffload: undefined external symbol %q", s.name)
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
			case relType == relAddr32NB:
				// ADDR32NB is an image-relative RVA; on Linux there is no
				// preferred image base, so emit the offset from our mapping base.
				addend := uint64(binary.LittleEndian.Uint32(mem[patch : patch+4]))
				rva := uint64(target) - uint64(base) + addend
				if target < base {
					return nil, errors.New("coffload: ADDR32NB target below module base")
				}
				binary.LittleEndian.PutUint32(mem[patch:patch+4], uint32(rva))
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

	mod := &Module{mem: mem, base: base, symbols: make(map[string]uintptr), sections: sections}
	for _, s := range syms {
		if s.name == "" || s.section <= 0 || int(s.section) > len(sections) {
			continue
		}
		if _, exists := mod.symbols[s.name]; exists {
			continue
		}
		mod.symbols[s.name] = base + uintptr(sections[s.section-1].offset) + uintptr(s.value)
	}
	// Keep pure-code objects strict RX; if any section is writable keep RWX so
	// BOF data globals stay writable (page-granular Linux mprotect).
	hasWritable := false
	for i := range sections {
		if sections[i].characterics&scnMemWrite != 0 {
			hasWritable = true
			break
		}
	}
	if hasWritable {
		if err := syscall.Mprotect(mem, syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC); err != nil {
			return nil, fmt.Errorf("coffload: mprotect: %w", err)
		}
	} else if err := syscall.Mprotect(mem, syscall.PROT_READ|syscall.PROT_EXEC); err != nil {
		return nil, fmt.Errorf("coffload: mprotect: %w", err)
	}
	ok = true
	return mod, nil
}

// CallBOF invokes a BOF entry (conventionally "go") using the Microsoft x64
// ABI, passing the argument bytes pointer in RCX and the length in RDX.
func (m *Module) CallBOF(entry string, args []byte) (uintptr, error) {
	if m == nil || m.closed {
		return 0, errors.New("coffload: module is closed")
	}
	fn, exists := m.symbols[entry]
	if !exists {
		return 0, fmt.Errorf("coffload: entry symbol %q not found", entry)
	}
	var argsPtr uintptr
	if len(args) > 0 {
		argsPtr = uintptr(unsafe.Pointer(&args[0]))
	}
	ret := callMS(fn, argsPtr, uintptr(len(args)))
	runtime.KeepAlive(args)
	return ret, nil
}

func (m *Module) Close() error {
	if m == nil || m.closed {
		return nil
	}
	m.closed = true
	// Clear before unmap so loaded code/data does not linger in freed pages.
	for i := range m.mem {
		m.mem[i] = 0
	}
	return syscall.Munmap(m.mem)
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

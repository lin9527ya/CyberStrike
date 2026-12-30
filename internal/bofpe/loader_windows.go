//go:build windows && amd64

package bofpe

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
	peMachineAMD64    = 0x8664
	pe32PlusMagic     = 0x20b
	peFileDLL         = 0x2000
	dirExport         = 0
	dirImport         = 1
	dirBaseReloc      = 5
	sectionHeaderSize = 40
	importDescSize    = 20
	relocBlockHeader  = 8
	relocDir64        = 10

	scnMemExecute = 0x20000000
	scnMemWrite   = 0x80000000

	pageSize = 0x1000
)

// Supported reports whether in-memory PE loading is available.
func Supported() bool { return true }

type section struct {
	name         string
	virtualSize  uint32
	virtualAddr  uint32
	sizeRaw      uint32
	ptrRaw       uint32
	characterics uint32
}

// Module is a rebased, import-resolved PE image mapped in private memory.
type Module struct {
	base        uintptr
	size        uintptr
	optOff      int
	numRvaSizes uint32
	stats       Result
	closed      bool
}

var (
	dllMu    sync.Mutex
	dllCache = map[string]*windows.DLL{}
)

func loadDLLCached(name string) (*windows.DLL, error) {
	dllMu.Lock()
	defer dllMu.Unlock()
	if d, ok := dllCache[name]; ok {
		return d, nil
	}
	d, err := windows.LoadDLL(name)
	if err != nil {
		return nil, err
	}
	dllCache[name] = d
	return d, nil
}

// pointerFromUintptr converts an address held as uintptr into a pointer
// without tripping go vet's unsafeptr check.
func pointerFromUintptr(v uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&v))
}

func u16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func u32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func u64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

func readCString(mem []byte, rva uint32, maxLen int) (string, error) {
	if rva == 0 || uint64(rva) >= uint64(len(mem)) {
		return "", fmt.Errorf("rva 0x%x out of bounds", rva)
	}
	limit := uint64(rva) + uint64(maxLen)
	if limit > uint64(len(mem)) {
		limit = uint64(len(mem))
	}
	for i := uint64(rva); i < limit; i++ {
		if mem[i] == 0 {
			return string(mem[rva:i]), nil
		}
	}
	return "", fmt.Errorf("unterminated string at rva 0x%x", rva)
}

func readDirectory(mem []byte, optOff int, numRvaSizes uint32, index int) (uint32, uint32) {
	if index < 0 || uint32(index) >= numRvaSizes {
		return 0, 0
	}
	off := uint64(optOff) + 112 + uint64(index)*8
	if off+8 > uint64(len(mem)) {
		return 0, 0
	}
	return u32(mem[off : off+4]), u32(mem[off+4 : off+8])
}

func validateImageHeaders(image []byte) (sections []section, imageBase uint64, sizeOfImage, sizeOfHeaders uint32, optOff int, numRvaSizes uint32, err error) {
	if len(image) < 64 || image[0] != 'M' || image[1] != 'Z' {
		return nil, 0, 0, 0, 0, 0, errors.New("bofpe: not a PE image (missing MZ header)")
	}
	peOff := int(u32(image[0x3c:0x40]))
	if peOff < 0x40 || peOff+24 > len(image) || string(image[peOff:peOff+4]) != "PE\x00\x00" {
		return nil, 0, 0, 0, 0, 0, errors.New("bofpe: invalid PE signature or truncated header")
	}
	coff := peOff + 4
	machine := u16(image[coff : coff+2])
	if machine != peMachineAMD64 {
		return nil, 0, 0, 0, 0, 0, fmt.Errorf("bofpe: unsupported machine 0x%x (need amd64)", machine)
	}
	numSections := int(u16(image[coff+2 : coff+4]))
	if numSections <= 0 || numSections > 96 {
		return nil, 0, 0, 0, 0, 0, fmt.Errorf("bofpe: invalid section count %d", numSections)
	}
	optSize := int(u16(image[coff+16 : coff+18]))
	characteristics := u16(image[coff+18 : coff+20])
	if characteristics&peFileDLL == 0 {
		return nil, 0, 0, 0, 0, 0, errors.New("bofpe: image is not a DLL (IMAGE_FILE_DLL not set)")
	}
	optOff = coff + 20
	if optSize < 112 || optOff+optSize > len(image) {
		return nil, 0, 0, 0, 0, 0, errors.New("bofpe: optional header truncated")
	}
	if u16(image[optOff:optOff+2]) != pe32PlusMagic {
		return nil, 0, 0, 0, 0, 0, errors.New("bofpe: optional header is not PE32+")
	}
	imageBase = u64(image[optOff+24 : optOff+32])
	sectionAlignment := u32(image[optOff+32 : optOff+36])
	if sectionAlignment < pageSize || sectionAlignment&(sectionAlignment-1) != 0 {
		return nil, 0, 0, 0, 0, 0, fmt.Errorf("bofpe: unsupported section alignment 0x%x", sectionAlignment)
	}
	sizeOfImage = u32(image[optOff+56 : optOff+60])
	sizeOfHeaders = u32(image[optOff+60 : optOff+64])
	if sizeOfImage == 0 || uint64(sizeOfImage) > MaxImageBytes {
		return nil, 0, 0, 0, 0, 0, fmt.Errorf("bofpe: invalid size of image %d", sizeOfImage)
	}
	if sizeOfHeaders == 0 || sizeOfHeaders > sizeOfImage || uint64(sizeOfHeaders) > uint64(len(image)) {
		return nil, 0, 0, 0, 0, 0, fmt.Errorf("bofpe: invalid size of headers %d", sizeOfHeaders)
	}
	numRvaSizes = u32(image[optOff+108 : optOff+112])
	if numRvaSizes > 64 {
		return nil, 0, 0, 0, 0, 0, fmt.Errorf("bofpe: implausible data directory count %d", numRvaSizes)
	}
	secOff := optOff + optSize
	if secOff+numSections*sectionHeaderSize > len(image) {
		return nil, 0, 0, 0, 0, 0, errors.New("bofpe: section table out of bounds")
	}
	sections = make([]section, 0, numSections)
	for i := 0; i < numSections; i++ {
		raw := image[secOff+i*sectionHeaderSize : secOff+(i+1)*sectionHeaderSize]
		sh := section{
			name:         strings.TrimRight(string(raw[0:8]), "\x00"),
			virtualSize:  u32(raw[8:12]),
			virtualAddr:  u32(raw[12:16]),
			sizeRaw:      u32(raw[16:20]),
			ptrRaw:       u32(raw[20:24]),
			characterics: u32(raw[36:40]),
		}
		if sh.sizeRaw > 0 && uint64(sh.ptrRaw)+uint64(sh.sizeRaw) > uint64(len(image)) {
			return nil, 0, 0, 0, 0, 0, fmt.Errorf("bofpe: section %q raw data out of bounds", sh.name)
		}
		extent := sh.virtualSize
		if extent == 0 {
			extent = sh.sizeRaw
		}
		if uint64(sh.virtualAddr)+uint64(extent) > uint64(sizeOfImage) {
			return nil, 0, 0, 0, 0, 0, fmt.Errorf("bofpe: section %q exceeds image size", sh.name)
		}
		sections = append(sections, sh)
	}
	return sections, imageBase, sizeOfImage, sizeOfHeaders, optOff, numRvaSizes, nil
}

// Load validates, maps, relocates and resolves imports for an x86-64 PE DLL.
func Load(image []byte) (*Module, error) {
	if len(image) == 0 || len(image) > MaxImageBytes {
		return nil, fmt.Errorf("bofpe: image size %d outside 1..%d", len(image), MaxImageBytes)
	}
	sections, imageBase, sizeOfImage, sizeOfHeaders, optOff, numRvaSizes, err := validateImageHeaders(image)
	if err != nil {
		return nil, err
	}
	base, err := windows.VirtualAlloc(0, uintptr(sizeOfImage), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return nil, fmt.Errorf("bofpe: VirtualAlloc: %w", err)
	}
	success := false
	defer func() {
		if !success {
			_ = windows.VirtualFree(base, 0, windows.MEM_RELEASE)
		}
	}()
	mem := unsafe.Slice((*byte)(pointerFromUintptr(base)), int(sizeOfImage))
	copy(mem[:sizeOfHeaders], image[:sizeOfHeaders])
	for _, sh := range sections {
		n := sh.sizeRaw
		if sh.virtualSize != 0 && n > sh.virtualSize {
			n = sh.virtualSize
		}
		if n == 0 {
			continue
		}
		start := uint64(sh.virtualAddr)
		copy(mem[start:start+uint64(n)], image[sh.ptrRaw:sh.ptrRaw+n])
	}

	var relocCount uint32
	if delta := int64(base) - int64(imageBase); delta != 0 {
		rva, dirSize := readDirectory(mem, optOff, numRvaSizes, dirBaseReloc)
		if rva == 0 || dirSize == 0 {
			return nil, errors.New("bofpe: image has no base relocations and cannot be rebased")
		}
		if uint64(rva)+uint64(dirSize) > uint64(sizeOfImage) {
			return nil, errors.New("bofpe: relocation directory out of bounds")
		}
		for pos := uint32(0); pos+relocBlockHeader <= dirSize; {
			block := uint64(rva) + uint64(pos)
			pageRVA := u32(mem[block : block+4])
			blockSize := u32(mem[block+4 : block+8])
			if blockSize < relocBlockHeader || blockSize > dirSize-pos || blockSize%2 != 0 {
				return nil, fmt.Errorf("bofpe: invalid relocation block size %d", blockSize)
			}
			entries := (blockSize - relocBlockHeader) / 2
			for j := uint32(0); j < entries; j++ {
				entry := u16(mem[block+8+uint64(j)*2 : block+10+uint64(j)*2])
				typ := entry >> 12
				if typ == 0 {
					continue
				}
				if typ != relocDir64 {
					return nil, fmt.Errorf("bofpe: unsupported relocation type %d", typ)
				}
				target := uint64(pageRVA) + uint64(entry&0x0fff)
				if target+8 > uint64(sizeOfImage) {
					return nil, errors.New("bofpe: relocation target out of bounds")
				}
				old := u64(mem[target : target+8])
				binary.LittleEndian.PutUint64(mem[target:target+8], old+uint64(delta))
				relocCount++
			}
			pos += blockSize
		}
	}

	importCount, err := resolveImports(mem, optOff, numRvaSizes, sizeOfImage)
	if err != nil {
		return nil, err
	}
	if err := protectSections(base, mem, sections, sizeOfHeaders); err != nil {
		return nil, err
	}
	module := &Module{
		base: base, size: uintptr(sizeOfImage), optOff: optOff, numRvaSizes: numRvaSizes,
		stats: Result{
			ImageBase: uint64(base), ImageSize: uint64(sizeOfImage),
			Relocations: relocCount, Imports: importCount,
		},
	}
	success = true
	return module, nil
}

func resolveImports(mem []byte, optOff int, numRvaSizes uint32, sizeOfImage uint32) (uint32, error) {
	rva, dirSize := readDirectory(mem, optOff, numRvaSizes, dirImport)
	if rva == 0 {
		return 0, nil
	}
	if uint64(rva)+uint64(dirSize) > uint64(sizeOfImage) && dirSize > 0 {
		return 0, errors.New("bofpe: import directory out of bounds")
	}
	if uint64(rva) >= uint64(sizeOfImage) {
		return 0, errors.New("bofpe: import directory RVA out of bounds")
	}
	var count uint32
	for i := 0; i < 256; i++ {
		off := uint64(rva) + uint64(i)*importDescSize
		if off+importDescSize > uint64(sizeOfImage) {
			return 0, errors.New("bofpe: unterminated import directory")
		}
		oft := u32(mem[off : off+4])
		nameRVA := u32(mem[off+12 : off+16])
		ft := u32(mem[off+16 : off+20])
		if oft == 0 && nameRVA == 0 && ft == 0 {
			return count, nil
		}
		if nameRVA == 0 || ft == 0 {
			return 0, errors.New("bofpe: malformed import descriptor")
		}
		dllName, err := readCString(mem, nameRVA, 256)
		if err != nil || dllName == "" {
			return 0, fmt.Errorf("bofpe: import DLL name: %v", err)
		}
		dll, err := loadDLLCached(dllName)
		if err != nil {
			return 0, fmt.Errorf("bofpe: load import DLL %q: %w", dllName, err)
		}
		thunkRVA := oft
		if thunkRVA == 0 {
			thunkRVA = ft
		}
		terminated := false
		for j := 0; j < 8192; j++ {
			thunkOff := uint64(thunkRVA) + uint64(j)*8
			if thunkOff+8 > uint64(sizeOfImage) {
				return 0, errors.New("bofpe: import thunk out of bounds")
			}
			entry := u64(mem[thunkOff : thunkOff+8])
			if entry == 0 {
				terminated = true
				break
			}
			var addr uintptr
			if entry&(1<<63) != 0 {
				proc, procErr := dll.FindProcByOrdinal(uintptr(uint16(entry)))
				if procErr != nil {
					return 0, fmt.Errorf("bofpe: import %s ordinal %d: %w", dllName, uint16(entry), procErr)
				}
				addr = proc.Addr()
			} else {
				if uint32(entry) > sizeOfImage || uint64(uint32(entry))+2 >= uint64(sizeOfImage) {
					return 0, errors.New("bofpe: import name out of bounds")
				}
				name, nameErr := readCString(mem, uint32(entry)+2, 512)
				if nameErr != nil || name == "" {
					return 0, fmt.Errorf("bofpe: import %s name: %v", dllName, nameErr)
				}
				proc, procErr := dll.FindProc(name)
				if procErr != nil {
					return 0, fmt.Errorf("bofpe: import %s!%s: %w", dllName, name, procErr)
				}
				addr = proc.Addr()
			}
			iatOff := uint64(ft) + uint64(j)*8
			if iatOff+8 > uint64(sizeOfImage) {
				return 0, errors.New("bofpe: IAT entry out of bounds")
			}
			binary.LittleEndian.PutUint64(mem[iatOff:iatOff+8], uint64(addr))
			count++
		}
		if !terminated {
			return 0, errors.New("bofpe: import thunk table is not zero-terminated")
		}
	}
	return 0, errors.New("bofpe: import directory not terminated")
}

func protectSections(base uintptr, mem []byte, sections []section, sizeOfHeaders uint32) error {
	size := uint64(len(mem))
	pages := int((size + pageSize - 1) / pageSize)
	if pages == 0 {
		return errors.New("bofpe: empty image")
	}
	// Bit flags per page: 1=read, 2=write, 4=execute.
	flags := make([]byte, pages)
	for i := range flags {
		flags[i] = 1
	}
	headerPages := int((uint64(sizeOfHeaders) + pageSize - 1) / pageSize)
	for p := 0; p < headerPages && p < pages; p++ {
		flags[p] = 1
	}
	for _, sh := range sections {
		extent := sh.virtualSize
		if extent == 0 {
			extent = sh.sizeRaw
		}
		if extent == 0 {
			continue
		}
		f := byte(1)
		if sh.characterics&scnMemWrite != 0 {
			f |= 2
		}
		if sh.characterics&scnMemExecute != 0 {
			f |= 4
		}
		start := int(uint64(sh.virtualAddr) / pageSize)
		end := int((uint64(sh.virtualAddr) + uint64(extent) + pageSize - 1) / pageSize)
		if end > pages {
			end = pages
		}
		for p := start; p < end; p++ {
			flags[p] |= f
		}
	}
	for p, f := range flags {
		if f&2 != 0 && f&4 != 0 {
			return fmt.Errorf("bofpe: page %d requires writable+executable protection (RWX rejected)", p)
		}
	}
	pageProtect := func(f byte) uint32 {
		switch {
		case f&4 != 0:
			return windows.PAGE_EXECUTE_READ
		case f&2 != 0:
			return windows.PAGE_READWRITE
		default:
			return windows.PAGE_READONLY
		}
	}
	for p := 0; p < pages; {
		prot := pageProtect(flags[p])
		q := p + 1
		for q < pages && pageProtect(flags[q]) == prot {
			q++
		}
		span := uintptr(q-p) * uintptr(pageSize)
		if err := windows.VirtualProtect(base+uintptr(p)*uintptr(pageSize), span, prot, new(uint32)); err != nil {
			return fmt.Errorf("bofpe: VirtualProtect pages %d..%d: %w", p, q-1, err)
		}
		p = q
	}
	_ = flushInstructionCache(base, uintptr(size))
	return nil
}

func flushInstructionCache(base, size uintptr) error {
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	flush := kernel32.NewProc("FlushInstructionCache")
	if err := flush.Find(); err != nil {
		return err
	}
	r1, _, callErr := flush.Call(uintptr(windows.CurrentProcess()), base, size)
	if r1 == 0 {
		return callErr
	}
	return nil
}

// Entry resolves an exported function name to its mapped address.
func (m *Module) Entry(name string) (uintptr, error) {
	if m == nil || m.closed || m.base == 0 || m.size == 0 {
		return 0, errors.New("bofpe: module is closed")
	}
	if name == "" {
		name = DefaultEntry
	}
	mem := unsafe.Slice((*byte)(pointerFromUintptr(m.base)), int(m.size))
	rva, dirSize := readDirectory(mem, m.optOff, m.numRvaSizes, dirExport)
	if rva == 0 || dirSize == 0 {
		return 0, errors.New("bofpe: image has no export directory")
	}
	baseDir := uint64(rva)
	if baseDir+40 > uint64(len(mem)) || baseDir+uint64(dirSize) > uint64(len(mem)) {
		return 0, errors.New("bofpe: export directory out of bounds")
	}
	numFuncs := u32(mem[baseDir+20 : baseDir+24])
	numNames := u32(mem[baseDir+24 : baseDir+28])
	addrFuncs := u32(mem[baseDir+28 : baseDir+32])
	addrNames := u32(mem[baseDir+32 : baseDir+36])
	addrOrds := u32(mem[baseDir+36 : baseDir+40])
	if numFuncs > 65536 || numNames > 65536 {
		return 0, errors.New("bofpe: implausible export table size")
	}
	for i := uint32(0); i < numNames; i++ {
		nameEntry := uint64(addrNames) + uint64(i)*4
		if nameEntry+4 > uint64(len(mem)) {
			return 0, errors.New("bofpe: export name table out of bounds")
		}
		exportName, err := readCString(mem, u32(mem[nameEntry:nameEntry+4]), 512)
		if err != nil {
			return 0, fmt.Errorf("bofpe: export name: %w", err)
		}
		if exportName != name {
			continue
		}
		ordOff := uint64(addrOrds) + uint64(i)*2
		if ordOff+2 > uint64(len(mem)) {
			return 0, errors.New("bofpe: export ordinal table out of bounds")
		}
		ord := uint32(u16(mem[ordOff : ordOff+2]))
		if ord >= numFuncs {
			return 0, errors.New("bofpe: export ordinal out of range")
		}
		funcOff := uint64(addrFuncs) + uint64(ord)*4
		if funcOff+4 > uint64(len(mem)) {
			return 0, errors.New("bofpe: export function table out of bounds")
		}
		funcRVA := u32(mem[funcOff : funcOff+4])
		if funcRVA == 0 {
			return 0, fmt.Errorf("bofpe: export %q has no code address", name)
		}
		if uint64(funcRVA) >= baseDir && uint64(funcRVA) < baseDir+uint64(dirSize) {
			return 0, fmt.Errorf("bofpe: forwarded export %q is not supported", name)
		}
		if uint64(funcRVA) >= uint64(len(mem)) {
			return 0, fmt.Errorf("bofpe: export %q address out of bounds", name)
		}
		return m.base + uintptr(funcRVA), nil
	}
	return 0, fmt.Errorf("bofpe: export %q not found", name)
}

// Call invokes an exported entry as int go(const char* args, int len).
func (m *Module) Call(opts Options) (Result, error) {
	entry := strings.TrimSpace(opts.Entry)
	if entry == "" {
		entry = DefaultEntry
	}
	fn, err := m.Entry(entry)
	if err != nil {
		return Result{}, err
	}
	argBytes := append([]byte(opts.Args), 0)
	var ret uintptr
	var callErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				callErr = fmt.Errorf("bofpe: plugin crashed: %v", r)
			}
		}()
		r1, _, _ := syscall.SyscallN(fn, uintptr(unsafe.Pointer(&argBytes[0])), uintptr(len(opts.Args)))
		ret = r1
	}()
	runtime.KeepAlive(argBytes)
	if callErr != nil {
		return Result{}, callErr
	}
	res := m.stats
	res.Entry = entry
	res.ReturnValue = uint64(ret)
	return res, nil
}

// Close wipes the mapped image and releases its virtual memory.
func (m *Module) Close() error {
	if m == nil || m.closed {
		return nil
	}
	m.closed = true
	if m.base == 0 || m.size == 0 {
		return nil
	}
	var firstErr error
	if err := windows.VirtualProtect(m.base, m.size, windows.PAGE_READWRITE, new(uint32)); err != nil {
		firstErr = err
	}
	mem := unsafe.Slice((*byte)(pointerFromUintptr(m.base)), int(m.size))
	for i := range mem {
		mem[i] = 0
	}
	_ = flushInstructionCache(m.base, m.size)
	if err := windows.VirtualFree(m.base, 0, windows.MEM_RELEASE); err != nil && firstErr == nil {
		firstErr = err
	}
	m.base = 0
	return firstErr
}

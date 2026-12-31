// Package bytecode defines the compact CyberStrike pure-data VM format, its
// restricted C-like DSL compiler/linter and the read-only in-memory
// interpreter used by the Workhorse BYTECODE_VM execution track.
//
// The VM never executes native code, never touches the filesystem/network and
// has no syscall or host-call instructions: programs can only transform their
// JSON parameter object into a JSON value under hard instruction, stack,
// constant and output limits. Any target interaction stays in governed native
// capabilities.
package bytecode

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
)

const (
	Magic   = "CSVM"
	Version = 1
	FlagsV1 = 0
	// MaxCodeBytes bounds the encoded instruction stream.
	MaxCodeBytes = 64 * 1024
	// MaxModuleBytes bounds the entire encoded module (header + constants + code).
	MaxModuleBytes = 128 * 1024
	// MaxConstants bounds the constant pool.
	MaxConstants = 1024
	// MaxLocals bounds local variable slots.
	MaxLocals = 64
	// MaxStack bounds operand stack depth.
	MaxStack = 256
	// MaxStepsHard is the absolute instruction budget ceiling.
	MaxStepsHard = 1_000_000
	// DefaultMaxSteps is the compiler default instruction budget.
	DefaultMaxSteps = 200_000
	// MaxStringBytes bounds strings created at runtime and string constants.
	MaxStringBytes = 64 * 1024
	// MaxArrayElements bounds runtime array sizes.
	MaxArrayElements = 4096
	// MaxObjectKeys bounds runtime object sizes.
	MaxObjectKeys = 1024
	// MaxOutputBytes bounds the JSON-marshaled result value.
	MaxOutputBytes = 1 << 20
)

// Opcode values (1 byte in the encoded program).
const (
	OpNop        byte = 0
	OpPushConst  byte = 1 // u16 const index
	OpLoadParam  byte = 2 // u16 string const index (top-level params key)
	OpGetField   byte = 3 // u16 string const index (object.field)
	OpGetIndex   byte = 4 // pop index, pop object
	OpLoadLocal  byte = 5 // u8 local index
	OpStoreLocal byte = 6 // u8 local index (pop value)
	OpPop        byte = 7
	OpAdd        byte = 8
	OpSub        byte = 9
	OpMul        byte = 10
	OpDiv        byte = 11
	OpMod        byte = 12
	OpNeg        byte = 13
	OpEq         byte = 14
	OpNe         byte = 15
	OpLt         byte = 16
	OpLe         byte = 17
	OpGt         byte = 18
	OpGe         byte = 19
	OpNot        byte = 20
	OpJmp        byte = 21 // u16 absolute target
	OpJz         byte = 22 // u16 absolute target (pop cond)
	OpJnz        byte = 23 // u16 absolute target (pop cond)
	OpMakeArray  byte = 24 // u16 element count
	OpMakeObject byte = 25 // u16 pair count (key, value)
	OpLen        byte = 26
	OpReturn     byte = 27 // pop result and halt
	OpLoadParams byte = 28 // push the whole params object
)

var errBadModule = errors.New("bytecode: invalid module")

// Sentinel runtime errors; callers can use errors.Is.
var (
	ErrStepLimit = errors.New("bytecode: step limit exceeded")
	ErrStack     = errors.New("bytecode: stack limit exceeded")
	ErrType      = errors.New("bytecode: type error")
	ErrRuntime   = errors.New("bytecode: runtime error")
)

// Program is the decoded compact module.
type Program struct {
	Version   uint8
	Flags     uint8
	MaxSteps  uint32
	MaxStack  uint16
	NumLocals uint8
	Constants []any // nil, bool, float64 or string
	Code      []byte
}

func appendU16(b []byte, v uint16) []byte { return append(b, byte(v), byte(v>>8)) }
func appendU32(b []byte, v uint32) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}
func readU16(b []byte, off int) (uint16, error) {
	if off < 0 || off+2 > len(b) {
		return 0, errBadModule
	}
	return binary.LittleEndian.Uint16(b[off : off+2]), nil
}
func readU32(b []byte, off int) (uint32, error) {
	if off < 0 || off+4 > len(b) {
		return 0, errBadModule
	}
	return binary.LittleEndian.Uint32(b[off : off+4]), nil
}

func validateConstant(v any) error {
	switch t := v.(type) {
	case nil, bool:
		return nil
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return fmt.Errorf("%w: non-finite number constant", errBadModule)
		}
		return nil
	case string:
		if len(t) > MaxStringBytes {
			return fmt.Errorf("%w: string constant exceeds %d bytes", errBadModule, MaxStringBytes)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported constant type %T", errBadModule, v)
	}
}

// Encode serializes a validated program into the compact binary format.
func (p *Program) Encode() ([]byte, error) {
	if p == nil {
		return nil, errBadModule
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 16+len(p.Constants)*8+len(p.Code))
	out = append(out, Magic...)
	out = append(out, Version, p.Flags)
	out = appendU32(out, p.MaxSteps)
	out = appendU16(out, p.MaxStack)
	out = append(out, p.NumLocals)
	out = appendU16(out, uint16(len(p.Constants)))
	out = appendU32(out, uint32(len(p.Code)))
	for _, c := range p.Constants {
		switch t := c.(type) {
		case nil:
			out = append(out, 0)
		case bool:
			out = append(out, 1)
			if t {
				out = append(out, 1)
			} else {
				out = append(out, 0)
			}
		case float64:
			out = append(out, 2)
			var buf [8]byte
			binary.LittleEndian.PutUint64(buf[:], math.Float64bits(t))
			out = append(out, buf[:]...)
		case string:
			out = append(out, 3)
			out = appendU32(out, uint32(len(t)))
			out = append(out, t...)
		default:
			return nil, fmt.Errorf("%w: unsupported constant %T", errBadModule, c)
		}
	}
	out = append(out, p.Code...)
	if len(out) > MaxModuleBytes {
		return nil, fmt.Errorf("%w: module exceeds %d bytes", errBadModule, MaxModuleBytes)
	}
	return out, nil
}

// Decode parses and validates the compact binary format.
func Decode(data []byte) (*Program, error) {
	if len(data) < 4+1+1+4+2+1+2+4 {
		return nil, fmt.Errorf("%w: truncated header", errBadModule)
	}
	if string(data[:4]) != Magic {
		return nil, fmt.Errorf("%w: bad magic", errBadModule)
	}
	off := 4
	version := data[off]
	off++
	if version != Version {
		return nil, fmt.Errorf("%w: unsupported version %d", errBadModule, version)
	}
	flags := data[off]
	off++
	if flags != FlagsV1 {
		return nil, fmt.Errorf("%w: unsupported flags %d", errBadModule, flags)
	}
	maxSteps, _ := readU32(data, off)
	off += 4
	maxStack, _ := readU16(data, off)
	off += 2
	numLocals := data[off]
	off++
	numConsts, _ := readU16(data, off)
	off += 2
	codeLen, _ := readU32(data, off)
	off += 4
	if maxSteps == 0 || maxSteps > MaxStepsHard {
		return nil, fmt.Errorf("%w: max_steps %d outside 1..%d", errBadModule, maxSteps, MaxStepsHard)
	}
	if maxStack == 0 || maxStack > MaxStack {
		return nil, fmt.Errorf("%w: max_stack %d outside 1..%d", errBadModule, maxStack, MaxStack)
	}
	if int(numLocals) > MaxLocals {
		return nil, fmt.Errorf("%w: locals %d exceed %d", errBadModule, numLocals, MaxLocals)
	}
	if int(numConsts) > MaxConstants {
		return nil, fmt.Errorf("%w: constants %d exceed %d", errBadModule, numConsts, MaxConstants)
	}
	if int(codeLen) > MaxCodeBytes {
		return nil, fmt.Errorf("%w: code %d exceed %d", errBadModule, codeLen, MaxCodeBytes)
	}
	p := &Program{Version: version, Flags: flags, MaxSteps: maxSteps, MaxStack: maxStack, NumLocals: numLocals}
	for i := 0; i < int(numConsts); i++ {
		if off >= len(data) {
			return nil, fmt.Errorf("%w: truncated constants", errBadModule)
		}
		tag := data[off]
		off++
		switch tag {
		case 0:
			p.Constants = append(p.Constants, nil)
		case 1:
			if off >= len(data) {
				return nil, fmt.Errorf("%w: truncated bool constant", errBadModule)
			}
			p.Constants = append(p.Constants, data[off] != 0)
			off++
		case 2:
			if off+8 > len(data) {
				return nil, fmt.Errorf("%w: truncated number constant", errBadModule)
			}
			v := math.Float64frombits(binary.LittleEndian.Uint64(data[off : off+8]))
			off += 8
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return nil, fmt.Errorf("%w: non-finite number constant", errBadModule)
			}
			p.Constants = append(p.Constants, v)
		case 3:
			n, err := readU32(data, off)
			if err != nil {
				return nil, err
			}
			off += 4
			if int(n) > MaxStringBytes || off+int(n) > len(data) {
				return nil, fmt.Errorf("%w: string constant out of bounds", errBadModule)
			}
			p.Constants = append(p.Constants, string(data[off:off+int(n)]))
			off += int(n)
		default:
			return nil, fmt.Errorf("%w: unknown constant tag %d", errBadModule, tag)
		}
	}
	if off+int(codeLen) > len(data) || off+int(codeLen) != len(data) {
		return nil, fmt.Errorf("%w: code length mismatch or trailing bytes", errBadModule)
	}
	p.Code = append([]byte(nil), data[off:off+int(codeLen)]...)
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// instructionLen returns the encoded length of the instruction at pc.
func instructionLen(p *Program, pc int) (int, error) {
	if pc < 0 || pc >= len(p.Code) {
		return 0, fmt.Errorf("%w: pc %d out of range", errBadModule, pc)
	}
	op := p.Code[pc]
	operandLen := 0
	switch op {
	case OpNop, OpGetIndex, OpPop, OpAdd, OpSub, OpMul, OpDiv, OpMod, OpNeg,
		OpEq, OpNe, OpLt, OpLe, OpGt, OpGe, OpNot, OpLen, OpReturn, OpLoadParams:
		operandLen = 0
	case OpPushConst, OpLoadParam, OpGetField, OpJmp, OpJz, OpJnz, OpMakeArray, OpMakeObject:
		operandLen = 2
	case OpLoadLocal, OpStoreLocal:
		operandLen = 1
	default:
		return 0, fmt.Errorf("%w: unknown opcode 0x%02x at pc %d", errBadModule, op, pc)
	}
	if pc+1+operandLen > len(p.Code) {
		return 0, fmt.Errorf("%w: truncated instruction at pc %d", errBadModule, pc)
	}
	return 1 + operandLen, nil
}

// Validate checks the structural invariants of the program (opcode stream,
// constant/local indices and jump targets) without executing it.
func (p *Program) Validate() error {
	if p == nil {
		return errBadModule
	}
	if p.Version != Version || p.Flags != FlagsV1 {
		return fmt.Errorf("%w: version/flags", errBadModule)
	}
	if p.MaxSteps == 0 || p.MaxSteps > MaxStepsHard {
		return fmt.Errorf("%w: max_steps %d", errBadModule, p.MaxSteps)
	}
	if p.MaxStack == 0 || p.MaxStack > MaxStack {
		return fmt.Errorf("%w: max_stack %d", errBadModule, p.MaxStack)
	}
	if int(p.NumLocals) > MaxLocals {
		return fmt.Errorf("%w: locals %d", errBadModule, p.NumLocals)
	}
	if len(p.Constants) > MaxConstants {
		return fmt.Errorf("%w: constants %d", errBadModule, len(p.Constants))
	}
	for _, c := range p.Constants {
		if err := validateConstant(c); err != nil {
			return err
		}
	}
	if len(p.Code) == 0 || len(p.Code) > MaxCodeBytes {
		return fmt.Errorf("%w: code length %d", errBadModule, len(p.Code))
	}
	// Compute instruction boundaries and validate operands.
	boundaries := map[int]bool{}
	var jumps []int
	pc := 0
	for pc < len(p.Code) {
		boundaries[pc] = true
		op := p.Code[pc]
		n, err := instructionLen(p, pc)
		if err != nil {
			return err
		}
		switch op {
		case OpPushConst:
			idx, _ := readU16(p.Code, pc+1)
			if int(idx) >= len(p.Constants) {
				return fmt.Errorf("%w: const index %d out of range at pc %d", errBadModule, idx, pc)
			}
		case OpLoadParam, OpGetField:
			idx, _ := readU16(p.Code, pc+1)
			if int(idx) >= len(p.Constants) {
				return fmt.Errorf("%w: const index %d out of range at pc %d", errBadModule, idx, pc)
			}
			if _, ok := p.Constants[idx].(string); !ok {
				return fmt.Errorf("%w: opcode 0x%02x requires a string constant at pc %d", errBadModule, op, pc)
			}
		case OpJmp, OpJz, OpJnz:
			target, _ := readU16(p.Code, pc+1)
			jumps = append(jumps, int(target))
		case OpLoadLocal, OpStoreLocal:
			idx := int(p.Code[pc+1])
			if idx >= int(p.NumLocals) {
				return fmt.Errorf("%w: local index %d out of range at pc %d", errBadModule, idx, pc)
			}
		case OpMakeArray:
			count, _ := readU16(p.Code, pc+1)
			if int(count) > MaxArrayElements {
				return fmt.Errorf("%w: array literal %d exceeds %d", errBadModule, count, MaxArrayElements)
			}
		case OpMakeObject:
			count, _ := readU16(p.Code, pc+1)
			if int(count) > MaxObjectKeys {
				return fmt.Errorf("%w: object literal %d exceeds %d", errBadModule, count, MaxObjectKeys)
			}
		}
		pc += n
	}
	boundaries[len(p.Code)] = true
	for _, target := range jumps {
		if !boundaries[target] {
			return fmt.Errorf("%w: jump target %d is not an instruction boundary", errBadModule, target)
		}
	}
	return nil
}

func opcodeName(op byte) string {
	switch op {
	case OpNop:
		return "NOP"
	case OpPushConst:
		return "PUSH_CONST"
	case OpLoadParam:
		return "LOAD_PARAM"
	case OpGetField:
		return "GET_FIELD"
	case OpGetIndex:
		return "GET_INDEX"
	case OpLoadLocal:
		return "LOAD_LOCAL"
	case OpStoreLocal:
		return "STORE_LOCAL"
	case OpPop:
		return "POP"
	case OpAdd:
		return "ADD"
	case OpSub:
		return "SUB"
	case OpMul:
		return "MUL"
	case OpDiv:
		return "DIV"
	case OpMod:
		return "MOD"
	case OpNeg:
		return "NEG"
	case OpEq:
		return "EQ"
	case OpNe:
		return "NE"
	case OpLt:
		return "LT"
	case OpLe:
		return "LE"
	case OpGt:
		return "GT"
	case OpGe:
		return "GE"
	case OpNot:
		return "NOT"
	case OpJmp:
		return "JMP"
	case OpJz:
		return "JZ"
	case OpJnz:
		return "JNZ"
	case OpMakeArray:
		return "MAKE_ARRAY"
	case OpMakeObject:
		return "MAKE_OBJECT"
	case OpLen:
		return "LEN"
	case OpReturn:
		return "RETURN"
	case OpLoadParams:
		return "LOAD_PARAMS"
	default:
		return fmt.Sprintf("OP_0x%02x", op)
	}
}

// Disassemble decodes and renders the module in a readable listing.
func Disassemble(data []byte) (string, error) {
	p, err := Decode(data)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "; CSVM v%d flags=%d max_steps=%d max_stack=%d locals=%d consts=%d code=%d\n",
		p.Version, p.Flags, p.MaxSteps, p.MaxStack, p.NumLocals, len(p.Constants), len(p.Code))
	for i, c := range p.Constants {
		raw, _ := json.Marshal(c)
		fmt.Fprintf(&b, ".const %d = %s\n", i, raw)
	}
	pc := 0
	for pc < len(p.Code) {
		n, err := instructionLen(p, pc)
		if err != nil {
			return "", err
		}
		op := p.Code[pc]
		line := fmt.Sprintf("%04x: %-13s", pc, opcodeName(op))
		switch op {
		case OpPushConst:
			idx, _ := readU16(p.Code, pc+1)
			raw, _ := json.Marshal(p.Constants[idx])
			line += fmt.Sprintf(" %d (%s)", idx, raw)
		case OpLoadParam, OpGetField:
			idx, _ := readU16(p.Code, pc+1)
			line += fmt.Sprintf(" %d (%q)", idx, p.Constants[idx])
		case OpJmp, OpJz, OpJnz:
			target, _ := readU16(p.Code, pc+1)
			line += fmt.Sprintf(" %04x", target)
		case OpLoadLocal, OpStoreLocal:
			line += fmt.Sprintf(" l%d", p.Code[pc+1])
		case OpMakeArray, OpMakeObject:
			u, _ := readU16(p.Code, pc+1)
			line += fmt.Sprintf(" %d", u)
		}
		b.WriteString(line)
		b.WriteByte('\n')
		pc += n
	}
	return b.String(), nil
}

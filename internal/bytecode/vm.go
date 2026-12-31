package bytecode

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"unicode/utf8"
)

// RunOptions overrides optional runtime limits. MaxSteps can only lower the
// program's declared budget, never raise it above the header or hard ceiling.
type RunOptions struct {
	MaxSteps uint32
}

// RunResult is the pure-data VM result.
type RunResult struct {
	Value       any    `json:"value"`
	Steps       uint64 `json:"steps"`
	MaxSteps    uint32 `json:"max_steps"`
	ModuleBytes int    `json:"module_bytes"`
}

// Run decodes, validates and executes an encoded module against params.
func Run(ctx context.Context, encoded []byte, params map[string]any, opts RunOptions) (RunResult, error) {
	p, err := Decode(encoded)
	if err != nil {
		return RunResult{}, err
	}
	return runProgram(ctx, p, params, opts)
}

// RunProgram executes an already decoded/validated program.
func RunProgram(ctx context.Context, p *Program, params map[string]any, opts RunOptions) (RunResult, error) {
	if p == nil {
		return RunResult{}, errBadModule
	}
	if err := p.Validate(); err != nil {
		return RunResult{}, err
	}
	return runProgram(ctx, p, params, opts)
}

func runProgram(ctx context.Context, p *Program, params map[string]any, opts RunOptions) (RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if params == nil {
		params = map[string]any{}
	}
	maxSteps := p.MaxSteps
	if opts.MaxSteps > 0 {
		if opts.MaxSteps > MaxStepsHard {
			return RunResult{}, fmt.Errorf("bytecode: max_steps %d exceeds hard limit %d", opts.MaxSteps, MaxStepsHard)
		}
		if opts.MaxSteps < maxSteps {
			maxSteps = opts.MaxSteps
		}
	}
	moduleBytes := len(p.Code)
	if enc, err := p.Encode(); err == nil {
		moduleBytes = len(enc)
	}
	var stack []any
	locals := make([]any, int(p.NumLocals))
	pc := 0
	var steps uint64
	code := p.Code

	push := func(v any) error {
		if len(stack)+1 > int(p.MaxStack) {
			return fmt.Errorf("%w: depth %d exceeds %d at pc %d", ErrStack, len(stack)+1, p.MaxStack, pc)
		}
		stack = append(stack, v)
		return nil
	}
	pop := func() (any, error) {
		if len(stack) == 0 {
			return nil, fmt.Errorf("%w: stack underflow at pc %d", ErrRuntime, pc)
		}
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return v, nil
	}

	for pc < len(code) {
		checkCtx := steps%256 == 0
		steps++
		if steps > uint64(maxSteps) {
			return RunResult{}, fmt.Errorf("%w: exceeded %d instructions", ErrStepLimit, maxSteps)
		}
		if checkCtx {
			if err := ctx.Err(); err != nil {
				return RunResult{}, err
			}
		}
		op := code[pc]
		fail := func(err error) (RunResult, error) {
			return RunResult{}, fmt.Errorf("%w at pc %d (%s): %v", ErrRuntime, pc, opcodeName(op), err)
		}
		switch op {
		case OpNop:
			pc++
		case OpPushConst:
			idx, _ := readU16(code, pc+1) // Validate guarantees bounds
			if err := push(p.Constants[idx]); err != nil {
				return RunResult{}, err
			}
			pc += 3
		case OpLoadParams:
			if err := push(params); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpLoadParam:
			idx, _ := readU16(code, pc+1)
			key := p.Constants[idx].(string)
			if err := push(params[key]); err != nil {
				return RunResult{}, err
			}
			pc += 3
		case OpGetField:
			idx, _ := readU16(code, pc+1)
			field := p.Constants[idx].(string)
			obj, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			m, ok := obj.(map[string]any)
			if !ok {
				return fail(fmt.Errorf("field %q on non-object %T", field, obj))
			}
			if err := push(m[field]); err != nil {
				return RunResult{}, err
			}
			pc += 3
		case OpGetIndex:
			key, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			obj, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			var val any
			switch t := obj.(type) {
			case []any:
				n, ok := asNumber(key)
				if !ok || math.Trunc(n) != n || n < 0 || int(n) >= len(t) {
					return fail(fmt.Errorf("array index %v out of range (len %d)", key, len(t)))
				}
				val = t[int(n)]
			case map[string]any:
				k, ok := key.(string)
				if !ok {
					return fail(fmt.Errorf("object index must be a string, got %T", key))
				}
				val = t[k]
			case string:
				n, ok := asNumber(key)
				if !ok || math.Trunc(n) != n || n < 0 {
					return fail(fmt.Errorf("string index %v invalid", key))
				}
				runes := []rune(t)
				if int(n) >= len(runes) {
					return fail(fmt.Errorf("string index %d out of range (len %d)", int(n), len(runes)))
				}
				val = string(runes[int(n)])
			default:
				return fail(fmt.Errorf("index on unsupported type %T", obj))
			}
			if err := push(val); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpLoadLocal:
			idx := int(code[pc+1])
			if err := push(locals[idx]); err != nil {
				return RunResult{}, err
			}
			pc += 2
		case OpStoreLocal:
			idx := int(code[pc+1])
			v, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			locals[idx] = v
			pc += 2
		case OpPop:
			if _, err := pop(); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpAdd:
			b, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			a, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			var out any
			switch {
			case isNumber(a) && isNumber(b):
				sum := asNum(a) + asNum(b)
				if !finite(sum) {
					return fail(fmt.Errorf("non-finite arithmetic result"))
				}
				out = sum
			case isString(a) && isString(b):
				sa, sb := a.(string), b.(string)
				if len(sa)+len(sb) > MaxStringBytes {
					return fail(fmt.Errorf("string exceeds %d bytes", MaxStringBytes))
				}
				out = sa + sb
			case isArray(a) && isArray(b):
				aa, ab := a.([]any), b.([]any)
				if len(aa)+len(ab) > MaxArrayElements {
					return fail(fmt.Errorf("array exceeds %d elements", MaxArrayElements))
				}
				joined := make([]any, 0, len(aa)+len(ab))
				joined = append(joined, aa...)
				joined = append(joined, ab...)
				out = joined
			default:
				return fail(fmt.Errorf("add expects numbers, strings or arrays; got %T and %T", a, b))
			}
			if err := push(out); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpSub, OpMul, OpDiv, OpMod:
			b, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			a, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			na, okA := asNumber(a)
			nb, okB := asNumber(b)
			if !okA || !okB {
				return fail(fmt.Errorf("numeric operator requires numbers; got %T and %T", a, b))
			}
			var out float64
			switch op {
			case OpSub:
				out = na - nb
			case OpMul:
				out = na * nb
			case OpDiv:
				if nb == 0 {
					return fail(fmt.Errorf("division by zero"))
				}
				out = na / nb
			case OpMod:
				if nb == 0 {
					return fail(fmt.Errorf("modulo by zero"))
				}
				out = math.Mod(na, nb)
			}
			if !finite(out) {
				return fail(fmt.Errorf("non-finite arithmetic result"))
			}
			if err := push(out); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpNeg:
			a, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			n, ok := asNumber(a)
			if !ok {
				return fail(fmt.Errorf("negation requires a number, got %T", a))
			}
			if err := push(-n); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpEq, OpNe:
			b, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			a, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			eq := reflect.DeepEqual(a, b)
			if op == OpNe {
				eq = !eq
			}
			if err := push(eq); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpLt, OpLe, OpGt, OpGe:
			b, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			a, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			cmp, ok := compareValues(a, b)
			if !ok {
				return fail(fmt.Errorf("ordering operator requires two numbers or two strings; got %T and %T", a, b))
			}
			var res bool
			switch op {
			case OpLt:
				res = cmp < 0
			case OpLe:
				res = cmp <= 0
			case OpGt:
				res = cmp > 0
			case OpGe:
				res = cmp >= 0
			}
			if err := push(res); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpNot:
			a, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			if err := push(!truthy(a)); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpJmp:
			target, _ := readU16(code, pc+1)
			pc = int(target)
		case OpJz, OpJnz:
			target, _ := readU16(code, pc+1)
			cond, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			t := truthy(cond)
			if (op == OpJz && !t) || (op == OpJnz && t) {
				pc = int(target)
			} else {
				pc += 3
			}
		case OpMakeArray:
			count := int(mustReadU16(code, pc+1))
			if count > MaxArrayElements {
				return fail(fmt.Errorf("array size %d exceeds %d", count, MaxArrayElements))
			}
			if count > len(stack) {
				return fail(fmt.Errorf("array literal underflow"))
			}
			start := len(stack) - count
			arr := make([]any, count)
			copy(arr, stack[start:])
			stack = stack[:start]
			if err := push(arr); err != nil {
				return RunResult{}, err
			}
			pc += 3
		case OpMakeObject:
			count := int(mustReadU16(code, pc+1))
			if count > MaxObjectKeys {
				return fail(fmt.Errorf("object size %d exceeds %d", count, MaxObjectKeys))
			}
			if count*2 > len(stack) {
				return fail(fmt.Errorf("object literal underflow"))
			}
			start := len(stack) - count*2
			obj := make(map[string]any, count)
			for i := 0; i < count; i++ {
				k, ok := stack[start+2*i].(string)
				if !ok {
					return fail(fmt.Errorf("object key must be a string, got %T", stack[start+2*i]))
				}
				if _, dup := obj[k]; dup {
					return fail(fmt.Errorf("duplicate object key %q", k))
				}
				obj[k] = stack[start+2*i+1]
			}
			stack = stack[:start]
			if err := push(obj); err != nil {
				return RunResult{}, err
			}
			pc += 3
		case OpLen:
			v, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			var n int
			switch t := v.(type) {
			case string:
				n = utf8.RuneCountInString(t)
			case []any:
				n = len(t)
			case map[string]any:
				n = len(t)
			default:
				return fail(fmt.Errorf("len on unsupported type %T", v))
			}
			if err := push(float64(n)); err != nil {
				return RunResult{}, err
			}
			pc++
		case OpReturn:
			v, err := pop()
			if err != nil {
				return RunResult{}, err
			}
			if err := validateOutputValue(v); err != nil {
				return RunResult{}, fmt.Errorf("%w: %v", ErrRuntime, err)
			}
			raw, err := json.Marshal(v)
			if err != nil {
				return RunResult{}, fmt.Errorf("%w: result marshal: %v", ErrRuntime, err)
			}
			if len(raw) > MaxOutputBytes {
				return RunResult{}, fmt.Errorf("%w: output %d bytes exceeds %d", ErrRuntime, len(raw), MaxOutputBytes)
			}
			if err := ctx.Err(); err != nil {
				return RunResult{}, err
			}
			return RunResult{Value: v, Steps: steps, MaxSteps: maxSteps, ModuleBytes: moduleBytes}, nil
		default:
			return fail(fmt.Errorf("unknown opcode 0x%02x", op))
		}
	}
	// Falling off the end without RETURN yields null.
	return RunResult{Value: nil, Steps: steps, MaxSteps: maxSteps, ModuleBytes: moduleBytes}, nil
}

func mustReadU16(b []byte, off int) uint16 {
	v, _ := readU16(b, off)
	return v
}

func isNumber(v any) bool { _, ok := v.(float64); return ok }
func isString(v any) bool { _, ok := v.(string); return ok }
func isArray(v any) bool  { _, ok := v.([]any); return ok }
func asNum(v any) float64 { n, _ := v.(float64); return n }
func asNumber(v any) (float64, bool) {
	n, ok := v.(float64)
	return n, ok
}
func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case float64:
		return t != 0
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	default:
		return true
	}
}

func compareValues(a, b any) (int, bool) {
	if na, ok := asNumber(a); ok {
		if nb, ok := asNumber(b); ok {
			switch {
			case na < nb:
				return -1, true
			case na > nb:
				return 1, true
			default:
				return 0, true
			}
		}
		return 0, false
	}
	if sa, ok := a.(string); ok {
		if sb, ok := b.(string); ok {
			switch {
			case sa < sb:
				return -1, true
			case sa > sb:
				return 1, true
			default:
				return 0, true
			}
		}
	}
	return 0, false
}

// validateOutputValue ensures only JSON-safe values (no non-finite numbers or
// unexpected Go types) can escape the VM.
func validateOutputValue(v any) error {
	switch t := v.(type) {
	case nil, bool, string:
		return nil
	case float64:
		if !finite(t) {
			return fmt.Errorf("non-finite number in result")
		}
		return nil
	case []any:
		for i, el := range t {
			if err := validateOutputValue(el); err != nil {
				return fmt.Errorf("array[%d]: %v", i, err)
			}
		}
		return nil
	case map[string]any:
		for k, val := range t {
			if err := validateOutputValue(val); err != nil {
				return fmt.Errorf("field %q: %v", k, err)
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported result value type %T", v)
	}
}

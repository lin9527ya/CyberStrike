//! CyberStrike pure-data bytecode VM (CSVM v1), ported from
//! internal/bytecode/{bytecode.go,vm.go}. The module format is decoded and
//! validated structurally, then executed in-process with hard limits: no
//! native code, no filesystem/network and no host-call instructions.

use std::collections::BTreeMap;

use serde_json::Value;

pub const MAGIC: &[u8; 4] = b"CSVM";
pub const VERSION: u8 = 1;
pub const FLAGS_V1: u8 = 0;
pub const MAX_CODE_BYTES: usize = 64 * 1024;
pub const MAX_MODULE_BYTES: usize = 128 * 1024;
pub const MAX_CONSTANTS: usize = 1024;
pub const MAX_LOCALS: usize = 64;
pub const MAX_STACK: usize = 256;
pub const MAX_STEPS_HARD: u32 = 1_000_000;
pub const DEFAULT_MAX_STEPS: u32 = 200_000;
pub const MAX_STRING_BYTES: usize = 64 * 1024;
pub const MAX_ARRAY_ELEMENTS: usize = 4096;
pub const MAX_OBJECT_KEYS: usize = 1024;
pub const MAX_OUTPUT_BYTES: usize = 1 << 20;

pub const OP_NOP: u8 = 0;
pub const OP_PUSH_CONST: u8 = 1;
pub const OP_LOAD_PARAM: u8 = 2;
pub const OP_GET_FIELD: u8 = 3;
pub const OP_GET_INDEX: u8 = 4;
pub const OP_LOAD_LOCAL: u8 = 5;
pub const OP_STORE_LOCAL: u8 = 6;
pub const OP_POP: u8 = 7;
pub const OP_ADD: u8 = 8;
pub const OP_SUB: u8 = 9;
pub const OP_MUL: u8 = 10;
pub const OP_DIV: u8 = 11;
pub const OP_MOD: u8 = 12;
pub const OP_NEG: u8 = 13;
pub const OP_EQ: u8 = 14;
pub const OP_NE: u8 = 15;
pub const OP_LT: u8 = 16;
pub const OP_LE: u8 = 17;
pub const OP_GT: u8 = 18;
pub const OP_GE: u8 = 19;
pub const OP_NOT: u8 = 20;
pub const OP_JMP: u8 = 21;
pub const OP_JZ: u8 = 22;
pub const OP_JNZ: u8 = 23;
pub const OP_MAKE_ARRAY: u8 = 24;
pub const OP_MAKE_OBJECT: u8 = 25;
pub const OP_LEN: u8 = 26;
pub const OP_RETURN: u8 = 27;
pub const OP_LOAD_PARAMS: u8 = 28;

#[derive(Clone, Debug, PartialEq)]
pub enum VmValue {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<VmValue>),
    Obj(BTreeMap<String, VmValue>),
}

impl VmValue {
    /// Converts a JSON value to a VM value. All JSON numbers become f64 like
    /// Go's encoding/json decoding into `any`.
    pub fn from_json(v: &Value) -> VmValue {
        match v {
            Value::Null => VmValue::Null,
            Value::Bool(b) => VmValue::Bool(*b),
            Value::Number(n) => VmValue::Num(n.as_f64().unwrap_or(0.0)),
            Value::String(s) => VmValue::Str(s.clone()),
            Value::Array(items) => VmValue::Arr(items.iter().map(VmValue::from_json).collect()),
            Value::Object(map) => VmValue::Obj(
                map.iter()
                    .map(|(k, val)| (k.clone(), VmValue::from_json(val)))
                    .collect(),
            ),
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            VmValue::Null => Value::Null,
            VmValue::Bool(b) => Value::Bool(*b),
            VmValue::Num(n) => match serde_json::Number::from_f64(*n) {
                Some(num) => Value::Number(num),
                None => Value::Null,
            },
            VmValue::Str(s) => Value::String(s.clone()),
            VmValue::Arr(items) => Value::Array(items.iter().map(VmValue::to_json).collect()),
            VmValue::Obj(map) => Value::Object(
                map.iter().map(|(k, v)| (k.clone(), v.to_json())).collect(),
            ),
        }
    }

    fn truthy(&self) -> bool {
        match self {
            VmValue::Null => false,
            VmValue::Bool(b) => *b,
            VmValue::Num(n) => *n != 0.0,
            VmValue::Str(s) => !s.is_empty(),
            VmValue::Arr(a) => !a.is_empty(),
            VmValue::Obj(o) => !o.is_empty(),
        }
    }

    fn validate_output(&self) -> Result<(), String> {
        match self {
            VmValue::Null | VmValue::Bool(_) | VmValue::Str(_) => Ok(()),
            VmValue::Num(n) => {
                if finite(*n) {
                    Ok(())
                } else {
                    Err("non-finite number in result".into())
                }
            }
            VmValue::Arr(items) => {
                for (i, el) in items.iter().enumerate() {
                    el.validate_output().map_err(|e| format!("array[{i}]: {e}"))?;
                }
                Ok(())
            }
            VmValue::Obj(map) => {
                for (k, v) in map {
                    v.validate_output().map_err(|e| format!("field {k:?}: {e}"))?;
                }
                Ok(())
            }
        }
    }
}

fn finite(v: f64) -> bool {
    v.is_finite()
}

#[derive(Clone, Debug, PartialEq)]
pub enum Constant {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
}

impl Constant {
    fn to_value(&self) -> VmValue {
        match self {
            Constant::Null => VmValue::Null,
            Constant::Bool(b) => VmValue::Bool(*b),
            Constant::Num(n) => VmValue::Num(*n),
            Constant::Str(s) => VmValue::Str(s.clone()),
        }
    }

    fn validate(&self) -> Result<(), String> {
        match self {
            Constant::Null | Constant::Bool(_) => Ok(()),
            Constant::Num(n) => {
                if finite(*n) {
                    Ok(())
                } else {
                    Err("bytecode: invalid module: non-finite number constant".into())
                }
            }
            Constant::Str(s) => {
                if s.len() > MAX_STRING_BYTES {
                    Err(format!(
                        "bytecode: invalid module: string constant exceeds {MAX_STRING_BYTES} bytes"
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Program {
    pub version: u8,
    pub flags: u8,
    pub max_steps: u32,
    pub max_stack: u16,
    pub num_locals: u8,
    pub constants: Vec<Constant>,
    pub code: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct RunResult {
    pub value: VmValue,
    pub steps: u64,
    pub max_steps: u32,
    pub module_bytes: usize,
}

pub fn opcode_name(op: u8) -> &'static str {
    match op {
        OP_NOP => "NOP",
        OP_PUSH_CONST => "PUSH_CONST",
        OP_LOAD_PARAM => "LOAD_PARAM",
        OP_GET_FIELD => "GET_FIELD",
        OP_GET_INDEX => "GET_INDEX",
        OP_LOAD_LOCAL => "LOAD_LOCAL",
        OP_STORE_LOCAL => "STORE_LOCAL",
        OP_POP => "POP",
        OP_ADD => "ADD",
        OP_SUB => "SUB",
        OP_MUL => "MUL",
        OP_DIV => "DIV",
        OP_MOD => "MOD",
        OP_NEG => "NEG",
        OP_EQ => "EQ",
        OP_NE => "NE",
        OP_LT => "LT",
        OP_LE => "LE",
        OP_GT => "GT",
        OP_GE => "GE",
        OP_NOT => "NOT",
        OP_JMP => "JMP",
        OP_JZ => "JZ",
        OP_JNZ => "JNZ",
        OP_MAKE_ARRAY => "MAKE_ARRAY",
        OP_MAKE_OBJECT => "MAKE_OBJECT",
        OP_LEN => "LEN",
        OP_RETURN => "RETURN",
        OP_LOAD_PARAMS => "LOAD_PARAMS",
        _ => "OP_UNKNOWN",
    }
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    if off.checked_add(2)? > b.len() {
        return None;
    }
    Some(u16::from_le_bytes([b[off], b[off + 1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    if off.checked_add(4)? > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]))
}

fn instruction_len(prog: &Program, pc: usize) -> Result<usize, String> {
    if pc >= prog.code.len() {
        return Err(format!("bytecode: invalid module: pc {pc} out of range"));
    }
    let op = prog.code[pc];
    let operand_len = match op {
        OP_NOP | OP_GET_INDEX | OP_POP | OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_MOD
        | OP_NEG | OP_EQ | OP_NE | OP_LT | OP_LE | OP_GT | OP_GE | OP_NOT | OP_LEN
        | OP_RETURN | OP_LOAD_PARAMS => 0,
        OP_PUSH_CONST | OP_LOAD_PARAM | OP_GET_FIELD | OP_JMP | OP_JZ | OP_JNZ
        | OP_MAKE_ARRAY | OP_MAKE_OBJECT => 2,
        OP_LOAD_LOCAL | OP_STORE_LOCAL => 1,
        _ => {
            return Err(format!(
                "bytecode: invalid module: unknown opcode 0x{op:02x} at pc {pc}"
            ))
        }
    };
    if pc + 1 + operand_len > prog.code.len() {
        return Err(format!("bytecode: invalid module: truncated instruction at pc {pc}"));
    }
    Ok(1 + operand_len)
}

impl Program {
    pub fn validate(&self) -> Result<(), String> {
        const BAD: &str = "bytecode: invalid module";
        if self.version != VERSION || self.flags != FLAGS_V1 {
            return Err(format!("{BAD}: version/flags"));
        }
        if self.max_steps == 0 || self.max_steps > MAX_STEPS_HARD {
            return Err(format!("{BAD}: max_steps {}", self.max_steps));
        }
        if self.max_stack == 0 || self.max_stack as usize > MAX_STACK {
            return Err(format!("{BAD}: max_stack {}", self.max_stack));
        }
        if self.num_locals as usize > MAX_LOCALS {
            return Err(format!("{BAD}: locals {}", self.num_locals));
        }
        if self.constants.len() > MAX_CONSTANTS {
            return Err(format!("{BAD}: constants {}", self.constants.len()));
        }
        for c in &self.constants {
            c.validate()?;
        }
        if self.code.is_empty() || self.code.len() > MAX_CODE_BYTES {
            return Err(format!("{BAD}: code length {}", self.code.len()));
        }
        // Instruction boundaries and operand validation.
        let mut boundaries = std::collections::HashSet::new();
        let mut jumps: Vec<usize> = Vec::new();
        let mut pc = 0usize;
        while pc < self.code.len() {
            boundaries.insert(pc);
            let op = self.code[pc];
            let n = instruction_len(self, pc)?;
            match op {
                OP_PUSH_CONST => {
                    let idx = read_u16(&self.code, pc + 1).unwrap_or(0) as usize;
                    if idx >= self.constants.len() {
                        return Err(format!(
                            "{BAD}: const index {idx} out of range at pc {pc}"
                        ));
                    }
                }
                OP_LOAD_PARAM | OP_GET_FIELD => {
                    let idx = read_u16(&self.code, pc + 1).unwrap_or(0) as usize;
                    if idx >= self.constants.len() {
                        return Err(format!(
                            "{BAD}: const index {idx} out of range at pc {pc}"
                        ));
                    }
                    if !matches!(self.constants[idx], Constant::Str(_)) {
                        return Err(format!(
                            "{BAD}: opcode 0x{op:02x} requires a string constant at pc {pc}"
                        ));
                    }
                }
                OP_JMP | OP_JZ | OP_JNZ => {
                    let target = read_u16(&self.code, pc + 1).unwrap_or(0) as usize;
                    jumps.push(target);
                }
                OP_LOAD_LOCAL | OP_STORE_LOCAL => {
                    let idx = self.code[pc + 1] as usize;
                    if idx >= self.num_locals as usize {
                        return Err(format!(
                            "{BAD}: local index {idx} out of range at pc {pc}"
                        ));
                    }
                }
                OP_MAKE_ARRAY => {
                    let count = read_u16(&self.code, pc + 1).unwrap_or(0) as usize;
                    if count > MAX_ARRAY_ELEMENTS {
                        return Err(format!(
                            "{BAD}: array literal {count} exceeds {MAX_ARRAY_ELEMENTS}"
                        ));
                    }
                }
                OP_MAKE_OBJECT => {
                    let count = read_u16(&self.code, pc + 1).unwrap_or(0) as usize;
                    if count > MAX_OBJECT_KEYS {
                        return Err(format!(
                            "{BAD}: object literal {count} exceeds {MAX_OBJECT_KEYS}"
                        ));
                    }
                }
                _ => {}
            }
            pc += n;
        }
        boundaries.insert(self.code.len());
        for target in jumps {
            if !boundaries.contains(&target) {
                return Err(format!(
                    "{BAD}: jump target {target} is not an instruction boundary"
                ));
            }
        }
        Ok(())
    }

    /// Canonical encoded size of a validated program (header + constants + code).
    pub fn encoded_len(&self) -> usize {
        let mut n = 4 + 1 + 1 + 4 + 2 + 1 + 2 + 4 + self.code.len();
        for c in &self.constants {
            n += match c {
                Constant::Null => 1,
                Constant::Bool(_) => 2,
                Constant::Num(_) => 9,
                Constant::Str(s) => 5 + s.len(),
            };
        }
        n
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(MAGIC);
        out.push(self.version);
        out.push(self.flags);
        out.extend_from_slice(&self.max_steps.to_le_bytes());
        out.extend_from_slice(&self.max_stack.to_le_bytes());
        out.push(self.num_locals);
        out.extend_from_slice(&(self.constants.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.code.len() as u32).to_le_bytes());
        for c in &self.constants {
            match c {
                Constant::Null => out.push(0),
                Constant::Bool(b) => {
                    out.push(1);
                    out.push(if *b { 1 } else { 0 });
                }
                Constant::Num(v) => {
                    out.push(2);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                Constant::Str(s) => {
                    out.push(3);
                    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                    out.extend_from_slice(s.as_bytes());
                }
            }
        }
        out.extend_from_slice(&self.code);
        if out.len() > MAX_MODULE_BYTES {
            return Err(format!(
                "bytecode: invalid module: module exceeds {MAX_MODULE_BYTES} bytes"
            ));
        }
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Program, String> {
        const BAD: &str = "bytecode: invalid module";
        if data.len() < 19 {
            return Err(format!("{BAD}: truncated header"));
        }
        if &data[..4] != MAGIC {
            return Err(format!("{BAD}: bad magic"));
        }
        let mut off = 4usize;
        let version = data[off];
        off += 1;
        if version != VERSION {
            return Err(format!("{BAD}: unsupported version {version}"));
        }
        let flags = data[off];
        off += 1;
        if flags != FLAGS_V1 {
            return Err(format!("{BAD}: unsupported flags {flags}"));
        }
        let max_steps = read_u32(data, off).ok_or_else(|| format!("{BAD}: truncated header"))?;
        off += 4;
        let max_stack = read_u16(data, off).ok_or_else(|| format!("{BAD}: truncated header"))?;
        off += 2;
        let num_locals = data[off];
        off += 1;
        let num_consts = read_u16(data, off).ok_or_else(|| format!("{BAD}: truncated header"))?;
        off += 2;
        let code_len = read_u32(data, off).ok_or_else(|| format!("{BAD}: truncated header"))?;
        off += 4;
        if max_steps == 0 || max_steps > MAX_STEPS_HARD {
            return Err(format!(
                "{BAD}: max_steps {max_steps} outside 1..{MAX_STEPS_HARD}"
            ));
        }
        if max_stack == 0 || max_stack as usize > MAX_STACK {
            return Err(format!(
                "{BAD}: max_stack {max_stack} outside 1..{MAX_STACK}"
            ));
        }
        if num_locals as usize > MAX_LOCALS {
            return Err(format!("{BAD}: locals {num_locals} exceed {MAX_LOCALS}"));
        }
        if num_consts as usize > MAX_CONSTANTS {
            return Err(format!(
                "{BAD}: constants {num_consts} exceed {MAX_CONSTANTS}"
            ));
        }
        if code_len as usize > MAX_CODE_BYTES {
            return Err(format!(
                "{BAD}: code {code_len} exceed {MAX_CODE_BYTES}"
            ));
        }
        let mut constants: Vec<Constant> = Vec::with_capacity(num_consts as usize);
        for _ in 0..num_consts {
            if off >= data.len() {
                return Err(format!("{BAD}: truncated constants"));
            }
            let tag = data[off];
            off += 1;
            match tag {
                0 => constants.push(Constant::Null),
                1 => {
                    if off >= data.len() {
                        return Err(format!("{BAD}: truncated bool constant"));
                    }
                    constants.push(Constant::Bool(data[off] != 0));
                    off += 1;
                }
                2 => {
                    if off + 8 > data.len() {
                        return Err(format!("{BAD}: truncated number constant"));
                    }
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&data[off..off + 8]);
                    off += 8;
                    let v = f64::from_le_bytes(b);
                    if !finite(v) {
                        return Err(format!("{BAD}: non-finite number constant"));
                    }
                    constants.push(Constant::Num(v));
                }
                3 => {
                    let n = read_u32(data, off).ok_or_else(|| format!("{BAD}: truncated string constant"))? as usize;
                    off += 4;
                    if n > MAX_STRING_BYTES || off + n > data.len() {
                        return Err(format!("{BAD}: string constant out of bounds"));
                    }
                    let s = String::from_utf8(data[off..off + n].to_vec())
                        .map_err(|_| format!("{BAD}: string constant is not utf-8"))?;
                    off += n;
                    constants.push(Constant::Str(s));
                }
                _ => return Err(format!("{BAD}: unknown constant tag {tag}")),
            }
        }
        let code_len = code_len as usize;
        if off + code_len > data.len() || off + code_len != data.len() {
            return Err(format!("{BAD}: code length mismatch or trailing bytes"));
        }
        let prog = Program {
            version,
            flags,
            max_steps,
            max_stack,
            num_locals,
            constants,
            code: data[off..off + code_len].to_vec(),
        };
        prog.validate()?;
        Ok(prog)
    }
}

pub fn decode(data: &[u8]) -> Result<Program, String> {
    Program::decode(data)
}

/// Decodes, validates and executes an encoded module.
pub fn run(encoded: &[u8], params: VmValue, max_steps_override: u32) -> Result<RunResult, String> {
    let prog = Program::decode(encoded)?;
    run_program(&prog, &params, max_steps_override)
}

pub fn run_program(
    prog: &Program,
    params: &VmValue,
    max_steps_override: u32,
) -> Result<RunResult, String> {
    prog.validate()?;
    let mut max_steps = prog.max_steps;
    if max_steps_override > 0 {
        if max_steps_override > MAX_STEPS_HARD {
            return Err(format!(
                "bytecode: max_steps {max_steps_override} exceeds hard limit {MAX_STEPS_HARD}"
            ));
        }
        if max_steps_override < max_steps {
            max_steps = max_steps_override;
        }
    }
    let module_bytes = prog.encoded_len();
    let max_stack = prog.max_stack as usize;
    let mut stack: Vec<VmValue> = Vec::new();
    let mut locals: Vec<VmValue> = vec![VmValue::Null; prog.num_locals as usize];
    let mut pc = 0usize;
    let mut steps: u64 = 0;
    let code = &prog.code;

    macro_rules! push {
        ($v:expr) => {{
            let v = $v;
            if stack.len() + 1 > max_stack {
                return Err(format!(
                    "bytecode: stack limit exceeded: depth {} exceeds {} at pc {}",
                    stack.len() + 1,
                    prog.max_stack,
                    pc
                ));
            }
            stack.push(v);
        }};
    }
    macro_rules! pop {
        () => {{
            match stack.pop() {
                Some(v) => v,
                None => {
                    return Err(format!("bytecode: runtime error: stack underflow at pc {pc}"));
                }
            }
        }};
    }
    macro_rules! fail {
        ($op:expr, $msg:expr) => {{
            return Err(format!(
                "bytecode: runtime error at pc {pc} ({}): {}",
                opcode_name($op),
                $msg
            ));
        }};
    }
    macro_rules! as_num {
        ($v:expr) => {
            match $v {
                VmValue::Num(n) => Some(n),
                _ => None,
            }
        };
    }

    while pc < code.len() {
        steps += 1;
        if steps > max_steps as u64 {
            return Err(format!(
                "bytecode: step limit exceeded: exceeded {max_steps} instructions"
            ));
        }
        let op = code[pc];
        match op {
            OP_NOP => pc += 1,
            OP_PUSH_CONST => {
                let idx = read_u16(code, pc + 1).unwrap_or(0) as usize;
                let v = prog.constants[idx].to_value();
                push!(v);
                pc += 3;
            }
            OP_LOAD_PARAMS => {
                push!(params.clone());
                pc += 1;
            }
            OP_LOAD_PARAM => {
                let idx = read_u16(code, pc + 1).unwrap_or(0) as usize;
                let key = match &prog.constants[idx] {
                    Constant::Str(s) => s.clone(),
                    _ => String::new(),
                };
                let val = match params {
                    VmValue::Obj(m) => m.get(&key).cloned().unwrap_or(VmValue::Null),
                    _ => VmValue::Null,
                };
                push!(val);
                pc += 3;
            }
            OP_GET_FIELD => {
                let idx = read_u16(code, pc + 1).unwrap_or(0) as usize;
                let field = match &prog.constants[idx] {
                    Constant::Str(s) => s.clone(),
                    _ => String::new(),
                };
                let obj = pop!();
                match obj {
                    VmValue::Obj(m) => {
                        let v = m.get(&field).cloned().unwrap_or(VmValue::Null);
                        push!(v);
                        pc += 3;
                    }
                    _ => fail!(op, format!("field {field:?} on non-object")),
                }
            }
            OP_GET_INDEX => {
                let key = pop!();
                let obj = pop!();
                let val = match obj {
                    VmValue::Arr(items) => match as_num!(key) {
                        Some(n) if n.trunc() == n && n >= 0.0 && (n as usize) < items.len() => {
                            items[n as usize].clone()
                        }
                        _ => fail!(op, format!("array index out of range (len {})", items.len())),
                    },
                    VmValue::Obj(m) => match key {
                        VmValue::Str(k) => m.get(&k).cloned().unwrap_or(VmValue::Null),
                        _ => fail!(op, "object index must be a string"),
                    },
                    VmValue::Str(s) => {
                        let runes: Vec<char> = s.chars().collect();
                        match as_num!(key) {
                            Some(n) if n.trunc() == n && n >= 0.0 && (n as usize) < runes.len() => {
                                VmValue::Str(runes[n as usize].to_string())
                            }
                            _ => fail!(op, format!("string index invalid (len {})", runes.len())),
                        }
                    }
                    _ => fail!(op, "index on unsupported type"),
                };
                push!(val);
                pc += 1;
            }
            OP_LOAD_LOCAL => {
                let idx = code[pc + 1] as usize;
                let v = locals[idx].clone();
                push!(v);
                pc += 2;
            }
            OP_STORE_LOCAL => {
                let idx = code[pc + 1] as usize;
                let v = pop!();
                locals[idx] = v;
                pc += 2;
            }
            OP_POP => {
                let _ = pop!();
                pc += 1;
            }
            OP_ADD => {
                let b = pop!();
                let a = pop!();
                let out = match (a, b) {
                    (VmValue::Num(x), VmValue::Num(y)) => {
                        let sum = x + y;
                        if !finite(sum) {
                            fail!(op, "non-finite arithmetic result");
                        }
                        VmValue::Num(sum)
                    }
                    (VmValue::Str(x), VmValue::Str(y)) => {
                        if x.len() + y.len() > MAX_STRING_BYTES {
                            fail!(op, format!("string exceeds {MAX_STRING_BYTES} bytes"));
                        }
                        VmValue::Str(x + &y)
                    }
                    (VmValue::Arr(mut x), VmValue::Arr(y)) => {
                        if x.len() + y.len() > MAX_ARRAY_ELEMENTS {
                            fail!(op, format!("array exceeds {MAX_ARRAY_ELEMENTS} elements"));
                        }
                        x.extend(y);
                        VmValue::Arr(x)
                    }
                    _ => fail!(op, "add expects numbers, strings or arrays"),
                };
                push!(out);
                pc += 1;
            }
            OP_SUB | OP_MUL | OP_DIV | OP_MOD => {
                let b = pop!();
                let a = pop!();
                let (na, nb) = match (as_num!(a), as_num!(b)) {
                    (Some(x), Some(y)) => (x, y),
                    _ => fail!(op, "numeric operator requires numbers"),
                };
                let out = match op {
                    OP_SUB => na - nb,
                    OP_MUL => na * nb,
                    OP_DIV => {
                        if nb == 0.0 {
                            fail!(op, "division by zero");
                        }
                        na / nb
                    }
                    _ => {
                        if nb == 0.0 {
                            fail!(op, "modulo by zero");
                        }
                        na % nb
                    }
                };
                if !finite(out) {
                    fail!(op, "non-finite arithmetic result");
                }
                push!(VmValue::Num(out));
                pc += 1;
            }
            OP_NEG => {
                let a = pop!();
                match as_num!(a) {
                    Some(n) => {
                        push!(VmValue::Num(-n));
                        pc += 1;
                    }
                    None => fail!(op, "negation requires a number"),
                }
            }
            OP_EQ | OP_NE => {
                let b = pop!();
                let a = pop!();
                let mut eq = a == b;
                if op == OP_NE {
                    eq = !eq;
                }
                push!(VmValue::Bool(eq));
                pc += 1;
            }
            OP_LT | OP_LE | OP_GT | OP_GE => {
                let b = pop!();
                let a = pop!();
                let cmp: Option<std::cmp::Ordering> = match (&a, &b) {
                    (VmValue::Num(x), VmValue::Num(y)) => x.partial_cmp(y),
                    (VmValue::Str(x), VmValue::Str(y)) => Some(x.cmp(y)),
                    _ => None,
                };
                let Some(ord) = cmp else {
                    fail!(op, "ordering operator requires two numbers or two strings");
                };
                let res = match op {
                    OP_LT => ord.is_lt(),
                    OP_LE => ord.is_le(),
                    OP_GT => ord.is_gt(),
                    _ => ord.is_ge(),
                };
                push!(VmValue::Bool(res));
                pc += 1;
            }
            OP_NOT => {
                let a = pop!();
                push!(VmValue::Bool(!a.truthy()));
                pc += 1;
            }
            OP_JMP => {
                pc = read_u16(code, pc + 1).unwrap_or(0) as usize;
            }
            OP_JZ | OP_JNZ => {
                let target = read_u16(code, pc + 1).unwrap_or(0) as usize;
                let cond = pop!();
                let t = cond.truthy();
                if (op == OP_JZ && !t) || (op == OP_JNZ && t) {
                    pc = target;
                } else {
                    pc += 3;
                }
            }
            OP_MAKE_ARRAY => {
                let count = read_u16(code, pc + 1).unwrap_or(0) as usize;
                if count > MAX_ARRAY_ELEMENTS {
                    fail!(op, format!("array size {count} exceeds {MAX_ARRAY_ELEMENTS}"));
                }
                if count > stack.len() {
                    fail!(op, "array literal underflow");
                }
                let start = stack.len() - count;
                let arr: Vec<VmValue> = stack.split_off(start);
                push!(VmValue::Arr(arr));
                pc += 3;
            }
            OP_MAKE_OBJECT => {
                let count = read_u16(code, pc + 1).unwrap_or(0) as usize;
                if count > MAX_OBJECT_KEYS {
                    fail!(op, format!("object size {count} exceeds {MAX_OBJECT_KEYS}"));
                }
                if count * 2 > stack.len() {
                    fail!(op, "object literal underflow");
                }
                let start = stack.len() - count * 2;
                let mut obj: BTreeMap<String, VmValue> = BTreeMap::new();
                for i in 0..count {
                    let k = match &stack[start + 2 * i] {
                        VmValue::Str(s) => s.clone(),
                        _ => fail!(op, "object key must be a string"),
                    };
                    if obj.contains_key(&k) {
                        fail!(op, format!("duplicate object key {k:?}"));
                    }
                    obj.insert(k, stack[start + 2 * i + 1].clone());
                }
                stack.truncate(start);
                push!(VmValue::Obj(obj));
                pc += 3;
            }
            OP_LEN => {
                let v = pop!();
                let n = match v {
                    VmValue::Str(s) => s.chars().count(),
                    VmValue::Arr(a) => a.len(),
                    VmValue::Obj(o) => o.len(),
                    _ => fail!(op, "len on unsupported type"),
                };
                push!(VmValue::Num(n as f64));
                pc += 1;
            }
            OP_RETURN => {
                let v = pop!();
                if let Err(e) = v.validate_output() {
                    return Err(format!("bytecode: runtime error: {e}"));
                }
                let raw = serde_json::to_vec(&v.to_json())
                    .map_err(|e| format!("bytecode: runtime error: result marshal: {e}"))?;
                if raw.len() > MAX_OUTPUT_BYTES {
                    return Err(format!(
                        "bytecode: runtime error: output {} bytes exceeds {MAX_OUTPUT_BYTES}",
                        raw.len()
                    ));
                }
                return Ok(RunResult { value: v, steps, max_steps, module_bytes });
            }
            _ => fail!(op, "unknown opcode"),
        }
    }
    // Falling off the end without RETURN yields null.
    Ok(RunResult { value: VmValue::Null, steps, max_steps, module_bytes })
}

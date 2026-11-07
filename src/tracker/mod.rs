use crate::LintIssue;
use crate::parser::{ParsedLine, Operand};
use std::collections::HashMap;

pub const ERR_UNINITIALIZED_STACK_READ: u16 = 0x001A;
pub const ERR_STACK_FRAME_OUT_OF_BOUNDS: u16 = 0x001B;
pub const ERR_DANGLING_STACK_POINTER_RETURN: u16 = 0x001C;
pub const ERR_VOLATILE_VAR_CLOBBERED_BY_CALL: u16 = 0x001D;
pub const ERR_STACK_POINTER_DRIFT_MISALIGNMENT: u16 = 0x001E;

#[derive(Debug, Clone)]
pub struct StackSlot {
    pub offset: i64,
    pub size: u32,
    pub initialized: bool,
    pub written_at_line: u32,
}

pub struct FunctionScopeTracker {
    pub current_rsp_offset: i64,
    pub allocated_frame_size: i64,
    pub slots: Vec<StackSlot>,
    pub live_register_variables: HashMap<String, u32>,
}

impl FunctionScopeTracker {
    pub fn new() -> Self {
        Self {
            current_rsp_offset: 0,
            allocated_frame_size: 0,
            slots: Vec::new(),
            live_register_variables: HashMap::new(),
        }
    }

    pub fn reset(&mut self) {
        self.current_rsp_offset = 0;
        self.allocated_frame_size = 0;
        self.slots.clear();
        self.live_register_variables.clear();
    }

    pub fn mark_written(&mut self, offset: i64, size: u32, line: u32) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.offset == offset) {
            slot.initialized = true;
            slot.written_at_line = line;
            slot.size = size;
        } else {
            self.slots.push(StackSlot {
                offset,
                size,
                initialized: true,
                written_at_line: line,
            });
        }
    }

    pub fn is_initialized(&self, offset: i64) -> bool {
        self.slots.iter().any(|s| s.offset == offset && s.initialized)
    }
}

impl Default for FunctionScopeTracker {
    fn default() -> Self {
        Self::new()
    }
}

pub struct StackFrameTrackerRule;

/// Parsea un operando de memoria en busca de offsets relativos a rsp o rbp
/// Soporta sintaxis complejas: [rsp + 20h], [rbp - 10h], qword ptr [rsp + rcx*8 + 32]
pub fn parse_stack_offset(mem_str: &str) -> Option<(String, i64)> {
    let s = mem_str.trim().to_ascii_lowercase();
    let is_rsp = s.contains("rsp");
    let is_rbp = s.contains("rbp");

    if !is_rsp && !is_rbp {
        return None;
    }

    let reg = if is_rsp { "rsp" } else { "rbp" };
    
    // Extraer la porción dentro de corchetes
    let inner = if let (Some(open), Some(close)) = (s.find('['), s.rfind(']')) {
        if open < close {
            &s[open + 1..close]
        } else {
            &s[..]
        }
    } else {
        &s[..]
    };

    // Buscar tokens numéricos con signo en inner
    // Ej: "rsp + 28h", "rbp - 16", "rsp + rcx*8 + 32"
    let mut total_offset: i64 = 0;

    // Tokenizar la expresión dentro de los corchetes separando por '+' y '-'
    // Ejemplo: "rsp + 20h", "rbp - 10h", "rsp + rcx*8 + 32"
    let parts = inner.split(&['+', '-'][..]);
    let mut signs = Vec::new();
    signs.push(1); // signo inicial por defecto
    for b in inner.bytes() {
        if b == b'+' {
            signs.push(1);
        } else if b == b'-' {
            signs.push(-1);
        }
    }

    for (sign_idx, part) in parts.enumerate() {
        let current_sign = if sign_idx < signs.len() { signs[sign_idx] } else { 1 };

        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Si es el registro base (rsp o rbp), o contiene un registro índice con escala (rcx*8), ignorarlo para el offset constante
        if trimmed.starts_with("rsp") || trimmed.starts_with("rbp") || trimmed.contains('*') {
            continue;
        }

        // Si es un nombre de registro x86/x64 puro (no un número), ignorarlo
        if !canonical_reg_name(trimmed).is_empty() || matches!(trimmed, "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl") {
            continue;
        }

        // Parsear número hexadecimal o decimal
        let num_str = trimmed;
        if num_str.starts_with("0x") || num_str.starts_with("0X") {
            if let Ok(v) = u64::from_str_radix(&num_str[2..], 16) {
                total_offset += current_sign * (v as i64);
            }
        } else if num_str.ends_with('h') || num_str.ends_with('H') {
            let hex_slice = &num_str[..num_str.len() - 1];
            // Asegurarse de que no sea solo 'h' o un identificador no numérico
            if !hex_slice.is_empty() && hex_slice.chars().all(|c| c.is_ascii_hexdigit())
                && let Ok(v) = u64::from_str_radix(hex_slice, 16) {
                    total_offset += current_sign * (v as i64);
                }
        } else if num_str.chars().all(|c| c.is_ascii_digit())
            && let Ok(v) = num_str.parse::<i64>() {
                total_offset += current_sign * v;
            }
    }

    Some((reg.to_string(), total_offset))
}

/// Normaliza cualquier nombre de registro a su variante de 64 bits canonical
pub fn canonical_reg_name(reg: &str) -> &'static str {
    match reg.to_ascii_lowercase().as_str() {
        "rax" | "eax" | "ax" | "al" | "ah" => "rax",
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "rbx",
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "rcx",
        "rdx" | "edx" | "dx" | "dl" | "dh" => "rdx",
        "rsi" | "esi" | "si" | "sil" => "rsi",
        "rdi" | "edi" | "di" | "dil" => "rdi",
        "rbp" | "ebp" | "bp" | "bpl" => "rbp",
        "rsp" | "esp" | "sp" | "spl" => "rsp",
        "r8" | "r8d" | "r8w" | "r8b" => "r8",
        "r9" | "r9d" | "r9w" | "r9b" => "r9",
        "r10" | "r10d" | "r10w" | "r10b" => "r10",
        "r11" | "r11d" | "r11w" | "r11b" => "r11",
        "r12" | "r12d" | "r12w" | "r12b" => "r12",
        "r13" | "r13d" | "r13w" | "r13b" => "r13",
        "r14" | "r14d" | "r14w" | "r14b" => "r14",
        "r15" | "r15d" | "r15w" | "r15b" => "r15",
        _ => "",
    }
}

const VOLATILE_REGS: &[&str] = &[
    "rcx", "rdx", "r8", "r9", "r10", "r11", "rax"
];

impl crate::rules::LintRule for StackFrameTrackerRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut issues = Vec::new();
        let mut tracker = FunctionScopeTracker::new();
        let mut last_lea_local_slot_in_rax = false;

        for line in lines {
            match line {
                ParsedLine::Directive { name, .. } => {
                    if name.eq_ignore_ascii_case("proc") || name.eq_ignore_ascii_case("endp") {
                        tracker.reset();
                        last_lea_local_slot_in_rax = false;
                    }
                }
                ParsedLine::Label { name, .. } => {
                    // Solo resetear en etiquetas de función global (no locales con punto ni etiquetas de bucle comunes)
                    let n_lower = name.to_ascii_lowercase();
                    let is_loop_or_branch = n_lower.starts_with('.') 
                        || n_lower.contains("loop") 
                        || n_lower.contains("skip") 
                        || n_lower.contains("exit")
                        || n_lower.contains("done")
                        || n_lower.contains("wait")
                        || n_lower.contains("next");
                    if !is_loop_or_branch {
                        tracker.reset();
                        last_lea_local_slot_in_rax = false;
                    }
                }
                ParsedLine::Instruction(inst) => {
                    let mn = inst.mnemonic.to_ascii_lowercase();

                    match mn.as_str() {
                        "sub" => {
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        tracker.current_rsp_offset += *val;
                                        tracker.allocated_frame_size += *val;
                                    }
                        }
                        "add" => {
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        tracker.current_rsp_offset -= *val;
                                    }
                        }
                        "push" => {
                            tracker.current_rsp_offset += 8;
                            // Solo advertir si el push no es un par balanceado o previo a un call
                            if tracker.allocated_frame_size > 0 && tracker.current_rsp_offset % 16 != 0 {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_STACK_POINTER_DRIFT_MISALIGNMENT,
                                    2, // Advertencia
                                ));
                            }
                        }
                        "pop" => {
                            tracker.current_rsp_offset -= 8;
                            if let Some(Operand::Reg(r)) = inst.operands.first()
                                && canonical_reg_name(r) == "rax" {
                                    last_lea_local_slot_in_rax = false;
                                }
                        }
                        "call" => {
                            // 0x001D: Clobber de variable volátil viva al cruzar call
                            for reg in tracker.live_register_variables.keys() {
                                let can_reg = canonical_reg_name(reg);
                                if VOLATILE_REGS.contains(&can_reg) && can_reg != "rcx" && can_reg != "rdx" && can_reg != "r8" && can_reg != "r9" {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_VOLATILE_VAR_CLOBBERED_BY_CALL,
                                        2, // Warn
                                    ));
                                    break;
                                }
                            }
                            tracker.live_register_variables.clear();
                            last_lea_local_slot_in_rax = false;
                        }
                        "ret" => {
                            // 0x001C: Retornar puntero colgante a la pila en RAX
                            if last_lea_local_slot_in_rax {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_DANGLING_STACK_POINTER_RETURN,
                                    1, // Error
                                ));
                            }
                            tracker.reset();
                            last_lea_local_slot_in_rax = false;
                        }
                        "lea" => {
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(dst), Operand::Mem(mem)) = (&inst.operands[0], &inst.operands[1]) {
                                    if canonical_reg_name(dst) == "rax" {
                                        if let Some((_, _)) = parse_stack_offset(mem) {
                                            last_lea_local_slot_in_rax = true;
                                        } else {
                                            last_lea_local_slot_in_rax = false;
                                        }
                                    } else {
                                        last_lea_local_slot_in_rax = false;
                                    }
                                }
                        }
                        "mov" => {
                            if inst.operands.len() >= 2 {
                                if let (Operand::Reg(dst), _) = (&inst.operands[0], &inst.operands[1])
                                    && canonical_reg_name(dst) == "rax" {
                                        last_lea_local_slot_in_rax = false;
                                    }
                                // Escritura en pila: mov [rsp + offset] o [rbp - offset], src
                                if let Operand::Mem(dst_mem) = &inst.operands[0]
                                    && let Some((reg, offset)) = parse_stack_offset(dst_mem) {
                                        // En Win64, el marco local propio está entre 0 y allocated_frame_size para rsp,
                                        // o entre -allocated_frame_size y 0 para rbp (frame pointer estándar).
                                        let normalized_offset = if reg == "rbp" {
                                            // [rbp - N] mapea a allocated_frame_size - N
                                            if offset < 0 {
                                                tracker.allocated_frame_size + offset
                                            } else {
                                                offset
                                            }
                                        } else {
                                            offset
                                        };

                                        if tracker.allocated_frame_size > 0
                                            && (normalized_offset >= tracker.allocated_frame_size || normalized_offset < 0) {
                                                issues.push(LintIssue::new(
                                                    file_id,
                                                    inst.line,
                                                    inst.offset,
                                                    ERR_STACK_FRAME_OUT_OF_BOUNDS,
                                                    1, // Error
                                                ));
                                            }
                                        tracker.mark_written(normalized_offset, 8, inst.line);
                                    }

                                // Lectura de pila: mov dst, [rsp + offset] o [rbp - offset]
                                if let Operand::Mem(src_mem) = &inst.operands[1]
                                    && let Some((reg, offset)) = parse_stack_offset(src_mem) {
                                        let normalized_offset = if reg == "rbp" {
                                            if offset < 0 {
                                                tracker.allocated_frame_size + offset
                                            } else {
                                                offset
                                            }
                                        } else {
                                            offset
                                        };

                                        if tracker.allocated_frame_size > 0
                                            && (normalized_offset >= tracker.allocated_frame_size || normalized_offset < 0) {
                                                issues.push(LintIssue::new(
                                                    file_id,
                                                    inst.line,
                                                    inst.offset,
                                                    ERR_STACK_FRAME_OUT_OF_BOUNDS,
                                                    1, // Error
                                                ));
                                            }
                                        // 0x001A: UninitializedStackRead
                                        // Solo alertar si es una ranura del marco local (offset >= 32 y offset < allocated_frame_size)
                                        // No alertar sobre argumentos pasados por el llamador (offset >= allocated_frame_size)
                                        if tracker.allocated_frame_size > 0 
                                            && normalized_offset >= 32 
                                            && normalized_offset < tracker.allocated_frame_size 
                                            && !tracker.is_initialized(normalized_offset) 
                                        {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_UNINITIALIZED_STACK_READ,
                                                1, // Error
                                            ));
                                        }
                                    }

                                // Registro vivo: mov reg, val
                                if let (Operand::Reg(dst), _) = (&inst.operands[0], &inst.operands[1]) {
                                    let dst_lower = dst.to_ascii_lowercase();
                                    tracker.live_register_variables.insert(dst_lower, inst.line);
                                }
                            }
                        }
                        "xor" | "and" | "or" => {
                            if let Some(Operand::Reg(dst)) = inst.operands.first()
                                && canonical_reg_name(dst) == "rax" {
                                    last_lea_local_slot_in_rax = false;
                                }
                        }
                        _ => {}
                    }
                }
            }
        }

        issues
    }
}

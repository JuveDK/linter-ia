use crate::LintIssue;
use crate::parser::{ParsedLine, Operand};
use std::collections::HashMap;

pub const ERR_UNINITIALIZED_STACK_READ: u16 = 0x001A;
pub const ERR_STACK_FRAME_OUT_OF_BOUNDS: u16 = 0x001B;
pub const ERR_DANGLING_STACK_POINTER_RETURN: u16 = 0x001C;
pub const ERR_VOLATILE_VAR_CLOBBERED_BY_CALL: u16 = 0x001D;
pub const ERR_STACK_POINTER_DRIFT_MISALIGNMENT: u16 = 0x001E;
pub const ERR_CORRUPTED_DYNAMIC_STACK_EPILOGUE: u16 = 0x001F;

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
        self.slots.iter().any(|s| offset >= s.offset && offset < s.offset + (s.size.max(8) as i64) && s.initialized)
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

    // Si inner es exactamente el registro (ej. [rsp] o [rbp]), el offset es 0
    if inner.trim() == "rsp" || inner.trim() == "rbp" {
        return Some((reg.to_string(), 0));
    }

    // Buscar tokens numéricos con signo en inner
    // Ej: "rsp + 28h", "rbp - 16", "rsp + rcx*8 + 32", "rsp+4"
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
        let mut has_dynamic_stack_alignment = false;
        let mut restored_rsp_from_rbp = false;
        let mut prologue_frame_size: i64 = 0;
        let mut func_had_ret = false;
        let mut stack_pointer_aliases: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut known_invalid_pointers: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut pending_preserves = std::collections::HashSet::new();
        let mut pending_pure_simd = false;
        let mut current_func_preserves: std::collections::HashSet<String>;
        let mut current_func_pure_simd = false;
        let mut symbol_preserves: std::collections::HashMap<String, std::collections::HashSet<String>> = std::collections::HashMap::new();
        let mut symbol_pure_simd: std::collections::HashSet<String> = std::collections::HashSet::new();

        for line in lines {
            match line {
                ParsedLine::Directive { name, .. } => {
                    if name.eq_ignore_ascii_case("proc") || name.eq_ignore_ascii_case("endp") {
                        tracker.reset();
                        last_lea_local_slot_in_rax = false;
                        has_dynamic_stack_alignment = false;
                        restored_rsp_from_rbp = false;
                        stack_pointer_aliases.clear();
                        known_invalid_pointers.clear();
                    }
                }
                ParsedLine::Comment { text: c_text, .. } => {
                    let c_low = c_text.to_ascii_lowercase();
                    if c_low.contains("@asmlint:pure_simd") || c_low.contains("@asmlint:pure_kernel") {
                        pending_pure_simd = true;
                    }
                    if let Some(pos) = c_low.find("@asmlint:preserves") {
                        let rest = &c_low[pos + "@asmlint:preserves".len()..];
                        for item in rest.split(&[',', ' ', '\t', ';'][..]) {
                            let t = item.trim();
                            if !t.is_empty() {
                                let can = canonical_reg_name(t);
                                if !can.is_empty() {
                                    pending_preserves.insert(can.to_ascii_lowercase());
                                }
                            }
                        }
                    }
                }
                ParsedLine::Label { name, .. } => {
                    let name_low = name.to_ascii_lowercase();
                    let is_local = name.starts_with('.') || name.contains('.')
                        || name_low.starts_with("loop")
                        || name_low.starts_with("done")
                        || name_low.starts_with("skip");
                    if !is_local {
                        current_func_preserves = std::mem::take(&mut pending_preserves);
                        current_func_pure_simd = std::mem::take(&mut pending_pure_simd);
                        if !current_func_preserves.is_empty() {
                            symbol_preserves.insert(name_low.clone(), current_func_preserves.clone());
                        }
                        if current_func_pure_simd {
                            symbol_pure_simd.insert(name_low.clone());
                        }
                        tracker.reset();
                        prologue_frame_size = 0;
                        func_had_ret = false;
                        last_lea_local_slot_in_rax = false;
                        has_dynamic_stack_alignment = false;
                        restored_rsp_from_rbp = false;
                        stack_pointer_aliases.clear();
                        known_invalid_pointers.clear();
                    } else {
                        known_invalid_pointers.clear();
                        if func_had_ret {
                            tracker.allocated_frame_size = prologue_frame_size;
                            tracker.current_rsp_offset = prologue_frame_size;
                            func_had_ret = false;
                        }
                    }
                }
                ParsedLine::Instruction(inst) => {
                    let mn = inst.mnemonic.to_ascii_lowercase();

                    if func_had_ret && mn != "ret" && mn != "jmp" && mn != "ud2" && mn != "nop" && mn != "int3" {
                        tracker.allocated_frame_size = prologue_frame_size;
                        tracker.current_rsp_offset = prologue_frame_size;
                        func_had_ret = false;
                    }

                    match mn.as_str() {
                        "sub" => {
                            if inst.operands.len() >= 2 {
                                if let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1]) {
                                    if r.eq_ignore_ascii_case("rsp") {
                                        tracker.current_rsp_offset += *val;
                                        tracker.allocated_frame_size += *val;
                                        if prologue_frame_size == 0 {
                                            prologue_frame_size = tracker.allocated_frame_size;
                                        }
                                    }
                                } else if let (Operand::Reg(r), Operand::Reg(_)) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        has_dynamic_stack_alignment = true;
                                    }
                            }
                            if let Some(Operand::Reg(r)) = inst.operands.first() {
                                let can = canonical_reg_name(r);
                                known_invalid_pointers.remove(can);
                            }
                        }
                        "and" => {
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(r), _) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        has_dynamic_stack_alignment = true;
                                    }
                            if let Some(Operand::Reg(dst)) = inst.operands.first() {
                                let can = canonical_reg_name(dst);
                                if can == "rax" {
                                    last_lea_local_slot_in_rax = false;
                                }
                                known_invalid_pointers.remove(can);
                            }
                        }
                        "add" => {
                            let mut is_rsp = false;
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        tracker.current_rsp_offset -= *val;
                                        is_rsp = true;
                                        if has_dynamic_stack_alignment && !restored_rsp_from_rbp {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_CORRUPTED_DYNAMIC_STACK_EPILOGUE,
                                                1, // Error crítico
                                            ));
                                        }
                                    }
                            if !is_rsp && let Some(Operand::Reg(r)) = inst.operands.first() {
                                let can = canonical_reg_name(r);
                                known_invalid_pointers.remove(can);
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
                            if let Some(Operand::Reg(r)) = inst.operands.first() {
                                let can_r = canonical_reg_name(r);
                                if can_r == "rax" {
                                    last_lea_local_slot_in_rax = false;
                                }
                                stack_pointer_aliases.remove(can_r);
                                known_invalid_pointers.remove(can_r);
                            }
                        }
                        "call" => {
                            let mut target_preserves_opt: Option<std::collections::HashSet<String>> = None;
                            let mut is_pure_simd_target = false;
                            if let Some(Operand::LabelRef(target)) = inst.operands.first() {
                                let t_low = target.to_ascii_lowercase();
                                if let Some(p) = symbol_preserves.get(&t_low) {
                                    target_preserves_opt = Some(p.clone());
                                }
                                if symbol_pure_simd.contains(&t_low) {
                                    is_pure_simd_target = true;
                                }
                            }

                            if !current_func_pure_simd && !is_pure_simd_target {
                                for reg in tracker.live_register_variables.keys() {
                                    let can_reg = canonical_reg_name(reg);
                                    if let Some(target_p) = &target_preserves_opt
                                        && target_p.contains(can_reg) {
                                            continue;
                                        }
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
                            }
                            tracker.live_register_variables.clear();
                            last_lea_local_slot_in_rax = false;
                            for vol in &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"] {
                                known_invalid_pointers.remove(*vol);
                            }
                        }
                        "leave" => {
                            restored_rsp_from_rbp = true;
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
                            func_had_ret = true;
                            last_lea_local_slot_in_rax = false;
                        }
                        "lea" => {
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(dst), Operand::Mem(mem)) = (&inst.operands[0], &inst.operands[1]) {
                                    let can_dst = canonical_reg_name(dst);
                                    known_invalid_pointers.remove(can_dst);
                                    if let Some((_, offset)) = parse_stack_offset(mem) {
                                        tracker.mark_written(offset, 8, inst.line);
                                        if dst.eq_ignore_ascii_case("rsp") && offset % 16 != 0 {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_STACK_POINTER_DRIFT_MISALIGNMENT,
                                                2, // Advertencia
                                            ));
                                        }
                                    }
                                    if can_dst == "rax" {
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
                                if let (Operand::Reg(dst), Operand::Reg(src)) = (&inst.operands[0], &inst.operands[1]) {
                                    if dst.eq_ignore_ascii_case("rsp") && src.eq_ignore_ascii_case("rbp") {
                                        restored_rsp_from_rbp = true;
                                    }
                                    let can_dst = canonical_reg_name(dst);
                                    let can_src = canonical_reg_name(src);
                                    if can_src == "rsp" || stack_pointer_aliases.contains(can_src) {
                                        stack_pointer_aliases.insert(can_dst.to_string());
                                    } else {
                                        stack_pointer_aliases.remove(can_dst);
                                    }
                                    known_invalid_pointers.remove(can_dst);
                                } else if let (Operand::Reg(dst), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1]) {
                                    let can_dst = canonical_reg_name(dst);
                                    stack_pointer_aliases.remove(can_dst);
                                    let uval = *val as u64;
                                    if uval > 0x00007FFFFFFF0000 || (uval < 0x10000 && uval != 0) {
                                        known_invalid_pointers.insert(can_dst.to_string());
                                    } else {
                                        known_invalid_pointers.remove(can_dst);
                                    }
                                } else if let Some(Operand::Reg(dst)) = inst.operands.first() {
                                    let can_dst = canonical_reg_name(dst);
                                    stack_pointer_aliases.remove(can_dst);
                                    known_invalid_pointers.remove(can_dst);
                                }
                                if let (Operand::Reg(dst), _) = (&inst.operands[0], &inst.operands[1])
                                    && canonical_reg_name(dst) == "rax" {
                                        last_lea_local_slot_in_rax = false;
                                    }
                                // Detección de dereferencia de punteros inválidos conocidos: mov reg, [rsi] o mov [rsi], reg
                                for op in &inst.operands {
                                    if let Operand::Mem(m) = op {
                                        let m_low = m.to_ascii_lowercase();
                                        for inv_reg in &known_invalid_pointers {
                                            let has_inv_base = m_low.split(&['+', '-', '/', ' ', '[', ']', ':'][..]).any(|part| {
                                                let p = part.trim();
                                                if p.contains('*') || p.ends_with('*') {
                                                    return false;
                                                }
                                                canonical_reg_name(p) == inv_reg.as_str()
                                            });
                                            if has_inv_base {
                                                issues.push(LintIssue::new(
                                                    file_id,
                                                    inst.line,
                                                    inst.offset,
                                                    ERR_STACK_FRAME_OUT_OF_BOUNDS,
                                                    1, // Error
                                                ));
                                                break;
                                            }
                                        }
                                    }
                                }
                                // Detección de alias de puntero de pila: mov [rdi], val donde rdi apunta a pila sin marco
                                if let Operand::Mem(dst_mem) = &inst.operands[0] {
                                    let m_low = dst_mem.to_ascii_lowercase();
                                    for alias in &stack_pointer_aliases {
                                        if m_low.split(&['+', '-', '*', '/', ' ', '[', ']', ':'][..]).any(|tok| canonical_reg_name(tok.trim()) == alias.as_str())
                                            && tracker.allocated_frame_size == 0 {
                                                issues.push(LintIssue::new(
                                                    file_id,
                                                    inst.line,
                                                    inst.offset,
                                                    ERR_STACK_FRAME_OUT_OF_BOUNDS,
                                                    1, // Error
                                                ));
                                                break;
                                            }
                                    }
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

                                        // En Win64 ABI:
                                        // - Ranuras locales válidas: [0 .. allocated_frame_size - 8]
                                        // - Ranura de retorno: [allocated_frame_size .. allocated_frame_size + 8] (prohibido sobrescribir)
                                        // - Shadow space y argumentos del caller: [allocated_frame_size + 8 .. allocated_frame_size + max_caller_arg_offset]
                                        let max_caller_arg_offset = if current_func_pure_simd { 512 } else { 48 };
                                        let is_out_of_bounds = if tracker.allocated_frame_size == 0 {
                                            normalized_offset < 8 || normalized_offset > max_caller_arg_offset
                                        } else {
                                            normalized_offset < 0
                                                || (normalized_offset >= tracker.allocated_frame_size && normalized_offset < tracker.allocated_frame_size + 8)
                                                || normalized_offset > tracker.allocated_frame_size + max_caller_arg_offset
                                        };
                                        if is_out_of_bounds {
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

                                        // En Win64 ABI, las lecturas en [rsp + N] donde N >= current_rsp_offset + 8 corresponden
                                        // a argumentos 5º, 6º, etc. pasados en la pila por el llamador (caller-allocated stack parameters).
                                        // Solo se considera desbordamiento de marco si el offset es negativo ([rsp - N])
                                        if normalized_offset < 0 {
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
                                                if current_func_pure_simd { 2 } else { 1 },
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
                        "xor" | "or" => {
                            if let Some(Operand::Reg(dst)) = inst.operands.first() {
                                let can = canonical_reg_name(dst);
                                if can == "rax" {
                                    last_lea_local_slot_in_rax = false;
                                }
                                known_invalid_pointers.remove(can);
                                stack_pointer_aliases.remove(can);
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

use crate::LintIssue;
use crate::parser::{ParsedLine, Operand};
use crate::tracker::{canonical_reg_name, parse_stack_offset};
use super::LintRule;

pub const ERR_OPERAND_SIZE_MISMATCH: u16 = 0x0030;
pub const ERR_AMBIGUOUS_MEMORY_SIZE: u16 = 0x0031;
pub const ERR_MISSING_DIRECTION_FLAG_CLEAR: u16 = 0x0032;
pub const ERR_UNALIGNED_RIP_RELATIVE_DATA: u16 = 0x0033;
pub const ERR_RAW_BYTES_INSIDE_CODE_SECTION: u16 = 0x0034;
pub const ERR_SELF_MODIFYING_CODE_RISK: u16 = 0x0035;
pub const ERR_NULL_POINTER_DEREFERENCE: u16 = 0x0036;
pub const ERR_MISALIGNED_MEMORY_ACCESS: u16 = 0x0037;
pub const ERR_INVALID_SEGMENT_OVERRIDE: u16 = 0x0038;
pub const ERR_RIP_RELATIVE_INDEX_FORBIDDEN: u16 = 0x0039;
pub const ERR_EXCESSIVE_DISPLACEMENT: u16 = 0x003A;
pub const ERR_STRIDED_SCATTER_OVERHEAD: u16 = 0x003B;
pub const ERR_ZEROED_POINTER_DEREFERENCE: u16 = 0x003C;

pub struct OperandsAndPointersGroupRule;

fn get_reg_size(reg: &str) -> u32 {
    let r = reg.to_ascii_lowercase();
    match r.as_str() {
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" |
        "r8" | "r9" | "r10" | "r11" | "r12" | "r13" | "r14" | "r15" => 64,
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" |
        "r8d" | "r9d" | "r10d" | "r11d" | "r12d" | "r13d" | "r14d" | "r15d" => 32,
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" |
        "r8w" | "r9w" | "r10w" | "r11w" | "r12w" | "r13w" | "r14w" | "r15w" => 16,
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl" |
        "r8b" | "r9b" | "r10b" | "r11b" | "r12b" | "r13b" | "r14b" | "r15b" => 8,
        "xmm0" | "xmm1" | "xmm2" | "xmm3" | "xmm4" | "xmm5" | "xmm6" | "xmm7" |
        "xmm8" | "xmm9" | "xmm10" | "xmm11" | "xmm12" | "xmm13" | "xmm14" | "xmm15" |
        "xmm16" | "xmm17" | "xmm18" | "xmm19" | "xmm20" | "xmm21" | "xmm22" | "xmm23" |
        "xmm24" | "xmm25" | "xmm26" | "xmm27" | "xmm28" | "xmm29" | "xmm30" | "xmm31" => 128,
        "ymm0" | "ymm1" | "ymm2" | "ymm3" | "ymm4" | "ymm5" | "ymm6" | "ymm7" |
        "ymm8" | "ymm9" | "ymm10" | "ymm11" | "ymm12" | "ymm13" | "ymm14" | "ymm15" |
        "ymm16" | "ymm17" | "ymm18" | "ymm19" | "ymm20" | "ymm21" | "ymm22" | "ymm23" |
        "ymm24" | "ymm25" | "ymm26" | "ymm27" | "ymm28" | "ymm29" | "ymm30" | "ymm31" => 256,
        "zmm0" | "zmm1" | "zmm2" | "zmm3" | "zmm4" | "zmm5" | "zmm6" | "zmm7" |
        "zmm8" | "zmm9" | "zmm10" | "zmm11" | "zmm12" | "zmm13" | "zmm14" | "zmm15" |
        "zmm16" | "zmm17" | "zmm18" | "zmm19" | "zmm20" | "zmm21" | "zmm22" | "zmm23" |
        "zmm24" | "zmm25" | "zmm26" | "zmm27" | "zmm28" | "zmm29" | "zmm30" | "zmm31" => 512,
        _ => 0,
    }
}

fn get_mem_size_prefix(mem: &str) -> u32 {
    let m = mem.to_ascii_lowercase();
    // Extraer tokens fuera de los corchetes para detectar prefijos como 'byte ptr [rax]'
    // y no confundir con identificadores de variables como [bytes_written]
    let prefix_part = if let Some(idx) = m.find('[') {
        &m[..idx]
    } else {
        &m[..]
    };

    if prefix_part.contains("byte") {
        8
    } else if prefix_part.contains("word") && !prefix_part.contains("dword") && !prefix_part.contains("qword") && !prefix_part.contains("xmmword") && !prefix_part.contains("ymmword") && !prefix_part.contains("zmmword") {
        16
    } else if prefix_part.contains("dword") {
        32
    } else if prefix_part.contains("qword") {
        64
    } else if prefix_part.contains("xmmword") || prefix_part.contains("oword") {
        128
    } else if prefix_part.contains("ymmword") || prefix_part.contains("yword") {
        256
    } else if prefix_part.contains("zmmword") || prefix_part.contains("zword") {
        512
    } else {
        0
    }
}

impl LintRule for OperandsAndPointersGroupRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut issues = Vec::new();
        let mut has_cld = false;
        let mut in_code_section = false;
        let mut in_loop = false;
        let mut seen_prefetch_recently = 0;
        let mut zeroed_regs: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut zeroed_stack_slots: std::collections::HashSet<i64> = std::collections::HashSet::new();
        let mut current_rsp_offset: i64 = 0;
        let mut dynamic_rsp_aligned = false;

        for line in lines {
            match line {
                ParsedLine::Directive { name, args, .. } => {
                    let d = name.to_ascii_lowercase();
                    let args_str = args.join(" ").to_ascii_lowercase();
                    if d.contains(".text") || d.contains("code") || args_str.contains(".text") || args_str.contains("code") {
                        in_code_section = true;
                    } else if d.contains(".data") || d.contains(".bss") || d.contains(".rdata")
                        || args_str.contains(".data") || args_str.contains(".bss") || args_str.contains(".rdata") {
                        in_code_section = false;
                    }
                }
                ParsedLine::Comment { .. } => {}
                ParsedLine::Label { name, .. } => {
                    if !name.starts_with('.') {
                        has_cld = false;
                        zeroed_regs.clear();
                        zeroed_stack_slots.clear();
                        current_rsp_offset = 0;
                        dynamic_rsp_aligned = false;
                    }
                    let n = name.to_ascii_lowercase();
                    if (n.contains("loop") || n.contains("repeat") || n.contains("iter") || n.contains("spin")) && !n.contains("end") && !n.contains("exit") {
                        in_loop = true;
                        seen_prefetch_recently = 0;
                    } else if !n.starts_with('.') {
                        in_loop = false;
                        seen_prefetch_recently = 0;
                    }
                }
                ParsedLine::Instruction(inst) => {
                    let mn = inst.mnemonic.to_ascii_lowercase();
                    if mn.starts_with("prefetch") {
                        seen_prefetch_recently = 8;
                    } else if seen_prefetch_recently > 0 {
                        seen_prefetch_recently -= 1;
                    }

                    // 0x003B: StridedScatterOverhead (> 4096 bytes stride sin prefetch en bucle)
                    if in_loop && seen_prefetch_recently == 0 {
                        for op in &inst.operands {
                            if let Operand::Mem(m) = op {
                                let m_low = m.to_ascii_lowercase();
                                let has_large_stride = if let Some(bracket_idx) = m_low.find('[') {
                                    let inner = &m_low[bracket_idx+1..m_low.find(']').unwrap_or(m_low.len())];
                                    let mut has_big = false;
                                    for part in inner.split(&['+', '-'][..]) {
                                        let p = part.trim();
                                        if let Some(star_pos) = p.find('*') {
                                            let scale_str = p[star_pos+1..].trim();
                                            if let Ok(scale) = scale_str.parse::<u64>()
                                                && scale >= 4096 {
                                                    has_big = true;
                                                }
                                        }
                                        // Verificar si hay desplazamiento directo > 4096 en bucle
                                        if p.starts_with("0x") || p.starts_with("0X") {
                                            if let Ok(v) = u64::from_str_radix(&p[2..], 16)
                                                && v >= 4096 { has_big = true; }
                                        } else if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty()
                                            && let Ok(v) = p.parse::<u64>()
                                                && v >= 4096 { has_big = true; }
                                    }
                                    has_big
                                } else {
                                    false
                                };

                                if has_large_stride {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_STRIDED_SCATTER_OVERHEAD,
                                        2, // Warn de rendimiento
                                    ));
                                    break;
                                }
                            }
                        }
                    }

                    if mn == "cld" {
                        has_cld = true;
                    }

                    // 0x0032: MissingDirectionFlagClear (cld) para movsb, stosb, lodsb, scasb
                    if (mn == "movsb" || mn == "movsd" || mn == "movsq" || mn == "stosb" || mn == "stosq" || mn == "lodsb") && !has_cld {
                        issues.push(LintIssue::new(
                            file_id,
                            inst.line,
                            inst.offset,
                            ERR_MISSING_DIRECTION_FLAG_CLEAR,
                            2, // Advertencia
                        ));
                    }

                    // 0x0034: RawBytesInsideCodeSection (db, dw, dd dentro de sección .text)
                    if (mn == "db" || mn == "dw" || mn == "dd" || mn == "dq") && in_code_section {
                        issues.push(LintIssue::new(
                            file_id,
                            inst.line,
                            inst.offset,
                            ERR_RAW_BYTES_INSIDE_CODE_SECTION,
                            2,
                        ));
                    }

                    // Rastrear desplazamientos de RSP para chequeo estricto de alineación SIMD (16 bytes)
                    match mn.as_str() {
                        "push" => { current_rsp_offset += 8; }
                        "pop" => { current_rsp_offset -= 8; }
                        "sub" | "add" => {
                            if inst.operands.len() >= 2 {
                                if let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1]) {
                                    if r.eq_ignore_ascii_case("rsp") {
                                        if mn == "sub" { current_rsp_offset += *val; } else { current_rsp_offset -= *val; }
                                    }
                                } else if let (Operand::Reg(r), _) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        // Modificación dinámica de RSP (sub rsp, reg): la alineación deja de ser estática
                                        if !dynamic_rsp_aligned {
                                            current_rsp_offset += 8; // Presumir impar/desalineado hasta prueba de 'and rsp, -16'
                                        }
                                    }
                            }
                        }
                        "and" => {
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1])
                                && r.eq_ignore_ascii_case("rsp") && (*val == -16 || *val == 0xFFFFFFFFFFFFFFF0u64 as i64 || *val == 0xF0) {
                                    dynamic_rsp_aligned = true;
                                    current_rsp_offset = 0;
                                }
                        }
                        _ => {}
                    }

                    // 0x0037: MisalignedMemoryAccess con instrucciones SIMD alineadas
                    let is_aligned_simd_inst = matches!(mn.as_str(), "movaps" | "movapd" | "movdqa" | "vmovaps" | "vmovapd" | "vmovdqa");
                    if is_aligned_simd_inst {
                        for op in &inst.operands {
                            if let Operand::Mem(m) = op {
                                let m_lower = m.to_ascii_lowercase();
                                let mut is_aligned = false;
                                if m_lower.contains("rsp") || m_lower.contains("rbp") {
                                    let mut num_found = false;
                                    for token in m_lower.split(&['+', '-', ' ', '*', '[', ']'][..]) {
                                        let t = token.trim();
                                        if t.is_empty() || t == "rsp" || t == "rbp" || t == "dword" || t == "qword" || t == "xmmword" || t == "ptr" { continue; }
                                        let parsed = if let Some(stripped) = t.strip_prefix("0x") {
                                            u64::from_str_radix(stripped, 16).ok()
                                        } else if let Some(stripped) = t.strip_suffix('h') {
                                            u64::from_str_radix(stripped, 16).ok()
                                        } else {
                                            t.parse::<u64>().ok()
                                        };
                                        if let Some(val) = parsed {
                                            num_found = true;
                                            if (val as i64 + current_rsp_offset) % 16 == 0 {
                                                is_aligned = true;
                                            }
                                        }
                                    }
                                    if !num_found
                                        && current_rsp_offset % 16 == 0 {
                                            is_aligned = true;
                                        }
                                } else {
                                    // Direcciones que no sean de pila no se presumen desalineadas a menos que tengan un offset impar explícito
                                    let mut odd_offset = false;
                                    for token in m_lower.split(&['+', '-', ' ', '*', '[', ']'][..]) {
                                        let t = token.trim();
                                        if let Ok(val) = t.parse::<u64>()
                                            && val % 16 != 0 {
                                                odd_offset = true;
                                            }
                                    }
                                    if !odd_offset {
                                        is_aligned = true;
                                    }
                                }

                                if !is_aligned {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_MISALIGNED_MEMORY_ACCESS,
                                        2,
                                    ));
                                    break;
                                }
                            }
                        }
                    }

                    // Chequear operandos
                    for op in &inst.operands {
                        if let Operand::Mem(m) = op {
                            let m_lower = m.to_ascii_lowercase();

                            // 0x0036: NullPointerDereference [0]
                            let inside_brackets = if let Some(start_idx) = m_lower.find('[') {
                                if let Some(end_idx) = m_lower.rfind(']') {
                                    m_lower[start_idx + 1..end_idx].trim()
                                } else {
                                    m_lower.trim()
                                }
                            } else {
                                m_lower.trim()
                            };

                            // 0x0036: NullPointerDereference [0] o dirección fija no canónica en modo usuario
                            let is_segment_prefixed = m_lower.contains("gs:") || m_lower.contains("fs:");
                            if !is_segment_prefixed && (inside_brackets == "0" || inside_brackets == "0x0" || inside_brackets == "0h") {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_NULL_POINTER_DEREFERENCE,
                                    1, // Error
                                ));
                            } else if !is_segment_prefixed
                                && let Ok(val) = u64::from_str_radix(inside_brackets.trim_start_matches("0x").trim_end_matches(['h', 'H']), 16) {
                                    // En Windows x64 user-mode, direcciones > 0x7FFFFFFF0000 o punteros canónicos fijos fuera de rango son inválidos
                                    if !(0x10000..=0x00007FFFFFFF0000).contains(&val) {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            inst.line,
                                            inst.offset,
                                            ERR_NULL_POINTER_DEREFERENCE,
                                            1, // Error
                                        ));
                                    }
                                }

                            // 0x003C: ZeroedPointerDereference [rcx] o [gs:rcx+...] donde rcx fue puesto a 0
                            // LEA y NOP nunca dereferencian memoria física. En [base + index * scale], solo es nulo si TODOS los registros son cero.
                            if mn != "lea" && mn != "nop" && !mn.starts_with("prefetch") && !zeroed_regs.is_empty() {
                                let mut regs_in_mem = Vec::new();
                                for token in inside_brackets.split(&['+', '-', '*', ' ', ':', '\t'][..]) {
                                    let t = token.trim();
                                    let can = canonical_reg_name(t);
                                    if !can.is_empty() && !regs_in_mem.contains(&can) {
                                        regs_in_mem.push(can);
                                    }
                                }

                                if !regs_in_mem.is_empty() && regs_in_mem.iter().all(|r| zeroed_regs.contains(*r)) {
                                    let has_symbol_base = inside_brackets.split(&['+', '-', '*', ' ', ':', '\t'][..])
                                        .any(|token| {
                                            let t = token.trim();
                                            !t.is_empty()
                                                && canonical_reg_name(t).is_empty()
                                                && !t.chars().all(|c| c.is_ascii_digit() || c == 'x' || c == 'h' || c == 'X' || c == 'H')
                                                && t != "rel" && t != "qword" && t != "dword" && t != "word" && t != "byte"
                                                && t != "ptr" && t != "xmmword" && t != "ymmword" && t != "zmmword"
                                                && t != "gs" && t != "fs" && t != "cs" && t != "ds" && t != "es" && t != "ss"
                                        });

                                    let has_valid_displacement_base = inside_brackets.split(&['+', '-', '*', ' ', ':', '\t'][..])
                                        .any(|token| {
                                            let t = token.trim().trim_start_matches("0x").trim_start_matches("0X").trim_end_matches(['h', 'H']);
                                            if let Ok(val) = u64::from_str_radix(t, 16) {
                                                (0x10000..=0x00007FFFFFFF0000).contains(&val)
                                            } else {
                                                false
                                            }
                                        });

                                    if !has_symbol_base && !has_valid_displacement_base {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            inst.line,
                                            inst.offset,
                                            ERR_ZEROED_POINTER_DEREFERENCE,
                                            1, // Error crítico
                                        ));
                                    }
                                }
                            }

                            // 0x0038: InvalidSegmentOverride (ds:, es:)
                            if m_lower.contains("ds:") || m_lower.contains("es:") {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_INVALID_SEGMENT_OVERRIDE,
                                    1,
                                ));
                            }

                            // 0x0035: SelfModifyingCodeRisk (escritura directa en memoria apuntada por el puntero de instrucción rip)
                            if (m_lower.contains("rip") || m_lower.contains("eip")) && matches!(mn.as_str(), "mov" | "stos" | "stosb" | "stosd" | "stosq")
                                && let Some(Operand::Mem(_)) = inst.operands.first() {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_SELF_MODIFYING_CODE_RISK,
                                        1,
                                    ));
                                }

                            // 0x0033: UnalignedRipRelativeData
                            // Acceso relativo a RIP / rel sobre datos que no garantizan alineación natural
                            if (m_lower.contains("rel") || m_lower.contains("rip")) && !m_lower.contains("align") {
                                for token in m_lower.split(&['+', '-', ' ', '*', '[', ']'][..]) {
                                    let t = token.trim();
                                    if let Ok(disp) = t.parse::<u64>()
                                        && disp > 0 && disp % 8 != 0 {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_UNALIGNED_RIP_RELATIVE_DATA,
                                                2, // Advertencia
                                            ));
                                            break;
                                        }
                                }
                            }

                            // 0x0039: RipRelativeIndexForbidden [rel rax + rcx]
                            // En x86_64 el direccionamiento RIP no admite registro de índice
                            if m_lower.contains("rel") || m_lower.contains("rip") {
                                let has_index_reg = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"].iter().any(|&r| {
                                    m_lower.split(&['+', '-', '*', ' ', '[', ']'][..]).any(|tok| tok.trim() == r)
                                });
                                if has_index_reg {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_RIP_RELATIVE_INDEX_FORBIDDEN,
                                        1,
                                    ));
                                }
                            }

                            // 0x003A: ExcessiveDisplacement (> 32-bit displacement cuando indexa con registros)
                            let has_reg_in_mem = m_lower.split(&['+', '-', ' ', '*', '[', ']'][..]).any(|tok| !canonical_reg_name(tok.trim()).is_empty());
                            for token in m_lower.split(&['+', '-', ' ', '*', '[', ']'][..]) {
                                let t = token.trim();
                                if t.is_empty() { continue; }
                                let parsed = if let Some(stripped) = t.strip_prefix("0x") {
                                    u64::from_str_radix(stripped, 16).ok().map(|v| v as i64)
                                } else if let Some(stripped) = t.strip_suffix('h') {
                                    u64::from_str_radix(stripped, 16).ok().map(|v| v as i64)
                                } else {
                                    t.parse::<i64>().ok()
                                };
                                if let Some(val) = parsed
                                    && has_reg_in_mem
                                    && (!(-0x80000000..=0x7FFFFFFF).contains(&val)) {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            inst.line,
                                            inst.offset,
                                            ERR_EXCESSIVE_DISPLACEMENT,
                                            1,
                                        ));
                                        break;
                                    }
                            }
                        }
                    }

                    // 0x0030: OperandSizeMismatch & 0x0031: AmbiguousMemorySize
                    if inst.operands.len() == 2 {
                        // Caso 1: Reg vs Reg
                        if let (Operand::Reg(r1), Operand::Reg(r2)) = (&inst.operands[0], &inst.operands[1]) {
                            let s1 = get_reg_size(r1);
                            let s2 = get_reg_size(r2);
                            let is_shift_with_cl = matches!(mn.as_str(), "shl" | "shr" | "sar" | "sal" | "rol" | "ror" | "rcl" | "rcr") && r2.eq_ignore_ascii_case("cl");
                            let is_conversion = mn.starts_with("cvtt") || mn.starts_with("cvt") || mn.starts_with("vcvt");
                            if s1 != 0 && s2 != 0 && s1 != s2
                                && !is_shift_with_cl
                                && !is_conversion
                                && !mn.starts_with("movzx") && !mn.starts_with("movsx") && mn != "movsxd" {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_OPERAND_SIZE_MISMATCH,
                                        1,
                                    ));
                                }
                        }

                        // Caso 2: Reg vs Mem con size prefix explícito
                        if let (Operand::Reg(r), Operand::Mem(m)) = (&inst.operands[0], &inst.operands[1]) {
                            let mut r_size = get_reg_size(r);
                            let m_size = get_mem_size_prefix(m);
                            let is_scalar_sse = matches!(mn.as_str(), "movss" | "vmovss" | "movsd" | "vmovsd" | "cvtsi2ss" | "vcvtsi2ss" | "cvtsi2sd" | "vcvtsi2sd");
                            if is_scalar_sse && r.starts_with('x') {
                                r_size = if mn.contains("ss") { 32 } else { 64 };
                            }
                            if r_size != 0 && m_size != 0 && r_size != m_size
                                && !mn.starts_with("movzx") && !mn.starts_with("movsx") && mn != "movsxd" {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_OPERAND_SIZE_MISMATCH,
                                        1,
                                    ));
                                }
                        }

                        // Caso 3: Mem vs Reg con size prefix explícito
                        if let (Operand::Mem(m), Operand::Reg(r)) = (&inst.operands[0], &inst.operands[1]) {
                            let m_size = get_mem_size_prefix(m);
                            let mut r_size = get_reg_size(r);
                            let is_scalar_sse = matches!(mn.as_str(), "movss" | "vmovss" | "movsd" | "vmovsd");
                            if is_scalar_sse && r.starts_with('x') {
                                r_size = if mn.contains("ss") { 32 } else { 64 };
                            }
                            if m_size != 0 && r_size != 0 && m_size != r_size {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_OPERAND_SIZE_MISMATCH,
                                    1,
                                    ));
                            }
                        }

                        // Ambiguous memory size: mov [rax], 1 sin 'byte', 'dword', 'qword'
                        if let (Operand::Mem(m), Operand::Imm(_)) = (&inst.operands[0], &inst.operands[1]) {
                            let has_size = get_mem_size_prefix(m) != 0;
                            if !has_size {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_AMBIGUOUS_MEMORY_SIZE,
                                    1,
                                ));
                            }
                        }
                    }

                    // Ambiguous memory size para operaciones unarias con memoria: inc [rax], dec [rax], not [rax]
                    if inst.operands.len() == 1 && matches!(mn.as_str(), "inc" | "dec" | "not" | "neg")
                        && let Operand::Mem(m) = &inst.operands[0] {
                            let has_size = get_mem_size_prefix(m) != 0;
                            if !has_size {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_AMBIGUOUS_MEMORY_SIZE,
                                    1,
                                ));
                            }
                        }

                    // Rastreo de puesta a cero de registros: xor reg, reg / mov reg, 0
                    if mn == "xor" && inst.operands.len() == 2 {
                        if let (Operand::Reg(r1), Operand::Reg(r2)) = (&inst.operands[0], &inst.operands[1]) {
                            let can1 = canonical_reg_name(r1);
                            let can2 = canonical_reg_name(r2);
                            if !can1.is_empty() && can1 == can2 {
                                zeroed_regs.insert(can1.to_string());
                            }
                        }
                    } else if mn == "mov" && inst.operands.len() == 2 {
                        // Escritura en pila: mov [rsp + off], reg / mov [rsp + off], 0
                        if let (Operand::Mem(m), src_op) = (&inst.operands[0], &inst.operands[1])
                            && let Some((_, off)) = parse_stack_offset(m) {
                                match src_op {
                                    Operand::Imm(0) => {
                                        zeroed_stack_slots.insert(off);
                                    }
                                    Operand::Reg(r) => {
                                        let can = canonical_reg_name(r);
                                        if !can.is_empty() && zeroed_regs.contains(can) {
                                            zeroed_stack_slots.insert(off);
                                        } else {
                                            zeroed_stack_slots.remove(&off);
                                        }
                                    }
                                    _ => {
                                        zeroed_stack_slots.remove(&off);
                                    }
                                }
                            }

                        // Lectura de pila a registro: mov reg, [rsp + off]
                        if let (Operand::Reg(r), Operand::Mem(m)) = (&inst.operands[0], &inst.operands[1]) {
                            let can = canonical_reg_name(r);
                            if !can.is_empty() {
                                if let Some((_, off)) = parse_stack_offset(m) {
                                    if zeroed_stack_slots.contains(&off) {
                                        zeroed_regs.insert(can.to_string());
                                    } else {
                                        zeroed_regs.remove(can);
                                    }
                                } else {
                                    zeroed_regs.remove(can);
                                }
                            }
                        } else if let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1]) {
                            let can = canonical_reg_name(r);
                            if !can.is_empty() {
                                if *val == 0 {
                                    zeroed_regs.insert(can.to_string());
                                } else {
                                    zeroed_regs.remove(can);
                                }
                            }
                        } else if let Some(Operand::Reg(r)) = inst.operands.first() {
                            let can = canonical_reg_name(r);
                            if !can.is_empty() {
                                zeroed_regs.remove(can);
                            }
                        }
                    } else if mn == "ret" || mn == "jmp" || mn == "ud2" {
                        // Corte de flujo incondicional: no propagar registros en cero a la siguiente rama
                        zeroed_regs.clear();
                        zeroed_stack_slots.clear();
                    } else if mn == "call" {
                        // Invalida registros volátiles de la ABI Win64 (retorno en rax, clobber en rcx/rdx/r8-r11)
                        for vol in &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"] {
                            zeroed_regs.remove(*vol);
                        }
                    } else if let Some(Operand::Reg(r)) = inst.operands.first() {
                        let can = canonical_reg_name(r);
                        if !can.is_empty() {
                            zeroed_regs.remove(can);
                        }
                    }
                }
            }
        }

        issues
    }
}

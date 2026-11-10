use crate::LintIssue;
use crate::parser::{ParsedLine, Operand};
use crate::tracker::canonical_reg_name;
use super::LintRule;

pub const ERR_JUMP_WITHOUT_COMPARISON: u16 = 0x0020;
pub const ERR_SIGNED_UNSIGNED_MISMATCH: u16 = 0x0021;
pub const ERR_DEAD_CODE_AFTER_UNCONDITIONAL_JUMP: u16 = 0x0022;
pub const ERR_LOOP_INSTRUCTION_DEPRECATION: u16 = 0x0023;
pub const ERR_INFINITE_LOOP_DETECTED: u16 = 0x0024;
pub const ERR_JUMP_TO_NEXT_INSTRUCTION: u16 = 0x0025;
pub const ERR_INVERTED_BRANCH_CONDITION: u16 = 0x0026;
pub const ERR_REDUNDANT_COMPARISON: u16 = 0x0027;
pub const ERR_CMP_SAME_REGISTER: u16 = 0x0028;
pub const WARN_RAW_SYSCALL_INVOCATION: u16 = 0x0029;
pub const WARN_UNPRODUCTIVE_SPIN_LOOP: u16 = 0x004F;

pub struct ControlFlowGroupRule;

impl LintRule for ControlFlowGroupRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut issues = Vec::new();

        let mut prev_mnemonic: Option<String> = None;
        let mut last_flag_setter: Option<String> = None;
        let mut pending_pure_kernel = false;
        let mut current_func_pure_kernel = false;
        let mut prev_first_reg: Option<&'static str> = None;
        let mut prev_has_rel_or_offset = false;
        let mut after_unconditional = false;
        let mut last_label: Option<String> = None;
        let mut last_label_line_offset: Option<(u32, u32)> = None;
        let mut had_conditional_escape = false;
        let mut loop_has_pause = false;
        let mut loop_has_memory_or_state_change = false;

        for (idx, line) in lines.iter().enumerate() {
            match line {
                ParsedLine::Label { name, line: l, offset: o } => {
                    after_unconditional = false;
                    had_conditional_escape = false;
                    loop_has_pause = false;
                    loop_has_memory_or_state_change = false;
                    last_label = Some(name.to_ascii_lowercase());
                    last_label_line_offset = Some((*l, *o));
                    if !name.starts_with('.') {
                        current_func_pure_kernel = std::mem::take(&mut pending_pure_kernel);
                        last_flag_setter = None;
                    }
                }
                ParsedLine::Directive { name, .. } => { if name.contains("if") || name.contains("else") || name.contains("endif") { after_unconditional = false; } }
                ParsedLine::Comment { text: c_text, .. } => {
                    let c_low = c_text.to_ascii_lowercase();
                    if c_low.contains("@asmlint:pure_simd") || c_low.contains("@asmlint:pure_kernel") {
                        pending_pure_kernel = true;
                    }
                }
                ParsedLine::Instruction(inst) => {
                    let mn = inst.mnemonic.to_ascii_lowercase();

                    // 0x0022: DeadCodeAfterUnconditionalJump
                    if after_unconditional {
                        issues.push(LintIssue::new(
                            file_id,
                            inst.line,
                            inst.offset,
                            ERR_DEAD_CODE_AFTER_UNCONDITIONAL_JUMP,
                            2, // Advertencia
                        ));
                    }

                    // 0x0023: LoopInstructionDeprecation
                    if mn == "loop" || mn == "loope" || mn == "loopne" {
                        issues.push(LintIssue::new(
                            file_id,
                            inst.line,
                            inst.offset,
                            ERR_LOOP_INSTRUCTION_DEPRECATION,
                            2,
                        ));
                    }

                    // 0x0029: RawSyscallInvocation (syscall nativo directo en modo usuario Windows sin wrapper ntdll)
                    if mn == "syscall" || mn == "sysenter" {
                        issues.push(LintIssue::new(
                            file_id,
                            inst.line,
                            inst.offset,
                            WARN_RAW_SYSCALL_INVOCATION,
                            2, // Advertencia crítica de portabilidad Win64
                        ));
                    }

                    // 0x0028: CmpSameRegister (cmp reg, reg -> test reg, reg)
                    if mn == "cmp" && inst.operands.len() == 2
                        && let (Operand::Reg(r1), Operand::Reg(r2)) = (&inst.operands[0], &inst.operands[1])
                            && r1.eq_ignore_ascii_case(r2) {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_CMP_SAME_REGISTER,
                                    2,
                                ));
                            }

                    // 0x0027: RedundantComparison (cmp reg, 0 justo después de test/sub/add/or/xor sobre ese mismo reg)
                    if mn == "cmp" && inst.operands.len() == 2
                        && let (Operand::Reg(r1), Operand::Imm(0)) = (&inst.operands[0], &inst.operands[1])
                            && let Some(prev) = &prev_mnemonic
                                && (prev == "test" || prev == "sub" || prev == "add" || prev == "or" || prev == "xor" || prev == "and")
                                    && prev_first_reg == Some(canonical_reg_name(r1))
                                {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_REDUNDANT_COMPARISON,
                                        2,
                                    ));
                                }

                    // Saltos condicionales
                    let is_jcc = matches!(mn.as_str(),
                        "je" | "jne" | "jz" | "jnz" | "jg" | "jge" | "jl" | "jle" | "ja" | "jae" | "jb" | "jbe"
                        | "js" | "jns" | "jo" | "jno" | "jp" | "jnp"
                    );

                    if is_jcc {
                        had_conditional_escape = true;
                        // 0x0020: JumpWithoutComparison
                        let is_chained_jcc = prev_mnemonic.as_deref().map(|p| matches!(p,
                            "je" | "jne" | "jz" | "jnz" | "jg" | "jge" | "jl" | "jle" | "ja" | "jae" | "jb" | "jbe"
                            | "js" | "jns" | "jo" | "jno" | "jp" | "jnp"
                        )).unwrap_or(false);

                        let prev_alters_flags = prev_mnemonic.as_deref().map(|p| matches!(p,
                            "cmp" | "test" | "sub" | "add" | "and" | "or" | "xor" | "inc" | "dec" | "shr" | "shl" | "sar" | "neg"
                            | "bt" | "bts" | "btr" | "btc" | "bsf" | "bsr" | "tzcnt" | "lzcnt" | "popcnt" | "cmpxchg" | "xadd"
                            | "ucomiss" | "vucomiss" | "ucomisd" | "vucomisd" | "comiss" | "vcomiss" | "comisd" | "vcomisd" | "imul"
                        )).unwrap_or(false);

                        let has_valid_comparison = if current_func_pure_kernel {
                            prev_alters_flags || last_flag_setter.is_some()
                        } else {
                            prev_alters_flags || (is_chained_jcc && last_flag_setter.is_some())
                        };

                        if !has_valid_comparison {
                            issues.push(LintIssue::new(
                                file_id,
                                inst.line,
                                inst.offset,
                                ERR_JUMP_WITHOUT_COMPARISON,
                                1,
                            ));
                        }

                        // 0x004F: UnproductiveSpinLoop (bucle cerrado por salto condicional directo a la etiqueta sin pause ni I/O)
                        if !loop_has_pause && !loop_has_memory_or_state_change
                            && let Some(Operand::LabelRef(target)) = inst.operands.first()
                                && last_label.as_ref().map(|l| l.eq_ignore_ascii_case(target)).unwrap_or(false)
                                    && let Some((l, o)) = last_label_line_offset {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            l,
                                            o,
                                            WARN_UNPRODUCTIVE_SPIN_LOOP,
                                            2, // Advertencia: bucle spin sin pause que quema CPU y destruye la ejecución fuera de orden
                                        ));
                                    }
                        let is_signed_jump = matches!(mn.as_str(), "jg" | "jge" | "jl" | "jle");
                        if is_signed_jump && prev_has_rel_or_offset {
                            issues.push(LintIssue::new(
                                file_id,
                                inst.line,
                                inst.offset,
                                ERR_SIGNED_UNSIGNED_MISMATCH,
                                2,
                            ));
                        }

                        // 0x0026: InvertedBranchCondition (patrón redundante: jcc skip seguido inmediatamente de jmp target)
                        if let Some(ParsedLine::Instruction(next_inst)) = lines.get(idx + 1)
                            && next_inst.mnemonic.eq_ignore_ascii_case("jmp")
                                && let Some(ParsedLine::Label { name: skip_lbl, .. }) = lines.get(idx + 2)
                                    && let Some(Operand::LabelRef(target)) = inst.operands.first()
                                        && target.eq_ignore_ascii_case(skip_lbl) {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_INVERTED_BRANCH_CONDITION,
                                                2,
                                            ));
                                        }
                    }

                    // 0x0025: JumpToNextInstruction (aplica tanto a saltos condicionales jcc como incondicionales jmp)
                    if (is_jcc || mn == "jmp") && !inst.operands.is_empty()
                        && let Some(Operand::LabelRef(target)) = inst.operands.first()
                            && let Some(ParsedLine::Label { name: next_lbl, .. }) = lines.get(idx + 1)
                                && target.eq_ignore_ascii_case(next_lbl) {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_JUMP_TO_NEXT_INSTRUCTION,
                                        2,
                                    ));
                                }

                    if mn == "pause" {
                        loop_has_pause = true;
                    }
                    if mn == "call" || matches!(mn.as_str(), "in" | "out" | "rdtsc" | "cpuid") || inst.operands.iter().any(|op| matches!(op, Operand::Mem(_))) {
                        loop_has_memory_or_state_change = true;
                    }

                    // 0x0024: InfiniteLoopDetected (jmp $ o jmp a la etiqueta inmediatamente anterior sin condición de salida)
                    if mn == "jmp" {
                        if let Some(Operand::LabelRef(target)) = inst.operands.first() {
                            let is_self_loop = *target == "$" || (!had_conditional_escape && last_label.as_ref().map(|l| l.eq_ignore_ascii_case(target)).unwrap_or(false));
                            if is_self_loop {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_INFINITE_LOOP_DETECTED,
                                    2,
                                ));
                            } else if had_conditional_escape && !loop_has_pause && !loop_has_memory_or_state_change
                                && last_label.as_ref().map(|l| l.eq_ignore_ascii_case(target)).unwrap_or(false) {
                                    // 0x004F: UnproductiveSpinLoop (bucle cerrado con escape condicional pero sin pause ni I/O ni memoria ni llamadas)
                                    if let Some((l, o)) = last_label_line_offset {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            l,
                                            o,
                                            WARN_UNPRODUCTIVE_SPIN_LOOP,
                                            2, // Advertencia de estrangulamiento de pipeline de CPU
                                        ));
                                    }
                                }
                        }
                        after_unconditional = true;
                    } else { after_unconditional = mn == "ret"; }

                    // Guardar estado previo (cero alocaciones)
                    let alters_flags = matches!(mn.as_str(),
                        "cmp" | "test" | "sub" | "add" | "and" | "or" | "xor" | "inc" | "dec" | "shr" | "shl" | "sar" | "neg"
                        | "bt" | "bts" | "btr" | "btc" | "bsf" | "bsr" | "tzcnt" | "lzcnt" | "popcnt" | "cmpxchg" | "xadd"
                        | "ucomiss" | "vucomiss" | "ucomisd" | "vucomisd" | "comiss" | "vcomiss" | "comisd" | "vcomisd" | "imul"
                    );
                    let preserves_flags = matches!(mn.as_str(),
                        "mov" | "movzx" | "movsx" | "movsxd" | "lea" | "nop" | "push" | "pop" | "xchg"
                    ) || is_jcc;

                    if alters_flags {
                        last_flag_setter = Some(mn.clone());
                    } else if !preserves_flags {
                        last_flag_setter = None;
                    }

                    prev_first_reg = inst.operands.first().and_then(|op| match op {
                        Operand::Reg(r) => Some(canonical_reg_name(r)),
                        _ => None,
                    });
                    prev_has_rel_or_offset = inst.operands.iter().any(|op| match op {
                        Operand::Mem(m) => m.contains("rel") || m.contains("offset"),
                        Operand::LabelRef(l) => l.contains("rel") || l.contains("offset"),
                        _ => false,
                    });
                    prev_mnemonic = Some(mn);
                }
            }
        }

        issues
    }
}


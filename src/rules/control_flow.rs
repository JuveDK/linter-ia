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

pub struct ControlFlowGroupRule;

impl LintRule for ControlFlowGroupRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut issues = Vec::new();

        let mut prev_mnemonic: Option<String> = None;
        let mut prev_operands: Vec<String> = Vec::new();
        let mut after_unconditional = false;
        let mut last_label: Option<String> = None;
        let mut had_conditional_escape = false;

        for (idx, line) in lines.iter().enumerate() {
            match line {
                ParsedLine::Label { name, .. } => {
                    after_unconditional = false;
                    had_conditional_escape = false;
                    last_label = Some(name.to_ascii_lowercase());
                }
                ParsedLine::Directive { .. } => {}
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
                                    && prev_operands.first().map(|s| canonical_reg_name(s) == canonical_reg_name(r1)).unwrap_or(false)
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
                    );

                    if is_jcc {
                        had_conditional_escape = true;
                        // 0x0020: JumpWithoutComparison
                        if let Some(prev) = &prev_mnemonic {
                            let alters_flags = matches!(prev.as_str(),
                                "cmp" | "test" | "sub" | "add" | "and" | "or" | "xor" | "inc" | "dec" | "shr" | "shl" | "sar" | "neg"
                                | "bt" | "bts" | "btr" | "btc" | "bsf" | "bsr" | "tzcnt" | "lzcnt" | "popcnt" | "cmpxchg" | "xadd"
                            );
                            if !alters_flags {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_JUMP_WITHOUT_COMPARISON,
                                    1,
                                ));
                            }
                        } else {
                            // Salto condicional al inicio sin comparación
                            issues.push(LintIssue::new(
                                file_id,
                                inst.line,
                                inst.offset,
                                ERR_JUMP_WITHOUT_COMPARISON,
                                1,
                            ));
                        }

                        // 0x0021: SignedUnsignedMismatch (saltos con signo tras comparar punteros rel/memoria de 64 bits)
                        let is_signed_jump = matches!(mn.as_str(), "jg" | "jge" | "jl" | "jle");
                        if is_signed_jump && prev_operands.iter().any(|op| op.contains("rel") || op.contains("offset")) {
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
                            }
                        }
                        after_unconditional = true;
                    } else { after_unconditional = mn == "ret"; }

                    // Guardar estado previo
                    prev_mnemonic = Some(mn);
                    prev_operands = inst.operands.iter().map(|op| match op {
                        Operand::Reg(r) => r.to_string(),
                        Operand::Imm(n) => n.to_string(),
                        Operand::Mem(m) => m.clone(),
                        Operand::LabelRef(l) => l.to_string(),
                        Operand::StringLiteral(s) => s.to_string(),
                    }).collect();
                }
            }
        }

        issues
    }
}

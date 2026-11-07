use crate::LintIssue;
use crate::parser::{ParsedLine, Operand};
use super::LintRule;

pub const ERR_REDUNDANT_MOVE: u16 = 0x0040;
pub const ERR_SUBOPTIMAL_ZEROING: u16 = 0x0041;
pub const ERR_PARTIAL_REGISTER_STALL: u16 = 0x0042;
pub const ERR_CONSECUTIVE_OVERWRITTEN_REGISTER: u16 = 0x0043;
pub const ERR_INEFFICIENT_STACK_FRAME: u16 = 0x0044;
pub const ERR_MULTI_BYTE_NOP_OPTIMIZATION: u16 = 0x0045;
pub const ERR_INEFFICIENT_MULTIPLICATION: u16 = 0x0046;
pub const ERR_MISSING_VZEROUPPER: u16 = 0x0047;
pub const ERR_XMM_FALSE_DEPENDENCY: u16 = 0x0048;
pub const ERR_BROKEN_MACRO_FUSION: u16 = 0x0049;
pub const ERR_UNALIGNED_LOOP_HEADER: u16 = 0x004A;
pub const ERR_CACHE_POLLUTION_ON_BULK_WRITE: u16 = 0x004B;

pub struct MicroarchitectureGroupRule;

impl LintRule for MicroarchitectureGroupRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut issues = Vec::new();

        let mut ymm_dirty = false;
        let mut consecutive_nops = 0;
        let mut first_nop_line = 0;
        let mut first_nop_offset = 0;
        let mut prev_cmp_test_line: Option<(u32, u32)> = None;
        let mut instructions_since_cmp = 0;
        let mut last_written_reg: Option<(String, u32, u32)> = None;
        let mut last_instruction_was_vxorps = false;

        let mut last_directive_was_align = false;
        let mut loop_label_pos: Option<(String, u32, u32)> = None;

        for line in lines {
            match line {
                ParsedLine::Label { name, line: l, offset: o } => {
                    let n = name.to_ascii_lowercase();
                    // Solo advertir si es un loop real de entrada y no está alineado
                    if (n.starts_with(".loop") || n.contains("loop")) && !n.contains("exit") && !n.contains("end") && !last_directive_was_align {
                        issues.push(LintIssue::new(
                            file_id,
                            *l,
                            *o,
                            ERR_UNALIGNED_LOOP_HEADER,
                            3,
                        ));
                    }
                    loop_label_pos = Some((n, *l, *o));
                    last_directive_was_align = false;
                }
                ParsedLine::Directive { name, args, .. } => {
                    let d = name.to_ascii_lowercase();
                    let a = args.join(" ").to_ascii_lowercase();
                    if d == "align" || a.contains("align") {
                        last_directive_was_align = true;
                    }
                }
                ParsedLine::Instruction(inst) => {
                    last_directive_was_align = false;
                    let mn = inst.mnemonic.to_ascii_lowercase();

                    // 0x004B: CachePollutionOnBulkWrite (bucle con mov en vez de vmovntdq)
                    if (mn == "mov" || mn == "vmovdqu") && inst.operands.iter().any(|op| matches!(op, Operand::Mem(_)))
                        && let Some((lbl, _, _)) = &loop_label_pos
                            && (lbl.contains("bulk") || lbl.contains("copy") || lbl.contains("fill")) {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_CACHE_POLLUTION_ON_BULK_WRITE,
                                    2,
                                ));
                            }

                    // 0x0044: InefficientStackFrame (enter / leave)
                    if mn == "enter" || mn == "leave" {
                        issues.push(LintIssue::new(
                            file_id,
                            inst.line,
                            inst.offset,
                            ERR_INEFFICIENT_STACK_FRAME,
                            2, // Warn
                        ));
                    }

                    // 0x0045: MultiByteNopOptimization
                    if mn == "nop" {
                        if consecutive_nops == 0 {
                            first_nop_line = inst.line;
                            first_nop_offset = inst.offset;
                        }
                        consecutive_nops += 1;
                        if consecutive_nops >= 2 {
                            issues.push(LintIssue::new(
                                file_id,
                                first_nop_line,
                                first_nop_offset,
                                ERR_MULTI_BYTE_NOP_OPTIMIZATION,
                                3, // Nota
                            ));
                            consecutive_nops = 0;
                        }
                    } else {
                        consecutive_nops = 0;
                    }

                    // Rastro AVX / YMM / ZMM
                    if mn.starts_with('v') && !mn.starts_with("vzeroupper") {
                        for op in &inst.operands {
                            if let Operand::Reg(r) = op {
                                let r_low = r.to_ascii_lowercase();
                                if r_low.starts_with("ymm") || r_low.starts_with("zmm") {
                                    ymm_dirty = true;
                                }
                            }
                        }
                    }

                    if mn == "vzeroupper" {
                        ymm_dirty = false;
                    }

                    // 0x0047: MissingVZeroUpper al hacer call o ret
                    if (mn == "call" || mn == "ret") && ymm_dirty {
                        issues.push(LintIssue::new(
                            file_id,
                            inst.line,
                            inst.offset,
                            ERR_MISSING_VZEROUPPER,
                            1, // Error crítico de microarquitectura
                        ));
                        ymm_dirty = false;
                    }

                    // 0x0048: XmmFalseDependency (movss xmm, mem o cvtsi2ss sin previa rotura de dependencia vxorps)
                    if (mn == "movss" || mn == "cvtsi2ss" || mn == "movsd") && inst.operands.len() >= 2
                        && let Operand::Reg(dst) = &inst.operands[0]
                            && dst.to_ascii_lowercase().starts_with("xmm") && !last_instruction_was_vxorps {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_XMM_FALSE_DEPENDENCY,
                                    2,
                                ));
                            }

                    // Actualizar si fue vxorps
                    last_instruction_was_vxorps = mn == "vxorps" || mn == "xorps";

                    // 0x0046: InefficientMultiplication (imul reg, potencia de 2)
                    if (mn == "imul" || mn == "mul") && inst.operands.len() >= 2
                        && let Some(Operand::Imm(val)) = inst.operands.last()
                            && *val > 0 && (*val & (*val - 1)) == 0 {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_INEFFICIENT_MULTIPLICATION,
                                    2,
                                ));
                            }

                    // Macro-fusión: monitorear cmp/test y jcc
                    if mn == "cmp" || mn == "test" {
                        prev_cmp_test_line = Some((inst.line, inst.offset));
                        instructions_since_cmp = 0;
                    } else if mn.starts_with('j') && mn != "jmp" {
                        // 0x0049: BrokenMacroFusion
                        if instructions_since_cmp > 0 && instructions_since_cmp < 3
                            && let Some((l, o)) = prev_cmp_test_line {
                                issues.push(LintIssue::new(
                                    file_id,
                                    l,
                                    o,
                                    ERR_BROKEN_MACRO_FUSION,
                                    3, // Nota de optimización
                                ));
                            }
                        prev_cmp_test_line = None;
                        instructions_since_cmp = 0;
                    } else {
                        if prev_cmp_test_line.is_some() {
                            instructions_since_cmp += 1;
                        }
                    }

                    // 0x0040: RedundantMove (mov reg, reg)
                    // NOTA DE SILICIO ANTI-BYPASS: En x86_64, `mov eax, eax` NO es redundante; es el idiom canónico de hardware para limpiar los 32 bits superiores de RAX en 1 ciclo
                    if mn == "mov" && inst.operands.len() == 2
                        && let (Operand::Reg(d), Operand::Reg(s)) = (&inst.operands[0], &inst.operands[1]) {
                            let d_low = d.to_ascii_lowercase();
                            let s_low = s.to_ascii_lowercase();
                            if d_low == s_low {
                                let is_32bit_zero_extend = matches!(d_low.as_str(), "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "r8d" | "r9d" | "r10d" | "r11d" | "r12d" | "r13d" | "r14d" | "r15d");
                                if !is_32bit_zero_extend {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_REDUNDANT_MOVE,
                                        2,
                                    ));
                                }
                            }
                        }

                    // 0x0041: SuboptimalZeroing (mov eax, 0 / mov rax, 0)
                    if mn == "mov" && inst.operands.len() == 2
                        && let (Operand::Reg(_), Operand::Imm(0)) = (&inst.operands[0], &inst.operands[1]) {
                            issues.push(LintIssue::new(
                                file_id,
                                inst.line,
                                inst.offset,
                                ERR_SUBOPTIMAL_ZEROING,
                                2,
                            ));
                        }

                    // 0x0042: PartialRegisterStall (escribir al/ax y no movzx)
                    if mn == "mov" && inst.operands.len() >= 2
                        && let Operand::Reg(d) = &inst.operands[0] {
                            let d_lower = d.to_ascii_lowercase();
                            if matches!(d_lower.as_str(), "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "ax" | "bx" | "cx" | "dx") {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_PARTIAL_REGISTER_STALL,
                                    3,
                                ));
                            }
                        }

                    // 0x0043: ConsecutiveOverwrittenRegister
                    if (mn == "mov" || mn == "xor" || mn == "lea") && inst.operands.len() >= 2 {
                        if let Operand::Reg(d) = &inst.operands[0] {
                            let d_lower = d.to_ascii_lowercase();
                            if let Some((prev_reg, prev_l, prev_o)) = &last_written_reg
                                && prev_reg == &d_lower {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        *prev_l,
                                        *prev_o,
                                        ERR_CONSECUTIVE_OVERWRITTEN_REGISTER,
                                        2,
                                    ));
                                }
                            last_written_reg = Some((d_lower, inst.line, inst.offset));
                        }
                    } else {
                        last_written_reg = None;
                    }
                }
            }
        }

        issues
    }
}

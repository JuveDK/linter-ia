use crate::LintIssue;
use crate::parser::{ParsedLine, Operand};
use crate::tracker::canonical_reg_name;
use super::LintRule;

pub const ERR_STACK_MISALIGNED: u16 = 0x0001;
pub const ERR_MISSING_SHADOW_SPACE: u16 = 0x0002;
pub const ERR_NON_VOLATILE_CLOBBER: u16 = 0x0003;
pub const ERR_MISSING_NON_VOLATILE_RESTORE: u16 = 0x0004;
pub const ERR_UNBALANCED_STACK_ON_RET: u16 = 0x0005;
pub const ERR_REDUNDANT_SHADOW_ALLOCATION: u16 = 0x0006;
pub const ERR_EXCESSIVE_STACK_ALLOCATION: u16 = 0x0007;
pub const ERR_MISSING_FUNCTION_EPILOGUE: u16 = 0x0008;
pub const ERR_CALLEE_ARGUMENT_CLOBBER: u16 = 0x0009;
pub const ERR_INVALID_RET_IMMEDIATE: u16 = 0x000A;

const NON_VOLATILE_REGS: &[&str] = &[
    "rbx", "rsi", "rdi", "rbp", "r12", "r13", "r14", "r15"
];

const CALLEE_ARG_REGS: &[&str] = &[
    "rcx", "rdx", "r8", "r9"
];

pub struct Win64AbiGroupRule;

impl LintRule for Win64AbiGroupRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut issues = Vec::new();
        let mut current_stack_alloc: i64 = 0;
        let mut consecutive_shadow_allocs = 0;
        let mut pushed_regs = std::collections::HashSet::new();
        let mut popped_regs = std::collections::HashSet::new();
        let mut clobbered_arg_regs = std::collections::HashSet::new();
        let mut in_function = false;
        let mut function_has_ret = false;
        let mut last_inst_line = 0;
        let mut last_inst_offset = 0;

        for line in lines {
            match line {
                ParsedLine::Label { name, line: l, offset: o } => {
                    let is_local_label = name.starts_with('.');
                    if !is_local_label {
                        // Si ya estábamos en función y no terminó en ret o jmp
                        if in_function && !function_has_ret {
                            issues.push(LintIssue::new(
                                file_id,
                                last_inst_line,
                                last_inst_offset,
                                ERR_MISSING_FUNCTION_EPILOGUE,
                                1,
                            ));
                        }
                        in_function = true;
                        function_has_ret = false;
                        current_stack_alloc = 0;
                        consecutive_shadow_allocs = 0;
                        pushed_regs.clear();
                        popped_regs.clear();
                        clobbered_arg_regs.clear();
                    }
                    last_inst_line = *l;
                    last_inst_offset = *o;
                }
                ParsedLine::Instruction(inst) => {
                    last_inst_line = inst.line;
                    last_inst_offset = inst.offset;
                    let mn = inst.mnemonic.to_ascii_lowercase();

                    match mn.as_str() {
                        "sub" => {
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        current_stack_alloc += *val;

                                        // 0x0006 - RedundantShadowAllocation
                                        if *val == 0x20 || *val == 0x28 {
                                            consecutive_shadow_allocs += 1;
                                            if consecutive_shadow_allocs > 1 {
                                                issues.push(LintIssue::new(
                                                    file_id,
                                                    inst.line,
                                                    inst.offset,
                                                    ERR_REDUNDANT_SHADOW_ALLOCATION,
                                                    2,
                                                ));
                                            }
                                        } else {
                                            consecutive_shadow_allocs = 0;
                                        }

                                        // 0x0007 - ExcessiveStackAllocation (> 4096 sin chkstk)
                                        if current_stack_alloc > 4096 {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_EXCESSIVE_STACK_ALLOCATION,
                                                1,
                                            ));
                                        }
                                    }
                        }
                        "add" => {
                            let mut is_rsp = false;
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        current_stack_alloc -= *val;
                                        consecutive_shadow_allocs = 0;
                                        is_rsp = true;
                                    }
                            if !is_rsp {
                                // Si add opera sobre rcx/rdx/r8/r9, cuenta como RMW
                                if let Some(Operand::Reg(dst)) = inst.operands.first() {
                                    let can_dst = canonical_reg_name(dst);
                                    if clobbered_arg_regs.contains(can_dst) {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            inst.line,
                                            inst.offset,
                                            ERR_CALLEE_ARGUMENT_CLOBBER,
                                            1,
                                        ));
                                        clobbered_arg_regs.remove(can_dst);
                                    }
                                }
                            }
                        }
                        "push" => {
                            current_stack_alloc += 8;
                            consecutive_shadow_allocs = 0;
                            if let Some(Operand::Reg(r)) = inst.operands.first() {
                                let can_r = canonical_reg_name(r);
                                if NON_VOLATILE_REGS.contains(&can_r) {
                                    pushed_regs.insert(can_r.to_string());
                                }
                            }
                        }
                        "pop" => {
                            current_stack_alloc -= 8;
                            consecutive_shadow_allocs = 0;
                            if let Some(Operand::Reg(r)) = inst.operands.first() {
                                let can_r = canonical_reg_name(r);
                                if NON_VOLATILE_REGS.contains(&can_r) {
                                    popped_regs.insert(can_r.to_string());
                                }
                            }
                        }
                        "call" => {
                            consecutive_shadow_allocs = 0;
                            // 0x0002 - MissingShadowSpace
                            if current_stack_alloc < 32 {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_MISSING_SHADOW_SPACE,
                                    1,
                                ));
                            }

                            // 0x0001 - StackMisaligned
                            if (current_stack_alloc + 8) % 16 != 0 {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_STACK_MISALIGNED,
                                    1,
                                ));
                            }

                            // Argument registers pasan a ser inválidos (clobbered) tras call
                            for reg in CALLEE_ARG_REGS {
                                clobbered_arg_regs.insert(reg.to_string());
                            }
                        }
                        "ret" => {
                            function_has_ret = true;

                            // 0x000A - InvalidRetImmediate (ret N en 64-bit)
                            if !inst.operands.is_empty() {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_INVALID_RET_IMMEDIATE,
                                    1,
                                ));
                            }

                            // 0x0005 - UnbalancedStackOnRet
                            if current_stack_alloc != 0 {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_UNBALANCED_STACK_ON_RET,
                                    1,
                                ));
                            }

                            // 0x0004 - MissingNonVolatileRestore
                            for reg in &pushed_regs {
                                if !popped_regs.contains(reg) {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_MISSING_NON_VOLATILE_RESTORE,
                                        1,
                                    ));
                                    break;
                                }
                            }
                        }
                        "jmp" => {
                            function_has_ret = true;
                        }
                        _ => {
                            // Monitoreo de 0x0003: NonVolatileClobber (usando canonical_reg_name para atrapar ebx, bl, edi, r12d, etc.)
                            if let Some(Operand::Reg(r)) = inst.operands.first() {
                                let can_r = canonical_reg_name(r);
                                if NON_VOLATILE_REGS.contains(&can_r) && !pushed_regs.contains(can_r)
                                    && matches!(mn.as_str(), "mov" | "xor" | "lea" | "add" | "sub" | "inc" | "dec" | "and" | "or" | "not" | "neg" | "shl" | "shr") {
                                        // Exceptuar mov rbp, rsp si se está configurando el marco
                                        let is_frame_setup = can_r == "rbp" && inst.operands.get(1).is_some_and(|op| match op {
                                            Operand::Reg(src) => canonical_reg_name(src) == "rsp",
                                            _ => false,
                                        });
                                        if !is_frame_setup {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_NON_VOLATILE_CLOBBER,
                                                1,
                                            ));
                                        }
                                    }
                            }

                            // Monitoreo de 0x0009: CalleeArgumentClobber
                            // En instrucciones RMW (add, inc, dec, xor, etc.) el operando destino [0] cuenta como lectura previa!
                            let is_rmw = matches!(mn.as_str(), "add" | "sub" | "inc" | "dec" | "xor" | "and" | "or" | "shl" | "shr" | "sar");
                            if is_rmw
                                && let Some(Operand::Reg(dst)) = inst.operands.first() {
                                    let can_dst = canonical_reg_name(dst);
                                    if clobbered_arg_regs.contains(can_dst) {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            inst.line,
                                            inst.offset,
                                            ERR_CALLEE_ARGUMENT_CLOBBER,
                                            1, // Error
                                        ));
                                        clobbered_arg_regs.remove(can_dst);
                                    }
                                }

                            // Verificar si alguno de los operandos fuente lee el registro clobbered
                            if inst.operands.len() >= 2 {
                                for src_op in &inst.operands[1..] {
                                    if let Operand::Reg(r) = src_op {
                                        let can_r = canonical_reg_name(r);
                                        if clobbered_arg_regs.contains(can_r) {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_CALLEE_ARGUMENT_CLOBBER,
                                                1, // Error
                                            ));
                                            clobbered_arg_regs.remove(can_r);
                                        }
                                    } else if let Operand::Mem(m) = src_op {
                                        // Extraer tokens o palabras delimitadas de la memoria para evitar falsos positivos con identificadores
                                        // Ej: [rel buffer_rcx_data] no debe matchear "rcx", pero [rcx + 8] o [ecx] o [cl] sí debe matchear.
                                        let m_lower = m.to_ascii_lowercase();
                                        for &arg in CALLEE_ARG_REGS {
                                            if clobbered_arg_regs.contains(arg) {
                                                let is_match = m_lower.split(&['+', '-', '*', '/', ' ', '[', ']', ':'][..])
                                                    .any(|token| {
                                                        let t = token.trim();
                                                        canonical_reg_name(t) == arg
                                                    });
                                                if is_match {
                                                    issues.push(LintIssue::new(
                                                        file_id,
                                                        inst.line,
                                                        inst.offset,
                                                        ERR_CALLEE_ARGUMENT_CLOBBER,
                                                        1,
                                                    ));
                                                    clobbered_arg_regs.remove(arg);
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Si se reasigna el registro de argumento puramente (ej: mov rcx, val / lea rdx, [mem]), ya no está clobbered
                            if !is_rmw
                                && let Some(Operand::Reg(dst)) = inst.operands.first() {
                                    let can_dst = canonical_reg_name(dst);
                                    if CALLEE_ARG_REGS.contains(&can_dst) {
                                        clobbered_arg_regs.remove(can_dst);
                                    }
                                }
                        }
                    }
                }
                _ => {}
            }
        }

        // Si terminó el archivo y la última función no tiene ret
        if in_function && !function_has_ret {
            issues.push(LintIssue::new(
                file_id,
                last_inst_line,
                last_inst_offset,
                ERR_MISSING_FUNCTION_EPILOGUE,
                1,
            ));
        }

        issues
    }
}

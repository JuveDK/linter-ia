use crate::LintIssue;
use crate::parser::{ParsedLine, Operand};
use super::LintRule;

pub const ERR_MISSING_MEMORY_FENCE: u16 = 0x0050;
pub const ERR_MISSING_READ_BARRIER: u16 = 0x0051;
pub const ERR_DANGEROUS_LOCK_PREFIX: u16 = 0x0052;
pub const ERR_ATOMIC_RMW_WITHOUT_LOCK: u16 = 0x0053;
pub const ERR_SPINLOCK_WITHOUT_PAUSE: u16 = 0x0054;
pub const ERR_LOCK_PREFIX_ON_STACK_MEMORY: u16 = 0x0055;

const VALID_LOCK_MNEMONICS: &[&str] = &[
    "add", "adc", "and", "btc", "btr", "bts", "cmpxchg", "cmpxchg8b", "cmpxchg16b",
    "dec", "inc", "neg", "not", "or", "sbb", "sub", "xor", "xadd", "xchg"
];

pub struct ConcurrencyGroupRule;

impl LintRule for ConcurrencyGroupRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut issues = Vec::new();

        let mut in_spin_loop = false;
        let mut spin_loop_has_pause = false;
        let mut spin_loop_line = 0;
        let mut spin_loop_offset = 0;
        let mut last_spin_label: Option<String> = None;

        let mut pending_sfence_line: Option<(u32, u32)> = None;
        let mut pending_read_barrier_line: Option<(u32, u32)> = None;
        let mut stack_pointer_regs = std::collections::HashSet::new();
        stack_pointer_regs.insert("rsp".to_string());
        stack_pointer_regs.insert("rbp".to_string());

        for line in lines {
            match line {
                ParsedLine::Label { name, line: l, offset: o } => {
                    let n = name.to_ascii_lowercase();
                    if !name.starts_with('.') {
                        stack_pointer_regs.clear();
                        stack_pointer_regs.insert("rsp".to_string());
                        stack_pointer_regs.insert("rbp".to_string());
                    }
                    let is_spin_name = n.split(&['_', '.', '-']).any(|tok| matches!(tok, "spin" | "spinlock" | "wait" | "retry" | "spinloop"))
                        || n == "lock" || n.starts_with("lock_") || n.ends_with("_lock") || n.starts_with(".lock");
                    if is_spin_name {
                        in_spin_loop = true;
                        spin_loop_has_pause = false;
                        spin_loop_line = *l;
                        spin_loop_offset = *o;
                        last_spin_label = Some(n);
                    }
                }
                ParsedLine::Directive { .. } => {}
                ParsedLine::Comment { .. } => {}
                ParsedLine::Instruction(inst) => {
                    let mn = inst.mnemonic.to_ascii_lowercase();

                    // Rastrear alias de registros que copian rsp o rbp (ej: mov rbx, rsp)
                    if mn == "mov" && inst.operands.len() >= 2 {
                        if let (Operand::Reg(dst), Operand::Reg(src)) = (&inst.operands[0], &inst.operands[1]) {
                            let src_can = crate::tracker::canonical_reg_name(src);
                            let dst_can = crate::tracker::canonical_reg_name(dst);
                            if !src_can.is_empty() && stack_pointer_regs.contains(src_can) {
                                stack_pointer_regs.insert(dst_can.to_string());
                            } else if !dst_can.is_empty() && dst_can != "rsp" && dst_can != "rbp" {
                                stack_pointer_regs.remove(dst_can);
                            }
                        } else if let Some(Operand::Reg(dst)) = inst.operands.first() {
                            let dst_can = crate::tracker::canonical_reg_name(dst);
                            if !dst_can.is_empty() && dst_can != "rsp" && dst_can != "rbp" {
                                stack_pointer_regs.remove(dst_can);
                            }
                        }
                    } else if let Some(Operand::Reg(dst)) = inst.operands.first() {
                        let dst_can = crate::tracker::canonical_reg_name(dst);
                        if !dst_can.is_empty() && dst_can != "rsp" && dst_can != "rbp"
                            && matches!(mn.as_str(), "add" | "sub" | "xor" | "and" | "or" | "pop" | "lea") {
                            stack_pointer_regs.remove(dst_can);
                        }
                    }

                    if mn == "pause" {
                        spin_loop_has_pause = true;
                    }

                    if mn == "lfence" {
                        pending_read_barrier_line = None;
                    }

                    if mn == "sfence" || mn == "mfence" {
                        pending_sfence_line = None;
                    }

                    // 0x0052: DangerousLockPrefix
                    // Puede venir como inst.prefix == Some("lock") o como mn == "lock"
                    let has_lock = inst.prefix.is_some_and(|p| p.eq_ignore_ascii_case("lock")) || mn == "lock";
                    if has_lock {
                        let actual_mn = if mn == "lock" {
                            // Si lock vino solo o con operando
                            inst.operands.first().and_then(|op| match op {
                                Operand::LabelRef(id) => Some(id.to_ascii_lowercase()),
                                _ => None,
                            }).unwrap_or_default()
                        } else {
                            mn.clone()
                        };

                        let has_mem_op = inst.operands.iter().any(|op| matches!(op, Operand::Mem(_)));
                        let is_authorized_rmw = actual_mn.is_empty() || VALID_LOCK_MNEMONICS.contains(&actual_mn.as_str());

                        // En hardware, LOCK sin memoria o en instrucciones no atómicas como MOV detona #UD inmediatamente
                        if !has_mem_op || !is_authorized_rmw {
                            issues.push(LintIssue::new(
                                file_id,
                                inst.line,
                                inst.offset,
                                ERR_DANGEROUS_LOCK_PREFIX,
                                1, // Error de hardware: genera Invalid Opcode Exception (#UD)
                            ));
                        }

                        // 0x0055: LockPrefixOnStackMemory (penalización severa de bus y anti-patrón de silicio: lock sobre [rsp]/[rbp] o registros alias de pila)
                        for op in &inst.operands {
                            if let Operand::Mem(m) = op {
                                let m_low = m.to_ascii_lowercase();
                                let is_stack_access = stack_pointer_regs.iter().any(|r| {
                                    m_low.split(&['+', '-', '*', ' ', ':', '[', ']'][..]).any(|tok| tok.trim() == r)
                                });
                                if is_stack_access {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_LOCK_PREFIX_ON_STACK_MEMORY,
                                        2, // Advertencia crítica de arquitectura
                                    ));
                                    break;
                                }
                            }
                        }
                    }

                    // 0x0053: AtomicRmwWithoutLock (RMW en memoria compartida o bucle de bloqueo sin prefijo lock)
                    let is_rmw = matches!(mn.as_str(), "inc" | "dec" | "add" | "sub" | "btc" | "bts" | "btr" | "cmpxchg" | "xadd");
                    let has_lock_prefix = inst.prefix.is_some_and(|p| p.eq_ignore_ascii_case("lock"));
                    if in_spin_loop && is_rmw && inst.operands.iter().any(|op| matches!(op, Operand::Mem(_))) && !has_lock_prefix {
                        issues.push(LintIssue::new(
                            file_id,
                            inst.line,
                            inst.offset,
                            ERR_ATOMIC_RMW_WITHOUT_LOCK,
                            1,
                        ));
                    }

                    // 0x0050: MissingMemoryFence (escritura en SHM / streaming store sin sfence)
                    if matches!(mn.as_str(), "vmovntdq" | "movntq" | "movnti" | "movntps" | "movntpd" | "vmovntps" | "vmovntpd") {
                        pending_sfence_line = Some((inst.line, inst.offset));
                    }

                    // 0x0051: MissingReadBarrier (lectura de flags de sincronización en bucle spin sin lfence)
                    if in_spin_loop && (mn == "mov" || mn == "test" || mn == "cmp") && inst.operands.iter().any(|op| matches!(op, Operand::Mem(_))) {
                        pending_read_barrier_line = Some((inst.line, inst.offset));
                    }

                    if mn == "ret"
                        && let Some((l, o)) = pending_sfence_line {
                            issues.push(LintIssue::new(
                                file_id,
                                l,
                                o,
                                ERR_MISSING_MEMORY_FENCE,
                                1,
                            ));
                            pending_sfence_line = None;
                        }

                    // 0x0054: SpinlockWithoutPause y 0x0051: MissingReadBarrier al cerrar el bucle
                    if in_spin_loop && (mn == "jmp" || mn.starts_with('j'))
                        && let Some(Operand::LabelRef(target)) = inst.operands.first()
                            && let Some(current_label) = &last_spin_label
                                && target.eq_ignore_ascii_case(current_label) {
                                    if !spin_loop_has_pause {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            spin_loop_line,
                                            spin_loop_offset,
                                            ERR_SPINLOCK_WITHOUT_PAUSE,
                                            2, // Advertencia
                                        ));
                                    }
                                    if let Some((l, o)) = pending_read_barrier_line {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            l,
                                            o,
                                            ERR_MISSING_READ_BARRIER,
                                            2, // Advertencia
                                        ));
                                        pending_read_barrier_line = None;
                                    }
                                    in_spin_loop = false;
                                }
                }
            }
        }

        issues
    }
}

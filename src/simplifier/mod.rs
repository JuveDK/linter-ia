use crate::parser::{ParsedLine, Operand};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeepholeSuggestion {
    pub line: u32,
    pub original: String,
    pub replacement: String,
    pub description: &'static str,
    pub performance_gain: &'static str,
}

pub struct PeepholeOptimizer;

impl PeepholeOptimizer {
    pub fn new() -> Self {
        Self
    }

    pub fn optimize(&self, lines: &[ParsedLine]) -> Vec<PeepholeSuggestion> {
        let mut suggestions = Vec::new();

        for line in lines {
            if let ParsedLine::Instruction(inst) = line {
                let mn = inst.mnemonic.to_ascii_lowercase();

                // 1. mov reg, 0 -> xor reg32, reg32
                if mn == "mov" && inst.operands.len() == 2
                    && let (Operand::Reg(dst), Operand::Imm(0)) = (&inst.operands[0], &inst.operands[1]) {
                        let reg_lower = dst.to_ascii_lowercase();
                        let reg32 = to_reg32(&reg_lower);
                        suggestions.push(PeepholeSuggestion {
                            line: inst.line,
                            original: format!("mov {}, 0", dst),
                            replacement: format!("xor {}, {}", reg32, reg32),
                            description: "Puesta a cero mediante XOR de 32 bits (rompe dependencias RAT y reduce tamaño)",
                            performance_gain: "De 5/7 bytes a 2 bytes; 0 latencia en RAT",
                        });
                    }

                // 2. imul reg, 2^N -> shl reg, N (Solo imul de 2 operandos, excluyendo val <= 1, cálculo entero con trailing_zeros)
                if mn == "imul" && inst.operands.len() == 2
                    && let (Operand::Reg(dst), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1])
                        && *val > 1 && (*val & (*val - 1)) == 0 {
                            let shift = (*val as u64).trailing_zeros();
                            suggestions.push(PeepholeSuggestion {
                                line: inst.line,
                                original: format!("imul {}, {}", dst, val),
                                replacement: format!("shl {}, {}", dst, shift),
                                description: "Multiplicación por potencia de dos reemplazada por desplazamiento lógico",
                                performance_gain: "De 3-4 ciclos de multiplicador a 1 ciclo de ALU",
                            });
                        }

                // 3. cmp reg, 0 o cmp reg, reg -> test reg, reg
                if mn == "cmp" && inst.operands.len() == 2 {
                    if let (Operand::Reg(r1), Operand::Imm(0)) = (&inst.operands[0], &inst.operands[1]) {
                        suggestions.push(PeepholeSuggestion {
                            line: inst.line,
                            original: format!("cmp {}, 0", r1),
                            replacement: format!("test {}, {}", r1, r1),
                            description: "Comparación con cero sustituida por test del mismo registro",
                            performance_gain: "Opcode más corto de 2 bytes y apto para macro-fusión directa",
                        });
                    } else if let (Operand::Reg(r1), Operand::Reg(r2)) = (&inst.operands[0], &inst.operands[1])
                        && r1.eq_ignore_ascii_case(r2) {
                            suggestions.push(PeepholeSuggestion {
                                line: inst.line,
                                original: format!("cmp {}, {}", r1, r2),
                                replacement: format!("test {}, {}", r1, r2),
                                description: "Comparación de igualdad con sí mismo sustituida por test",
                                performance_gain: "Opcode más compacto y apto para macro-fusión",
                            });
                        }
                }

                // 4. movss/cvtsi2ss xmm, mem sin vxorps previo -> vxorps xmm, xmm, xmm + vmovss
                if (mn == "movss" || mn == "cvtsi2ss") && inst.operands.len() >= 2
                    && let Operand::Reg(dst) = &inst.operands[0]
                        && dst.to_ascii_lowercase().starts_with("xmm") {
                            let src_repr = match &inst.operands[1] {
                                Operand::Reg(r) => r.to_string(),
                                Operand::Imm(imm) => imm.to_string(),
                                Operand::Mem(m) => m.clone(),
                                Operand::LabelRef(l) => l.to_string(),
                                Operand::StringLiteral(s) => format!("\"{}\"", s),
                            };
                            suggestions.push(PeepholeSuggestion {
                                line: inst.line,
                                original: format!("{} {}, {}", mn, dst, src_repr),
                                replacement: format!("vxorps {}, {}, {}\n    {} {}, {}", dst, dst, dst, mn, dst, src_repr),
                                description: "Ruptura física de falsa dependencia en registros XMM escalares",
                                performance_gain: "Elimina parones de pipeline de hardware",
                            });
                        }
            }
        }

        suggestions
    }
}

impl Default for PeepholeOptimizer {
    fn default() -> Self {
        Self::new()
    }
}

fn to_reg32(reg: &str) -> &str {
    match reg {
        "rax" | "eax" | "ax" | "al" | "ah" => "eax",
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "ebx",
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "ecx",
        "rdx" | "edx" | "dx" | "dl" | "dh" => "edx",
        "rsi" | "esi" | "si" | "sil" => "esi",
        "rdi" | "edi" | "di" | "dil" => "edi",
        "rbp" | "ebp" | "bp" | "bpl" => "ebp",
        "rsp" | "esp" | "sp" | "spl" => "esp",
        "r8" | "r8d" | "r8w" | "r8b" => "r8d",
        "r9" | "r9d" | "r9w" | "r9b" => "r9d",
        "r10" | "r10d" | "r10w" | "r10b" => "r10d",
        "r11" | "r11d" | "r11w" | "r11b" => "r11d",
        "r12" | "r12d" | "r12w" | "r12b" => "r12d",
        "r13" | "r13d" | "r13w" | "r13b" => "r13d",
        "r14" | "r14d" | "r14w" | "r14b" => "r14d",
        "r15" | "r15d" | "r15w" | "r15b" => "r15d",
        other => other,
    }
}

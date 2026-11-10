use std::fs;
use std::path::Path;
use goblin::pe::PE;
use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, MasmFormatter};

use crate::LintIssue;
use crate::parser::Parser;
use crate::rules::RuleEngine;

pub struct PeDisasmLinter {
    engine: RuleEngine,
}

impl PeDisasmLinter {
    pub fn new() -> Self {
        Self {
            engine: RuleEngine::new_all_rules(),
        }
    }

    /// Comprueba si los bytes corresponden al encabezado "MZ" de un binario Portable Executable
    pub fn is_pe_binary(bytes: &[u8]) -> bool {
        bytes.len() >= 2 && bytes[0] == b'M' && bytes[1] == b'Z'
    }

    /// Audita un binario PE (.exe o .dll) leyendo sus secciones ejecutables y desmontando el flujo
    pub fn lint_pe_file(&self, path: &Path) -> Result<Vec<LintIssue>, String> {
        let buffer = fs::read(path)
            .map_err(|e| format!("Error leyendo binario PE '{}': {}", path.display(), e))?;

        self.lint_pe_bytes(&buffer).map(|(issues, _)| issues)
    }

    /// Audita directamente los bytes de memoria de un binario PE
    pub fn lint_pe_bytes(&self, bytes: &[u8]) -> Result<(Vec<LintIssue>, String), String> {
        let pe = PE::parse(bytes)
            .map_err(|e| format!("Error parseando cabeceras PE: {}", e))?;

        if !pe.is_64 {
            return Err("Binario PE de 32 bits no soportado. ASMLint está optimizado exclusivamente para arquitecturas x64.".to_string());
        }

        let image_base = pe.image_base as u64;
        let mut total_issues = Vec::new();
        let mut accumulated_asm = String::new();

        // 1. Extraer el mapa de funciones de la sección .pdata (RUNTIME_FUNCTION: 12 bytes cada una)
        // struct RuntimeFunction { begin_rva: u32, end_rva: u32, unwind_info_rva: u32 }
        let mut functions: Vec<(u64, u64)> = Vec::new();

        if let Some(pdata_sec) = pe.sections.iter().find(|s| s.name().unwrap_or("").starts_with(".pdata")) {
            let offset = pdata_sec.pointer_to_raw_data as usize;
            let size = pdata_sec.size_of_raw_data as usize;
            if offset + size <= bytes.len() {
                let pdata_bytes = &bytes[offset..offset + size];
                let num_entries = size / 12;
                for i in 0..num_entries {
                    let entry_offset = i * 12;
                    let begin_rva = u32::from_le_bytes(pdata_bytes[entry_offset..entry_offset + 4].try_into().unwrap_or([0; 4])) as u64;
                    let end_rva = u32::from_le_bytes(pdata_bytes[entry_offset + 4..entry_offset + 8].try_into().unwrap_or([0; 4])) as u64;
                    if begin_rva < end_rva {
                        functions.push((begin_rva, end_rva));
                    }
                }
            }
        }

        // Si .pdata contiene funciones registradas, auditamos función por función de forma aislada
        if !functions.is_empty() {
            // Localizar la sección ejecutable principal (.text)
            for (begin_rva, end_rva) in functions {
                // Encontrar a qué sección pertenece la función
                if let Some(sec) = pe.sections.iter().find(|s| {
                    let s_start = s.virtual_address as u64;
                    let s_size = if s.virtual_size > 0 { s.virtual_size as u64 } else { s.size_of_raw_data as u64 };
                    begin_rva >= s_start && begin_rva < s_start + s_size
                }) {
                    let sec_rva = sec.virtual_address as u64;
                    let raw_offset = sec.pointer_to_raw_data as usize;
                    let func_offset_in_sec = (begin_rva - sec_rva) as usize;
                    let func_len = (end_rva - begin_rva) as usize;

                    let start_in_file = raw_offset + func_offset_in_sec;
                    let end_in_file = start_in_file + func_len;

                    if end_in_file <= bytes.len() {
                        let func_bytes = &bytes[start_in_file..end_in_file];
                        let func_va = image_base + begin_rva;

                        let asm_text = self.disassemble_single_function(func_bytes, func_va, begin_rva);
                        accumulated_asm.push_str(&asm_text);
                        let mut parser = Parser::new(asm_text.as_bytes());
                        let parsed_lines = parser.parse_all();

                        let issues = self.engine.analyze(1, &parsed_lines);
                        total_issues.extend(issues);
                    }
                }
            }

            return Ok((total_issues, accumulated_asm));
        }

        // Fallback: Si no tiene .pdata, recorrer las secciones ejecutables completas (.text)
        for section in &pe.sections {
            let is_executable = (section.characteristics & 0x20000000) != 0;
            if !is_executable {
                continue;
            }

            let raw_offset = section.pointer_to_raw_data as usize;
            let raw_size = section.size_of_raw_data as usize;
            if raw_offset >= bytes.len() {
                continue;
            }

            let end_offset = (raw_offset + raw_size).min(bytes.len());
            let sec_bytes = &bytes[raw_offset..end_offset];
            if sec_bytes.is_empty() {
                continue;
            }

            let sec_va = image_base + section.virtual_address as u64;
            let sec_rva = section.virtual_address as u64;

            let asm_text = self.disassemble_section(sec_bytes, sec_va, sec_rva);
            accumulated_asm.push_str(&asm_text);
            let mut parser = Parser::new(asm_text.as_bytes());
            let parsed_lines = parser.parse_all();

            let section_issues = self.engine.analyze(1, &parsed_lines);
            total_issues.extend(section_issues);
        }

        Ok((total_issues, accumulated_asm))
    }

    /// Desensambla una función aislada delimitada por la tabla .pdata
    fn disassemble_single_function(&self, bytes: &[u8], base_va: u64, base_rva: u64) -> String {
        let mut decoder = Decoder::with_ip(64, bytes, base_va, DecoderOptions::NONE);
        let mut formatter = MasmFormatter::new();
        formatter.options_mut().set_uppercase_hex(true);
        formatter.options_mut().set_first_operand_char_index(8);

        let mut out = String::with_capacity(bytes.len() * 4);
        out.push_str("default rel\nsection .text\n");
        out.push_str(&format!("fn_{:X}:\n", base_rva));

        let mut instr = Instruction::default();
        let mut formatted_str = String::with_capacity(64);

        while decoder.can_decode() {
            decoder.decode_out(&mut instr);
            formatted_str.clear();
            formatter.format(&instr, &mut formatted_str);

            let instr_rva = base_rva + (instr.ip() - base_va);
            let mut line_buf = String::with_capacity(64);
            line_buf.push_str(formatted_str.trim());
            let mut line = line_buf;

            // Etiqueta local (.lbl_X) con punto inicial para que la ABI Win64 entienda que son bifurcaciones internas de la misma función
            out.push_str(&format!(".lbl_{:X}:\n", instr_rva));

            if line.starts_with("call") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 && (parts[1].chars().all(|c| c.is_ascii_hexdigit() || c == 'h' || c == 'H') || parts[1].starts_with("0x")) {
                    line = format!("call ext_api_{}", parts[1]);
                }
            } else if line.starts_with('j') {
                let target = instr.near_branch_target();
                if target != 0 && target >= base_va {
                    let target_rva = base_rva + (target - base_va);
                    let mn = line.split_whitespace().next().unwrap_or("jmp");
                    line = format!("{} .lbl_{:X}", mn, target_rva);
                }
            }

            out.push_str("    ");
            out.push_str(&line);
            out.push('\n');
        }

        out
    }

    /// Convierte bytes crudos de una sección ejecutable en código ensamblador normalizado
    fn disassemble_section(&self, bytes: &[u8], base_va: u64, base_rva: u64) -> String {
        let mut decoder = Decoder::with_ip(64, bytes, base_va, DecoderOptions::NONE);
        let mut formatter = MasmFormatter::new();
        formatter.options_mut().set_uppercase_hex(true);
        formatter.options_mut().set_first_operand_char_index(8);

        let mut out = String::with_capacity(bytes.len() * 4);
        out.push_str("default rel\nsection .text\n");

        let mut instr = Instruction::default();
        let sec_end_va = base_va + bytes.len() as u64;

        // Fase 1: Descubrimiento de funciones por Grafo de Llamadas (CALL-Graph) y prólogos
        let mut fn_entry_points: std::collections::HashSet<u64> = std::collections::HashSet::new();
        fn_entry_points.insert(base_rva);

        let mut pass1_decoder = Decoder::with_ip(64, bytes, base_va, DecoderOptions::NONE);
        let mut prev_was_term = false;

        while pass1_decoder.can_decode() {
            pass1_decoder.decode_out(&mut instr);
            let instr_rva = base_rva + (instr.ip() - base_va);
            let mn = instr.mnemonic();

            if mn == iced_x86::Mnemonic::Call {
                let target = instr.near_branch_target();
                if target >= base_va && target < sec_end_va {
                    let target_rva = base_rva + (target - base_va);
                    fn_entry_points.insert(target_rva);
                }
            }

            let is_term = mn == iced_x86::Mnemonic::Ret || mn == iced_x86::Mnemonic::Jmp;
            let is_pad = mn == iced_x86::Mnemonic::Nop || mn == iced_x86::Mnemonic::Int3;

            if prev_was_term && !is_pad {
                fn_entry_points.insert(instr_rva);
            }

            if is_term {
                prev_was_term = true;
            } else if !is_pad {
                prev_was_term = false;
            }
        }

        let mut formatted_str = String::with_capacity(64);

        while decoder.can_decode() {
            decoder.decode_out(&mut instr);
            formatted_str.clear();
            formatter.format(&instr, &mut formatted_str);

            let instr_rva = base_rva + (instr.ip() - base_va);
            let mut line_buf = String::with_capacity(64);
            line_buf.push_str(formatted_str.trim());
            let mut line = line_buf;

            // Demarcar inicio de función si fue detectada en Fase 1
            if fn_entry_points.contains(&instr_rva) {
                out.push_str(&format!("sub_{:X}:\n", instr_rva));
            }

            // Emitir etiqueta local (.fn_X) para referencias internas
            out.push_str(&format!(".fn_{:X}:\n", instr_rva));

            // Si es un CALL a una dirección numérica externa/absoluta (ej: call 00000001400BC408h),
            // normalizarlo para el linter como una llamada externa simbólica
            if line.starts_with("call") {
                let target = instr.near_branch_target();
                if target >= base_va && target < sec_end_va {
                    let target_rva = base_rva + (target - base_va);
                    line = format!("call sub_{:X}", target_rva);
                } else {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 2 && (parts[1].chars().all(|c| c.is_ascii_hexdigit() || c == 'h' || c == 'H') || parts[1].starts_with("0x")) {
                        line = format!("call ext_api_{}", parts[1]);
                    }
                }
            } else if line.starts_with('j') {
                let target = instr.near_branch_target();
                if target >= base_va && target < sec_end_va {
                    let target_rva = base_rva + (target - base_va);
                    let mn = line.split_whitespace().next().unwrap_or("jmp");
                    if mn == "jmp" && fn_entry_points.contains(&target_rva) {
                        line = format!("jmp sub_{:X}", target_rva);
                    } else {
                        line = format!("{} .fn_{:X}", mn, target_rva);
                    }
                }
            }

            out.push_str("    ");
            out.push_str(&line);
            out.push('\n');
        }

        out
    }
}

impl Default for PeDisasmLinter {
    fn default() -> Self {
        Self::new()
    }
}

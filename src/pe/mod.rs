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
        let mut pdata_functions: Vec<u64> = Vec::new();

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
                        pdata_functions.push(begin_rva);
                    }
                }
            }
        }

        // 2. Construir mapa riguroso de IAT Slot RVA -> Nombre de API
        let mut iat_to_name: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
        if let Some(import_data) = &pe.import_data {
            let mut imp_cursor = 0;
            for desc in &import_data.import_data {
                let base_iat_rva = desc.import_directory_entry.import_address_table_rva as u64;
                for (idx, _entry) in desc.import_address_table.iter().enumerate() {
                    let slot_rva = base_iat_rva + (idx as u64 * 8);
                    if let Some(imp) = pe.imports.get(imp_cursor) {
                        iat_to_name.insert(slot_rva, imp.name.to_string());
                        imp_cursor += 1;
                    }
                }
            }
        }
        for imp in &pe.imports {
            iat_to_name.entry(imp.rva as u64).or_insert_with(|| imp.name.to_string());
        }

        // 3. Recorrer las secciones ejecutables completas (.text) con el grafo unificado
        let entry_rva = pe.entry as u64;
        let mut line_offset: u32 = 0;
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

            let asm_text = self.disassemble_section(sec_bytes, sec_va, sec_rva, entry_rva, image_base, &iat_to_name, &pdata_functions);
            let mut parser = Parser::new(asm_text.as_bytes());
            let parsed_lines = parser.parse_all();

            let mut section_issues = self.engine.analyze(1, &parsed_lines);
            for issue in &mut section_issues {
                issue.line_number += line_offset;
            }
            line_offset += asm_text.lines().count() as u32;
            accumulated_asm.push_str(&asm_text);
            total_issues.extend(section_issues);
        }

        Ok((total_issues, accumulated_asm))
    }

    /// Convierte bytes crudos de una sección ejecutable en código ensamblador normalizado
    #[allow(clippy::too_many_arguments)]
    fn disassemble_section(&self, bytes: &[u8], base_va: u64, base_rva: u64, entry_rva: u64, image_base: u64, iat_to_name: &std::collections::HashMap<u64, String>, pdata_functions: &[u64]) -> String {
        let mut decoder = Decoder::with_ip(64, bytes, base_va, DecoderOptions::NONE);
        let mut formatter = MasmFormatter::new();
        formatter.options_mut().set_uppercase_hex(true);
        formatter.options_mut().set_first_operand_char_index(8);

        let mut out = String::with_capacity(bytes.len() * 4);
        out.push_str("default rel\nsection .text\n");

        let mut instr = Instruction::default();
        let sec_end_va = base_va + bytes.len() as u64;

        let mut thunk_map: std::collections::HashMap<u64, String> = std::collections::HashMap::new();

        // Pre-Pase: Descubrir todos los thunks IAT en la sección
        let mut pre_decoder = Decoder::with_ip(64, bytes, base_va, DecoderOptions::NONE);
        let mut temp_instr = Instruction::default();
        while pre_decoder.can_decode() {
            pre_decoder.decode_out(&mut temp_instr);
            let instr_rva = base_rva + (temp_instr.ip() - base_va);
            if temp_instr.mnemonic() == iced_x86::Mnemonic::Jmp && temp_instr.is_ip_rel_memory_operand() {
                let mem_va = temp_instr.ip_rel_memory_address();
                let mem_rva = mem_va.saturating_sub(image_base);
                if let Some(api_name) = iat_to_name.get(&mem_rva) {
                    thunk_map.insert(instr_rva, api_name.clone());
                }
            }
        }

        // Fase 1: Descubrimiento de funciones por Grafo de Llamadas (CALL-Graph), .pdata y prólogos
        let mut fn_entry_points: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();

        if entry_rva >= base_rva && entry_rva < sec_end_va {
            fn_entry_points.insert(entry_rva);
        } else {
            fn_entry_points.insert(base_rva);
        }

        for &p_rva in pdata_functions {
            if p_rva >= base_rva && p_rva < sec_end_va {
                fn_entry_points.insert(p_rva);
            }
        }

        let mut jump_targets: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut pass1_decoder = Decoder::with_ip(64, bytes, base_va, DecoderOptions::NONE);

        while pass1_decoder.can_decode() {
            pass1_decoder.decode_out(&mut temp_instr);
            let target = temp_instr.near_branch_target();
            if target >= base_va && target < sec_end_va {
                let target_rva = base_rva + (target - base_va);
                let mn = temp_instr.mnemonic();
                if mn == iced_x86::Mnemonic::Call {
                    if let Some(api_name) = thunk_map.get(&target_rva) {
                        let a_low = api_name.to_ascii_lowercase();
                        if !a_low.contains("exitprocess") && !a_low.contains("terminateprocess") {
                            fn_entry_points.insert(target_rva);
                        }
                    } else {
                        fn_entry_points.insert(target_rva);
                    }
                } else {
                    jump_targets.insert(target_rva);
                }
            }
        }

        // Pase 1b: Detectar límites de funciones tras ret o padding
        let mut pass1b_decoder = Decoder::with_ip(64, bytes, base_va, DecoderOptions::NONE);
        let mut prev_was_ret = false;
        let mut had_pad_after_ret = false;

        while pass1b_decoder.can_decode() {
            pass1b_decoder.decode_out(&mut temp_instr);
            let instr_rva = base_rva + (temp_instr.ip() - base_va);
            let mn = temp_instr.mnemonic();

            let mut is_exit_call = false;
            if mn == iced_x86::Mnemonic::Call {
                let target = temp_instr.near_branch_target();
                if target >= base_va && target < sec_end_va {
                    let target_rva = base_rva + (target - base_va);
                    if let Some(api_name) = thunk_map.get(&target_rva) {
                        let a_low = api_name.to_ascii_lowercase();
                        if a_low.contains("exitprocess") || a_low.contains("terminateprocess") {
                            is_exit_call = true;
                        }
                    }
                }
            }

            let is_ret = mn == iced_x86::Mnemonic::Ret || mn == iced_x86::Mnemonic::Ud2;
            let is_pad = mn == iced_x86::Mnemonic::Nop || mn == iced_x86::Mnemonic::Int3;
            let is_prologue_inst = mn == iced_x86::Mnemonic::Push || (mn == iced_x86::Mnemonic::Sub && temp_instr.op0_register() == iced_x86::Register::RSP);

            if prev_was_ret {
                if is_pad {
                    had_pad_after_ret = true;
                } else {
                    if had_pad_after_ret || is_prologue_inst || !jump_targets.contains(&instr_rva) {
                        fn_entry_points.insert(instr_rva);
                    }
                    prev_was_ret = false;
                    had_pad_after_ret = false;
                }
            }

            if is_ret || is_exit_call {
                prev_was_ret = true;
                had_pad_after_ret = false;
            }
        }

        let sorted_fns: Vec<u64> = fn_entry_points.iter().copied().collect();
        let find_func = |rva: u64| -> u64 {
            match sorted_fns.binary_search(&rva) {
                Ok(idx) => sorted_fns[idx],
                Err(idx) => if idx > 0 { sorted_fns[idx - 1] } else { sorted_fns[0] },
            }
        };

        let mut formatted_str = String::with_capacity(64);

        while decoder.can_decode() {
            decoder.decode_out(&mut instr);
            formatted_str.clear();
            formatter.format(&instr, &mut formatted_str);

            let instr_rva = base_rva + (instr.ip() - base_va);
            let mut line_buf = String::with_capacity(64);
            line_buf.push_str(formatted_str.trim());
            let mut line = line_buf;

            let current_func = find_func(instr_rva);

            // Demarcar inicio de función si fue detectada en Fase 1
            if fn_entry_points.contains(&instr_rva) {
                if let Some(api_name) = thunk_map.get(&instr_rva) {
                    out.push_str(&format!("ext_api_{}:\n", api_name));
                } else {
                    if instr_rva != entry_rva {
                        out.push_str("; @asmlint:pure_kernel\n");
                    }
                    out.push_str(&format!("sub_{:X}:\n", instr_rva));
                }
            }

            // Emitir etiqueta local (.fn_X) para referencias internas
            out.push_str(&format!(".fn_{:X}:\n", instr_rva));

            // Si es un CALL a una dirección numérica externa/absoluta (ej: call 00000001400BC408h),
            // normalizarlo para el linter como una llamada externa simbólica
            if line.starts_with("call") {
                let target = instr.near_branch_target();
                if target >= base_va && target < sec_end_va {
                    let target_rva = base_rva + (target - base_va);
                    if let Some(api_name) = thunk_map.get(&target_rva) {
                        line = format!("call ext_api_{}", api_name);
                    } else {
                        line = format!("call sub_{:X}", target_rva);
                    }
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
                    let target_func = find_func(target_rva);
                    let mn = line.split_whitespace().next().unwrap_or("jmp");

                    if let Some(api_name) = thunk_map.get(&target_rva) {
                        line = format!("{} ext_api_{}", mn, api_name);
                    } else if fn_entry_points.contains(&target_rva) {
                        line = format!("{} sub_{:X}", mn, target_rva);
                    } else if target_func == current_func {
                        line = format!("{} .fn_{:X}", mn, target_rva);
                    } else {
                        line = format!("{} sub_{:X}.fn_{:X}", mn, target_func, target_rva);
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

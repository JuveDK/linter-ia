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

        self.lint_pe_bytes(&buffer)
    }

    /// Audita directamente los bytes de memoria de un binario PE
    pub fn lint_pe_bytes(&self, bytes: &[u8]) -> Result<Vec<LintIssue>, String> {
        let pe = PE::parse(bytes)
            .map_err(|e| format!("Error parseando cabeceras PE: {}", e))?;

        if !pe.is_64 {
            return Err("Binario PE de 32 bits no soportado. ASMLint está optimizado exclusivamente para arquitecturas x64.".to_string());
        }

        let image_base = pe.image_base as u64;
        let mut total_issues = Vec::new();

        // Recorrer las secciones ejecutables (.text, .code, etc.)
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

            // Desensamblar la sección a texto sintáctico NASM/MASM
            let asm_text = self.disassemble_section(sec_bytes, sec_va, sec_rva);

            // Parsear con el parser de silicio de asmlint
            let mut parser = Parser::new(asm_text.as_bytes());
            let parsed_lines = parser.parse_all();

            // Ejecutar el motor de 60+ reglas de hardware
            let section_issues = self.engine.analyze(1, &parsed_lines);
            total_issues.extend(section_issues);
        }

        Ok(total_issues)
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
        let mut formatted_str = String::with_capacity(64);
        let mut in_func_block = false;

        while decoder.can_decode() {
            decoder.decode_out(&mut instr);
            formatted_str.clear();
            formatter.format(&instr, &mut formatted_str);

            let instr_rva = base_rva + (instr.ip() - base_va);
            let mut line = formatted_str.trim().to_string();

            // Detectar inicio de prólogo canónico para demarcar funciones independientes
            if line.starts_with("sub rsp,") || line.starts_with("push rbp") || line.starts_with("push rbx") {
                if !in_func_block {
                    out.push_str(&format!("sub_{:X}:\n", instr_rva));
                    in_func_block = true;
                }
            }

            // Emitir etiqueta local (.fn_X) para referencias internas
            out.push_str(&format!(".fn_{:X}:\n", instr_rva));

            // Si es un CALL a una dirección numérica externa/absoluta (ej: call 00000001400BC408h),
            // normalizarlo para el linter como una llamada externa simbólica
            if line.starts_with("call") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 && (parts[1].chars().all(|c| c.is_ascii_hexdigit() || c == 'h' || c == 'H') || parts[1].starts_with("0x")) {
                    line = format!("call ext_api_{}", parts[1]);
                }
            }

            out.push_str("    ");
            out.push_str(&line);
            out.push('\n');

            if line == "ret" {
                in_func_block = false;
            }
        }

        out
    }
}

impl Default for PeDisasmLinter {
    fn default() -> Self {
        Self::new()
    }
}

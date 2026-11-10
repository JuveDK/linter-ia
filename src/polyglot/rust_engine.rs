// Rust Linter Engine
// Capa 1: Auditoría de Silicio & Análisis de `asm!` embebido
// Capa 2: Orquestador Completo de Cargo Check & Clippy (100% capacidades oficiales en JSON)

use std::path::Path;
use std::process::Command;
use crate::polyglot::diagnostic::{UnifiedDiagnostic, DiagnosticSeverity};
use crate::parser::Parser;
use crate::rules::RuleEngine;

pub struct RustLinter;

impl RustLinter {
    /// Audita código fuente Rust (.rs o proyecto Cargo)
    pub fn lint_source(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diagnostics = Vec::new();

        // 1. CAPA 1: Auditoría de Silicio directa (Escape, Clones en bucle, Heap Allocations, asm!)
        Self::audit_silicon_patterns(path, content, &mut diagnostics);

        // 2. Extraer y auditar asm!(...) embebido usando el motor de silicio ASM nativo
        Self::audit_embedded_inline_asm(path, content, &mut diagnostics);

        // 3. CAPA 2: Orquestación del 100% de capacidades Clippy y Cargo Check si está en un crate
        if let Some(parent) = path.parent()
            && Self::find_cargo_toml(parent).is_some() {
                Self::orchestrate_cargo_clippy(path, &mut diagnostics);
            }

        diagnostics
    }

    /// Rastrea patrones de silicio en Rust
    fn audit_silicon_patterns(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        let lines: Vec<&str> = content.lines().collect();
        let mut loop_stack: Vec<usize> = Vec::new();
        let mut current_brace_depth: usize = 0;
        let mut pending_loop = false;

        for (idx, line) in lines.iter().enumerate() {
            let line_num = (idx + 1) as u32;
            let trimmed = line.trim();

            let starts_loop = trimmed.starts_with("for ")
                || trimmed.starts_with("while ")
                || trimmed.starts_with("loop ")
                || trimmed.starts_with("loop{");

            if starts_loop {
                pending_loop = true;
            }

            let (opens, closes) = Self::count_braces(line);

            // Reducir profundidad de llaves cerradas
            for _ in 0..closes {
                if let Some(&depth) = loop_stack.last()
                    && current_brace_depth <= depth {
                        loop_stack.pop();
                    }
                current_brace_depth = current_brace_depth.saturating_sub(1);
            }

            // Incrementar profundidad de llaves abiertas y registrar bucle
            for _ in 0..opens {
                current_brace_depth += 1;
                if pending_loop {
                    loop_stack.push(current_brace_depth);
                    pending_loop = false;
                }
            }

            let in_loop = !loop_stack.is_empty();

            // Regla: .clone() innecesario dentro de bucle caliente
            if in_loop && trimmed.contains(".clone()") && !trimmed.starts_with("//") {
                diags.push(UnifiedDiagnostic::new(
                    "rust",
                    "RUST_HOT_PATH_CLONE",
                    path,
                    line_num,
                    1,
                    "Invocación de .clone() dentro de bucle caliente: genera asignación en heap y saturación de caché L1.",
                    DiagnosticSeverity::Performance
                ).with_suggestion("Considere pasar una referencia prestada (&T) o usar un cursor de iteración."));
            }

            // Regla: String::from o to_string dentro de bucle caliente
            if in_loop && (trimmed.contains(".to_string()") || trimmed.contains("String::from(")) && !trimmed.starts_with("//") {
                diags.push(UnifiedDiagnostic::new(
                    "rust",
                    "RUST_HOT_PATH_HEAP_ALLOC",
                    path,
                    line_num,
                    1,
                    "Asignación dinámica de heap (String) dentro de bucle: degradación de latencia.",
                    DiagnosticSeverity::Performance
                ).with_suggestion("Reutilice un buffer preasignado con String::clear() fuera del bucle."));
            }

            // Regla: Bloque unsafe sin documentación de invariantes de seguridad
            if trimmed.starts_with("unsafe {") || trimmed.starts_with("unsafe fn") {
                let mut has_safety_doc = false;
                if idx > 0 {
                    for prev_idx in (0..idx).rev().take(3) {
                        if lines[prev_idx].contains("SAFETY:") {
                            has_safety_doc = true;
                            break;
                        }
                    }
                }
                if !has_safety_doc {
                    diags.push(UnifiedDiagnostic::new(
                        "rust",
                        "RUST_UNDOCUMENTED_UNSAFE",
                        path,
                        line_num,
                        1,
                        "Bloque 'unsafe' carece de comentario formal de contrato '// SAFETY:' que garantice los invariantes de memoria.",
                        DiagnosticSeverity::Security
                    ).with_suggestion("Documente los invariantes de seguridad antes del bloque unsafe con '// SAFETY: ...'"));
                }
            }
        }
    }

    /// Detecta y extrae bloques asm!(...) y los valida contra el motor de ASM
    fn audit_embedded_inline_asm(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        let mut search_idx = 0;
        while let Some(asm_start) = content[search_idx..].find("asm!(") {
            let abs_start = search_idx + asm_start;
            if let Some(open_paren) = content[abs_start..].find('(') {
                let body_start = abs_start + open_paren + 1;
                let mut depth = 1;
                let mut end_pos = None;

                for (offset, ch) in content[body_start..].char_indices() {
                    match ch {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                end_pos = Some(body_start + offset);
                                break;
                            }
                        }
                        _ => {}
                    }
                }

                if let Some(abs_end) = end_pos {
                    let asm_code_raw = &content[body_start..abs_end];
                    let line_number = content[..abs_start].lines().count() as u32;

                    let mut extracted_asm = String::new();
                    for part in asm_code_raw.split(',') {
                        let trimmed = part.trim();
                        if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
                            let inner_str = &trimmed[1..trimmed.len() - 1];
                            extracted_asm.push_str(inner_str);
                            extracted_asm.push('\n');
                        }
                    }

                    if !extracted_asm.is_empty() {
                        let mut parser = Parser::new(extracted_asm.as_bytes());
                        let parsed_lines = parser.parse_all();
                        let engine = RuleEngine::new_all_rules();
                        let issues = engine.analyze(0, &parsed_lines);

                        for issue in issues {
                            diags.push(UnifiedDiagnostic::new(
                                "asm",
                                format!("0x{:04X}", issue.error_code),
                                path,
                                line_number + issue.line_number.saturating_sub(1),
                                1,
                                format!("Defecto en Ensamblador embebido: Regla 0x{:04X}", issue.error_code),
                                DiagnosticSeverity::Error
                            ));
                        }
                    }

                    search_idx = abs_end;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }

    /// Orquesta Clippy con salida formal en JSON para extraer el 100% de advertencias
    fn orchestrate_cargo_clippy(path: &Path, diags: &mut Vec<UnifiedDiagnostic>) {
        if let Some(dir) = path.parent() {
            let output = Command::new("cargo")
                .args(["clippy", "--message-format=json", "--quiet"])
                .current_dir(dir)
                .output();

            if let Ok(out) = output {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for line in stdout.lines() {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(line)
                        && val.get("reason").and_then(|r| r.as_str()) == Some("compiler-message")
                            && let Some(msg) = val.get("message") {
                                let rendered = msg.get("rendered").and_then(|r| r.as_str()).unwrap_or("");
                                let code = msg.get("code")
                                    .and_then(|c| c.get("code"))
                                    .and_then(|c| c.as_str())
                                    .unwrap_or("clippy::check");
                                let level = msg.get("level").and_then(|l| l.as_str()).unwrap_or("warning");

                                let sev = match level {
                                    "error" => DiagnosticSeverity::Error,
                                    "help" | "note" => DiagnosticSeverity::Note,
                                    _ => DiagnosticSeverity::Warning,
                                };

                                let (mut line_num, mut col_num) = (1, 1);
                                let mut belongs_to_current_file = true;

                                if let Some(spans) = msg.get("spans").and_then(|s| s.as_array())
                                    && let Some(primary) = spans.iter().find(|s| s.get("is_primary").and_then(|p| p.as_bool()) == Some(true)) {
                                        if let Some(span_file) = primary.get("file_name").and_then(|f| f.as_str()) {
                                            let s_norm = span_file.replace('\\', "/");
                                            let p_norm = path.to_string_lossy().replace('\\', "/");
                                            if !p_norm.ends_with(&s_norm) {
                                                belongs_to_current_file = false;
                                            }
                                        }
                                        line_num = primary.get("line_start").and_then(|l| l.as_u64()).unwrap_or(1) as u32;
                                        col_num = primary.get("column_start").and_then(|c| c.as_u64()).unwrap_or(1) as u32;
                                    }

                                if belongs_to_current_file {
                                    diags.push(UnifiedDiagnostic::new(
                                        "rust",
                                        code,
                                        path,
                                        line_num,
                                        col_num,
                                        rendered.lines().next().unwrap_or(rendered),
                                        sev
                                    ));
                                }
                            }
                }
            }
        }
    }

    fn find_cargo_toml(start: &Path) -> Option<std::path::PathBuf> {
        let mut curr = start.to_path_buf();
        loop {
            let candidate = curr.join("Cargo.toml");
            if candidate.is_file() {
                return Some(candidate);
            }
            if !curr.pop() {
                break;
            }
        }
        None
    }

    /// Cuenta llaves de apertura y cierre ignorando literales de cadena y comentarios
    pub(crate) fn count_braces(line: &str) -> (usize, usize) {
        if line.trim().starts_with("//") {
            return (0, 0);
        }
        let mut in_str = false;
        let mut open = 0;
        let mut close = 0;
        let mut prev = ' ';
        for c in line.chars() {
            if c == '"' && prev != '\\' {
                in_str = !in_str;
            } else if !in_str {
                if c == '/' && prev == '/' {
                    break;
                }
                if c == '{' {
                    open += 1;
                } else if c == '}' {
                    close += 1;
                }
            }
            prev = c;
        }
        (open, close)
    }
}

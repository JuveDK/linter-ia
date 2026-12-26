//! Motor de Presupuestos de Complejidad y Recursos por Función (inspirado en cotas Q*T / complejidad estática).
//! Audita Rust, Go, JS/TS, Python y ASM x86/x64:
//! - Complejidad ciclomática excesiva (`COMPLEXITY_HIGH_CYCLOMATIC`)
//! - Profundidad de anidamiento de control excesiva (`COMPLEXITY_DEEP_NESTING`)
//! - Funciones monolíticas demasiado extensas (`COMPLEXITY_GOD_FUNCTION`)

use std::path::Path;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};
use crate::polyglot::rust_engine::RustLinter;
use crate::polyglot::LanguageKind;

const MAX_CYCLOMATIC_WARN: usize = 18;
const MAX_CYCLOMATIC_HIGH: usize = 30;
const MAX_NESTING_WARN: usize = 5;
const MAX_EXEC_LINES_WARN: usize = 160;
const MAX_CYCLOMATIC_UI_DECLARATIVE: usize = 48;
const MAX_NESTING_UI_DECLARATIVE: usize = 7;
const MAX_EXEC_LINES_UI_DECLARATIVE: usize = 320;

pub struct ComplexityLinter;

#[derive(Debug)]
struct FunctionMetrics {
    name: String,
    start_line: u32,
    cyclomatic: usize,
    max_nesting: usize,
    exec_lines: usize,
    is_declarative_ui: bool,
}

impl ComplexityLinter {
    pub fn lint_source(path: &Path, content: &str, lang: LanguageKind) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let cfg = crate::polyglot::config::AsmlintConfig::load_from_ancestors(path);
        let base_max_cyc = cfg.max_cyclomatic.unwrap_or(MAX_CYCLOMATIC_WARN);
        let metrics = match lang {
            LanguageKind::Rust => collect_brace_lang_metrics(&RustLinter::sanitize_rust_lines(content), BraceLang::Rust),
            LanguageKind::Go => collect_brace_lang_metrics(&sanitize_c_style_lines(content), BraceLang::Go),
            LanguageKind::JsTs => collect_brace_lang_metrics(&sanitize_c_style_lines(content), BraceLang::JsTs),
            LanguageKind::Python => collect_python_metrics(content),
            LanguageKind::Asm => collect_asm_proc_metrics(content),
            _ => Vec::new(),
        };

        let lang_tag = match lang {
            LanguageKind::Rust => "rust",
            LanguageKind::Go => "go",
            LanguageKind::JsTs => "js",
            LanguageKind::Python => "python",
            LanguageKind::Asm => "asm",
            _ => "poly",
        };

        for m in metrics {
            let max_cyc = if m.is_declarative_ui {
                base_max_cyc.max(MAX_CYCLOMATIC_UI_DECLARATIVE)
            } else {
                base_max_cyc
            };
            let max_nest = if m.is_declarative_ui {
                MAX_NESTING_UI_DECLARATIVE
            } else {
                MAX_NESTING_WARN
            };
            let max_lines = if m.is_declarative_ui {
                MAX_EXEC_LINES_UI_DECLARATIVE
            } else {
                MAX_EXEC_LINES_WARN
            };

            if m.cyclomatic > max_cyc {
                let sev = if m.cyclomatic > MAX_CYCLOMATIC_HIGH.max(max_cyc) {
                    DiagnosticSeverity::Performance
                } else {
                    DiagnosticSeverity::Warning
                };
                diags.push(
                    UnifiedDiagnostic::new(
                        lang_tag,
                        "COMPLEXITY_HIGH_CYCLOMATIC",
                        path,
                        m.start_line,
                        1,
                        format!(
                            "Función `{}` supera el presupuesto de complejidad ciclomática ({} > límite {}).",
                            m.name, m.cyclomatic, max_cyc
                        ),
                        sev,
                    )
                    .with_suggestion("Extraiga sub-rutinas por responsabilidad y utilice retornos tempranos."),
                );
            }

            if m.max_nesting > max_nest {
                diags.push(
                    UnifiedDiagnostic::new(
                        lang_tag,
                        "COMPLEXITY_DEEP_NESTING",
                        path,
                        m.start_line,
                        1,
                        format!(
                            "Función `{}` alcanza {} niveles de anidamiento (límite {}).",
                            m.name, m.max_nesting, max_nest
                        ),
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Reduzca la profundidad con guard clauses (`if !cond { return; }`)."),
                );
            }

            if m.exec_lines > max_lines {
                diags.push(
                    UnifiedDiagnostic::new(
                        lang_tag,
                        "COMPLEXITY_GOD_FUNCTION",
                        path,
                        m.start_line,
                        1,
                        format!(
                            "Función `{}` excede el presupuesto de longitud ({} líneas ejecutables > {}).",
                            m.name, m.exec_lines, max_lines
                        ),
                        DiagnosticSeverity::Performance,
                    )
                    .with_suggestion("Divida la función en bloques cohesivos de una sola responsabilidad."),
                );
            }
        }

        if matches!(lang, LanguageKind::Rust | LanguageKind::Go | LanguageKind::JsTs) {
            audit_spirv_loop_register_pressure(path, content, &mut diags);
        }

        diags
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BraceLang {
    Rust,
    Go,
    JsTs,
}

#[derive(Debug)]
struct RustMatchTracker {
    entry_depth: usize,
    arms_counted: usize,
    is_pure_lookup: bool,
}

fn collect_brace_lang_metrics(clean_lines: &[String], lang: BraceLang) -> Vec<FunctionMetrics> {
    let mut out = Vec::new();
    let mut active_fn: Option<FunctionMetrics> = None;
    let mut fn_entry_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut pending_sig: Option<(String, u32)> = None;
    let mut match_stack: Vec<RustMatchTracker> = Vec::new();
    let mut render_impl_depth: Option<usize> = None;

    for (idx, line) in clean_lines.iter().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = line.trim();

        let opens = line.bytes().filter(|&b| b == b'{').count();
        let closes = line.bytes().filter(|&b| b == b'}').count();

        if lang == BraceLang::Rust
            && render_impl_depth.is_none()
            && trimmed.starts_with("impl ")
            && (trimmed.contains("Render for ") || trimmed.contains("RenderOnce for "))
            && opens > 0
        {
            render_impl_depth = Some(brace_depth);
        }

        if active_fn.is_none()
            && !trimmed.is_empty()
            && let Some(name) = detect_brace_fn_signature(trimmed, lang)
        {
            pending_sig = Some((name, line_num));
        }

        if active_fn.is_none()
            && let Some((name, s_line)) = pending_sig.as_ref()
        {
            if opens > 0 {
                fn_entry_depth = brace_depth;
                let in_render_impl = render_impl_depth.is_some();
                active_fn = Some(FunctionMetrics {
                    name: name.clone(),
                    start_line: *s_line,
                    cyclomatic: 1,
                    max_nesting: 0,
                    exec_lines: 0,
                    is_declarative_ui: in_render_impl,
                });
                pending_sig = None;
                match_stack.clear();
            } else if trimmed.ends_with(';') {
                // Solo declaración/trait sin cuerpo
                pending_sig = None;
            }
        }

        let prev_depth = brace_depth;
        let opens_rust_match = lang == BraceLang::Rust
            && active_fn.is_some()
            && opens > 0
            && (trimmed.starts_with("match ") || trimmed.contains(" match "));

        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);

        if let Some(rd) = render_impl_depth
            && brace_depth <= rd
            && closes > 0
        {
            render_impl_depth = None;
        }

        if let Some(ref mut m) = active_fn {
            if lang == BraceLang::Rust
                && !m.is_declarative_ui
                && (m.name == "render"
                    || m.name == "view"
                    || m.name.starts_with("render_")
                    || m.name.starts_with("push_"))
                && (trimmed.contains(".child(")
                    || trimmed.contains(".children(")
                    || trimmed.contains(".when(")
                    || trimmed.contains(".when_some("))
            {
                m.is_declarative_ui = true;
            }
            if opens_rust_match {
                match_stack.push(RustMatchTracker {
                    entry_depth: prev_depth,
                    arms_counted: 0,
                    is_pure_lookup: true,
                });
            }

            if !trimmed.is_empty() {
                m.exec_lines += 1;
                let pts = count_decision_points(trimmed);
                m.cyclomatic += pts;

                // SUG-017: Rastrear si un `match` de Rust es una tabla lookup constante pura
                if lang == BraceLang::Rust
                    && !opens_rust_match
                    && let Some(tracker) = match_stack.last_mut()
                {
                    if brace_depth > tracker.entry_depth + 1 || opens > 0 {
                        tracker.is_pure_lookup = false;
                    } else if trimmed.contains("=>") {
                        if is_pure_constant_lookup_arm(trimmed) {
                            tracker.arms_counted += 1;
                        } else {
                            tracker.is_pure_lookup = false;
                        }
                    } else if pts > 0 {
                        tracker.is_pure_lookup = false;
                    }
                }
            }

            // Cerrar trackers de match que terminaron en esta línea
            if lang == BraceLang::Rust && closes > 0 {
                while let Some(top) = match_stack.last() {
                    if brace_depth <= top.entry_depth {
                        let finished_match = match_stack.pop().unwrap();
                        if finished_match.is_pure_lookup && finished_match.arms_counted > 1 {
                            // Un match de mapeo constante puro cuenta como complejidad 1 (el propio `match`), no N brazos
                            m.cyclomatic = m.cyclomatic.saturating_sub(finished_match.arms_counted);
                        }
                    } else {
                        break;
                    }
                }
            }

            let rel_depth = prev_depth.max(brace_depth).saturating_sub(fn_entry_depth + 1);
            if rel_depth > m.max_nesting {
                m.max_nesting = rel_depth;
            }
            if brace_depth <= fn_entry_depth
                && closes > 0
                && let Some(finished) = active_fn.take()
            {
                match_stack.clear();
                out.push(finished);
            }
        }
    }

    out
}

/// Evalúa si un brazo `pat => expr,` en Rust sanitizado es un mapeo constante puro (sin guards ni bloques/control de flujo).
fn is_pure_constant_lookup_arm(trimmed: &str) -> bool {
    let Some((lhs, rhs_raw)) = trimmed.split_once("=>") else {
        return false;
    };
    let lhs_t = lhs.trim();
    if lhs_t.is_empty() || lhs_t.contains(" if ") || lhs_t.ends_with(" if") {
        return false;
    }
    let rhs = rhs_raw.trim().trim_end_matches(',').trim();
    if rhs.is_empty()
        || rhs.contains('{')
        || rhs.contains('}')
        || rhs.contains(';')
        || rhs.contains("if ")
        || rhs.contains("match ")
        || rhs.contains("while ")
        || rhs.contains("for ")
        || rhs.contains("loop")
        || rhs.contains("&&")
        || rhs.contains("||")
        || rhs.contains("return ")
    {
        return false;
    }
    // Permitir literales, rutas/constantes y constructores simples como Some(0) / Ok("") sin llamadas anidadas complejas
    let parens = rhs.bytes().filter(|&b| b == b'(').count();
    parens <= 1 && !rhs.contains('.')
}

/// SUG-020: Aviso informativo de presión de registros (`OP_PHI` / `OP_LOAD` consecutivos > 6) en bucles `OP_LOOP_MERGE` de emisores SPIR-V.
fn audit_spirv_loop_register_pressure(
    path: &Path,
    content: &str,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    if !content.contains("OP_LOOP_MERGE") && !content.contains("OpLoopMerge") {
        return;
    }

    const MAX_SPIRV_LOOP_PHI: usize = 6;
    const MAX_SPIRV_CONSECUTIVE_LOADS: usize = 6;

    let mut in_spirv_loop = false;
    let mut loop_start_line = 0u32;
    let mut phi_count = 0usize;
    let mut consec_loads = 0usize;
    let mut max_consec_loads = 0usize;

    let flush_loop = |diags: &mut Vec<UnifiedDiagnostic>,
                      start_line: u32,
                      phis: usize,
                      loads: usize| {
        if phis > MAX_SPIRV_LOOP_PHI || loads > MAX_SPIRV_CONSECUTIVE_LOADS {
            diags.push(
                UnifiedDiagnostic::new(
                    "spirv",
                    "SPIRV_LOOP_REGISTER_PRESSURE_HINT",
                    path,
                    start_line,
                    1,
                    format!(
                        "Presión de registros alta en bucle SPIR-V (`OP_LOOP_MERGE`): {} `OP_PHI` (umbral {}) y {} `OP_LOAD` consecutivos sin consumo (umbral {}).",
                        phis, MAX_SPIRV_LOOP_PHI, loads, MAX_SPIRV_CONSECUTIVE_LOADS
                    ),
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Intercale operaciones aritméticas entre cargas `OP_LOAD` o reduzca acumuladores `OP_PHI` vivos para preservar ocupación de warps en GPU."),
            );
        }
    };

    for (idx, line) in content.lines().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*") {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();

        if upper.contains("OP_LOOP_MERGE") || trimmed.contains("OpLoopMerge") {
            if in_spirv_loop {
                flush_loop(diags, loop_start_line, phi_count, max_consec_loads);
            }
            in_spirv_loop = true;
            loop_start_line = line_num;
            phi_count = 0;
            consec_loads = 0;
            max_consec_loads = 0;
            continue;
        }

        if !in_spirv_loop {
            continue;
        }

        if upper.contains("OP_PHI") || trimmed.contains("OpPhi") {
            phi_count += 1;
        } else if upper.contains("OP_LOAD") || trimmed.contains("OpLoad") {
            consec_loads += 1;
            if consec_loads > max_consec_loads {
                max_consec_loads = consec_loads;
            }
        } else if upper.contains("OP_FADD")
            || upper.contains("OP_FMUL")
            || upper.contains("OP_IADD")
            || upper.contains("OP_IMUL")
            || upper.contains("OP_STORE")
            || upper.contains("OP_DOT")
            || upper.contains("OP_EXT_INST")
            || upper.contains("OP_COMPOSITE")
            || upper.contains("OP_VECTOR")
            || upper.contains("OP_BITCAST")
            || upper.contains("OP_CONVERT")
            || trimmed.contains("OpFAdd")
            || trimmed.contains("OpFMul")
            || trimmed.contains("OpStore")
        {
            consec_loads = 0;
        }

        if upper.contains("OP_FUNCTION_END")
            || trimmed.contains("OpFunctionEnd")
            || trimmed == "}"
        {
            flush_loop(diags, loop_start_line, phi_count, max_consec_loads);
            in_spirv_loop = false;
        }
    }

    if in_spirv_loop {
        flush_loop(diags, loop_start_line, phi_count, max_consec_loads);
    }
}

fn detect_brace_fn_signature(trimmed: &str, lang: BraceLang) -> Option<String> {
    match lang {
        BraceLang::Rust => {
            let pos = if trimmed.starts_with("fn ") {
                Some(0)
            } else {
                trimmed.find(" fn ").map(|i| i + 1)
            }?;
            let after = &trimmed[pos + 3..];
            let name = after
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .filter(|s| !s.is_empty())?;
            if trimmed.ends_with(';') && !trimmed.contains('{') {
                return None;
            }
            Some(name.to_string())
        }
        BraceLang::Go => {
            let after = trimmed.strip_prefix("func ")?.trim_start();
            let rest = if after.starts_with('(') {
                let close = after.find(')')?;
                after[close + 1..].trim_start()
            } else {
                after
            };
            let name = rest
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .filter(|s| !s.is_empty())?;
            Some(name.to_string())
        }
        BraceLang::JsTs => {
            let clean = trimmed
                .strip_prefix("export ")
                .unwrap_or(trimmed)
                .strip_prefix("default ")
                .unwrap_or(trimmed)
                .strip_prefix("async ")
                .unwrap_or(trimmed);
            if let Some(after) = clean.strip_prefix("function ") {
                let name = after
                    .trim_start_matches('*')
                    .trim_start()
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
                    .next()
                    .filter(|s| !s.is_empty())?;
                return Some(name.to_string());
            }
            None
        }
    }
}

fn collect_python_metrics(content: &str) -> Vec<FunctionMetrics> {
    let mut out = Vec::new();
    let mut active: Option<(FunctionMetrics, usize)> = None;
    let (clean_lines, _) = crate::polyglot::python_engine::sanitize_and_check_delims(content);

    for (idx, line) in clean_lines.iter().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if let Some((ref mut m, def_indent)) = active {
            if indent <= def_indent {
                let (finished, _) = active.take().unwrap();
                out.push(finished);
            } else {
                m.exec_lines += 1;
                m.cyclomatic += count_python_decisions(trimmed);
                let nesting = (indent.saturating_sub(def_indent)) / 4;
                if nesting.saturating_sub(1) > m.max_nesting {
                    m.max_nesting = nesting.saturating_sub(1);
                }
            }
        }

        let after_def = trimmed
            .strip_prefix("async def ")
            .or_else(|| trimmed.strip_prefix("def "));
        if let Some(rest) = after_def
            && let Some(name) = rest
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .filter(|s| !s.is_empty())
        {
            active = Some((
                FunctionMetrics {
                    name: name.to_string(),
                    start_line: line_num,
                    cyclomatic: 1,
                    max_nesting: 0,
                    exec_lines: 0,
                    is_declarative_ui: false,
                },
                indent,
            ));
        }
    }

    if let Some((finished, _)) = active {
        out.push(finished);
    }
    out
}

fn collect_asm_proc_metrics(content: &str) -> Vec<FunctionMetrics> {
    let mut out = Vec::new();
    let mut active: Option<FunctionMetrics> = None;

    for (idx, line) in content.lines().enumerate() {
        let line_num = (idx + 1) as u32;
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let lower = code.to_ascii_lowercase();
        let tokens: Vec<&str> = lower.split_whitespace().collect();
        if tokens.len() >= 2 && tokens[1] == "proc" {
            if let Some(prev) = active.take() {
                out.push(prev);
            }
            active = Some(FunctionMetrics {
                name: code.split_whitespace().next().unwrap_or("proc").to_string(),
                start_line: line_num,
                cyclomatic: 1,
                max_nesting: 0,
                exec_lines: 0,
                is_declarative_ui: false,
            });
            continue;
        }
        if tokens.len() >= 2 && tokens[1] == "endp" {
            if let Some(finished) = active.take() {
                out.push(finished);
            }
            continue;
        }
        if let Some(ref mut m) = active {
            m.exec_lines += 1;
            if let Some(mn) = tokens.first()
                && mn.starts_with('j')
                && *mn != "jmp"
            {
                m.cyclomatic += 1;
            }
        }
    }

    if let Some(finished) = active {
        out.push(finished);
    }
    out
}

fn count_decision_points(trimmed: &str) -> usize {
    let mut count = 0usize;
    for kw in ["if ", "else if ", "while ", "for ", "match ", "case ", "catch "] {
        count += trimmed.matches(kw).count();
    }
    count += trimmed.matches("&&").count();
    count += trimmed.matches("||").count();
    count += trimmed.matches("=>").count().min(1);
    count
}

fn count_python_decisions(trimmed: &str) -> usize {
    let mut count = 0usize;
    for kw in ["if ", "elif ", "while ", "for ", "except", " and ", " or "] {
        if trimmed.contains(kw) {
            count += 1;
        }
    }
    count
}

fn sanitize_c_style_lines(content: &str) -> Vec<String> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut in_block = false;

    while i < len {
        if in_block {
            if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                in_block = false;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            in_block = true;
            i += 2;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'`' {
            let q = bytes[i];
            out.push_str("\"\"");
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        out.push('\n');
                    }
                    i += 2;
                } else if bytes[i] == q {
                    i += 1;
                    break;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        let ch = content[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out.lines().map(|l| l.to_string()).collect()
}

#[cfg(test)]
mod ui_declarative_tests {
    use super::*;

    #[test]
    fn sug049_impl_render_declarativo_usa_presupuesto_ampliado() {
        let mut src = String::from("impl Render for NotifBanner {\n    fn render(&mut self) -> impl IntoElement {\n        let mut el = div();\n");
        for i in 0..20 {
            src.push_str(&format!("        if self.flag_{i} {{ el = el.child(span()); }}\n"));
        }
        src.push_str("        el\n    }\n}\n");
        let diags = ComplexityLinter::lint_source(Path::new("notif_banner.rs"), &src, LanguageKind::Rust);
        assert!(
            !diags.iter().any(|d| d.code == "COMPLEXITY_HIGH_CYCLOMATIC"),
            "impl Render con 21 puntos ciclomáticos no debe bloquear: {:?}",
            diags
        );
    }
}

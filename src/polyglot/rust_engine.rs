// Rust Linter Engine
// Capa 1: Auditoría de Silicio & Análisis de `asm!` embebido
// Capa 2: Orquestador Completo de Cargo Check & Clippy (100% capacidades oficiales en JSON)

use std::collections::HashSet;
use std::path::Path;
use std::process::Command;
use oxc_span::SourceType;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic, offset_to_line_col};
use crate::polyglot::js_engine::JsLinter;
use crate::parser::Parser;
use crate::rules::RuleEngine;
use crate::rules::preprocessor::ERR_UNDEFINED_LABEL_TARGET;
use crate::rules::win64_abi::ERR_MISSING_FUNCTION_EPILOGUE;

pub struct RustLinter;

struct ExtractedAsmLine {
    rust_line: u32,
    text: String,
    has_placeholder: bool,
}

struct InlineAsmBlock {
    body_start: usize,
    body_end: usize,
    start_line: u32,
}

impl RustLinter {
    /// Audita código fuente Rust en pase estático rápido Pure-Rust (<50ms, sin invocar procesos externos de Cargo).
    /// La doble verificación con `cargo clippy` se reserva a `--strict-verify` (`CrossVerifier`) o `lint_with_cargo_clippy`.
    pub fn lint_source(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        Self::lint_silicon_only(path, content)
    }

    /// Auditoría Rust + invocación explícita de `cargo clippy` sobre el crate padre.
    pub fn lint_with_cargo_clippy(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diagnostics = Self::lint_silicon_only(path, content);
        if let Some(parent) = path.parent()
            && Self::find_cargo_toml(parent).is_some()
        {
            Self::orchestrate_cargo_clippy(path, &mut diagnostics);
        }
        diagnostics
    }

    /// Ejecuta únicamente la Capa 1 (patrones de silicio + asm! embebido + JS embebido + Windows-Safe) sin invocar procesos externos de Cargo
    pub fn lint_silicon_only(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diagnostics = Vec::new();
        Self::audit_silicon_patterns(path, content, &mut diagnostics);
        Self::audit_embedded_inline_asm(path, content, &mut diagnostics);
        Self::audit_embedded_js_literals(path, content, &mut diagnostics);
        Self::audit_windows_subsystem_and_handlers(path, content, &mut diagnostics);
        Self::audit_no_libm_opt_in(path, content, &mut diagnostics);
        Self::audit_win32_com_ffi_lifecycle(path, content, &mut diagnostics);
        Self::audit_unsafe_slice_and_ptr_ub(path, content, &mut diagnostics);
        Self::audit_indirect_thread_scope_in_loops(path, content, &mut diagnostics);
        crate::polyglot::rust_perf_win32_rules::audit_rust_perf_and_win32(path, content, &mut diagnostics);
        diagnostics
    }

    /// Rastrea patrones de silicio y concurrencia en Rust
    fn audit_silicon_patterns(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        let is_cold_file = content.lines().take(20).any(|l| l.contains("@asmlint:cold_path"))
            || crate::polyglot::config::AsmlintConfig::load_from_ancestors(path).is_cold_path(path);
        let orig_lines: Vec<&str> = content.lines().collect();
        let clean_lines = Self::sanitize_rust_lines(content);

        let mut loop_stack: Vec<usize> = Vec::new();
        let mut current_brace_depth: usize = 0;
        let mut pending_loop = false;
        let mut pending_test_attr = false;
        let mut test_scope_depth: Option<usize> = None;
        let mut pending_once_init = false;
        let mut once_init_depth: Option<usize> = None;
        let mut pending_ui_cb = false;
        let mut ui_cb_depth: Option<usize> = None;

        for (idx, clean_line) in clean_lines.iter().enumerate() {
            let line_num = (idx + 1) as u32;
            let trimmed = clean_line.trim();

            if trimmed.contains("#[cfg(test)]") || trimmed.contains("#[test]") {
                pending_test_attr = true;
            }
            if trimmed.contains(".get_or_init(")
                || trimmed.contains("LazyLock::new(")
                || trimmed.contains(".call_once(")
            {
                pending_once_init = true;
            }
            let line_starts_ui_cb = is_ui_event_callback_line(trimmed);
            if line_starts_ui_cb {
                pending_ui_cb = true;
            }

            if trimmed.starts_with("for ")
                || trimmed.starts_with("while ")
                || trimmed.starts_with("loop ")
                || trimmed.starts_with("loop{")
            {
                pending_loop = true;
            }

            let mut opens_seen = 0usize;
            for ch in clean_line.chars() {
                match ch {
                    '{' => {
                        opens_seen += 1;
                        current_brace_depth += 1;
                        if pending_loop {
                            loop_stack.push(current_brace_depth);
                            pending_loop = false;
                        }
                        if pending_test_attr {
                            if test_scope_depth.is_none() {
                                test_scope_depth = Some(current_brace_depth);
                            }
                            pending_test_attr = false;
                        }
                        if pending_once_init {
                            if once_init_depth.is_none() {
                                once_init_depth = Some(current_brace_depth);
                            }
                            pending_once_init = false;
                        }
                        if pending_ui_cb {
                            if ui_cb_depth.is_none() {
                                ui_cb_depth = Some(current_brace_depth);
                            }
                            pending_ui_cb = false;
                        }
                    }
                    '}' => {
                        if let Some(&depth) = loop_stack.last()
                            && current_brace_depth <= depth {
                                loop_stack.pop();
                            }
                        if let Some(td) = test_scope_depth
                            && current_brace_depth <= td {
                                test_scope_depth = None;
                            }
                        if let Some(od) = once_init_depth
                            && current_brace_depth <= od
                        {
                            once_init_depth = None;
                        }
                        if let Some(ud) = ui_cb_depth
                            && current_brace_depth <= ud
                        {
                            ui_cb_depth = None;
                        }
                        current_brace_depth = current_brace_depth.saturating_sub(1);
                    }
                    _ => {}
                }
            }

            if pending_test_attr && opens_seen == 0 && trimmed.ends_with(';') {
                pending_test_attr = false;
            }
            if pending_once_init && opens_seen == 0 && trimmed.ends_with(';') {
                pending_once_init = false;
            }
            if pending_ui_cb && opens_seen == 0 && trimmed.ends_with(';') {
                pending_ui_cb = false;
            }

            let in_loop = !loop_stack.is_empty();
            let in_test = test_scope_depth.is_some();
            let in_once_init = once_init_depth.is_some();
            let in_ui_cb = ui_cb_depth.is_some() || line_starts_ui_cb;

            // Regla (SUG-074): .clone() innecesario dentro de bucle caliente (exime Arc/Rc/SharedString O(1) y callbacks UI)
            if in_loop
                && !is_cold_file
                && !in_ui_cb
                && trimmed.contains(".clone()")
                && !is_cheap_refcount_clone(trimmed, content)
            {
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

            // Regla (SUG-075): String::from o to_string dentro de bucle caliente (exime callbacks UI on_click/on_hover)
            if in_loop
                && !is_cold_file
                && !in_ui_cb
                && (trimmed.contains(".to_string()") || trimmed.contains("String::from("))
            {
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

            // Regla (SUG-003 & SUG-059): thread::scope o thread::spawn dentro de bucle caliente (exime OnceLock/LazyLock)
            if in_loop && !in_test && !is_cold_file && !in_once_init && Self::contains_thread_spawn_in_loop(trimmed) {
                diags.push(UnifiedDiagnostic::new(
                    "rust",
                    "RUST_HOT_LOOP_THREAD_SCOPE",
                    path,
                    line_num,
                    1,
                    "Creación de std::thread::scope o thread::spawn dentro de bucle: introduce overhead de kernel y sincronización por iteración.",
                    DiagnosticSeverity::Performance
                ).with_suggestion("Use un pool persistente lock-free basado en épocas (parallel_for) o mueva thread::scope fuera del bucle."));
            }

            // Regla (SUG-076 + Bloque C): Bloque unsafe sin documentación o con '// SAFETY:' trivial
            if trimmed.starts_with("unsafe {") || trimmed.starts_with("unsafe fn") {
                let mut safety_text: Option<&str> = None;
                if idx > 0 {
                    for prev_idx in (0..idx).rev().take(3) {
                        if let Some(pos) = orig_lines[prev_idx].find("SAFETY:") {
                            safety_text = Some(orig_lines[prev_idx][pos + "SAFETY:".len()..].trim());
                            break;
                        }
                    }
                }
                match safety_text {
                    None => {
                        let sev = if in_test {
                            DiagnosticSeverity::Warning
                        } else {
                            DiagnosticSeverity::Security
                        };
                        diags.push(UnifiedDiagnostic::new(
                            "rust",
                            "RUST_UNDOCUMENTED_UNSAFE",
                            path,
                            line_num,
                            1,
                            "Bloque 'unsafe' carece de comentario formal de contrato '// SAFETY:' que garantice los invariantes de memoria.",
                            sev
                        ).with_suggestion("Documente los invariantes de seguridad antes del bloque unsafe con '// SAFETY: ...'"));
                    }
                    Some(reason) if !in_test && is_trivial_safety_reason(reason) => {
                        diags.push(UnifiedDiagnostic::new(
                            "rust",
                            "RUST_TRIVIAL_SAFETY_COMMENT",
                            path,
                            line_num,
                            1,
                            format!(
                                "Comentario `// SAFETY: {}` es cosmético o vacío y no explica qué invariante real garantiza la seguridad de memoria.",
                                reason
                            ),
                            DiagnosticSeverity::Warning
                        ).with_suggestion("Especifique alineación, vigencia de punteros, aliasing o precondiciones ABI concretas."));
                    }
                    Some(_) => {}
                }
            }
            // Regla Clippy 2025/2026: Slicing directo por bytes sobre strings con literal numérico (`&s[..10]`, `&title[0..50]`)
            if test_scope_depth.is_none()
                && !trimmed.contains(".as_bytes()")
                && !trimmed.contains("is_char_boundary")
                && let Some(slice_var) = find_literal_utf8_byte_slice(trimmed)
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "rust",
                        "RUST_UTF8_BYTE_SLICE_PANIC",
                        path,
                        line_num,
                        1,
                        format!(
                            "Slicing por índice literal de bytes sobre `{}` puede provocar panic en caracteres UTF-8 multibyte.",
                            slice_var
                        ),
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Use `.chars().take(n).collect::<String>()` o valide `is_char_boundary(n)` / `.get(..n)`."),
                );
            }

            // Regla Clippy 2025/2026: Truncamiento silencioso `.len() as u8/u16/i8/i16`
            if test_scope_depth.is_none()
                && (trimmed.contains(".len() as u8")
                    || trimmed.contains(".len() as u16")
                    || trimmed.contains(".len() as i8")
                    || trimmed.contains(".len() as i16"))
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "rust",
                        "RUST_LOSSY_INT_CAST",
                        path,
                        line_num,
                        1,
                        "Cast truncante `.len() as u8/u16/i8/i16` descarta silenciosamente bits altos en colecciones grandes.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Use `u16::try_from(v.len())` o valide el límite antes del cast."),
                );
            }
        }

        // Regla (SUG-004): store(usize::MAX) sobre atómico consumido con fetch_add(1)
        Self::audit_atomic_wrap_patterns(path, &clean_lines, diags);
        // Reglas (SUG-018, SUG-019): #[inline(always)] + #[target_feature] y lifetime shadowing en impl<'a>
        Self::audit_target_feature_and_lifetimes(path, &clean_lines, diags);
    }

    fn audit_target_feature_and_lifetimes(
        path: &Path,
        clean_lines: &[String],
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let mut attr_inline_always = false;
        let mut attr_target_feature = false;
        let mut impl_lifetimes: Vec<(usize, Vec<String>)> = Vec::new();
        let mut pending_impl_lifetimes: Option<Vec<String>> = None;
        let mut brace_depth = 0usize;

        for (idx, line) in clean_lines.iter().enumerate() {
            let line_num = (idx + 1) as u32;
            let trimmed = line.trim();

            if !trimmed.is_empty() {
                // Acumular atributos (soportando múltiples atributos en la misma línea o líneas consecutivas)
                if trimmed.contains("#[inline(always)]") {
                    attr_inline_always = true;
                }
                if trimmed.contains("#[target_feature(") {
                    attr_target_feature = true;
                }

                let has_fn_decl = trimmed.starts_with("fn ")
                    || trimmed.contains(" fn ");

                if has_fn_decl {
                    // SUG-018: #[inline(always)] combinado con #[target_feature(...)]
                    if attr_inline_always && attr_target_feature {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "rust",
                                "RUST_INLINE_ALWAYS_WITH_TARGET_FEATURE",
                                path,
                                line_num,
                                1,
                                "Combinar `#[inline(always)]` con `#[target_feature(...)]` falla en toolchains modernos o genera código SIMD inválido si el caller no habilita la feature.",
                                DiagnosticSeverity::Error,
                            )
                            .with_suggestion("Reemplace `#[inline(always)]` por `#[inline]`."),
                        );
                    }
                    attr_inline_always = false;
                    attr_target_feature = false;

                    // SUG-019: Shadowing de lifetime (E0496) entre impl<'a> y método fn foo<'a>
                    if !impl_lifetimes.is_empty() {
                        let fn_lts = extract_fn_declared_lifetimes(trimmed);
                        if !fn_lts.is_empty() {
                            'lt_check: for lt in &fn_lts {
                                for (_, active_lts) in &impl_lifetimes {
                                    if active_lts.iter().any(|a| a == lt) {
                                        diags.push(
                                            UnifiedDiagnostic::new(
                                                "rust",
                                                "RUST_SHADOWED_IMPL_LIFETIME",
                                                path,
                                                line_num,
                                                1,
                                                format!(
                                                    "El método redeclara el lifetime `{}` ya definido en el bloque `impl` contenedor (E0496), provocando errores en cascada del borrow checker.",
                                                    lt
                                                ),
                                                DiagnosticSeverity::Error,
                                            )
                                            .with_suggestion("Renombre el lifetime del método (ej. `'b`) o elimine la redeclaración si reutiliza el del `impl`."),
                                        );
                                        break 'lt_check;
                                    }
                                }
                            }
                        }
                    }
                } else if !trimmed.starts_with("#[") {
                    attr_inline_always = false;
                    attr_target_feature = false;
                }

                // Detectar cabecera `impl<'a, ...>`
                if let Some(lts) = extract_impl_declared_lifetimes(trimmed)
                    && !lts.is_empty()
                {
                    pending_impl_lifetimes = Some(lts);
                }
            }

            let opens = line.bytes().filter(|&b| b == b'{').count();
            let closes = line.bytes().filter(|&b| b == b'}').count();
            let prev_depth = brace_depth;
            brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);

            if opens > 0
                && let Some(lts) = pending_impl_lifetimes.take()
            {
                impl_lifetimes.push((prev_depth, lts));
            } else if trimmed.ends_with(';') && opens == 0 {
                pending_impl_lifetimes = None;
            }

            if closes > 0 {
                while let Some((d, _)) = impl_lifetimes.last() {
                    if brace_depth <= *d {
                        impl_lifetimes.pop();
                    } else {
                        break;
                    }
                }
            }
        }
    }

    fn contains_thread_spawn_in_loop(code: &str) -> bool {
        for pat in ["thread::scope", "thread::spawn", "thread::Builder::"] {
            let mut start = 0;
            while let Some(rel) = code[start..].find(pat) {
                let abs = start + rel;
                let prev_ok = abs == 0 || {
                    let b = code.as_bytes()[abs - 1];
                    !b.is_ascii_alphanumeric() && b != b'_'
                };
                if prev_ok {
                    if pat == "thread::Builder::" {
                        return true;
                    }
                    let after = code[abs + pat.len()..].trim_start();
                    if after.starts_with('(') {
                        return true;
                    }
                }
                start = abs + pat.len();
            }
        }
        false
    }

    fn audit_atomic_wrap_patterns(
        path: &Path,
        clean_lines: &[String],
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let joined = clean_lines.join("\n");
        let mut line_starts = vec![0usize];
        for (idx, b) in joined.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }

        let fetch_adds = Self::find_method_calls(&joined, "fetch_add");
        let mut fetch_add_full: HashSet<String> = HashSet::new();
        let mut fetch_add_leaf: HashSet<String> = HashSet::new();

        for (recv, first_arg, _) in &fetch_adds {
            let arg_norm: String = first_arg.chars().filter(|c| !c.is_whitespace()).collect();
            if matches!(arg_norm.as_str(), "1" | "1usize" | "1u64" | "1u32") && !recv.is_empty() {
                fetch_add_full.insert(recv.clone());
                if let Some(leaf) = recv.rsplit('.').next()
                    && !leaf.is_empty() {
                        fetch_add_leaf.insert(leaf.to_string());
                    }
            }
        }

        if fetch_add_full.is_empty() && fetch_add_leaf.is_empty() {
            return;
        }

        let stores = Self::find_method_calls(&joined, "store");
        for (recv, first_arg, pos) in stores {
            let arg_norm: String = first_arg.chars().filter(|c| !c.is_whitespace()).collect();
            if !matches!(arg_norm.as_str(), "usize::MAX" | "u64::MAX" | "u32::MAX") {
                continue;
            }
            if recv.is_empty() {
                continue;
            }
            let leaf = recv.rsplit('.').next().unwrap_or("");
            if fetch_add_full.contains(&recv) || (!leaf.is_empty() && fetch_add_leaf.contains(leaf)) {
                let line_num = match line_starts.binary_search(&pos) {
                    Ok(i) => (i + 1) as u32,
                    Err(i) => i as u32,
                };
                diags.push(UnifiedDiagnostic::new(
                    "rust",
                    "RUST_ATOMIC_STORE_MAX_FETCH_ADD_WRAP",
                    path,
                    line_num.max(1),
                    1,
                    format!(
                        "store({}, ...) sobre '{}' usado con fetch_add(1) provoca wraparound a 0 y doble ejecución de tareas.",
                        arg_norm, recv
                    ),
                    DiagnosticSeverity::Warning
                ).with_suggestion("Use fetch_max(n_tasks, Ordering::AcqRel) o una bandera de cancelación atómica separada."));
            }
        }
    }

    /// Busca invocaciones `<recv>.<method>(<arg1>, ...)` en código sanitizado
    fn find_method_calls(code: &str, method: &str) -> Vec<(String, String, usize)> {
        let mut results = Vec::new();
        let bytes = code.as_bytes();
        let mut search = 0;

        while let Some(rel) = code[search..].find(method) {
            let abs = search + rel;
            let after_idx = abs + method.len();

            // Verificar que está precedido por '.' (con posible whitespace)
            let mut dot_scan = abs;
            while dot_scan > 0 && bytes[dot_scan - 1].is_ascii_whitespace() {
                dot_scan -= 1;
            }
            let has_dot = dot_scan > 0 && bytes[dot_scan - 1] == b'.';

            // Verificar que después viene '(' (con posible whitespace)
            let mut paren_idx = after_idx;
            while paren_idx < bytes.len() && bytes[paren_idx].is_ascii_whitespace() {
                paren_idx += 1;
            }
            let has_paren = paren_idx < bytes.len() && bytes[paren_idx] == b'(';

            if has_dot && has_paren {
                // Extraer receptor hacia atrás desde dot_scan - 1
                let mut r_start = dot_scan - 1;
                while r_start > 0 {
                    let b = bytes[r_start - 1];
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b.is_ascii_whitespace() {
                        // Detener si hay dos palabras separadas por whitespace sin '.' entre ellas
                        if b.is_ascii_whitespace() {
                            let mut prev_non_ws = r_start - 1;
                            while prev_non_ws > 0 && bytes[prev_non_ws - 1].is_ascii_whitespace() {
                                prev_non_ws -= 1;
                            }
                            let mut next_non_ws = r_start;
                            while next_non_ws < dot_scan && bytes[next_non_ws].is_ascii_whitespace() {
                                next_non_ws += 1;
                            }
                            let prev_dot = prev_non_ws > 0 && bytes[prev_non_ws - 1] == b'.';
                            let next_dot = next_non_ws < dot_scan && bytes[next_non_ws] == b'.';
                            if !prev_dot && !next_dot {
                                break;
                            }
                        }
                        r_start -= 1;
                    } else {
                        break;
                    }
                }
                let raw_recv = &code[r_start..dot_scan - 1];
                let recv: String = raw_recv.chars().filter(|c| !c.is_whitespace()).collect();

                // Extraer primer argumento dentro de (...)
                let mut arg_end = paren_idx + 1;
                let mut depth = 1usize;
                let mut first_arg_end = None;
                while arg_end < bytes.len() && depth > 0 {
                    match bytes[arg_end] {
                        b'(' | b'[' | b'{' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 && first_arg_end.is_none() {
                                first_arg_end = Some(arg_end);
                            }
                        }
                        b']' | b'}' => depth = depth.saturating_sub(1),
                        b',' if depth == 1 && first_arg_end.is_none() => {
                            first_arg_end = Some(arg_end);
                        }
                        _ => {}
                    }
                    arg_end += 1;
                }
                if let Some(end_idx) = first_arg_end {
                    let first_arg = code[paren_idx + 1..end_idx].trim().to_string();
                    results.push((recv, first_arg, abs));
                }
            }

            search = after_idx;
        }

        results
    }

    /// Reemplaza comentarios y contenido de strings por espacios/vacío preservando saltos de línea
    pub(crate) fn sanitize_rust_lines(content: &str) -> Vec<String> {
        let bytes = content.as_bytes();
        let len = bytes.len();
        let mut out = String::with_capacity(len);
        let mut i = 0;
        let mut block_depth = 0usize;

        while i < len {
            if block_depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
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
                block_depth += 1;
                i += 2;
                continue;
            }

            // Raw strings r"..." / r#"..."#
            if bytes[i] == b'r'
                && let Some((raw_end, _content_start, _content_end)) = Self::try_scan_raw_string(bytes, i) {
                    out.push_str("\"\"");
                    for &b in &bytes[i..raw_end] {
                        if b == b'\n' {
                            out.push('\n');
                        }
                    }
                    i = raw_end;
                    continue;
                }

            // String normal "..."
            if bytes[i] == b'"' {
                out.push_str("\"\"");
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        if bytes[i + 1] == b'\n' {
                            out.push('\n');
                        }
                        i += 2;
                    } else if bytes[i] == b'"' {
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

            // Char literal (sin confundir con lifetimes 'a)
            if bytes[i] == b'\''
                && let Some(char_end) = Self::try_scan_char_literal(bytes, i) {
                    out.push_str("''");
                    i = char_end;
                    continue;
                }

            let ch = content[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }

        out.lines().map(|l| l.to_string()).collect()
    }

    /// Detecta y extrae bloques asm!(...) y los valida contra el motor de ASM
    fn audit_embedded_inline_asm(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        let blocks = Self::find_inline_asm_blocks(content);
        if blocks.is_empty() {
            return;
        }

        let engine = RuleEngine::new_all_rules();
        const HEADER_LINES: &str = "section .text\n; @asmlint:pure_kernel\n__rust_inline_asm:\n";
        const HEADER_LINE_COUNT: u32 = 3;

        for block in blocks {
            let (extracted_lines, is_att_syntax) =
                Self::extract_inline_asm_templates(content, block.body_start, block.body_end);

            // SUG-033: vzeroupper manual dentro de asm!(...) sin clobbers ymm6..ymm15 corrompe AVX2 bajo -C target-cpu=native
            let raw_body = content.get(block.body_start..block.body_end).unwrap_or("");
            let raw_body_lower = raw_body.to_ascii_lowercase();
            let declares_high_ymm_clobbers = raw_body_lower.contains("clobber_abi")
                || (6..=15).all(|n| raw_body_lower.contains(&format!("\"ymm{n}\"")));
            if !declares_high_ymm_clobbers {
                for item in &extracted_lines {
                    let code_part = item.text.split(';').next().unwrap_or("").to_ascii_lowercase();
                    if code_part.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|tok| tok == "vzeroupper") {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "rust",
                                "RUST_INLINE_ASM_MANUAL_VZEROUPPER_CLOBBER",
                                path,
                                item.rust_line,
                                1,
                                "`vzeroupper` manual dentro de `asm!()` sin declarar clobbers explícitos de `ymm6..ymm15`: corrompe registros AVX2 vivos bajo `-C target-cpu=native`.",
                                DiagnosticSeverity::Error,
                            )
                            .with_suggestion("Elimine `vzeroupper` del bloque `asm!()` para que LLVM gestione la transición AVX↔SSE en fronteras ABI, o muévalo a `global_asm!`."),
                        );
                        break;
                    }
                }
            }

            if is_att_syntax || extracted_lines.is_empty() {
                continue;
            }

            let mut wrapped = String::from(HEADER_LINES);
            for item in &extracted_lines {
                wrapped.push_str(&item.text);
                wrapped.push('\n');
            }

            let mut parser = Parser::new(wrapped.as_bytes());
            let parsed_lines = parser.parse_all();
            let issues = engine.analyze(0, &parsed_lines);

            for issue in issues {
                // Los fragmentos inline asm! normalmente continúan en código Rust sin ret
                if issue.error_code == ERR_MISSING_FUNCTION_EPILOGUE {
                    continue;
                }

                let rel_idx = issue.line_number.saturating_sub(HEADER_LINE_COUNT + 1) as usize;
                let (target_line, has_placeholder) = if let Some(src) = extracted_lines.get(rel_idx) {
                    (src.rust_line, src.has_placeholder)
                } else {
                    (block.start_line, false)
                };

                // Plantillas como `call {sym}` o `jmp {lbl}` en Rust asm! no son etiquetas ASM sin definir
                if issue.error_code == ERR_UNDEFINED_LABEL_TARGET && has_placeholder {
                    continue;
                }

                let sev = match issue.severity {
                    1 => DiagnosticSeverity::Error,
                    2 => DiagnosticSeverity::Warning,
                    _ => DiagnosticSeverity::Note,
                };

                diags.push(UnifiedDiagnostic::new(
                    "asm",
                    format!("0x{:04X}", issue.error_code),
                    path,
                    target_line,
                    1,
                    format!("Defecto en Ensamblador embebido: Regla 0x{:04X}", issue.error_code),
                    sev,
                ));
            }
        }
    }

    fn find_inline_asm_blocks(content: &str) -> Vec<InlineAsmBlock> {
        let bytes = content.as_bytes();
        let len = bytes.len();
        let mut blocks = Vec::new();
        let mut i = 0usize;
        let mut line = 1u32;
        let mut block_depth = 0usize;

        while i < len {
            if block_depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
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
                block_depth += 1;
                i += 2;
                continue;
            }

            if bytes[i] == b'r'
                && let Some((raw_end, _, _)) = Self::try_scan_raw_string(bytes, i) {
                    line += bytes[i..raw_end].iter().filter(|&&b| b == b'\n').count() as u32;
                    i = raw_end;
                    continue;
                }

            if bytes[i] == b'"' {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        if bytes[i + 1] == b'\n' {
                            line += 1;
                        }
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        if bytes[i] == b'\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                }
                continue;
            }

            if bytes[i] == b'\''
                && let Some(char_end) = Self::try_scan_char_literal(bytes, i) {
                    i = char_end;
                    continue;
                }

            // Detectar asm!( o core::arch::asm!( sin capturar global_asm!( / naked_asm!(
            if i + 4 <= len && &bytes[i..i + 4] == b"asm!" {
                let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
                if prev_ok {
                    let mut p = i + 4;
                    let mut p_line = line;
                    while p < len && bytes[p].is_ascii_whitespace() {
                        if bytes[p] == b'\n' {
                            p_line += 1;
                        }
                        p += 1;
                    }
                    if p < len && bytes[p] == b'(' {
                        let body_start = p + 1;
                        if let Some((body_end, end_line)) = Self::find_matching_paren(bytes, body_start, p_line) {
                            blocks.push(InlineAsmBlock {
                                body_start,
                                body_end,
                                start_line: line,
                            });
                            i = body_end + 1;
                            line = end_line;
                            continue;
                        }
                    }
                }
            }

            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
        }

        blocks
    }

    fn find_matching_paren(bytes: &[u8], body_start: usize, start_line: u32) -> Option<(usize, u32)> {
        let len = bytes.len();
        let mut i = body_start;
        let mut line = start_line;
        let mut depth = 1usize;
        let mut block_depth = 0usize;

        while i < len {
            if block_depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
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
                block_depth += 1;
                i += 2;
                continue;
            }

            if bytes[i] == b'r'
                && let Some((raw_end, _, _)) = Self::try_scan_raw_string(bytes, i) {
                    line += bytes[i..raw_end].iter().filter(|&&b| b == b'\n').count() as u32;
                    i = raw_end;
                    continue;
                }

            if bytes[i] == b'"' {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        if bytes[i + 1] == b'\n' {
                            line += 1;
                        }
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        if bytes[i] == b'\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                }
                continue;
            }

            if bytes[i] == b'\''
                && let Some(char_end) = Self::try_scan_char_literal(bytes, i) {
                    i = char_end;
                    continue;
                }

            match bytes[i] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((i, line));
                    }
                }
                b'\n' => line += 1,
                _ => {}
            }
            i += 1;
        }
        None
    }

    fn extract_inline_asm_templates(
        content: &str,
        body_start: usize,
        body_end: usize,
    ) -> (Vec<ExtractedAsmLine>, bool) {
        let base_line = content[..body_start].bytes().filter(|&b| b == b'\n').count() as u32 + 1;
        let body = &content[body_start..body_end];
        let bytes = body.as_bytes();
        let len = bytes.len();

        let is_att_syntax = Self::check_att_syntax_option(body);
        let mut extracted = Vec::new();
        let mut i = 0usize;
        let mut cur_line = base_line;

        while i < len {
            // Saltar whitespace y comentarios entre literales de plantilla
            loop {
                while i < len && bytes[i].is_ascii_whitespace() {
                    if bytes[i] == b'\n' {
                        cur_line += 1;
                    }
                    i += 1;
                }
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    i += 2;
                    let mut bd = 1usize;
                    while i < len && bd > 0 {
                        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                            bd += 1;
                            i += 2;
                        } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                            bd -= 1;
                            i += 2;
                        } else {
                            if bytes[i] == b'\n' {
                                cur_line += 1;
                            }
                            i += 1;
                        }
                    }
                    continue;
                }
                break;
            }

            if i >= len {
                break;
            }

            if bytes[i] == b'"' {
                let lit_line = cur_line;
                let (decoded, next_i, next_line) = Self::decode_rust_string(body, i, cur_line);
                Self::push_decoded_asm_lines(&decoded, lit_line, &mut extracted);
                i = next_i;
                cur_line = next_line;
            } else if bytes[i] == b'r'
                && let Some((raw_end, c_start, c_end)) = Self::try_scan_raw_string(bytes, i) {
                    let lit_line = cur_line;
                    let raw_text = &body[c_start..c_end];
                    Self::push_decoded_asm_lines(raw_text, lit_line, &mut extracted);
                    cur_line += bytes[i..raw_end].iter().filter(|&&b| b == b'\n').count() as u32;
                    i = raw_end;
                }
            else if body[i..].starts_with("concat!") {
                i += "concat!".len();
                while i < len && bytes[i].is_ascii_whitespace() {
                    if bytes[i] == b'\n' {
                        cur_line += 1;
                    }
                    i += 1;
                }
                if i < len && bytes[i] == b'(' {
                    if let Some((c_end, _)) = Self::find_matching_paren(bytes, i + 1, cur_line) {
                        let inner_slice = &body[i + 1..c_end];
                        let (inner_lines, _) = Self::extract_inline_asm_templates(
                            inner_slice,
                            0,
                            inner_slice.len(),
                        );
                        // Ajustar número de línea respecto a la línea donde inicia concat!
                        for mut item in inner_lines {
                            item.rust_line = cur_line + item.rust_line.saturating_sub(1);
                            extracted.push(item);
                        }
                        cur_line += bytes[i..=c_end].iter().filter(|&&b| b == b'\n').count() as u32;
                        i = c_end + 1;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            } else {
                // Primer operando / options / clobber_abi alcanzado -> fin de plantillas ASM
                break;
            }

            // Consumir coma separadora hacia la siguiente plantilla
            while i < len && bytes[i].is_ascii_whitespace() {
                if bytes[i] == b'\n' {
                    cur_line += 1;
                }
                i += 1;
            }
            if i < len && bytes[i] == b',' {
                i += 1;
            } else {
                break;
            }
        }

        (extracted, is_att_syntax)
    }

    fn check_att_syntax_option(body: &str) -> bool {
        let clean = Self::sanitize_rust_lines(body).join(" ");
        if let Some(pos) = clean.find("options") {
            let after = &clean[pos + "options".len()..];
            if after.trim_start().starts_with('(') && after.contains("att_syntax") {
                return true;
            }
        }
        false
    }

    fn decode_rust_string(src: &str, quote_idx: usize, start_line: u32) -> (String, usize, u32) {
        let bytes = src.as_bytes();
        let len = bytes.len();
        let mut out = String::new();
        let mut i = quote_idx + 1;
        let mut line = start_line;

        while i < len {
            let b = bytes[i];
            if b == b'"' {
                i += 1;
                break;
            } else if b == b'\\' && i + 1 < len {
                match bytes[i + 1] {
                    b'n' => {
                        out.push('\n');
                        i += 2;
                    }
                    b'r' => {
                        i += 2;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                    }
                    b'\\' => {
                        out.push('\\');
                        i += 2;
                    }
                    b'"' => {
                        out.push('"');
                        i += 2;
                    }
                    b'0' => {
                        i += 2;
                    }
                    b'\n' => {
                        line += 1;
                        i += 2;
                        while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
                            i += 1;
                        }
                    }
                    b'\r' if i + 2 < len && bytes[i + 2] == b'\n' => {
                        line += 1;
                        i += 3;
                        while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
                            i += 1;
                        }
                    }
                    _ => {
                        let ch = src[i + 1..].chars().next().unwrap_or(' ');
                        out.push(ch);
                        i += 1 + ch.len_utf8();
                    }
                }
            } else {
                if b == b'\n' {
                    line += 1;
                }
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }

        (out, i, line)
    }

    fn push_decoded_asm_lines(decoded: &str, base_rust_line: u32, out: &mut Vec<ExtractedAsmLine>) {
        for (line_offset, raw_line) in decoded.lines().enumerate() {
            let rust_line = base_rust_line + line_offset as u32;
            // En Rust asm! (GAS/LLVM), ';' separa múltiples instrucciones en una línea
            let mut in_comment = false;
            let mut cur = String::new();
            let chars: Vec<char> = raw_line.chars().collect();
            let mut ci = 0;
            while ci < chars.len() {
                let c = chars[ci];
                if !in_comment && (c == '#' || (c == '/' && ci + 1 < chars.len() && chars[ci + 1] == '/')) {
                    in_comment = true;
                }
                if !in_comment && c == ';' {
                    let trimmed = cur.trim();
                    if !trimmed.is_empty() {
                        out.push(ExtractedAsmLine {
                            rust_line,
                            has_placeholder: trimmed.contains('{') && trimmed.contains('}'),
                            text: trimmed.to_string(),
                        });
                    }
                    cur.clear();
                } else {
                    cur.push(c);
                }
                ci += 1;
            }
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                out.push(ExtractedAsmLine {
                    rust_line,
                    has_placeholder: trimmed.contains('{') && trimmed.contains('}'),
                    text: trimmed.to_string(),
                });
            }
        }
    }

    fn try_scan_raw_string(bytes: &[u8], start: usize) -> Option<(usize, usize, usize)> {
        if start >= bytes.len() || bytes[start] != b'r' {
            return None;
        }
        let mut p = start + 1;
        let mut hashes = 0usize;
        while p < bytes.len() && bytes[p] == b'#' {
            hashes += 1;
            p += 1;
        }
        if p >= bytes.len() || bytes[p] != b'"' {
            return None;
        }
        let content_start = p + 1;
        p = content_start;
        while p < bytes.len() {
            if bytes[p] == b'"' {
                let mut matched = 0usize;
                while matched < hashes && p + 1 + matched < bytes.len() && bytes[p + 1 + matched] == b'#' {
                    matched += 1;
                }
                if matched == hashes {
                    return Some((p + 1 + hashes, content_start, p));
                }
            }
            p += 1;
        }
        None
    }

    fn try_scan_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
        if start + 2 >= bytes.len() || bytes[start] != b'\'' {
            return None;
        }
        if bytes[start + 1] == b'\\' {
            let mut p = start + 2;
            while p < bytes.len() && p < start + 10 {
                if bytes[p] == b'\'' {
                    return Some(p + 1);
                }
                if bytes[p] == b'\n' {
                    return None;
                }
                p += 1;
            }
            None
        } else {
            let s = std::str::from_utf8(&bytes[start + 1..]).ok()?;
            let ch = s.chars().next()?;
            let close = start + 1 + ch.len_utf8();
            if close < bytes.len() && bytes[close] == b'\'' {
                Some(close + 1)
            } else {
                None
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

    /// Extrae literales raw de Rust (`r#"..."#`, `r##"..."##`) y valida bloques JS embebidos vía OXC AST (SUG-005).
    fn audit_embedded_js_literals(
        path: &Path,
        content: &str,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let asm_ranges: Vec<(usize, usize)> = Self::find_inline_asm_blocks(content)
            .into_iter()
            .map(|b| (b.body_start, b.body_end))
            .collect();

        for (raw_start, c_start, c_end) in Self::collect_raw_string_literals(content) {
            if asm_ranges
                .iter()
                .any(|&(s, e)| raw_start >= s && raw_start <= e)
            {
                continue;
            }
            let inner = &content[c_start..c_end];
            let prefix_ctx = utf8_prefix_before(content, raw_start, 180);

            if !Self::looks_like_embedded_js(prefix_ctx, inner) {
                continue;
            }

            let is_format_macro = prefix_ctx.trim_end().ends_with("format!(");
            let prepared_owned;
            let js_src = if is_format_macro && (inner.contains("{{") || inner.contains("}}")) {
                prepared_owned = Self::normalize_rust_format_braces_in_js(inner);
                prepared_owned.as_str()
            } else {
                inner
            };

            let (lit_line, lit_col) = offset_to_line_col(content, c_start);
            let analysis = JsLinter::analyze_full(
                path,
                js_src,
                Some(SourceType::unambiguous()),
                lit_line,
                lit_col,
                false,
            );

            for d in analysis.diagnostics {
                if d.code == "JS_SYNTAX_ERROR" {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "rust",
                            "RUST_EMBEDDED_JS_SYNTAX",
                            path,
                            d.line,
                            d.col,
                            format!(
                                "Error de sintaxis en JavaScript embebido dentro de Rust raw string: {}",
                                d.message
                            ),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Corrija la sintaxis JS embebida antes de compilar para evitar widgets o scripts rotos en runtime."),
                    );
                } else {
                    diags.push(d);
                }
            }
        }
    }

    fn collect_raw_string_literals(content: &str) -> Vec<(usize, usize, usize)> {
        let bytes = content.as_bytes();
        let len = bytes.len();
        let mut results = Vec::new();
        let mut i = 0usize;
        let mut block_depth = 0usize;

        while i < len {
            if block_depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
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
                block_depth += 1;
                i += 2;
                continue;
            }

            if bytes[i] == b'r'
                && let Some((raw_end, c_start, c_end)) = Self::try_scan_raw_string(bytes, i)
            {
                results.push((i, c_start, c_end));
                i = raw_end;
                continue;
            }

            if bytes[i] == b'"' {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }

            if bytes[i] == b'\''
                && let Some(char_end) = Self::try_scan_char_literal(bytes, i)
            {
                i = char_end;
                continue;
            }

            i += 1;
        }
        results
    }

    fn looks_like_embedded_js(prefix_ctx: &str, inner: &str) -> bool {
        let trimmed = inner.trim();
        if trimmed.len() < 16 {
            return false;
        }
        let lower_inner = trimmed.to_ascii_lowercase();
        let lower_prefix = prefix_ctx.to_ascii_lowercase();

        // Excluir HTML/XML/SVG/CSS/SQL/JSON/código Rust explícito
        if lower_inner.starts_with("<!doctype")
            || lower_inner.starts_with("<html")
            || lower_inner.starts_with("<svg")
            || lower_inner.starts_with("<style")
            || lower_inner.starts_with("select ")
            || lower_inner.starts_with("insert ")
            || lower_inner.starts_with("create table")
            || trimmed.starts_with('{') && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
            || trimmed.contains("pub fn ")
            || trimmed.contains("fn main(")
            || trimmed.contains("#[test]")
        {
            return false;
        }

        // Marcadores explícitos o de contexto HTTP JS
        if lower_prefix.contains("@asmlint:js")
            || lower_prefix.contains("application/javascript")
            || lower_prefix.contains("text/javascript")
            || lower_prefix.contains(".js\"")
        {
            return true;
        }

        // Nombre de variable/constante tipo WIDGET_JS / SCRIPT_JS / embed_js
        let is_js_ident = prefix_ctx
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .find(|tok| !tok.is_empty() && !matches!(*tok, "str" | "String" | "format" | "mut" | "let" | "const" | "static"))
            .is_some_and(|ident| {
                let u = ident.to_ascii_uppercase();
                u.ends_with("_JS") || u.starts_with("JS_") || u.ends_with("_SCRIPT")
            });
        if is_js_ident {
            return true;
        }

        // Heurística estructural multi-línea de JS real
        if trimmed.contains('\n') {
            let mut score = 0u8;
            for pat in [
                "(function",
                "(() =>",
                "document.getElementById",
                "document.querySelector",
                "document.createElement",
                "window.addEventListener",
                "=> {",
                "fetch(",
                "console.log(",
            ] {
                if trimmed.contains(pat) {
                    score += 1;
                }
            }
            if score >= 2 {
                return true;
            }
        }

        false
    }

    fn normalize_rust_format_braces_in_js(inner: &str) -> String {
        let mut out = String::with_capacity(inner.len());
        let chars: Vec<char> = inner.chars().collect();
        let mut i = 0usize;
        while i < chars.len() {
            if chars[i] == '{' && i + 1 < chars.len() && chars[i + 1] == '{' {
                out.push('{');
                i += 2;
            } else if chars[i] == '}' && i + 1 < chars.len() && chars[i + 1] == '}' {
                out.push('}');
                i += 2;
            } else {
                out.push(chars[i]);
                i += 1;
            }
        }
        out
    }

    /// Reglas Rust Windows-Safe (`#![windows_subsystem = "windows"]` + `.unwrap()` en handlers de red + async blocking) (SUG-009).
    fn audit_windows_subsystem_and_handlers(
        path: &Path,
        content: &str,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let clean_lines = Self::sanitize_rust_lines(content);
        let clean_joined = clean_lines.join("\n");

        // 1. Detectar #![windows_subsystem = "windows"] en archivo actual o crate main.rs
        let has_win_subsystem = Self::contains_windows_subsystem(content)
            || Self::sibling_crate_has_windows_subsystem(path);

        if has_win_subsystem {
            let mut search = 0usize;
            while let Some(rel) = clean_joined[search..].find("Command::new") {
                let abs = search + rel;
                let prev_ok = abs == 0
                    || !clean_joined.as_bytes()[abs - 1].is_ascii_alphanumeric();
                if prev_ok {
                    // Capturar cadena de invocación completa hasta ';' a profundidad 0
                    let stmt_end = Self::find_statement_semicolon(&clean_joined, abs);
                    let chain = &clean_joined[abs..stmt_end];
                    let has_flags_inline = chain.contains("creation_flags") || chain.contains("CREATE_NO_WINDOW");

                    // Si está asignado a variable `let [mut] var = Command::new(...)`, buscar `var.creation_flags(` adelante en el bloque
                    let line_start = clean_joined[..abs].rfind('\n').map(|p| p + 1).unwrap_or(0);
                    let stmt_prefix = clean_joined[line_start..abs].trim();
                    let assigned_var = stmt_prefix
                        .strip_prefix("let mut ")
                        .or_else(|| stmt_prefix.strip_prefix("let "))
                        .and_then(|rest| rest.split('=').next())
                        .map(|v| v.split(':').next().unwrap_or(v).trim());

                    let lookahead_end = (stmt_end + 480).min(clean_joined.len());
                    let has_flags_later = assigned_var.is_some_and(|var| {
                        !var.is_empty()
                            && clean_joined[stmt_end..lookahead_end]
                                .contains(&format!("{var}.creation_flags"))
                    });

                    if !has_flags_inline && !has_flags_later {
                        let (line_num, col_num) = offset_to_line_col(&clean_joined, abs);
                        diags.push(
                            UnifiedDiagnostic::new(
                                "rust",
                                "RUST_WIN_SUBSYSTEM_SAFE",
                                path,
                                line_num,
                                col_num,
                                "Command::new() en binario con `#![windows_subsystem = \"windows\"]` omite `.creation_flags(CREATE_NO_WINDOW)`: abrirá ventanas de consola parpadeantes.",
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion("Agregue `.creation_flags(0x08000000)` (`CREATE_NO_WINDOW`) usando `std::os::windows::process::CommandExt`."),
                        );
                    }
                }
                search = abs + "Command::new".len();
            }
        }

        // 2. Detectar .unwrap() / .expect( en handlers de red/HTTP y blocking sleep en async fn
        let file_has_net_imports = content.contains("TcpStream")
            || content.contains("TcpListener")
            || content.contains("HttpRequest")
            || content.contains("axum::")
            || content.contains("actix_web::")
            || content.contains("tiny_http")
            || content.contains("hyper::");

        let mut brace_depth = 0usize;
        let mut test_depth: Option<usize> = None;
        let mut net_handler_depth: Option<usize> = None;
        let mut async_fn_depth: Option<usize> = None;
        let mut mutex_lock_depth: Option<usize> = None;
        let mut sync_closure_depth: Option<usize> = None;
        let mut pending_sync_closure = false;

        let mut pending_test = false;
        let mut sig_buf = String::new();
        let mut collecting_fn_sig = false;

        for (idx, clean_line) in clean_lines.iter().enumerate() {
            let line_num = (idx + 1) as u32;
            let trimmed = clean_line.trim();

            if trimmed.contains("#[cfg(test)]") || trimmed.contains("#[test]") {
                pending_test = true;
            }

            if !collecting_fn_sig && Self::line_starts_fn_signature(trimmed) {
                collecting_fn_sig = true;
                sig_buf.clear();
            }

            if collecting_fn_sig {
                if !sig_buf.is_empty() {
                    sig_buf.push(' ');
                }
                sig_buf.push_str(trimmed);
            }

            if trimmed.contains("spawn_blocking") || trimmed.contains("thread::spawn") {
                pending_sync_closure = true;
            }

            let mut opens_seen = 0usize;
            for ch in clean_line.chars() {
                match ch {
                    '{' => {
                        opens_seen += 1;
                        brace_depth += 1;
                        if pending_sync_closure && sync_closure_depth.is_none() {
                            sync_closure_depth = Some(brace_depth);
                            pending_sync_closure = false;
                        }
                        if pending_test {
                            if test_depth.is_none() {
                                test_depth = Some(brace_depth);
                            }
                            pending_test = false;
                        }
                        if collecting_fn_sig {
                            if Self::is_network_handler_signature(&sig_buf, file_has_net_imports)
                                && net_handler_depth.is_none()
                            {
                                net_handler_depth = Some(brace_depth);
                            }
                            if Self::is_async_fn_signature(&sig_buf) && async_fn_depth.is_none() {
                                async_fn_depth = Some(brace_depth);
                                mutex_lock_depth = None;
                            }
                            collecting_fn_sig = false;
                            sig_buf.clear();
                        }
                    }
                    '}' => {
                        if test_depth == Some(brace_depth) {
                            test_depth = None;
                        }
                        if net_handler_depth == Some(brace_depth) {
                            net_handler_depth = None;
                        }
                        if sync_closure_depth == Some(brace_depth) {
                            sync_closure_depth = None;
                        }
                        if let Some(md) = mutex_lock_depth
                            && brace_depth <= md
                        {
                            mutex_lock_depth = None;
                        }
                        if async_fn_depth == Some(brace_depth) {
                            async_fn_depth = None;
                            mutex_lock_depth = None;
                        }
                        brace_depth = brace_depth.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            if pending_sync_closure && opens_seen == 0 && trimmed.ends_with(';') {
                pending_sync_closure = false;
            }

            if collecting_fn_sig && opens_seen == 0 && trimmed.ends_with(';') {
                // Declaración de trait sin cuerpo
                collecting_fn_sig = false;
                sig_buf.clear();
            }

            let in_test = test_depth.is_some();
            if in_test {
                continue;
            }

            if net_handler_depth.is_some()
                && (trimmed.contains(".unwrap()") || trimmed.contains(".expect("))
                && !trimmed.starts_with("const ")
            {
                let col = clean_line
                    .find(".unwrap()")
                    .or_else(|| clean_line.find(".expect("))
                    .unwrap_or(0) as u32
                    + 1;
                diags.push(
                    UnifiedDiagnostic::new(
                        "rust",
                        "RUST_WIN_SUBSYSTEM_SAFE",
                        path,
                        line_num,
                        col,
                        "Uso de `.unwrap()`/`.expect()` dentro de handler de red/HTTP: una petición malformada puede provocar panic y derribar el hilo o servidor.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Propague con `?`, `match` o `unwrap_or_else` devolviendo HTTP 400/500 controlado."),
                );
            }

            if async_fn_depth.is_some() {
                if trimmed.contains("thread::sleep(") {
                    let col = clean_line.find("thread::sleep(").unwrap_or(0) as u32 + 1;
                    diags.push(
                        UnifiedDiagnostic::new(
                            "rust",
                            "RUST_BLOCKING_SLEEP_IN_ASYNC",
                            path,
                            line_num,
                            col,
                            "`std::thread::sleep()` dentro de `async fn` bloquea el hilo trabajador del executor asíncrono.",
                            DiagnosticSeverity::Performance,
                        )
                        .with_suggestion("Use `tokio::time::sleep(...)` o `async_std::task::sleep(...)` en su lugar."),
                    );
                }

                if sync_closure_depth.is_none()
                    && !trimmed.contains("spawn_blocking")
                    && !trimmed.contains("thread::spawn")
                    && is_mutex_guard_bound(trimmed)
                {
                    mutex_lock_depth = Some(brace_depth);
                }
                if mutex_lock_depth.is_some() && trimmed.contains("drop(") {
                    mutex_lock_depth = None;
                }
                if mutex_lock_depth.is_some() && trimmed.contains(".await") {
                    let col = clean_line.find(".await").unwrap_or(0) as u32 + 1;
                    diags.push(
                        UnifiedDiagnostic::new(
                            "rust",
                            "RUST_MUTEX_ACROSS_AWAIT",
                            path,
                            line_num,
                            col,
                            "Posible bloqueo: guard de `.lock()` de Mutex mantenido a través de `.await` en `async fn`.",
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Limite el guard a un bloque `{ ... }` antes de `.await` o use `tokio::sync::Mutex`."),
                    );
                    mutex_lock_depth = None;
                }
            }
        }
    }

    fn contains_windows_subsystem(content: &str) -> bool {
        let orig_lines: Vec<&str> = content.lines().collect();
        let clean_lines = Self::sanitize_rust_lines(content);
        for (orig, clean) in orig_lines.iter().zip(clean_lines.iter()) {
            let c_trim: String = clean.chars().filter(|c| !c.is_whitespace()).collect();
            if c_trim.starts_with("#![windows_subsystem=") {
                let o_trim: String = orig.chars().filter(|c| !c.is_whitespace()).collect();
                if o_trim.contains("#![windows_subsystem=\"windows\"]") {
                    return true;
                }
            }
        }
        false
    }

    fn sibling_crate_has_windows_subsystem(path: &Path) -> bool {
        let Some(parent) = path.parent() else {
            return false;
        };
        for candidate in [parent.join("main.rs"), parent.join("src").join("main.rs")] {
            if candidate.is_file()
                && let Ok(text) = std::fs::read_to_string(&candidate)
                && Self::contains_windows_subsystem(&text)
            {
                return true;
            }
        }
        if let Some(cargo_toml) = Self::find_cargo_toml(parent)
            && let Some(crate_root) = cargo_toml.parent()
        {
            let main_rs = crate_root.join("src").join("main.rs");
            if main_rs.is_file()
                && let Ok(text) = std::fs::read_to_string(&main_rs)
                && Self::contains_windows_subsystem(&text)
            {
                return true;
            }
        }
        false
    }

    fn find_statement_semicolon(src: &str, start: usize) -> usize {
        let bytes = src.as_bytes();
        let mut p_depth = 0usize;
        let mut b_depth = 0usize;
        let mut i = start;
        while i < bytes.len() {
            match bytes[i] {
                b'(' | b'[' => p_depth += 1,
                b')' | b']' => p_depth = p_depth.saturating_sub(1),
                b'{' => b_depth += 1,
                b'}' => {
                    if b_depth == 0 {
                        return i;
                    }
                    b_depth -= 1;
                }
                b';' if p_depth == 0 && b_depth == 0 => return i,
                _ => {}
            }
            i += 1;
        }
        bytes.len()
    }

    fn line_starts_fn_signature(trimmed: &str) -> bool {
        let t = trimmed
            .trim_start_matches("pub(crate) ")
            .trim_start_matches("pub(super) ")
            .trim_start_matches("pub ")
            .trim_start_matches("async ")
            .trim_start_matches("unsafe ");
        t.starts_with("fn ")
    }

    fn is_async_fn_signature(sig: &str) -> bool {
        sig.contains("async fn ")
    }

    fn is_network_handler_signature(sig: &str, file_has_net_imports: bool) -> bool {
        let fn_name = sig
            .split("fn ")
            .nth(1)
            .and_then(|rest| rest.split(['(', '<', ' ']).next())
            .unwrap_or("");

        let name_is_handler = fn_name.starts_with("handle_")
            || fn_name.starts_with("serve_")
            || fn_name.starts_with("process_request")
            || fn_name.starts_with("on_request")
            || fn_name.ends_with("_handler")
            || fn_name == "handler";

        let params_are_net = [
            "TcpStream",
            "UnixStream",
            "HttpRequest",
            "tiny_http::Request",
            "hyper::Request",
            "axum::extract::",
            "actix_web::",
            "SocketAddr",
            "WebSocket",
        ]
        .iter()
        .any(|ty| sig.contains(ty));

        params_are_net || (name_is_handler && (file_has_net_imports || sig.contains("Request") || sig.contains("Stream") || fn_name.contains("client") || fn_name.contains("http") || fn_name.contains("api")))
    }

    /// Extrae llamadas API (`fetch`, `EventSource`, etc.) desde bloques JS embebidos en Rust.
    pub fn extract_embedded_api_calls(
        path: &Path,
        content: &str,
    ) -> Vec<crate::polyglot::js_engine::ApiCallSite> {
        let mut calls = Vec::new();
        let asm_ranges: Vec<(usize, usize)> = Self::find_inline_asm_blocks(content)
            .into_iter()
            .map(|b| (b.body_start, b.body_end))
            .collect();

        for (raw_start, c_start, c_end) in Self::collect_raw_string_literals(content) {
            if asm_ranges
                .iter()
                .any(|&(s, e)| raw_start >= s && raw_start <= e)
            {
                continue;
            }
            let inner = &content[c_start..c_end];
            let prefix_ctx = utf8_prefix_before(content, raw_start, 180);
            if !Self::looks_like_embedded_js(prefix_ctx, inner) {
                continue;
            }
            let (lit_line, lit_col) = offset_to_line_col(content, c_start);
            let analysis = JsLinter::analyze_full(
                path,
                inner,
                Some(SourceType::unambiguous()),
                lit_line,
                lit_col,
                false,
            );
            calls.extend(analysis.api_calls);
        }
        calls
    }
}

/// Detecta `&ident[..N]` o `&ident[0..N]` con literal numérico sobre nombres típicos de string (riesgo de panic UTF-8).
fn find_literal_utf8_byte_slice(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = line[pos..].find("[") {
        let lb = pos + rel;
        let Some(rb_rel) = line[lb + 1..].find(']') else {
            break;
        };
        let rb = lb + 1 + rb_rel;
        let inner = line[lb + 1..rb].trim();

        // Solo rangos con literal numérico al final: `..10`, `0..10`, `..=10`
        let is_lit_range = if let Some(rhs) = inner.strip_prefix("..=") {
            !rhs.is_empty() && rhs.bytes().all(|b| b.is_ascii_digit())
        } else if let Some(rhs) = inner.strip_prefix("..") {
            !rhs.is_empty() && rhs.bytes().all(|b| b.is_ascii_digit())
        } else if let Some((lhs, rhs)) = inner.split_once("..") {
            let rhs_clean = rhs.trim_start_matches('=');
            !lhs.is_empty()
                && lhs.bytes().all(|b| b.is_ascii_digit())
                && !rhs_clean.is_empty()
                && rhs_clean.bytes().all(|b| b.is_ascii_digit())
        } else {
            false
        };

        if is_lit_range && lb > 0 {
            let mut start = lb;
            while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
                start -= 1;
            }
            let ident = &line[start..lb];
            let low = ident.to_ascii_lowercase();
            let looks_like_str = matches!(
                low.as_str(),
                "s" | "str" | "text" | "line" | "msg" | "message" | "title" | "name" | "body" | "content" | "input" | "prompt" | "label" | "trimmed" | "slug" | "summary"
            ) || low.ends_with("_str")
                || low.ends_with("_text")
                || low.ends_with("_name")
                || low.ends_with("_msg")
                || low.ends_with("_title");

            // Verificar que hay '&' antes (o que no es una declaración de tipo `[u8; N]`)
            let prev_before_ident = line[..start].trim_end();
            let is_ref_slice = prev_before_ident.ends_with('&') || prev_before_ident.ends_with("&mut");
            if looks_like_str && is_ref_slice {
                return Some(ident.to_string());
            }
        }
        pos = rb + 1;
    }
    None
}

/// Extrae lifetimes declarados en la cabecera de un bloque `impl<'a, 'b, T>` (ignorando `'static` y `'_`).
fn extract_impl_declared_lifetimes(trimmed: &str) -> Option<Vec<String>> {
    let after = trimmed
        .strip_prefix("unsafe impl")
        .or_else(|| trimmed.strip_prefix("impl"))?;
    let rest = after.trim_start();
    if !rest.starts_with('<') {
        return None;
    }
    let generics = extract_balanced_angles(rest)?;
    Some(parse_lifetime_params(generics))
}

/// Extrae lifetimes declarados en los genéricos propios de una función `fn foo<'a, T>(...)`.
fn extract_fn_declared_lifetimes(trimmed: &str) -> Vec<String> {
    let pos = if trimmed.starts_with("fn ") {
        Some(0)
    } else {
        trimmed.find(" fn ").map(|i| i + 1)
    };
    let Some(fn_pos) = pos else {
        return Vec::new();
    };
    let after_fn = &trimmed[fn_pos + 3..];
    let after_name = after_fn.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let rest = after_name.trim_start();
    if !rest.starts_with('<') {
        return Vec::new();
    }
    extract_balanced_angles(rest)
        .map(parse_lifetime_params)
        .unwrap_or_default()
}

fn extract_balanced_angles(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'<') {
        return None;
    }
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'<' {
            depth += 1;
        } else if b == b'>' {
            depth -= 1;
            if depth == 0 {
                return Some(&s[1..i]);
            }
        }
    }
    None
}

fn parse_lifetime_params(generics: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in generics.split(',') {
        let token = part
            .trim()
            .split(|c: char| c == ':' || c.is_whitespace())
            .next()
            .unwrap_or("");
        if token.starts_with('\'')
            && token.len() >= 2
            && token != "'_"
            && token != "'static"
            && token[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            out.push(token.to_string());
        }
    }
    out
}

/// Devuelve un prefijo seguro hasta `lookback_bytes` antes de `end` ajustado a frontera UTF-8.
fn utf8_prefix_before(content: &str, end: usize, lookback_bytes: usize) -> &str {
    let mut start = end.saturating_sub(lookback_bytes).min(end);
    while start < end && !content.is_char_boundary(start) {
        start += 1;
    }
    &content[start..end]
}

#[cfg(test)]
mod tests_utf8_prefix {
    use super::*;

    #[test]
    fn no_paniquea_con_caracteres_multibyte_en_frontera_180_bytes() {
        let mut src = String::from("// ");
        while src.len() < 250 {
            src.push('á');
        }
        src.push_str("\nlet js = r#\"const x = 1;\"#;\n");
        let diags = RustLinter::lint_silicon_only(Path::new("utf8_test.rs"), &src);
        let calls = RustLinter::extract_embedded_api_calls(Path::new("utf8_test.rs"), &src);
        assert!(diags.is_empty());
        assert!(calls.is_empty());
    }

    #[test]
    fn no_libm_opt_in_detecta_transcendentales_fuera_de_tests() {
        let src = "// @asmlint:no_libm\nfn f(x: f32) -> f32 { x.sin() }\n#[cfg(test)]\nmod tests { fn t(x: f32) -> f32 { x.cos() } }\n";
        let diags = RustLinter::lint_silicon_only(Path::new("dsp.rs"), src);
        assert!(diags.iter().any(|d| d.code == "RUST_NO_LIBM_IN_PROD" && d.line == 2));
        assert!(!diags.iter().any(|d| d.code == "RUST_NO_LIBM_IN_PROD" && d.line == 4));
    }

    #[test]
    fn win32_ffi_detecta_transmute_sin_null_check_y_leak() {
        let src = "unsafe fn load() {\n    let lib = LoadLibraryA(c\"a.dll\".as_ptr());\n    let p = GetProcAddress(lib, c\"fn\".as_ptr());\n    let f: fn() = core::mem::transmute(p);\n}\n";
        let diags = RustLinter::lint_silicon_only(Path::new("ffi.rs"), src);
        assert!(diags.iter().any(|d| d.code == "RUST_FFI_WIN32_TRANSMUTE_UNCHECKED"));
        assert!(diags.iter().any(|d| d.code == "RUST_FFI_WIN32_HANDLE_LEAK"));
    }

    #[test]
    fn sug033_detecta_vzeroupper_manual_en_asm_sin_clobbers() {
        let bad = r#"
        unsafe fn dot() {
            core::arch::asm!(
                "vfmadd231ps ymm0, ymm1, ymm2",
                "vzeroupper",
                out("ymm0") _,
            );
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("avx.rs"), bad);
        assert!(diags.iter().any(|d| d.code == "RUST_INLINE_ASM_MANUAL_VZEROUPPER_CLOBBER"));

        let ok = r#"
        unsafe fn dot_ok() {
            core::arch::asm!(
                "vfmadd231ps ymm0, ymm1, ymm2",
                "vzeroupper",
                clobber_abi("C"),
            );
        }
        "#;
        let ok_diags = RustLinter::lint_silicon_only(Path::new("avx_ok.rs"), ok);
        assert!(!ok_diags.iter().any(|d| d.code == "RUST_INLINE_ASM_MANUAL_VZEROUPPER_CLOBBER"));
    }

    #[test]
    fn sug034_y_sug036_detectan_unaligned_ptr_cast_y_unchecked_len_mul() {
        let bad = r#"
        unsafe fn parse(bytes: &[u8], frames: u32, channels: usize) -> &[f32] {
            std::slice::from_raw_parts(bytes.as_ptr() as *const f32, (frames as usize) * channels)
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("ffi_buf.rs"), bad);
        assert!(diags.iter().any(|d| d.code == "RUST_UNALIGNED_PTR_CAST_UB"));
        assert!(diags.iter().any(|d| d.code == "RUST_FFI_UNCHECKED_SLICE_LEN_MUL"));

        let safe = r#"
        unsafe fn parse_ok(bytes: &[u8], frames: u32, channels: usize) -> Option<&[f32]> {
            let ptr = bytes.as_ptr() as *const f32;
            if !ptr.is_aligned() { return None; }
            let total = (frames as usize).checked_mul(channels)?;
            Some(std::slice::from_raw_parts(ptr, total))
        }
        "#;
        let safe_diags = RustLinter::lint_silicon_only(Path::new("ffi_ok.rs"), safe);
        assert!(!safe_diags.iter().any(|d| d.code == "RUST_UNALIGNED_PTR_CAST_UB"));
        assert!(!safe_diags.iter().any(|d| d.code == "RUST_FFI_UNCHECKED_SLICE_LEN_MUL"));
    }

    #[test]
    fn sug035_detecta_fuga_parcial_com_en_retornos_tempranos() {
        let bad = r#"
        unsafe fn init_audio() -> Result<(), i32> {
            let hr = CoCreateInstance(a, b, c, d, &mut enum_ptr);
            if hr < 0 { return Err(hr); }
            let hr2 = GetDefaultAudioEndpoint(enum_ptr, &mut dev_ptr);
            if hr2 < 0 { return Err(hr2); }
            Ok(())
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("wasapi.rs"), bad);
        assert!(diags.iter().any(|d| d.code == "RUST_COM_ARRAY_PARTIAL_RELEASE_LEAK"));
    }

    #[test]
    fn sug039_cold_path_suprime_hot_path_warnings() {
        let src = "// @asmlint:cold_path\nfn cli_boot(items: &[String]) {\n    for x in items {\n        let _ = x.clone();\n    }\n}\n";
        let diags = RustLinter::lint_silicon_only(Path::new("cli_boot.rs"), src);
        assert!(!diags.iter().any(|d| d.code == "RUST_HOT_PATH_CLONE"));
    }

    #[test]
    fn sug042_detecta_thread_scope_indirecto_a_un_salto_en_bucle() {
        let bad = r#"
        fn worker_helper(data: &[f32]) {
            std::thread::scope(|s| {
                s.spawn(|| { let _ = data.len(); });
            });
        }
        fn run_loop(batches: &[Vec<f32>]) {
            for b in batches {
                worker_helper(b);
            }
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("loop_threads.rs"), bad);
        assert!(diags.iter().any(|d| d.code == "RUST_HOT_LOOP_INDIRECT_THREAD_SCOPE"));

        let allowed = r#"
        // @asmlint:allow_thread_scope
        fn worker_helper(data: &[f32]) {
            std::thread::scope(|s| {
                s.spawn(|| { let _ = data.len(); });
            });
        }
        fn run_loop(batches: &[Vec<f32>]) {
            for b in batches {
                worker_helper(b);
            }
        }
        "#;
        let ok_diags = RustLinter::lint_silicon_only(Path::new("loop_threads_ok.rs"), allowed);
        assert!(!ok_diags.iter().any(|d| d.code == "RUST_HOT_LOOP_INDIRECT_THREAD_SCOPE"));
    }

    #[test]
    fn sug043_allow_libm_oracle_suprime_en_linea_y_funcion() {
        let src = r#"// @asmlint:no_libm
// @asmlint:allow_libm_oracle
fn verify_oracle(x: f64) -> f64 {
    x.exp()
}
fn prod_inline(x: f64) -> f64 {
    let a = x.cos(); // @asmlint:allow_libm_oracle
    let b = x.sin();
    a + b
}
"#;
        let diags = RustLinter::lint_silicon_only(Path::new("oracle.rs"), src);
        assert!(!diags.iter().any(|d| d.code == "RUST_NO_LIBM_IN_PROD" && d.line == 4));
        assert!(!diags.iter().any(|d| d.code == "RUST_NO_LIBM_IN_PROD" && d.line == 7));
        assert!(diags.iter().any(|d| d.code == "RUST_NO_LIBM_IN_PROD" && d.line == 8));
    }

    #[test]
    fn sug044_checked_slice_bounds_y_assert_suprimen_aviso() {
        let src = r#"
        fn internal_pool(ptr: *const f32, m: usize, k: usize) -> &[f32] {
            // @asmlint:checked_slice_bounds
            // SAFETY: bounds validados por el pool interno
            unsafe { std::slice::from_raw_parts(ptr, m * k) }
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("pool.rs"), src);
        assert!(!diags.iter().any(|d| d.code == "RUST_FFI_UNCHECKED_SLICE_LEN_MUL"));
    }

    #[test]
    fn sug045_windows_rs_option_y_dedup_getprocaddress() {
        let safe_windows_rs = r#"
        fn load_nt(m: HMODULE) -> Option<fn()> {
            let open = GetProcAddress(m, s!("NtOpenFile"))?;
            let f: fn() = unsafe { std::mem::transmute(open) };
            Some(f)
        }
        "#;
        let ok_diags = RustLinter::lint_silicon_only(Path::new("bin_silicon.rs"), safe_windows_rs);
        assert!(!ok_diags.iter().any(|d| d.code == "RUST_FFI_WIN32_TRANSMUTE_UNCHECKED"));

        let multi_unsafe = r#"
        fn load_raw(m: isize) {
            let p1 = GetProcAddress(m, c"a".as_ptr());
            let p2 = GetProcAddress(m, c"b".as_ptr());
            let p3 = GetProcAddress(m, c"c".as_ptr());
            let _f: fn() = unsafe { std::mem::transmute(p1) };
        }
        "#;
        let bad_diags = RustLinter::lint_silicon_only(Path::new("raw_ffi.rs"), multi_unsafe);
        let count = bad_diags
            .iter()
            .filter(|d| d.code == "RUST_FFI_WIN32_TRANSMUTE_UNCHECKED")
            .count();
        assert_eq!(count, 1, "No debe emitir duplicados en la misma línea");
    }

    #[test]
    fn sug052_reconoce_tupla_if_let_some_y_map_en_getprocaddress() {
        let src = r#"
        unsafe fn theme(m: HMODULE) {
            let set = GetProcAddress(m, s!("SetPreferredAppMode"));
            let flush = GetProcAddress(m, s!("FlushMenuThemes"));
            if let (Some(set), Some(flush)) = (set, flush) {
                let _s: fn() = std::mem::transmute(set);
                let _f: fn() = std::mem::transmute(flush);
            }
            let _opt = Some(m)
                .and_then(|h| GetProcAddress(h, s!("WNetGetConnectionW")))
                .map(|f| std::mem::transmute::<_, fn()>(f));
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("menu_theme.rs"), src);
        assert!(!diags.iter().any(|d| d.code == "RUST_FFI_WIN32_TRANSMUTE_UNCHECKED"));
    }

    #[test]
    fn sug053_no_mezcla_as_ptr_y_cast_en_argumentos_distintos() {
        let src = r#"
        unsafe fn read_reg(hive: HKEY, key: &[u16], value: &[u16]) {
            let mut v: u32 = 0;
            let _ = RegGetValueW(hive, PCWSTR(key.as_ptr()), PCWSTR(value.as_ptr()), RRF_RT_REG_DWORD, None, Some((&mut v as *mut u32).cast()), None);
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("startrecent.rs"), src);
        assert!(!diags.iter().any(|d| d.code == "RUST_UNALIGNED_PTR_CAST_UB"));
    }

    #[test]
    fn sug054_no_falso_positivo_mutex_en_spawn_blocking_ni_bloque_cerrado() {
        let safe = r#"
        async fn fetch(mutex: Arc<Mutex<Vec<u8>>>) {
            let _ = tokio::task::spawn_blocking(move || {
                let mut guard = mutex.lock().unwrap();
                guard.push(1);
            }).await;
            {
                let mut g = mutex.lock().unwrap();
                g.push(2);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        "#;
        let safe_diags = RustLinter::lint_silicon_only(Path::new("async_ok.rs"), safe);
        assert!(!safe_diags.iter().any(|d| d.code == "RUST_MUTEX_ACROSS_AWAIT"));

        let bad = r#"
        async fn bad_hold(mutex: Arc<Mutex<Vec<u8>>>) {
            let mut guard = mutex.lock().unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
            guard.push(1);
        }
        "#;
        let bad_diags = RustLinter::lint_silicon_only(Path::new("async_bad.rs"), bad);
        assert!(bad_diags.iter().any(|d| d.code == "RUST_MUTEX_ACROSS_AWAIT"));
    }

    #[test]
    fn sug059_exime_guard_temporal_y_oncelock_worker_pool() {
        let sftp = r#"
        async fn connect(target: String) {
            let typed = passwords().lock().unwrap().remove(&target);
            let _ = typed;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("sftp.rs"), sftp);
        assert!(!diags.iter().any(|d| d.code == "RUST_MUTEX_ACROSS_AWAIT"));

        let pool = r#"
        fn init_pool() {
            POOL.get_or_init(|| {
                for _ in 0..4 {
                    std::thread::spawn(|| {});
                }
            });
        }
        "#;
        let pool_diags = RustLinter::lint_silicon_only(Path::new("foldersize.rs"), pool);
        assert!(!pool_diags.iter().any(|d| d.code == "RUST_HOT_LOOP_THREAD_SCOPE"));
    }

    #[test]
    fn sug073_ignora_deref_unario_en_from_raw_parts_y_com_en_tests() {
        let wifi = r#"
        fn list_ifaces(list: *const WLAN_LIST) -> &[WLAN_INFO] {
            // SAFETY: puntero válido de Win32
            unsafe {
                std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), (*list).dwNumberOfItems as usize)
            }
        }
        #[test]
        fn manual_com_test() {
            unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED); }
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("wifi.rs"), wifi);
        assert!(!diags.iter().any(|d| d.code == "RUST_FFI_UNCHECKED_SLICE_LEN_MUL"));
        assert!(!diags.iter().any(|d| d.code == "RUST_FFI_WIN32_COM_LEAK"));
    }

    #[test]
    fn sug074_075_076_clones_o1_callbacks_ui_y_unsafe_en_tests() {
        let src = r#"
        fn build_ui(shared: Arc<String>, items: &[&str]) {
            for hex in items {
                let _s = shared.clone();
                let _btn = div().on_click(move |_| {
                    let _owned = hex.to_string();
                });
            }
        }
        #[cfg(test)]
        mod tests {
            fn cleanup(h: isize) {
                unsafe { let _ = DestroyWindow(h); }
            }
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("ui_test.rs"), src);
        assert!(!diags.iter().any(|d| d.code == "RUST_HOT_PATH_CLONE"));
        assert!(!diags.iter().any(|d| d.code == "RUST_HOT_PATH_HEAP_ALLOC"));
        let unsafe_diag = diags.iter().find(|d| d.code == "RUST_UNDOCUMENTED_UNSAFE");
        assert!(matches!(unsafe_diag.map(|d| &d.severity), Some(DiagnosticSeverity::Warning)));
    }
}

#[allow(clippy::items_after_test_module)]
impl RustLinter {
    /// SUG-028 & SUG-043: Regla opt-in `RUST_NO_LIBM_IN_PROD` con soporte `// @asmlint:allow_libm_oracle` (por línea o función).
    fn audit_no_libm_opt_in(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        let has_directive = content.lines().take(20).any(|l| l.contains("@asmlint:no_libm"));
        let enabled = has_directive || crate::polyglot::config::AsmlintConfig::load_from_ancestors(path).no_libm;
        if !enabled {
            return;
        }

        const LIBM_CALLS: &[&str] = &[
            ".sin()", ".cos()", ".tan()", ".exp()", ".exp2()", ".ln()", ".log2()", ".log10()",
            ".powf(", ".tanh()", ".atan2(",
        ];

        let mut in_cfg_test = false;
        let mut pending_oracle_fn = false;
        let mut oracle_fn_depth: Option<usize> = None;
        let mut brace_depth: usize = 0;

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("#[cfg(test)]") {
                in_cfg_test = true;
                continue;
            }
            let has_inline_oracle = line.contains("@asmlint:allow_libm_oracle");
            if trimmed.starts_with("//") {
                if has_inline_oracle {
                    pending_oracle_fn = true;
                }
                continue;
            }
            for ch in line.chars() {
                if ch == '{' {
                    brace_depth += 1;
                    if pending_oracle_fn && oracle_fn_depth.is_none() {
                        oracle_fn_depth = Some(brace_depth);
                        pending_oracle_fn = false;
                    }
                } else if ch == '}' {
                    if let Some(od) = oracle_fn_depth
                        && brace_depth <= od
                    {
                        oracle_fn_depth = None;
                    }
                    brace_depth = brace_depth.saturating_sub(1);
                }
            }
            if pending_oracle_fn && !trimmed.contains("fn ") && !trimmed.starts_with("#[") {
                pending_oracle_fn = false;
            }
            if in_cfg_test || oracle_fn_depth.is_some() || has_inline_oracle {
                continue;
            }
            for pat in LIBM_CALLS {
                if let Some(col) = line.find(pat) {
                    diags.push(UnifiedDiagnostic::new(
                        "rust",
                        "RUST_NO_LIBM_IN_PROD",
                        path,
                        (idx + 1) as u32,
                        (col + 1) as u32,
                        format!("Llamada implícita a libm `{pat}` en código de producción con `no_libm` activo."),
                        DiagnosticSeverity::Warning,
                    ));
                    break;
                }
            }
        }
    }

    /// SUG-029 & SUG-073: Auditor FFI Win32/COM (transmute sin `.is_null()` y handles sin liberación; excluye COM_LEAK en tests).
    fn audit_win32_com_ffi_lifecycle(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        let lines = Self::sanitize_rust_lines(content);
        let clean_joined = lines.join("\n");
        let has_free_library = clean_joined.contains("FreeLibrary");
        let has_co_uninit = clean_joined.contains("CoUninitialize");
        let mut in_test_scope = false;
        let mut pending_test = false;
        let mut test_depth: Option<usize> = None;
        let mut depth: usize = 0;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.contains("#[cfg(test)]") {
                in_test_scope = true;
            } else if trimmed.contains("#[test]") {
                pending_test = true;
            }
            for ch in line.chars() {
                if ch == '{' {
                    depth += 1;
                    if pending_test && test_depth.is_none() {
                        test_depth = Some(depth);
                        pending_test = false;
                    }
                } else if ch == '}' {
                    if test_depth == Some(depth) {
                        test_depth = None;
                    }
                    depth = depth.saturating_sub(1);
                }
            }
            if trimmed.starts_with("//") {
                continue;
            }
            if (line.contains("LoadLibraryA(") || line.contains("LoadLibraryW(")) && !has_free_library {
                diags.push(UnifiedDiagnostic::new(
                    "rust",
                    "RUST_FFI_WIN32_HANDLE_LEAK",
                    path,
                    (idx + 1) as u32,
                    1,
                    "LoadLibraryA/W sin FreeLibrary correspondiente en el módulo (posible fuga de handle).",
                    DiagnosticSeverity::Warning,
                ));
            }
            if !in_test_scope
                && test_depth.is_none()
                && (line.contains("CoInitializeEx(") || line.contains("CoInitialize("))
                && !has_co_uninit
            {
                diags.push(UnifiedDiagnostic::new(
                    "rust",
                    "RUST_FFI_WIN32_COM_LEAK",
                    path,
                    (idx + 1) as u32,
                    1,
                    "CoInitialize/CoInitializeEx sin CoUninitialize correspondiente en el módulo.",
                    DiagnosticSeverity::Warning,
                ));
            }
            if line.contains("GetProcAddress(") {
                let window_end = (idx + 8).min(lines.len());
                let slice = &lines[idx..window_end];
                let line_checks_option = line.contains(")?")
                    || line.contains("?;")
                    || line.contains(".ok_or(")
                    || line.contains(".ok_or_else(")
                    || line.contains(".unwrap()")
                    || line.contains(".expect(")
                    || line.contains("if let Some(")
                    || line.contains("if let (Some(")
                    || line.contains(".and_then(")
                    || line.contains(".map(|");
                let has_null_check = line_checks_option
                    || slice.iter().any(|l| {
                        l.contains(".is_null()")
                            || l.contains("== std::ptr::null")
                            || l.contains("NonNull::new")
                            || l.contains("if let Some(")
                            || l.contains("if let (Some(")
                            || l.contains(".ok_or(")
                            || l.contains(".ok_or_else(")
                            || (l.contains(".map(|") && l.contains("transmute"))
                            || l.contains(".map(|")
                    });
                if !has_null_check {
                    for (offset, wline) in slice.iter().enumerate() {
                        if wline.contains("transmute") {
                            let target_line = (idx + offset + 1) as u32;
                            let already_reported = diags.iter().any(|d| {
                                d.code == "RUST_FFI_WIN32_TRANSMUTE_UNCHECKED"
                                    && d.line == target_line
                            });
                            if !already_reported {
                                diags.push(UnifiedDiagnostic::new(
                                    "rust",
                                    "RUST_FFI_WIN32_TRANSMUTE_UNCHECKED",
                                    path,
                                    target_line,
                                    1,
                                    "`transmute` sobre puntero de `GetProcAddress` sin comprobar `.is_null()` antes.",
                                    DiagnosticSeverity::Error,
                                ));
                            }
                            break;
                        }
                    }
                }
            }
        }

        // SUG-035: Detectar fugas parciales de referencias COM en retornos tempranos sin wrapper RAII Drop
        let has_raii_com = content.contains("impl Drop")
            || content.contains("ComGuard")
            || content.contains("ComPtr")
            || content.contains("ReleaseGuard")
            || content.contains("release_all");
        if !has_raii_com {
            const COM_ACQUIRES: &[&str] = &[
                "CoCreateInstance(",
                "GetDefaultAudioEndpoint(",
                ".Activate(",
                ".GetService(",
                ".QueryInterface(",
            ];
            let mut fn_start: Option<usize> = None;
            let mut fn_depth: usize = 0;
            let mut brace_depth: usize = 0;
            let mut acquire_lines: Vec<usize> = Vec::new();
            let mut has_early_return = false;

            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                if fn_start.is_none() && (trimmed.contains("fn ") && trimmed.contains('(')) {
                    fn_start = Some(idx);
                    fn_depth = brace_depth;
                    acquire_lines.clear();
                    has_early_return = false;
                }
                if fn_start.is_some() {
                    if COM_ACQUIRES.iter().any(|pat| line.contains(pat)) {
                        acquire_lines.push(idx + 1);
                    } else if !acquire_lines.is_empty()
                        && (trimmed.contains("return Err(")
                            || trimmed.contains("return None")
                            || trimmed.contains("return false")
                            || trimmed.contains("return 0")
                            || trimmed.contains("?;"))
                    {
                        has_early_return = true;
                    }
                }
                for ch in line.chars() {
                    match ch {
                        '{' => brace_depth += 1,
                        '}' => {
                            brace_depth = brace_depth.saturating_sub(1);
                            if let Some(start_idx) = fn_start
                                && brace_depth <= fn_depth
                            {
                                if acquire_lines.len() >= 2 && has_early_return {
                                    diags.push(
                                        UnifiedDiagnostic::new(
                                            "rust",
                                            "RUST_COM_ARRAY_PARTIAL_RELEASE_LEAK",
                                            path,
                                            (start_idx + 1) as u32,
                                            1,
                                            format!(
                                                "Función adquiere {} interfaces COM con retornos tempranos sin wrapper RAII `Drop`: riesgo de fuga parcial de referencias en rutas de error.",
                                                acquire_lines.len()
                                            ),
                                            DiagnosticSeverity::Warning,
                                        )
                                        .with_suggestion("Envuelva cada puntero COM en un struct RAII con `impl Drop` que invoque `Release()`, o use un guard de limpieza garantizada."),
                                    );
                                }
                                fn_start = None;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// SUG-034 & SUG-036: Detecta casts de bytes a punteros alineados sin guardia de alineación (UB)
    /// y multiplicaciones sin `checked_mul` en longitudes de `slice::from_raw_parts(_mut)`.
    fn audit_unsafe_slice_and_ptr_ub(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        let orig_lines: Vec<&str> = content.lines().collect();
        let clean_lines = Self::sanitize_rust_lines(content);

        for (idx, line) in clean_lines.iter().enumerate() {
            let line_num = (idx + 1) as u32;
            Self::check_unaligned_byte_ptr_cast(path, &clean_lines, &orig_lines, idx, line, line_num, diags);
            Self::check_unchecked_slice_len_mul(path, &clean_lines, &orig_lines, idx, line, line_num, diags);
        }
    }

    fn check_unaligned_byte_ptr_cast(
        path: &Path,
        clean_lines: &[String],
        orig_lines: &[&str],
        idx: usize,
        line: &str,
        line_num: u32,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        const ALIGNED_PTR_CASTS: &[&str] = &[
            "as *const f32", "as *mut f32", "as *const f64", "as *mut f64",
            "as *const u16", "as *mut u16", "as *const i16", "as *mut i16",
            "as *const u32", "as *mut u32", "as *const i32", "as *mut i32",
            "as *const u64", "as *mut u64", "as *const i64", "as *mut i64",
            "as *const u128", "as *mut u128", "as *const i128", "as *mut i128",
            "as *const usize", "as *mut usize", "as *const isize", "as *mut isize",
        ];
        const ALIGN_GUARDS: &[&str] = &[
            "align_of", "is_aligned", "align_to", "bytemuck", "read_unaligned",
            "% 2", "% 4", "% 8", "& 3", "& 7",
        ];

        let has_byte_ptr_cast = ALIGNED_PTR_CASTS
            .iter()
            .any(|c| is_direct_byte_ptr_cast(line, c));
        if !has_byte_ptr_cast {
            return;
        }

        let win_start = idx.saturating_sub(10);
        let win_end = (idx + 10).min(clean_lines.len());
        let has_guard = clean_lines[win_start..win_end]
            .iter()
            .any(|l| ALIGN_GUARDS.iter().any(|g| l.contains(g)))
            || orig_lines[win_start..win_end.min(orig_lines.len())]
                .iter()
                .any(|l| l.contains("@asmlint:aligned_ptr"));
        if !has_guard {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_UNALIGNED_PTR_CAST_UB",
                    path,
                    line_num,
                    1,
                    "Cast de puntero de bytes (`.as_ptr()`/`.as_mut_ptr()`) a tipo de mayor alineación sin comprobar alineación (Undefined Behavior en Rust).",
                    DiagnosticSeverity::Security,
                )
                .with_suggestion("Verifique `(ptr as usize) % align_of::<T>() == 0` / `ptr.is_aligned()`, o use `ptr::read_unaligned`, `from_le_bytes` o `bytemuck::try_cast_slice`."),
            );
        }
    }

    fn check_unchecked_slice_len_mul(
        path: &Path,
        clean_lines: &[String],
        orig_lines: &[&str],
        idx: usize,
        line: &str,
        line_num: u32,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let call_pos = line
            .find("from_raw_parts_mut(")
            .map(|p| p + "from_raw_parts_mut(".len())
            .or_else(|| line.find("from_raw_parts(").map(|p| p + "from_raw_parts(".len()));
        let Some(arg_start) = call_pos else {
            return;
        };

        let joined = clean_lines[idx..(idx + 3).min(clean_lines.len())].join(" ");
        let Some(after) = joined.get(arg_start..) else {
            return;
        };
        let Some(len_expr) = extract_second_call_arg(after) else {
            return;
        };
        if !has_binary_multiplication(len_expr)
            || len_expr.contains("checked_mul")
            || len_expr.contains("saturating_mul")
        {
            return;
        }

        let prev_start = idx.saturating_sub(8);
        let has_checked = clean_lines[prev_start..=idx]
            .iter()
            .any(|l| {
                l.contains("checked_mul")
                    || l.contains("isize::MAX")
                    || l.contains("assert!(")
                    || l.contains("debug_assert!(")
                    || l.contains("assert_eq!(")
            })
            || orig_lines[prev_start..=idx.min(orig_lines.len().saturating_sub(1))]
                .iter()
                .any(|l| l.contains("@asmlint:checked_slice_bounds"));
        if !has_checked {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_FFI_UNCHECKED_SLICE_LEN_MUL",
                    path,
                    line_num,
                    1,
                    "Longitud de `slice::from_raw_parts(_mut)` calculada con multiplicación `*` sin `checked_mul` ni validación contra `isize::MAX` (riesgo de overflow/UB).",
                    DiagnosticSeverity::Security,
                )
                .with_suggestion("Calcule la longitud previamente con `a.checked_mul(b)` y valide que el tamaño en bytes no supere `isize::MAX as usize`, o anote `// @asmlint:checked_slice_bounds` para buffers internos ya validados."),
            );
        }
    }

    /// SUG-042: Análisis genérico intra-archivo de 1 salto para detectar llamadas desde bucles
    /// a funciones locales que invocan `thread::scope` o `thread::spawn`.
    fn audit_indirect_thread_scope_in_loops(
        path: &Path,
        content: &str,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let is_cold_file = content.lines().take(20).any(|l| l.contains("@asmlint:cold_path"))
            || crate::polyglot::config::AsmlintConfig::load_from_ancestors(path).is_cold_path(path);
        if is_cold_file {
            return;
        }
        let orig_lines: Vec<&str> = content.lines().collect();
        let clean_lines = Self::sanitize_rust_lines(content);
        let spawners = Self::collect_thread_spawning_fns(&clean_lines, &orig_lines);
        if spawners.is_empty() {
            return;
        }

        let mut loop_stack: Vec<usize> = Vec::new();
        let mut depth: usize = 0;
        let mut pending_loop = false;
        let mut in_cfg_test = false;

        for (idx, line) in clean_lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.contains("#[cfg(test)]") {
                in_cfg_test = true;
            }
            if trimmed.starts_with("for ")
                || trimmed.starts_with("while ")
                || trimmed.starts_with("loop ")
                || trimmed.starts_with("loop{")
            {
                pending_loop = true;
            }
            update_loop_depth(line, &mut depth, &mut pending_loop, &mut loop_stack);
            if in_cfg_test || loop_stack.is_empty() {
                continue;
            }
            if orig_lines.get(idx).is_some_and(|l| l.contains("@asmlint:allow_thread_scope")) {
                continue;
            }
            if let Some(callee) = spawners.iter().find(|name| line_calls_ident(trimmed, name)) {
                diags.push(
                    UnifiedDiagnostic::new(
                        "rust",
                        "RUST_HOT_LOOP_INDIRECT_THREAD_SCOPE",
                        path,
                        (idx + 1) as u32,
                        1,
                        format!(
                            "Llamada dentro de bucle a `{callee}(...)`, que crea hilos (`thread::scope`/`thread::spawn`): overhead de kernel por iteración (1 salto)."
                        ),
                        DiagnosticSeverity::Performance,
                    )
                    .with_suggestion("Reutilice un thread-pool persistente fuera del bucle o anote `// @asmlint:allow_thread_scope` si es intencional."),
                );
            }
        }
    }

    fn collect_thread_spawning_fns(clean_lines: &[String], orig_lines: &[&str]) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        let mut cur_fn: Option<(String, usize, bool, bool)> = None;
        let mut depth: usize = 0;
        let mut in_cfg_test = false;

        for (idx, line) in clean_lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.contains("#[cfg(test)]") {
                in_cfg_test = true;
            }
            if !in_cfg_test && cur_fn.is_none()
                && let Some(name) = extract_rust_fn_name(trimmed)
            {
                let prev_start = idx.saturating_sub(3);
                let allowed = orig_lines[prev_start..=idx.min(orig_lines.len().saturating_sub(1))]
                    .iter()
                    .any(|l| l.contains("@asmlint:allow_thread_scope"));
                cur_fn = Some((name, depth, false, allowed));
            }
            if let Some((_, _, ref mut spawns, ref mut allowed)) = cur_fn {
                if orig_lines.get(idx).is_some_and(|l| l.contains("@asmlint:allow_thread_scope")) {
                    *allowed = true;
                }
                if Self::contains_thread_spawn_in_loop(trimmed) {
                    *spawns = true;
                }
            }
            for ch in line.chars() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth = depth.saturating_sub(1);
                    if let Some((name, fn_depth, spawns, allowed)) = &cur_fn
                        && depth <= *fn_depth
                    {
                        if *spawns && !*allowed && !result.iter().any(|n| n == name) {
                            result.push(name.clone());
                        }
                        cur_fn = None;
                    }
                }
            }
        }
        result
    }
}

fn update_loop_depth(
    line: &str,
    depth: &mut usize,
    pending_loop: &mut bool,
    loop_stack: &mut Vec<usize>,
) {
    for ch in line.chars() {
        if ch == '{' {
            *depth += 1;
            if *pending_loop {
                loop_stack.push(*depth);
                *pending_loop = false;
            }
        } else if ch == '}' {
            if let Some(&ld) = loop_stack.last()
                && *depth <= ld
            {
                loop_stack.pop();
            }
            *depth = depth.saturating_sub(1);
        }
    }
}

fn extract_rust_fn_name(trimmed: &str) -> Option<String> {
    let pos = trimmed.find("fn ")?;
    if pos > 0 {
        let prev = trimmed.as_bytes()[pos - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return None;
        }
    }
    let after = &trimmed[pos + 3..];
    let name: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.len() < 2 {
        return None;
    }
    let rest = after[name.len()..].trim_start();
    if rest.starts_with('(') || rest.starts_with('<') {
        Some(name)
    } else {
        None
    }
}

fn line_calls_ident(line: &str, ident: &str) -> bool {
    let bytes = line.as_bytes();
    let ilen = ident.len();
    let mut pos = 0usize;
    while let Some(rel) = line[pos..].find(ident) {
        let abs = pos + rel;
        let left_ok = abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        let right = abs + ilen;
        let rest = line.get(right..).unwrap_or("").trim_start();
        if left_ok && (rest.starts_with('(') || rest.starts_with("::<")) {
            // Excluir la propia definición `fn ident(`
            let before = line[..abs].trim_end();
            if !before.ends_with("fn") {
                return true;
            }
        }
        pos = abs + ilen;
    }
    false
}

fn extract_second_call_arg(after_open_paren: &str) -> Option<&str> {
    let mut depth = 0usize;
    let mut comma_pos: Option<usize> = None;
    for (i, ch) in after_open_paren.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    if let Some(c) = comma_pos {
                        return Some(after_open_paren[c + 1..i].trim());
                    }
                    return None;
                }
                depth -= 1;
            }
            ',' if depth == 0 && comma_pos.is_none() => {
                comma_pos = Some(i);
            }
            _ => {}
        }
    }
    None
}

/// SUG-053: Verifica que `.as_ptr()`/`.as_mut_ptr()` sea el receptor directo del cast `as *const T`/`as *mut T`
/// y no otro argumento independiente en la misma línea.
fn is_direct_byte_ptr_cast(line: &str, cast_pat: &str) -> bool {
    let bytes = line.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = line[search..].find(cast_pat) {
        let abs = search + rel;
        let mut end = abs;
        while end > 0 && bytes[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        let mut start = end;
        let mut paren_depth = 0usize;
        while start > 0 {
            let b = bytes[start - 1];
            match b {
                b')' | b']' => {
                    paren_depth += 1;
                    start -= 1;
                }
                b'(' | b'[' => {
                    if paren_depth == 0 {
                        break;
                    }
                    paren_depth -= 1;
                    start -= 1;
                }
                b',' | b';' | b'=' | b'{' if paren_depth == 0 => break,
                _ => start -= 1,
            }
        }
        let expr = line[start..end].trim();
        if (expr.contains(".as_ptr()") || expr.contains(".as_mut_ptr()")) && !expr.starts_with('&') {
            return true;
        }
        search = abs + cast_pat.len();
    }
    false
}

/// SUG-059: Determina si una línea vincula un `MutexGuard` en una variable (no temporal de 1 línea).
fn is_mutex_guard_bound(trimmed: &str) -> bool {
    if !trimmed.contains('=') {
        return false;
    }
    let Some(pos) = trimmed.find(".lock()") else {
        return false;
    };
    let mut rest = trimmed[pos + ".lock()".len()..].trim_start();
    // Consumir wrappers de Result/Option sobre el guard (`.unwrap()`, `.expect(...)`, `.ok()`, `?`)
    loop {
        if let Some(r) = rest.strip_prefix(".unwrap()") {
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix(".ok()") {
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix('?') {
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix(".expect(") {
            let Some(end) = r.find(')') else { break };
            rest = r[end + 1..].trim_start();
        } else {
            break;
        }
    }
    // Si continúa con `.metodo(...)` o `[idx]`, el MutexGuard es temporal y se libera al `;`
    !(rest.starts_with('.') || rest.starts_with('['))
}

/// SUG-073: Distingue multiplicación binaria (`a * b`) de desreferencia unaria (`*ptr`) o puntero (`*const`/`*mut`).
fn has_binary_multiplication(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'*' {
            continue;
        }
        let after = expr[i + 1..].trim_start();
        if after.starts_with("const ") || after.starts_with("mut ") {
            continue;
        }
        let mut p = i;
        while p > 0 && bytes[p - 1].is_ascii_whitespace() {
            p -= 1;
        }
        if p == 0 {
            continue;
        }
        let prev = bytes[p - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b')' || prev == b']' {
            return true;
        }
    }
    false
}

/// SUG-074/075: Identifica líneas que abren un callback de evento UI diferido (no corre por iteración del bucle).
fn is_ui_event_callback_line(trimmed: &str) -> bool {
    trimmed.contains(".on_click(")
        || trimmed.contains(".on_mouse_down(")
        || trimmed.contains(".on_mouse_up(")
        || trimmed.contains(".on_hover(")
        || trimmed.contains(".tooltip(")
}

/// SUG-074: Identifica clones O(1) de tipos ref-counted (Arc, Rc, Weak, SharedString, Entity, ScrollHandle).
fn is_cheap_refcount_clone(trimmed: &str, content: &str) -> bool {
    if trimmed.contains("Arc::clone(")
        || trimmed.contains("Rc::clone(")
        || trimmed.contains("Weak::clone(")
    {
        return true;
    }
    let Some(pos) = trimmed.find(".clone()") else {
        return false;
    };
    let bytes = trimmed.as_bytes();
    let mut start = pos;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    let ident = &trimmed[start..pos];
    if ident.len() < 2 {
        return false;
    }
    const CHEAP_TYPES: &[&str] = &[
        "Arc<",
        "Rc<",
        "Weak<",
        "SharedString",
        "ScrollHandle",
        "Entity<",
        "WeakEntity<",
    ];
    CHEAP_TYPES.iter().any(|ty| {
        content.contains(&format!("{ident}: {ty}"))
            || content.contains(&format!("{ident}: &{ty}"))
            || content.contains(&format!("{ident} = {ty}"))
    })
}

/// Bloque C: Detecta comentarios `// SAFETY:` vacíos o cosméticos sin invariante real.
fn is_trivial_safety_reason(reason: &str) -> bool {
    let cleaned = reason
        .trim()
        .trim_end_matches("*/")
        .trim()
        .to_ascii_lowercase();
    let normalized = cleaned
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && !c.is_ascii_whitespace())
        .trim();
    if normalized.len() <= 3 {
        return true;
    }
    matches!(
        normalized,
        "safe"
            | "it is safe"
            | "this is safe"
            | "trust me"
            | "it works"
            | "fine"
            | "valid"
            | "todo"
            | "fixme"
            | "unsafe"
            | "needed"
            | "required"
            | "placeholder"
            | "known safe"
            | "guaranteed safe"
    )
}

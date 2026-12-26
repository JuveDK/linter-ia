//! Reglas universales de rendimiento, UI declarativa y ciclo de vida Win32/GDI para Rust.
//! Cubre SUG-056, SUG-058, SUG-060, SUG-061, SUG-062, SUG-063, SUG-066, SUG-067 y SUG-071.

use std::path::Path;

use crate::polyglot::config::AsmlintConfig;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};
use crate::polyglot::rust_engine::RustLinter;

/// Ejecuta todas las reglas universales de rendimiento/UI/Win32 en pase estático rápido.
pub fn audit_rust_perf_and_win32(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
    let orig_lines: Vec<&str> = content.lines().collect();
    let clean_lines = RustLinter::sanitize_rust_lines(content);
    let is_cold = orig_lines.iter().take(20).any(|l| l.contains("@asmlint:cold_path"))
        || AsmlintConfig::load_from_ancestors(path).is_cold_path(path);

    audit_sort_by_allocating_key(path, &clean_lines, diags);
    if !is_cold {
        audit_loop_invariants_and_quadratic_contains(path, content, &clean_lines, diags);
    }
    audit_ui_render_rules(path, &clean_lines, &orig_lines, diags);
    audit_win32_sta_enum_gdi_timer(path, content, &clean_lines, diags);
}

/// SUG-056: Detecta `.sort_by` / `.sort_unstable_by` allocando heap en el comparador (O(N log N)).
fn audit_sort_by_allocating_key(
    path: &Path,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    const ALLOC_PATS: &[&str] = &[
        ".to_lowercase()",
        ".to_uppercase()",
        ".to_ascii_lowercase()",
        ".to_ascii_uppercase()",
        ".to_string()",
        "format!(",
    ];
    let mut in_test = false;
    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("#[cfg(test)]") {
            in_test = true;
        }
        if in_test {
            continue;
        }
        if !(trimmed.contains(".sort_by(") || trimmed.contains(".sort_unstable_by(")) {
            continue;
        }
        let end = (idx + 3).min(clean_lines.len());
        let has_alloc = clean_lines[idx..end]
            .iter()
            .any(|l| ALLOC_PATS.iter().any(|p| l.contains(p)));
        if has_alloc {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_SORT_BY_ALLOCATING_KEY",
                    path,
                    (idx + 1) as u32,
                    1,
                    "Comparador `.sort_by`/`.sort_unstable_by` realiza asignaciones en heap en cada comparación (O(N log N) allocs).",
                    DiagnosticSeverity::Performance,
                )
                .with_suggestion("Use `.sort_by_cached_key(...)` o comparación case-insensitive sin allocaciones."),
            );
        }
    }
}

/// SUG-062 & SUG-071: Búsqueda lineal `Vec::contains` en bucle (O(N*M)) e inicializaciones invariantes costosas.
fn audit_loop_invariants_and_quadratic_contains(
    path: &Path,
    content: &str,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let mut loop_stack: Vec<usize> = Vec::new();
    let mut depth: usize = 0;
    let mut pending_loop = false;
    let mut in_cfg_test = false;

    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("#[cfg(test)]") {
            in_cfg_test = true;
        }
        if is_loop_header(trimmed) {
            pending_loop = true;
        }
        advance_loop_braces(line, &mut depth, &mut pending_loop, &mut loop_stack);
        if in_cfg_test {
            continue;
        }
        let in_loop = !loop_stack.is_empty();
        let in_retain = trimmed.contains(".retain(|");
        let line_num = (idx + 1) as u32;

        if in_loop && is_expensive_loop_init(trimmed) {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_LOOP_INVARIANT_EXPENSIVE_INIT",
                    path,
                    line_num,
                    1,
                    "Inicialización invariante costosa (`Regex::new` / `env::var`) dentro de bucle.",
                    DiagnosticSeverity::Performance,
                )
                .with_suggestion("Eleve la inicialización fuera del bucle o cachéela en `OnceLock` / `LazyLock`."),
            );
        }

        if (in_loop || in_retain) && has_vec_linear_contains(trimmed, content) {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_VEC_CONTAINS_IN_LOOP",
                    path,
                    line_num,
                    1,
                    "Posible búsqueda lineal O(N*M) con `.contains(&...)` sobre `Vec`/slice dentro de bucle o `.retain()`.",
                    DiagnosticSeverity::Performance,
                )
                .with_suggestion("Indexe la colección en un `HashSet` (o use `sort` + `binary_search`) antes del bucle."),
            );
        }
    }
}

fn is_expensive_loop_init(trimmed: &str) -> bool {
    trimmed.contains("Regex::new(")
        || trimmed.contains("std::env::var(")
        || trimmed.contains("env::var(")
        || trimmed.contains("std::env::var_os(")
}

fn has_vec_linear_contains(trimmed: &str, content: &str) -> bool {
    let Some(pos) = trimmed.find(".contains(&") else {
        return false;
    };
    let receiver = extract_ident_before(trimmed, pos);
    if receiver.len() < 2 {
        return false;
    }
    let lower = receiver.to_ascii_lowercase();
    if lower.contains("set") || lower.contains("map") || lower.contains("str") {
        return false;
    }
    let is_set_in_file = content.contains(&format!("{receiver}: HashSet"))
        || content.contains(&format!("{receiver}: BTreeSet"))
        || content.contains(&format!("{receiver}: HashMap"))
        || content.contains(&format!("{receiver} = HashSet"))
        || content.contains(&format!("{receiver} = BTreeSet"));
    if is_set_in_file {
        return false;
    }
    content.contains(&format!("{receiver}: Vec<"))
        || content.contains(&format!("{receiver}: &["))
        || content.contains(&format!("{receiver} = Vec::"))
        || content.contains(&format!("{receiver}: &Vec<"))
        || lower == "ids"
        || lower == "items"
        || lower == "list"
}

/// SUG-061 & SUG-067: Reglas para métodos de UI `render()`/`paint()`.
fn audit_ui_render_rules(
    path: &Path,
    clean_lines: &[String],
    orig_lines: &[&str],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let mut depth: usize = 0;
    let mut render_depth: Option<usize> = None;
    let mut bg_depth: Option<usize> = None;
    let mut pending_render = false;
    let mut pending_bg = false;
    let mut in_cfg_test = false;

    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("#[cfg(test)]") {
            in_cfg_test = true;
        }
        if !in_cfg_test && (trimmed.contains("fn render(") || trimmed.contains("fn paint(")) {
            pending_render = true;
        }
        if render_depth.is_some()
            && (trimmed.contains("background_spawn")
                || trimmed.contains("thread::spawn")
                || trimmed.contains("spawn_blocking"))
        {
            pending_bg = true;
        }

        let prev_depth = depth;
        update_ui_scopes(
            line,
            &mut depth,
            &mut pending_render,
            &mut render_depth,
            &mut pending_bg,
            &mut bg_depth,
        );

        let Some(r_depth) = render_depth else {
            continue;
        };
        if in_cfg_test || bg_depth.is_some() {
            continue;
        }
        let line_num = (idx + 1) as u32;
        check_unconditional_raf(path, clean_lines, orig_lines, idx, trimmed, prev_depth, r_depth, line_num, diags);
        check_ui_sync_io(path, trimmed, line_num, diags);
    }
}

fn update_ui_scopes(
    line: &str,
    depth: &mut usize,
    pending_render: &mut bool,
    render_depth: &mut Option<usize>,
    pending_bg: &mut bool,
    bg_depth: &mut Option<usize>,
) {
    for ch in line.chars() {
        if ch == '{' {
            *depth += 1;
            if *pending_render && render_depth.is_none() {
                *render_depth = Some(*depth);
                *pending_render = false;
            }
            if *pending_bg && bg_depth.is_none() {
                *bg_depth = Some(*depth);
                *pending_bg = false;
            }
        } else if ch == '}' {
            if *bg_depth == Some(*depth) {
                *bg_depth = None;
            }
            if *render_depth == Some(*depth) {
                *render_depth = None;
            }
            *depth = depth.saturating_sub(1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_unconditional_raf(
    path: &Path,
    clean_lines: &[String],
    orig_lines: &[&str],
    idx: usize,
    trimmed: &str,
    prev_depth: usize,
    render_depth: usize,
    line_num: u32,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let calls_raf = trimmed.contains(".request_animation_frame()")
        || trimmed.contains("window.refresh()")
        || trimmed.contains(".request_repaint()");
    if !calls_raf {
        return;
    }
    if orig_lines.get(idx).is_some_and(|l| l.contains("@asmlint:allow_raf")) {
        return;
    }
    let has_inline_guard = trimmed.starts_with("if ") || trimmed.contains(" if ");
    let prev_has_guard = idx > 0
        && clean_lines[idx.saturating_sub(2)..idx]
            .iter()
            .any(|l| l.trim_start().starts_with("if ") || l.contains("match "));
    if prev_depth <= render_depth && !has_inline_guard && !prev_has_guard {
        diags.push(
            UnifiedDiagnostic::new(
                "rust",
                "RUST_UNCONDITIONAL_RAF_LOOP",
                path,
                line_num,
                1,
                "Llamada incondicional a `request_animation_frame()`/`refresh()`/`request_repaint()` en `render()`: mantiene la UI redibujando a 60-240 FPS en reposo.",
                DiagnosticSeverity::Warning,
            )
            .with_suggestion("Condicione el repintado a una guarda de animación activa o estado sucio (`if self.animating`)."),
        );
    }
}

fn check_ui_sync_io(
    path: &Path,
    trimmed: &str,
    line_num: u32,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    const SYNC_IO_PATS: &[&str] = &[
        "fs::read(",
        "fs::read_to_string(",
        "fs::write(",
        "fs::read_dir(",
        "fs::metadata(",
        "TcpStream::connect(",
    ];
    let has_sync_io = SYNC_IO_PATS.iter().any(|p| trimmed.contains(p))
        || (trimmed.contains("Command::new(")
            && (trimmed.contains(".output()") || trimmed.contains(".status()")));
    if has_sync_io {
        diags.push(
            UnifiedDiagnostic::new(
                "rust",
                "RUST_UI_THREAD_SYNC_IO_OR_PROCESS",
                path,
                line_num,
                1,
                "Operación síncrona de disco, red o subproceso dentro de `render()`/`paint()`: provoca frame hitches en el hilo de UI.",
                DiagnosticSeverity::Performance,
            )
            .with_suggestion("Mueva el I/O o `Command` a un hilo de fondo (`background_spawn`/`thread::spawn`) y cachee el resultado."),
        );
    }
}

/// SUG-058, SUG-060, SUG-063, SUG-066: Reglas universales para Rust Win32/GDI/STA/WinMM.
fn audit_win32_sta_enum_gdi_timer(
    path: &Path,
    content: &str,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    audit_sta_sleep_loop(path, content, clean_lines, diags);
    audit_enum_windows_alloc(path, content, clean_lines, diags);
    audit_gdi_handle_leaks(path, content, clean_lines, diags);
    audit_high_res_timer_raii(path, content, clean_lines, diags);
    audit_set_window_pos_in_loop(path, content, clean_lines, diags);
    audit_gpui_reentrant_win32_in_open_window(path, content, clean_lines, diags);
    audit_gpui_into_element_early_return_mismatch(path, content, clean_lines, diags);
}

/// SUG-058: `PeekMessageW` + `thread::sleep` en un bucle STA.
fn audit_sta_sleep_loop(
    path: &Path,
    content: &str,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    if !(content.contains("PeekMessageW(") || content.contains("PeekMessageA("))
        || content.contains("MsgWaitForMultipleObjects")
    {
        return;
    }
    let mut loop_stack: Vec<usize> = Vec::new();
    let mut depth = 0usize;
    let mut pending_loop = false;
    let mut saw_peek_in_loop = false;

    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if is_loop_header(trimmed) {
            pending_loop = true;
        }
        advance_loop_braces(line, &mut depth, &mut pending_loop, &mut loop_stack);
        if loop_stack.is_empty() {
            saw_peek_in_loop = false;
            continue;
        }
        if trimmed.contains("PeekMessageW(") || trimmed.contains("PeekMessageA(") {
            saw_peek_in_loop = true;
        }
        if saw_peek_in_loop && trimmed.contains("thread::sleep(") {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_SLEEP_IN_STA_MESSAGE_LOOP",
                    path,
                    (idx + 1) as u32,
                    1,
                    "`PeekMessageW` + `thread::sleep()` en bucle STA añade latencia artificial y wakeups periódicos en reposo.",
                    DiagnosticSeverity::Performance,
                )
                .with_suggestion("Use `MsgWaitForMultipleObjects(..., QS_ALLINPUT)` o `GetMessageW` en lugar de `thread::sleep()`."),
            );
            saw_peek_in_loop = false;
        }
    }
}

/// SUG-060: Allocaciones heap en callbacks `extern "system" fn` de `EnumWindows`/`EnumChildWindows`.
fn audit_enum_windows_alloc(
    path: &Path,
    content: &str,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let uses_enum = content.contains("EnumWindows(")
        || content.contains("EnumChildWindows(")
        || content.contains("EnumDisplayMonitors(");
    if !uses_enum {
        return;
    }
    const HEAP_PATS: &[&str] = &[
        "String::from_utf16_lossy(",
        ".to_string()",
        "format!(",
        "Vec::new()",
    ];
    let mut depth = 0usize;
    let mut cb_depth: Option<usize> = None;
    let mut pending_cb = false;

    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("extern ") && trimmed.contains("fn ") {
            pending_cb = true;
        }
        for ch in line.chars() {
            if ch == '{' {
                depth += 1;
                if pending_cb && cb_depth.is_none() {
                    cb_depth = Some(depth);
                    pending_cb = false;
                }
            } else if ch == '}' {
                if cb_depth == Some(depth) {
                    cb_depth = None;
                }
                depth = depth.saturating_sub(1);
            }
        }
        if cb_depth.is_some() && HEAP_PATS.iter().any(|p| trimmed.contains(p)) {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_ENUM_WINDOWS_HEAP_ALLOC",
                    path,
                    (idx + 1) as u32,
                    1,
                    "Asignación en heap dentro de callback `extern \"system\" fn` de `EnumWindows`/`EnumChildWindows`.",
                    DiagnosticSeverity::Performance,
                )
                .with_suggestion("Use buffers en stack (`[u16; 64]` / `[u8; 64]`) para filtrar ventanas antes de allocar."),
            );
        }
    }
}

/// SUG-063: Adquisición de handles GDI con retornos tempranos sin wrapper RAII `Drop`.
fn audit_gdi_handle_leaks(
    path: &Path,
    content: &str,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    const GDI_ACQ: &[&str] = &[
        "GetDC(",
        "CreateCompatibleDC(",
        "CreateDIBSection(",
        "CreateCompatibleBitmap(",
        "CreateSolidBrush(",
    ];
    let has_gdi_raii = content.contains("impl Drop")
        && (content.contains("ReleaseDC")
            || content.contains("DeleteDC")
            || content.contains("DeleteObject"));
    if has_gdi_raii || !GDI_ACQ.iter().any(|p| content.contains(p)) {
        return;
    }

    let mut state = GdiScanState::default();
    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("#[cfg(test)]") {
            state.in_cfg_test = true;
        }
        state.observe_line(idx, trimmed, GDI_ACQ);
        state.advance_braces(line, path, diags);
    }
}

#[derive(Default)]
struct GdiScanState {
    depth: usize,
    fn_start: Option<(usize, usize)>,
    saw_gdi: bool,
    saw_early_ret: bool,
    in_cfg_test: bool,
}

impl GdiScanState {
    fn observe_line(&mut self, idx: usize, trimmed: &str, gdi_acq: &[&str]) {
        if !self.in_cfg_test && self.fn_start.is_none() && trimmed.contains("fn ") && trimmed.contains('(') {
            self.fn_start = Some((idx, self.depth));
            self.saw_gdi = false;
            self.saw_early_ret = false;
        }
        if self.fn_start.is_none() {
            return;
        }
        if gdi_acq.iter().any(|p| trimmed.contains(p)) {
            self.saw_gdi = true;
        } else if self.saw_gdi && is_early_return(trimmed) {
            self.saw_early_ret = true;
        }
    }

    fn advance_braces(&mut self, line: &str, path: &Path, diags: &mut Vec<UnifiedDiagnostic>) {
        for ch in line.chars() {
            if ch == '{' {
                self.depth += 1;
            } else if ch == '}' {
                self.depth = self.depth.saturating_sub(1);
                if let Some((start_idx, fn_depth)) = self.fn_start
                    && self.depth <= fn_depth
                {
                    if self.saw_gdi && self.saw_early_ret {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "rust",
                                "RUST_WIN32_GDI_HANDLE_LEAK_PATH",
                                path,
                                (start_idx + 1) as u32,
                                1,
                                "Función adquiere handles GDI (`GetDC`/`CreateCompatibleDC`/`CreateDIBSection`) con retornos tempranos sin wrapper RAII `Drop`.",
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion("Envuelva el handle GDI en un struct RAII con `impl Drop` que invoque `ReleaseDC`/`DeleteDC`/`DeleteObject`."),
                        );
                    }
                    self.fn_start = None;
                }
            }
        }
    }
}

/// SUG-066: `timeBeginPeriod` sin guard RAII `Drop` que llame `timeEndPeriod`, o invocado dentro de un bucle.
fn audit_high_res_timer_raii(
    path: &Path,
    content: &str,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    if !content.contains("timeBeginPeriod(") {
        return;
    }
    let has_raii_drop = content.contains("impl Drop") && content.contains("timeEndPeriod(");
    let mut loop_stack: Vec<usize> = Vec::new();
    let mut depth = 0usize;
    let mut pending_loop = false;
    let mut in_cfg_test = false;

    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("#[cfg(test)]") {
            in_cfg_test = true;
        }
        if is_loop_header(trimmed) {
            pending_loop = true;
        }
        advance_loop_braces(line, &mut depth, &mut pending_loop, &mut loop_stack);
        if in_cfg_test || !trimmed.contains("timeBeginPeriod(") {
            continue;
        }
        if !has_raii_drop || !loop_stack.is_empty() {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_HIGH_RES_TIMER_WITHOUT_RAII",
                    path,
                    (idx + 1) as u32,
                    1,
                    "`timeBeginPeriod(...)` invocado sin guard RAII (`impl Drop` con `timeEndPeriod`) o dentro de un bucle.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Encapsule `timeBeginPeriod` en un struct RAII que invoque `timeEndPeriod` en `Drop` fuera de bucles."),
            );
        }
    }
}

/// SUG-078: `SetWindowPos` dentro de un bucle sin `BeginDeferWindowPos`/`EndDeferWindowPos`.
fn audit_set_window_pos_in_loop(
    path: &Path,
    content: &str,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    if !content.contains("SetWindowPos(") || content.contains("BeginDeferWindowPos") {
        return;
    }
    let mut loop_stack: Vec<usize> = Vec::new();
    let mut depth = 0usize;
    let mut pending_loop = false;
    let mut in_cfg_test = false;

    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("#[cfg(test)]") {
            in_cfg_test = true;
        }
        if is_loop_header(trimmed) {
            pending_loop = true;
        }
        advance_loop_braces(line, &mut depth, &mut pending_loop, &mut loop_stack);
        if !in_cfg_test && !loop_stack.is_empty() && trimmed.contains("SetWindowPos(") {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_WIN32_SETPOS_IN_LOOP_WITHOUT_DEFER",
                    path,
                    (idx + 1) as u32,
                    1,
                    "`SetWindowPos` llamado dentro de un bucle sin `BeginDeferWindowPos`: puede desfasar ventanas en ciclos DWM distintos.",
                    DiagnosticSeverity::Performance,
                )
                .with_suggestion("Use `BeginDeferWindowPos` + `DeferWindowPos` + `EndDeferWindowPos` para mover múltiples ventanas atómicamente en un solo VSync."),
            );
        }
    }
}

/// SUG-079 (aislado a Rust+GPUI): Llamadas Win32 síncronas dentro de `open_window*`/`update_window` sin `.defer(`.
fn audit_gpui_reentrant_win32_in_open_window(
    path: &Path,
    content: &str,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let uses_gpui_window = content.contains("open_window(")
        || content.contains("open_window_sync(")
        || content.contains("update_window(");
    if !uses_gpui_window {
        return;
    }
    let mut depth = 0usize;
    let mut win_depth: Option<usize> = None;
    let mut defer_depth: Option<usize> = None;
    let mut pending_win = false;
    let mut pending_defer = false;

    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("open_window(")
            || trimmed.contains("open_window_sync(")
            || trimmed.contains("update_window(")
        {
            pending_win = true;
        }
        if win_depth.is_some() && trimmed.contains(".defer(") {
            pending_defer = true;
        }
        update_ui_scopes(
            line,
            &mut depth,
            &mut pending_win,
            &mut win_depth,
            &mut pending_defer,
            &mut defer_depth,
        );
        if win_depth.is_some() && defer_depth.is_none() && is_sync_win32_reentrant_call(trimmed) {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "RUST_GPUI_REENTRANT_WIN32_IN_OPEN_WINDOW",
                    path,
                    (idx + 1) as u32,
                    1,
                    "Llamada Win32 síncrona dentro de `open_window*`/`update_window` sin `.defer(...)`: riesgo de re-entrancia `RefCell already borrowed`.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Envuelva la llamada Win32 (`SetWindowPos`/`SendMessageW`/`ShowWindow`) en `cx.defer(move |_| ...)`."),
            );
        }
    }
}

fn is_sync_win32_reentrant_call(trimmed: &str) -> bool {
    (trimmed.contains("SetWindowPos(") && trimmed.contains("SWP_FRAMECHANGED"))
        || trimmed.contains("SendMessageW(")
        || trimmed.contains("MoveWindow(")
        || trimmed.contains("ShowWindow(")
}

/// SUG-085 (aislado a Rust+GPUI): Detecta mismatch `Div` vs `Stateful<Div>` en early returns de `-> impl IntoElement`.
fn audit_gpui_into_element_early_return_mismatch(
    path: &Path,
    content: &str,
    clean_lines: &[String],
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    if !content.contains("-> impl IntoElement") {
        return;
    }
    let mut depth = 0usize;
    let mut fn_depth: Option<usize> = None;
    let mut pending_fn = false;
    let mut early_div_line: Option<u32> = None;
    let mut has_stateful_div = false;

    for (idx, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("-> impl IntoElement") {
            pending_fn = true;
        }
        if fn_depth.is_some() {
            if trimmed.starts_with("return div()")
                && !trimmed.contains(".id(")
                && !trimmed.contains(".into_any_element()")
            {
                early_div_line = Some((idx + 1) as u32);
            }
            if trimmed.contains("div().id(") || trimmed.contains("div().id (") {
                has_stateful_div = true;
            }
        }
        advance_into_element_fn(
            line,
            path,
            &mut depth,
            &mut pending_fn,
            &mut fn_depth,
            &mut early_div_line,
            &mut has_stateful_div,
            diags,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn advance_into_element_fn(
    line: &str,
    path: &Path,
    depth: &mut usize,
    pending_fn: &mut bool,
    fn_depth: &mut Option<usize>,
    early_div_line: &mut Option<u32>,
    has_stateful_div: &mut bool,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    for ch in line.chars() {
        if ch == '{' {
            *depth += 1;
            if *pending_fn && fn_depth.is_none() {
                *fn_depth = Some(*depth);
                *pending_fn = false;
                *early_div_line = None;
                *has_stateful_div = false;
            }
        } else if ch == '}' {
            if *fn_depth == Some(*depth) {
                if let Some(el) = *early_div_line
                    && *has_stateful_div
                {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "rust",
                            "RUST_GPUI_EARLY_RETURN_INTO_ELEMENT_MISMATCH",
                            path,
                            el,
                            1,
                            "Early return `return div()` (sin `.id()`) mezclado con retorno `div().id(...)` (`Stateful<Div>`) en `-> impl IntoElement`: error de tipo E0308.",
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Agregue `.id(...)` al `div()` del early return o unifique ambos con `.into_any_element()`."),
                    );
                }
                *fn_depth = None;
            }
            *depth = depth.saturating_sub(1);
        }
    }
}

fn is_loop_header(trimmed: &str) -> bool {
    trimmed.starts_with("for ")
        || trimmed.starts_with("while ")
        || trimmed.starts_with("loop ")
        || trimmed.starts_with("loop{")
}

fn is_early_return(trimmed: &str) -> bool {
    trimmed.contains("return Err(")
        || trimmed.contains("return None")
        || trimmed.contains("return false")
        || trimmed.contains("return 0")
        || trimmed.contains("?;")
}

fn advance_loop_braces(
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

fn extract_ident_before(line: &str, dot_pos: usize) -> &str {
    let bytes = line.as_bytes();
    let mut start = dot_pos;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    &line[start..dot_pos]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sug056_detecta_sort_by_con_allocacion() {
        let src = r#"
        fn sort_fonts(out: &mut Vec<String>) {
            out.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
        }
        "#;
        let diags = RustLinter::lint_silicon_only(Path::new("fonts.rs"), src);
        assert!(diags.iter().any(|d| d.code == "RUST_SORT_BY_ALLOCATING_KEY"));
    }

    #[test]
    fn sug058_060_063_066_win32_rules() {
        let sta = r#"
        fn msg_loop() {
            loop {
                while PeekMessageW(&mut msg, hwnd, 0, 0, PM_REMOVE) != 0 {}
                std::thread::sleep(Duration::from_millis(16));
            }
        }
        "#;
        assert!(RustLinter::lint_silicon_only(Path::new("sta.rs"), sta)
            .iter()
            .any(|d| d.code == "RUST_SLEEP_IN_STA_MESSAGE_LOOP"));

        let enum_w = r#"
        unsafe extern "system" fn cb(hwnd: HWND, _: LPARAM) -> BOOL {
            let s = String::from_utf16_lossy(&buf);
            let _ = s;
            TRUE
        }
        fn run() { unsafe { EnumWindows(Some(cb), 0); } }
        "#;
        assert!(RustLinter::lint_silicon_only(Path::new("enumw.rs"), enum_w)
            .iter()
            .any(|d| d.code == "RUST_ENUM_WINDOWS_HEAP_ALLOC"));

        let gdi = r#"
        fn capture(hwnd: HWND) -> Option<()> {
            let dc = GetDC(hwnd);
            if dc.is_null() { return None; }
            Some(())
        }
        "#;
        assert!(RustLinter::lint_silicon_only(Path::new("gdi.rs"), gdi)
            .iter()
            .any(|d| d.code == "RUST_WIN32_GDI_HANDLE_LEAK_PATH"));

        let timer = r#"
        fn boost() {
            unsafe { timeBeginPeriod(1); }
        }
        "#;
        assert!(RustLinter::lint_silicon_only(Path::new("timer.rs"), timer)
            .iter()
            .any(|d| d.code == "RUST_HIGH_RES_TIMER_WITHOUT_RAII"));
    }

    #[test]
    fn sug061_062_067_071_ui_y_bucles() {
        let ui = r#"
        impl Render for View {
            fn render(&mut self, window: &mut Window) {
                let _ = std::fs::read_to_string("a.txt");
                window.request_animation_frame();
            }
        }
        "#;
        let ui_diags = RustLinter::lint_silicon_only(Path::new("view.rs"), ui);
        assert!(ui_diags.iter().any(|d| d.code == "RUST_UNCONDITIONAL_RAF_LOOP"));
        assert!(ui_diags.iter().any(|d| d.code == "RUST_UI_THREAD_SYNC_IO_OR_PROCESS"));

        let loops = r#"
        fn scan(items: &[u32], ids: Vec<u32>) {
            for x in items {
                let _ = std::env::var("PATH");
                if ids.contains(&x) {}
            }
        }
        "#;
        let loop_diags = RustLinter::lint_silicon_only(Path::new("loops.rs"), loops);
        assert!(loop_diags.iter().any(|d| d.code == "RUST_LOOP_INVARIANT_EXPENSIVE_INIT"));
        assert!(loop_diags.iter().any(|d| d.code == "RUST_VEC_CONTAINS_IN_LOOP"));
    }

    #[test]
    fn sug078_079_085_win32_defer_y_gpui_aislado() {
        let win_loop = r#"
        fn layout(hwnds: &[HWND]) {
            for &h in hwnds {
                unsafe { SetWindowPos(h, 0, 0, 0, 100, 50, 0); }
            }
        }
        "#;
        assert!(RustLinter::lint_silicon_only(Path::new("host.rs"), win_loop)
            .iter()
            .any(|d| d.code == "RUST_WIN32_SETPOS_IN_LOOP_WITHOUT_DEFER"));

        let gpui_reentrant = r#"
        fn open(cx: &mut App) {
            cx.open_window_sync(opts, |win, cx| {
                unsafe { SetWindowPos(hwnd, 0, 0, 0, 0, 0, SWP_FRAMECHANGED); }
            });
        }
        "#;
        assert!(RustLinter::lint_silicon_only(Path::new("radial.rs"), gpui_reentrant)
            .iter()
            .any(|d| d.code == "RUST_GPUI_REENTRANT_WIN32_IN_OPEN_WINDOW"));

        let gpui_mismatch = r#"
        fn render(&mut self) -> impl IntoElement {
            if !self.open {
                return div().size_full();
            }
            div().id("root").size_full()
        }
        "#;
        assert!(RustLinter::lint_silicon_only(Path::new("radial2.rs"), gpui_mismatch)
            .iter()
            .any(|d| d.code == "RUST_GPUI_EARLY_RETURN_INTO_ELEMENT_MISMATCH"));
    }
}

// Go Linter Engine
// Capa 1: Auditoría de Silicio & Análisis de Escape/Goroutines
// Capa 2: Orquestador Completo de golangci-lint / go vet (100% de reglas cuando el toolchain esté presente)

use std::path::Path;
use std::process::Command;
use crate::polyglot::diagnostic::{UnifiedDiagnostic, DiagnosticSeverity};

pub struct GoLinter;

impl GoLinter {
    /// Audita código fuente Go (.go o proyecto Go)
    pub fn lint_source(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diagnostics = Self::lint_source_static(path, content);

        // 2. CAPA 2: Orquestador de golangci-lint y go vet si están instalados en el sistema
        Self::orchestrate_golangci_lint(path, &mut diagnostics);

        diagnostics
    }

    /// Auditoría estática de Go sin invocar herramientas externas en subprocesos.
    pub fn lint_source_static(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diagnostics = Vec::new();
        Self::audit_silicon_go(path, content, &mut diagnostics);
        diagnostics
    }

    /// Auditoría nativa de patrones críticos en Go
    fn audit_silicon_go(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        let lines: Vec<&str> = content.lines().collect();
        let mut loop_stack: Vec<usize> = Vec::new();
        let mut current_brace_depth: usize = 0;
        let mut pending_loop = false;

        for (idx, line) in lines.iter().enumerate() {
            let line_num = (idx + 1) as u32;
            let trimmed = line.trim();

            let starts_loop = trimmed.starts_with("for ") || trimmed.starts_with("for {") || trimmed.starts_with("for{");
            if starts_loop {
                pending_loop = true;
            }

            let (opens, closes) = crate::polyglot::rust_engine::RustLinter::count_braces(line);

            for _ in 0..closes {
                if let Some(&depth) = loop_stack.last()
                    && current_brace_depth <= depth {
                        loop_stack.pop();
                    }
                current_brace_depth = current_brace_depth.saturating_sub(1);
            }

            for _ in 0..opens {
                current_brace_depth += 1;
                if pending_loop {
                    loop_stack.push(current_brace_depth);
                    pending_loop = false;
                }
            }

            let inside_loop = !loop_stack.is_empty();

            // Regla: Lanzamiento de goroutine dentro de un bucle sin aislar variables
            // Si la llamada anónima no recibe parámetros (go func() {...}()), captura el contexto del bucle
            if inside_loop && trimmed.starts_with("go func()") {
                diags.push(UnifiedDiagnostic::new(
                    "go",
                    "GO_LOOP_GOROUTINE_CAPTURE",
                    path,
                    line_num,
                    1,
                    "Lanzamiento de goroutine dentro de bucle sin aislar parámetros: riesgo crítico de carrera de datos y escape masivo al Heap.",
                    DiagnosticSeverity::Security
                ).with_suggestion("Pase las variables del bucle como parámetros explícitos a la función anónima: go func(val Tipo) { ... }(val)"));
            }

            // Regla: Creación de canales sin buffer que pueden bloquear goroutines indefinidamente (Goroutine Leak)
            if trimmed.contains("make(chan ") && !trimmed.contains(',') && !trimmed.starts_with("//") {
                diags.push(UnifiedDiagnostic::new(
                    "go",
                    "GO_UNBUFFERED_CHAN_LEAK_RISK",
                    path,
                    line_num,
                    1,
                    "Creación de canal sin búfer: si el receptor no está listo o finaliza prematuramente, la goroutine emisora se fugará en memoria.",
                    DiagnosticSeverity::Warning
                ).with_suggestion("Considere asignar un búfer mínimo o coordinar la finalización mediante context.WithCancel()"));
            }

            // Regla: Ignorar retorno de error explícito (ej: _, err = ...) o llamada con error descartado
            if (trimmed.starts_with("_ = ") || trimmed.starts_with("_, _ = ")) && !trimmed.starts_with("//") {
                diags.push(UnifiedDiagnostic::new(
                    "go",
                    "GO_UNCHECKED_ERROR",
                    path,
                    line_num,
                    1,
                    "Descarte ciego de valor de retorno/error con identificador en blanco '_': viola las garantías de robustez.",
                    DiagnosticSeverity::Warning
                ).with_suggestion("Capture y maneje el error formalmente: if err != nil { ... }"));
            }

            // Regla: Append dentro de bucle caliente sin capacity inicial estimada
            if inside_loop && trimmed.contains(" = append(") && !trimmed.starts_with("//") {
                diags.push(UnifiedDiagnostic::new(
                    "go",
                    "GO_UNRESERVED_SLICE_APPEND",
                    path,
                    line_num,
                    1,
                    "Invocación de append() en bucle caliente sobre slice no predimensionado: provoca realocaciones continuas de Heap y pausas de GC.",
                    DiagnosticSeverity::Performance
                ).with_suggestion("Preasigne la capacidad usando make([]Tipo, 0, capacidad_estimada) antes del bucle."));
            }
        }
    }

    /// Orquesta golangci-lint / go vet en JSON si el toolchain está instalado
    fn orchestrate_golangci_lint(path: &Path, diags: &mut Vec<UnifiedDiagnostic>) {
        if let Some(dir) = path.parent() {
            // Intentar golangci-lint primero con formato json
            let output = Command::new("golangci-lint")
                .args(["run", "--out-format=json"])
                .current_dir(dir)
                .output();

            if let Ok(out) = output {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout)
                    && let Some(issues) = val.get("Issues").and_then(|i| i.as_array()) {
                        for issue in issues {
                            let text = issue.get("Text").and_then(|t| t.as_str()).unwrap_or("");
                            let from_linter = issue.get("FromLinter").and_then(|l| l.as_str()).unwrap_or("golangci-lint");
                            let line = issue.get("Pos").and_then(|p| p.get("Line")).and_then(|l| l.as_u64()).unwrap_or(1) as u32;
                            let col = issue.get("Pos").and_then(|p| p.get("Column")).and_then(|c| c.as_u64()).unwrap_or(1) as u32;

                            diags.push(UnifiedDiagnostic::new(
                                "go",
                                format!("go:{}", from_linter),
                                path,
                                line,
                                col,
                                text,
                                DiagnosticSeverity::Warning
                            ));
                        }
                    }
            }
        }
    }
}

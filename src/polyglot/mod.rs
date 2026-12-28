pub mod diagnostic;
pub mod config;
pub mod rust_engine;
pub mod rust_perf_win32_rules;
pub mod go_engine;
pub mod js_engine;
pub mod security_engine;
pub mod data_engine;
pub mod web_engine;
pub mod cf_engine;
pub mod contracts_engine;
pub mod ai_integrity_engine;
pub mod lean_engine;
pub mod python_engine;
pub mod sql_shell_devops_engine;
pub mod complexity_engine;
pub mod cross_verify;
pub mod mutation_engine;
pub mod structural_engine;
pub mod module_vault;

use std::path::Path;
use crate::polyglot::ai_integrity_engine::AiIntegrityLinter;
use crate::polyglot::cf_engine::CfWorkerLinter;
use crate::polyglot::complexity_engine::ComplexityLinter;
use crate::polyglot::data_engine::{DataKind, DataLinter};
use crate::polyglot::diagnostic::UnifiedDiagnostic;
use crate::polyglot::go_engine::GoLinter;
use crate::polyglot::js_engine::JsLinter;
use crate::polyglot::lean_engine::LeanLinter;
use crate::polyglot::python_engine::PythonLinter;
use crate::polyglot::rust_engine::RustLinter;
use crate::polyglot::security_engine::SecurityLinter;
use crate::polyglot::sql_shell_devops_engine::{DevOpsLinter, ShellLinter, SqlLinter};
use crate::polyglot::web_engine::WebLinter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanguageKind {
    Asm,
    PeBinary,
    Rust,
    Go,
    JsTs,
    Html,
    Css,
    Json,
    Jsonl,
    Csv,
    Tsv,
    WranglerConfig,
    Toml,
    Python,
    Lean,
    Sql,
    Shell,
    PowerShell,
    Batch,
    Yaml,
    Dockerfile,
    Unknown,
}

pub struct PolyglotDispatcher;

impl PolyglotDispatcher {
    /// Detecta el lenguaje/formato basado en firma mágica MZ, nombre especial o extensión.
    pub fn detect_language(path: &Path, buffer: &[u8]) -> LanguageKind {
        // 1. Detección por firma mágica MZ (PE64)
        if buffer.len() >= 2 && buffer[0] == b'M' && buffer[1] == b'Z' {
            return LanguageKind::PeBinary;
        }

        // 2. Nombres especiales (ej. wrangler.toml / wrangler.jsonc / Dockerfile)
        if CfWorkerLinter::is_wrangler_config(path) {
            return LanguageKind::WranglerConfig;
        }
        if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
            let low = fname.to_ascii_lowercase();
            if low == "dockerfile" || low.starts_with("dockerfile.") {
                return LanguageKind::Dockerfile;
            }
        }

        // 3. Detección por extensión
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            match ext.to_lowercase().as_str() {
                "asm" | "s" | "fasm" => LanguageKind::Asm,
                "exe" | "dll" | "sys" => LanguageKind::PeBinary,
                "rs" => LanguageKind::Rust,
                "go" => LanguageKind::Go,
                "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => LanguageKind::JsTs,
                "html" | "htm" => LanguageKind::Html,
                "css" => LanguageKind::Css,
                "json" => LanguageKind::Json,
                "jsonl" | "ndjson" => LanguageKind::Jsonl,
                "csv" => LanguageKind::Csv,
                "tsv" => LanguageKind::Tsv,
                "toml" => LanguageKind::Toml,
                "py" | "pyw" => LanguageKind::Python,
                "lean" => LanguageKind::Lean,
                "sql" => LanguageKind::Sql,
                "sh" | "bash" => LanguageKind::Shell,
                "ps1" | "psm1" => LanguageKind::PowerShell,
                "bat" | "cmd" => LanguageKind::Batch,
                "yml" | "yaml" => LanguageKind::Yaml,
                "dockerfile" => LanguageKind::Dockerfile,
                _ => LanguageKind::Unknown,
            }
        } else {
            LanguageKind::Unknown
        }
    }

    pub fn language_label(lang: LanguageKind) -> &'static str {
        match lang {
            LanguageKind::Asm => "Ensamblador x86/x64",
            LanguageKind::PeBinary => "Binario PE64",
            LanguageKind::Rust => "Rust (Silicio + Clippy + JS Embebido + Integridad IA)",
            LanguageKind::Go => "Go (Silicio + golangci-lint + Integridad IA)",
            LanguageKind::JsTs => "JavaScript / TypeScript (OXC AST + CF Worker + Complejidad)",
            LanguageKind::Html => "HTML5 + CSS3 + JS + A11y + SEO/Mobile",
            LanguageKind::Css => "CSS3 (Mobile-First + 60fps + Sintaxis)",
            LanguageKind::Json => "JSON (Sintaxis + Claves Duplicadas)",
            LanguageKind::Jsonl => "JSONL / NDJSON (Integridad + Esquema)",
            LanguageKind::Csv => "CSV RFC-4180 (UTF-8 + Columnas)",
            LanguageKind::Tsv => "TSV (UTF-8 + Columnas)",
            LanguageKind::WranglerConfig => "Cloudflare Wrangler Config",
            LanguageKind::Toml => "TOML (Sintaxis)",
            LanguageKind::Python => "Python (Seguridad + AST Léxico + Integridad IA)",
            LanguageKind::Lean => "Lean 4 (Anti-sorry + Axiomas + Escape Hatches)",
            LanguageKind::Sql => "SQL (Anti-borrado masivo + Inyección + Rendimiento)",
            LanguageKind::Shell => "Shell / Bash (Strict Mode + Seguridad)",
            LanguageKind::PowerShell => "PowerShell (Seguridad + Error Handling)",
            LanguageKind::Batch => "Batch / CMD (Seguridad)",
            LanguageKind::Yaml => "YAML / GitHub Actions (Sintaxis + Supply-Chain)",
            LanguageKind::Dockerfile => "Dockerfile (Seguridad + Reproducibilidad)",
            LanguageKind::Unknown => "Desconocido",
        }
    }

    /// Despacha la auditoría políglota de texto (conservando compatibilidad previa).
    pub fn lint(path: &Path, content: &str, lang: LanguageKind) -> Vec<UnifiedDiagnostic> {
        Self::lint_bytes(path, content.as_bytes(), lang)
    }

    /// Despacha la auditoría universal completa sobre buffer crudo (incluye validación UTF-8/secretos/integridad/complejidad).
    pub fn lint_bytes(path: &Path, raw: &[u8], lang: LanguageKind) -> Vec<UnifiedDiagnostic> {
        let content = String::from_utf8_lossy(raw);
        let mut diags = Vec::new();

        match lang {
            LanguageKind::Rust => {
                diags.extend(SecurityLinter::lint_content(path, &content, false));
                diags.extend(RustLinter::lint_source(path, &content));
                diags.extend(AiIntegrityLinter::lint_source(path, &content, lang));
                diags.extend(ComplexityLinter::lint_source(path, &content, lang));
            }
            LanguageKind::Go => {
                diags.extend(SecurityLinter::lint_content(path, &content, false));
                diags.extend(GoLinter::lint_source(path, &content));
                diags.extend(AiIntegrityLinter::lint_source(path, &content, lang));
                diags.extend(ComplexityLinter::lint_source(path, &content, lang));
            }
            LanguageKind::JsTs => {
                diags.extend(SecurityLinter::lint_content(path, &content, true));
                let js_out = JsLinter::analyze_full(path, &content, None, 1, 1, false);
                diags.extend(js_out.diagnostics);
                if js_out.worker_signals.is_worker_module {
                    let wrangler_opt = CfWorkerLinter::find_nearby_wrangler(path);
                    CfWorkerLinter::audit_worker_signals(
                        path,
                        &js_out.worker_signals,
                        wrangler_opt.as_ref(),
                        &mut diags,
                    );
                }
                diags.extend(AiIntegrityLinter::lint_source(path, &content, lang));
                diags.extend(ComplexityLinter::lint_source(path, &content, lang));
            }
            LanguageKind::Html => {
                diags.extend(SecurityLinter::lint_content(path, &content, true));
                diags.extend(WebLinter::lint_html(path, &content).diagnostics);
            }
            LanguageKind::Css => {
                diags.extend(SecurityLinter::lint_content(path, &content, true));
                diags.extend(WebLinter::lint_css(path, &content).diagnostics);
            }
            LanguageKind::Json => {
                diags.extend(SecurityLinter::lint_content(path, &content, false));
                diags.extend(DataLinter::lint_bytes(path, raw, DataKind::Json));
            }
            LanguageKind::Jsonl => {
                diags.extend(DataLinter::lint_bytes(path, raw, DataKind::Jsonl));
            }
            LanguageKind::Csv => {
                diags.extend(DataLinter::lint_bytes(path, raw, DataKind::Csv));
            }
            LanguageKind::Tsv => {
                diags.extend(DataLinter::lint_bytes(path, raw, DataKind::Tsv));
            }
            LanguageKind::WranglerConfig => {
                diags.extend(SecurityLinter::lint_content(path, &content, false));
                diags.extend(CfWorkerLinter::lint_wrangler_file(path, &content).0);
            }
            LanguageKind::Toml => {
                diags.extend(SecurityLinter::lint_content(path, &content, false));
                diags.extend(DataLinter::lint_bytes(path, raw, DataKind::Toml));
            }
            LanguageKind::Python
            | LanguageKind::Lean
            | LanguageKind::Sql
            | LanguageKind::Shell
            | LanguageKind::PowerShell
            | LanguageKind::Batch
            | LanguageKind::Yaml
            | LanguageKind::Dockerfile => {
                diags.extend(SecurityLinter::lint_content(path, &content, false));
                diags.extend(Self::lint_extended_language(path, &content, lang));
            }
            LanguageKind::Asm | LanguageKind::PeBinary | LanguageKind::Unknown => {}
        }

        // SUG-045: Deduplicar diagnósticos idénticos por (archivo, línea, código) manteniendo orden
        let mut seen = std::collections::HashSet::new();
        diags.retain(|d| seen.insert((d.file.clone(), d.line, d.code.clone())));

        diags
    }

    /// Auditoría compartida para lenguajes extendidos (Python, Lean 4, SQL, Shell, PS, Batch, YAML, Docker) + Integridad/Complejidad.
    pub(crate) fn lint_extended_language(
        path: &Path,
        content: &str,
        lang: LanguageKind,
    ) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        match lang {
            LanguageKind::Python => {
                diags.extend(PythonLinter::lint_source(path, content));
                diags.extend(AiIntegrityLinter::lint_source(path, content, lang));
                diags.extend(ComplexityLinter::lint_source(path, content, lang));
            }
            LanguageKind::Lean => {
                diags.extend(LeanLinter::lint_source(path, content));
            }
            LanguageKind::Sql => {
                diags.extend(SqlLinter::lint_source(path, content));
            }
            LanguageKind::Shell => {
                diags.extend(ShellLinter::lint_shell(path, content));
            }
            LanguageKind::PowerShell => {
                diags.extend(ShellLinter::lint_powershell(path, content));
            }
            LanguageKind::Batch => {
                diags.extend(ShellLinter::lint_batch(path, content));
            }
            LanguageKind::Yaml => {
                diags.extend(DevOpsLinter::lint_yaml(path, content));
            }
            LanguageKind::Dockerfile => {
                diags.extend(DevOpsLinter::lint_dockerfile(path, content));
            }
            _ => {}
        }
        diags
    }
}

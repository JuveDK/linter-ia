// Polyglot Unified Diagnostic Data Model
// Standardized across ASM, Rust, and Go.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Note,
    Performance,
    Security,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedDiagnostic {
    pub lang: &'static str,      // "asm", "rust", "go"
    pub code: String,            // "0x0001", "clippy::clone_on_copy", "go:goroutine_leak", etc.
    pub file: PathBuf,
    pub line: u32,
    pub col: u32,
    pub message: String,
    pub suggestion: Option<String>,
    pub severity: DiagnosticSeverity,
}

impl UnifiedDiagnostic {
    pub fn new(
        lang: &'static str,
        code: impl Into<String>,
        file: impl Into<PathBuf>,
        line: u32,
        col: u32,
        message: impl Into<String>,
        severity: DiagnosticSeverity,
    ) -> Self {
        Self {
            lang,
            code: code.into(),
            file: file.into(),
            line,
            col,
            message: message.into(),
            suggestion: None,
            severity,
        }
    }

    pub fn with_suggestion(mut self, suggestion: impl Into<String>) -> Self {
        self.suggestion = Some(suggestion.into());
        self
    }

    pub fn to_lin_compact(&self) -> String {
        let file_name = self.file.file_name().and_then(|f| f.to_str()).unwrap_or("unknown");
        self.format_lin_with_label(file_name)
    }

    /// SUG-040: Formato compacto LIN mostrando ruta relativa respecto a `base_dir` (evita colisiones entre subcarpetas).
    pub fn to_lin_compact_rel(&self, base_dir: &Path) -> String {
        let label = self
            .file
            .strip_prefix(base_dir)
            .ok()
            .or_else(|| {
                let cf = std::fs::canonicalize(&self.file).ok()?;
                let cb = std::fs::canonicalize(base_dir).ok()?;
                cf.strip_prefix(&cb).ok().map(|_| self.file.as_path())
            })
            .map(|p| {
                let stripped = if p == self.file.as_path() {
                    if let (Ok(cf), Ok(cb)) = (std::fs::canonicalize(&self.file), std::fs::canonicalize(base_dir)) {
                        cf.strip_prefix(&cb).map(|r| r.to_path_buf()).unwrap_or_else(|_| self.file.clone())
                    } else {
                        self.file.clone()
                    }
                } else {
                    p.to_path_buf()
                };
                stripped.to_string_lossy().replace('\\', "/")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                self.file
                    .file_name()
                    .and_then(|f| f.to_str())
                    .unwrap_or("unknown")
                    .to_string()
            });
        self.format_lin_with_label(&label)
    }

    fn format_lin_with_label(&self, file_label: &str) -> String {
        let sev_char = match self.severity {
            DiagnosticSeverity::Error => "E",
            DiagnosticSeverity::Warning => "W",
            DiagnosticSeverity::Note => "N",
            DiagnosticSeverity::Performance => "P",
            DiagnosticSeverity::Security => "S",
        };
        format!(
            "LINT:{sev_char}[{lang}::{code}@{file}:{line}:{col}]: {msg}",
            sev_char = sev_char,
            lang = self.lang,
            code = self.code,
            file = file_label,
            line = self.line,
            col = self.col,
            msg = self.message
        )
    }
}

/// Convierte un desplazamiento de byte (UTF-8) en (línea 1-based, columna 1-based).
pub fn offset_to_line_col(content: &str, byte_offset: usize) -> (u32, u32) {
    let mut clamped = byte_offset.min(content.len());
    while clamped > 0 && !content.is_char_boundary(clamped) {
        clamped -= 1;
    }
    let prefix = &content[..clamped];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() as u32 + 1;
    let last_nl = prefix.rfind('\n').map(|p| p + 1).unwrap_or(0);
    let col = prefix[last_nl..].chars().count() as u32 + 1;
    (line, col)
}

pub mod diagnostic;
pub mod rust_engine;
pub mod go_engine;

use std::path::Path;
use crate::polyglot::diagnostic::UnifiedDiagnostic;
use crate::polyglot::rust_engine::RustLinter;
use crate::polyglot::go_engine::GoLinter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanguageKind {
    Asm,
    PeBinary,
    Rust,
    Go,
    Unknown,
}

pub struct PolyglotDispatcher;

impl PolyglotDispatcher {
    /// Detecta el lenguaje basado en el buffer (firma mágica) o extensión
    pub fn detect_language(path: &Path, buffer: &[u8]) -> LanguageKind {
        // 1. Detección por firma mágica MZ (PE64)
        if buffer.len() >= 2 && buffer[0] == b'M' && buffer[1] == b'Z' {
            return LanguageKind::PeBinary;
        }

        // 2. Detección por extensión
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            match ext.to_lowercase().as_str() {
                "asm" | "s" | "fasm" => LanguageKind::Asm,
                "exe" | "dll" | "sys" => LanguageKind::PeBinary,
                "rs" => LanguageKind::Rust,
                "go" => LanguageKind::Go,
                _ => LanguageKind::Unknown,
            }
        } else {
            LanguageKind::Unknown
        }
    }

    /// Despacha la auditoría políglota
    pub fn lint(path: &Path, content: &str, lang: LanguageKind) -> Vec<UnifiedDiagnostic> {
        match lang {
            LanguageKind::Rust => RustLinter::lint_source(path, content),
            LanguageKind::Go => GoLinter::lint_source(path, content),
            _ => Vec::new(),
        }
    }
}

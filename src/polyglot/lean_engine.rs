//! Motor de Auditoría Estática para Lean 4 (`.lean` / `lakefile.lean`).
//! Detecta atajos formales, fuga de axiomas, escapatorias no verificadas y residuos de depuración:
//! - `sorry` / `admit` (`LEAN_SORRY_OR_ADMIT`)
//! - `axiom` personalizado y `opaque` sin cuerpo (`LEAN_CUSTOM_AXIOM_TAINT`)
//! - `unsafe`, `@[implemented_by]`, `@[extern]`, `native_decide` (`LEAN_UNSAFE_ESCAPE_HATCH`)
//! - `#eval`, `#print`, `#check`, `set_option trace.*` residuales (`LEAN_DEBUG_LEFTOVER`)
//! - `import` duplicados (`LEAN_DUPLICATE_IMPORT`)

use std::collections::HashSet;
use std::path::Path;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};

pub struct LeanLinter;

impl LeanLinter {
    pub fn lint_source(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let clean_lines = sanitize_lean_lines(content);
        let mut seen_imports: HashSet<String> = HashSet::new();

        let is_lakefile = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.eq_ignore_ascii_case("lakefile.lean"))
            .unwrap_or(false);

        for (idx, line) in clean_lines.iter().enumerate() {
            let line_num = (idx + 1) as u32;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            // 1. Imports duplicados
            if let Some(rest) = trimmed.strip_prefix("import ") {
                let module_name = rest.split_whitespace().next().unwrap_or("").to_string();
                if !module_name.is_empty() && !seen_imports.insert(module_name.clone()) {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "lean",
                            "LEAN_DUPLICATE_IMPORT",
                            path,
                            line_num,
                            1,
                            format!("Módulo importado por duplicado en Lean 4: `import {}`.", module_name),
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Elimine la línea `import` redundante."),
                    );
                }
            }

            // 2. `sorry` / `admit` / `sorryAx` (prueba incompleta o axioma de admisión explícito)
            if has_lean_word(trimmed, "sorry")
                || has_lean_word(trimmed, "admit")
                || has_lean_word(trimmed, "sorryAx")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "lean",
                        "LEAN_SORRY_OR_ADMIT",
                        path,
                        line_num,
                        1,
                        "Uso de `sorry`, `admit` o `sorryAx`: el teorema queda contaminado sin demostración real.",
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Reemplace `sorry`/`admit`/`sorryAx` por una demostración completa verificable por el kernel."),
                );
            }

            // 3. `axiom` personalizado o `opaque` sin implementación
            if starts_with_decl_kw(trimmed, "axiom") {
                let decl_name = extract_decl_name_after(trimmed, "axiom").unwrap_or("<anónimo>");
                diags.push(
                    UnifiedDiagnostic::new(
                        "lean",
                        "LEAN_CUSTOM_AXIOM_TAINT",
                        path,
                        line_num,
                        1,
                        format!("Declaración `axiom {}` introduce un supuesto no demostrado en la base lógica.", decl_name),
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Demuestre el enunciado como `theorem`/`lemma` o audite con `#print axioms`."),
                );
            } else if starts_with_decl_kw(trimmed, "opaque") && !trimmed.contains(":=") {
                let decl_name = extract_decl_name_after(trimmed, "opaque").unwrap_or("<anónimo>");
                diags.push(
                    UnifiedDiagnostic::new(
                        "lean",
                        "LEAN_CUSTOM_AXIOM_TAINT",
                        path,
                        line_num,
                        1,
                        format!("Constante `opaque {}` sin definición `:=` puede usarse como axioma encubierto.", decl_name),
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Provea una implementación o asegure que no entre en enunciados públicos."),
                );
            }

            // 4. Escapatorias fuera del kernel puro: unsafe, @[implemented_by], @[extern], native_decide
            if starts_with_decl_kw(trimmed, "unsafe")
                || trimmed.contains("unsafe def ")
                || trimmed.contains("unsafe theorem ")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "lean",
                        "LEAN_UNSAFE_ESCAPE_HATCH",
                        path,
                        line_num,
                        1,
                        "Declaración `unsafe` evade verificaciones de terminación/positividad del kernel de Lean.",
                        DiagnosticSeverity::Security,
                    ),
                );
            }

            if trimmed.contains("@[implemented_by")
                || trimmed.contains("implemented_by ")
                || trimmed.contains("@[extern")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "lean",
                        "LEAN_UNSAFE_ESCAPE_HATCH",
                        path,
                        line_num,
                        1,
                        "Atributo `@[implemented_by]` / `@[extern]` sustituye la ejecución verificada por código nativo no probado.",
                        DiagnosticSeverity::Security,
                    ),
                );
            }

            if has_lean_word(trimmed, "native_decide") {
                diags.push(
                    UnifiedDiagnostic::new(
                        "lean",
                        "LEAN_UNSAFE_ESCAPE_HATCH",
                        path,
                        line_num,
                        1,
                        "Táctica `native_decide` delega la prueba en el compilador nativo (`Lean.ofReduceBool`) en lugar del kernel.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Use `decide` o demostración constructiva para validación pura multi-kernel."),
                );
            }

            if trimmed.contains("@[csimp]") || trimmed.contains("attribute [csimp]") {
                diags.push(
                    UnifiedDiagnostic::new(
                        "lean",
                        "LEAN_CSIMP_SOUNDNESS_RISK",
                        path,
                        line_num,
                        1,
                        "Atributo `@[csimp]` reescribe ejecuciones del compilador y puede filtrar axiomas/huecos si se combina con `native_decide`.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Audite los axiomas del lema `@[csimp]` con `#print axioms` y evite combinarlo con `native_decide`."),
                );
            }

            if trimmed.contains("@[nolint")
                || has_lean_word(trimmed, "addDecl")
                || trimmed.contains("Lean.addDecl")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "lean",
                        "LEAN_LINTER_BYPASS_OR_METAPROG",
                        path,
                        line_num,
                        1,
                        "Uso de `@[nolint ...]` o metaprogramación de bajo nivel (`addDecl`) que puede evadir controles estáticos.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Justifique explícitamente la supresión o evite inyección directa al entorno del kernel."),
                );
            }

            // 5. Comandos interactivos / opciones de traza residuales en librería
            if !is_lakefile {
                if trimmed.starts_with("#eval ")
                    || trimmed == "#eval"
                    || trimmed.starts_with("#print ")
                    || trimmed.starts_with("#check ")
                {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "lean",
                            "LEAN_DEBUG_LEFTOVER",
                            path,
                            line_num,
                            1,
                            "Comando interactivo residual (`#eval` / `#print` / `#check`) en módulo Lean.",
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Elimine comandos de depuración interactiva antes de publicar el módulo."),
                    );
                }

                if trimmed.starts_with("set_option ")
                    && (trimmed.contains("trace.") || trimmed.contains("pp.") || trimmed.contains("sorry"))
                    && trimmed.contains("true")
                {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "lean",
                            "LEAN_DEBUG_LEFTOVER",
                            path,
                            line_num,
                            1,
                            "Opción de diagnóstico `set_option ... true` olvidada en código fuente.",
                            DiagnosticSeverity::Warning,
                        ),
                    );
                }
            }
        }

        diags
    }
}

/// Elimina comentarios `--`, comentarios de bloque anidados `/- ... -/` y contenido de strings preservando líneas.
fn sanitize_lean_lines(content: &str) -> Vec<String> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut block_depth = 0usize;

    while i < len {
        if block_depth > 0 {
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'-' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'/' {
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

        if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'-' {
            block_depth += 1;
            i += 2;
            continue;
        }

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

        let ch = content[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out.lines().map(|l| l.to_string()).collect()
}

fn is_lean_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'\''
}

fn has_lean_word(line: &str, word: &str) -> bool {
    let bytes = line.as_bytes();
    let wlen = word.len();
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(word) {
        let abs = start + rel;
        let left_ok = abs == 0 || !is_lean_ident_byte(bytes[abs - 1]);
        let right_idx = abs + wlen;
        let right_ok = right_idx >= bytes.len() || !is_lean_ident_byte(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + wlen;
    }
    false
}

fn starts_with_decl_kw(trimmed: &str, kw: &str) -> bool {
    let stripped = trimmed
        .trim_start_matches("private ")
        .trim_start_matches("protected ")
        .trim_start_matches("noncomputable ")
        .trim_start_matches("local ");
    stripped == kw || stripped.starts_with(&format!("{kw} "))
}

fn extract_decl_name_after<'a>(trimmed: &'a str, kw: &str) -> Option<&'a str> {
    let pos = trimmed.find(kw)?;
    let rest = trimmed[pos + kw.len()..].trim_start();
    rest.split(|c: char| c.is_whitespace() || c == ':' || c == '(' || c == '{')
        .next()
        .filter(|s| !s.is_empty())
}

//! Motor de Integridad Anti-Trampas de IA (inspirado en Lean `sorryaudit` / guard-aware linters).
//! Detecta atajos silenciosos frecuentes en código generado por IA:
//! - Stubs no implementados (`todo!()`, `unimplemented!()`, `NotImplementedError`) en producción
//! - Tests vacuos (`assert!(true)`, `#[ignore]` sin motivo, tests sin aserciones)
//! - Supresiones globales ciegas (`#![allow(warnings)]`, `@ts-nocheck`, `eslint-disable`, `# type: ignore`)
//! - Silenciamiento crítico de errores (`let _ = fs::write(...)`, `let _ = tx.send(...)`)

use std::collections::HashMap;
use std::path::Path;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};
use crate::polyglot::rust_engine::RustLinter;
use crate::polyglot::LanguageKind;

pub struct AiIntegrityLinter;

impl AiIntegrityLinter {
    pub fn lint_source(path: &Path, content: &str, lang: LanguageKind) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let is_test_file = is_test_path(path);

        match lang {
            LanguageKind::Rust => audit_rust_integrity(path, content, is_test_file, &mut diags),
            LanguageKind::JsTs => audit_js_integrity(path, content, is_test_file, &mut diags),
            LanguageKind::Python => audit_python_integrity(path, content, is_test_file, &mut diags),
            LanguageKind::Go => audit_go_integrity(path, content, is_test_file, &mut diags),
            _ => {}
        }

        if !is_test_file
            && matches!(
                lang,
                LanguageKind::Rust | LanguageKind::JsTs | LanguageKind::Python | LanguageKind::Go
            )
        {
            audit_taint_and_ai_footguns(path, content, lang, &mut diags);
        }

        audit_weak_parity_tolerances(path, content, &mut diags);

        diags
    }
}

fn is_test_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    norm.contains("/tests/")
        || norm.contains("/__tests__/")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.go")
        || name.ends_with(".test.js")
        || name.ends_with(".test.ts")
        || name.ends_with(".test.tsx")
        || name.ends_with(".spec.js")
        || name.ends_with(".spec.ts")
        || name.starts_with("test_")
}

fn has_justification_comment(orig_lines: &[&str], idx: usize) -> bool {
    let curr = orig_lines.get(idx).copied().unwrap_or("");
    if curr.contains("//") || curr.contains("/*") || curr.contains('#') {
        return true;
    }
    if idx > 0 {
        let prev = orig_lines[idx - 1].trim();
        if prev.starts_with("//") || prev.starts_with('#') || prev.ends_with("*/") {
            return true;
        }
    }
    false
}

fn audit_rust_integrity(
    path: &Path,
    content: &str,
    is_test_file: bool,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let orig_lines: Vec<&str> = content.lines().collect();
    let clean_lines = RustLinter::sanitize_rust_lines(content);

    // Detectar bloques #[cfg(test)] mod tests { ... }
    let mut cfg_test_depth: usize = 0;
    let mut pending_cfg_test = false;
    let mut current_brace_depth: usize = 0;
    let mut pending_ignore_line: Option<u32> = None;
    let mut in_test_fn = false;
    let mut test_fn_start_line: u32 = 0;
    let mut test_fn_entry_depth: usize = 0;
    let mut test_fn_has_assert = false;
    let mut test_fn_has_no_crash_only = false;
    let mut test_fn_mock_count: usize = 0;
    let mut test_fn_has_should_panic = false;
    let mut pending_test_attr = false;
    let mut pending_should_panic = false;

    for (idx, clean) in clean_lines.iter().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = clean.trim();
        let orig_trimmed = orig_lines.get(idx).map(|s| s.trim()).unwrap_or("");

        // 1. Supresiones globales peligrosas
        if trimmed.contains("#![allow(warnings)]") || trimmed.contains("#![allow(clippy::all)]") {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "AI_GLOBAL_SUPPRESSION_ABUSE",
                    path,
                    line_num,
                    1,
                    "Supresión global `#![allow(warnings)]` o `#![allow(clippy::all)]` oculta fallos reales en todo el crate.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Permita reglas puntuales por ítem con justificación en lugar de silenciar todo el módulo."),
            );
        }

        if trimmed.contains("#[allow(unsafe_code)]") && !has_justification_comment(&orig_lines, idx) {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "AI_GLOBAL_SUPPRESSION_ABUSE",
                    path,
                    line_num,
                    1,
                    "`#[allow(unsafe_code)]` sin comentario justificativo.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Documente el invariante `// SAFETY:` antes de suprimir `unsafe_code`."),
            );
        }

        // Seguimiento de #[cfg(test)] y atributos de prueba
        if trimmed.contains("#[cfg(test)]") {
            pending_cfg_test = true;
        }
        if trimmed.contains("#[test]")
            || trimmed.contains("::test]")
            || trimmed.contains("tokio::test")
            || trimmed.contains("async_std::test")
        {
            pending_test_attr = true;
        }
        if trimmed.contains("#[should_panic") {
            pending_should_panic = true;
        }
        if trimmed == "#[ignore]" {
            pending_ignore_line = Some(line_num);
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "AI_TEST_BYPASS_OR_VACUOUS",
                    path,
                    line_num,
                    1,
                    "Prueba omitida con `#[ignore]` sin motivo explícito (`#[ignore = \"razón\"]`).",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Corrija la prueba o documente el motivo exacto en `#[ignore = \"...\"]`."),
            );
        }
        let _ = pending_ignore_line;

        // Detectar firma fn tras #[test]
        if pending_test_attr && (trimmed.starts_with("fn ") || trimmed.starts_with("async fn ") || trimmed.contains(" fn ")) {
            in_test_fn = true;
            test_fn_start_line = line_num;
            test_fn_entry_depth = current_brace_depth;
            test_fn_has_assert = false;
            test_fn_has_no_crash_only = false;
            test_fn_mock_count = 0;
            test_fn_has_should_panic = pending_should_panic;
            pending_test_attr = false;
            pending_should_panic = false;
        }

        let opens = clean.bytes().filter(|&b| b == b'{').count();
        let closes = clean.bytes().filter(|&b| b == b'}').count();
        if pending_cfg_test && opens > 0 {
            cfg_test_depth = current_brace_depth + 1;
            pending_cfg_test = false;
        }
        let prev_depth = current_brace_depth;
        current_brace_depth = current_brace_depth.saturating_add(opens).saturating_sub(closes);

        let in_test_context = is_test_file || cfg_test_depth > 0 || in_test_fn;

        // 2. Stubs todo!() / unimplemented!() en código productivo
        if !in_test_context && (trimmed.contains("todo!(") || trimmed.contains("unimplemented!(")) {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "AI_PLACEHOLDER_STUB",
                    path,
                    line_num,
                    1,
                    "Stub `todo!()` o `unimplemented!()` en código productivo provocará panic en tiempo de ejecución.",
                    DiagnosticSeverity::Error,
                )
                .with_suggestion("Implemente la lógica o devuelva un `Result` / `Error` controlado."),
            );
        }

        // 3. Silenciamiento de errores críticos (`let _ = op(...)` sin comentario justificativo)
        if trimmed.starts_with("let _ =")
            && !has_justification_comment(&orig_lines, idx)
            && !trimmed.contains("stdout().flush()")
            && !trimmed.contains("stderr().flush()")
        {
            let critical_calls = [
                "fs::write(",
                ".write_all(",
                ".remove_file(",
                ".create_dir_all(",
                ".flush(",
                ".commit(",
                ".execute(",
                ".try_lock(",
                ".lock(",
                ".set_len(",
            ];
            if critical_calls.iter().any(|pat| trimmed.contains(pat)) {
                diags.push(
                    UnifiedDiagnostic::new(
                        "rust",
                        "AI_SILENT_ERROR_SWALLOW",
                        path,
                        line_num,
                        1,
                        "Descarte silencioso `let _ = ...` sobre operación crítica de I/O, lock o persistencia.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Propague el error con `?`, regístrelo o agregue un comentario explicando por qué es seguro ignorarlo."),
                );
            }
        }

        // 4. Pruebas vacuas / Tests Teatro: assert!(true), assert_eq!(X, X), solo no-crash, exceso de mocks
        if in_test_context
            && (orig_trimmed.contains("assert!(true)")
                || orig_trimmed.contains("assert!( true )")
                || orig_trimmed.contains("debug_assert!(true)")
                || is_rust_tautological_assert_eq(orig_trimmed))
        {
            diags.push(
                UnifiedDiagnostic::new(
                    "rust",
                    "AI_TEST_BYPASS_OR_VACUOUS",
                    path,
                    line_num,
                    1,
                    "Aserción tautológica (`assert!(true)` o `assert_eq!(X, X)`) no verifica comportamiento real.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Verifique valores de salida o invariantes reales en la prueba."),
            );
        }

        if in_test_fn {
            if trimmed.contains("assert")
                || trimmed.contains("panic!(")
                || trimmed.contains("unreachable!(")
            {
                test_fn_has_assert = true;
            }
            if trimmed.contains(".expect(") || trimmed.contains(".unwrap()") {
                test_fn_has_no_crash_only = true;
            }
            if trimmed.contains(".expect_") || trimmed.contains("Mock") {
                test_fn_mock_count += 1;
            }
            if prev_depth >= test_fn_entry_depth && current_brace_depth <= test_fn_entry_depth && closes > 0 {
                if !test_fn_has_assert && !test_fn_has_should_panic {
                    let msg = if test_fn_has_no_crash_only {
                        "Función `#[test]` solo verifica ausencia de panic (`.unwrap()`/`.expect()`) sin aserciones reales (`assert*`) sobre el estado o salida."
                    } else {
                        "Función `#[test]` sin aserciones (`assert*`) ni `#[should_panic]`."
                    };
                    diags.push(
                        UnifiedDiagnostic::new(
                            "rust",
                            "AI_TEST_BYPASS_OR_VACUOUS",
                            path,
                            test_fn_start_line,
                            1,
                            msg,
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Agregue aserciones explícitas sobre la salida o invariantes que fallen si la implementación se rompe."),
                    );
                } else if test_fn_mock_count >= 4 && !test_fn_has_assert {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "rust",
                            "AI_TEST_EXCESSIVE_MOCKING",
                            path,
                            test_fn_start_line,
                            1,
                            format!(
                                "Prueba con exceso de mocks ({} configuraciones Mock/expect_) sin verificación directa de estado real.",
                                test_fn_mock_count
                            ),
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Reduzca los mocks para ejercitar el sistema bajo prueba (SUT) real."),
                    );
                }
                in_test_fn = false;
            }
        }

        if cfg_test_depth > 0 && current_brace_depth < cfg_test_depth {
            cfg_test_depth = 0;
        }
    }
}

fn audit_js_integrity(
    path: &Path,
    content: &str,
    is_test_file: bool,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let lines: Vec<&str> = content.lines().collect();
    let mut mock_setup_count: usize = 0;
    let mut in_test_block = false;
    let mut test_block_line: u32 = 0;
    let mut test_block_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut test_has_real_assert = false;
    let mut test_has_not_to_throw_only = false;

    for (idx, line) in lines.iter().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = line.trim();

        // Supresiones globales en cabecera / archivo y @ts-ignore sin explicación (Oxlint)
        if trimmed == "// @ts-nocheck"
            || trimmed.starts_with("// @ts-nocheck ")
            || trimmed == "/* eslint-disable */"
            || trimmed == "// eslint-disable"
            || trimmed == "// @ts-ignore"
            || trimmed == "//@ts-ignore"
        {
            diags.push(
                UnifiedDiagnostic::new(
                    "js",
                    "AI_GLOBAL_SUPPRESSION_ABUSE",
                    path,
                    line_num,
                    1,
                    format!("Supresión ciega `{}` desactiva verificación estática sin justificación.", trimmed),
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Corrija los tipos o use `@ts-expect-error <razón>` en la línea exacta."),
            );
        }

        if trimmed.starts_with("//") || trimmed.starts_with("/*") {
            continue;
        }

        let lower = trimmed.to_ascii_lowercase();
        if !is_test_file
            && lower.contains("throw new error(")
            && (lower.contains("\"not implemented\"")
                || lower.contains("'not implemented'")
                || lower.contains("\"todo\"")
                || lower.contains("'todo'"))
        {
            diags.push(
                UnifiedDiagnostic::new(
                    "js",
                    "AI_PLACEHOLDER_STUB",
                    path,
                    line_num,
                    1,
                    "Stub `throw new Error(\"not implemented\" / \"TODO\")` en módulo productivo.",
                    DiagnosticSeverity::Error,
                )
                .with_suggestion("Complete la implementación o falle en fase de compilación/diseño."),
            );
        }

        if is_test_file {
            if lower.contains("jest.mock(")
                || lower.contains("vi.mock(")
                || lower.contains("sinon.stub(")
            {
                mock_setup_count += 1;
            }

            if lower.contains("expect(true).tobe(true)")
                || lower.contains("assert(true)")
                || lower.contains("test.skip(")
                || lower.contains("it.skip(")
                || lower.contains("describe.skip(")
                || lower.starts_with("xit(")
                || lower.starts_with("xtest(")
                || is_js_tautological_expect(&lower)
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "js",
                        "AI_TEST_BYPASS_OR_VACUOUS",
                        path,
                        line_num,
                        1,
                        "Prueba saltada (`*.skip`/`xit`/`xtest`) o aserción tautológica (`expect(X).toBe(X)` / `assert(true)`).",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Reactive la prueba y verifique resultados reales."),
                );
            }

            let opens = trimmed.bytes().filter(|&b| b == b'{').count();
            let closes = trimmed.bytes().filter(|&b| b == b'}').count();
            let prev_depth = brace_depth;

            if !in_test_block
                && (lower.starts_with("test(") || lower.starts_with("it("))
                && opens > 0
            {
                in_test_block = true;
                test_block_line = line_num;
                test_block_depth = prev_depth;
                test_has_real_assert = false;
                test_has_not_to_throw_only = false;
            }

            brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);

            if in_test_block {
                if lower.contains(".not.tothrow(") {
                    test_has_not_to_throw_only = true;
                } else if lower.contains("expect(")
                    || lower.contains("assert.")
                    || lower.contains("assert(")
                {
                    test_has_real_assert = true;
                }

                if brace_depth <= test_block_depth && closes > 0 {
                    if !test_has_real_assert {
                        let msg = if test_has_not_to_throw_only {
                            "Prueba JS/TS solo verifica `.not.toThrow()` sin validar estado ni valor de salida."
                        } else {
                            "Bloque `test(...)` / `it(...)` sin aserciones (`expect`/`assert`)."
                        };
                        diags.push(
                            UnifiedDiagnostic::new(
                                "js",
                                "AI_TEST_BYPASS_OR_VACUOUS",
                                path,
                                test_block_line,
                                1,
                                msg,
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion("Agregue aserciones explícitas sobre la salida o efectos del sistema bajo prueba."),
                        );
                    }
                    in_test_block = false;
                }
            }
        }
    }

    if is_test_file && mock_setup_count >= 4 {
        diags.push(
            UnifiedDiagnostic::new(
                "js",
                "AI_TEST_EXCESSIVE_MOCKING",
                path,
                1,
                1,
                format!(
                    "Abuso de mocks en archivo de pruebas ({} llamadas `jest.mock`/`vi.mock`/`sinon.stub`) que puede sustituir al sistema bajo prueba (SUT).",
                    mock_setup_count
                ),
                DiagnosticSeverity::Warning,
            )
            .with_suggestion("Reduzca los mocks a fronteras externas reales (red/reloj/FS) y pruebe el código real."),
        );
    }
}

fn audit_python_integrity(
    path: &Path,
    content: &str,
    is_test_file: bool,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let lines: Vec<&str> = content.lines().collect();
    let mut in_abstract_ctx = false;
    let mut in_test_def = false;
    let mut test_def_indent = 0usize;
    let mut test_def_line = 0u32;
    let mut test_def_has_check = false;

    for (idx, line) in lines.iter().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();

        // Supresiones ciegas al final de línea o bloque
        if trimmed == "# type: ignore"
            || trimmed.ends_with("# type: ignore")
            || trimmed.ends_with("# noqa")
            || trimmed.contains("# pylint: disable=all")
        {
            diags.push(
                UnifiedDiagnostic::new(
                    "python",
                    "AI_GLOBAL_SUPPRESSION_ABUSE",
                    path,
                    line_num,
                    1,
                    "Supresión ciega (`# type: ignore` / `# noqa` sin código específico).",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Especifique el código exacto, ej. `# type: ignore[arg-type]`."),
            );
        }

        if trimmed.starts_with("@abstractmethod")
            || trimmed.contains("(Protocol):")
            || trimmed.contains("(ABC):")
        {
            in_abstract_ctx = true;
            continue;
        }
        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with('@') {
            if in_abstract_ctx && !trimmed.starts_with("def ") {
                in_abstract_ctx = false;
            }
            if !trimmed.starts_with("def ") {
                in_abstract_ctx = false;
            }
        }

        // Cerrar test_def anterior si salimos de su bloque de indentación
        if in_test_def && !trimmed.is_empty() && !trimmed.starts_with('#') && indent <= test_def_indent {
            if !test_def_has_check {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "AI_TEST_BYPASS_OR_VACUOUS",
                        path,
                        test_def_line,
                        1,
                        "Función de prueba Python sin `assert` ni `pytest.raises`.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Agregue aserciones reales dentro de la función `test_*`."),
                );
            }
            in_test_def = false;
        }

        if is_test_file && (trimmed.starts_with("def test_") || trimmed.starts_with("async def test_")) {
            in_test_def = true;
            test_def_indent = indent;
            test_def_line = line_num;
            test_def_has_check = false;
            continue;
        }

        if trimmed.starts_with('#') {
            continue;
        }

        if trimmed == "assert True"
            || trimmed.starts_with("assert True ")
            || is_python_tautological_assert(trimmed)
        {
            diags.push(
                UnifiedDiagnostic::new(
                    "python",
                    "AI_TEST_BYPASS_OR_VACUOUS",
                    path,
                    line_num,
                    1,
                    "Aserción tautológica (`assert True` o `assert X == X`) siempre verdadera.",
                    DiagnosticSeverity::Warning,
                ),
            );
        }

        if (trimmed.starts_with("@pytest.mark.skip") && !trimmed.contains("reason="))
            || trimmed == "@unittest.skip"
            || trimmed == "pytest.skip()"
        {
            diags.push(
                UnifiedDiagnostic::new(
                    "python",
                    "AI_TEST_BYPASS_OR_VACUOUS",
                    path,
                    line_num,
                    1,
                    "Prueba omitida (`@pytest.mark.skip`/`@unittest.skip`/`pytest.skip()`) sin motivo explícito.",
                    DiagnosticSeverity::Warning,
                ),
            );
        }

        if in_test_def
            && (trimmed.starts_with("assert ")
                || trimmed.contains("self.assert")
                || trimmed.contains("pytest.raises")
                || trimmed.contains("pytest.fail"))
        {
            test_def_has_check = true;
        }

        if !is_test_file && !in_abstract_ctx && trimmed.starts_with("raise NotImplementedError") {
            diags.push(
                UnifiedDiagnostic::new(
                    "python",
                    "AI_PLACEHOLDER_STUB",
                    path,
                    line_num,
                    1,
                    "`raise NotImplementedError` en código productivo fuera de interfaz abstracta.",
                    DiagnosticSeverity::Error,
                )
                .with_suggestion("Implemente el método o marque la clase base como `@abstractmethod` / `Protocol`."),
            );
        }
    }

    if in_test_def && !test_def_has_check {
        diags.push(
            UnifiedDiagnostic::new(
                "python",
                "AI_TEST_BYPASS_OR_VACUOUS",
                path,
                test_def_line,
                1,
                "Función de prueba Python sin `assert` ni `pytest.raises`.",
                DiagnosticSeverity::Warning,
            ),
        );
    }
}

fn audit_go_integrity(
    path: &Path,
    content: &str,
    is_test_file: bool,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let lines: Vec<&str> = content.lines().collect();
    let mut in_test_fn = false;
    let mut test_fn_line: u32 = 0;
    let mut test_fn_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut test_has_check = false;

    for (idx, line) in lines.iter().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !is_test_file
            && (lower.contains("panic(\"not implemented\"")
                || lower.contains("panic(\"todo\"")
                || lower.contains("panic(\"stub\""))
        {
            diags.push(
                UnifiedDiagnostic::new(
                    "go",
                    "AI_PLACEHOLDER_STUB",
                    path,
                    line_num,
                    1,
                    "`panic(\"not implemented\" / \"TODO\")` dejado en código productivo Go.",
                    DiagnosticSeverity::Error,
                ),
            );
        }
        if is_test_file && trimmed == "t.Skip()" {
            diags.push(
                UnifiedDiagnostic::new(
                    "go",
                    "AI_TEST_BYPASS_OR_VACUOUS",
                    path,
                    line_num,
                    1,
                    "`t.Skip()` sin mensaje explicativo omite la verificación de la prueba.",
                    DiagnosticSeverity::Warning,
                ),
            );
        }

        if is_test_file {
            let opens = trimmed.bytes().filter(|&b| b == b'{').count();
            let closes = trimmed.bytes().filter(|&b| b == b'}').count();
            let prev_depth = brace_depth;

            if !in_test_fn
                && trimmed.starts_with("func Test")
                && trimmed.contains("*testing.T")
                && opens > 0
            {
                in_test_fn = true;
                test_fn_line = line_num;
                test_fn_depth = prev_depth;
                test_has_check = false;
            }

            brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);

            if in_test_fn {
                if trimmed.contains("t.Error")
                    || trimmed.contains("t.Fatal")
                    || trimmed.contains("t.Fail")
                    || trimmed.contains("assert.")
                    || trimmed.contains("require.")
                    || trimmed.contains("cmp.Diff")
                {
                    test_has_check = true;
                }
                if brace_depth <= test_fn_depth && closes > 0 {
                    if !test_has_check {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "go",
                                "AI_TEST_BYPASS_OR_VACUOUS",
                                path,
                                test_fn_line,
                                1,
                                "Función `func Test...` de Go sin verificaciones (`t.Error`/`t.Fatal`/`assert`/`require`).",
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion("Agregue aserciones explícitas que fallen ante regresiones."),
                        );
                    }
                    in_test_fn = false;
                }
            }
        }
    }
}

fn is_rust_tautological_assert_eq(orig_trimmed: &str) -> bool {
    let inner = orig_trimmed
        .strip_prefix("assert_eq!(")
        .or_else(|| orig_trimmed.strip_prefix("debug_assert_eq!("))
        .and_then(|s| s.strip_suffix(");").or_else(|| s.strip_suffix(')')));
    let Some(args) = inner else {
        return false;
    };
    let parts: Vec<&str> = args.split(',').collect();
    if parts.len() == 2 {
        let a = parts[0].trim();
        let b = parts[1].trim();
        !a.is_empty() && a == b
    } else {
        false
    }
}

fn is_js_tautological_expect(lower: &str) -> bool {
    let Some(start) = lower.find("expect(") else {
        return false;
    };
    let rest = &lower[start + 7..];
    let Some((lhs, after_lhs)) = rest.split_once(')') else {
        return false;
    };
    let matcher = after_lhs.trim_start();
    let rhs_rest = matcher
        .strip_prefix(".tobe(")
        .or_else(|| matcher.strip_prefix(".toequal("))
        .or_else(|| matcher.strip_prefix(".tostrictequal("));
    let Some(rhs_all) = rhs_rest else {
        return false;
    };
    let Some((rhs, _)) = rhs_all.split_once(')') else {
        return false;
    };
    let a = lhs.trim();
    let b = rhs.trim();
    !a.is_empty() && a == b
}

fn is_python_tautological_assert(trimmed: &str) -> bool {
    let Some(expr) = trimmed.strip_prefix("assert ") else {
        return false;
    };
    let expr = expr.split(',').next().unwrap_or("").trim();
    let Some((lhs, rhs)) = expr.split_once("==") else {
        return false;
    };
    let a = lhs.trim();
    let b = rhs.trim();
    !a.is_empty() && a == b && !a.contains('(')
}

/// Semgrep-style: rastreo intra-función de taint (Source/Interpolación -> Variable -> Sink) y footguns TLS/CORS de IA.
fn audit_taint_and_ai_footguns(
    path: &Path,
    content: &str,
    lang: LanguageKind,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let engine = match lang {
        LanguageKind::Rust => "rust",
        LanguageKind::JsTs => "js",
        LanguageKind::Python => "python",
        LanguageKind::Go => "go",
        _ => return,
    };

    // Para TLS en código compilado usamos líneas sanitizadas en Rust para no disparar sobre literales de string
    let rust_clean = if lang == LanguageKind::Rust {
        Some(RustLinter::sanitize_rust_lines(content))
    } else {
        None
    };

    let mut tainted_vars: HashMap<String, &'static str> = HashMap::new();
    let mut cors_wildcard_line: Option<u32> = None;
    let mut has_cors_credentials_true = false;

    for (idx, orig_line) in content.lines().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = orig_line.trim();
        let clean_t = rust_clean
            .as_ref()
            .and_then(|v| v.get(idx))
            .map(|s| s.trim())
            .unwrap_or(trimmed);

        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }

        // Reiniciar taint al cambiar de función
        if is_fn_boundary(clean_t, lang) {
            tainted_vars.clear();
        }

        // 1. Footguns TLS deshabilitado (código real)
        let tls_disabled = match lang {
            LanguageKind::Rust => clean_t.contains("danger_accept_invalid_certs(true)"),
            LanguageKind::Python => {
                (trimmed.contains("requests.") || trimmed.contains("httpx."))
                    && trimmed.contains("verify=False")
            }
            LanguageKind::JsTs => {
                trimmed.contains("rejectUnauthorized: false")
                    || trimmed.contains("rejectUnauthorized:false")
                    || trimmed.contains("NODE_TLS_REJECT_UNAUTHORIZED")
                        && trimmed.contains('0')
            }
            LanguageKind::Go => {
                trimmed.contains("InsecureSkipVerify:") && trimmed.contains("true")
            }
            _ => false,
        };
        if tls_disabled {
            diags.push(
                UnifiedDiagnostic::new(
                    engine,
                    "AI_INSECURE_TLS_OR_CORS",
                    path,
                    line_num,
                    1,
                    "Verificación TLS/SSL deshabilitada explícitamente (`verify=False` / `rejectUnauthorized: false` / `danger_accept_invalid_certs(true)` / `InsecureSkipVerify: true`).",
                    DiagnosticSeverity::Security,
                )
                .with_suggestion("Mantenga la validación de certificados TLS activa y configure la CA adecuada."),
            );
        }

        // 2. Footgun CORS: wildcard '*' combinado con credentials: true (ignorar comparaciones .contains())
        let low = trimmed.to_ascii_lowercase();
        let is_string_matcher = low.contains(".contains(") || low.contains(".starts_with(") || low.contains(".ends_with(");
        if !is_string_matcher {
            if cors_wildcard_line.is_none()
                && ((low.contains("access-control-allow-origin") && trimmed.contains('*'))
                    || low.contains("origin: \"*\"")
                    || low.contains("origin: '*'")
                    || low.contains("allow_origins=[\"*\"]")
                    || low.contains("allow_origins=['*']"))
            {
                cors_wildcard_line = Some(line_num);
            }
            if (low.contains("access-control-allow-credentials") && low.contains("true"))
                || low.contains("credentials: true")
                || low.contains("allow_credentials=true")
            {
                has_cors_credentials_true = true;
            }
        }

        // 3. Mini Taint-Tracking intra-función: detectar asignación de SQL/comando interpolado a una variable
        if let Some((var_name, rhs)) = extract_assignment(trimmed, lang) {
            if let Some(kind) = classify_tainted_rhs(rhs, lang) {
                tainted_vars.insert(var_name.to_string(), kind);
                continue;
            } else {
                // Reasignación limpia limpia el taint
                tainted_vars.remove(var_name);
            }
        }

        // 4. Detectar sink usando una variable contaminada
        if !tainted_vars.is_empty() {
            for (var, kind) in &tainted_vars {
                let hit = match *kind {
                    "SQL" => {
                        (trimmed.contains(".execute(")
                            || trimmed.contains(".executemany(")
                            || trimmed.contains(".query(")
                            || trimmed.contains(".Query(")
                            || trimmed.contains(".Exec(")
                            || trimmed.contains("sqlx::query("))
                            && contains_ident_arg(trimmed, var)
                    }
                    "CMD" => {
                        (trimmed.contains("os.system(")
                            || trimmed.contains("subprocess.")
                            || trimmed.contains("exec(")
                            || trimmed.contains("execSync(")
                            || trimmed.contains("exec.Command("))
                            && contains_ident_arg(trimmed, var)
                    }
                    _ => false,
                };
                if hit {
                    diags.push(
                        UnifiedDiagnostic::new(
                            engine,
                            "AI_TAINT_FLOW_INJECTION",
                            path,
                            line_num,
                            1,
                            format!(
                                "Flujo taint intra-función: variable `{}` construida por interpolación {} llega a un sink ejecutable sin parametrización.",
                                var, kind
                            ),
                            DiagnosticSeverity::Security,
                        )
                        .with_suggestion("Use consultas parametrizadas o listas de argumentos sin interpolación directa."),
                    );
                    break;
                }
            }
        }
    }

    if let Some(w_line) = cors_wildcard_line
        && has_cors_credentials_true
    {
        diags.push(
            UnifiedDiagnostic::new(
                engine,
                "AI_INSECURE_TLS_OR_CORS",
                path,
                w_line,
                1,
                "Configuración CORS insegura: origen comodín (`*`) combinado con `credentials: true`.",
                DiagnosticSeverity::Security,
            )
            .with_suggestion("Especifique una lista blanca explícita de orígenes confiables cuando habilite credenciales."),
        );
    }
}

fn is_fn_boundary(trimmed: &str, lang: LanguageKind) -> bool {
    match lang {
        LanguageKind::Python => trimmed.starts_with("def ") || trimmed.starts_with("async def "),
        LanguageKind::Rust => {
            trimmed.starts_with("fn ")
                || trimmed.starts_with("pub fn ")
                || trimmed.starts_with("async fn ")
                || trimmed.starts_with("pub async fn ")
        }
        LanguageKind::Go => trimmed.starts_with("func "),
        LanguageKind::JsTs => {
            trimmed.starts_with("function ")
                || trimmed.starts_with("async function ")
                || trimmed.starts_with("export function ")
                || trimmed.starts_with("export async function ")
        }
        _ => false,
    }
}

fn extract_assignment(trimmed: &str, lang: LanguageKind) -> Option<(&str, &str)> {
    // Evitar comparaciones ==, !=, <=, >=
    let (lhs_raw, rhs) = if lang == LanguageKind::Go {
        if let Some((l, r)) = trimmed.split_once(":=") {
            (l.trim(), r.trim())
        } else {
            split_single_eq(trimmed)?
        }
    } else {
        split_single_eq(trimmed)?
    };

    let lhs = lhs_raw
        .trim_start_matches("const ")
        .trim_start_matches("let mut ")
        .trim_start_matches("let ")
        .trim_start_matches("var ")
        .split(':')
        .next()?
        .trim();

    if !lhs.is_empty() && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Some((lhs, rhs))
    } else {
        None
    }
}

fn split_single_eq(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = bytes.get(i + 1).copied().unwrap_or(0);
            if matches!(prev, b'=' | b'!' | b'<' | b'>' | b':') || next == b'=' || next == b'>' {
                continue;
            }
            return Some((s[..i].trim(), s[i + 1..].trim()));
        }
    }
    None
}

fn classify_tainted_rhs(rhs: &str, lang: LanguageKind) -> Option<&'static str> {
    let upper = rhs.to_ascii_uppercase();
    let has_sql = upper.contains("SELECT ")
        || upper.contains("INSERT INTO ")
        || upper.contains("UPDATE ")
        || upper.contains("DELETE FROM ");
    let has_interp = match lang {
        LanguageKind::Python => {
            (rhs.starts_with("f\"") || rhs.starts_with("f'")) && rhs.contains('{')
                || rhs.contains(".format(")
                || rhs.contains("\" % ")
                || rhs.contains("' % ")
                || rhs.contains(" + ")
        }
        LanguageKind::JsTs => {
            (rhs.contains('`') && rhs.contains("${")) || rhs.contains(" + ")
        }
        LanguageKind::Rust => rhs.contains("format!(") && rhs.contains('{'),
        LanguageKind::Go => rhs.contains("fmt.Sprintf(") || rhs.contains(" + "),
        _ => false,
    };

    if has_sql && has_interp {
        return Some("SQL");
    }

    let low = rhs.to_ascii_lowercase();
    let has_shell_cmd = low.contains("sh -c")
        || low.contains("bash -c")
        || low.contains("rm -rf")
        || low.contains("curl ")
        || low.contains("grep ");
    if has_shell_cmd && has_interp {
        return Some("CMD");
    }

    None
}

fn contains_ident_arg(line: &str, ident: &str) -> bool {
    let Some(paren) = line.find('(') else {
        return false;
    };
    let args = &line[paren + 1..];
    let bytes = args.as_bytes();
    let ilen = ident.len();
    let mut pos = 0usize;
    while let Some(rel) = args[pos..].find(ident) {
        let abs = pos + rel;
        let left_ok = abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        let right = abs + ilen;
        let right_ok = right >= bytes.len() || !(bytes[right].is_ascii_alphanumeric() || bytes[right] == b'_');
        if left_ok && right_ok {
            return true;
        }
        pos = abs + ilen;
    }
    false
}

/// SUG-032 & SUG-050: Detecta tolerancias sospechosamente flojas en asserts de tests `exact`/`parity`/`oracle`
/// exigiendo frontera numérica exacta (evita falsos positivos sobre `0.999999999999` o datos de entrada).
fn audit_weak_parity_tolerances(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
    let mut in_strict_test = false;
    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        if (lower.contains("fn ") || lower.contains("def test_") || lower.contains("it(") || lower.contains("test("))
            && (lower.contains("exact") || lower.contains("parity") || lower.contains("oracle"))
        {
            in_strict_test = true;
            continue;
        }
        if in_strict_test && line.trim() == "}" {
            in_strict_test = false;
            continue;
        }
        let trimmed = line.trim_start();
        if !in_strict_test || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        // Solo inspeccionar aserciones o definiciones explícitas de tolerancia/umbral
        let is_assert_or_tol = lower.contains("assert")
            || lower.contains("expect(")
            || lower.contains("tol")
            || lower.contains("eps");
        if !is_assert_or_tol {
            continue;
        }
        let weak_tol = has_exact_num_comparison(&lower, "<", "1e-2")
            || has_exact_num_comparison(&lower, "<=", "1e-2")
            || has_exact_num_comparison(&lower, "<", "1e-1")
            || has_exact_num_comparison(&lower, "<=", "1e-1")
            || has_exact_num_comparison(&lower, "<", "0.01")
            || has_exact_num_comparison(&lower, "<=", "0.01")
            || has_exact_num_comparison(&lower, "<", "0.1")
            || has_exact_num_comparison(&lower, "<=", "0.1")
            || has_exact_num_comparison(&lower, ">", "0.99")
            || has_exact_num_comparison(&lower, ">=", "0.99");
        if weak_tol {
            diags.push(UnifiedDiagnostic::new(
                "ai_integrity",
                "AI_TEST_WEAK_TOLERANCE",
                path,
                (idx + 1) as u32,
                1,
                "Tolerancia floja (`1e-2`/`0.01`/`0.99`) dentro de un test `exact`/`parity`/`oracle`.",
                DiagnosticSeverity::Warning,
            ));
        }
    }
}

fn has_exact_num_comparison(lower: &str, op: &str, literal: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(op) {
        let abs = pos + rel;
        let after_op = abs + op.len();
        // Evitar que `<` matchee `<=` o `>` matchee `>=`
        if op.len() == 1 && bytes.get(after_op) == Some(&b'=') {
            pos = after_op;
            continue;
        }
        let mut cursor = after_op;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if lower[cursor..].starts_with(literal) {
            let end = cursor + literal.len();
            let next = bytes.get(end).copied();
            let next2 = bytes.get(end + 1).copied();
            let continues_number = match next {
                Some(b'0'..=b'9') | Some(b'.') | Some(b'e') => true,
                Some(b'_') => matches!(next2, Some(b'0'..=b'9')),
                _ => false,
            };
            if !continues_number {
                return true;
            }
        }
        pos = after_op;
    }
    false
}

#[cfg(test)]
mod weak_tolerance_tests {
    use super::*;

    #[test]
    fn detecta_tolerancia_floja_en_test_parity() {
        let src = "fn test_kernel_parity() {\n    assert!((a - b).abs() < 1e-2);\n}\n";
        let mut diags = Vec::new();
        audit_weak_parity_tolerances(Path::new("parity_test.rs"), src, &mut diags);
        assert!(diags.iter().any(|d| d.code == "AI_TEST_WEAK_TOLERANCE" && d.line == 2));
    }

    #[test]
    fn sug050_ignora_alta_precision_y_datos_fuera_de_assert() {
        let src = r#"
        fn test_exact_oracle() {
            let mut mat = vec![0.01_f32; 16 * 16];
            let pair = (0.01, -2.0);
            assert!(grad_cos >= 0.999999999999);
            assert!(cos_sim >= 0.999_999_999_999);
            assert!((a - b).abs() < 1e-14);
        }
        "#;
        let mut diags = Vec::new();
        audit_weak_parity_tolerances(Path::new("exact_oracle.rs"), src, &mut diags);
        assert!(diags.is_empty(), "No debe dar falsos positivos en alta precisión ni datos de entrada: {:?}", diags);
    }

    #[test]
    fn sug048_exime_mpsc_send_idiomatico_en_silent_error_swallow() {
        let src = r#"
        fn shutdown(&self, file: &mut File) {
            let _ = self.tx.send(Msg::Quit);
            let _ = self.tx.unbounded_send(ev);
            let _ = self.tx.try_send(ev);
            let _ = file.flush();
        }
        "#;
        let diags = AiIntegrityLinter::lint_source(Path::new("banner.rs"), src, LanguageKind::Rust);
        let swallows: Vec<_> = diags.iter().filter(|d| d.code == "AI_SILENT_ERROR_SWALLOW").collect();
        assert_eq!(swallows.len(), 1, "Solo file.flush() debe disparar AI_SILENT_ERROR_SWALLOW: {:?}", swallows);
        assert_eq!(swallows[0].line, 6);
    }
}

//! Motor de Auditoría Estática para Python (`.py` / `.pyw`).
//! Reemplaza chequeos críticos de Ruff + Bandit + sintaxis básica en Rust puro (0 ms):
//! - Mezcla de tabs y espacios (`PY_MIXED_INDENT`)
//! - Paréntesis / corchetes / llaves desbalanceados (`PY_SYNTAX_UNBALANCED`)
//! - Argumentos por defecto mutables `def f(x=[])` / `x={}` (`PY_MUTABLE_DEFAULT_ARG`)
//! - `except:` desnudo o `except Exception: pass` silencioso (`PY_BARE_EXCEPT`)
//! - `eval`/`exec`/`pickle.load`/`yaml.load` inseguro/`subprocess(..., shell=True)`/`os.system` (`PY_UNSAFE_EXEC_OR_EVAL`)
//! - Inyección SQL por f-string / `%` / `.format()` en `.execute(...)` (`PY_SQL_STRING_INJECTION`)
//! - Bloqueos síncronos (`time.sleep`, `requests.`) dentro de `async def` (`PY_BLOCKING_IN_ASYNC`)
//! - `open(...)` fuera de administrador de contexto `with` (`PY_UNCLOSED_FILE_OPEN`)

use std::path::Path;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};

pub struct PythonLinter;

impl PythonLinter {
    pub fn lint_source(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let (clean_lines, unclosed_delims) = sanitize_and_check_delims(content);

        // 1. Delimitadores desbalanceados (cierre sin abrir o apertura sin cerrar)
        for (line_num, col, msg) in unclosed_delims {
            diags.push(UnifiedDiagnostic::new(
                "python",
                "PY_SYNTAX_UNBALANCED",
                path,
                line_num,
                col,
                msg,
                DiagnosticSeverity::Error,
            ));
        }

        // 2. Mezcla de tabuladores y espacios al inicio de línea
        let mut saw_tab_indent = false;
        let mut saw_space_indent = false;
        let mut first_tab_line = 0u32;

        for (idx, line) in content.lines().enumerate() {
            let line_num = (idx + 1) as u32;
            if clean_lines.get(idx).is_none_or(|c| c.trim().is_empty()) {
                continue;
            }
            let leading: String = line.chars().take_while(|c| *c == ' ' || *c == '\t').collect();
            if leading.contains('\t') && leading.contains(' ') {
                diags.push(UnifiedDiagnostic::new(
                    "python",
                    "PY_MIXED_INDENT",
                    path,
                    line_num,
                    1,
                    "Mezcla de tabuladores y espacios en la indentación de la misma línea (IndentationError/TabError).",
                    DiagnosticSeverity::Error,
                ));
            }
            if leading.contains('\t') {
                if !saw_tab_indent {
                    first_tab_line = line_num;
                }
                saw_tab_indent = true;
            } else if leading.contains(' ') {
                saw_space_indent = true;
            }
        }
        if saw_tab_indent && saw_space_indent {
            diags.push(
                UnifiedDiagnostic::new(
                    "python",
                    "PY_MIXED_INDENT",
                    path,
                    first_tab_line.max(1),
                    1,
                    "Archivo Python mezcla tabuladores y espacios entre distintos bloques.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Estandarice todo el archivo a 4 espacios (PEP 8)."),
            );
        }

        // 3. Reglas semánticas línea a línea sobre código sanitizado + original
        let orig_lines: Vec<&str> = content.lines().collect();
        let mut in_async_def = false;
        let mut async_def_indent = 0usize;
        let mut async_def_line = 0u32;
        let mut async_def_name = String::new();
        let mut async_def_uses_await = false;
        let mut async_def_is_stub = true;
        let mut pending_bare_except_line: Option<u32> = None;
        let mut loop_vars: Vec<(usize, String)> = Vec::new();

        for (idx, clean) in clean_lines.iter().enumerate() {
            let line_num = (idx + 1) as u32;
            let trimmed = clean.trim();
            let orig = orig_lines.get(idx).copied().unwrap_or("");
            let orig_trimmed = orig.trim();
            let indent = orig.len() - orig.trim_start().len();

            if let Some(ex_line) = pending_bare_except_line.take()
                && trimmed == "pass"
                && !orig_trimmed.contains('#')
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "PY_BARE_EXCEPT",
                        path,
                        ex_line,
                        1,
                        "`except Exception: pass` silencia errores inesperados sin logging ni comentario justificativo.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Capture excepciones concretas o registre el fallo antes de continuar."),
                );
            }

            if trimmed.is_empty() {
                continue;
            }

            // Cerrar loop_vars al salir de su indentación
            loop_vars.retain(|(l_indent, _)| indent > *l_indent);

            if in_async_def && indent <= async_def_indent {
                if !async_def_uses_await && !async_def_is_stub {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "python",
                            "PY_UNUSED_ASYNC",
                            path,
                            async_def_line,
                            1,
                            format!("Función `async def {}` nunca usa `await`, `async for` ni `async with` (Ruff RUF029).", async_def_name),
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Elimine `async` si es síncrona o use operaciones `await` reales."),
                    );
                }
                in_async_def = false;
            }

            // async def scope
            if let Some(after_async_def) = trimmed.strip_prefix("async def ") {
                in_async_def = true;
                async_def_indent = indent;
                async_def_line = line_num;
                async_def_name = after_async_def
                    .split('(')
                    .next()
                    .unwrap_or("fn")
                    .trim()
                    .to_string();
                async_def_uses_await = false;
                async_def_is_stub = true;
            } else if in_async_def {
                if trimmed != "pass" && trimmed != "..." && !trimmed.starts_with("raise ") {
                    async_def_is_stub = false;
                }
                if trimmed.contains("await ")
                    || trimmed.contains("async for ")
                    || trimmed.contains("async with ")
                    || trimmed.starts_with("yield ")
                    || trimmed == "yield"
                {
                    async_def_uses_await = true;
                }
            }

            // Captura de variable de bucle en lambda (Ruff Bugbear B023)
            if let Some(after_for) = trimmed.strip_prefix("for ")
                && let Some(in_pos) = after_for.find(" in ")
            {
                let target = after_for[..in_pos].trim();
                for var in target.split(',') {
                    let v = var.trim().trim_matches(|c| c == '(' || c == ')');
                    if !v.is_empty()
                        && v != "_"
                        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        loop_vars.push((indent, v.to_string()));
                    }
                }
            } else if !loop_vars.is_empty()
                && let Some(lam_pos) = trimmed.find("lambda")
                && let Some(colon_rel) = trimmed[lam_pos..].find(':')
            {
                let lam_params = &trimmed[lam_pos + "lambda".len()..lam_pos + colon_rel];
                let lam_body = &trimmed[lam_pos + colon_rel + 1..];
                for (_, lv) in &loop_vars {
                    let bound_as_default = lam_params.contains(&format!("{lv}="))
                        || lam_params.contains(&format!("{lv} ="));
                    if !bound_as_default && has_py_ident(lam_body, lv) {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "python",
                                "PY_LOOP_VAR_CAPTURE",
                                path,
                                line_num,
                                1,
                                format!("`lambda` dentro de bucle captura variable `{lv}` por referencia tardía (Bugbear B023)."),
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion(format!("Vincule por valor como argumento por defecto: `lambda {lv}={lv}: ...`")),
                        );
                        break;
                    }
                }
            }

            // a) Argumento por defecto mutable `def foo(a=[], b={})`
            if (trimmed.starts_with("def ") || trimmed.starts_with("async def "))
                && let (Some(op), Some(cl)) = (trimmed.find('('), trimmed.rfind(')'))
                && cl > op
            {
                let params = &trimmed[op + 1..cl];
                let compact: String = params.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.contains("=[]") || compact.contains("={}") {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "python",
                            "PY_MUTABLE_DEFAULT_ARG",
                            path,
                            line_num,
                            1,
                            "Argumento por defecto mutable (`=[]` o `={}`) se comparte entre todas las llamadas en Python.",
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Use `None` por defecto e inicialice `if param is None: param = []` dentro de la función."),
                    );
                }
            }

            // b) `except:` desnudo (atrapa SystemExit / KeyboardInterrupt)
            if trimmed == "except:" || trimmed.starts_with("except: ") {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "PY_BARE_EXCEPT",
                        path,
                        line_num,
                        1,
                        "Uso de `except:` desnudo captura `KeyboardInterrupt`, `SystemExit` y oculta bugs graves.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Capture una excepción específica como `except (ValueError, OSError):`."),
                );
            } else if trimmed == "except Exception:" || trimmed.starts_with("except Exception as ") {
                pending_bare_except_line = Some(line_num);
            }

            // c) Ejecución dinámica / deserialización insegura
            if has_call_named(trimmed, "eval") || has_call_named(trimmed, "exec") {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "PY_UNSAFE_EXEC_OR_EVAL",
                        path,
                        line_num,
                        1,
                        "Ejecución dinámica `eval()` / `exec()` conlleva riesgo crítico de RCE si alcanza datos externos.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Use `ast.literal_eval()` o despacho explícito de funciones."),
                );
            }

            if trimmed.contains("pickle.loads(") || trimmed.contains("pickle.load(") {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "PY_UNSAFE_EXEC_OR_EVAL",
                        path,
                        line_num,
                        1,
                        "Deserialización `pickle.load(s)` permite ejecución arbitraria de código ante entrada no confiable.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Use JSON, MessagePack o un formato sin ejecución de opcodes."),
                );
            }

            if trimmed.contains("yaml.load(") && !trimmed.contains("SafeLoader") && !trimmed.contains("CSafeLoader") {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "PY_UNSAFE_EXEC_OR_EVAL",
                        path,
                        line_num,
                        1,
                        "`yaml.load(...)` sin `SafeLoader` permite instanciar objetos arbitrarios.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Reemplace con `yaml.safe_load(...)`."),
                );
            }

            if (trimmed.contains("subprocess.") && trimmed.contains("shell=True"))
                || trimmed.contains("os.system(")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "PY_UNSAFE_EXEC_OR_EVAL",
                        path,
                        line_num,
                        1,
                        "Ejecución vía shell (`shell=True` u `os.system`) expone inyección de comandos.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Pase lista de argumentos `[cmd, arg1]` con `shell=False`."),
                );
            }

            if trimmed.contains("marshal.loads(")
                || trimmed.contains("marshal.load(")
                || ((trimmed.contains("hashlib.md5(") || trimmed.contains("hashlib.sha1("))
                    && !trimmed.contains("usedforsecurity=False"))
                || (trimmed.contains(".extractall(")
                    && !trimmed.contains("filter="))
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "PY_WEAK_CRYPTO_OR_TARFILE",
                        path,
                        line_num,
                        1,
                        "Patrón inseguro Bandit (`hashlib.md5/sha1` sin `usedforsecurity=False`, `marshal.load`, o `extractall` sin `filter=`).",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Use `hashlib.sha256`, `filter='data'` en `tarfile.extractall`, o formato seguro."),
                );
            }

            // d) SQL dinámico en .execute(...) sobre texto original (preservando f-strings / formatos)
            if let Some(exec_pos) = orig_trimmed.find(".execute(")
                && !orig_trimmed.starts_with('#')
            {
                let after = &orig_trimmed[exec_pos + ".execute(".len()..];
                let upper = after.to_ascii_uppercase();
                let has_sql = upper.contains("SELECT ")
                    || upper.contains("INSERT ")
                    || upper.contains("UPDATE ")
                    || upper.contains("DELETE ");
                let is_interp = after.trim_start().starts_with("f\"")
                    || after.trim_start().starts_with("f'")
                    || after.contains(".format(")
                    || after.contains("\" % ")
                    || after.contains("' % ")
                    || after.contains(" + ");
                if has_sql && is_interp {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "python",
                            "PY_SQL_STRING_INJECTION",
                            path,
                            line_num,
                            1,
                            "Posible inyección SQL en `.execute(...)` usando f-string, `.format()`, `%` o concatenación `+`.",
                            DiagnosticSeverity::Security,
                        )
                        .with_suggestion("Use parámetros enlazados: `cursor.execute(\"SELECT ... WHERE id = ?\", (val,))`."),
                    );
                }
            }

            // e) I/O o sleep bloqueante dentro de async def
            if in_async_def
                && (trimmed.contains("time.sleep(")
                    || trimmed.contains("requests.get(")
                    || trimmed.contains("requests.post("))
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "PY_BLOCKING_IN_ASYNC",
                        path,
                        line_num,
                        1,
                        "Llamada bloqueante (`time.sleep` o `requests.*`) dentro de `async def` congela el event loop.",
                        DiagnosticSeverity::Performance,
                    )
                    .with_suggestion("Use `await asyncio.sleep(...)` o `httpx.AsyncClient` / `aiohttp`."),
                );
            }

            // f) `open(...)` sin `with`
            if !trimmed.starts_with("with ")
                && !trimmed.starts_with("async with ")
                && !trimmed.contains("with open(")
                && has_call_named(trimmed, "open")
                && trimmed.contains('=')
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "python",
                        "PY_UNCLOSED_FILE_OPEN",
                        path,
                        line_num,
                        1,
                        "Archivo abierto con `open(...)` fuera de un bloque `with`: riesgo de fuga de descriptor.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Use `with open(...) as f:` para cierre determinista."),
                );
            }
        }

        if in_async_def && !async_def_uses_await && !async_def_is_stub {
            diags.push(
                UnifiedDiagnostic::new(
                    "python",
                    "PY_UNUSED_ASYNC",
                    path,
                    async_def_line,
                    1,
                    format!("Función `async def {}` nunca usa `await`, `async for` ni `async with` (Ruff RUF029).", async_def_name),
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Elimine `async` si es síncrona o use operaciones `await` reales."),
            );
        }

        diags
    }
}

fn has_py_ident(code: &str, ident: &str) -> bool {
    let bytes = code.as_bytes();
    let ilen = ident.len();
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find(ident) {
        let abs = pos + rel;
        let left_ok = abs == 0
            || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_' || bytes[abs - 1] == b'.');
        let right = abs + ilen;
        let right_ok = right >= bytes.len() || !(bytes[right].is_ascii_alphanumeric() || bytes[right] == b'_');
        if left_ok && right_ok {
            return true;
        }
        pos = abs + ilen;
    }
    false
}

fn has_call_named(line: &str, func: &str) -> bool {
    let needle = format!("{func}(");
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = line[pos..].find(&needle) {
        let abs = pos + rel;
        let prev_is_ident_or_dot = abs > 0
            && (bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_' || bytes[abs - 1] == b'.');
        if !prev_is_ident_or_dot {
            return true;
        }
        pos = abs + needle.len();
    }
    false
}

/// Sanitiza comentarios `#` y strings (incluyendo `'''` y `"""`), y verifica balanceo de `()[]{}`.
pub(crate) fn sanitize_and_check_delims(content: &str) -> (Vec<String>, Vec<(u32, u32, String)>) {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut clean = String::with_capacity(len);
    let mut stack: Vec<(u8, u32, u32)> = Vec::new();
    let mut errors: Vec<(u32, u32, String)> = Vec::new();

    let mut i = 0usize;
    let mut line = 1u32;
    let mut col = 1u32;

    while i < len {
        // Comentario # hasta fin de línea
        if bytes[i] == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Triple string ''' o """
        if i + 2 < len
            && ((bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"')
                || (bytes[i] == b'\'' && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\''))
        {
            let q = bytes[i];
            clean.push_str("\"\"");
            i += 3;
            col += 3;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        clean.push('\n');
                        line += 1;
                        col = 1;
                    } else {
                        col += 2;
                    }
                    i += 2;
                } else if i + 2 < len && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    i += 3;
                    col += 3;
                    break;
                } else {
                    if bytes[i] == b'\n' {
                        clean.push('\n');
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
            }
            continue;
        }

        // String simple '...' o "..."
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            clean.push(q as char);
            i += 1;
            col += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        clean.push('\n');
                        line += 1;
                        col = 1;
                    } else {
                        col += 2;
                    }
                    i += 2;
                } else if bytes[i] == q {
                    clean.push(q as char);
                    i += 1;
                    col += 1;
                    break;
                } else if bytes[i] == b'\n' {
                    // Fin de línea en string simple sin triple comilla
                    clean.push('\n');
                    line += 1;
                    col = 1;
                    i += 1;
                    break;
                } else {
                    i += 1;
                    col += 1;
                }
            }
            continue;
        }

        match bytes[i] {
            b'(' | b'[' | b'{' => stack.push((bytes[i], line, col)),
            b')' | b']' | b'}' => {
                let expected_open = match bytes[i] {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                match stack.pop() {
                    Some((open, _, _)) if open == expected_open => {}
                    Some((open, o_line, _)) => {
                        errors.push((
                            line,
                            col,
                            format!(
                                "Delimitador de cierre `{}` no coincide con `{}` abierto en línea {}.",
                                bytes[i] as char, open as char, o_line
                            ),
                        ));
                    }
                    None => {
                        errors.push((
                            line,
                            col,
                            format!("Delimitador `{}` sin apertura correspondiente.", bytes[i] as char),
                        ));
                    }
                }
            }
            _ => {}
        }

        let ch = content[i..].chars().next().unwrap();
        clean.push(ch);
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
        i += ch.len_utf8();
    }

    if let Some((open, o_line, o_col)) = stack.last().copied() {
        errors.push((
            o_line,
            o_col,
            format!("Delimitador `{}` abierto en línea {} nunca se cierra.", open as char, o_line),
        ));
    }

    (clean.lines().map(|s| s.to_string()).collect(), errors)
}

//! Motor de Auditoría para SQL, Shell/PowerShell/Batch, YAML/GitHub Actions y Dockerfiles.

use std::collections::HashMap;
use std::path::Path;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};

pub struct SqlLinter;
pub struct ShellLinter;
pub struct DevOpsLinter;

impl SqlLinter {
    pub fn lint_source(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let stmts = split_sql_statements(content);

        for (start_line, stmt) in stmts {
            let norm = collapse_whitespace(&stmt);
            let upper = norm.to_ascii_uppercase();
            if upper.is_empty() {
                continue;
            }

            if (upper.starts_with("DELETE FROM ") || upper.starts_with("DELETE "))
                && !contains_sql_kw(&upper, "WHERE")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "sql",
                        "SQL_UNBOUNDED_MUTATION",
                        path,
                        start_line,
                        1,
                        "Sentencia `DELETE` sin cláusula `WHERE` borrará toda la tabla.",
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Agregue `WHERE ...` o use `TRUNCATE TABLE` explícitamente si es intencional."),
                );
            } else if upper.starts_with("UPDATE ")
                && contains_sql_kw(&upper, "SET")
                && !contains_sql_kw(&upper, "WHERE")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "sql",
                        "SQL_UNBOUNDED_MUTATION",
                        path,
                        start_line,
                        1,
                        "Sentencia `UPDATE` sin cláusula `WHERE` modificará todas las filas de la tabla.",
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Restrinja la actualización con una condición `WHERE`."),
                );
            }

            if (upper.contains("DROP TABLE ") || upper.contains("DROP DATABASE "))
                && !upper.contains("IF EXISTS")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "sql",
                        "SQL_DESTRUCTIVE_DDL",
                        path,
                        start_line,
                        1,
                        "DDL destructivo (`DROP TABLE/DATABASE`) sin `IF EXISTS`.",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Use `DROP TABLE IF EXISTS ...` y valide respaldos en migraciones."),
                );
            }

            if upper.contains("SELECT * FROM ") {
                diags.push(
                    UnifiedDiagnostic::new(
                        "sql",
                        "SQL_SELECT_STAR",
                        path,
                        start_line,
                        1,
                        "`SELECT * FROM` acopla el esquema y degrada caché/E/S de red.",
                        DiagnosticSeverity::Performance,
                    )
                    .with_suggestion("Proyecte explícitamente solo las columnas necesarias."),
                );
            }

            if (upper.contains("EXECUTE IMMEDIATE ") || upper.contains("EXEC(") || upper.contains("SP_EXECUTESQL"))
                && (stmt.contains('+') || stmt.contains("||"))
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "sql",
                        "SQL_DYNAMIC_EXEC_RISK",
                        path,
                        start_line,
                        1,
                        "SQL dinámico concatenado en `EXEC`/`EXECUTE IMMEDIATE`: alto riesgo de SQL injection.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Use consultas parametrizadas."),
                );
            }
        }

        diags
    }
}

impl ShellLinter {
    pub fn lint_shell(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let lines: Vec<&str> = content.lines().collect();
        let non_empty_code: Vec<(u32, &str)> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| {
                let t = l.trim();
                if t.is_empty() || t.starts_with('#') {
                    None
                } else {
                    Some(((i + 1) as u32, t))
                }
            })
            .collect();

        let has_strict = non_empty_code.iter().any(|(_, t)| {
            t.contains("set -euo pipefail")
                || t.contains("set -eu")
                || t.contains("set -e")
        });
        if non_empty_code.len() >= 5 && !has_strict {
            diags.push(
                UnifiedDiagnostic::new(
                    "shell",
                    "SH_MISSING_STRICT_MODE",
                    path,
                    1,
                    1,
                    "Script Shell sin modo estricto (`set -euo pipefail` o `set -e`): continuará ejecutando tras errores.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Agregue `set -euo pipefail` debajo del shebang `#!/usr/bin/env bash`."),
            );
        }

        for (line_num, t) in &non_empty_code {
            let lower = t.to_ascii_lowercase();
            if (lower.contains("curl ") || lower.contains("wget "))
                && (lower.contains("| bash") || lower.contains("| sh") || lower.contains("|bash") || lower.contains("|sh"))
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "shell",
                        "SH_PIPE_TO_SHELL",
                        path,
                        *line_num,
                        1,
                        "Descarga remota canalizada directamente a shell (`curl/wget ... | sh|bash`).",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Descargue el script, verifique su checksum SHA-256 e inspeccione antes de ejecutar."),
                );
            }

            if (t.contains("rm -rf ") || t.contains("rm -fr "))
                && (t.contains(" $") || t.contains(" /$") || t.ends_with(" /"))
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "shell",
                        "SH_UNQUOTED_RM_RF",
                        path,
                        *line_num,
                        1,
                        "`rm -rf` con variable sin comillas (`$VAR`) o ruta raíz puede borrar el sistema si la variable está vacía.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Use `rm -rf \"${VAR:?var requerida}/subruta\"` con validación explícita."),
                );
            }

            if (t.starts_with("eval ") || t.contains("; eval ")) && t.contains('$') {
                diags.push(
                    UnifiedDiagnostic::new(
                        "shell",
                        "SH_UNSAFE_EVAL",
                        path,
                        *line_num,
                        1,
                        "`eval` sobre variables en Bash facilita inyección de comandos.",
                        DiagnosticSeverity::Security,
                    ),
                );
            }
        }

        diags
    }

    pub fn lint_powershell(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let mut code_lines = 0usize;
        let has_error_stop = content.contains("$ErrorActionPreference")
            && content.to_ascii_lowercase().contains("stop");
        let has_try_catch = content.contains("try {") || content.contains("try{");

        for (idx, line) in content.lines().enumerate() {
            let line_num = (idx + 1) as u32;
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            code_lines += 1;
            let lower = t.to_ascii_lowercase();

            if lower.starts_with("iex ")
                || lower.contains(" iex ")
                || lower.contains("| iex")
                || lower.contains("invoke-expression")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "powershell",
                        "PS_UNSAFE_IEX",
                        path,
                        line_num,
                        1,
                        "Uso de `Invoke-Expression` (`iex`) permite ejecución arbitraria de strings.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Invoque comandos o bloques `& $cmd @args` parametrizados en lugar de `Invoke-Expression`."),
                );
            }

            if lower.contains("convertto-securestring") && lower.contains("-asplaintext") {
                diags.push(
                    UnifiedDiagnostic::new(
                        "powershell",
                        "PS_PLAINTEXT_SECURESTRING",
                        path,
                        line_num,
                        1,
                        "`ConvertTo-SecureString -AsPlainText` expone secretos en memoria/código.",
                        DiagnosticSeverity::Security,
                    ),
                );
            }

            check_protected_registry_write("powershell", path, &lower, line_num, &mut diags);
        }

        if code_lines >= 8 && !has_error_stop && !has_try_catch {
            diags.push(
                UnifiedDiagnostic::new(
                    "powershell",
                    "PS_MISSING_ERROR_STOP",
                    path,
                    1,
                    1,
                    "Script PowerShell sin `$ErrorActionPreference = \"Stop\"` ni `try/catch`: errores no terminantes pasan inadvertidos.",
                    DiagnosticSeverity::Warning,
                ),
            );
        }

        diags
    }

    pub fn lint_batch(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let line_num = (idx + 1) as u32;
            let t = line.trim();
            let lower = t.to_ascii_lowercase();
            if lower.starts_with("rem ") || lower.starts_with("::") || t.is_empty() {
                continue;
            }
            if (lower.contains("del /") || lower.contains("rmdir /s"))
                && lower.contains('%')
                && !lower.contains("\"%")
            {
                diags.push(
                    UnifiedDiagnostic::new(
                        "batch",
                        "BAT_UNSAFE_DELETE",
                        path,
                        line_num,
                        1,
                        "Comando destructivo `del`/`rmdir` con variable `%...%` sin comillas.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Valide con `if defined VAR` y envuelva rutas en comillas."),
                );
            }

            check_protected_registry_write("batch", path, &lower, line_num, &mut diags);
        }
        diags
    }
}

/// SUG-087: Detecta escrituras directas en claves del registro propiedad de SYSTEM/TrustedInstaller.
fn check_protected_registry_write(
    lang: &'static str,
    path: &Path,
    lower: &str,
    line_num: u32,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    let is_reg_write = lower.contains("set-itemproperty")
        || lower.contains("new-itemproperty")
        || lower.contains("remove-itemproperty")
        || lower.contains("reg add")
        || lower.contains("reg delete");
    if !is_reg_write {
        return;
    }
    const PROTECTED_SUBTREES: &[&str] = &[
        "\\power\\user\\powerschemes",
        "\\services\\trustedinstaller",
        "hklm:\\sam",
        "hklm\\sam",
        "hklm:\\security",
        "hklm\\security",
    ];
    if PROTECTED_SUBTREES.iter().any(|sub| lower.contains(sub)) {
        diags.push(
            UnifiedDiagnostic::new(
                lang,
                "PS_SYSTEM_PROTECTED_REGISTRY_WRITE",
                path,
                line_num,
                1,
                "Escritura directa en clave del Registro propiedad de `SYSTEM`/`TrustedInstaller`: fallará con `Access denied` incluso como Administrador.",
                DiagnosticSeverity::Warning,
            )
            .with_suggestion("Use la CLI soportada por Windows (ej. `powercfg`) o ejecute el cambio mediante tarea programada bajo `NT AUTHORITY\\SYSTEM`."),
        );
    }
}

impl DevOpsLinter {
    pub fn lint_yaml(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let norm_path = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        let is_gha = norm_path.contains("/.github/workflows/")
            || (content.contains("jobs:") && content.contains("uses:"));

        // Rastrea claves por nivel de indentación dentro del bloque activo
        let mut scope_keys: HashMap<usize, Vec<String>> = HashMap::new();
        let mut in_gha_run_block = false;
        let mut gha_run_indent = 0usize;

        // Estado zizmor para GitHub Actions
        let mut gha_has_top_permissions = false;
        let mut in_top_permissions_block = false;
        let mut gha_has_pr_target = false;
        let mut gha_checkout_step_line: Option<u32> = None;
        let mut gha_checkout_indent: usize = 0;
        let mut gha_checkout_has_persist_false = false;
        let mut gha_checkout_refs_pr_head = false;

        for (idx, line) in content.lines().enumerate() {
            let line_num = (idx + 1) as u32;
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }

            let leading: String = line.chars().take_while(|c| *c == ' ' || *c == '\t').collect();
            if leading.contains('\t') {
                diags.push(
                    UnifiedDiagnostic::new(
                        "yaml",
                        "YAML_TAB_INDENT",
                        path,
                        line_num,
                        1,
                        "Indentación con tabulador `\\t` inválida según especificación YAML 1.2.",
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Reemplace los tabuladores por espacios."),
                );
            }

            let indent = leading.len();
            let trimmed = line.trim();

            if in_gha_run_block && indent <= gha_run_indent {
                in_gha_run_block = false;
            }
            if in_top_permissions_block && indent == 0 {
                in_top_permissions_block = false;
            }
            if let Some(co_line) = gha_checkout_step_line
                && (indent < gha_checkout_indent
                    || (indent == gha_checkout_indent && trimmed.starts_with("- ")))
            {
                if !gha_checkout_has_persist_false {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "yaml",
                            "DEVOPS_GHA_CHECKOUT_PERSIST_CREDS",
                            path,
                            co_line,
                            1,
                            "`actions/checkout` sin `persist-credentials: false` deja el `GITHUB_TOKEN` expuesto en `.git/config`.",
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Agregue `with: { persist-credentials: false }` en el paso `actions/checkout`."),
                    );
                }
                if gha_has_pr_target && gha_checkout_refs_pr_head {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "yaml",
                            "DEVOPS_GHA_PR_TARGET_CHECKOUT",
                            path,
                            co_line,
                            1,
                            "Combinación crítica: `pull_request_target` haciendo `actions/checkout` del head del PR (riesgo RCE pwn-request).",
                            DiagnosticSeverity::Security,
                        )
                        .with_suggestion("Evite hacer checkout de código no confiable bajo `pull_request_target`; use `pull_request` con permisos de solo lectura."),
                    );
                }
                gha_checkout_step_line = None;
                gha_checkout_has_persist_false = false;
                gha_checkout_refs_pr_head = false;
            }

            if trimmed.starts_with("---"){
                scope_keys.clear();
                continue;
            }

            // Limpiar scopes más profundos cuando la indentación retrocede
            scope_keys.retain(|&k_indent, _| k_indent <= indent);

            let (effective_indent, key_candidate) = if let Some(after_dash) = trimmed.strip_prefix("- ") {
                // Nuevo elemento de lista reinicia las claves de ese objeto hijo (nivel indent + 2)
                scope_keys.retain(|&k_indent, _| k_indent < indent + 2);
                (indent + 2, after_dash.trim_start())
            } else {
                (indent, trimmed)
            };

            if let Some(colon_pos) = key_candidate.find(':') {
                let key = key_candidate[..colon_pos].trim();
                let is_mapping_key = !key.is_empty()
                    && !key.contains(' ')
                    && (key_candidate.len() == colon_pos + 1
                        || key_candidate
                            .as_bytes()
                            .get(colon_pos + 1)
                            .is_some_and(|b| b.is_ascii_whitespace()));
                if is_mapping_key {
                    let keys_at_level = scope_keys.entry(effective_indent).or_default();
                    if keys_at_level.iter().any(|k| k == key) {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "yaml",
                                "YAML_DUPLICATE_KEY",
                                path,
                                line_num,
                                1,
                                format!("Clave YAML duplicada `{}` en el mismo nivel de mapeo.", key),
                                DiagnosticSeverity::Error,
                            )
                            .with_suggestion("Combine o elimine la clave repetida (la segunda sobrescribe silenciosamente a la primera)."),
                        );
                    } else {
                        keys_at_level.push(key.to_string());
                    }
                }
            }

            if is_gha {
                let lower_t = trimmed.to_ascii_lowercase();
                if lower_t.contains("pull_request_target") {
                    gha_has_pr_target = true;
                }
                if indent == 0 && (trimmed == "permissions:" || trimmed.starts_with("permissions:")) {
                    gha_has_top_permissions = true;
                    if lower_t.contains("write-all") {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "yaml",
                                "DEVOPS_GHA_EXCESSIVE_PERMISSIONS",
                                path,
                                line_num,
                                1,
                                "`permissions: write-all` otorga escritura total al `GITHUB_TOKEN` en todo el workflow.",
                                DiagnosticSeverity::Security,
                            )
                            .with_suggestion("Declare `permissions: {}` o `contents: read` en la raíz y eleve solo por job."),
                        );
                    } else if trimmed == "permissions:" {
                        in_top_permissions_block = true;
                    }
                } else if in_top_permissions_block && lower_t.contains(": write") {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "yaml",
                            "DEVOPS_GHA_EXCESSIVE_PERMISSIONS",
                            path,
                            line_num,
                            1,
                            format!("Permiso de escritura global `{}` a nivel workflow (principio de mínimo privilegio).", trimmed),
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Restrinja permisos globales a `read` y asigne `write` únicamente al job específico."),
                    );
                }

                if gha_checkout_step_line.is_some() {
                    if lower_t.contains("persist-credentials:") && lower_t.contains("false") {
                        gha_checkout_has_persist_false = true;
                    }
                    if lower_t.starts_with("ref:")
                        && (lower_t.contains("pull_request.head") || lower_t.contains("head_ref"))
                    {
                        gha_checkout_refs_pr_head = true;
                    }
                }

                if let Some(uses_pos) = trimmed.find("uses:") {
                    let val = trimmed[uses_pos + "uses:".len()..].trim().trim_matches('"').trim_matches('\'');
                    if val.to_ascii_lowercase().starts_with("actions/checkout@") {
                        gha_checkout_step_line = Some(line_num);
                        gha_checkout_indent = indent;
                        gha_checkout_has_persist_false = false;
                        gha_checkout_refs_pr_head = false;
                    }
                    if val.ends_with("@main") || val.ends_with("@master") || val.ends_with("@latest") {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "yaml",
                                "DEVOPS_UNPINNED_ACTION",
                                path,
                                line_num,
                                1,
                                format!("GitHub Action sin versión fija (`{}`): riesgo de supply-chain.", val),
                                DiagnosticSeverity::Security,
                            )
                            .with_suggestion("Fije la acción a un SHA de commit de 40 caracteres o versión tag inmutable."),
                        );
                    }
                }

                if trimmed.starts_with("run:") || trimmed.starts_with("- run:") {
                    if is_unsafe_gha_expr(trimmed) {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "yaml",
                                "DEVOPS_GHA_SCRIPT_INJECTION",
                                path,
                                line_num,
                                1,
                                "Interpolación directa de `${{ github.event.* }}` dentro de `run:` permite inyección shell.",
                                DiagnosticSeverity::Security,
                            )
                            .with_suggestion("Pase la expresión mediante `env:` y léala como `\"$ENV_VAR\"`."),
                        );
                    }
                    if trimmed.ends_with('|') || trimmed.ends_with('>') || trimmed.ends_with("run:") {
                        in_gha_run_block = true;
                        gha_run_indent = indent;
                    }
                } else if in_gha_run_block && is_unsafe_gha_expr(trimmed) {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "yaml",
                            "DEVOPS_GHA_SCRIPT_INJECTION",
                            path,
                            line_num,
                            1,
                            "Interpolación directa de `${{ github.event.* }}` en bloque `run:` expone el runner a inyección.",
                            DiagnosticSeverity::Security,
                        ),
                    );
                }
            }
        }

        if is_gha {
            if let Some(co_line) = gha_checkout_step_line {
                if !gha_checkout_has_persist_false {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "yaml",
                            "DEVOPS_GHA_CHECKOUT_PERSIST_CREDS",
                            path,
                            co_line,
                            1,
                            "`actions/checkout` sin `persist-credentials: false` deja el `GITHUB_TOKEN` expuesto en `.git/config`.",
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Agregue `with: { persist-credentials: false }` en el paso `actions/checkout`."),
                    );
                }
                if gha_has_pr_target && gha_checkout_refs_pr_head {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "yaml",
                            "DEVOPS_GHA_PR_TARGET_CHECKOUT",
                            path,
                            co_line,
                            1,
                            "Combinación crítica: `pull_request_target` haciendo `actions/checkout` del head del PR (riesgo RCE pwn-request).",
                            DiagnosticSeverity::Security,
                        )
                        .with_suggestion("Evite hacer checkout de código no confiable bajo `pull_request_target`; use `pull_request` con permisos de solo lectura."),
                    );
                }
            }

            if !gha_has_top_permissions {
                diags.push(
                    UnifiedDiagnostic::new(
                        "yaml",
                        "DEVOPS_GHA_EXCESSIVE_PERMISSIONS",
                        path,
                        1,
                        1,
                        "Workflow de GitHub Actions sin bloque `permissions:` explícito en la raíz (hereda permisos por defecto del repo).",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Declare `permissions: { contents: read }` en la raíz del workflow."),
                );
            }
        }

        diags
    }

    pub fn lint_dockerfile(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let mut final_stage_has_non_root = false;
        let mut seen_from = false;
        let mut last_from_line = 1u32;

        for (idx, line) in content.lines().enumerate() {
            let line_num = (idx + 1) as u32;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let upper = trimmed.to_ascii_uppercase();

            if upper.starts_with("FROM ") {
                seen_from = true;
                last_from_line = line_num;
                final_stage_has_non_root = false;
                let image = trimmed["FROM ".len()..].split_whitespace().next().unwrap_or("");
                let img_lower = image.to_ascii_lowercase();
                if img_lower != "scratch"
                    && (img_lower.ends_with(":latest") || (!img_lower.contains(':') && !img_lower.contains("@sha256:")))
                {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "docker",
                            "DOCKER_UNPINNED_LATEST",
                            path,
                            line_num,
                            1,
                            format!("Imagen base `{}` sin tag fijo ni digest `@sha256:` (builds no reproducibles).", image),
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Fije versión explícita, ej. `node:22-alpine` o digest SHA-256."),
                    );
                }
            } else if upper.starts_with("USER ") {
                let user_val = trimmed["USER ".len()..].trim();
                if user_val.eq_ignore_ascii_case("root") || user_val == "0" || user_val == "0:0" {
                    final_stage_has_non_root = false;
                    diags.push(
                        UnifiedDiagnostic::new(
                            "docker",
                            "DOCKER_ROOT_USER",
                            path,
                            line_num,
                            1,
                            "Contenedor configurado explícitamente con `USER root`.",
                            DiagnosticSeverity::Security,
                        ),
                    );
                } else {
                    final_stage_has_non_root = true;
                }
            } else if upper.starts_with("RUN ") {
                let low = trimmed.to_ascii_lowercase();
                if (low.contains("curl ") || low.contains("wget ")) && (low.contains("| sh") || low.contains("| bash")) {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "docker",
                            "DOCKER_PIPE_TO_SHELL",
                            path,
                            line_num,
                            1,
                            "Instalación `curl/wget | sh|bash` dentro de `RUN` sin verificación de integridad.",
                            DiagnosticSeverity::Security,
                        ),
                    );
                }
            } else if upper.starts_with("ADD ") && (trimmed.contains("http://") || trimmed.contains("https://")) {
                diags.push(
                    UnifiedDiagnostic::new(
                        "docker",
                        "DOCKER_ADD_REMOTE_OR_SECRET",
                        path,
                        line_num,
                        1,
                        "`ADD` desde URL remota no verifica checksums; prefiera `curl`/`RUN` verificado o `COPY` local.",
                        DiagnosticSeverity::Warning,
                    ),
                );
            } else if upper.starts_with("COPY ") {
                let low = trimmed.to_ascii_lowercase();
                if low.contains(".env") || low.contains(".pem") || low.contains("id_rsa") {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "docker",
                            "DOCKER_ADD_REMOTE_OR_SECRET",
                            path,
                            line_num,
                            1,
                            "Posible copia de secreto (`.env` / `.pem` / clave privada) dentro de la imagen Docker.",
                            DiagnosticSeverity::Security,
                        ),
                    );
                }
            }
        }

        if seen_from && !final_stage_has_non_root {
            diags.push(
                UnifiedDiagnostic::new(
                    "docker",
                    "DOCKER_ROOT_USER",
                    path,
                    last_from_line,
                    1,
                    "Dockerfile no define un `USER` no-root en la etapa final (ejecutará como root).",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Agregue `USER appuser` o `USER 10001:10001` en la etapa final."),
            );
        }

        diags
    }
}

fn is_unsafe_gha_expr(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    low.contains("${{")
        && (low.contains("github.event.issue.")
            || low.contains("github.event.pull_request.")
            || low.contains("github.event.comment.")
            || low.contains("github.head_ref"))
}

fn split_sql_statements(content: &str) -> Vec<(u32, String)> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut stmts = Vec::new();
    let mut curr = String::new();
    let mut start_line = 1u32;
    let mut line = 1u32;
    let mut i = 0usize;

    while i < len {
        // Comentario --
        if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Comentario /* ... */
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        // String '...'
        if bytes[i] == b'\'' {
            if curr.trim().is_empty() {
                start_line = line;
            }
            curr.push('\'');
            i += 1;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        curr.push_str("''");
                        i += 2;
                        continue;
                    }
                    curr.push('\'');
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b';' {
            if !curr.trim().is_empty() {
                stmts.push((start_line, std::mem::take(&mut curr)));
            } else {
                curr.clear();
            }
            i += 1;
            continue;
        }

        let ch = content[i..].chars().next().unwrap();
        if !ch.is_whitespace() && curr.trim().is_empty() {
            start_line = line;
        }
        curr.push(ch);
        if ch == '\n' {
            line += 1;
        }
        i += ch.len_utf8();
    }

    if !curr.trim().is_empty() {
        stmts.push((start_line, curr));
    }
    stmts
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn contains_sql_kw(upper_collapsed: &str, kw: &str) -> bool {
    upper_collapsed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == kw)
}

#[cfg(test)]
mod ps_registry_tests {
    use super::*;

    #[test]
    fn sug087_detecta_escritura_registro_system_en_ps_y_bat() {
        let ps = r#"
        $ErrorActionPreference = "Stop"
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes" -Name "ActivePowerScheme" -Value "abc"
        "#;
        let diags = ShellLinter::lint_powershell(Path::new("opt.ps1"), ps);
        assert!(diags.iter().any(|d| d.code == "PS_SYSTEM_PROTECTED_REGISTRY_WRITE"));

        let bat = "reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\TrustedInstaller /v Start /t REG_DWORD /d 4 /f\n";
        let bdiags = ShellLinter::lint_batch(Path::new("opt.bat"), bat);
        assert!(bdiags.iter().any(|d| d.code == "PS_SYSTEM_PROTECTED_REGISTRY_WRITE"));
    }
}

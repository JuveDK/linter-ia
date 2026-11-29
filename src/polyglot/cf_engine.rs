//! Auditor genérico de Cloudflare Workers (`worker.js`/`index.ts` + `wrangler.toml`/`wrangler.jsonc`).
//! Cero identificadores específicos de proyecto: valida bindings, CORS/OPTIONS, `try/catch`,
//! aislamiento de estado global e IO asíncrono sin `ctx.waitUntil`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};
use crate::polyglot::js_engine::WorkerAstSignals;

#[derive(Debug, Default, Clone)]
pub struct WranglerBindingsInfo {
    pub config_path: PathBuf,
    pub main_entry: Option<String>,
    pub name: Option<String>,
    pub compatibility_date: Option<String>,
    pub bindings: HashSet<String>,
    pub infra_bindings: HashSet<String>,
}

pub struct CfWorkerLinter;

impl CfWorkerLinter {
    /// Detecta si un archivo es configuración Wrangler.
    pub fn is_wrangler_config(path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "wrangler.toml" | "wrangler.jsonc" | "wrangler.json"
                )
            })
    }

    /// Audita directamente un archivo `wrangler.toml` / `wrangler.jsonc` / `wrangler.json`.
    pub fn lint_wrangler_file(path: &Path, content: &str) -> (Vec<UnifiedDiagnostic>, Option<WranglerBindingsInfo>) {
        let mut diags = Vec::new();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let info = if file_name.ends_with(".toml") {
            match toml::from_str::<toml::Value>(content) {
                Ok(val) => Some(Self::extract_from_toml(path, &val)),
                Err(e) => {
                    diags.push(UnifiedDiagnostic::new(
                        "cf",
                        "CF_WORKER_INTEGRITY",
                        path,
                        1,
                        1,
                        format!("Error de sintaxis en wrangler.toml: {}", e.message()),
                        DiagnosticSeverity::Error,
                    ));
                    None
                }
            }
        } else {
            let clean_json = strip_jsonc_comments(content);
            match serde_json::from_str::<serde_json::Value>(&clean_json) {
                Ok(val) => Some(Self::extract_from_json(path, &val)),
                Err(e) => {
                    diags.push(UnifiedDiagnostic::new(
                        "cf",
                        "CF_WORKER_INTEGRITY",
                        path,
                        e.line().max(1) as u32,
                        e.column().max(1) as u32,
                        format!("Error de sintaxis en {file_name}: {e}"),
                        DiagnosticSeverity::Error,
                    ));
                    None
                }
            }
        };

        if let Some(ref cfg) = info {
            if cfg.name.as_deref().is_none_or(|n| n.trim().is_empty()) {
                diags.push(UnifiedDiagnostic::new(
                    "cf",
                    "CF_WORKER_INTEGRITY",
                    path,
                    1,
                    1,
                    format!("Configuración '{file_name}' omite campo obligatorio `name` del Worker."),
                    DiagnosticSeverity::Warning,
                ));
            }
            if let Some(date) = &cfg.compatibility_date
                && !is_valid_compat_date(date)
            {
                diags.push(UnifiedDiagnostic::new(
                    "cf",
                    "CF_WORKER_INTEGRITY",
                    path,
                    1,
                    1,
                    format!("`compatibility_date = \"{date}\"` no cumple el formato `YYYY-MM-DD`."),
                    DiagnosticSeverity::Warning,
                ));
            }
            if let Some(main_rel) = &cfg.main_entry
                && path.exists()
                && let Some(dir) = path.parent()
            {
                let entry_path = dir.join(main_rel);
                if !entry_path.exists() {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "cf",
                            "CF_WORKER_INTEGRITY",
                            path,
                            1,
                            1,
                            format!("Punto de entrada `main = \"{main_rel}\"` declarado en Wrangler no existe en disco."),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Corrija la ruta `main` respecto al directorio del archivo Wrangler."),
                    );
                }
            }
        }

        (diags, info)
    }

    /// Busca un `wrangler.*` hermano o en el directorio padre del Worker.
    pub fn find_nearby_wrangler(worker_path: &Path) -> Option<WranglerBindingsInfo> {
        let mut cur = worker_path.parent()?.to_path_buf();
        for _ in 0..3 {
            for candidate_name in ["wrangler.toml", "wrangler.jsonc", "wrangler.json"] {
                let cand = cur.join(candidate_name);
                if cand.is_file()
                    && let Ok(text) = std::fs::read_to_string(&cand)
                {
                    let (_, info) = Self::lint_wrangler_file(&cand, &text);
                    if info.is_some() {
                        return info;
                    }
                }
            }
            if !cur.pop() {
                break;
            }
        }
        None
    }

    /// Evalúa las señales AST de un módulo Worker + opcionalmente su `wrangler.*` asociado.
    pub fn audit_worker_signals(
        worker_path: &Path,
        signals: &WorkerAstSignals,
        wrangler_opt: Option<&WranglerBindingsInfo>,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        if !signals.is_worker_module {
            return;
        }

        let (f_line, f_col) = signals.fetch_handler_loc.unwrap_or((1, 1));

        // 1. try/catch global obligatorio para evitar errores 1101 / 500 crudos en Cloudflare
        if !signals.fetch_has_top_try_catch {
            let (l, c) = signals.fetch_unwrapped_throwing_loc.unwrap_or((f_line, f_col));
            diags.push(
                UnifiedDiagnostic::new(
                    "cf",
                    "CF_WORKER_INTEGRITY",
                    worker_path,
                    l,
                    c,
                    "Handler `fetch()` de Cloudflare Worker sin `try/catch` global: excepciones no capturadas generan Error 1101 / 500 crudo.",
                    DiagnosticSeverity::Error,
                )
                .with_suggestion("Envuelva el flujo de `fetch()` en `try { ... } catch (err) { return Response.json({ error: ... }, { status: 500 }); }`."),
            );
        }

        // 2. CORS headers sin handler OPTIONS preflight
        if signals.uses_cors_headers && !signals.handles_options {
            diags.push(
                UnifiedDiagnostic::new(
                    "cf",
                    "CF_WORKER_INTEGRITY",
                    worker_path,
                    f_line,
                    f_col,
                    "Cloudflare Worker emite cabeceras `Access-Control-Allow-Origin` pero no maneja peticiones preflight `OPTIONS`.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Agregue `if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders });`."),
            );
        }

        // 3. Estado mutable de módulo mutado por request (contamina aislamientos entre clientes)
        for (var_name, l, c) in &signals.module_mutable_leaks {
            diags.push(
                UnifiedDiagnostic::new(
                    "cf",
                    "CF_WORKER_ISOLATE_STATE_LEAK",
                    worker_path,
                    *l,
                    *c,
                    format!("Variable mutable de módulo `{var_name}` modificada dentro de `fetch()`: fuga de estado entre peticiones en el mismo isolate."),
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Mantenga el estado por petición dentro de `fetch()` o persístalo en KV/D1/Durable Objects."),
            );
        }

        // 4. Promesas de I/O sin await ni ctx.waitUntil()
        for (op, l, c) in &signals.unawaited_worker_side_effects {
            diags.push(
                UnifiedDiagnostic::new(
                    "cf",
                    "CF_WORKER_UNWAITED_IO",
                    worker_path,
                    *l,
                    *c,
                    format!("Operación I/O `{op}(...)` en Worker sin `await` ni `ctx.waitUntil()`: Cloudflare puede cancelar el trabajo al retornar la Response."),
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Use `await ...` o envuelva la promesa en `ctx.waitUntil(...)`."),
            );
        }

        // 5. Cruce genérico de bindings `env.<BINDING>` vs `wrangler.*`
        if let Some(cfg) = wrangler_opt {
            let mut reported_missing = HashSet::new();
            for (binding, l, c) in &signals.env_bindings_used {
                if cfg.bindings.contains(binding) {
                    continue;
                }
                // No emitir falsos positivos por secretos configurados con `wrangler secret put`
                // salvo que parezca binding de infraestructura (*KV*, *DB*, *R2*, *BUCKET*, *DO*, *QUEUE*, *AI*)
                if looks_like_runtime_secret_name(binding) && !looks_like_infra_binding_name(binding) {
                    continue;
                }
                if reported_missing.insert(binding.clone()) {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "cf",
                            "CF_WORKER_INTEGRITY",
                            worker_path,
                            *l,
                            *c,
                            format!(
                                "Binding `env.{binding}` usado en el Worker no figura declarado en `{}`.",
                                cfg.config_path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("wrangler")
                            ),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion(format!(
                            "Declare `{binding}` en kv_namespaces/d1_databases/r2_buckets/vars o `wrangler secret put {binding}` si es un secreto."
                        )),
                    );
                }
            }
        }
    }

    fn extract_from_toml(path: &Path, val: &toml::Value) -> WranglerBindingsInfo {
        let json_approx = serde_json::to_value(val).unwrap_or(serde_json::Value::Null);
        Self::extract_from_json(path, &json_approx)
    }

    fn extract_from_json(path: &Path, val: &serde_json::Value) -> WranglerBindingsInfo {
        let mut info = WranglerBindingsInfo {
            config_path: path.to_path_buf(),
            ..Default::default()
        };

        info.name = val.get("name").and_then(|v| v.as_str()).map(|s| s.to_string());
        info.main_entry = val.get("main").and_then(|v| v.as_str()).map(|s| s.to_string());
        info.compatibility_date = val
            .get("compatibility_date")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        collect_bindings_from_section(val, &mut info);

        if let Some(envs) = val.get("env").and_then(|e| e.as_object()) {
            for (_env_name, env_val) in envs {
                collect_bindings_from_section(env_val, &mut info);
            }
        }

        info
    }
}

fn collect_bindings_from_section(sec: &serde_json::Value, info: &mut WranglerBindingsInfo) {
    let array_binding_sections = [
        ("kv_namespaces", "binding"),
        ("d1_databases", "binding"),
        ("r2_buckets", "binding"),
        ("services", "binding"),
        ("vectorize", "binding"),
        ("hyperdrive", "binding"),
        ("analytics_engine_datasets", "binding"),
        ("mtls_certificates", "binding"),
        ("secrets_store_secrets", "binding"),
        ("send_email", "name"),
        ("workflows", "binding"),
        ("dispatch_namespaces", "binding"),
    ];

    for (section, field) in array_binding_sections {
        if let Some(arr) = sec.get(section).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(b) = item.get(field).and_then(|v| v.as_str()) {
                    info.bindings.insert(b.to_string());
                    info.infra_bindings.insert(b.to_string());
                }
            }
        }
    }

    if let Some(do_arr) = sec
        .get("durable_objects")
        .and_then(|d| d.get("bindings"))
        .and_then(|v| v.as_array())
    {
        for item in do_arr {
            if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                info.bindings.insert(name.to_string());
                info.infra_bindings.insert(name.to_string());
            }
        }
    }

    if let Some(q_arr) = sec
        .get("queues")
        .and_then(|q| q.get("producers"))
        .and_then(|v| v.as_array())
    {
        for item in q_arr {
            if let Some(b) = item.get("binding").and_then(|v| v.as_str()) {
                info.bindings.insert(b.to_string());
                info.infra_bindings.insert(b.to_string());
            }
        }
    }

    for single_obj in ["ai", "browser", "assets"] {
        if let Some(b) = sec
            .get(single_obj)
            .and_then(|o| o.get("binding"))
            .and_then(|v| v.as_str())
        {
            info.bindings.insert(b.to_string());
            info.infra_bindings.insert(b.to_string());
        }
    }

    if let Some(vars) = sec.get("vars").and_then(|v| v.as_object()) {
        for key in vars.keys() {
            info.bindings.insert(key.clone());
        }
    }
}

fn looks_like_runtime_secret_name(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PASSWORD",
        "PRIVATE_KEY",
        "WEBHOOK",
        "SIGNING",
        "ENCRYPTION",
        "ACCESS_KEY",
        "CLIENT_SECRET",
        "AUTH",
        "DSN",
    ]
    .iter()
    .any(|kw| u.contains(kw))
}

fn looks_like_infra_binding_name(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    u.ends_with("_KV")
        || u == "KV"
        || u.ends_with("_DB")
        || u.ends_with("_D1")
        || u == "DB"
        || u.ends_with("_R2")
        || u.ends_with("_BUCKET")
        || u.ends_with("_DO")
        || u.ends_with("_QUEUE")
        || u == "AI"
        || u.ends_with("_AI")
        || u.ends_with("_CACHE")
}

fn is_valid_compat_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(|c| c.is_ascii_digit())
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[8..10].iter().all(|c| c.is_ascii_digit())
}

fn strip_jsonc_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut in_str = false;

    while i < len {
        if in_str {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            if bytes[i] == b'\\' && i + 1 < len {
                let next_ch = src[i + 1..].chars().next().unwrap();
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i < len {
                if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
        } else {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

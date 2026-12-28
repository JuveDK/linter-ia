//! Motor de Auditoría Multi-Archivo y Validador de Contratos Frontend ↔ Backend (SUG-007).
//! Soporta recorrido de directorios completos y verificación cruzada entre HTML/JS/TS,
//! servidores Rust (Axum, Actix, Rocket, HTTP TCP crudo), Go y Cloudflare Workers.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

use crate::parser::Parser as AsmParser;
use crate::pe::PeDisasmLinter;
use crate::polyglot::ai_integrity_engine::AiIntegrityLinter;
use crate::polyglot::cf_engine::{CfWorkerLinter, WranglerBindingsInfo};
use crate::polyglot::complexity_engine::ComplexityLinter;
use crate::polyglot::data_engine::{DataKind, DataLinter};
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic, offset_to_line_col};
use crate::polyglot::go_engine::GoLinter;
use crate::polyglot::js_engine::{ApiCallSite, ApiPayloadCall, DeclaredApiRoute, JsLinter};
use crate::polyglot::module_vault::ModuleVault;
use crate::polyglot::rust_engine::RustLinter;
use crate::polyglot::security_engine::SecurityLinter;
use crate::polyglot::structural_engine::StructuralEngine;
use crate::polyglot::web_engine::WebLinter;
use crate::polyglot::{LanguageKind, PolyglotDispatcher};
use crate::rules::RuleEngine;

pub const DEFAULT_CONTRACT_LOCK_FILE: &str = ".asmlint_contract.lock";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockedRoute {
    pub method: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockedSymbol {
    pub lang: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContractLockSnapshot {
    pub version: String,
    pub routes: Vec<LockedRoute>,
    pub wrangler_bindings: Vec<String>,
    pub public_symbols: Vec<LockedSymbol>,
}

#[derive(Debug, Clone)]
struct BackendPayloadSchema {
    struct_name: String,
    required_fields: Vec<String>,
    all_fields: Vec<String>,
    allows_unknown: bool,
}

#[derive(Debug, Clone)]
struct RouteSchemaBinding {
    method: String,
    raw_path: String,
    schema_name: String,
}

#[derive(Debug, Default)]
pub struct ProjectAuditReport {
    pub files_scanned: usize,
    pub scanned_paths: Vec<PathBuf>,
    pub diagnostics: Vec<UnifiedDiagnostic>,
}

pub struct ProjectLinter;

impl ProjectLinter {
    /// Audita recursivamente un directorio completo: cada archivo soportado + secretos + Workers + Contratos API + Lock congelado.
    pub fn lint_directory(root_dir: &Path) -> ProjectAuditReport {
        Self::lint_directory_filtered(root_dir, None)
    }

    /// SUG-047: Audita un directorio filtrando la lista de archivos ANTES de leer/analizar
    /// (cuando `allowed_paths` es `Some(set)`, p. ej. bajo `--changed` o `--changed-hunks`).
    pub fn lint_directory_filtered(
        root_dir: &Path,
        allowed_paths: Option<&std::collections::HashSet<PathBuf>>,
    ) -> ProjectAuditReport {
        let mut all_files = Vec::new();
        collect_supported_files(root_dir, root_dir, &mut all_files);
        let mut files = all_files.clone();
        if let Some(allowed) = allowed_paths {
            files.retain(|p| {
                allowed.contains(&crate::output::reports::normalize_path_for_match(p))
            });
        }
        let mut report = Self::lint_file_list(&files, Some(root_dir));

        // Bloques A/B/C: Coherencia estructural (huérfanos, duplicados, frozen_files, forbid_imports)
        let structural_diags = StructuralEngine::audit_structure(root_dir, &all_files, allowed_paths);
        report.diagnostics.extend(structural_diags);

        // Bloque D: Auditoría automática de .asmlint_modules.lock contra la bóveda local (yanked/outdated/modified)
        let vault_diags = ModuleVault::audit_project_lock(root_dir, None);
        report.diagnostics.extend(vault_diags);

        // Si no está filtrado a subconjunto parcial, verificar lock congelado completo
        if allowed_paths.is_none() {
            let default_lock = root_dir.join(DEFAULT_CONTRACT_LOCK_FILE);
            if default_lock.is_file()
                && let Ok(raw_lock) = fs::read_to_string(&default_lock)
                && let Ok(lock) = serde_json::from_str::<ContractLockSnapshot>(&raw_lock)
            {
                Self::verify_contract_lock_against_files(
                    &files,
                    root_dir,
                    &default_lock,
                    &lock,
                    &mut report.diagnostics,
                );
            }
        }
        report
    }

    /// Genera un snapshot congelado de rutas API, bindings Cloudflare y símbolos públicos exportados.
    pub fn build_contract_lock(root_dir: &Path) -> ContractLockSnapshot {
        let mut files = Vec::new();
        collect_supported_files(root_dir, root_dir, &mut files);
        build_contract_lock_from_files(root_dir, &files)
    }

    /// Verifica un directorio contra un snapshot de contrato congelado explícito.
    pub fn verify_contract_lock(
        root_dir: &Path,
        lock_file_path: &Path,
        lock: &ContractLockSnapshot,
    ) -> Vec<UnifiedDiagnostic> {
        let mut files = Vec::new();
        collect_supported_files(root_dir, root_dir, &mut files);
        let mut diags = Vec::new();
        Self::verify_contract_lock_against_files(&files, root_dir, lock_file_path, lock, &mut diags);
        diags
    }

    fn verify_contract_lock_against_files(
        files: &[PathBuf],
        root_dir: &Path,
        lock_file_path: &Path,
        expected: &ContractLockSnapshot,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let actual = build_contract_lock_from_files(root_dir, files);

        let actual_routes: HashSet<(&str, &str)> = actual
            .routes
            .iter()
            .map(|r| (r.method.as_str(), r.path.as_str()))
            .collect();
        for r in &expected.routes {
            if !actual_routes.contains(&(r.method.as_str(), r.path.as_str())) {
                diags.push(
                    UnifiedDiagnostic::new(
                        "contract",
                        "CONTRACT_FROZEN_DRIFT",
                        lock_file_path,
                        1,
                        1,
                        format!(
                            "Ruta congelada `{}` `{}` fue eliminada o modificada respecto al contrato bloqueado.",
                            r.method, r.path
                        ),
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Restaure el endpoint congelado o actualice el lock con `--freeze-contract` si el breaking change es intencional."),
                );
            }
        }

        let actual_bindings: HashSet<&str> = actual
            .wrangler_bindings
            .iter()
            .map(|b| b.as_str())
            .collect();
        for b in &expected.wrangler_bindings {
            if !actual_bindings.contains(b.as_str()) {
                diags.push(
                    UnifiedDiagnostic::new(
                        "contract",
                        "CONTRACT_FROZEN_DRIFT",
                        lock_file_path,
                        1,
                        1,
                        format!(
                            "Binding de Cloudflare `{}` congelado desapareció de la configuración.",
                            b
                        ),
                        DiagnosticSeverity::Error,
                    ),
                );
            }
        }

        let actual_syms: HashSet<(&str, &str)> = actual
            .public_symbols
            .iter()
            .map(|s| (s.lang.as_str(), s.name.as_str()))
            .collect();
        for sym in &expected.public_symbols {
            if !actual_syms.contains(&(sym.lang.as_str(), sym.name.as_str())) {
                let loc_hint = if sym.file.is_empty() {
                    String::new()
                } else {
                    format!(" (origen: `{}`)", sym.file)
                };
                diags.push(
                    UnifiedDiagnostic::new(
                        "contract",
                        "CONTRACT_FROZEN_DRIFT",
                        lock_file_path,
                        1,
                        1,
                        format!(
                            "Símbolo público congelado `{}::{}`{} fue eliminado o renombrado.",
                            sym.lang, sym.name, loc_hint
                        ),
                        DiagnosticSeverity::Error,
                    ),
                );
            }
        }
    }

    /// Ejecuta auditoría completa + contratos cruzados sobre una lista explícita de archivos en memoria en disco.
    pub fn lint_file_list(files: &[PathBuf], root_hint: Option<&Path>) -> ProjectAuditReport {
        let mut report = ProjectAuditReport::default();
        let mut api_calls: Vec<ApiCallSite> = Vec::new();
        let mut payload_calls: Vec<ApiPayloadCall> = Vec::new();
        let mut declared_routes: Vec<DeclaredApiRoute> = Vec::new();
        let mut backend_schemas: HashMap<String, BackendPayloadSchema> = HashMap::new();
        let mut route_schema_bindings: Vec<RouteSchemaBinding> = Vec::new();
        let mut backend_handles_options = false;
        let mut backend_uses_cors = false;

        let mut wrangler_configs: Vec<(PathBuf, WranglerBindingsInfo)> = Vec::new();
        let mut pending_workers: Vec<(PathBuf, crate::polyglot::js_engine::WorkerAstSignals)> = Vec::new();

        for path in files {
            let Ok(raw) = fs::read(path) else {
                continue;
            };
            report.files_scanned += 1;
            report.scanned_paths.push(path.clone());

            let lang_kind = PolyglotDispatcher::detect_language(path, &raw);

            // Binarios PE
            if lang_kind == LanguageKind::PeBinary {
                let pe_linter = PeDisasmLinter::new();
                if let Ok((issues, _)) = pe_linter.lint_pe_bytes(&raw) {
                    for iss in issues {
                        if iss.severity == 1 {
                            report.diagnostics.push(UnifiedDiagnostic::new(
                                "pe64",
                                format!("0x{:04X}", iss.error_code),
                                path,
                                iss.line_number,
                                1,
                                format!("Anomalía crítica PE64 (Regla 0x{:04X})", iss.error_code),
                                DiagnosticSeverity::Error,
                            ));
                        }
                    }
                }
                continue;
            }

            let content = String::from_utf8_lossy(&raw);
            let ext_lower = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();

            let is_public = is_public_deployable_path(path, &ext_lower);

            // Seguridad anti-fuga de secretos y placeholders en todo archivo textual
            report
                .diagnostics
                .extend(SecurityLinter::lint_content(path, &content, is_public));

            match lang_kind {
                LanguageKind::WranglerConfig => {
                    let (diags, info_opt) = CfWorkerLinter::lint_wrangler_file(path, &content);
                    report.diagnostics.extend(diags);
                    if let Some(info) = info_opt {
                        wrangler_configs.push((path.clone(), info));
                    }
                }
                LanguageKind::Asm => {
                    let mut parser = AsmParser::new(&raw);
                    let parsed = parser.parse_all();
                    let engine = RuleEngine::new_all_rules();
                    for iss in engine.analyze(1, &parsed) {
                        let sev = match iss.severity {
                            1 => DiagnosticSeverity::Error,
                            2 => DiagnosticSeverity::Warning,
                            _ => DiagnosticSeverity::Note,
                        };
                        report.diagnostics.push(UnifiedDiagnostic::new(
                            "asm",
                            format!("0x{:04X}", iss.error_code),
                            path,
                            iss.line_number,
                            1,
                            format!("Regla ASM 0x{:04X} (offset 0x{:04X})", iss.error_code, iss.byte_offset),
                            sev,
                        ));
                    }
                    report
                        .diagnostics
                        .extend(ComplexityLinter::lint_source(path, &content, LanguageKind::Asm));
                }
                LanguageKind::Rust => {
                    // En escaneo masivo evitamos lanzar N veces cargo clippy sobre el mismo workspace
                    report
                        .diagnostics
                        .extend(RustLinter::lint_silicon_only(path, &content));
                    report
                        .diagnostics
                        .extend(AiIntegrityLinter::lint_source(path, &content, LanguageKind::Rust));
                    report
                        .diagnostics
                        .extend(ComplexityLinter::lint_source(path, &content, LanguageKind::Rust));
                    let (routes, has_opts, has_cors) = extract_rust_routes(path, &content);
                    declared_routes.extend(routes.clone());
                    backend_handles_options |= has_opts;
                    backend_uses_cors |= has_cors;
                    api_calls.extend(RustLinter::extract_embedded_api_calls(path, &content));
                    for s in extract_rust_deserialize_schemas(&content) {
                        backend_schemas.insert(s.struct_name.clone(), s);
                    }
                    route_schema_bindings.extend(extract_rust_route_schema_bindings(&content, &routes));
                }
                LanguageKind::Go => {
                    report.diagnostics.extend(GoLinter::lint_source_static(path, &content));
                    report
                        .diagnostics
                        .extend(AiIntegrityLinter::lint_source(path, &content, LanguageKind::Go));
                    report
                        .diagnostics
                        .extend(ComplexityLinter::lint_source(path, &content, LanguageKind::Go));
                    let (routes, has_opts, has_cors) = extract_go_routes(path, &content);
                    declared_routes.extend(routes);
                    backend_handles_options |= has_opts;
                    backend_uses_cors |= has_cors;
                }
                LanguageKind::JsTs => {
                    let js_out = JsLinter::analyze_full(path, &content, None, 1, 1, false);
                    report.diagnostics.extend(js_out.diagnostics);
                    report
                        .diagnostics
                        .extend(AiIntegrityLinter::lint_source(path, &content, LanguageKind::JsTs));
                    report
                        .diagnostics
                        .extend(ComplexityLinter::lint_source(path, &content, LanguageKind::JsTs));
                    api_calls.extend(js_out.api_calls);
                    payload_calls.extend(js_out.payload_calls);
                    if !js_out.declared_routes.is_empty() {
                        declared_routes.extend(js_out.declared_routes);
                    }
                    if js_out.worker_signals.is_worker_module {
                        backend_handles_options |= js_out.worker_signals.handles_options;
                        backend_uses_cors |= js_out.worker_signals.uses_cors_headers;
                        pending_workers.push((path.clone(), js_out.worker_signals));
                    }
                }
                LanguageKind::Html => {
                    let web_out = WebLinter::lint_html(path, &content);
                    report.diagnostics.extend(web_out.diagnostics);
                    api_calls.extend(web_out.api_calls);
                    api_calls.extend(extract_html_form_api_calls(path, &content));
                }
                LanguageKind::Css => {
                    let css_out = WebLinter::lint_css(path, &content);
                    report.diagnostics.extend(css_out.diagnostics);
                }
                LanguageKind::Json => {
                    report
                        .diagnostics
                        .extend(DataLinter::lint_bytes(path, &raw, DataKind::Json));
                }
                LanguageKind::Jsonl => {
                    report
                        .diagnostics
                        .extend(DataLinter::lint_bytes(path, &raw, DataKind::Jsonl));
                }
                LanguageKind::Csv => {
                    report
                        .diagnostics
                        .extend(DataLinter::lint_bytes(path, &raw, DataKind::Csv));
                }
                LanguageKind::Tsv => {
                    report
                        .diagnostics
                        .extend(DataLinter::lint_bytes(path, &raw, DataKind::Tsv));
                }
                LanguageKind::Toml => {
                    report
                        .diagnostics
                        .extend(DataLinter::lint_bytes(path, &raw, DataKind::Toml));
                }
                LanguageKind::Python
                | LanguageKind::Lean
                | LanguageKind::Sql
                | LanguageKind::Shell
                | LanguageKind::PowerShell
                | LanguageKind::Batch
                | LanguageKind::Yaml
                | LanguageKind::Dockerfile => {
                    report
                        .diagnostics
                        .extend(PolyglotDispatcher::lint_extended_language(path, &content, lang_kind));
                }
                LanguageKind::PeBinary | LanguageKind::Unknown => {}
            }
        }

        // Cruce Cloudflare Workers ↔ wrangler.* encontrados
        for (worker_path, signals) in &pending_workers {
            let matching_cfg = find_best_wrangler_for_worker(worker_path, &wrangler_configs, root_hint);
            CfWorkerLinter::audit_worker_signals(
                worker_path,
                signals,
                matching_cfg.as_ref(),
                &mut report.diagnostics,
            );
        }

        // Cruce Frontend ↔ Backend API Contract (rutas, métodos y esquemas de payload)
        cross_check_api_contracts(
            &api_calls,
            &declared_routes,
            backend_uses_cors,
            backend_handles_options,
            &mut report.diagnostics,
        );
        cross_check_payload_schemas(
            &payload_calls,
            &route_schema_bindings,
            &backend_schemas,
            &mut report.diagnostics,
        );

        report
    }
}

/// Extrae rutas HTTP declaradas en servidores Rust (Axum, Actix, Rocket, Warp, raw HTTP).
pub fn extract_rust_routes(path: &Path, content: &str) -> (Vec<DeclaredApiRoute>, bool, bool) {
    let mut routes = Vec::new();
    let mut handles_options = false;
    let mut uses_cors = false;

    if content.contains("Access-Control-Allow-Origin") || content.contains("CorsLayer") {
        uses_cors = true;
    }
    if content.contains("\"OPTIONS\"")
        || content.contains("\"OPTIONS ")
        || content.contains("b\"OPTIONS")
        || content.contains("Method::OPTIONS")
        || content.contains("starts_with(\"OPTIONS")
        || content.contains("starts_with(b\"OPTIONS")
    {
        handles_options = true;
    }

    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let routes_before = routes.len();

        // 1. Atributos #[get("/api/...")], #[post("/api/...")], #[put(...)], #[delete(...)]
        for (attr_prefix, method) in [
            ("#[get(", "GET"),
            ("#[post(", "POST"),
            ("#[put(", "PUT"),
            ("#[delete(", "DELETE"),
            ("#[patch(", "PATCH"),
            ("#[options(", "OPTIONS"),
            ("#[head(", "HEAD"),
        ] {
            if let Some(pos) = trimmed.find(attr_prefix)
                && let Some(route) = extract_first_quoted(&trimmed[pos + attr_prefix.len()..])
                && route.starts_with('/')
            {
                if method == "OPTIONS" {
                    handles_options = true;
                }
                routes.push(DeclaredApiRoute {
                    file: path.to_path_buf(),
                    line: line_num,
                    col: 1,
                    method: method.to_string(),
                    raw_path: route,
                });
            }
        }

        // 2. Axum .route("/api/...", get(...).post(...))
        if let Some(pos) = trimmed.find(".route(") {
            let after = &trimmed[pos + ".route(".len()..];
            if let Some(route) = extract_first_quoted(after)
                && route.starts_with('/')
            {
                let mut ctx = after.to_string();
                for look_i in 1..=3 {
                    if let Some(next_l) = lines.get(idx + look_i) {
                        ctx.push(' ');
                        ctx.push_str(next_l);
                    }
                }
                let methods = detect_axum_or_actix_methods(&ctx);
                if methods.contains(&"OPTIONS".to_string()) {
                    handles_options = true;
                }
                for m in methods {
                    routes.push(DeclaredApiRoute {
                        file: path.to_path_buf(),
                        line: line_num,
                        col: (pos + 1) as u32,
                        method: m,
                        raw_path: route.clone(),
                    });
                }
            }
        }

        // 3. Servidores TCP/HTTP crudos o matchers de ruta ("GET /api/...", ("POST", "/api/..."), starts_with("POST /api/..."))
        for method in ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"] {
            let pattern_with_space = format!("\"{method} /");
            if let Some(pos) = line.find(&pattern_with_space)
                && let Some(quoted) = extract_first_quoted(&line[pos..])
                && let Some(route_part) = quoted.strip_prefix(&format!("{method} "))
            {
                if method == "OPTIONS" {
                    handles_options = true;
                }
                routes.push(DeclaredApiRoute {
                    file: path.to_path_buf(),
                    line: line_num,
                    col: (pos + 1) as u32,
                    method: method.to_string(),
                    raw_path: clean_route_tail(route_part),
                });
            }

            let tuple_pattern = format!("(\"{method}\", \"/");
            if let Some(pos) = line.find(&tuple_pattern)
                && let Some(route) = extract_first_quoted(&line[pos + format!("(\"{method}\", ").len()..])
            {
                if method == "OPTIONS" {
                    handles_options = true;
                }
                routes.push(DeclaredApiRoute {
                    file: path.to_path_buf(),
                    line: line_num,
                    col: (pos + 1) as u32,
                    method: method.to_string(),
                    raw_path: clean_route_tail(&route),
                });
            }
        }

        let line_had_explicit = routes.len() > routes_before;

        // 4. Matchers genéricos de rutas sin prefijo de método en la misma línea (ej: path == "/api/status" o starts_with("/api/lead"))
        if !line_had_explicit {
            for needle in ["\"/api/", "starts_with(\"/"] {
                if let Some(pos) = line.find(needle)
                    && let Some(route) = extract_first_quoted(&line[pos..])
                    && route.starts_with('/')
                    && route.len() > 1
                {
                    let context_window = lines[idx.saturating_sub(2)..=idx].join(" ");
                    let mut inferred = infer_http_methods_from_context(&context_window);
                    if inferred.is_empty() {
                        inferred.push("ANY".to_string());
                    }
                    for m in inferred {
                        routes.push(DeclaredApiRoute {
                            file: path.to_path_buf(),
                            line: line_num,
                            col: (pos + 1) as u32,
                            method: m,
                            raw_path: clean_route_tail(&route),
                        });
                    }
                }
            }
        }
    }

    (routes, handles_options, uses_cors)
}

/// Extrae rutas HTTP declaradas en servidores Go (net/http, Gin, Fiber, Echo, Chi).
pub fn extract_go_routes(path: &Path, content: &str) -> (Vec<DeclaredApiRoute>, bool, bool) {
    let mut routes = Vec::new();
    let handles_options = content.contains("\"OPTIONS\"")
        || content.contains("\"OPTIONS ")
        || content.contains("http.MethodOptions");
    let uses_cors = content.contains("Access-Control-Allow-Origin");

    for (idx, line) in content.lines().enumerate() {
        let line_num = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }

        for (pat, method) in [
            ("HandleFunc(", "ANY"),
            ("Handle(", "ANY"),
            (".GET(", "GET"),
            (".POST(", "POST"),
            (".PUT(", "PUT"),
            (".DELETE(", "DELETE"),
            (".PATCH(", "PATCH"),
            (".OPTIONS(", "OPTIONS"),
            (".Get(", "GET"),
            (".Post(", "POST"),
            (".Put(", "PUT"),
            (".Delete(", "DELETE"),
        ] {
            if let Some(pos) = trimmed.find(pat)
                && let Some(route) = extract_first_quoted(&trimmed[pos + pat.len()..])
                && route.starts_with('/')
            {
                routes.push(DeclaredApiRoute {
                    file: path.to_path_buf(),
                    line: line_num,
                    col: (pos + 1) as u32,
                    method: method.to_string(),
                    raw_path: clean_route_tail(&route),
                });
            }
        }
    }

    (routes, handles_options, uses_cors)
}

fn extract_html_form_api_calls(path: &Path, content: &str) -> Vec<ApiCallSite> {
    let mut calls = Vec::new();
    let lower = content.to_ascii_lowercase();
    let mut search = 0usize;
    while let Some(rel) = lower[search..].find("<form") {
        let abs = search + rel;
        let Some(gt_rel) = lower[abs..].find('>') else {
            break;
        };
        let tag_src = &content[abs..abs + gt_rel + 1];
        if let Some(action) = extract_html_attr_ci(tag_src, "action")
            && action.starts_with('/')
            && !action.starts_with("//")
        {
            let method = extract_html_attr_ci(tag_src, "method")
                .map(|m| m.to_ascii_uppercase())
                .unwrap_or_else(|| "GET".to_string());
            let (line, col) = offset_to_line_col(content, abs);
            calls.push(ApiCallSite {
                file: path.to_path_buf(),
                line,
                col,
                method,
                raw_path: clean_route_tail(&action),
            });
        }
        search = abs + gt_rel + 1;
    }
    calls
}

fn cross_check_api_contracts(
    api_calls: &[ApiCallSite],
    declared_routes: &[DeclaredApiRoute],
    backend_uses_cors: bool,
    backend_handles_options: bool,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    if api_calls.is_empty() || declared_routes.is_empty() {
        return;
    }

    let mut path_to_methods: HashMap<String, Vec<String>> = HashMap::new();
    for r in declared_routes {
        let norm = clean_route_tail(&r.raw_path);
        path_to_methods.entry(norm).or_default().push(r.method.clone());
    }

    let mut needs_preflight = false;
    for call in api_calls {
        let norm_call = clean_route_tail(&call.raw_path);
        // Solo verificar endpoints que parezcan de backend API o locales si no son archivos estáticos
        if is_static_file_url(&norm_call) {
            continue;
        }
        // SUG-037: si el servidor tiene manejador global de preflight OPTIONS, satisfacer llamadas OPTIONS
        if call.method.eq_ignore_ascii_case("OPTIONS") && backend_handles_options {
            continue;
        }
        if matches!(call.method.as_str(), "POST" | "PUT" | "DELETE" | "PATCH") {
            needs_preflight = true;
        }

        let mut matched_paths = Vec::new();
        for (route_pat, methods) in &path_to_methods {
            if route_pattern_matches(route_pat, &norm_call) {
                matched_paths.push((route_pat.as_str(), methods));
            }
        }

        if matched_paths.is_empty() {
            // Verificar si al menos existe backend de API (/api/*) antes de reportar ruta relativa cualquiera
            let is_api_like = norm_call.starts_with("/api/")
                || path_to_methods.keys().any(|k| !k.is_empty());
            if is_api_like {
                diags.push(
                    UnifiedDiagnostic::new(
                        "contract",
                        "FULLSTACK_API_CONTRACT",
                        &call.file,
                        call.line,
                        call.col,
                        format!(
                            "Frontend invoca `{} {}`, pero no existe ninguna ruta coincidente declarada en el backend.",
                            call.method, norm_call
                        ),
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Declare el endpoint en el servidor o corrija la URL en la llamada `fetch()`."),
                );
            }
        } else {
            let method_supported = matched_paths.iter().any(|(_, methods)| {
                methods
                    .iter()
                    .any(|m| m == "ANY" || m.eq_ignore_ascii_case(&call.method))
            });
            if !method_supported {
                let declared_list: Vec<String> = matched_paths
                    .iter()
                    .flat_map(|(_, ms)| ms.iter().cloned())
                    .collect();
                diags.push(
                    UnifiedDiagnostic::new(
                        "contract",
                        "FULLSTACK_API_CONTRACT",
                        &call.file,
                        call.line,
                        call.col,
                        format!(
                            "Desajuste de método HTTP: Frontend llama `{} {}`, pero el backend solo expone [{}].",
                            call.method,
                            norm_call,
                            declared_list.join(", ")
                        ),
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Alinee el método HTTP entre `fetch(..., { method })` y el router del servidor."),
                );
            }
        }
    }

    if backend_uses_cors && needs_preflight && !backend_handles_options
        && let Some(first_route) = declared_routes.first()
    {
        diags.push(
            UnifiedDiagnostic::new(
                "contract",
                "FULLSTACK_API_CONTRACT",
                &first_route.file,
                first_route.line,
                first_route.col,
                "Backend expone cabeceras CORS y recibe peticiones mutadoras (POST/PUT/DELETE), pero no maneja preflight `OPTIONS`.",
                DiagnosticSeverity::Warning,
            )
            .with_suggestion("Responda `204 No Content` con headers CORS ante peticiones `OPTIONS`."),
        );
    }
}

fn cross_check_payload_schemas(
    payload_calls: &[ApiPayloadCall],
    bindings: &[RouteSchemaBinding],
    schemas: &HashMap<String, BackendPayloadSchema>,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    if payload_calls.is_empty() || bindings.is_empty() || schemas.is_empty() {
        return;
    }

    for call in payload_calls {
        let norm_call = clean_route_tail(&call.raw_path);
        for binding in bindings {
            let norm_route = clean_route_tail(&binding.raw_path);
            let method_ok = binding.method == "ANY" || binding.method.eq_ignore_ascii_case(&call.method);
            if !method_ok || !route_pattern_matches(&norm_route, &norm_call) {
                continue;
            }
            let Some(schema) = schemas.get(&binding.schema_name) else {
                continue;
            };

            let sent: HashSet<&str> = call.keys.iter().map(|s| s.as_str()).collect();
            for req_field in &schema.required_fields {
                if !sent.contains(req_field.as_str()) {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "contract",
                            "FULLSTACK_API_PAYLOAD_MISMATCH",
                            &call.file,
                            call.line,
                            call.col,
                            format!(
                                "Desajuste de payload en `{} {}`: el backend (`{}`) requiere el campo `{}`, pero el frontend no lo envía.",
                                call.method, norm_call, schema.struct_name, req_field
                            ),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Agregue el campo requerido al payload JSON o márquelo `Option<...>` / `#[serde(default)]` en el backend."),
                    );
                }
            }

            if !schema.allows_unknown {
                let allowed: HashSet<&str> = schema.all_fields.iter().map(|s| s.as_str()).collect();
                for key in &call.keys {
                    if !allowed.contains(key.as_str()) {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "contract",
                                "FULLSTACK_API_PAYLOAD_MISMATCH",
                                &call.file,
                                call.line,
                                call.col,
                                format!(
                                    "Campo `{}` enviado a `{} {}` no existe en el esquema `{}` del backend.",
                                    key, call.method, norm_call, schema.struct_name
                                ),
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion("Alinee el nombre del campo (ej. `#[serde(rename = ...)]` o typo en frontend)."),
                        );
                    }
                }
            }
        }
    }
}

fn extract_rust_deserialize_schemas(content: &str) -> Vec<BackendPayloadSchema> {
    let mut schemas = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        let has_deserialize = trimmed.contains("Deserialize") && trimmed.starts_with("#[derive(");
        if has_deserialize
            || (trimmed.starts_with("#[serde(") && i + 1 < lines.len() && lines[i + 1].contains("struct "))
        {
            let mut j = i + 1;
            let mut serde_camel = false;
            while j < lines.len() && (lines[j].trim().starts_with("#[") || lines[j].trim().is_empty()) {
                if lines[j].contains("rename_all = \"camelCase\"") {
                    serde_camel = true;
                }
                j += 1;
            }
            if j < lines.len()
                && let Some(struct_pos) = lines[j].find("struct ")
            {
                let after = &lines[j][struct_pos + "struct ".len()..];
                let name = after
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !name.is_empty() && lines[j..].iter().take(4).any(|l| l.contains('{')) {
                    while j < lines.len() && !lines[j].contains('{') {
                        j += 1;
                    }
                    let mut required_fields = Vec::new();
                    let mut all_fields = Vec::new();
                    let mut allows_unknown = false;
                    let mut next_rename: Option<String> = None;
                    let mut next_default = false;
                    let mut k = j + 1;
                    while k < lines.len() {
                        let fl = lines[k].trim();
                        if fl.starts_with('}') {
                            break;
                        }
                        if fl.is_empty() || fl.starts_with("//") {
                            k += 1;
                            continue;
                        }
                        if fl.contains("#[serde(") {
                            if fl.contains("flatten") {
                                allows_unknown = true;
                            }
                            if fl.contains("default") {
                                next_default = true;
                            }
                            if let Some(rp) = fl.find("rename = ")
                                && let Some(renamed) = extract_first_quoted(&fl[rp + "rename = ".len()..])
                            {
                                next_rename = Some(renamed);
                            }
                            k += 1;
                            continue;
                        }
                        if fl.starts_with("#[") {
                            k += 1;
                            continue;
                        }
                        if let Some(colon) = fl.find(':') {
                            let raw_field = fl[..colon]
                                .trim()
                                .trim_start_matches("pub ")
                                .trim_start_matches("pub(crate) ")
                                .trim();
                            if raw_field.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !raw_field.is_empty() {
                                let ty = fl[colon + 1..].trim();
                                let json_name = next_rename.take().unwrap_or_else(|| {
                                    if serde_camel {
                                        snake_to_camel(raw_field)
                                    } else {
                                        raw_field.to_string()
                                    }
                                });
                                let is_optional = next_default || ty.starts_with("Option<") || ty.starts_with("std::option::Option<");
                                next_default = false;
                                all_fields.push(json_name.clone());
                                if !is_optional {
                                    required_fields.push(json_name);
                                }
                            }
                        }
                        k += 1;
                    }
                    schemas.push(BackendPayloadSchema {
                        struct_name: name,
                        required_fields,
                        all_fields,
                        allows_unknown,
                    });
                    i = k;
                }
            }
        }
        i += 1;
    }

    schemas
}

fn snake_to_camel(s: &str) -> String {
    let mut out = String::new();
    let mut upper_next = false;
    for ch in s.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn extract_rust_route_schema_bindings(
    content: &str,
    routes: &[DeclaredApiRoute],
) -> Vec<RouteSchemaBinding> {
    let mut bindings = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    for route in routes {
        let start = route.line.saturating_sub(1) as usize;
        let end = (start + 25).min(lines.len());
        let window = lines[start..end].join(" ");
        for pat in ["Json<", "serde_json::from_str::<", "serde_json::from_slice::<"] {
            if let Some(pos) = window.find(pat) {
                let after = &window[pos + pat.len()..];
                let schema_name: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !schema_name.is_empty() {
                    bindings.push(RouteSchemaBinding {
                        method: route.method.clone(),
                        raw_path: route.raw_path.clone(),
                        schema_name,
                    });
                }
            }
        }
    }

    bindings
}

fn extract_prefixed_ident<'a>(line: &'a str, prefixes: &[&str], allow_dollar: bool) -> Option<&'a str> {
    for p in prefixes {
        if let Some(rest) = line.strip_prefix(p) {
            let sym = rest
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && !(allow_dollar && c == '$'))
                .next()
                .filter(|s| !s.is_empty());
            if sym.is_some() {
                return sym;
            }
        }
    }
    None
}

fn collect_rust_lock_items(
    path: &Path,
    content: &str,
    rel_file: &str,
    routes_set: &mut BTreeSet<LockedRoute>,
    symbols_set: &mut BTreeSet<LockedSymbol>,
) {
    let (routes, _, _) = extract_rust_routes(path, content);
    for r in routes {
        routes_set.insert(LockedRoute { method: r.method, path: clean_route_tail(&r.raw_path) });
    }
    for l in content.lines() {
        let t = l.trim();
        if let Some(sym) = extract_prefixed_ident(t, &["pub fn ", "pub async fn "], false) {
            symbols_set.insert(LockedSymbol {
                lang: "rust".to_string(),
                name: sym.to_string(),
                file: rel_file.to_string(),
                kind: "fn".to_string(),
            });
        }
        if let Some(sym) = extract_prefixed_ident(t, &["pub struct ", "pub enum ", "pub trait "], false) {
            symbols_set.insert(LockedSymbol {
                lang: "rust".to_string(),
                name: sym.to_string(),
                file: rel_file.to_string(),
                kind: "type".to_string(),
            });
        }
    }
}

fn collect_go_lock_items(
    path: &Path,
    content: &str,
    rel_file: &str,
    routes_set: &mut BTreeSet<LockedRoute>,
    symbols_set: &mut BTreeSet<LockedSymbol>,
) {
    let (routes, _, _) = extract_go_routes(path, content);
    for r in routes {
        routes_set.insert(LockedRoute { method: r.method, path: clean_route_tail(&r.raw_path) });
    }
    for l in content.lines() {
        let t = l.trim();
        for (prefix, kind) in [("func ", "fn"), ("type ", "type")] {
            if let Some(sym) = extract_prefixed_ident(t, &[prefix], false)
                && sym.chars().next().is_some_and(|c| c.is_ascii_uppercase())
            {
                symbols_set.insert(LockedSymbol {
                    lang: "go".to_string(),
                    name: sym.to_string(),
                    file: rel_file.to_string(),
                    kind: kind.to_string(),
                });
            }
        }
    }
}

fn collect_js_lock_items(
    path: &Path,
    content: &str,
    rel_file: &str,
    routes_set: &mut BTreeSet<LockedRoute>,
    symbols_set: &mut BTreeSet<LockedSymbol>,
) {
    let js_out = JsLinter::analyze_full(path, content, None, 1, 1, false);
    for r in js_out.declared_routes {
        routes_set.insert(LockedRoute { method: r.method, path: clean_route_tail(&r.raw_path) });
    }
    for l in content.lines() {
        let t = l.trim();
        if let Some(sym) = extract_prefixed_ident(t, &["export async function ", "export function "], true) {
            symbols_set.insert(LockedSymbol {
                lang: "js".to_string(),
                name: sym.to_string(),
                file: rel_file.to_string(),
                kind: "fn".to_string(),
            });
        }
        if let Some(sym) = extract_prefixed_ident(t, &["export interface ", "export type ", "export class "], true) {
            symbols_set.insert(LockedSymbol {
                lang: "js".to_string(),
                name: sym.to_string(),
                file: rel_file.to_string(),
                kind: "type".to_string(),
            });
        }
    }
}

fn collect_lean_lock_items(content: &str, rel_file: &str, symbols_set: &mut BTreeSet<LockedSymbol>) {
    for l in content.lines() {
        let t = l.trim();
        let rest = t.strip_prefix("theorem ").or_else(|| t.strip_prefix("def "));
        if let Some(r) = rest
            && let Some(sym) = r.split_whitespace().next().filter(|s| !s.is_empty())
        {
            symbols_set.insert(LockedSymbol {
                lang: "lean".to_string(),
                name: sym.to_string(),
                file: rel_file.to_string(),
                kind: "decl".to_string(),
            });
        }
    }
}

fn build_contract_lock_from_files(root_dir: &Path, files: &[PathBuf]) -> ContractLockSnapshot {
    let mut routes_set: BTreeSet<LockedRoute> = BTreeSet::new();
    let mut bindings_set: BTreeSet<String> = BTreeSet::new();
    let mut symbols_set: BTreeSet<LockedSymbol> = BTreeSet::new();

    for path in files {
        let Ok(raw) = fs::read(path) else {
            continue;
        };
        let lang = PolyglotDispatcher::detect_language(path, &raw);
        let content = String::from_utf8_lossy(&raw);
        let rel_file = path
            .strip_prefix(root_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        match lang {
            LanguageKind::WranglerConfig => {
                if let (_, Some(info)) = CfWorkerLinter::lint_wrangler_file(path, &content) {
                    bindings_set.extend(info.bindings);
                }
            }
            LanguageKind::Rust => collect_rust_lock_items(path, &content, &rel_file, &mut routes_set, &mut symbols_set),
            LanguageKind::Go => collect_go_lock_items(path, &content, &rel_file, &mut routes_set, &mut symbols_set),
            LanguageKind::JsTs => collect_js_lock_items(path, &content, &rel_file, &mut routes_set, &mut symbols_set),
            LanguageKind::Lean => collect_lean_lock_items(&content, &rel_file, &mut symbols_set),
            _ => {}
        }
    }

    ContractLockSnapshot {
        version: "1.1".to_string(),
        routes: routes_set.into_iter().collect(),
        wrangler_bindings: bindings_set.into_iter().collect(),
        public_symbols: symbols_set.into_iter().collect(),
    }
}

pub fn collect_project_files_public(root: &Path, out: &mut Vec<PathBuf>) {
    collect_supported_files(root, root, out);
}

fn collect_supported_files(current: &Path, root: &Path, out: &mut Vec<PathBuf>) {
    let cfg = crate::polyglot::config::AsmlintConfig::load_from_ancestors(root);
    collect_supported_files_with_cfg(current, root, &cfg, out);
}

fn collect_supported_files_with_cfg(
    current: &Path,
    root: &Path,
    cfg: &crate::polyglot::config::AsmlintConfig,
    out: &mut Vec<PathBuf>,
) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    let mut sorted: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    sorted.sort();

    for path in sorted {
        if path != root && cfg.is_excluded(&path, root) {
            continue;
        }
        if path.is_dir() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if path != root
                && matches!(
                    name.as_str(),
                    ".git"
                        | "node_modules"
                        | "target"
                        | ".wrangler"
                        | ".next"
                        | ".svelte-kit"
                        | ".venv"
                        | "__pycache__"
                        | ".agents"
                        | ".gemini"
                )
            {
                continue;
            }
            collect_supported_files_with_cfg(&path, root, cfg, out);
        } else if is_supported_extension_or_name(&path) {
            out.push(path);
        }
    }
}

fn is_supported_extension_or_name(path: &Path) -> bool {
    // Al barrer directorios se omiten binarios PE compilados (.exe/.dll/.sys) para evitar ruido de código generado por compiladores;
    // la auditoría PE64 se ejecuta cuando se pasa explícitamente el binario como archivo objetivo.
    !matches!(
        PolyglotDispatcher::detect_language(path, &[]),
        LanguageKind::Unknown | LanguageKind::PeBinary
    )
}

fn is_public_deployable_path(path: &Path, ext_lower: &str) -> bool {
    if matches!(ext_lower, "html" | "htm" | "css" | "js" | "mjs" | "jsx" | "tsx") {
        return true;
    }
    if ext_lower == "json" {
        let norm = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if norm.contains("/public/")
            || norm.contains("/static/")
            || norm.contains("/www/")
            || norm.contains("/web/")
            || norm.contains("/dist/")
            || norm.contains("/entregas/")
            || norm.contains("/app/")
            || norm.contains("/assets/")
        {
            return true;
        }
    }
    false
}

fn find_best_wrangler_for_worker(
    worker_path: &Path,
    configs: &[(PathBuf, WranglerBindingsInfo)],
    root_hint: Option<&Path>,
) -> Option<WranglerBindingsInfo> {
    if let Some(worker_dir) = worker_path.parent() {
        // Preferir config en el mismo directorio o ancestro más cercano
        let mut best: Option<(usize, &WranglerBindingsInfo)> = None;
        for (cfg_path, info) in configs {
            if let Some(cfg_dir) = cfg_path.parent()
                && worker_dir.starts_with(cfg_dir)
            {
                let depth = cfg_dir.components().count();
                if best.is_none_or(|(d, _)| depth >= d) {
                    best = Some((depth, info));
                }
            }
        }
        if let Some((_, info)) = best {
            return Some(info.clone());
        }
    }
    if root_hint.is_none() || configs.is_empty() {
        return CfWorkerLinter::find_nearby_wrangler(worker_path);
    }
    if configs.len() == 1 {
        return Some(configs[0].1.clone());
    }
    None
}

fn route_pattern_matches(pattern: &str, call_path: &str) -> bool {
    if pattern == call_path {
        return true;
    }
    if pattern.ends_with('/') && call_path.starts_with(pattern) {
        return true;
    }
    let pat_segs: Vec<&str> = pattern.trim_matches('/').split('/').collect();
    let call_segs: Vec<&str> = call_path.trim_matches('/').split('/').collect();

    if pat_segs.last() == Some(&"*") && call_segs.len() >= pat_segs.len().saturating_sub(1) {
        return pat_segs[..pat_segs.len() - 1]
            .iter()
            .zip(call_segs.iter())
            .all(|(p, c)| segment_matches(p, c));
    }

    if pat_segs.len() != call_segs.len() {
        return false;
    }
    pat_segs
        .iter()
        .zip(call_segs.iter())
        .all(|(p, c)| segment_matches(p, c))
}

fn segment_matches(pat: &str, call: &str) -> bool {
    pat == call
        || pat.starts_with(':')
        || (pat.starts_with('{') && pat.ends_with('}'))
        || (pat.starts_with('<') && pat.ends_with('>'))
        || (call.starts_with("${") && call.ends_with('}'))
        || pat == "*"
}

fn clean_route_tail(raw: &str) -> String {
    let base = raw.split('?').next().unwrap_or(raw);
    let base = base.split('#').next().unwrap_or(base);
    base.trim().to_string()
}

fn is_static_file_url(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    !lower.starts_with("/api/")
        && [".png", ".jpg", ".jpeg", ".webp", ".svg", ".ico", ".css", ".woff2", ".pdf"]
            .iter()
            .any(|ext| lower.ends_with(ext))
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let start_q = bytes.iter().position(|&b| b == b'"' || b == b'\'')?;
    let q = bytes[start_q];
    let rest = &s[start_q + 1..];
    let end_q = rest.find(q as char)?;
    Some(rest[..end_q].to_string())
}

fn detect_axum_or_actix_methods(ctx: &str) -> Vec<String> {
    let lower = ctx.to_ascii_lowercase();
    let mut methods = Vec::new();
    for (needle, m) in [
        ("get(", "GET"),
        ("get::", "GET"),
        ("web::get", "GET"),
        ("post(", "POST"),
        ("web::post", "POST"),
        ("put(", "PUT"),
        ("web::put", "PUT"),
        ("delete(", "DELETE"),
        ("web::delete", "DELETE"),
        ("patch(", "PATCH"),
        ("web::patch", "PATCH"),
        ("options(", "OPTIONS"),
        ("web::options", "OPTIONS"),
        ("any(", "ANY"),
    ] {
        if lower.contains(needle) && !methods.iter().any(|x| x == m) {
            methods.push(m.to_string());
        }
    }
    if methods.is_empty() {
        methods.push("ANY".to_string());
    }
    methods
}

fn infer_http_methods_from_context(ctx: &str) -> Vec<String> {
    let mut found = Vec::new();
    for m in ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"] {
        if ctx.contains(&format!("\"{m}\"")) && !found.iter().any(|x| x == m) {
            found.push(m.to_string());
        }
    }
    found
}

fn extract_html_attr_ci(tag_src: &str, attr_name: &str) -> Option<String> {
    let lower = tag_src.to_ascii_lowercase();
    let key = format!("{attr_name}=");
    let pos = lower.find(&key)?;
    let val_tail = tag_src[pos + key.len()..].trim_start();
    if let Some(rest) = val_tail.strip_prefix('"') {
        rest.split('"').next().map(|s| s.to_string())
    } else if let Some(rest) = val_tail.strip_prefix('\'') {
        rest.split('\'').next().map(|s| s.to_string())
    } else {
        val_tail.split_whitespace().next().map(|s| s.trim_end_matches('>').to_string())
    }
}

#[cfg(test)]
mod options_global_tests {
    use super::*;

    #[test]
    fn sug037_reconoce_options_global_en_rust_raw_http() {
        let raw_server = r#"
        fn handle_client(req: &str) {
            let cors = "Access-Control-Allow-Origin: *";
            if req.starts_with("OPTIONS ") {
                send_204();
                return;
            }
            if req.starts_with("POST /api/chat") {
                handle_chat();
            }
        }
        "#;
        let (routes, handles_options, uses_cors) =
            extract_rust_routes(Path::new("src/web_server.rs"), raw_server);
        assert!(uses_cors);
        assert!(handles_options);

        let calls = vec![
            ApiCallSite {
                file: PathBuf::from("harness.html"),
                line: 10,
                col: 1,
                method: "POST".to_string(),
                raw_path: "/api/chat".to_string(),
            },
            ApiCallSite {
                file: PathBuf::from("harness.html"),
                line: 12,
                col: 1,
                method: "OPTIONS".to_string(),
                raw_path: "/api/chat".to_string(),
            },
        ];
        let mut diags = Vec::new();
        cross_check_api_contracts(&calls, &routes, uses_cors, handles_options, &mut diags);
        assert!(diags.is_empty(), "No debe emitir falsos positivos con OPTIONS global: {:?}", diags);
    }
}

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use asmlint::polyglot::cf_engine::CfWorkerLinter;
use asmlint::polyglot::contracts_engine::ProjectLinter;
use asmlint::polyglot::data_engine::{DataKind, DataLinter};
use asmlint::polyglot::js_engine::JsLinter;
use asmlint::polyglot::rust_engine::RustLinter;
use asmlint::polyglot::security_engine::SecurityLinter;
use asmlint::polyglot::web_engine::WebLinter;

fn create_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("asmlint_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_sug005_embedded_js_in_rust_raw_strings() {
    let rust_bad = r##"
pub fn serve_widget() -> &'static str {
    let WIDGET_JS: &str = r#"
        function bootWidget() {
            const x = ;
        }
    "#;
    WIDGET_JS
}
"##;
    let diags = RustLinter::lint_silicon_only(Path::new("widget.rs"), rust_bad);
    assert!(
        diags.iter().any(|d| d.code == "RUST_EMBEDDED_JS_SYNTAX"),
        "Debe detectar error de sintaxis JS en raw string Rust: {:?}",
        diags
    );

    let rust_clean_sql_and_js = r##"
pub fn query_and_clean_js() {
    let sql = r#"SELECT id, name FROM items WHERE active = 1;"#;
    let WIDGET_JS = r#"
        (function () {
            const el = document.getElementById("root");
            if (el) { el.textContent = "ok"; }
        })();
    "#;
    let _ = (sql, WIDGET_JS);
}
"##;
    let clean_diags = RustLinter::lint_silicon_only(Path::new("clean_widget.rs"), rust_clean_sql_and_js);
    assert!(
        clean_diags.is_empty(),
        "SQL válido y JS embebido limpio no deben producir falsos positivos: {:?}",
        clean_diags
    );
}

#[test]
fn test_sug006_mobile_first_css_and_json_ld() {
    let html = r#"<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <title>Landing</title>
  <style>
    body { margin: 0; }
    .hero-card { width: 640px; }
    .btn { height: 32px; }
  </style>
  <script type="application/ld+json">{ "@context": "https://schema.org", bad }</script>
</head>
<body>
  <main><h1>Hola</h1></main>
</body>
</html>"#;

    let res = WebLinter::lint_html(Path::new("landing.html"), html);
    let mobile_hits: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.code == "WEB_MOBILE_FIRST_AUDIT")
        .collect();
    // viewport faltante + overflow-x faltante + width>360 + btn<44px + JSON-LD roto = 5
    assert!(
        mobile_hits.len() >= 5,
        "Debe detectar viewport, overflow-x, ancho fijo >360px, botón <44px y JSON-LD roto: {:?}",
        mobile_hits
    );

    let clean_html = r#"<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Limpio</title>
  <style>
    html, body { overflow-x: hidden; margin: 0; }
    .hero-card { width: 640px; max-width: 100%; }
    .btn { min-height: 48px; }
  </style>
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Demo"}</script>
</head>
<body>
  <main><h1>Hola</h1></main>
</body>
</html>"#;
    let clean_res = WebLinter::lint_html(Path::new("clean.html"), clean_html);
    assert!(
        clean_res.diagnostics.is_empty(),
        "HTML5/CSS3/JSON-LD limpio no debe reportar hallazgos: {:?}",
        clean_res.diagnostics
    );
}

#[test]
fn test_sug007_fullstack_api_contract_cross_check() {
    let dir = create_temp_dir("contracts");
    let frontend = dir.join("app.html");
    let backend = dir.join("server.rs");

    fs::write(
        &frontend,
        r#"<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>App</title>
</head>
<body>
  <script>
    async function load() {
      await fetch("/api/health");
      await fetch("/api/orders", { method: "POST" });
      await fetch("/api/missing_endpoint", { method: "GET" });
    }
  </script>
</body>
</html>"#,
    )
    .unwrap();

    fs::write(
        &backend,
        r#"
pub fn setup_routes() {
    let app = Router::new()
        .route("/api/health", get(health_handler))
        .route("/api/orders", get(list_orders));
}
"#,
    )
    .unwrap();

    let report = ProjectLinter::lint_directory(&dir);
    let _ = fs::remove_dir_all(&dir);

    let contracts: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.code == "FULLSTACK_API_CONTRACT")
        .collect();
    assert_eq!(
        contracts.len(),
        2,
        "Debe detectar tanto el desajuste GET/POST en /api/orders como el 404 /api/missing_endpoint (y pasar /api/health): {:?}",
        contracts
    );
}

#[test]
fn test_sug008_generic_secrets_and_public_placeholders() {
    let leaked = concat!(
        "const cfg = {\n",
        "  API_KEY: \"unused\",\n",
        "  url: \"https://example.org\"\n",
        "};\n",
        "const API_KEY = \"sk_live_51AbCdEfGhIjKlMnOpQrStUvWx\";\n",
        "const placeholder = \"__PUBLIC_API_BASE__\";\n",
        "<a href=\"https://wa.me/12345678\">Chat</a>\n",
        "TODO pendiente en visible\n"
    );
    let diags = SecurityLinter::lint_content(Path::new("public/index.html"), leaked, true);
    let sec_hits: Vec<_> = diags
        .iter()
        .filter(|d| d.code == "SEC_PUBLIC_SECRET_OR_PLACEHOLDER")
        .collect();
    assert!(
        sec_hits.len() >= 4,
        "Debe detectar secreto sk_live_, __PUBLIC_API_BASE__, número dummy wa.me y TODO en HTML público: {:?}",
        sec_hits
    );

    let pem_probe = concat!("-----BEGIN RSA ", "PRIVATE KEY-----\n");
    let pem_diags = SecurityLinter::lint_content(Path::new("key.pem"), pem_probe, false);
    assert!(pem_diags.iter().any(|d| d.code == "SEC_PRIVATE_KEY_EXPOSED"));

    let self_src = include_str!("../src/polyglot/security_engine.rs");
    let self_diags = SecurityLinter::lint_content(Path::new("src/polyglot/security_engine.rs"), self_src, false);
    assert!(self_diags.is_empty(), "security_engine.rs no debe auto-reportar falsos positivos: {:?}", self_diags);
}

#[test]
fn test_sug009_rust_windows_subsystem_and_net_handler_unwrap() {
    let bad_rust = r#"
#![windows_subsystem = "windows"]
use std::net::TcpStream;
use std::process::Command;

pub fn spawn_worker_bad() {
    let _ = Command::new("cmd").args(["/C", "echo ok"]).spawn();
}

pub fn spawn_worker_ok() {
    let mut cmd = Command::new("tool.exe");
    cmd.creation_flags(0x08000000);
    let _ = cmd.spawn();
}

pub fn handle_client(stream: TcpStream) {
    let val: serde_json::Value = serde_json::from_reader(&stream).unwrap();
    let _ = val;
}

pub async fn busy_async() {
    std::thread::sleep(std::time::Duration::from_millis(50));
}
"#;
    let diags = RustLinter::lint_silicon_only(Path::new("src/main.rs"), bad_rust);
    let win_hits: Vec<_> = diags
        .iter()
        .filter(|d| d.code == "RUST_WIN_SUBSYSTEM_SAFE")
        .collect();
    assert_eq!(
        win_hits.len(),
        2,
        "Debe detectar exactamente 1 Command::new sin creation_flags (ignorando spawn_worker_ok) y 1 .unwrap() en handle_client: {:?}",
        win_hits
    );
    assert!(
        diags.iter().any(|d| d.code == "RUST_BLOCKING_SLEEP_IN_ASYNC"),
        "Debe detectar thread::sleep en async fn: {:?}",
        diags
    );
}

#[test]
fn test_sug010_js_ast_xss_and_deep_runtime_bugs() {
    let js_bad = r#"
function render(userQuery, payload) {
  const params = new URLSearchParams(window.location.search);
  const name = params.get("name");
  document.getElementById("out").innerHTML = `Hola ${name}`;
  document.getElementById("safe").innerHTML = "<span>Estático seguro</span>";
  const parsed = JSON.parse(payload);
  try {
    risky();
  } catch (e) {}
  if (userQuery == 1) {
    return parsed;
    console.log("inalcanzable");
  }
}
"#;
    let res = JsLinter::analyze_full(Path::new("widget.js"), js_bad, None, 1, 1, false);
    let codes: Vec<&str> = res.diagnostics.iter().map(|d| d.code.as_str()).collect();
    let xss_count = codes.iter().filter(|c| **c == "WEB_XSS_UNSAFE_INNERHTML").count();
    assert_eq!(xss_count, 1, "Solo el innerHTML dinámico debe disparar XSS, no el estático: {:?}", res.diagnostics);
    assert!(codes.contains(&"JS_UNGUARDED_JSON_PARSE"));
    assert!(codes.contains(&"JS_EMPTY_CATCH_BLOCK"));
    assert!(codes.contains(&"JS_LOOSE_EQUALITY"));
    assert!(codes.contains(&"JS_UNREACHABLE_CODE"));
}

#[test]
fn test_sug011_sug012_sug014_sug016_web_links_perf_a11y_and_autofix() {
    let html_dirty = r##"<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>Test</title>
  <script src="https://cdn.example.net/app.js"></script>
  <style>
    body { margin: 0; }
    @keyframes slide { from { left: 0; } to { left: 100px; } }
  </style>
</head>
<body>
  <a href="#noexiste">Roto</a>
  <a href="https://wa.me/+56-91234">WA roto</a>
  <a href="https://example.org" target="_blank">Externo</a>
  <img src="https://example.org/pic.png">
  <button><svg></svg></button>
  <h1>T1</h1>
  <h3>Salto</h3>
</body>
</html>"##;

    let res = WebLinter::lint_html(Path::new("page.html"), html_dirty);
    let codes: Vec<&str> = res.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"WEB_ZERO_404_LINKS"), "Debe detectar ancla rota, wa.me inválido y target=_blank sin noopener");
    assert!(codes.contains(&"WEB_PERF_BUDGET_60FPS"), "Debe detectar script sin defer, @keyframes left y CLS img");
    assert!(codes.contains(&"WEB_A11Y_ESSENTIALS"), "Debe detectar html sin lang, img sin alt, botón SVG sin label y salto h1->h3");

    let (fixed, applied) = WebLinter::apply_autofixes(html_dirty, res.autofixes);
    assert_eq!(applied, 4, "Debe aplicar defer, meta viewport, rel=\"noopener noreferrer\" y overflow-x: hidden");
    assert!(fixed.contains("<script src=\"https://cdn.example.net/app.js\" defer>"));
    assert!(fixed.contains("rel=\"noopener noreferrer\""));
    assert!(fixed.contains("name=\"viewport\""));
    assert!(fixed.contains("overflow-x: hidden;"));
}

#[test]
fn test_sug013_cloudflare_worker_and_wrangler_generic() {
    let dir = create_temp_dir("cf_worker");
    let wrangler = dir.join("wrangler.toml");
    let worker = dir.join("worker.js");

    fs::write(
        &wrangler,
        r#"
name = "generic-bridge"
main = "worker.js"
compatibility_date = "2026-01-15"

[[kv_namespaces]]
binding = "SESSION_KV"
id = "abc123"
"#,
    )
    .unwrap();

    fs::write(
        &worker,
        r#"
let requestCounter = 0;

export default {
  async fetch(request, env, ctx) {
    requestCounter += 1;
    const item = await env.MISSING_KV.get("k");
    const secretOk = env.WEBHOOK_SECRET;
    env.SESSION_KV.put("last", item);
    return new Response(secretOk || "ok", {
      headers: { "Access-Control-Allow-Origin": "*" }
    });
  }
};
"#,
    )
    .unwrap();

    let (w_diags, cfg_opt) = CfWorkerLinter::lint_wrangler_file(&wrangler, &fs::read_to_string(&wrangler).unwrap());
    assert!(w_diags.is_empty(), "wrangler.toml limpio no debe tener errores: {:?}", w_diags);

    let js_out = JsLinter::analyze_full(&worker, &fs::read_to_string(&worker).unwrap(), None, 1, 1, false);
    let mut cf_diags = Vec::new();
    CfWorkerLinter::audit_worker_signals(&worker, &js_out.worker_signals, cfg_opt.as_ref(), &mut cf_diags);
    let _ = fs::remove_dir_all(&dir);

    let codes: Vec<&str> = cf_diags.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"CF_WORKER_INTEGRITY"), "Debe detectar falta de try/catch, falta de OPTIONS y MISSING_KV");
    assert!(codes.contains(&"CF_WORKER_ISOLATE_STATE_LEAK"), "Debe detectar mutación de requestCounter");
    assert!(codes.contains(&"CF_WORKER_UNWAITED_IO"), "Debe detectar env.SESSION_KV.put sin await/waitUntil");
    // env.WEBHOOK_SECRET no debe disparar falta de binding en wrangler.toml (es secret runtime)
    assert!(
        !cf_diags.iter().any(|d| d.message.contains("WEBHOOK_SECRET")),
        "Secretos de entorno runtime no deben generar falsos positivos como binding faltante: {:?}",
        cf_diags
    );
}

#[test]
fn test_sug015_data_integrity_json_dup_keys_jsonl_and_csv() {
    let json_dup = br#"{"name":"a","name":"b"}"#;
    let j_diags = DataLinter::lint_bytes(Path::new("cfg.json"), json_dup, DataKind::Json);
    assert!(
        j_diags.iter().any(|d| d.code == "DATA_JSON_DUPLICATE_KEY"),
        "Debe detectar clave JSON duplicada silenciosa: {:?}",
        j_diags
    );

    let jsonl = b"{\"id\":1,\"ts\":10}\n{\"id\":2,\"ts\":11}\n{\"id\":3,\"ts\":12}\n{\"id\":4}\n{bad_json\n";
    let jl_diags = DataLinter::lint_bytes(Path::new("logs.jsonl"), jsonl, DataKind::Jsonl);
    assert!(jl_diags.iter().any(|d| d.code == "DATA_INTEGRITY_JSON_CSV" && d.line == 5));
    assert!(jl_diags.iter().any(|d| d.code == "DATA_JSONL_SCHEMA_DRIFT" && d.line == 4));

    let csv_bad = b"id,name,email\n1,\"Alice\",a@b.com\n2,Bob\n3,\"unclosed";
    let csv_diags = DataLinter::lint_bytes(Path::new("data.csv"), csv_bad, DataKind::Csv);
    let err_lines: Vec<u32> = csv_diags.iter().map(|d| d.line).collect();
    assert!(err_lines.contains(&3), "Debe detectar desajuste de columnas en línea 3: {:?}", csv_diags);
    assert!(err_lines.contains(&4), "Debe detectar comilla sin cerrar en línea 4: {:?}", csv_diags);

    let csv_ok = b"id,name\n1,\"Alice, Jr.\"\n2,\"Bob \"\"B\"\"\"\n";
    let ok_diags = DataLinter::lint_bytes(Path::new("ok.csv"), csv_ok, DataKind::Csv);
    assert!(ok_diags.is_empty(), "CSV RFC-4180 válido con comas y comillas escapadas no debe fallar: {:?}", ok_diags);
}

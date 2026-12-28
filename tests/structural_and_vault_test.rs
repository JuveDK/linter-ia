//! Pruebas de comportamiento reales para Coherencia Estructural (Bloques A, B, C)
//! y Bóveda Local Trazable de Módulos Certificados (Bloque D).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use asmlint::output::reports::normalize_path_for_match;
use asmlint::polyglot::ai_integrity_engine::AiIntegrityLinter;
use asmlint::polyglot::contracts_engine::ProjectLinter;
use asmlint::polyglot::diagnostic::DiagnosticSeverity;
use asmlint::polyglot::module_vault::{DEFAULT_MODULES_LOCK_FILE, ModuleVault};
use asmlint::polyglot::rust_engine::RustLinter;
use asmlint::polyglot::structural_engine::StructuralEngine;
use asmlint::polyglot::LanguageKind;

fn make_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("asmlint_{tag}_{}_{}", std::process::id(), nanos));
    fs::create_dir_all(&dir).expect("crear temp dir");
    dir
}

fn write_rel(root: &Path, rel: &str, content: &str) -> PathBuf {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("crear padres");
    }
    fs::write(&p, content).expect("escribir archivo");
    p
}

// -----------------------------------------------------------------------------
// BLOQUE A: Anti-olvido (catch vacíos, retornos dummy, módulos huérfanos)
// -----------------------------------------------------------------------------

#[test]
fn block_a_detects_empty_error_handlers_across_languages_and_respects_comments() {
    let rust_src = r#"
    fn load(r: Result<i32, String>) {
        match r {
            Ok(_) => {},
            Err(_) => {},
        }
        match r {
            Ok(_) => {},
            // Ignorado intencionalmente porque es opcional
            Err(_) => {},
        }
    }
    "#;
    let r_diags = AiIntegrityLinter::lint_source(Path::new("src/a.rs"), rust_src, LanguageKind::Rust);
    let r_empty: Vec<_> = r_diags.iter().filter(|d| d.code == "AI_EMPTY_ERROR_HANDLER").collect();
    assert_eq!(r_empty.len(), 1, "Solo el Err(_) sin comentario debe reportarse: {:?}", r_empty);
    assert_eq!(r_empty[0].line, 5);

    let js_src = "try { work(); } catch (e) {}\ntry { ok(); } catch (e) { /* safe fallback */ }\n";
    let j_diags = AiIntegrityLinter::lint_source(Path::new("src/a.ts"), js_src, LanguageKind::JsTs);
    let j_empty: Vec<_> = j_diags.iter().filter(|d| d.code == "AI_EMPTY_ERROR_HANDLER").collect();
    assert_eq!(j_empty.len(), 1);
    assert_eq!(j_empty[0].line, 1);

    let py_src = "try:\n    run()\nexcept ValueError:\n    pass\ntry:\n    run2()\nexcept OSError:\n    pass  # esperado en cleanup\n";
    let p_diags = AiIntegrityLinter::lint_source(Path::new("src/a.py"), py_src, LanguageKind::Python);
    let p_empty: Vec<_> = p_diags.iter().filter(|d| d.code == "AI_EMPTY_ERROR_HANDLER").collect();
    assert_eq!(p_empty.len(), 1);
    assert_eq!(p_empty[0].line, 3);

    let go_src = "package p\nfunc f(err error) {\n    if err != nil {}\n}\n";
    let g_diags = AiIntegrityLinter::lint_source(Path::new("a.go"), go_src, LanguageKind::Go);
    assert!(g_diags.iter().any(|d| d.code == "AI_EMPTY_ERROR_HANDLER" && d.line == 3));
}

#[test]
fn block_a_detects_dummy_return_stubs_without_flagging_real_functions() {
    let rust_src = r#"
    fn save_data() -> Result<(), String> {
        // TODO: persistir en disco
        Ok(())
    }
    fn real_ok() -> Result<(), String> {
        let x = 42;
        if x == 42 { Ok(()) } else { Err("bad".into()) }
    }
    "#;
    let diags = AiIntegrityLinter::lint_source(Path::new("src/store.rs"), rust_src, LanguageKind::Rust);
    let stubs: Vec<_> = diags.iter().filter(|d| d.code == "AI_DUMMY_RETURN_STUB").collect();
    assert_eq!(stubs.len(), 1, "Debe detectar solo el stub con TODO: {:?}", stubs);
    assert_eq!(stubs[0].line, 2);

    let py_src = "def pending_worker():\n    pass\n\ndef real_worker(x):\n    return x + 1\n";
    let py_diags = AiIntegrityLinter::lint_source(Path::new("src/worker.py"), py_src, LanguageKind::Python);
    let py_stubs: Vec<_> = py_diags.iter().filter(|d| d.code == "AI_DUMMY_RETURN_STUB").collect();
    assert_eq!(py_stubs.len(), 1);
    assert_eq!(py_stubs[0].line, 1);
}

#[test]
fn block_a_detects_orphan_modules_in_rust_and_ts() {
    let root = make_temp_dir("orphan");
    write_rel(&root, "src/main.rs", "mod connected;\nfn main() { connected::ping(); }\n");
    write_rel(&root, "src/connected.rs", "pub fn ping() -> i32 { 1 }\n");
    write_rel(&root, "src/forgotten.rs", "pub fn unused_helper() -> i32 { 2 }\n");
    write_rel(
        &root,
        "src/dynamic_plugin.rs",
        "// @asmlint:entrypoint\npub fn plugin_init() {}\n",
    );

    let report = ProjectLinter::lint_directory(&root);
    let orphans: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.code == "STRUCTURAL_ORPHAN_MODULE")
        .collect();
    assert_eq!(orphans.len(), 1, "Solo src/forgotten.rs debe ser huérfano: {:?}", orphans);
    assert!(orphans[0].file.ends_with("forgotten.rs"));

    let _ = fs::remove_dir_all(&root);
}

// -----------------------------------------------------------------------------
// BLOQUE B: Mapa vivo, helpers duplicados, lock enriquecido y module-deps
// -----------------------------------------------------------------------------

#[test]
fn block_b_builds_live_map_and_detects_duplicate_free_helpers() {
    let root = make_temp_dir("map_dupes");
    write_rel(&root, "Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1.0\"\n");
    write_rel(&root, "src/main.rs", "mod alpha;\nmod beta;\nfn main() {}\n");
    write_rel(
        &root,
        "src/alpha.rs",
        "use serde::Serialize;\npub struct AlphaCfg {}\npub fn normalize_user_slug(s: &str) -> String { s.to_lowercase() }\n",
    );
    write_rel(
        &root,
        "src/beta.rs",
        "fn normalize_user_slug(s: &str) -> String { s.trim().to_lowercase() }\n",
    );

    let mut files = Vec::new();
    asmlint::polyglot::contracts_engine::collect_project_files_public(&root, &mut files);
    let map = StructuralEngine::build_map(&root, &files);
    assert_eq!(map.files_total, 3);
    assert!(map.orphan_modules.is_empty());
    assert_eq!(map.duplicate_symbols.len(), 1);
    assert_eq!(map.duplicate_symbols[0].symbol, "normalize_user_slug");

    let lin = StructuralEngine::format_map_lin(&map);
    assert!(lin.contains("MAP:FILES:3"));
    assert!(lin.contains("T:AlphaCfg"));
    assert!(lin.contains("DUPES["));

    let report = ProjectLinter::lint_directory(&root);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "STRUCTURAL_DUPLICATE_SYMBOL")
    );

    // Verificar contrato enriquecido con tipos + archivo origen
    let lock = ProjectLinter::build_contract_lock(&root);
    assert!(lock.public_symbols.iter().any(|s| s.name == "AlphaCfg" && s.kind == "type" && s.file == "src/alpha.rs"));
    assert!(lock.public_symbols.iter().any(|s| s.name == "normalize_user_slug" && s.kind == "fn"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn block_b_module_deps_computes_transitive_closure_and_external_deps() {
    let root = make_temp_dir("mod_deps");
    write_rel(&root, "Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1.0\"\n");
    write_rel(&root, "src/lib.rs", "pub mod net;\npub mod codec;\n");
    let net_path = write_rel(
        &root,
        "src/net.rs",
        "use crate::codec::encode_packet;\npub fn send_packet(v: &str) -> String { encode_packet(v) }\n#[cfg(test)]\nmod tests { #[test] fn t() { assert_eq!(1, 1); } }\n",
    );
    write_rel(
        &root,
        "src/codec.rs",
        "use serde::Serialize;\n#[derive(Serialize)]\npub struct Packet { pub data: String }\npub fn encode_packet(s: &str) -> String { s.to_string() }\n",
    );

    let deps = StructuralEngine::analyze_module_deps(&root, &net_path).expect("deps ok");
    assert_eq!(deps.internal_files, vec!["src/codec.rs", "src/net.rs"]);
    assert!(deps.has_tests);
    assert!(deps.external_deps.iter().any(|d| d.starts_with("serde@1.0")));
    assert!(deps.public_fns.contains(&"send_packet".to_string()));

    let _ = fs::remove_dir_all(&root);
}

// -----------------------------------------------------------------------------
// BLOQUE C: Fronteras congeladas, forbid_imports y // SAFETY: no trivial
// -----------------------------------------------------------------------------

#[test]
fn block_c_enforces_frozen_files_and_forbid_imports_and_nontrivial_safety() {
    let root = make_temp_dir("boundaries");
    write_rel(
        &root,
        ".asmlint.toml",
        r#"
frozen_files = ["src/protocol.rs"]

[[forbid_imports]]
from = "src/core/**"
to = "src/ui/**"
reason = "Core no puede acoplarse a UI"
"#,
    );
    write_rel(&root, "src/lib.rs", "pub mod protocol;\npub mod core;\npub mod ui;\n");
    let proto = write_rel(&root, "src/protocol.rs", "pub fn proto_v1() -> u32 { 1 }\n");
    write_rel(&root, "src/ui/mod.rs", "pub fn draw_button() {}\n");
    let core_mod = write_rel(
        &root,
        "src/core/mod.rs",
        "use crate::ui::draw_button;\npub fn compute() { draw_button(); }\n",
    );

    // 1. En escaneo normal (sin --changed), frozen_files NO debe fallar, pero forbid_imports SÍ
    let full = ProjectLinter::lint_directory(&root);
    assert!(
        !full.diagnostics.iter().any(|d| d.code == "STRUCTURAL_BOUNDARY_VIOLATION"),
        "frozen_files solo dispara cuando hay edición (--changed)"
    );
    assert!(
        full.diagnostics.iter().any(|d| d.code == "STRUCTURAL_FORBIDDEN_IMPORT" && d.severity == DiagnosticSeverity::Error),
        "forbid_imports debe disparar Error: {:?}",
        full.diagnostics
    );

    // 2. Bajo --changed tocando src/protocol.rs, DEBE disparar STRUCTURAL_BOUNDARY_VIOLATION (Error)
    let mut changed = HashSet::new();
    changed.insert(normalize_path_for_match(&proto));
    changed.insert(normalize_path_for_match(&core_mod));
    let filtered = ProjectLinter::lint_directory_filtered(&root, Some(&changed));
    assert!(
        filtered
            .diagnostics
            .iter()
            .any(|d| d.code == "STRUCTURAL_BOUNDARY_VIOLATION" && d.severity == DiagnosticSeverity::Error),
        "Edición en frozen_files debe bloquearse: {:?}",
        filtered.diagnostics
    );

    // 3. // SAFETY: trivial vs real
    let rust_unsafe = r#"
    pub fn bad_safety(ptr: *const u32) -> u32 {
        // SAFETY: ok
        unsafe { *ptr }
    }
    pub fn good_safety(ptr: *const u32) -> u32 {
        // SAFETY: caller guarantees ptr is non-null, 4-byte aligned, and valid for read.
        unsafe { *ptr }
    }
    "#;
    let r_diags = RustLinter::lint_source(Path::new("src/mem.rs"), rust_unsafe);
    let trivial: Vec<_> = r_diags.iter().filter(|d| d.code == "RUST_TRIVIAL_SAFETY_COMMENT").collect();
    assert_eq!(trivial.len(), 1, "Solo '// SAFETY: ok' debe disparar warning: {:?}", trivial);
    assert_eq!(trivial[0].line, 4);

    let _ = fs::remove_dir_all(&root);
}

// -----------------------------------------------------------------------------
// BLOQUE D: Bóveda local trazable (export, bloqueo sin tests, import, yank, drift)
// -----------------------------------------------------------------------------

#[test]
fn block_d_vault_end_to_end_export_import_yank_and_local_drift() {
    let vault_dir = make_temp_dir("vault_store");
    let src_proj = make_temp_dir("vault_src_proj");
    let dst_proj = make_temp_dir("vault_dst_proj");

    write_rel(&src_proj, "Cargo.toml", "[package]\nname = \"srcp\"\nversion = \"0.1.0\"\n");
    write_rel(&src_proj, "src/lib.rs", "pub mod untested;\npub mod parser_kit;\n");
    let untested = write_rel(
        &src_proj,
        "src/untested.rs",
        "pub fn parse_id(s: &str) -> u32 { s.len() as u32 }\n",
    );
    let tested = write_rel(
        &src_proj,
        "src/parser_kit.rs",
        r#"pub fn trim_token(s: &str) -> &str {
    s.trim()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trims_spaces() {
        assert_eq!(trim_token("  hi  "), "hi");
    }
}
"#,
    );

    // 1. Exportar sin tests sin --allow-untested DEBE bloquearse
    let blocked = ModuleVault::export_module(&src_proj, &untested, "untested_mod", "1.0.0", false, &vault_dir);
    assert!(blocked.is_err(), "Debe bloquear exportación sin tests");

    // 2. Exportar módulo con tests DEBE certificarse
    let mf = ModuleVault::export_module(&src_proj, &tested, "parser_kit", "1.0.0", false, &vault_dir)
        .expect("export certified");
    assert_eq!(mf.status, "certified");
    assert!(mf.has_tests);
    assert_eq!(mf.files.len(), 1);

    // 3. Importar en proyecto destino crea archivo + .asmlint_modules.lock
    let dest_src = dst_proj.join("src");
    let imported = ModuleVault::import_module(&vault_dir, &dst_proj, &dest_src, "parser_kit", false)
        .expect("import ok");
    assert_eq!(imported.version, "1.0.0");
    assert!(dst_proj.join(DEFAULT_MODULES_LOCK_FILE).is_file());
    assert!(dst_proj.join("src/parser_kit.rs").is_file());

    // 4. Auditoría limpia inicialmente
    let clean_audit = ModuleVault::audit_project_lock(&dst_proj, Some(&vault_dir));
    assert!(clean_audit.is_empty(), "No debe haber alertas antes de yank/modificación: {:?}", clean_audit);

    // 5. Modificar archivo local dispara VAULT_MODULE_MODIFIED (Note)
    fs::write(
        dst_proj.join("src/parser_kit.rs"),
        "pub fn trim_token(s: &str) -> &str { s.trim_start() }\n",
    )
    .expect("modificar local");
    let mod_audit = ModuleVault::audit_project_lock(&dst_proj, Some(&vault_dir));
    assert!(mod_audit.iter().any(|d| d.code == "VAULT_MODULE_MODIFIED" && d.severity == DiagnosticSeverity::Note));

    // 6. Marcar 1.0.0 como YANKED dispara VAULT_MODULE_YANKED (Security) y bloquea futuras importaciones
    ModuleVault::yank_module(&vault_dir, "parser_kit", "1.0.0", "Bug de Unicode en trim")
        .expect("yank ok");
    let yank_audit = ModuleVault::audit_project_lock(&dst_proj, Some(&vault_dir));
    assert!(
        yank_audit
            .iter()
            .any(|d| d.code == "VAULT_MODULE_YANKED" && d.severity == DiagnosticSeverity::Security),
        "Proyecto destino debe recibir alerta Security VAULT_MODULE_YANKED: {:?}",
        yank_audit
    );

    let reimport_yanked = ModuleVault::import_module(&vault_dir, &dst_proj, &dest_src, "parser_kit@1.0.0", true);
    assert!(reimport_yanked.is_err(), "No debe permitir importar una versión yanked");

    let _ = fs::remove_dir_all(&vault_dir);
    let _ = fs::remove_dir_all(&src_proj);
    let _ = fs::remove_dir_all(&dst_proj);
}

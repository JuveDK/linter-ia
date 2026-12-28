mod cli_structural;

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use asmlint::adversarial::runner::AdversarialRunner;
use asmlint::output::lin_format::format_report_lin;
use asmlint::output::reports::{
    DEFAULT_BASELINE_FILE, asm_issues_to_unified, collect_git_changed_hunks,
    collect_git_changed_paths, filter_with_baseline, format_json_report, format_sarif_report,
    line_in_changed_hunks, normalize_path_for_match, save_baseline,
};
use asmlint::output::shm_writer::write_diagnostics_to_shm;
use asmlint::parser::Parser;
use asmlint::pe::PeDisasmLinter;
use asmlint::polyglot::contracts_engine::{
    ContractLockSnapshot, DEFAULT_CONTRACT_LOCK_FILE, ProjectLinter,
};
use asmlint::polyglot::cross_verify::CrossVerifier;
use asmlint::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};
use asmlint::polyglot::mutation_engine::{MutationConfig, MutationEngine, MutationReport};
use asmlint::polyglot::web_engine::WebLinter;
use asmlint::polyglot::{LanguageKind, PolyglotDispatcher};
use asmlint::rules::RuleEngine;
use asmlint::shm::MemoriaxShm;
use asmlint::simplifier::PeepholeOptimizer;
use asmlint::snippets::{SNIPPETS, get_snippet};

struct CliOptions {
    target_path: Option<String>,
    lin: bool,
    json: bool,
    sarif: bool,
    shm: bool,
    simplify: bool,
    fix: bool,
    strict_verify: bool,
    changed: bool,
    changed_hunks: bool,
    gate: bool,
    mutate: bool,
    min_score: f64,
    max_mutants: usize,
    timeout_secs: u64,
    test_cmd: Option<String>,
    baseline: Option<Option<String>>,
    write_baseline: Option<Option<String>>,
    freeze_contract: Option<Option<String>>,
    verify_contract: Option<Option<String>>,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            target_path: None,
            lin: false,
            json: false,
            sarif: false,
            shm: false,
            simplify: false,
            fix: false,
            strict_verify: false,
            changed: false,
            changed_hunks: false,
            gate: false,
            mutate: false,
            min_score: 80.0,
            max_mutants: 25,
            timeout_secs: 30,
            test_cmd: None,
            baseline: None,
            write_baseline: None,
            freeze_contract: None,
            verify_contract: None,
        }
    }
}

fn parse_cli_options(args: &[String]) -> CliOptions {
    let mut opts = CliOptions::default();
    let mut i = 1usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--lin" {
            opts.lin = true;
        } else if arg == "--json" {
            opts.json = true;
        } else if arg == "--sarif" {
            opts.sarif = true;
        } else if arg == "--shm" {
            opts.shm = true;
        } else if arg == "--simplify" {
            opts.simplify = true;
        } else if arg == "--fix" {
            opts.fix = true;
        } else if arg == "--strict-verify" {
            opts.strict_verify = true;
        } else if arg == "--changed" {
            opts.changed = true;
        } else if arg == "--changed-hunks" {
            opts.changed_hunks = true;
        } else if arg == "--gate" {
            opts.gate = true;
        } else if arg == "--mutate" || (i == 1 && arg == "mutate") {
            opts.mutate = true;
        } else if let Some(val) = arg.strip_prefix("--min-score=") {
            if let Ok(v) = val.parse::<f64>() {
                opts.min_score = v.clamp(0.0, 100.0);
            }
        } else if arg == "--min-score" && i + 1 < args.len() {
            if let Ok(v) = args[i + 1].parse::<f64>() {
                opts.min_score = v.clamp(0.0, 100.0);
            }
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--max-mutants=") {
            if let Ok(v) = val.parse::<usize>() {
                opts.max_mutants = v.max(1);
            }
        } else if arg == "--max-mutants" && i + 1 < args.len() {
            if let Ok(v) = args[i + 1].parse::<usize>() {
                opts.max_mutants = v.max(1);
            }
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--timeout=") {
            if let Ok(v) = val.parse::<u64>() {
                opts.timeout_secs = v.max(5);
            }
        } else if arg == "--timeout" && i + 1 < args.len() {
            if let Ok(v) = args[i + 1].parse::<u64>() {
                opts.timeout_secs = v.max(5);
            }
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--test-cmd=") {
            opts.test_cmd = Some(val.to_string());
        } else if arg == "--test-cmd" && i + 1 < args.len() {
            opts.test_cmd = Some(args[i + 1].clone());
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--baseline=") {
            opts.baseline = Some(Some(val.to_string()));
        } else if arg == "--baseline" {
            if opts.target_path.is_some()
                && args.get(i + 1).is_some_and(|n| !n.starts_with('-'))
            {
                opts.baseline = Some(Some(args[i + 1].clone()));
                i += 1;
            } else {
                opts.baseline = Some(None);
            }
        } else if let Some(val) = arg.strip_prefix("--write-baseline=") {
            opts.write_baseline = Some(Some(val.to_string()));
        } else if arg == "--write-baseline" {
            if opts.target_path.is_some()
                && args.get(i + 1).is_some_and(|n| !n.starts_with('-'))
            {
                opts.write_baseline = Some(Some(args[i + 1].clone()));
                i += 1;
            } else {
                opts.write_baseline = Some(None);
            }
        } else if let Some(val) = arg.strip_prefix("--freeze-contract=") {
            opts.freeze_contract = Some(Some(val.to_string()));
        } else if arg == "--freeze-contract" {
            if opts.target_path.is_some()
                && args.get(i + 1).is_some_and(|n| !n.starts_with('-'))
            {
                opts.freeze_contract = Some(Some(args[i + 1].clone()));
                i += 1;
            } else {
                opts.freeze_contract = Some(None);
            }
        } else if let Some(val) = arg.strip_prefix("--verify-contract=") {
            opts.verify_contract = Some(Some(val.to_string()));
        } else if arg == "--verify-contract" {
            if opts.target_path.is_some()
                && args.get(i + 1).is_some_and(|n| !n.starts_with('-'))
            {
                opts.verify_contract = Some(Some(args[i + 1].clone()));
                i += 1;
            } else {
                opts.verify_contract = Some(None);
            }
        } else if !arg.starts_with('-')
            && arg != "snippet"
            && arg != "list-snippets"
            && arg != "mutate"
            && opts.target_path.is_none()
        {
            opts.target_path = Some(arg.clone());
        }
        i += 1;
    }
    opts
}

fn is_project_level_structural_diag(code: &str) -> bool {
    matches!(
        code,
        "CONTRACT_FROZEN_DRIFT"
            | "STRUCTURAL_BOUNDARY_VIOLATION"
            | "STRUCTURAL_ORPHAN_MODULE"
            | "STRUCTURAL_FORBIDDEN_IMPORT"
            | "VAULT_MODULE_YANKED"
    )
}

fn resolve_base_dir(target: &Path) -> PathBuf {
    if target.is_dir() {
        target.to_path_buf()
    } else {
        target.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    }
}

fn resolve_sidecar_path(base_dir: &Path, opt: &Option<String>, default_name: &str) -> PathBuf {
    match opt {
        Some(custom) => {
            let p = PathBuf::from(custom);
            if p.is_absolute() { p } else { base_dir.join(p) }
        }
        None => base_dir.join(default_name),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        println!("ASMLint v0.3.1 - Super Linter Quirúrgico Universal (ASM, PE64, Rust, Go, JS/TS, HTML/CSS, Python, Lean 4, SQL, Shell, YAML/Docker, Datos, Cloudflare + MEMORIAx SHM)");
        println!("Uso:");
        println!("  asmlint <archivo | carpeta> [--lin | --json | --sarif] [--shm] [--simplify] [--fix]");
        println!("                            [--strict-verify] [--changed] [--changed-hunks] [--baseline [ruta]] [--write-baseline [ruta]]");
        println!("                            [--freeze-contract [ruta]] [--verify-contract [ruta]]");
        println!("                            [--gate] [--mutate] [--min-score N] [--max-mutants N] [--timeout N] [--test-cmd CMD]");
        println!("  asmlint mutate <archivo | carpeta> [--changed] [--min-score N] [--max-mutants N] [--timeout N] [--test-cmd CMD] [--lin | --json]");
        println!("  asmlint map <carpeta> [--lin | --json] | asmlint <carpeta> --map");
        println!("  asmlint module-deps <archivo> [--root <carpeta>] [--lin | --json]");
        println!("  asmlint vault <list | export | import | yank> ...");
        println!("  asmlint snippet <nombre_snippet>");
        println!("  asmlint list-snippets");
        println!("  asmlint --adversarial [--rounds N]");
        if args.len() < 2 {
            std::process::exit(1);
        } else {
            return;
        }
    }

    // Manejo de subcomandos y flags de nivel superior
    if args.iter().any(|a| a == "--adversarial") {
        let mut rounds = 10;
        let mut headless = false;
        let mut spawn_ui = false;
        let mut idx = 1;
        while idx < args.len() {
            match args[idx].as_str() {
                "--rounds" => {
                    if idx + 1 < args.len() {
                        rounds = args[idx + 1].parse::<usize>().unwrap_or(10);
                        idx += 1;
                    }
                }
                "--headless" => {
                    headless = true;
                }
                "--spawn-ui" => {
                    spawn_ui = true;
                }
                val if val != "--adversarial" && !val.starts_with('-') => {
                    if let Ok(r) = val.parse::<usize>() {
                        rounds = r;
                    }
                }
                _ => {}
            }
            idx += 1;
        }

        if spawn_ui {
            match AdversarialRunner::spawn_external_console(rounds) {
                Ok(_) => {
                    println!("[+] Monitor visual adversarial lanzado en tu pantalla de Windows.");
                    return;
                }
                Err(e) => {
                    eprintln!("[!] Error abriendo consola externa ({}).", e);
                }
            }
        }

        if !headless && AdversarialRunner::spawn_external_console(rounds).is_ok() {
            println!("[+] Monitor visual adversarial lanzado en tu pantalla de Windows.");
            return;
        }

        let mut runner = AdversarialRunner::with_options(rounds, None, None, None);
        runner.run_interactive_loop();
        return;
    }

    if args[1] == "--adversarial-runner" {
        let mut rounds = 10;
        let mut url: Option<String> = None;
        let mut model: Option<String> = None;
        let mut key: Option<String> = None;

        let mut idx = 2;
        while idx < args.len() {
            match args[idx].as_str() {
                "--rounds" => {
                    if idx + 1 < args.len() {
                        rounds = args[idx + 1].parse::<usize>().unwrap_or(10);
                        idx += 1;
                    }
                }
                "--url" => {
                    if idx + 1 < args.len() {
                        url = Some(args[idx + 1].clone());
                        idx += 1;
                    }
                }
                "--model" => {
                    if idx + 1 < args.len() {
                        model = Some(args[idx + 1].clone());
                        idx += 1;
                    }
                }
                "--key"
                    if idx + 1 < args.len() => {
                        key = Some(args[idx + 1].clone());
                        idx += 1;
                    }
                _ => {}
            }
            idx += 1;
        }

        let mut runner = AdversarialRunner::with_options(rounds, url, model, key);
        runner.run_interactive_loop();
        return;
    }

    if cli_structural::try_dispatch_structural_cli(&args) {
        return;
    }

    if args[1] == "list-snippets" {
        println!("=== Snippets Canónicos de Silicio Disponibles ===");
        for s in SNIPPETS {
            println!("• {:<25} : {}", s.name, s.description);
        }
        return;
    }

    if args[1] == "snippet" {
        if args.len() < 3 {
            eprintln!("Error: Debe especificar el nombre del snippet.");
            return;
        }
        if let Some(s) = get_snippet(&args[2]) {
            println!("; === Snippet: {} ===", s.name);
            println!("; {}", s.description);
            println!("{}", s.code);
        } else {
            eprintln!("Error: Snippet '{}' no encontrado.", args[2]);
        }
        return;
    }

    let opts = parse_cli_options(&args);
    let file_path = match opts.target_path.as_deref() {
        Some(fp) => fp,
        None => {
            eprintln!("Error: Debe especificar un archivo o carpeta para analizar.");
            std::process::exit(1);
        }
    };

    let start = Instant::now();
    let path_obj = Path::new(file_path);
    let base_dir = resolve_base_dir(path_obj);

    // Subflujo dedicado: `asmlint mutate <path>` o `--mutate` sin `--gate`
    if opts.mutate && !opts.gate {
        run_standalone_mutate(path_obj, &base_dir, &opts);
        return;
    }

    // Subflujo: --freeze-contract (congelar especificación/contrato público del proyecto)
    if let Some(lock_opt) = &opts.freeze_contract {
        if !path_obj.is_dir() {
            eprintln!("Error: --freeze-contract requiere una carpeta de proyecto como objetivo.");
            std::process::exit(1);
        }
        let lock_path = resolve_sidecar_path(&base_dir, lock_opt, DEFAULT_CONTRACT_LOCK_FILE);
        let snapshot = ProjectLinter::build_contract_lock(path_obj);
        let json = match serde_json::to_string_pretty(&snapshot) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("Error serializando contract lock: {}", e);
                std::process::exit(1);
            }
        };
        if let Err(e) = fs::write(&lock_path, json) {
            eprintln!("Error escribiendo '{}': {}", lock_path.display(), e);
            std::process::exit(1);
        }
        if opts.lin {
            println!(
                "CONTRACT_LOCK:OK|ROUTES:{}|BINDINGS:{}|SYMBOLS:{}|FILE:{}",
                snapshot.routes.len(),
                snapshot.wrangler_bindings.len(),
                snapshot.public_symbols.len(),
                lock_path.display()
            );
        } else {
            println!(
                "[asmlint] Contrato congelado en '{}' ({} rutas, {} bindings, {} símbolos públicos).",
                lock_path.display(),
                snapshot.routes.len(),
                snapshot.wrangler_bindings.len(),
                snapshot.public_symbols.len()
            );
        }
        return;
    }

    // Modo carpeta / proyecto multi-archivo
    if path_obj.is_dir() {
        if opts.fix {
            let (files_fixed, total_patches) = apply_directory_web_fixes(path_obj);
            if opts.lin {
                println!("FIX:OK|FILES:{files_fixed}|PATCHES:{total_patches}");
            } else {
                println!(
                    "[asmlint --fix] {total_patches} parches seguros aplicados en {files_fixed} archivo(s) dentro de '{file_path}'."
                );
            }
            return;
        }

        // SUG-047: Recolectar filtros Git (--changed / --changed-hunks) ANTES de escanear todos los archivos del directorio
        let changed_hunks_map = if opts.changed_hunks {
            match collect_git_changed_hunks(path_obj) {
                Ok(hunks) => Some(hunks),
                Err(e) => {
                    eprintln!("[asmlint --changed-hunks] {}", e);
                    std::process::exit(1);
                }
            }
        } else {
            None
        };

        let changed_paths_set = if opts.changed {
            match collect_git_changed_paths(path_obj) {
                Ok(set) => Some(set),
                Err(e) => {
                    eprintln!("[asmlint --changed] {}", e);
                    std::process::exit(1);
                }
            }
        } else {
            None
        };

        let prefilter_set: Option<HashSet<PathBuf>> = match (&changed_paths_set, &changed_hunks_map) {
            (Some(c), Some(h)) => Some(
                c.iter()
                    .filter(|p| h.contains_key(*p))
                    .cloned()
                    .collect(),
            ),
            (Some(c), None) => Some(c.clone()),
            (None, Some(h)) => Some(h.keys().cloned().collect()),
            (None, None) => None,
        };

        let mut report = ProjectLinter::lint_directory_filtered(path_obj, prefilter_set.as_ref());

        // Si pidió --verify-contract explícito distinto del .asmlint_contract.lock auto-auditado
        if let Some(verify_opt) = &opts.verify_contract {
            let lock_path = resolve_sidecar_path(&base_dir, verify_opt, DEFAULT_CONTRACT_LOCK_FILE);
            let default_lock = path_obj.join(DEFAULT_CONTRACT_LOCK_FILE);
            let already_checked_default = prefilter_set.is_none()
                && normalize_path_for_match(&lock_path) == normalize_path_for_match(&default_lock)
                && default_lock.is_file();
            if !already_checked_default {
                match fs::read_to_string(&lock_path)
                    .map_err(|e| format!("No se pudo leer '{}': {}", lock_path.display(), e))
                    .and_then(|raw| serde_json::from_str::<ContractLockSnapshot>(&raw).map_err(|e| e.to_string()))
                {
                    Ok(lock) => {
                        let drift = ProjectLinter::verify_contract_lock(path_obj, &lock_path, &lock);
                        report.diagnostics.extend(drift);
                    }
                    Err(e) => {
                        eprintln!("Error verificando contrato congelado: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }

        let cross_files = report.scanned_paths.clone();
        if let Some(ref hunks) = changed_hunks_map {
            report.diagnostics.retain(|d| {
                is_project_level_structural_diag(&d.code)
                    || line_in_changed_hunks(hunks, &d.file, d.line)
            });
        }
        if let Some(ref changed_set) = changed_paths_set {
            report.diagnostics.retain(|d| {
                is_project_level_structural_diag(&d.code)
                    || changed_set.contains(&normalize_path_for_match(&d.file))
            });
        }

        // Verificación cruzada ortogonal (--strict-verify)
        if opts.strict_verify {
            let ortho = CrossVerifier::verify_target(path_obj, &cross_files);
            CrossVerifier::merge_deduplicated(&mut report.diagnostics, ortho);
            if let Some(ref hunks) = changed_hunks_map {
                report.diagnostics.retain(|d| {
                    is_project_level_structural_diag(&d.code)
                        || line_in_changed_hunks(hunks, &d.file, d.line)
                });
            }
            if let Some(ref changed_set) = changed_paths_set {
                report.diagnostics.retain(|d| {
                    is_project_level_structural_diag(&d.code)
                        || changed_set.contains(&normalize_path_for_match(&d.file))
                });
            }
        }

        if let Some(wb_opt) = &opts.write_baseline {
            let bp = resolve_sidecar_path(&base_dir, wb_opt, DEFAULT_BASELINE_FILE);
            match save_baseline(&base_dir, &bp, &report.diagnostics) {
                Ok(count) => {
                    if opts.lin {
                        println!("BASELINE:OK|COUNT:{count}|FILE:{}", bp.display());
                    } else {
                        println!("[asmlint] Baseline guardado en '{}' ({} hallazgos).", bp.display(), count);
                    }
                    return;
                }
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(1);
                }
            }
        }

        if let Some(b_opt) = &opts.baseline {
            let bp = resolve_sidecar_path(&base_dir, b_opt, DEFAULT_BASELINE_FILE);
            match filter_with_baseline(&base_dir, &bp, report.diagnostics) {
                Ok((filtered, _suppressed)) => report.diagnostics = filtered,
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(1);
                }
            }
        }

        if opts.gate {
            emit_gate_verdict(file_path, &base_dir, &report.diagnostics, &cross_files, &opts);
            return;
        }

        let duration = start.elapsed();
        emit_polyglot_report(
            file_path,
            &format!("Proyecto Universal ({} archivos)", report.files_scanned),
            0,
            duration,
            &report.diagnostics,
            &opts,
            true,
        );
        let has_errors = report
            .diagnostics
            .iter()
            .any(|d| matches!(d.severity, DiagnosticSeverity::Error | DiagnosticSeverity::Security));
        if has_errors {
            std::process::exit(1);
        }
        return;
    }

    let source = match fs::read(file_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error al leer '{}': {}", file_path, e);
            std::process::exit(1);
        }
    };

    let lang_kind = PolyglotDispatcher::detect_language(path_obj, &source);

    // Despacho universal para todos los lenguajes y formatos estructurados (no ASM/PE)
    if !matches!(lang_kind, LanguageKind::Asm | LanguageKind::PeBinary | LanguageKind::Unknown) {
        if opts.fix {
            match lang_kind {
                LanguageKind::Html | LanguageKind::Css => {
                    let source_str = String::from_utf8_lossy(&source);
                    let web_out = if lang_kind == LanguageKind::Html {
                        WebLinter::lint_html(path_obj, &source_str)
                    } else {
                        WebLinter::lint_css(path_obj, &source_str)
                    };
                    let (patched, fix_count) = WebLinter::apply_autofixes(&source_str, web_out.autofixes);
                    if fix_count > 0 {
                        if let Err(e) = fs::write(file_path, patched) {
                            eprintln!("Error al aplicar parches web en '{}': {}", file_path, e);
                            std::process::exit(1);
                        }
                        if opts.lin {
                            println!("FIX:OK|COUNT:{fix_count}|FILE:{file_path}");
                        } else {
                            println!("[asmlint --fix] {fix_count} parches seguros aplicados exitosamente en '{file_path}'.");
                        }
                    } else if opts.lin {
                        println!("FIX:OK|COUNT:0|FILE:{file_path}");
                    } else {
                        println!("[asmlint --fix] No se requirieron parches automáticos en '{file_path}'.");
                    }
                    return;
                }
                _ => {
                    eprintln!("[asmlint --fix] --fix automático soporta archivos .asm, .html/.htm, .css o carpetas completas.");
                    return;
                }
            }
        }

        let mut poly_diags = PolyglotDispatcher::lint_bytes(path_obj, &source, lang_kind);

        if opts.strict_verify {
            let ortho = CrossVerifier::verify_target(path_obj, &[path_obj.to_path_buf()]);
            CrossVerifier::merge_deduplicated(&mut poly_diags, ortho);
        }

        if opts.changed_hunks {
            match collect_git_changed_hunks(path_obj) {
                Ok(hunks) => {
                    poly_diags.retain(|d| line_in_changed_hunks(&hunks, &d.file, d.line));
                }
                Err(e) => {
                    eprintln!("[asmlint --changed-hunks] {}", e);
                    std::process::exit(1);
                }
            }
        }

        if let Some(wb_opt) = &opts.write_baseline {
            let bp = resolve_sidecar_path(&base_dir, wb_opt, DEFAULT_BASELINE_FILE);
            match save_baseline(&base_dir, &bp, &poly_diags) {
                Ok(count) => {
                    if opts.lin {
                        println!("BASELINE:OK|COUNT:{count}|FILE:{}", bp.display());
                    } else {
                        println!("[asmlint] Baseline guardado en '{}' ({} hallazgos).", bp.display(), count);
                    }
                    return;
                }
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(1);
                }
            }
        }

        if let Some(b_opt) = &opts.baseline {
            let bp = resolve_sidecar_path(&base_dir, b_opt, DEFAULT_BASELINE_FILE);
            match filter_with_baseline(&base_dir, &bp, poly_diags) {
                Ok((filtered, _)) => poly_diags = filtered,
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(1);
                }
            }
        }

        if opts.gate {
            emit_gate_verdict(
                file_path,
                &base_dir,
                &poly_diags,
                &[path_obj.to_path_buf()],
                &opts,
            );
            return;
        }

        let duration = start.elapsed();
        emit_polyglot_report(
            file_path,
            PolyglotDispatcher::language_label(lang_kind),
            source.len(),
            duration,
            &poly_diags,
            &opts,
            false,
        );

        let has_errors = poly_diags
            .iter()
            .any(|d| matches!(d.severity, DiagnosticSeverity::Error | DiagnosticSeverity::Security));
        if has_errors {
            std::process::exit(1);
        }
        return;
    }

    // Detección automática: ¿Es un binario PE ejecutable (.exe / .dll) o código fuente .asm?
    let is_pe = PeDisasmLinter::is_pe_binary(&source);

    let (issues, pe_asm_opt, parsed_lines_opt) = if is_pe {
        let pe_linter = PeDisasmLinter::new();
        match pe_linter.lint_pe_bytes(&source) {
            Ok((pe_issues, pe_asm)) => (pe_issues, Some(pe_asm), None),
            Err(e) => {
                eprintln!("Error analizando binario PE '{}': {}", file_path, e);
                std::process::exit(1);
            }
        }
    } else {
        let mut parser = Parser::new(&source);
        let lines = parser.parse_all();
        let engine = RuleEngine::new_all_rules();
        let analyzed_issues = engine.analyze(1, &lines);
        (analyzed_issues, None, Some(lines))
    };

    let duration = start.elapsed();

    if opts.shm {
        match MemoriaxShm::open() {
            Ok(shm) => {
                let _ = write_diagnostics_to_shm(&shm, &issues);
                if !opts.lin && !opts.json && !opts.sarif {
                    println!("MEMORIAx SHM: Diagnósticos sincronizados exitosamente (Magic 0x{:08X})", shm.header().magic);
                }
            }
            Err(e) => {
                if !opts.lin && !opts.json && !opts.sarif {
                    eprintln!("MEMORIAx SHM: {}", e);
                }
            }
        }
    }

    if opts.fix {
        if is_pe {
            eprintln!("[asmlint --fix] El modo --fix opera exclusivamente sobre código fuente (.asm), no sobre binarios ejecutables PE.");
            return;
        }
        let source_str = String::from_utf8_lossy(&source).to_string();
        let mut fix_count = 0;

        let raw_lines: Vec<&str> = source_str.lines().collect();
        let mut new_lines = Vec::new();

        let needs_cld_lines: HashSet<u32> = issues.iter().filter(|i| i.error_code == 0x0032).map(|i| i.line_number).collect();
        let unaligned_loop_lines: HashSet<u32> = issues.iter().filter(|i| i.error_code == 0x004A).map(|i| i.line_number).collect();
        let missing_vzeroupper_lines: HashSet<u32> = issues.iter().filter(|i| i.error_code == 0x0047).map(|i| i.line_number).collect();

        for (idx, line_content) in raw_lines.iter().enumerate() {
            let current_line_num = (idx + 1) as u32;

            if unaligned_loop_lines.contains(&current_line_num) {
                new_lines.push("    align 32");
                fix_count += 1;
            }

            if needs_cld_lines.contains(&current_line_num) {
                new_lines.push("    cld");
                fix_count += 1;
            }

            if missing_vzeroupper_lines.contains(&current_line_num) {
                new_lines.push("    vzeroupper");
                fix_count += 1;
            }

            new_lines.push(line_content);
        }

        if fix_count > 0 {
            let fixed_content = new_lines.join("\r\n") + "\r\n";
            match fs::write(file_path, fixed_content) {
                Ok(_) => {
                    println!("[asmlint --fix] {} parches quirurgicos de silicio aplicados exitosamente en '{}'.", fix_count, file_path);
                }
                Err(e) => {
                    eprintln!("Error al aplicar parches en '{}': {}", file_path, e);
                    std::process::exit(1);
                }
            }
        } else {
            println!("[asmlint --fix] No se requirieron parches automaticos (el codigo esta limpio o no tiene reglas auto-reparables).");
        }
        return;
    }

    if opts.simplify {
        if let Some(lines) = &parsed_lines_opt {
            let optimizer = PeepholeOptimizer::new();
            let suggestions = optimizer.optimize(lines);
            if opts.lin {
                println!("SIMPLIFY:COUNT:{}[\n", suggestions.len());
                for s in &suggestions {
                    let repl = s.replacement.replace('\n', "; ");
                    println!("  L{}|{} -> {}|{}", s.line, s.original, repl, s.performance_gain);
                }
                println!("]");
            } else {
                println!("=== Sugerencias de Optimización Peephole ({}) ===", suggestions.len());
                for s in &suggestions {
                    println!("• Línea {}: '{}' -> '{}'", s.line, s.original, s.replacement);
                    println!("  Ganancia: {}", s.performance_gain);
                }
                println!("==================================================");
            }
        } else {
            eprintln!("Error: --simplify solo es aplicable sobre código fuente .asm, no sobre binarios compilados.");
        }
        return;
    }

    if opts.json || opts.sarif {
        let mut unified = asm_issues_to_unified(path_obj, is_pe, &issues);
        if let Some(b_opt) = &opts.baseline {
            let bp = resolve_sidecar_path(&base_dir, b_opt, DEFAULT_BASELINE_FILE);
            match filter_with_baseline(&base_dir, &bp, unified) {
                Ok((filtered, _)) => unified = filtered,
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(1);
                }
            }
        }
        if opts.sarif {
            println!("{}", format_sarif_report(&unified));
        } else {
            let label = if is_pe { "Binario PE64" } else { "Ensamblador x86/x64" };
            println!("{}", format_json_report(file_path, label, &unified));
        }
        let has_err = unified
            .iter()
            .any(|d| matches!(d.severity, DiagnosticSeverity::Error | DiagnosticSeverity::Security));
        if has_err {
            std::process::exit(1);
        }
        return;
    }

    if let Some(wb_opt) = &opts.write_baseline {
        let bp = resolve_sidecar_path(&base_dir, wb_opt, DEFAULT_BASELINE_FILE);
        let unified = asm_issues_to_unified(path_obj, is_pe, &issues);
        match save_baseline(&base_dir, &bp, &unified) {
            Ok(count) => {
                if opts.lin {
                    println!("BASELINE:OK|COUNT:{count}|FILE:{}", bp.display());
                } else {
                    println!("[asmlint] Baseline guardado en '{}' ({} hallazgos).", bp.display(), count);
                }
                return;
            }
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        }
    }

    if opts.lin {
        if is_pe {
            let total_count = issues.len();
            let err_count = issues.iter().filter(|i| i.severity == 1).count();
            let warn_count = issues.iter().filter(|i| i.severity == 2).count();
            let note_count = issues.iter().filter(|i| i.severity == 3).count();
            println!(
                "LINT:PE64:STATUS:{}|TOTAL:{}|CRIT_ERR:{}|WARN:{}|SILICON_NOTES:{}|INFO:[Binario PE64 compilado analizado quirurgicamente. Las notas corresponden a padding/alineacion de hardware del compilador]",
                if err_count == 0 { "PASS" } else { "ANOMALIES" },
                total_count,
                err_count,
                warn_count,
                note_count
            );
        } else {
            println!("{}", format_report_lin(&issues));
        }
    } else if is_pe {
        let total_count = issues.len();
        let err_count = issues.iter().filter(|i| i.severity == 1).count();
        let warn_count = issues.iter().filter(|i| i.severity == 2).count();
        let note_count = issues.iter().filter(|i| i.severity == 3).count();

        println!("=== Reporte asmlint Quirúrgico (Binario Compilado PE64) ===");
        println!("Archivo: {} ({} bytes)", file_path, source.len());
        println!("Tiempo de análisis: {:.2?}", duration);
        println!("Total Instrucciones/Patrones Auditados: {}", total_count);
        println!("--------------------------------------------------");
        println!("📊 RESUMEN EJECUTIVO PARA AGENTES IA Y HUMANOS:");
        println!("  • Errores Críticos de Pila:        {}", err_count);
        println!("  • Advertencias Microarquitectura:  {}", warn_count);
        println!("  • Notas de Silicio / Padding NOP:  {}", note_count);
        println!("--------------------------------------------------");
        println!("🔍 DETALLE DE REGLAS DETECTADAS EN BINARIO:");
        let mut rule_counts: std::collections::BTreeMap<(u16, u16), usize> = std::collections::BTreeMap::new();
        for issue in &issues {
            *rule_counts.entry((issue.severity, issue.error_code)).or_insert(0) += 1;
        }
        for ((sev, code), count) in &rule_counts {
            let sev_str = match sev { 1 => "ERROR", 2 => "WARN", _ => "NOTE" };
            println!("  [{}] Regla 0x{:04X}: {} hallazgos", sev_str, code, count);
        }
        println!("--------------------------------------------------");
        println!("📋 LISTADO DE ERRORES CRÍTICOS EN BINARIO (excluyendo saltos .lbl 0x0013):");
        if let Some(pe_asm) = &pe_asm_opt {
            let pe_lines: Vec<&str> = pe_asm.lines().collect();
            for issue in &issues {
                if issue.severity == 1 && issue.error_code != 0x0013 {
                    let idx = issue.line_number.saturating_sub(1) as usize;
                    let line_txt = pe_lines.get(idx).map(|s| s.trim()).unwrap_or("");
                    println!("  -> L{} [0x{:04X}]: Regla 0x{:04X} | {}", issue.line_number, issue.byte_offset, issue.error_code, line_txt);
                }
            }
        }
        println!("--------------------------------------------------");
        println!("ℹ️  ACLARACIÓN DE SILICIO: Las 'Notas' no representan bugs ni fallos en el código;");
        println!("   son instrucciones de relleno de alineación (0x90/0xCC) insertadas por el compilador.");
        println!("   Estado del Binario: {}", if err_count == 0 { "✅ ÓPTIMO Y ESTABLE PARA EJECUCIÓN" } else { "⚠️  REQUIERE AUDITORÍA DE INVARIANTES" });
        println!("==================================================");
    } else {
        println!("=== Reporte ASMLint Quirúrgico ===");
        println!("Archivo: {} ({} bytes)", file_path, source.len());
        println!("Tiempo de análisis: {:.2?}", duration);
        println!("Hallazgos encontrados: {}", issues.len());
        println!("--------------------------------------------------");
        for issue in &issues {
            let sev = match issue.severity {
                1 => "ERROR",
                2 => "ADVERTENCIA",
                _ => "NOTA",
            };
            println!("[{}] Línea {}: Offset 0x{:04X} -> Regla 0x{:04X}", sev, issue.line_number, issue.byte_offset, issue.error_code);
        }
        println!("==================================================");
    }

    // Salir con código 1 si se detectaron errores críticos de severidad 1
    let has_critical_errors = issues.iter().any(|i| i.severity == 1);
    if has_critical_errors {
        std::process::exit(1);
    }
}

fn emit_polyglot_report(
    target_path: &str,
    label: &str,
    byte_len: usize,
    duration: std::time::Duration,
    poly_diags: &[UnifiedDiagnostic],
    opts: &CliOptions,
    show_file: bool,
) {
    if opts.sarif {
        println!("{}", format_sarif_report(poly_diags));
        return;
    }
    if opts.json {
        println!("{}", format_json_report(target_path, label, poly_diags));
        return;
    }
    if opts.lin {
        let err_n = poly_diags
            .iter()
            .filter(|d| matches!(d.severity, DiagnosticSeverity::Error))
            .count();
        let sec_n = poly_diags
            .iter()
            .filter(|d| matches!(d.severity, DiagnosticSeverity::Security))
            .count();
        let warn_n = poly_diags
            .iter()
            .filter(|d| matches!(d.severity, DiagnosticSeverity::Warning))
            .count();
        let perf_n = poly_diags
            .iter()
            .filter(|d| matches!(d.severity, DiagnosticSeverity::Performance | DiagnosticSeverity::Note))
            .count();

        if poly_diags.is_empty() {
            println!("LINT:OK|E=0|S=0|W=0|P=0");
        } else {
            let status = if err_n > 0 || sec_n > 0 { "FAIL" } else { "OK" };
            println!(
                "LINT:{status}|E={err_n}|S={sec_n}|W={warn_n}|P={perf_n}|POLY:COUNT:{}[",
                poly_diags.len()
            );
            let base = Path::new(target_path);
            for d in poly_diags {
                if show_file {
                    println!("  {}", d.to_lin_compact_rel(base));
                } else {
                    println!("  {}", d.to_lin_compact());
                }
            }
            println!("]");
        }
        return;
    }

    println!("=== Reporte asmlint Universal ({}) ===", label);
    if byte_len > 0 {
        println!("Objetivo: {} ({} bytes)", target_path, byte_len);
    } else {
        println!("Objetivo: {}", target_path);
    }
    println!("Tiempo de análisis: {:.2?}", duration);
    println!("Hallazgos encontrados: {}", poly_diags.len());
    println!("--------------------------------------------------");
    for d in poly_diags {
        let sev_str = match d.severity {
            DiagnosticSeverity::Error => "ERROR",
            DiagnosticSeverity::Warning => "ADVERTENCIA",
            DiagnosticSeverity::Performance => "RENDIMIENTO",
            DiagnosticSeverity::Security => "SEGURIDAD",
            DiagnosticSeverity::Note => "NOTA",
        };
        if show_file {
            let fname = d.file.display();
            println!("[{}] {}:{}:{} [{}] -> {}", sev_str, fname, d.line, d.col, d.code, d.message);
        } else {
            println!("[{}] Línea {}:{} [{}] -> {}", sev_str, d.line, d.col, d.code, d.message);
        }
        if let Some(sug) = &d.suggestion {
            println!("  💡 Sugerencia: {}", sug);
        }
    }
    println!("==================================================");
}

fn apply_directory_web_fixes(dir: &Path) -> (usize, usize) {
    let mut files_fixed = 0usize;
    let mut total_patches = 0usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if !matches!(name.as_str(), ".git" | "node_modules" | "target" | ".wrangler" | ".next" | ".venv") {
                let (sf, sp) = apply_directory_web_fixes(&p);
                files_fixed += sf;
                total_patches += sp;
            }
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let lower_ext = ext.to_ascii_lowercase();
            if matches!(lower_ext.as_str(), "html" | "htm" | "css")
                && let Ok(src) = fs::read_to_string(&p)
            {
                let out = if lower_ext == "css" {
                    WebLinter::lint_css(&p, &src)
                } else {
                    WebLinter::lint_html(&p, &src)
                };
                let (patched, count) = WebLinter::apply_autofixes(&src, out.autofixes);
                if count > 0 && fs::write(&p, patched).is_ok() {
                    files_fixed += 1;
                    total_patches += count;
                }
            }
        }
    }
    (files_fixed, total_patches)
}

fn run_standalone_mutate(path_obj: &Path, base_dir: &Path, opts: &CliOptions) {
    let mut target_files = if path_obj.is_dir() {
        ProjectLinter::lint_directory(path_obj).scanned_paths
    } else {
        vec![path_obj.to_path_buf()]
    };

    if opts.changed && path_obj.is_dir() {
        match collect_git_changed_paths(path_obj) {
            Ok(changed_set) => {
                target_files.retain(|p| changed_set.contains(&normalize_path_for_match(p)));
            }
            Err(e) => {
                eprintln!("[asmlint mutate --changed] {}", e);
                std::process::exit(1);
            }
        }
    }

    let cfg = MutationConfig {
        max_mutants: opts.max_mutants,
        min_score: opts.min_score,
        timeout_secs: opts.timeout_secs,
        test_cmd: opts.test_cmd.clone(),
    };

    let report = MutationEngine::run(base_dir, &target_files, &cfg);
    emit_mutation_report(&report, opts);

    if !report.passed {
        std::process::exit(1);
    }
}

fn emit_mutation_report(report: &MutationReport, opts: &CliOptions) {
    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }
    if opts.lin {
        println!("{}", MutationEngine::format_lin(report));
        return;
    }

    println!("=== Reporte asmlint Mutation Testing Quirúrgico ===");
    println!("Runner: {}", report.runner_used);
    if let Some(err) = &report.error {
        println!("Estado: ERROR — {}", err);
        println!("===================================================");
        return;
    }
    println!(
        "Score: {:.1}% (mínimo {:.1}%) | Eliminados: {} (timeouts: {}) | Sobrevivientes: {} | Total: {}",
        report.score_pct,
        report.min_score,
        report.killed,
        report.timed_out,
        report.survived.len(),
        report.total
    );
    for s in &report.survived {
        println!(
            "  [SURVIVED] {}:{} [{}] {} -> {}",
            s.file, s.line, s.operator, s.original_line, s.mutated_line
        );
    }
    println!(
        "Veredicto: {}",
        if report.passed { "PASS" } else { "FAIL" }
    );
    println!("===================================================");
}

fn emit_gate_verdict(
    target_path: &str,
    base_dir: &Path,
    diags: &[UnifiedDiagnostic],
    target_files: &[PathBuf],
    opts: &CliOptions,
) {
    let err_count = diags
        .iter()
        .filter(|d| matches!(d.severity, DiagnosticSeverity::Error))
        .count();
    let sec_count = diags
        .iter()
        .filter(|d| matches!(d.severity, DiagnosticSeverity::Security))
        .count();
    let comp_count = diags
        .iter()
        .filter(|d| d.code.starts_with("COMPLEXITY_"))
        .count();
    let contract_drift = diags
        .iter()
        .filter(|d| d.code == "CONTRACT_FROZEN_DRIFT")
        .count();

    let strict_status = if !opts.strict_verify {
        "SKIP"
    } else if err_count == 0 {
        "OK"
    } else {
        "FAIL"
    };

    let mutation_report = if opts.mutate {
        let cfg = MutationConfig {
            max_mutants: opts.max_mutants,
            min_score: opts.min_score,
            timeout_secs: opts.timeout_secs,
            test_cmd: opts.test_cmd.clone(),
        };
        Some(MutationEngine::run(base_dir, target_files, &cfg))
    } else {
        None
    };

    let mutate_ok = mutation_report.as_ref().map(|r| r.passed).unwrap_or(true);
    let mutate_tag = match &mutation_report {
        None => "SKIP".to_string(),
        Some(r) if r.error.is_some() => "ERROR".to_string(),
        Some(r) if r.passed => format!("OK({:.1}%)", r.score_pct),
        Some(r) => format!("FAIL({:.1}%)", r.score_pct),
    };

    let passed = err_count == 0
        && sec_count == 0
        && comp_count == 0
        && contract_drift == 0
        && mutate_ok;
    let verdict = if passed { "PASS" } else { "FAIL" };
    let contract_tag = if contract_drift == 0 { "OK" } else { "DRIFT" };

    if opts.json {
        let blockers: Vec<String> = diags
            .iter()
            .filter(|d| {
                matches!(d.severity, DiagnosticSeverity::Error | DiagnosticSeverity::Security)
                    || d.code.starts_with("COMPLEXITY_")
                    || d.code == "CONTRACT_FROZEN_DRIFT"
            })
            .take(20)
            .map(|d| d.to_lin_compact_rel(base_dir))
            .collect();
        let payload = serde_json::json!({
            "gate": verdict,
            "target": target_path,
            "errors": err_count,
            "security": sec_count,
            "complexity": comp_count,
            "contract_drift": contract_drift,
            "strict_verify": strict_status,
            "mutate": mutate_tag,
            "mutation_report": mutation_report,
            "blockers": blockers,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "GATE:{}|ERR:{}|SEC:{}|COMP:{}|CONTRACT:{}|STRICT:{}|MUTATE:{}",
            verdict, err_count, sec_count, comp_count, contract_tag, strict_status, mutate_tag
        );
        if !passed {
            let blockers: Vec<&UnifiedDiagnostic> = diags
                .iter()
                .filter(|d| {
                    matches!(d.severity, DiagnosticSeverity::Error | DiagnosticSeverity::Security)
                        || d.code.starts_with("COMPLEXITY_")
                        || d.code == "CONTRACT_FROZEN_DRIFT"
                })
                .take(10)
                .collect();
            if !blockers.is_empty() {
                println!("BLOCKERS[");
                for b in blockers {
                    println!("  {}", b.to_lin_compact_rel(base_dir));
                }
                println!("]");
            }
            if let Some(mr) = &mutation_report
                && !mr.passed
            {
                println!("{}", MutationEngine::format_lin(mr));
            }
        }
    }

    if !passed {
        std::process::exit(1);
    }
}

//! Subcomandos CLI para Coherencia Estructural y Bóveda de Módulos (Bloques B y D):
//! - `asmlint map <carpeta> [--lin | --json]` / `asmlint <carpeta> --map`
//! - `asmlint module-deps <archivo> [--root <carpeta>] [--lin | --json]` / `asmlint <archivo> --module-deps`
//! - `asmlint vault <list | export | import | yank> ...`

use std::path::{Path, PathBuf};

use asmlint::polyglot::contracts_engine::collect_project_files_public;
use asmlint::polyglot::module_vault::ModuleVault;
use asmlint::polyglot::structural_engine::{StructuralEngine, absolutize_path};

/// Intenta despachar subcomandos de nivel superior (`map`, `module-deps`, `vault`) o flags `--map` / `--module-deps`.
/// Devuelve `true` si el comando ya fue atendido.
pub fn try_dispatch_structural_cli(args: &[String]) -> bool {
    if args.len() < 2 {
        return false;
    }
    match args[1].as_str() {
        "vault" => {
            run_vault_cli(&args[2..]);
            return true;
        }
        "map" => {
            let target = args.get(2).map(String::as_str).unwrap_or(".");
            let lin = args.iter().any(|a| a == "--lin");
            let json = args.iter().any(|a| a == "--json");
            run_map_command(Path::new(target), lin, json);
            return true;
        }
        "module-deps" => {
            let Some(target) = args.get(2) else {
                eprintln!("Uso: asmlint module-deps <archivo> [--root <carpeta>] [--lin | --json]");
                std::process::exit(1);
            };
            let lin = args.iter().any(|a| a == "--lin");
            let json = args.iter().any(|a| a == "--json");
            let root = find_flag_value(&args[2..], "--root").map(PathBuf::from);
            run_module_deps_command(Path::new(target), root.as_deref(), lin, json);
            return true;
        }
        _ => {}
    }

    let has_map_flag = args.iter().any(|a| a == "--map");
    let has_deps_flag = args.iter().any(|a| a == "--module-deps");
    if has_map_flag || has_deps_flag {
        let target = args
            .iter()
            .skip(1)
            .find(|a| !a.starts_with('-'))
            .map(String::as_str)
            .unwrap_or(".");
        let lin = args.iter().any(|a| a == "--lin");
        let json = args.iter().any(|a| a == "--json");
        if has_map_flag {
            run_map_command(Path::new(target), lin, json);
        } else {
            let root = find_flag_value(&args[1..], "--root").map(PathBuf::from);
            run_module_deps_command(Path::new(target), root.as_deref(), lin, json);
        }
        return true;
    }

    false
}

fn find_flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    for (i, a) in args.iter().enumerate() {
        if let Some(val) = a.strip_prefix(&prefix) {
            return Some(val.to_string());
        }
        if a == flag
            && let Some(next) = args.get(i + 1)
        {
            return Some(next.clone());
        }
    }
    None
}

fn infer_project_root(file: &Path) -> PathBuf {
    let abs = absolutize_path(file);
    let start = if abs.is_file() {
        abs.parent().unwrap_or_else(|| Path::new("."))
    } else {
        abs.as_path()
    };
    let mut cur = Some(start);
    for _ in 0..8 {
        let Some(dir) = cur else { break };
        if dir.join("Cargo.toml").is_file()
            || dir.join("package.json").is_file()
            || dir.join("go.mod").is_file()
            || dir.join("pyproject.toml").is_file()
            || dir.join(".asmlint.toml").is_file()
            || dir.join(".git").exists()
        {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    start.to_path_buf()
}

fn run_map_command(target: &Path, lin: bool, json: bool) {
    if !target.is_dir() {
        eprintln!("Error: --map requiere una carpeta de proyecto como objetivo.");
        std::process::exit(1);
    }
    let mut files = Vec::new();
    collect_project_files_public(target, &mut files);
    let map = StructuralEngine::build_map(target, &files);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&map).unwrap_or_else(|_| "{}".to_string())
        );
    } else if lin {
        println!("{}", StructuralEngine::format_map_lin(&map));
    } else {
        println!("=== Mapa Estructural Vivo (asmlint --map) ===");
        println!(
            "Proyecto: {} | Archivos: {} | Símbolos públicos: {} | Huérfanos: {} | Duplicados: {}",
            map.root,
            map.files_total,
            map.total_public_symbols,
            map.orphan_modules.len(),
            map.duplicate_symbols.len()
        );
        for m in &map.modules {
            println!(
                "  • {} ({}, {}L) | types:[{}] | pub:[{}]",
                m.rel_path,
                m.lang,
                m.lines,
                m.public_types.join(", "),
                m.public_fns.join(", ")
            );
        }
    }
}

fn run_module_deps_command(target: &Path, root_override: Option<&Path>, lin: bool, json: bool) {
    let root = root_override
        .map(PathBuf::from)
        .unwrap_or_else(|| infer_project_root(target));
    match StructuralEngine::analyze_module_deps(&root, target) {
        Ok(rep) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else if lin {
                println!("{}", StructuralEngine::format_module_deps_lin(&rep));
            } else {
                println!("=== Análisis de Portabilidad y Dependencias de Módulo ===");
                println!("Entrada: {} ({})", rep.entry_file, rep.lang);
                println!("Cierre interno ({}): {}", rep.internal_files.len(), rep.internal_files.join(", "));
                println!("Tests detectados: {} ({})", if rep.has_tests { "SÍ" } else { "NO" }, rep.test_files.join(", "));
                println!("Dependencias externas: {}", rep.external_deps.join(", "));
                println!("Contrato público: types=[{}] fns=[{}]", rep.public_types.join(", "), rep.public_fns.join(", "));
                for w in &rep.portability_warnings {
                    println!("  ⚠ {}", w);
                }
            }
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    }
}

fn run_vault_cli(args: &[String]) {
    let Some(sub) = args.first().map(String::as_str) else {
        print_vault_usage();
        std::process::exit(1);
    };
    let lin = args.iter().any(|a| a == "--lin");
    let json = args.iter().any(|a| a == "--json");
    let vault_override = find_flag_value(args, "--vault-dir").map(PathBuf::from);
    let vault_dir = ModuleVault::resolve_vault_dir(vault_override.as_deref());

    match sub {
        "list" => {
            let items = ModuleVault::list_vault(&vault_dir);
            if json {
                println!("{}", serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".to_string()));
            } else if lin {
                println!("{}", ModuleVault::format_list_lin(&items));
            } else {
                println!("=== Bóveda Local de Módulos ({}) ===", vault_dir.display());
                if items.is_empty() {
                    println!("(vacía)");
                }
                for m in &items {
                    println!(
                        "  • {}@{} [{}] ({}, {} archivos, tests:{})",
                        m.name,
                        m.version,
                        m.status.to_uppercase(),
                        m.lang,
                        m.files.len(),
                        if m.has_tests { "sí" } else { "no" }
                    );
                }
            }
        }
        "export" => run_vault_export(&args[1..], &vault_dir, lin, json),
        "import" => run_vault_import(&args[1..], &vault_dir, lin, json),
        "yank" => run_vault_yank(&args[1..], &vault_dir, lin, json),
        _ => {
            print_vault_usage();
            std::process::exit(1);
        }
    }
}

fn run_vault_export(args: &[String], vault_dir: &Path, lin: bool, json: bool) {
    let Some(file_arg) = args.first().filter(|a| !a.starts_with('-')) else {
        eprintln!("Uso: asmlint vault export <archivo> --as <nombre> [--version 1.0.0] [--allow-untested]");
        std::process::exit(1);
    };
    let Some(name) = find_flag_value(args, "--as") else {
        eprintln!("Error: debe indicar `--as <nombre_modulo>`.");
        std::process::exit(1);
    };
    let version = find_flag_value(args, "--version").unwrap_or_else(|| "1.0.0".to_string());
    let allow_untested = args.iter().any(|a| a == "--allow-untested");
    let entry_path = Path::new(file_arg);
    let root = find_flag_value(args, "--root")
        .map(PathBuf::from)
        .unwrap_or_else(|| infer_project_root(entry_path));

    match ModuleVault::export_module(&root, entry_path, &name, &version, allow_untested, vault_dir) {
        Ok(mf) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&mf).unwrap_or_else(|_| "{}".to_string()));
            } else if lin {
                println!(
                    "VAULT_EXPORT:OK|MOD:{}@{}|STATUS:{}|FILES:{}|EXT:[{}]|SHA:{}",
                    mf.name,
                    mf.version,
                    mf.status.to_uppercase(),
                    mf.files.len(),
                    mf.external_deps.join(","),
                    &mf.bundle_sha256[..12]
                );
            } else {
                println!(
                    "[asmlint vault] Exportado `{}@{}` [{}] ({} archivo(s)) en '{}'.",
                    mf.name,
                    mf.version,
                    mf.status,
                    mf.files.len(),
                    vault_dir.display()
                );
            }
        }
        Err(e) => {
            eprintln!("VAULT_EXPORT:FAIL|{e}");
            std::process::exit(1);
        }
    }
}

fn run_vault_import(args: &[String], vault_dir: &Path, lin: bool, json: bool) {
    let Some(spec) = args.first().filter(|a| !a.starts_with('-')) else {
        eprintln!("Uso: asmlint vault import <nombre[@version]> --to <carpeta_destino> [--root <proyecto>] [--force]");
        std::process::exit(1);
    };
    let Some(dest_str) = find_flag_value(args, "--to") else {
        eprintln!("Error: debe indicar `--to <carpeta_destino>`.");
        std::process::exit(1);
    };
    let dest_dir = PathBuf::from(&dest_str);
    let project_root = find_flag_value(args, "--root")
        .map(PathBuf::from)
        .unwrap_or_else(|| infer_project_root(&dest_dir));
    let force = args.iter().any(|a| a == "--force");

    match ModuleVault::import_module(vault_dir, &project_root, &dest_dir, spec, force) {
        Ok(res) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".to_string()));
            } else if lin {
                println!(
                    "VAULT_IMPORT:OK|MOD:{}@{}|STATUS:{}|FILES:[{}]|EXT:[{}]|PUB:[{}]|LOCK:{}",
                    res.name,
                    res.version,
                    res.status.to_uppercase(),
                    res.installed_files.join(","),
                    res.external_deps.join(","),
                    res.public_fns.join(","),
                    res.lock_file
                );
            } else {
                println!(
                    "[asmlint vault] Importado `{}@{}` [{}]: {} archivo(s) instalados.",
                    res.name,
                    res.version,
                    res.status,
                    res.installed_files.len()
                );
                if !res.external_deps.is_empty() {
                    println!("  Dependencias externas requeridas: {}", res.external_deps.join(", "));
                }
                println!("  Lock actualizado: {}", res.lock_file);
            }
        }
        Err(e) => {
            eprintln!("VAULT_IMPORT:FAIL|{e}");
            std::process::exit(1);
        }
    }
}

fn run_vault_yank(args: &[String], vault_dir: &Path, lin: bool, json: bool) {
    let Some(spec) = args.first().filter(|a| !a.starts_with('-')) else {
        eprintln!("Uso: asmlint vault yank <nombre@version> --reason \"<motivo>\"");
        std::process::exit(1);
    };
    let Some((name, ver)) = spec.split_once('@') else {
        eprintln!("Error: especifique versión exacta en formato `<nombre>@<version>`.");
        std::process::exit(1);
    };
    let reason = find_flag_value(args, "--reason").unwrap_or_default();
    match ModuleVault::yank_module(vault_dir, name, ver, &reason) {
        Ok(mf) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&mf).unwrap_or_else(|_| "{}".to_string()));
            } else if lin {
                println!(
                    "VAULT_YANK:OK|MOD:{}@{}|REASON:{}",
                    mf.name,
                    mf.version,
                    mf.yank_reason.as_deref().unwrap_or("")
                );
            } else {
                println!(
                    "[asmlint vault] Versión `{}@{}` marcada como YANKED ({}).",
                    mf.name,
                    mf.version,
                    mf.yank_reason.as_deref().unwrap_or("")
                );
            }
        }
        Err(e) => {
            eprintln!("VAULT_YANK:FAIL|{e}");
            std::process::exit(1);
        }
    }
}

fn print_vault_usage() {
    eprintln!("Uso de bóveda local trazable (`asmlint vault`):");
    eprintln!("  asmlint vault list [--vault-dir <dir>] [--lin | --json]");
    eprintln!("  asmlint vault export <archivo> --as <nombre> [--version 1.0.0] [--root <dir>] [--allow-untested] [--vault-dir <dir>]");
    eprintln!("  asmlint vault import <nombre[@version]> --to <dest_dir> [--root <proyecto>] [--force] [--vault-dir <dir>]");
    eprintln!("  asmlint vault yank <nombre@version> --reason \"<motivo>\" [--vault-dir <dir>]");
}

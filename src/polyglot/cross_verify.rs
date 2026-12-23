//! Motor de Doble Verificación Ortogonal (`--strict-verify`, inspirado en multi-kernel Lean `con-ron` / `nanoda`).
//! Cruza el motor estático interno de `asmlint` contra compiladores y verificadores independientes instalados
//! (`cargo clippy`/`cargo check`, `go vet`, `tsc --noEmit`, `ruff`, `lean --json`), sin descargar nada de red.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};

pub struct CrossVerifier;

impl CrossVerifier {
    /// Ejecuta verificadores ortogonales disponibles localmente según los archivos/manifiestos del objetivo.
    pub fn verify_target(target_root: &Path, scanned_files: &[PathBuf]) -> Vec<UnifiedDiagnostic> {
        let mut extra = Vec::new();
        let root_dir = if target_root.is_dir() {
            target_root
        } else {
            target_root.parent().unwrap_or_else(|| Path::new("."))
        };

        let mut has_rust = false;
        let mut has_go = false;
        let mut has_ts = false;
        let mut js_ts_files: Vec<PathBuf> = Vec::new();
        let mut py_files: Vec<PathBuf> = Vec::new();
        let mut lean_files: Vec<PathBuf> = Vec::new();
        let mut gha_files: Vec<PathBuf> = Vec::new();
        let mut docker_files: Vec<PathBuf> = Vec::new();
        let mut sh_files: Vec<PathBuf> = Vec::new();

        for f in scanned_files {
            let fname = f
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let norm = f.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
            if fname == "dockerfile" || fname.starts_with("dockerfile.") || fname.ends_with(".dockerfile") {
                docker_files.push(f.clone());
                continue;
            }
            if let Some(ext) = f.extension().and_then(|e| e.to_str()) {
                match ext.to_ascii_lowercase().as_str() {
                    "rs" => has_rust = true,
                    "go" => has_go = true,
                    "ts" | "tsx" | "mts" | "cts" => {
                        has_ts = true;
                        js_ts_files.push(f.clone());
                    }
                    "js" | "jsx" | "mjs" | "cjs" => js_ts_files.push(f.clone()),
                    "py" | "pyw" => py_files.push(f.clone()),
                    "lean" => lean_files.push(f.clone()),
                    "yml" | "yaml" if norm.contains("/.github/workflows/") => gha_files.push(f.clone()),
                    "sh" | "bash" => sh_files.push(f.clone()),
                    _ => {}
                }
            }
        }

        // 1. Rust: cargo clippy / cargo check (solo si hay Cargo.toml ancestro)
        if has_rust && let Some(cargo_dir) = find_ancestor_with(root_dir, "Cargo.toml") {
            run_cargo_cross_verify(&cargo_dir, target_root, &mut extra);
        }

        // 2. Go: go vet ./... (solo si hay go.mod ancestro)
        if has_go && let Some(go_dir) = find_ancestor_with(root_dir, "go.mod") {
            run_go_vet(&go_dir, &mut extra);
        }

        // 3. TypeScript: tsc local (node_modules/.bin/tsc o PATH) con --noEmit
        if has_ts && let Some(ts_dir) = find_ancestor_with(root_dir, "tsconfig.json") {
            run_tsc_check(&ts_dir, &mut extra);
        }

        // 3b. JS/TS: oxlint --format json (si está instalado en PATH)
        if !js_ts_files.is_empty() {
            run_oxlint_check(root_dir, &js_ts_files, &mut extra);
        }

        // 4. Python: ruff check --output-format json (si está instalado)
        if !py_files.is_empty() {
            run_ruff_check(root_dir, &py_files, &mut extra);
        }

        // 5. Lean 4: lean --json sobre archivos .lean si el toolchain `lean` existe en PATH
        if !lean_files.is_empty() {
            run_lean_kernel_check(&lean_files, &mut extra);
        }

        // 6. GitHub Actions: zizmor --format sarif (si está instalado)
        if !gha_files.is_empty() {
            run_zizmor_check(root_dir, &gha_files, &mut extra);
        }

        // 7. Dockerfile: hadolint -f json (si está instalado)
        if !docker_files.is_empty() {
            run_hadolint_check(&docker_files, &mut extra);
        }

        // 8. Shell: shellcheck -f json (si está instalado)
        if !sh_files.is_empty() {
            run_shellcheck(&sh_files, &mut extra);
        }

        extra
    }

    /// Deduplica diagnósticos ortogonales contra los ya emitidos por el motor primario.
    pub fn merge_deduplicated(
        primary: &mut Vec<UnifiedDiagnostic>,
        orthogonal: Vec<UnifiedDiagnostic>,
    ) {
        let mut seen: HashSet<(String, u32, String)> = primary
            .iter()
            .map(|d| (d.file.to_string_lossy().to_string(), d.line, d.code.clone()))
            .collect();

        for d in orthogonal {
            let key = (d.file.to_string_lossy().to_string(), d.line, d.code.clone());
            if seen.insert(key) {
                primary.push(d);
            }
        }
    }
}

fn find_ancestor_with(start: &Path, filename: &str) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join(filename).is_file() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn cargo_toml_has_features(cargo_dir: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(cargo_dir.join("Cargo.toml")) else {
        return false;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return false;
    };
    val.get("features")
        .and_then(|f| f.as_table())
        .is_some_and(|t| !t.is_empty())
}

fn run_cargo_cross_verify(cargo_dir: &Path, target_root: &Path, out: &mut Vec<UnifiedDiagnostic>) {
    let cfg = crate::polyglot::config::AsmlintConfig::load_from_ancestors(cargo_dir);
    let mut base_args: Vec<&str> = Vec::new();
    if cfg.offline {
        base_args.push("--offline");
    }

    run_cargo_clippy_with_args(cargo_dir, target_root, &base_args, out);

    if cfg.check_no_default_features && cargo_toml_has_features(cargo_dir) {
        let mut no_def_args = base_args.clone();
        no_def_args.push("--no-default-features");
        run_cargo_clippy_with_args(cargo_dir, target_root, &no_def_args, out);
    }

    for feat in &cfg.features_matrix {
        let mut mat_args = base_args.clone();
        mat_args.push("--no-default-features");
        mat_args.push("--features");
        mat_args.push(feat.as_str());
        run_cargo_clippy_with_args(cargo_dir, target_root, &mat_args, out);
    }
}

fn run_cargo_clippy_with_args(
    cargo_dir: &Path,
    target_root: &Path,
    extra_args: &[&str],
    out: &mut Vec<UnifiedDiagnostic>,
) {
    let mut cmd = Command::new("cargo");
    cmd.arg("clippy")
        .arg("--all-targets")
        .arg("--message-format=json")
        .arg("--quiet")
        .args(extra_args)
        .current_dir(cargo_dir);

    let Ok(output) = cmd.output() else {
        out.push(UnifiedDiagnostic::new(
            "cross",
            "CROSS_VERIFY_UNAVAILABLE",
            target_root,
            1,
            1,
            "Verificador ortogonal `cargo` no disponible en PATH.",
            DiagnosticSeverity::Note,
        ));
        return;
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut parsed_any = false;
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("reason").and_then(|r| r.as_str()) != Some("compiler-message") {
            continue;
        }
        parsed_any = true;
        let Some(msg) = v.get("message") else {
            continue;
        };
        let level = msg.get("level").and_then(|l| l.as_str()).unwrap_or("warning");
        if matches!(level, "note" | "help") {
            continue;
        }
        let text = msg.get("message").and_then(|m| m.as_str()).unwrap_or("");
        let code = msg
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(|c| c.as_str())
            .unwrap_or("rustc");

        let span = msg.get("spans").and_then(|s| s.as_array()).and_then(|arr| {
            arr.iter()
                .find(|sp| sp.get("is_primary").and_then(|p| p.as_bool()) == Some(true))
                .or_else(|| arr.first())
        });
        let (file, line_no, col_no) = if let Some(sp) = span {
            let fn_rel = sp.get("file_name").and_then(|f| f.as_str()).unwrap_or("src/lib.rs");
            let l = sp.get("line_start").and_then(|x| x.as_u64()).unwrap_or(1) as u32;
            let c = sp.get("column_start").and_then(|x| x.as_u64()).unwrap_or(1) as u32;
            (cargo_dir.join(fn_rel), l, c)
        } else {
            (target_root.to_path_buf(), 1, 1)
        };

        let sev = if level == "error" {
            DiagnosticSeverity::Error
        } else {
            DiagnosticSeverity::Warning
        };
        out.push(UnifiedDiagnostic::new(
            "cross-rust",
            format!("rustc::{code}"),
            file,
            line_no,
            col_no,
            text,
            sev,
        ));
    }

    if !parsed_any && !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if let Some(first_err) = stderr.lines().find(|l| l.contains("error")) {
            out.push(UnifiedDiagnostic::new(
                "cross-rust",
                "rustc::build_failed",
                cargo_dir.join("Cargo.toml"),
                1,
                1,
                first_err.trim(),
                DiagnosticSeverity::Error,
            ));
        }
    }
}

fn run_go_vet(go_dir: &Path, out: &mut Vec<UnifiedDiagnostic>) {
    let Ok(output) = Command::new("go")
        .args(["vet", "./..."])
        .current_dir(go_dir)
        .output()
    else {
        return;
    };
    if output.status.success() {
        return;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    for line in stderr.lines() {
        let parts: Vec<&str> = line.splitn(4, ':').collect();
        if parts.len() >= 4
            && let Ok(line_no) = parts[1].trim().parse::<u32>()
        {
            let col_no = parts[2].trim().parse::<u32>().unwrap_or(1);
            out.push(UnifiedDiagnostic::new(
                "cross-go",
                "go::vet",
                go_dir.join(parts[0].trim()),
                line_no,
                col_no,
                parts[3].trim(),
                DiagnosticSeverity::Warning,
            ));
        }
    }
}

fn run_tsc_check(ts_dir: &Path, out: &mut Vec<UnifiedDiagnostic>) {
    let local_win = ts_dir.join("node_modules").join(".bin").join("tsc.cmd");
    let local_unix = ts_dir.join("node_modules").join(".bin").join("tsc");
    let tsc_bin: &Path = if local_win.is_file() {
        &local_win
    } else if local_unix.is_file() {
        &local_unix
    } else {
        Path::new("tsc")
    };

    let Ok(output) = Command::new(tsc_bin)
        .args(["--noEmit", "--pretty", "false"])
        .current_dir(ts_dir)
        .output()
    else {
        return;
    };
    if output.status.success() {
        return;
    }

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for line in combined.lines() {
        // formato: path/file.ts(line,col): error TS2345: message
        if let Some(lp) = line.find('(')
            && let Some(rp_rel) = line[lp + 1..].find("): ")
        {
            let coords = &line[lp + 1..lp + 1 + rp_rel];
            let mut it = coords.split(',');
            if let (Some(l_s), Some(c_s)) = (it.next(), it.next())
                && let (Ok(l_no), Ok(c_no)) = (l_s.trim().parse::<u32>(), c_s.trim().parse::<u32>())
            {
                let fpath = ts_dir.join(line[..lp].trim());
                let msg = line[lp + 1 + rp_rel + 3..].trim();
                let sev = if msg.starts_with("error") {
                    DiagnosticSeverity::Error
                } else {
                    DiagnosticSeverity::Warning
                };
                out.push(UnifiedDiagnostic::new(
                    "cross-ts",
                    "tsc::typecheck",
                    fpath,
                    l_no,
                    c_no,
                    msg,
                    sev,
                ));
            }
        }
    }
}

fn run_ruff_check(root_dir: &Path, py_files: &[PathBuf], out: &mut Vec<UnifiedDiagnostic>) {
    let mut cmd = Command::new("ruff");
    cmd.args(["check", "--output-format", "json"]).current_dir(root_dir);
    for f in py_files.iter().take(64) {
        cmd.arg(f);
    }
    let Ok(output) = cmd.output() else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(&stdout) else {
        return;
    };
    for item in items {
        let code = item.get("code").and_then(|c| c.as_str()).unwrap_or("ruff");
        let msg = item.get("message").and_then(|m| m.as_str()).unwrap_or("");
        let fname = item.get("filename").and_then(|f| f.as_str()).unwrap_or("script.py");
        let loc = item.get("location");
        let row = loc.and_then(|l| l.get("row")).and_then(|r| r.as_u64()).unwrap_or(1) as u32;
        let col = loc.and_then(|l| l.get("column")).and_then(|c| c.as_u64()).unwrap_or(1) as u32;
        out.push(UnifiedDiagnostic::new(
            "cross-python",
            format!("ruff::{code}"),
            fname,
            row,
            col,
            msg,
            DiagnosticSeverity::Warning,
        ));
    }
}

fn run_lean_kernel_check(lean_files: &[PathBuf], out: &mut Vec<UnifiedDiagnostic>) {
    for file in lean_files.iter().take(16) {
        let Ok(output) = Command::new("lean").arg("--json").arg(file).output() else {
            return;
        };
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for line in combined.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let severity_str = v.get("severity").and_then(|s| s.as_str()).unwrap_or("warning");
            let data = v.get("data").and_then(|d| d.as_str()).unwrap_or("");
            if data.is_empty() {
                continue;
            }
            let pos = v.get("pos");
            let line_no = pos.and_then(|p| p.get("line")).and_then(|l| l.as_u64()).unwrap_or(1) as u32;
            let col_no = pos.and_then(|p| p.get("column")).and_then(|c| c.as_u64()).unwrap_or(0) as u32 + 1;
            let sev = if severity_str == "error" {
                DiagnosticSeverity::Error
            } else {
                DiagnosticSeverity::Warning
            };
            out.push(UnifiedDiagnostic::new(
                "cross-lean",
                "lean::kernel",
                file,
                line_no,
                col_no,
                data,
                sev,
            ));
        }
    }
}

fn run_oxlint_check(root_dir: &Path, files: &[PathBuf], out: &mut Vec<UnifiedDiagnostic>) {
    let mut cmd = Command::new("oxlint");
    cmd.args(["--format", "json"]).current_dir(root_dir);
    for f in files.iter().take(64) {
        cmd.arg(f);
    }
    let Ok(output) = cmd.output() else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&stdout) else {
        return;
    };
    let Some(arr) = v.get("diagnostics").and_then(|d| d.as_array()) else {
        return;
    };
    for item in arr {
        let code = item.get("code").and_then(|c| c.as_str()).unwrap_or("oxlint");
        let msg = item.get("message").and_then(|m| m.as_str()).unwrap_or("");
        let fname = item.get("filename").and_then(|f| f.as_str()).unwrap_or("index.js");
        let sev_str = item.get("severity").and_then(|s| s.as_str()).unwrap_or("warning");
        let span = item
            .get("labels")
            .and_then(|l| l.as_array())
            .and_then(|a| a.first())
            .and_then(|l| l.get("span"));
        let line_no = span.and_then(|s| s.get("line")).and_then(|n| n.as_u64()).unwrap_or(1) as u32;
        let col_no = span.and_then(|s| s.get("column")).and_then(|n| n.as_u64()).unwrap_or(1) as u32;
        let sev = if sev_str.eq_ignore_ascii_case("error") {
            DiagnosticSeverity::Error
        } else {
            DiagnosticSeverity::Warning
        };
        out.push(UnifiedDiagnostic::new(
            "cross-js",
            format!("oxlint::{code}"),
            root_dir.join(fname),
            line_no,
            col_no,
            msg,
            sev,
        ));
    }
}

fn run_zizmor_check(root_dir: &Path, files: &[PathBuf], out: &mut Vec<UnifiedDiagnostic>) {
    let mut cmd = Command::new("zizmor");
    cmd.args(["--format", "sarif"]).current_dir(root_dir);
    for f in files.iter().take(32) {
        cmd.arg(f);
    }
    let Ok(output) = cmd.output() else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&stdout) else {
        return;
    };
    let Some(results) = v
        .get("runs")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .and_then(|run| run.get("results"))
        .and_then(|res| res.as_array())
    else {
        return;
    };
    for res in results {
        let code = res.get("ruleId").and_then(|c| c.as_str()).unwrap_or("zizmor");
        let msg = res
            .get("message")
            .and_then(|m| m.get("text"))
            .and_then(|t| t.as_str())
            .unwrap_or("");
        let loc = res
            .get("locations")
            .and_then(|l| l.as_array())
            .and_then(|a| a.first())
            .and_then(|l| l.get("physicalLocation"));
        let uri = loc
            .and_then(|p| p.get("artifactLocation"))
            .and_then(|a| a.get("uri"))
            .and_then(|u| u.as_str())
            .unwrap_or(".github/workflows/ci.yml");
        let line_no = loc
            .and_then(|p| p.get("region"))
            .and_then(|r| r.get("startLine"))
            .and_then(|n| n.as_u64())
            .unwrap_or(1) as u32;
        out.push(UnifiedDiagnostic::new(
            "cross-gha",
            format!("zizmor::{code}"),
            root_dir.join(uri),
            line_no,
            1,
            msg,
            DiagnosticSeverity::Security,
        ));
    }
}

fn run_hadolint_check(files: &[PathBuf], out: &mut Vec<UnifiedDiagnostic>) {
    for f in files.iter().take(16) {
        let Ok(output) = Command::new("hadolint").args(["-f", "json"]).arg(f).output() else {
            return;
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(&stdout) else {
            continue;
        };
        for item in items {
            let code = item.get("code").and_then(|c| c.as_str()).unwrap_or("hadolint");
            let msg = item.get("message").and_then(|m| m.as_str()).unwrap_or("");
            let line_no = item.get("line").and_then(|n| n.as_u64()).unwrap_or(1) as u32;
            let level = item.get("level").and_then(|l| l.as_str()).unwrap_or("warning");
            let sev = if level == "error" {
                DiagnosticSeverity::Error
            } else {
                DiagnosticSeverity::Warning
            };
            out.push(UnifiedDiagnostic::new(
                "cross-docker",
                format!("hadolint::{code}"),
                f,
                line_no,
                1,
                msg,
                sev,
            ));
        }
    }
}

fn run_shellcheck(files: &[PathBuf], out: &mut Vec<UnifiedDiagnostic>) {
    let mut cmd = Command::new("shellcheck");
    cmd.args(["-f", "json"]);
    for f in files.iter().take(32) {
        cmd.arg(f);
    }
    let Ok(output) = cmd.output() else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(&stdout) else {
        return;
    };
    for item in items {
        let code = item.get("code").and_then(|c| c.as_u64()).unwrap_or(0);
        let msg = item.get("message").and_then(|m| m.as_str()).unwrap_or("");
        let fname = item.get("file").and_then(|f| f.as_str()).unwrap_or("script.sh");
        let line_no = item.get("line").and_then(|n| n.as_u64()).unwrap_or(1) as u32;
        let col_no = item.get("column").and_then(|n| n.as_u64()).unwrap_or(1) as u32;
        let level = item.get("level").and_then(|l| l.as_str()).unwrap_or("warning");
        let sev = if level == "error" {
            DiagnosticSeverity::Error
        } else {
            DiagnosticSeverity::Warning
        };
        out.push(UnifiedDiagnostic::new(
            "cross-shell",
            format!("shellcheck::SC{code}"),
            fname,
            line_no,
            col_no,
            msg,
            sev,
        ));
    }
}

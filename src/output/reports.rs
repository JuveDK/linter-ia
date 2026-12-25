//! Formatos estándar (`--json`, `--sarif`), supresión por `--baseline` y filtro incremental `--changed` (git).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::LintIssue;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};

pub const DEFAULT_BASELINE_FILE: &str = ".asmlint_baseline.json";

#[derive(Debug, Serialize)]
struct JsonReport<'a> {
    tool: &'static str,
    version: &'static str,
    target: &'a str,
    language: &'a str,
    total: usize,
    errors: usize,
    warnings: usize,
    security: usize,
    performance: usize,
    notes: usize,
    diagnostics: Vec<JsonDiagItem>,
}

#[derive(Debug, Serialize)]
struct JsonDiagItem {
    lang: String,
    code: String,
    severity: &'static str,
    file: String,
    line: u32,
    col: u32,
    message: String,
    suggestion: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BaselineEntry {
    pub code: String,
    pub rel_path: String,
    pub snippet_hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct BaselineFile {
    version: String,
    entries: Vec<BaselineEntry>,
}

pub fn asm_issues_to_unified(path: &Path, is_pe: bool, issues: &[LintIssue]) -> Vec<UnifiedDiagnostic> {
    let lang = if is_pe { "pe64" } else { "asm" };
    issues
        .iter()
        .map(|iss| {
            let sev = match iss.severity {
                1 => DiagnosticSeverity::Error,
                2 => DiagnosticSeverity::Warning,
                _ => DiagnosticSeverity::Note,
            };
            UnifiedDiagnostic::new(
                lang,
                format!("0x{:04X}", iss.error_code),
                path,
                iss.line_number,
                1,
                format!(
                    "Regla {} 0x{:04X} (offset 0x{:04X})",
                    if is_pe { "PE64" } else { "ASM" },
                    iss.error_code,
                    iss.byte_offset
                ),
                sev,
            )
        })
        .collect()
}

pub fn format_json_report(target: &str, label: &str, diags: &[UnifiedDiagnostic]) -> String {
    let mut errors = 0usize;
    let mut warnings = 0usize;
    let mut security = 0usize;
    let mut performance = 0usize;
    let mut notes = 0usize;

    let items: Vec<JsonDiagItem> = diags
        .iter()
        .map(|d| {
            let sev_str = match d.severity {
                DiagnosticSeverity::Error => {
                    errors += 1;
                    "error"
                }
                DiagnosticSeverity::Warning => {
                    warnings += 1;
                    "warning"
                }
                DiagnosticSeverity::Security => {
                    security += 1;
                    "security"
                }
                DiagnosticSeverity::Performance => {
                    performance += 1;
                    "performance"
                }
                DiagnosticSeverity::Note => {
                    notes += 1;
                    "note"
                }
            };
            JsonDiagItem {
                lang: d.lang.to_string(),
                code: d.code.clone(),
                severity: sev_str,
                file: d.file.to_string_lossy().replace('\\', "/"),
                line: d.line,
                col: d.col,
                message: d.message.clone(),
                suggestion: d.suggestion.clone(),
            }
        })
        .collect();

    let payload = JsonReport {
        tool: "asmlint",
        version: env!("CARGO_PKG_VERSION"),
        target,
        language: label,
        total: diags.len(),
        errors,
        warnings,
        security,
        performance,
        notes,
        diagnostics: items,
    };

    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

pub fn format_sarif_report(diags: &[UnifiedDiagnostic]) -> String {
    let mut rules_seen: BTreeSet<String> = BTreeSet::new();
    let mut rules_json = Vec::new();
    let mut results_json = Vec::new();

    for d in diags {
        if rules_seen.insert(d.code.clone()) {
            rules_json.push(serde_json::json!({
                "id": d.code,
                "shortDescription": { "text": d.code }
            }));
        }
        let level = match d.severity {
            DiagnosticSeverity::Error | DiagnosticSeverity::Security => "error",
            DiagnosticSeverity::Warning | DiagnosticSeverity::Performance => "warning",
            DiagnosticSeverity::Note => "note",
        };
        let uri = d.file.to_string_lossy().replace('\\', "/");
        results_json.push(serde_json::json!({
            "ruleId": d.code,
            "level": level,
            "message": { "text": d.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri },
                    "region": {
                        "startLine": d.line.max(1),
                        "startColumn": d.col.max(1)
                    }
                }
            }]
        }));
    }

    let sarif = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "asmlint",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com",
                    "rules": rules_json
                }
            },
            "results": results_json
        }]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}

pub fn save_baseline(
    base_dir: &Path,
    out_path: &Path,
    diags: &[UnifiedDiagnostic],
) -> Result<usize, String> {
    let mut file_cache: HashMap<PathBuf, Vec<String>> = HashMap::new();
    let mut entries_set: BTreeSet<BaselineEntry> = BTreeSet::new();

    for d in diags {
        entries_set.insert(build_baseline_entry(base_dir, d, &mut file_cache));
    }

    let entries: Vec<BaselineEntry> = entries_set.into_iter().collect();
    let count = entries.len();
    let payload = BaselineFile {
        version: "1.0".to_string(),
        entries,
    };
    let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
    fs::write(out_path, json).map_err(|e| format!("No se pudo escribir baseline '{}': {}", out_path.display(), e))?;
    Ok(count)
}

pub fn filter_with_baseline(
    base_dir: &Path,
    baseline_path: &Path,
    diags: Vec<UnifiedDiagnostic>,
) -> Result<(Vec<UnifiedDiagnostic>, usize), String> {
    let raw = fs::read_to_string(baseline_path)
        .map_err(|e| format!("No se pudo leer baseline '{}': {}", baseline_path.display(), e))?;
    let parsed: BaselineFile = serde_json::from_str(&raw)
        .map_err(|e| format!("Baseline JSON inválido en '{}': {}", baseline_path.display(), e))?;

    let known: HashSet<BaselineEntry> = parsed.entries.into_iter().collect();
    let mut file_cache: HashMap<PathBuf, Vec<String>> = HashMap::new();
    let mut remaining = Vec::new();
    let mut suppressed = 0usize;

    for d in diags {
        let entry = build_baseline_entry(base_dir, &d, &mut file_cache);
        if known.contains(&entry) {
            suppressed += 1;
        } else {
            remaining.push(d);
        }
    }

    Ok((remaining, suppressed))
}

/// Obtiene el conjunto de rutas absolutas modificadas o sin seguimiento según `git status --porcelain`.
pub fn collect_git_changed_paths(target_dir: &Path) -> Result<HashSet<PathBuf>, String> {
    let query_dir = if target_dir.is_file() {
        target_dir.parent().unwrap_or(target_dir)
    } else {
        target_dir
    };
    let top_out = Command::new("git")
        .arg("-C")
        .arg(query_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|e| format!("No se pudo ejecutar git: {}", e))?;

    if !top_out.status.success() {
        return Err("El directorio objetivo no pertenece a un repositorio Git.".to_string());
    }

    let repo_root = PathBuf::from(String::from_utf8_lossy(&top_out.stdout).trim());
    let st_out = Command::new("git")
        .arg("-C")
        .arg(&repo_root)
        .args(["-c", "core.quotepath=false", "status", "--porcelain", "-uall"])
        .output()
        .map_err(|e| format!("Error consultando `git status`: {}", e))?;

    if !st_out.status.success() {
        return Err("`git status --porcelain` falló.".to_string());
    }

    let mut changed = HashSet::new();
    let stdout = String::from_utf8_lossy(&st_out.stdout);
    for line in stdout.lines() {
        if line.len() < 4 {
            continue;
        }
        let Some(status) = line.get(..2) else {
            continue;
        };
        if status.contains('D') {
            continue;
        }
        let Some(raw_rel_slice) = line.get(3..) else {
            continue;
        };
        let raw_rel = raw_rel_slice.trim();
        let rel = if let Some((_, new_part)) = raw_rel.split_once(" -> ") {
            new_part.trim()
        } else {
            raw_rel
        }
        .trim_matches('"');

        let abs = repo_root.join(rel);
        changed.insert(normalize_path_for_match(&abs));
    }

    Ok(changed)
}

pub fn normalize_path_for_match(p: &Path) -> PathBuf {
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        PathBuf::from(stripped.replace('/', "\\").to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        canon
    }
}

/// SUG-038: Parsea los rangos `@@ -a,b +c,d @@` de `git diff -U0` y devuelve
/// mapa `ruta_normalizada -> Vec<(linea_inicio, linea_fin)>` (1-based inclusivo).
pub fn parse_git_diff_hunks(repo_root: &Path, diff_stdout: &str) -> HashMap<PathBuf, Vec<(u32, u32)>> {
    let mut hunks: HashMap<PathBuf, Vec<(u32, u32)>> = HashMap::new();
    let mut current_file: Option<PathBuf> = None;

    for line in diff_stdout.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            let rel = rest.trim().trim_matches('"');
            let abs = normalize_path_for_match(&repo_root.join(rel));
            hunks.entry(abs.clone()).or_default();
            current_file = Some(abs);
            continue;
        }
        if line.starts_with("+++ /dev/null") {
            current_file = None;
            continue;
        }
        if line.starts_with("@@ ")
            && let Some(ref file) = current_file
            && let Some(plus_pos) = line.find(" +")
        {
            let after_plus = &line[plus_pos + 2..];
            let token = after_plus
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            let (start, count) = if let Some((s, c)) = token.split_once(',') {
                (s.parse::<u32>().unwrap_or(0), c.parse::<u32>().unwrap_or(0))
            } else {
                (token.parse::<u32>().unwrap_or(0), 1)
            };
            if start > 0 && count > 0
                && let Some(ranges) = hunks.get_mut(file)
            {
                let end = start.saturating_add(count - 1);
                ranges.push((start, end));
            }
        }
    }

    hunks
}

/// SUG-038: Obtiene las líneas modificadas (staged + unstaged + archivos nuevos) vía `git diff -U0`.
pub fn collect_git_changed_hunks(target_path: &Path) -> Result<HashMap<PathBuf, Vec<(u32, u32)>>, String> {
    let query_dir = if target_path.is_file() {
        target_path.parent().unwrap_or(target_path)
    } else {
        target_path
    };

    let top_out = Command::new("git")
        .arg("-C")
        .arg(query_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|e| format!("No se pudo ejecutar git: {}", e))?;

    if !top_out.status.success() {
        return Err("El directorio objetivo no pertenece a un repositorio Git.".to_string());
    }

    let repo_root = PathBuf::from(String::from_utf8_lossy(&top_out.stdout).trim());
    let mut hunks: HashMap<PathBuf, Vec<(u32, u32)>> = HashMap::new();

    let diff_head = Command::new("git")
        .arg("-C")
        .arg(&repo_root)
        .args(["diff", "-U0", "--no-color", "HEAD"])
        .output()
        .map_err(|e| format!("Error ejecutando `git diff`: {}", e))?;

    if diff_head.status.success() {
        let parsed = parse_git_diff_hunks(&repo_root, &String::from_utf8_lossy(&diff_head.stdout));
        for (k, v) in parsed {
            hunks.entry(k).or_default().extend(v);
        }
    } else {
        for extra in [&["diff", "-U0", "--no-color"][..], &["diff", "--cached", "-U0", "--no-color"][..]] {
            if let Ok(out) = Command::new("git").arg("-C").arg(&repo_root).args(extra).output()
                && out.status.success()
            {
                let parsed = parse_git_diff_hunks(&repo_root, &String::from_utf8_lossy(&out.stdout));
                for (k, v) in parsed {
                    hunks.entry(k).or_default().extend(v);
                }
            }
        }
    }

    // Incluir archivos untracked (`?? `) como rango completo (1..=u32::MAX)
    if let Ok(st_out) = Command::new("git")
        .arg("-C")
        .arg(&repo_root)
        .args(["-c", "core.quotepath=false", "status", "--porcelain", "-uall"])
        .output()
        && st_out.status.success()
    {
        let stdout = String::from_utf8_lossy(&st_out.stdout);
        for line in stdout.lines() {
            if let Some(raw_rel) = line.strip_prefix("?? ") {
                let rel = raw_rel.trim().trim_matches('"');
                let abs = normalize_path_for_match(&repo_root.join(rel));
                hunks.entry(abs).or_default().push((1, u32::MAX));
            }
        }
    }

    Ok(hunks)
}

/// Verifica si `(file, line)` cae dentro de alguno de los hunks modificados en Git.
pub fn line_in_changed_hunks(
    hunks: &HashMap<PathBuf, Vec<(u32, u32)>>,
    file: &Path,
    line: u32,
) -> bool {
    let norm = normalize_path_for_match(file);
    let Some(ranges) = hunks.get(&norm) else {
        return false;
    };
    ranges.iter().any(|&(s, e)| line >= s && line <= e)
}

fn build_baseline_entry(
    base_dir: &Path,
    d: &UnifiedDiagnostic,
    cache: &mut HashMap<PathBuf, Vec<String>>,
) -> BaselineEntry {
    let rel_path = d
        .file
        .strip_prefix(base_dir)
        .unwrap_or(&d.file)
        .to_string_lossy()
        .replace('\\', "/");

    let lines = cache.entry(d.file.clone()).or_insert_with(|| {
        fs::read_to_string(&d.file)
            .map(|s| s.lines().map(|l| l.trim().to_string()).collect())
            .unwrap_or_default()
    });

    let line_snippet = d
        .line
        .checked_sub(1)
        .and_then(|idx| lines.get(idx as usize))
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&d.message);

    BaselineEntry {
        code: d.code.clone(),
        rel_path,
        snippet_hash: format!("{:016x}", fnv1a_64(line_snippet.as_bytes())),
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod changed_hunks_tests {
    use super::*;

    #[test]
    fn parsea_hunks_de_git_diff_u0() {
        let diff = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -10,0 +11,3 @@ fn foo()
+line11
+line12
+line13
@@ -40 +43 @@ fn bar()
+line43
@@ -50,2 +52,0 @@ fn baz()
";
        let root = Path::new("/tmp/demo_repo");
        let hunks = parse_git_diff_hunks(root, diff);
        let file = root.join("src/lib.rs");
        assert!(line_in_changed_hunks(&hunks, &file, 11));
        assert!(line_in_changed_hunks(&hunks, &file, 13));
        assert!(!line_in_changed_hunks(&hunks, &file, 14));
        assert!(line_in_changed_hunks(&hunks, &file, 43));
        assert!(!line_in_changed_hunks(&hunks, &file, 52));
    }
}

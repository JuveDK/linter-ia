//! Motor de Mutation Testing Quirúrgico en Rust Nativo (`asmlint mutate` / `--mutate`).
//! Inyecta mutaciones deterministas sobre código productivo (Rust, Python, JS/TS, Go),
//! ejecuta el runner de pruebas del proyecto con timeout y restauración atómica garantizada (`Drop`),
//! y calcula el Mutation Score + lista exacta de mutantes sobrevivientes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::polyglot::{LanguageKind, PolyglotDispatcher};

#[derive(Debug, Clone)]
pub struct MutationConfig {
    pub max_mutants: usize,
    pub min_score: f64,
    pub timeout_secs: u64,
    pub test_cmd: Option<String>,
}

impl Default for MutationConfig {
    fn default() -> Self {
        Self {
            max_mutants: 25,
            min_score: 80.0,
            timeout_secs: 30,
            test_cmd: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MutantCandidate {
    pub file: PathBuf,
    pub line: u32,
    pub operator: String,
    pub original_line: String,
    pub mutated_line: String,
    #[serde(skip_serializing)]
    pub byte_start: usize,
    #[serde(skip_serializing)]
    pub byte_end: usize,
    #[serde(skip_serializing)]
    pub replacement: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SurvivedMutant {
    pub file: String,
    pub line: u32,
    pub operator: String,
    pub original_line: String,
    pub mutated_line: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MutationReport {
    pub baseline_passed: bool,
    pub runner_used: String,
    pub total: usize,
    pub killed: usize,
    pub timed_out: usize,
    pub survived: Vec<SurvivedMutant>,
    pub score_pct: f64,
    pub min_score: f64,
    pub passed: bool,
    pub error: Option<String>,
}

/// Guard RAII que garantiza la restauración exacta del archivo original incluso ante pánicos o errores.
struct FileRestoreGuard {
    path: PathBuf,
    original_bytes: Vec<u8>,
}

impl FileRestoreGuard {
    fn arm(path: &Path) -> Result<Self, String> {
        let original_bytes =
            fs::read(path).map_err(|e| format!("No se pudo leer '{}': {}", path.display(), e))?;
        Ok(Self {
            path: path.to_path_buf(),
            original_bytes,
        })
    }
}

impl Drop for FileRestoreGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.path, &self.original_bytes);
    }
}

pub struct MutationEngine;

impl MutationEngine {
    /// Detecta automáticamente el comando de pruebas del proyecto a partir del directorio base.
    pub fn detect_test_runner(base_dir: &Path) -> Option<String> {
        if base_dir.join("Cargo.toml").is_file() {
            return Some("cargo test --quiet".to_string());
        }
        if base_dir.join("pyproject.toml").is_file()
            || base_dir.join("pytest.ini").is_file()
            || base_dir.join("setup.py").is_file()
        {
            return Some("pytest -q".to_string());
        }
        if base_dir.join("package.json").is_file() {
            return Some("npm test".to_string());
        }
        if base_dir.join("go.mod").is_file() {
            return Some("go test ./...".to_string());
        }
        None
    }

    /// Recolecta candidatos de mutación quirúrgica para un archivo fuente sin tocar disco.
    pub fn collect_mutants_for_source(
        path: &Path,
        content: &str,
        lang: LanguageKind,
    ) -> Vec<MutantCandidate> {
        if !matches!(
            lang,
            LanguageKind::Rust | LanguageKind::Python | LanguageKind::JsTs | LanguageKind::Go
        ) {
            return Vec::new();
        }
        if is_test_source_path(path) {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut byte_offset = 0usize;
        let mut in_cfg_test = false;

        for (idx, raw_line) in content.split_inclusive('\n').enumerate() {
            let line_num = (idx + 1) as u32;
            let line_no_nl = raw_line.trim_end_matches(&['\r', '\n'][..]);
            let trimmed = line_no_nl.trim();

            if lang == LanguageKind::Rust && trimmed.contains("#[cfg(test)]") {
                in_cfg_test = true;
            }
            if in_cfg_test {
                byte_offset += raw_line.len();
                continue;
            }

            if !should_skip_mutation_line(trimmed, lang) {
                for (op_name, from, to) in mutation_operators(lang) {
                    if let Some(rel_pos) = find_operator_outside_strings(line_no_nl, from) {
                        let abs_start = byte_offset + rel_pos;
                        let abs_end = abs_start + from.len();
                        let mut mutated_line = String::with_capacity(line_no_nl.len() + 4);
                        mutated_line.push_str(&line_no_nl[..rel_pos]);
                        mutated_line.push_str(to);
                        mutated_line.push_str(&line_no_nl[rel_pos + from.len()..]);

                        out.push(MutantCandidate {
                            file: path.to_path_buf(),
                            line: line_num,
                            operator: op_name.to_string(),
                            original_line: trimmed.to_string(),
                            mutated_line: mutated_line.trim().to_string(),
                            byte_start: abs_start,
                            byte_end: abs_end,
                            replacement: to.to_string(),
                        });
                        // Máximo 1 mutante por línea para mantener ejecución rápida y quirúrgica
                        break;
                    }
                }
            }

            byte_offset += raw_line.len();
        }

        out
    }

    /// Ejecuta la campaña de mutation testing sobre una lista de archivos objetivo.
    pub fn run(
        base_dir: &Path,
        target_files: &[PathBuf],
        cfg: &MutationConfig,
    ) -> MutationReport {
        let runner = match &cfg.test_cmd {
            Some(c) if !c.trim().is_empty() => c.clone(),
            _ => match Self::detect_test_runner(base_dir) {
                Some(detected) => detected,
                None => {
                    return MutationReport {
                        baseline_passed: false,
                        runner_used: "NONE".to_string(),
                        total: 0,
                        killed: 0,
                        timed_out: 0,
                        survived: Vec::new(),
                        score_pct: 0.0,
                        min_score: cfg.min_score,
                        passed: false,
                        error: Some(
                            "No se detectó runner de pruebas (Cargo.toml, pytest, package.json o go.mod). Use --test-cmd=\"...\"."
                                .to_string(),
                        ),
                    };
                }
            },
        };

        // 1. Verificar que la suite de pruebas base pase antes de inyectar mutantes
        let timeout = Duration::from_secs(cfg.timeout_secs.max(5));
        match run_shell_command_with_timeout(base_dir, &runner, timeout) {
            CmdOutcome::Passed => {}
            CmdOutcome::Failed | CmdOutcome::TimedOut => {
                return MutationReport {
                    baseline_passed: false,
                    runner_used: runner,
                    total: 0,
                    killed: 0,
                    timed_out: 0,
                    survived: Vec::new(),
                    score_pct: 0.0,
                    min_score: cfg.min_score,
                    passed: false,
                    error: Some(
                        "La suite de pruebas base falló o excedió el timeout antes de mutar; corrija los tests primero."
                            .to_string(),
                    ),
                };
            }
            CmdOutcome::SpawnError(e) => {
                return MutationReport {
                    baseline_passed: false,
                    runner_used: runner,
                    total: 0,
                    killed: 0,
                    timed_out: 0,
                    survived: Vec::new(),
                    score_pct: 0.0,
                    min_score: cfg.min_score,
                    passed: false,
                    error: Some(format!("No se pudo ejecutar el runner: {}", e)),
                };
            }
        }

        // 2. Recolectar candidatos respetando max_mutants
        let mut candidates = Vec::new();
        for file in target_files {
            if candidates.len() >= cfg.max_mutants {
                break;
            }
            let Ok(bytes) = fs::read(file) else {
                continue;
            };
            let lang = PolyglotDispatcher::detect_language(file, &bytes);
            let content = String::from_utf8_lossy(&bytes);
            let mut file_mutants = Self::collect_mutants_for_source(file, &content, lang);
            let remaining = cfg.max_mutants.saturating_sub(candidates.len());
            file_mutants.truncate(remaining);
            candidates.extend(file_mutants);
        }

        if candidates.is_empty() {
            return MutationReport {
                baseline_passed: true,
                runner_used: runner,
                total: 0,
                killed: 0,
                timed_out: 0,
                survived: Vec::new(),
                score_pct: 100.0,
                min_score: cfg.min_score,
                passed: true,
                error: None,
            };
        }

        // 3. Ejecutar cada mutante con restauración atómica garantizada vía RAII Drop
        let mut killed = 0usize;
        let mut timed_out = 0usize;
        let mut survived = Vec::new();

        for cand in &candidates {
            let Ok(guard) = FileRestoreGuard::arm(&cand.file) else {
                continue;
            };
            let original_str = String::from_utf8_lossy(&guard.original_bytes);
            if cand.byte_end > original_str.len() || cand.byte_start > cand.byte_end {
                continue;
            }
            let mut mutated_src =
                String::with_capacity(original_str.len() + cand.replacement.len());
            mutated_src.push_str(&original_str[..cand.byte_start]);
            mutated_src.push_str(&cand.replacement);
            mutated_src.push_str(&original_str[cand.byte_end..]);

            if fs::write(&cand.file, mutated_src.as_bytes()).is_err() {
                continue;
            }

            let outcome = run_shell_command_with_timeout(base_dir, &runner, timeout);
            drop(guard); // Restauración inmediata del archivo original antes de seguir

            match outcome {
                CmdOutcome::Failed => killed += 1,
                CmdOutcome::TimedOut => {
                    killed += 1;
                    timed_out += 1;
                }
                CmdOutcome::Passed => {
                    survived.push(SurvivedMutant {
                        file: cand.file.display().to_string(),
                        line: cand.line,
                        operator: cand.operator.clone(),
                        original_line: cand.original_line.clone(),
                        mutated_line: cand.mutated_line.clone(),
                    });
                }
                CmdOutcome::SpawnError(_) => {}
            }
        }

        let total = killed + survived.len();
        let score_pct = if total == 0 {
            100.0
        } else {
            (killed as f64 / total as f64) * 100.0
        };
        let passed = score_pct >= cfg.min_score;

        MutationReport {
            baseline_passed: true,
            runner_used: runner,
            total,
            killed,
            timed_out,
            survived,
            score_pct,
            min_score: cfg.min_score,
            passed,
            error: None,
        }
    }

    pub fn format_lin(report: &MutationReport) -> String {
        if let Some(err) = &report.error {
            return format!("MUTATE:ERROR|RUNNER:{}|MSG:{}", report.runner_used, err);
        }
        let status = if report.passed { "PASS" } else { "FAIL" };
        let mut out = format!(
            "MUTATE:{}|SCORE:{:.1}%|MIN:{:.1}%|KILLED:{}|TIMEOUT:{}|SURVIVED:{}|TOTAL:{}|RUNNER:{}",
            status,
            report.score_pct,
            report.min_score,
            report.killed,
            report.timed_out,
            report.survived.len(),
            report.total,
            report.runner_used
        );
        if !report.survived.is_empty() {
            out.push_str("[\n");
            for s in &report.survived {
                out.push_str(&format!(
                    "  SURVIVED|{}:L{}|{}|{} -> {}\n",
                    s.file, s.line, s.operator, s.original_line, s.mutated_line
                ));
            }
            out.push(']');
        }
        out
    }
}

enum CmdOutcome {
    Passed,
    Failed,
    TimedOut,
    SpawnError(String),
}

fn run_shell_command_with_timeout(dir: &Path, cmd_str: &str, timeout: Duration) -> CmdOutcome {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd_str]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        c
    };

    cmd.current_dir(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return CmdOutcome::SpawnError(e.to_string()),
    };

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    CmdOutcome::Passed
                } else {
                    CmdOutcome::Failed
                };
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return CmdOutcome::TimedOut;
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return CmdOutcome::SpawnError(e.to_string()),
        }
    }
}

fn is_test_source_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    norm.contains("/tests/")
        || norm.contains("/__tests__/")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.go")
        || name.ends_with(".test.js")
        || name.ends_with(".test.ts")
        || name.ends_with(".spec.js")
        || name.ends_with(".spec.ts")
        || name.starts_with("test_")
}

fn should_skip_mutation_line(trimmed: &str, lang: LanguageKind) -> bool {
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with('#')
        || trimmed.starts_with("use ")
        || trimmed.starts_with("mod ")
        || trimmed.starts_with("import ")
        || trimmed.starts_with("from ")
        || trimmed.starts_with("const ")
        || trimmed.starts_with("static ")
        || trimmed.starts_with("pub const ")
        || trimmed.starts_with("type ")
        || trimmed.starts_with("struct ")
        || trimmed.starts_with("enum ")
        || trimmed.starts_with("trait ")
        || trimmed.starts_with("class ")
        || trimmed.starts_with("def ")
        || trimmed.starts_with("async def ")
        || trimmed.starts_with("fn ")
        || trimmed.starts_with("pub fn ")
        || trimmed.starts_with("func ")
    {
        return true;
    }
    if lang == LanguageKind::Rust
        && (trimmed.contains("println!(")
            || trimmed.contains("eprintln!(")
            || trimmed.contains("format!("))
    {
        return true;
    }
    false
}

fn mutation_operators(lang: LanguageKind) -> &'static [(&'static str, &'static str, &'static str)] {
    match lang {
        LanguageKind::Python => &[
            ("EQ_TO_NE", " == ", " != "),
            ("NE_TO_EQ", " != ", " == "),
            ("LE_TO_LT", " <= ", " < "),
            ("GE_TO_GT", " >= ", " > "),
            ("AND_TO_OR", " and ", " or "),
            ("OR_TO_AND", " or ", " and "),
            ("BOOL_RET_FLIP", "return True", "return False"),
            ("BOOL_RET_FLIP", "return False", "return True"),
        ],
        _ => &[
            ("EQ_TO_NE", " == ", " != "),
            ("NE_TO_EQ", " != ", " == "),
            ("LE_TO_LT", " <= ", " < "),
            ("GE_TO_GT", " >= ", " > "),
            ("AND_TO_OR", " && ", " || "),
            ("OR_TO_AND", " || ", " && "),
            ("BOOL_RET_FLIP", "return true", "return false"),
            ("BOOL_RET_FLIP", "return false", "return true"),
        ],
    }
}

/// Busca un operador fuera de literales de string (`"..."` / `'...'`) y comentarios de línea.
fn find_operator_outside_strings(line: &str, needle: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let nbytes = needle.as_bytes();
    if bytes.len() < nbytes.len() {
        return None;
    }
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0usize;

    while i + nbytes.len() <= bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if b == b'#' && !line.trim_start().starts_with("#[") {
            break;
        }
        if &bytes[i..i + nbytes.len()] == nbytes {
            return Some(i);
        }
        i += 1;
    }
    None
}

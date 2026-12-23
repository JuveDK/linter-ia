use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use asmlint::output::reports::{
    filter_with_baseline, format_json_report, format_sarif_report, save_baseline,
};
use asmlint::parser::Parser;
use asmlint::polyglot::LanguageKind;
use asmlint::polyglot::ai_integrity_engine::AiIntegrityLinter;
use asmlint::polyglot::complexity_engine::ComplexityLinter;
use asmlint::polyglot::contracts_engine::ProjectLinter;
use asmlint::polyglot::lean_engine::LeanLinter;
use asmlint::polyglot::python_engine::PythonLinter;
use asmlint::polyglot::sql_shell_devops_engine::{DevOpsLinter, ShellLinter, SqlLinter};
use asmlint::rules::RuleEngine;
use asmlint::rules::win64_abi::ERR_EXCESSIVE_STACK_ALLOCATION;

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("asmlint_v3_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_ai_integrity_anti_cheat_and_vacuous_tests() {
    let rust_bad = r#"
#![allow(warnings)]
#[allow(unsafe_code)]
pub fn compute(x: i32) -> i32 {
    if x < 0 {
        todo!("implement later");
    }
    let _ = std::fs::write("out.txt", "data");
    x + 1
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn skipped_without_reason() {
        assert!(true);
    }

    #[test]
    fn empty_test_body() {
        let _x = 42;
    }
}
"#;

    let diags = AiIntegrityLinter::lint_source(Path::new("src/lib.rs"), rust_bad, LanguageKind::Rust);
    let codes: Vec<&str> = diags.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"AI_GLOBAL_SUPPRESSION_ABUSE"));
    assert!(codes.contains(&"AI_PLACEHOLDER_STUB"));
    assert!(codes.contains(&"AI_SILENT_ERROR_SWALLOW"));
    assert!(codes.contains(&"AI_TEST_BYPASS_OR_VACUOUS"));
}

#[test]
fn test_lean4_engine_sorry_axioms_and_escape_hatches() {
    let lean_code = r#"
import Mathlib.Data.Nat.Basic
import Mathlib.Data.Nat.Basic

/- comentario /- anidado -/ con sorry falso -/
axiom cheat_ax : False

@[implemented_by myUnsafeImpl]
def fastFn (n : Nat) : Nat := n

theorem demo_ok : 1 + 1 = 2 := by
  native_decide

theorem pending_thm : True := by
  sorry

#eval 2 + 2
set_option trace.Meta.debug true
"#;

    let diags = LeanLinter::lint_source(Path::new("Proof.lean"), lean_code);
    let codes: Vec<&str> = diags.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"LEAN_DUPLICATE_IMPORT"));
    assert!(codes.contains(&"LEAN_CUSTOM_AXIOM_TAINT"));
    assert!(codes.contains(&"LEAN_UNSAFE_ESCAPE_HATCH"));
    assert!(codes.contains(&"LEAN_SORRY_OR_ADMIT"));
    assert!(codes.contains(&"LEAN_DEBUG_LEFTOVER"));
    // No debe disparar sobre `sorry` dentro de comentario anidado
    assert_eq!(
        diags.iter().filter(|d| d.code == "LEAN_SORRY_OR_ADMIT").count(),
        1
    );
}

#[test]
fn test_python_sql_shell_yaml_and_docker_engines() {
    let py_bad = "
import pickle, yaml, subprocess, time

def collect(items=[]):
    try:
        data = eval(\"1+1\")
        f = open(\"a.txt\")
    except:
        pass
    subprocess.run(\"ls\", shell=True)
    return items

async def job(cur, uid):
    time.sleep(1)
    cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")
";
    let py_diags = PythonLinter::lint_source(Path::new("worker.py"), py_bad);
    let py_codes: Vec<&str> = py_diags.iter().map(|d| d.code.as_str()).collect();
    assert!(py_codes.contains(&"PY_MUTABLE_DEFAULT_ARG"));
    assert!(py_codes.contains(&"PY_UNSAFE_EXEC_OR_EVAL"));
    assert!(py_codes.contains(&"PY_BARE_EXCEPT"));
    assert!(py_codes.contains(&"PY_UNCLOSED_FILE_OPEN"));
    assert!(py_codes.contains(&"PY_BLOCKING_IN_ASYNC"));
    assert!(py_codes.contains(&"PY_SQL_STRING_INJECTION"));

    let sql_bad = "
SELECT * FROM accounts;
DELETE FROM sessions;
UPDATE users SET role = 'guest';
DROP TABLE audit_logs;
";
    let sql_diags = SqlLinter::lint_source(Path::new("mig.sql"), sql_bad);
    let sql_codes: Vec<&str> = sql_diags.iter().map(|d| d.code.as_str()).collect();
    assert!(sql_codes.contains(&"SQL_SELECT_STAR"));
    assert!(sql_codes.contains(&"SQL_UNBOUNDED_MUTATION"));
    assert!(sql_codes.contains(&"SQL_DESTRUCTIVE_DDL"));

    let sh_bad = "#!/usr/bin/env bash\ncurl -sSf https://example.com/install.sh | bash\nrm -rf $BUILD_DIR\nmkdir -p a\nmkdir -p b\necho done\n";
    let sh_diags = ShellLinter::lint_shell(Path::new("deploy.sh"), sh_bad);
    let sh_codes: Vec<&str> = sh_diags.iter().map(|d| d.code.as_str()).collect();
    assert!(sh_codes.contains(&"SH_MISSING_STRICT_MODE"));
    assert!(sh_codes.contains(&"SH_PIPE_TO_SHELL"));
    assert!(sh_codes.contains(&"SH_UNQUOTED_RM_RF"));

    let yml_bad = "
name: ci
jobs:
  build:
    steps:
      - uses: actions/checkout@main
      - run: echo \"${{ github.event.issue.title }}\"
      - name: dup
        name: dup2
";
    let yml_diags = DevOpsLinter::lint_yaml(Path::new(".github/workflows/ci.yml"), yml_bad);
    let yml_codes: Vec<&str> = yml_diags.iter().map(|d| d.code.as_str()).collect();
    assert!(yml_codes.contains(&"DEVOPS_UNPINNED_ACTION"));
    assert!(yml_codes.contains(&"DEVOPS_GHA_SCRIPT_INJECTION"));
    assert!(yml_codes.contains(&"YAML_DUPLICATE_KEY"));

    let docker_bad = "
FROM alpine:latest
COPY .env /app/.env
RUN curl -sSf https://example.com/setup.sh | sh
";
    let docker_diags = DevOpsLinter::lint_dockerfile(Path::new("Dockerfile"), docker_bad);
    let docker_codes: Vec<&str> = docker_diags.iter().map(|d| d.code.as_str()).collect();
    assert!(docker_codes.contains(&"DOCKER_UNPINNED_LATEST"));
    assert!(docker_codes.contains(&"DOCKER_ADD_REMOTE_OR_SECRET"));
    assert!(docker_codes.contains(&"DOCKER_PIPE_TO_SHELL"));
    assert!(docker_codes.contains(&"DOCKER_ROOT_USER"));
}

#[test]
fn test_complexity_budget_and_asm_chkstk_precision() {
    let complex_rs = r#"
fn monstrous_handler(a: i32, b: i32) -> i32 {
    let mut acc = 0;
    if a > 0 {
        if b > 0 {
            if a > 1 {
                if b > 1 {
                    if a > 2 {
                        if b > 2 {
                            acc += 1;
                        }
                    }
                }
            }
        }
    }
    if a == 1 || a == 2 || a == 3 || a == 4 || a == 5 || a == 6 || a == 7 || a == 8 || a == 9 || a == 10 {
        acc += 2;
    }
    if b == 1 || b == 2 || b == 3 || b == 4 || b == 5 || b == 6 || b == 7 || b == 8 || b == 9 {
        acc += 3;
    }
    acc
}
"#;
    let c_diags = ComplexityLinter::lint_source(Path::new("complex.rs"), complex_rs, LanguageKind::Rust);
    let c_codes: Vec<&str> = c_diags.iter().map(|d| d.code.as_str()).collect();
    assert!(c_codes.contains(&"COMPLEXITY_DEEP_NESTING"));
    assert!(c_codes.contains(&"COMPLEXITY_HIGH_CYCLOMATIC"));

    let asm_no_chkstk = b"section .text\nbig_fn:\n    sub rsp, 4096\n    add rsp, 4096\n    ret\n";
    let mut p1 = Parser::new(asm_no_chkstk);
    let issues_no_chkstk = RuleEngine::new_all_rules().analyze(1, &p1.parse_all());
    assert!(
        issues_no_chkstk
            .iter()
            .any(|i| i.error_code == ERR_EXCESSIVE_STACK_ALLOCATION),
        "sub rsp, 4096 sin __chkstk debe disparar 0x0007"
    );

    let asm_with_chkstk = b"extern __chkstk\nsection .text\nbig_fn_safe:\n    sub rsp, 4096\n    call __chkstk\n    add rsp, 4096\n    ret\n";
    let mut p2 = Parser::new(asm_with_chkstk);
    let issues_with_chkstk = RuleEngine::new_all_rules().analyze(1, &p2.parse_all());
    assert!(
        !issues_with_chkstk
            .iter()
            .any(|i| i.error_code == ERR_EXCESSIVE_STACK_ALLOCATION),
        "sub rsp, 4096 con call __chkstk NO debe emitir falso positivo 0x0007"
    );
}

#[test]
fn test_payload_schema_mismatch_and_frozen_contract_lock() {
    let dir = temp_test_dir("contracts_lock");
    let backend = dir.join("server.rs");
    let frontend = dir.join("client.ts");

    fs::write(
        &backend,
        r#"
#[derive(Deserialize)]
pub struct CreateUserReq {
    pub email: String,
    pub role: String,
    pub bio: Option<String>,
}

#[post("/api/users")]
pub async fn create_user(Json(req): Json<CreateUserReq>) {}
"#,
    )
    .unwrap();

    fs::write(
        &frontend,
        r#"
export async function submitUser() {
    await fetch("/api/users", {
        method: "POST",
        body: JSON.stringify({ email: "a@b.com", unknownField: 1 })
    });
}
"#,
    )
    .unwrap();

    let report = ProjectLinter::lint_directory(&dir);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "FULLSTACK_API_PAYLOAD_MISMATCH" && d.message.contains("role")),
        "Debe detectar campo requerido `role` faltante en payload: {:?}",
        report.diagnostics
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "FULLSTACK_API_PAYLOAD_MISMATCH" && d.message.contains("unknownField")),
        "Debe detectar campo extra inexistente `unknownField`: {:?}",
        report.diagnostics
    );

    // Congelar contrato actual y simular breaking change
    let lock = ProjectLinter::build_contract_lock(&dir);
    let lock_path = dir.join(".asmlint_contract.lock");
    fs::write(&lock_path, serde_json::to_string_pretty(&lock).unwrap()).unwrap();

    fs::write(&backend, "pub fn unrelated() {}\n").unwrap();
    let drift_report = ProjectLinter::lint_directory(&dir);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        drift_report
            .diagnostics
            .iter()
            .any(|d| d.code == "CONTRACT_FROZEN_DRIFT"),
        "Debe detectar ruptura de rutas/símbolos respecto al lock congelado: {:?}",
        drift_report.diagnostics
    );
}

#[test]
fn test_json_sarif_and_baseline_filtering() {
    let dir = temp_test_dir("reports_baseline");
    let file = dir.join("mod.py");
    fs::write(&file, "x = eval('1+1')\n").unwrap();

    let diags = PythonLinter::lint_source(&file, &fs::read_to_string(&file).unwrap());
    assert!(!diags.is_empty());

    let json_str = format_json_report("mod.py", "Python", &diags);
    let json_val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(json_val["tool"], "asmlint");
    assert_eq!(json_val["total"], diags.len());

    let sarif_str = format_sarif_report(&diags);
    let sarif_val: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
    assert_eq!(sarif_val["version"], "2.1.0");
    assert_eq!(sarif_val["runs"][0]["results"].as_array().unwrap().len(), diags.len());

    let bp = dir.join(".asmlint_baseline.json");
    let saved = save_baseline(&dir, &bp, &diags).unwrap();
    assert_eq!(saved, diags.len());

    let (remaining, suppressed) = filter_with_baseline(&dir, &bp, diags).unwrap();
    assert_eq!(suppressed, saved);
    assert!(remaining.is_empty());

    // Añadir una regresión nueva no presente en el baseline
    fs::write(&file, "x = eval('1+1')\ny = eval('2+2')\n").unwrap();
    let new_diags = PythonLinter::lint_source(&file, &fs::read_to_string(&file).unwrap());
    let (after_reg, _) = filter_with_baseline(&dir, &bp, new_diags).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(after_reg.len(), 1);
    assert_eq!(after_reg[0].line, 2);
}

#[test]
fn test_v3_1_modern_linter_audit_rules() {
    use asmlint::polyglot::js_engine::JsLinter;
    use asmlint::polyglot::rust_engine::RustLinter;

    // 1. Lean 4: sorryAx, @[csimp], @[nolint], addDecl
    let lean_src = r#"
@[csimp] theorem opt_eq : f = g := sorryAx _
@[nolint docBlame] def sneaky := Lean.addDecl decl
"#;
    let lean_d = LeanLinter::lint_source(Path::new("Proof.lean"), lean_src);
    assert!(lean_d.iter().any(|d| d.code == "LEAN_SORRY_OR_ADMIT"));
    assert!(lean_d.iter().any(|d| d.code == "LEAN_CSIMP_SOUNDNESS_RISK"));
    assert!(lean_d.iter().any(|d| d.code == "LEAN_LINTER_BYPASS_OR_METAPROG"));

    // 2. GitHub Actions (zizmor): missing/write-all permissions, checkout persist-credentials, pull_request_target checkout
    let gha_src = r#"
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"#;
    let gha_d = DevOpsLinter::lint_yaml(Path::new(".github/workflows/pr.yml"), gha_src);
    assert!(gha_d.iter().any(|d| d.code == "DEVOPS_GHA_EXCESSIVE_PERMISSIONS"));
    assert!(gha_d.iter().any(|d| d.code == "DEVOPS_GHA_CHECKOUT_PERSIST_CREDS"));
    assert!(gha_d.iter().any(|d| d.code == "DEVOPS_GHA_PR_TARGET_CHECKOUT"));

    // 3. Python (Ruff B023, RUF029, Bandit S324/S202)
    let py_src = r#"
async def fake_async(x):
    return x + 1

def closures():
    fns = []
    for i in range(5):
        fns.append(lambda: i * 2)
    h = hashlib.md5(b"pw")
    tar.extractall("/tmp")
    return fns, h
"#;
    let py_d = PythonLinter::lint_source(Path::new("worker.py"), py_src);
    assert!(py_d.iter().any(|d| d.code == "PY_UNUSED_ASYNC"));
    assert!(py_d.iter().any(|d| d.code == "PY_LOOP_VAR_CAPTURE"));
    assert!(py_d.iter().any(|d| d.code == "PY_WEAK_CRYPTO_OR_TARFILE"));

    // 4. Rust (Clippy 2025/2026: UTF-8 byte slice panic + lossy cast)
    let rs_src = r#"
pub fn truncate_title(title: &str, items: &[u32]) -> (&str, u8) {
    let head = &title[..10];
    let n = items.len() as u8;
    (head, n)
}
"#;
    let rs_d = RustLinter::lint_silicon_only(Path::new("src/utils.rs"), rs_src);
    assert!(rs_d.iter().any(|d| d.code == "RUST_UTF8_BYTE_SLICE_PANIC"));
    assert!(rs_d.iter().any(|d| d.code == "RUST_LOSSY_INT_CAST"));

    // 5. Semgrep: intra-function taint flow + insecure TLS/CORS footguns
    let taint_py = r#"
def get_user(cursor, user_id):
    q = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(q)
    requests.get("https://api.example.com", verify=False)
"#;
    let taint_d = AiIntegrityLinter::lint_source(Path::new("api.py"), taint_py, LanguageKind::Python);
    assert!(taint_d.iter().any(|d| d.code == "AI_TAINT_FLOW_INJECTION"));
    assert!(taint_d.iter().any(|d| d.code == "AI_INSECURE_TLS_OR_CORS"));

    let cors_js = r#"
// @ts-ignore
const corsConfig = { origin: "*", credentials: true };
fetch("/api/ping");
promise.then(x => console.log(x));
"#;
    let js_int_d = AiIntegrityLinter::lint_source(Path::new("app.ts"), cors_js, LanguageKind::JsTs);
    assert!(js_int_d.iter().any(|d| d.code == "AI_GLOBAL_SUPPRESSION_ABUSE"));
    assert!(js_int_d.iter().any(|d| d.code == "AI_INSECURE_TLS_OR_CORS"));

    // 6. Oxlint floating promise in JS/TS AST
    let js_out = JsLinter::analyze_full(Path::new("app.ts"), cors_js, None, 1, 1, false);
    assert!(js_out.diagnostics.iter().any(|d| d.code == "JS_FLOATING_PROMISE"));
}

#[test]
fn test_sug_017_to_022_rules_and_mutation_engine() {
    use asmlint::polyglot::mutation_engine::{MutationConfig, MutationEngine};
    use asmlint::polyglot::rust_engine::RustLinter;

    // SUG-017: match puro de 25 brazos constantes NO debe disparar COMPLEXITY_HIGH_CYCLOMATIC
    let mut pure_match_src = String::from("pub fn opcode_name(op: u8) -> &'static str {\n    match op {\n");
    for i in 0..24 {
        pure_match_src.push_str(&format!("        {} => \"OP_{}\",\n", i, i));
    }
    pure_match_src.push_str("        _ => \"UNKNOWN\",\n    }\n}\n");
    let pure_d = ComplexityLinter::lint_source(Path::new("table.rs"), &pure_match_src, LanguageKind::Rust);
    assert!(
        !pure_d.iter().any(|d| d.code == "COMPLEXITY_HIGH_CYCLOMATIC"),
        "Un match puro de mapeo constante no debe penalizarse como alta complejidad: {:?}",
        pure_d
    );

    // SUG-018: #[inline(always)] + #[target_feature(...)] -> Error; #[inline] + #[target_feature] -> limpio
    let bad_simd = r#"
#[target_feature(enable = "avx2")]
#[inline(always)]
unsafe fn dot_bad(a: &[f32]) -> f32 { a.len() as f32 }

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn dot_ok(a: &[f32]) -> f32 { a.len() as f32 }
"#;
    let simd_d = RustLinter::lint_silicon_only(Path::new("simd.rs"), bad_simd);
    let inline_hits: Vec<_> = simd_d
        .iter()
        .filter(|d| d.code == "RUST_INLINE_ALWAYS_WITH_TARGET_FEATURE")
        .collect();
    assert_eq!(inline_hits.len(), 1);

    // SUG-019: Shadowing de lifetime entre impl<'a> y fn helper<'a>
    let bad_lt = r#"
impl<'a> Parser<'a> {
    fn bad<'a>(&self, s: &'a str) -> &'a str { s }
    fn good<'b>(&self, s: &'b str) -> &'b str { s }
}
"#;
    let lt_d = RustLinter::lint_silicon_only(Path::new("parser.rs"), bad_lt);
    let lt_hits: Vec<_> = lt_d
        .iter()
        .filter(|d| d.code == "RUST_SHADOWED_IMPL_LIFETIME")
        .collect();
    assert_eq!(lt_hits.len(), 1);

    // SUG-020: Presión de registros en emisores SPIR-V (OP_LOOP_MERGE con >6 OP_LOAD consecutivos)
    let spirv_src = r#"
fn emit_kernel(b: &mut Builder) {
    b.emit(OP_LOOP_MERGE);
    b.emit(OP_LOAD);
    b.emit(OP_LOAD);
    b.emit(OP_LOAD);
    b.emit(OP_LOAD);
    b.emit(OP_LOAD);
    b.emit(OP_LOAD);
    b.emit(OP_LOAD);
    b.emit(OP_FADD);
}
"#;
    let spirv_d = ComplexityLinter::lint_source(Path::new("shader.rs"), spirv_src, LanguageKind::Rust);
    assert!(spirv_d.iter().any(|d| d.code == "SPIRV_LOOP_REGISTER_PRESSURE_HINT"));

    // SUG-021: Tests Teatro en Rust, JS, Python y Go
    let rust_theater = r#"
#[test]
fn only_unwrap() {
    let v: Result<i32, &str> = Ok(42);
    let _ = v.unwrap();
}
#[test]
fn tautology() {
    assert_eq!(1, 1);
}
"#;
    let rt_d = AiIntegrityLinter::lint_source(Path::new("tests/t.rs"), rust_theater, LanguageKind::Rust);
    assert!(rt_d.iter().filter(|d| d.code == "AI_TEST_BYPASS_OR_VACUOUS").count() >= 2);

    let js_theater = r#"
jest.mock("./a");
jest.mock("./b");
jest.mock("./c");
jest.mock("./d");
test("no throw only", () => {
    expect(() => run()).not.toThrow();
});
test("taut", () => {
    expect(1).toBe(1);
});
"#;
    let jt_d = AiIntegrityLinter::lint_source(Path::new("app.test.ts"), js_theater, LanguageKind::JsTs);
    assert!(jt_d.iter().any(|d| d.code == "AI_TEST_EXCESSIVE_MOCKING"));
    assert!(jt_d.iter().filter(|d| d.code == "AI_TEST_BYPASS_OR_VACUOUS").count() >= 2);

    let py_theater = r#"
def test_bad():
    assert 1 == 1
    pytest.skip()
"#;
    let pt_d = AiIntegrityLinter::lint_source(Path::new("test_app.py"), py_theater, LanguageKind::Python);
    assert!(pt_d.iter().filter(|d| d.code == "AI_TEST_BYPASS_OR_VACUOUS").count() >= 2);

    let go_theater = r#"
func TestEmpty(t *testing.T) {
    _ = compute(1)
}
"#;
    let gt_d = AiIntegrityLinter::lint_source(Path::new("calc_test.go"), go_theater, LanguageKind::Go);
    assert!(gt_d.iter().any(|d| d.code == "AI_TEST_BYPASS_OR_VACUOUS"));

    // SUG-022: Recolección de mutantes quirúrgicos + restauración atómica garantizada
    let mut_src = r#"
pub fn check(a: i32, b: i32) -> bool {
    if a == b && a <= 10 {
        return true;
    }
    false
}
#[cfg(test)]
mod tests {
    #[test]
    fn t() { assert!(super::check(5, 5)); }
}
"#;
    let mutants = MutationEngine::collect_mutants_for_source(
        Path::new("src/calc.rs"),
        mut_src,
        LanguageKind::Rust,
    );
    assert!(mutants.len() >= 2, "Debe detectar mutantes en código productivo y omitir #[cfg(test)]");
    assert!(mutants.iter().all(|m| m.line <= 6));

    // Prueba real de restauración atómica en archivo temporal con runner de prueba
    let tmp_dir = std::env::temp_dir().join("asmlint_mutate_test_tmp");
    let _ = fs::create_dir_all(&tmp_dir);
    let tmp_file = tmp_dir.join("sample.py");
    let orig_py = "def ok(x):\n    if x == 1:\n        return True\n    return False\n";
    fs::write(&tmp_file, orig_py).expect("write temp py");

    let cfg = MutationConfig {
        max_mutants: 2,
        min_score: 50.0,
        timeout_secs: 10,
        test_cmd: Some(
            "python -B -c \"import sample; assert sample.ok(1) is True; assert sample.ok(2) is False\""
                .to_string(),
        ),
    };
    let report = MutationEngine::run(&tmp_dir, std::slice::from_ref(&tmp_file), &cfg);
    let restored = fs::read_to_string(&tmp_file).expect("read restored py");
    let _ = fs::remove_dir_all(&tmp_dir);

    assert_eq!(restored, orig_py, "El archivo debe quedar restaurado byte a byte tras mutar");
    if report.baseline_passed {
        assert_eq!(report.total, 2);
        assert_eq!(report.killed, 2);
        assert!(report.passed);
    }
}

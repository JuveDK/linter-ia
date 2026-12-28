//! Motor de Coherencia Estructural Universal (Bloques A, B y C):
//! - Bloque A: Detección de módulos/archivos huérfanos (`STRUCTURAL_ORPHAN_MODULE`).
//! - Bloque B: Mapa estructural vivo (`--map`), detección de helpers duplicados
//!   (`STRUCTURAL_DUPLICATE_SYMBOL`) y análisis de dependencias/portabilidad de módulos (`--module-deps`).
//! - Bloque C: Fronteras estables (`frozen_files` -> `STRUCTURAL_BOUNDARY_VIOLATION`)
//!   y prohibición de acoplamientos entre capas (`forbid_imports` -> `STRUCTURAL_FORBIDDEN_IMPORT`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

use crate::output::reports::normalize_path_for_match;
use crate::polyglot::config::AsmlintConfig;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};
use crate::polyglot::rust_engine::RustLinter;
use crate::polyglot::{LanguageKind, PolyglotDispatcher};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreeFnEntry {
    pub name: String,
    pub line: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleMapEntry {
    pub rel_path: String,
    pub lang: String,
    pub lines: usize,
    pub unsafe_blocks: usize,
    pub public_types: Vec<String>,
    pub public_fns: Vec<String>,
    pub local_imports: Vec<String>,
    pub external_imports: Vec<String>,
    pub has_inline_tests: bool,
    #[serde(skip_serializing)]
    pub abs_path: PathBuf,
    #[serde(skip_serializing)]
    pub free_fns: Vec<FreeFnEntry>,
    #[serde(skip_serializing)]
    pub is_test: bool,
    #[serde(skip_serializing)]
    pub is_entrypoint_marked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateSymbolGroup {
    pub lang: String,
    pub symbol: String,
    pub locations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuralMap {
    pub root: String,
    pub files_total: usize,
    pub languages: Vec<String>,
    pub total_public_symbols: usize,
    pub orphan_modules: Vec<String>,
    pub duplicate_symbols: Vec<DuplicateSymbolGroup>,
    pub modules: Vec<ModuleMapEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDepsReport {
    pub entry_file: String,
    pub lang: String,
    pub internal_files: Vec<String>,
    pub test_files: Vec<String>,
    pub has_tests: bool,
    pub external_deps: Vec<String>,
    pub public_types: Vec<String>,
    pub public_fns: Vec<String>,
    pub portability_warnings: Vec<String>,
}

pub struct StructuralEngine;

impl StructuralEngine {
    /// Construye el mapa estructural vivo del proyecto (foto del presente sin historial).
    pub fn build_map(root_dir: &Path, files: &[PathBuf]) -> StructuralMap {
        let mut modules = Vec::new();
        let mut langs_set: BTreeSet<String> = BTreeSet::new();
        let mut raw_contents: HashMap<String, String> = HashMap::new();

        for path in files {
            let Ok(raw) = fs::read(path) else {
                continue;
            };
            let lang = PolyglotDispatcher::detect_language(path, &raw);
            if !matches!(
                lang,
                LanguageKind::Rust | LanguageKind::JsTs | LanguageKind::Python | LanguageKind::Go
            ) {
                continue;
            }
            let content = String::from_utf8_lossy(&raw).into_owned();
            let entry = extract_module_entry(root_dir, path, &content, lang);
            langs_set.insert(entry.lang.clone());
            raw_contents.insert(entry.rel_path.clone(), content);
            modules.push(entry);
        }

        modules.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let orphan_modules = detect_orphan_modules(root_dir, files, &modules, &raw_contents);
        let duplicate_symbols = detect_duplicate_free_fns(&modules);
        let total_public_symbols: usize = modules
            .iter()
            .map(|m| m.public_types.len() + m.public_fns.len())
            .sum();

        StructuralMap {
            root: root_dir.display().to_string(),
            files_total: modules.len(),
            languages: langs_set.into_iter().collect(),
            total_public_symbols,
            orphan_modules,
            duplicate_symbols,
            modules,
        }
    }

    /// Emite el mapa estructural en formato ultracompacto LIN para contexto mínimo de IA / MCP.
    pub fn format_map_lin(map: &StructuralMap) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "MAP:FILES:{}|LANGS:{}|PUB_SYMS:{}|ORPHANS:{}|DUPES:{}\n",
            map.files_total,
            map.languages.join(","),
            map.total_public_symbols,
            map.orphan_modules.len(),
            map.duplicate_symbols.len()
        ));
        if !map.orphan_modules.is_empty() {
            out.push_str(&format!("ORPHANS[{}]\n", map.orphan_modules.join(",")));
        }
        if !map.duplicate_symbols.is_empty() {
            out.push_str("DUPES[\n");
            for d in &map.duplicate_symbols {
                out.push_str(&format!(
                    "  {}::{} @ {}\n",
                    d.lang,
                    d.symbol,
                    d.locations.join(",")
                ));
            }
            out.push_str("]\n");
        }
        for m in &map.modules {
            let mut parts = Vec::new();
            if !m.public_types.is_empty() {
                parts.push(format!("T:{}", m.public_types.join(",")));
            }
            if !m.public_fns.is_empty() {
                parts.push(format!("F:{}", m.public_fns.join(",")));
            }
            if !m.local_imports.is_empty() {
                parts.push(format!("LOC:{}", m.local_imports.join(",")));
            }
            if !m.external_imports.is_empty() {
                parts.push(format!("EXT:{}", m.external_imports.join(",")));
            }
            if m.unsafe_blocks > 0 {
                parts.push(format!("UNSAFE:{}", m.unsafe_blocks));
            }
            out.push_str(&format!(
                "MOD[{}|{}|L:{}]{{{}}}\n",
                m.rel_path,
                m.lang,
                m.lines,
                parts.join(";")
            ));
        }
        out.trim_end().to_string()
    }

    /// Audita coherencia estructural del proyecto (huérfanos, duplicados, fronteras congeladas y capas prohibidas).
    pub fn audit_structure(
        root_dir: &Path,
        all_files: &[PathBuf],
        changed_paths: Option<&HashSet<PathBuf>>,
    ) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let cfg = AsmlintConfig::load_from_ancestors(root_dir);
        let map = Self::build_map(root_dir, all_files);

        let is_in_scope = |abs: &Path| -> bool {
            match changed_paths {
                None => true,
                Some(set) => set.contains(&normalize_path_for_match(abs)),
            }
        };

        emit_orphan_diags(&map, &is_in_scope, &mut diags);
        emit_duplicate_symbol_diags(&map, &is_in_scope, &mut diags);
        if !cfg.frozen_files.is_empty()
            && let Some(changed_set) = changed_paths
        {
            emit_frozen_boundary_diags(root_dir, &cfg, all_files, changed_set, &mut diags);
        }
        if !cfg.forbid_imports.is_empty() {
            audit_forbidden_imports(root_dir, &cfg, &map.modules, &is_in_scope, &mut diags);
        }

        diags
    }

    /// Bloque B/D: Analiza cierre transitivo de dependencias internas, externas, tests y portabilidad de un módulo.
    pub fn analyze_module_deps(
        root_dir: &Path,
        target_file: &Path,
    ) -> Result<ModuleDepsReport, String> {
        let root_abs = absolutize_path(root_dir);
        let target_abs = absolutize_path(target_file);
        let root_dir = root_abs.as_path();
        let target_file = target_abs.as_path();

        if !target_file.is_file() {
            return Err(format!("Archivo objetivo '{}' no existe.", target_file.display()));
        }
        let mut all_files = Vec::new();
        crate::polyglot::contracts_engine::collect_project_files_public(root_dir, &mut all_files);
        let map = Self::build_map(root_dir, &all_files);

        let norm_target = normalize_path_for_match(target_file);
        let Some(entry_mod) = map
            .modules
            .iter()
            .find(|m| normalize_path_for_match(&m.abs_path) == norm_target)
        else {
            return Err(format!(
                "El archivo '{}' no pertenece a un lenguaje soportado para análisis de módulo (Rust/JS/TS/Python/Go).",
                target_file.display()
            ));
        };

        let by_rel: HashMap<&str, &ModuleMapEntry> =
            map.modules.iter().map(|m| (m.rel_path.as_str(), m)).collect();

        // BFS sobre dependencias locales
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        visited.insert(entry_mod.rel_path.clone());
        queue.push_back(entry_mod.rel_path.clone());

        while let Some(cur_rel) = queue.pop_front() {
            let Some(cur_mod) = by_rel.get(cur_rel.as_str()) else {
                continue;
            };
            for imp in &cur_mod.local_imports {
                if let Some(resolved) = resolve_local_import(&cur_mod.rel_path, imp, &cur_mod.lang, &map.modules)
                    && visited.insert(resolved.clone())
                {
                    queue.push_back(resolved);
                }
            }
        }

        let internal_files: Vec<String> = visited.iter().cloned().collect();
        let manifest_deps = read_project_external_deps(root_dir);
        let mut ext_used: BTreeSet<String> = BTreeSet::new();
        let mut has_inline_tests = false;
        let mut portability_warnings: Vec<String> = Vec::new();

        for rel in &internal_files {
            if let Some(m) = by_rel.get(rel.as_str()) {
                if m.has_inline_tests {
                    has_inline_tests = true;
                }
                for ext in &m.external_imports {
                    if let Some(ver) = manifest_deps.get(ext).or_else(|| manifest_deps.get(&ext.replace('_', "-"))) {
                        ext_used.insert(format!("{}@{}", ext, ver));
                    } else if !is_stdlib_import(&m.lang, ext) {
                        ext_used.insert(ext.clone());
                    }
                }
                if let Ok(src) = fs::read_to_string(&m.abs_path) {
                    collect_portability_warnings(rel, &src, &mut portability_warnings);
                }
            }
        }

        let test_files = find_related_test_files(&internal_files, &map.modules);
        let has_tests = has_inline_tests || !test_files.is_empty();
        if internal_files.len() > 6 {
            portability_warnings.push(format!(
                "Alto acoplamiento interno: el módulo arrastra {} archivos locales.",
                internal_files.len()
            ));
        }

        Ok(ModuleDepsReport {
            entry_file: entry_mod.rel_path.clone(),
            lang: entry_mod.lang.clone(),
            internal_files,
            test_files,
            has_tests,
            external_deps: ext_used.into_iter().collect(),
            public_types: entry_mod.public_types.clone(),
            public_fns: entry_mod.public_fns.clone(),
            portability_warnings,
        })
    }

    pub fn format_module_deps_lin(rep: &ModuleDepsReport) -> String {
        let mut out = format!(
            "MOD_DEPS:ENTRY:{}|LANG:{}|FILES:{}|TESTS:{}|EXT:{}|WARN:{}\n",
            rep.entry_file,
            rep.lang,
            rep.internal_files.len(),
            if rep.has_tests { "YES" } else { "NO" },
            rep.external_deps.len(),
            rep.portability_warnings.len()
        );
        out.push_str(&format!("INTERNAL[{}]\n", rep.internal_files.join(",")));
        if !rep.test_files.is_empty() {
            out.push_str(&format!("TEST_FILES[{}]\n", rep.test_files.join(",")));
        }
        if !rep.external_deps.is_empty() {
            out.push_str(&format!("EXTERNAL[{}]\n", rep.external_deps.join(",")));
        }
        if !rep.public_types.is_empty() || !rep.public_fns.is_empty() {
            out.push_str(&format!(
                "CONTRACT{{T:{};F:{}}}\n",
                rep.public_types.join(","),
                rep.public_fns.join(",")
            ));
        }
        for w in &rep.portability_warnings {
            out.push_str(&format!("PORTABILITY_WARN:{}\n", w));
        }
        out.trim_end().to_string()
    }
}

fn emit_orphan_diags<F>(
    map: &StructuralMap,
    is_in_scope: &F,
    diags: &mut Vec<UnifiedDiagnostic>,
) where
    F: Fn(&Path) -> bool,
{
    let mod_by_rel: HashMap<&str, &ModuleMapEntry> =
        map.modules.iter().map(|m| (m.rel_path.as_str(), m)).collect();
    for orphan_rel in &map.orphan_modules {
        if let Some(m) = mod_by_rel.get(orphan_rel.as_str())
            && is_in_scope(&m.abs_path)
        {
            diags.push(
                UnifiedDiagnostic::new(
                    static_lang_label(&m.lang),
                    "STRUCTURAL_ORPHAN_MODULE",
                    &m.abs_path,
                    1,
                    1,
                    format!(
                        "Módulo huérfano `{}`: ningún archivo del proyecto lo importa ni declara en el grafo de módulos.",
                        m.rel_path
                    ),
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion(
                    "Conéctelo con `mod`/`import`, elimínelo si es residuo, o márquelo con `@asmlint:entrypoint` si se carga dinámicamente.",
                ),
            );
        }
    }
}

fn emit_duplicate_symbol_diags<F>(
    map: &StructuralMap,
    is_in_scope: &F,
    diags: &mut Vec<UnifiedDiagnostic>,
) where
    F: Fn(&Path) -> bool,
{
    for dup in &map.duplicate_symbols {
        for m in &map.modules {
            if m.lang != dup.lang || m.is_test || !is_in_scope(&m.abs_path) {
                continue;
            }
            if let Some(f) = m.free_fns.iter().find(|f| f.name == dup.symbol) {
                let prefix = format!("{}:", m.rel_path);
                let others: Vec<&str> = dup
                    .locations
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|loc| !loc.starts_with(&prefix))
                    .collect();
                if !others.is_empty() {
                    diags.push(
                        UnifiedDiagnostic::new(
                            static_lang_label(&m.lang),
                            "STRUCTURAL_DUPLICATE_SYMBOL",
                            &m.abs_path,
                            f.line,
                            1,
                            format!(
                                "Posible helper duplicado `{}`: ya existe una función libre homónima en {}.",
                                dup.symbol,
                                others.join(", ")
                            ),
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion(
                            "Reutilice el helper existente en el mapa del proyecto en lugar de duplicar implementación.",
                        ),
                    );
                    break;
                }
            }
        }
    }
}

fn emit_frozen_boundary_diags(
    root_dir: &Path,
    cfg: &AsmlintConfig,
    all_files: &[PathBuf],
    changed_set: &HashSet<PathBuf>,
    diags: &mut Vec<UnifiedDiagnostic>,
) {
    for path in all_files {
        if !changed_set.contains(&normalize_path_for_match(path)) || !cfg.is_frozen_file(path, root_dir) {
            continue;
        }
        let allow_edit = fs::read_to_string(path)
            .map(|c| c.contains("@asmlint:allow_frozen_edit"))
            .unwrap_or(false);
        if !allow_edit {
            let rel = rel_slash(root_dir, path);
            diags.push(
                UnifiedDiagnostic::new(
                    "structure",
                    "STRUCTURAL_BOUNDARY_VIOLATION",
                    path,
                    1,
                    1,
                    format!(
                        "Archivo `{}` está protegido en `frozen_files` (.asmlint.toml) como frontera estable y fue modificado.",
                        rel
                    ),
                    DiagnosticSeverity::Error,
                )
                .with_suggestion(
                    "Revierta cambios no autorizados sobre la frontera estable, actualice `.asmlint.toml` o agregue `@asmlint:allow_frozen_edit`.",
                ),
            );
        }
    }
}

fn static_lang_label(lang: &str) -> &'static str {
    match lang {
        "rust" => "rust",
        "js" => "js",
        "python" => "python",
        "go" => "go",
        _ => "structure",
    }
}

pub fn absolutize_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|c| c.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    }
}

fn rel_slash(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn is_test_rel(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    let name = low.rsplit('/').next().unwrap_or(&low);
    low.starts_with("tests/")
        || low.contains("/tests/")
        || low.contains("/__tests__/")
        || low.starts_with("benches/")
        || low.starts_with("examples/")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.go")
        || name.ends_with(".test.js")
        || name.ends_with(".test.ts")
        || name.ends_with(".test.tsx")
        || name.ends_with(".spec.js")
        || name.ends_with(".spec.ts")
        || name.starts_with("test_")
}

fn extract_module_entry(
    root_dir: &Path,
    path: &Path,
    content: &str,
    lang: LanguageKind,
) -> ModuleMapEntry {
    let rel = rel_slash(root_dir, path);
    let lines = content.lines().count();
    let is_entrypoint_marked = content.contains("@asmlint:entrypoint");
    let is_test = is_test_rel(&rel);

    match lang {
        LanguageKind::Rust => extract_rust_module(path, rel, content, lines, is_test, is_entrypoint_marked),
        LanguageKind::JsTs => extract_js_module(path, rel, content, lines, is_test, is_entrypoint_marked),
        LanguageKind::Python => extract_py_module(path, rel, content, lines, is_test, is_entrypoint_marked),
        LanguageKind::Go => extract_go_module(path, rel, content, lines, is_test, is_entrypoint_marked),
        _ => ModuleMapEntry {
            rel_path: rel,
            lang: "unknown".to_string(),
            lines,
            unsafe_blocks: 0,
            public_types: Vec::new(),
            public_fns: Vec::new(),
            local_imports: Vec::new(),
            external_imports: Vec::new(),
            has_inline_tests: false,
            abs_path: path.to_path_buf(),
            free_fns: Vec::new(),
            is_test,
            is_entrypoint_marked,
        },
    }
}

fn extract_ident(s: &str) -> Option<String> {
    let id: String = s
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if id.is_empty() { None } else { Some(id) }
}

#[derive(Default)]
struct RustDeclCollector {
    public_types: BTreeSet<String>,
    public_fns: BTreeSet<String>,
    local_imports: BTreeSet<String>,
    external_imports: BTreeSet<String>,
    free_fns: Vec<FreeFnEntry>,
}

fn collect_rust_decl_line(t: &str, line_num: u32, is_top_free: bool, col: &mut RustDeclCollector) {
    for kw in ["pub struct ", "pub enum ", "pub trait ", "pub type "] {
        if let Some(rest) = t.strip_prefix(kw)
            && let Some(id) = extract_ident(rest)
        {
            col.public_types.insert(id);
        }
    }
    if let Some(rest) = t
        .strip_prefix("pub fn ")
        .or_else(|| t.strip_prefix("pub async fn "))
        .or_else(|| t.strip_prefix("pub unsafe fn "))
        .or_else(|| t.strip_prefix("pub const fn "))
        && let Some(id) = extract_ident(rest)
    {
        col.public_fns.insert(id.clone());
        if is_top_free {
            col.free_fns.push(FreeFnEntry { name: id, line: line_num });
        }
    } else if is_top_free
        && let Some(rest) = t
            .strip_prefix("fn ")
            .or_else(|| t.strip_prefix("async fn "))
            .or_else(|| t.strip_prefix("pub(crate) fn "))
            .or_else(|| t.strip_prefix("pub(crate) async fn "))
        && let Some(id) = extract_ident(rest)
    {
        col.free_fns.push(FreeFnEntry { name: id, line: line_num });
    }
    collect_rust_imports_from_line(t, &mut col.local_imports, &mut col.external_imports);
}

fn extract_rust_module(
    path: &Path,
    rel: String,
    content: &str,
    lines: usize,
    is_test: bool,
    is_entrypoint_marked: bool,
) -> ModuleMapEntry {
    let clean = RustLinter::sanitize_rust_lines(content);
    let mut col = RustDeclCollector::default();
    let mut unsafe_blocks = 0usize;
    let mut has_inline_tests = false;
    let mut brace_depth = 0usize;
    let mut impl_depth: Option<usize> = None;
    let mut cfg_test_depth: Option<usize> = None;
    let mut pending_cfg_test = false;

    for (idx, line) in clean.iter().enumerate() {
        let t = line.trim();
        let line_num = (idx + 1) as u32;
        if t.contains("#[cfg(test)]") {
            has_inline_tests = true;
            pending_cfg_test = true;
        }
        if t.starts_with("unsafe {") || t.starts_with("unsafe fn ") || t.starts_with("pub unsafe fn ") {
            unsafe_blocks += 1;
        }

        let opens = line.bytes().filter(|&b| b == b'{').count();
        let closes = line.bytes().filter(|&b| b == b'}').count();
        if cfg_test_depth.is_none() {
            let starts_impl = t.starts_with("impl ")
                || t.starts_with("impl<")
                || t.starts_with("trait ")
                || t.starts_with("pub trait ");
            if starts_impl && opens > 0 && impl_depth.is_none() {
                impl_depth = Some(brace_depth);
            }
            let is_top_free = impl_depth.is_none() && brace_depth == 0;
            collect_rust_decl_line(t, line_num, is_top_free, &mut col);
        }

        if pending_cfg_test && opens > 0 {
            cfg_test_depth = Some(brace_depth);
            pending_cfg_test = false;
        }
        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
        if impl_depth.is_some_and(|d| brace_depth <= d) {
            impl_depth = None;
        }
        if cfg_test_depth.is_some_and(|d| brace_depth <= d) {
            cfg_test_depth = None;
        }
    }

    ModuleMapEntry {
        rel_path: rel,
        lang: "rust".to_string(),
        lines,
        unsafe_blocks,
        public_types: col.public_types.into_iter().collect(),
        public_fns: col.public_fns.into_iter().collect(),
        local_imports: col.local_imports.into_iter().collect(),
        external_imports: col.external_imports.into_iter().collect(),
        has_inline_tests,
        abs_path: path.to_path_buf(),
        free_fns: col.free_fns,
        is_test,
        is_entrypoint_marked,
    }
}

fn extract_crate_module_path(after_crate: &str) -> Option<String> {
    let mut segs: Vec<&str> = Vec::new();
    for raw_seg in after_crate.split("::") {
        let s = raw_seg.split('{').next().unwrap_or(raw_seg).trim();
        if s.is_empty() || s == "*" || s.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            break;
        }
        segs.push(s);
        if raw_seg.contains('{') || segs.len() >= 4 {
            break;
        }
    }
    if segs.is_empty() {
        None
    } else {
        Some(format!("crate::{}", segs.join("::")))
    }
}

fn collect_rust_imports_from_line(
    t: &str,
    local_imports: &mut BTreeSet<String>,
    external_imports: &mut BTreeSet<String>,
) {
    if let Some(rest) = t
        .strip_prefix("mod ")
        .or_else(|| t.strip_prefix("pub mod "))
        .or_else(|| t.strip_prefix("pub(crate) mod "))
        && rest.ends_with(';')
        && let Some(id) = extract_ident(rest)
    {
        local_imports.insert(format!("mod::{id}"));
    }
    if let Some(rest) = t
        .strip_prefix("use ")
        .or_else(|| t.strip_prefix("pub use "))
    {
        let clean_path = rest.trim_end_matches(';').trim();
        if let Some(after_crate) = clean_path.strip_prefix("crate::") {
            if let Some(mod_path) = extract_crate_module_path(after_crate) {
                local_imports.insert(mod_path);
            }
        } else if let Some(after_super) = clean_path.strip_prefix("super::")
            && let Some(id) = extract_ident(after_super)
        {
            local_imports.insert(format!("super::{id}"));
        } else if let Some(first) = extract_ident(clean_path)
            && !matches!(first.as_str(), "std" | "core" | "alloc" | "self" | "super" | "crate")
        {
            external_imports.insert(first);
        }
    }
}

fn collect_js_decl_line(t: &str, line_num: u32, top_level: bool, col: &mut RustDeclCollector) {
    for kw in ["export interface ", "export type ", "export class ", "export enum "] {
        if let Some(rest) = t.strip_prefix(kw)
            && let Some(id) = extract_ident(rest)
        {
            col.public_types.insert(id);
        }
    }
    if let Some(rest) = t
        .strip_prefix("export async function ")
        .or_else(|| t.strip_prefix("export function "))
        .or_else(|| t.strip_prefix("export default function "))
        && let Some(id) = extract_ident(rest)
    {
        col.public_fns.insert(id.clone());
        if top_level {
            col.free_fns.push(FreeFnEntry { name: id, line: line_num });
        }
    } else if top_level
        && let Some(rest) = t
            .strip_prefix("function ")
            .or_else(|| t.strip_prefix("async function "))
        && let Some(id) = extract_ident(rest)
    {
        col.free_fns.push(FreeFnEntry { name: id, line: line_num });
    }
    if let Some(spec) = extract_js_import_specifier(t) {
        if spec.starts_with('.') || spec.starts_with('/') {
            col.local_imports.insert(spec);
        } else {
            let pkg = if spec.starts_with('@') {
                spec.split('/').take(2).collect::<Vec<_>>().join("/")
            } else {
                spec.split('/').next().unwrap_or(&spec).to_string()
            };
            col.external_imports.insert(pkg);
        }
    }
}

fn extract_js_module(
    path: &Path,
    rel: String,
    content: &str,
    lines: usize,
    is_test: bool,
    is_entrypoint_marked: bool,
) -> ModuleMapEntry {
    let mut col = RustDeclCollector::default();
    let mut brace_depth = 0usize;

    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
            continue;
        }
        collect_js_decl_line(t, (idx + 1) as u32, brace_depth == 0, &mut col);
        let opens = t.bytes().filter(|&b| b == b'{').count();
        let closes = t.bytes().filter(|&b| b == b'}').count();
        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
    }

    ModuleMapEntry {
        rel_path: rel,
        lang: "js".to_string(),
        lines,
        unsafe_blocks: 0,
        public_types: col.public_types.into_iter().collect(),
        public_fns: col.public_fns.into_iter().collect(),
        local_imports: col.local_imports.into_iter().collect(),
        external_imports: col.external_imports.into_iter().collect(),
        has_inline_tests: false,
        abs_path: path.to_path_buf(),
        free_fns: col.free_fns,
        is_test,
        is_entrypoint_marked,
    }
}

fn extract_js_import_specifier(trimmed: &str) -> Option<String> {
    let tail = if let Some(pos) = trimmed.find(" from ") {
        &trimmed[pos + 6..]
    } else if let Some(pos) = trimmed.find("require(") {
        &trimmed[pos + 8..]
    } else if let Some(pos) = trimmed.find("import(") {
        &trimmed[pos + 7..]
    } else {
        trimmed.strip_prefix("import ")?
    };
    let s = tail.trim_start();
    let q = s.as_bytes().first().copied()?;
    if q != b'\'' && q != b'"' {
        return None;
    }
    let inner = &s[1..];
    let end = inner.find(q as char)?;
    Some(inner[..end].to_string())
}

fn collect_py_import_line(t: &str, col: &mut RustDeclCollector) {
    if let Some(rest) = t.strip_prefix("from ")
        && let Some((mod_part, _)) = rest.split_once(" import ")
    {
        let mp = mod_part.trim();
        col.local_imports.insert(mp.to_string());
        if !mp.starts_with('.')
            && let Some(top) = mp.split('.').next()
        {
            col.external_imports.insert(top.to_string());
        }
    } else if let Some(rest) = t.strip_prefix("import ") {
        for part in rest.split(',') {
            let mp = part.split_whitespace().next().unwrap_or("");
            if let Some(top) = mp.split('.').next()
                && !top.is_empty()
            {
                col.local_imports.insert(mp.to_string());
                col.external_imports.insert(top.to_string());
            }
        }
    }
}

fn extract_py_module(
    path: &Path,
    rel: String,
    content: &str,
    lines: usize,
    is_test: bool,
    is_entrypoint_marked: bool,
) -> ModuleMapEntry {
    let mut col = RustDeclCollector::default();
    let is_script = content.contains("if __name__ == \"__main__\"")
        || content.contains("if __name__ == '__main__'");

    for (idx, line) in content.lines().enumerate() {
        let indent = line.len() - line.trim_start().len();
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if indent == 0 {
            if let Some(rest) = t.strip_prefix("class ")
                && let Some(id) = extract_ident(rest)
                && !id.starts_with('_')
            {
                col.public_types.insert(id);
            }
            if let Some(rest) = t.strip_prefix("def ").or_else(|| t.strip_prefix("async def "))
                && let Some(id) = extract_ident(rest)
            {
                if !id.starts_with('_') {
                    col.public_fns.insert(id.clone());
                }
                col.free_fns.push(FreeFnEntry { name: id, line: (idx + 1) as u32 });
            }
        }
        collect_py_import_line(t, &mut col);
    }

    ModuleMapEntry {
        rel_path: rel,
        lang: "python".to_string(),
        lines,
        unsafe_blocks: 0,
        public_types: col.public_types.into_iter().collect(),
        public_fns: col.public_fns.into_iter().collect(),
        local_imports: col.local_imports.into_iter().collect(),
        external_imports: col.external_imports.into_iter().collect(),
        has_inline_tests: false,
        abs_path: path.to_path_buf(),
        free_fns: col.free_fns,
        is_test,
        is_entrypoint_marked: is_entrypoint_marked || is_script,
    }
}

fn extract_go_module(
    path: &Path,
    rel: String,
    content: &str,
    lines: usize,
    is_test: bool,
    is_entrypoint_marked: bool,
) -> ModuleMapEntry {
    let mut public_types = BTreeSet::new();
    let mut public_fns = BTreeSet::new();
    let mut external_imports = BTreeSet::new();
    let mut free_fns = Vec::new();
    let mut in_import_block = false;

    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        let line_num = (idx + 1) as u32;
        if t.starts_with("//") {
            continue;
        }
        if t == "import (" {
            in_import_block = true;
            continue;
        }
        if in_import_block && t == ")" {
            in_import_block = false;
            continue;
        }
        if in_import_block || t.starts_with("import \"") {
            if let Some(start) = t.find('"')
                && let Some(end) = t[start + 1..].find('"')
            {
                let pkg = &t[start + 1..start + 1 + end];
                if pkg.contains('.') {
                    external_imports.insert(pkg.to_string());
                }
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("type ")
            && let Some(id) = extract_ident(rest)
            && id.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            public_types.insert(id);
        }
        if let Some(rest) = t.strip_prefix("func ")
            && !rest.starts_with('(')
            && let Some(id) = extract_ident(rest)
        {
            if id.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                public_fns.insert(id.clone());
            }
            free_fns.push(FreeFnEntry { name: id, line: line_num });
        }
    }

    ModuleMapEntry {
        rel_path: rel,
        lang: "go".to_string(),
        lines,
        unsafe_blocks: 0,
        public_types: public_types.into_iter().collect(),
        public_fns: public_fns.into_iter().collect(),
        local_imports: Vec::new(),
        external_imports: external_imports.into_iter().collect(),
        has_inline_tests: false,
        abs_path: path.to_path_buf(),
        free_fns,
        is_test,
        is_entrypoint_marked,
    }
}

fn detect_orphan_modules(
    root_dir: &Path,
    all_files: &[PathBuf],
    modules: &[ModuleMapEntry],
    raw_contents: &HashMap<String, String>,
) -> Vec<String> {
    let mut orphans = Vec::new();
    let rust_count = modules.iter().filter(|m| m.lang == "rust").count();
    let js_count = modules.iter().filter(|m| m.lang == "js").count();
    let py_count = modules.iter().filter(|m| m.lang == "python").count();

    // Textos extra (HTML y package.json) que pueden referenciar scripts JS/TS
    let mut extra_js_refs = String::new();
    if js_count >= 2 {
        for p in all_files {
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
            if (matches!(ext.as_str(), "html" | "htm") || fname == "package.json")
                && let Ok(c) = fs::read_to_string(p)
            {
                extra_js_refs.push_str(&c);
                extra_js_refs.push('\n');
            }
        }
    }

    for m in modules {
        if m.is_test || m.is_entrypoint_marked {
            continue;
        }
        let is_orphan = match m.lang.as_str() {
            "rust" if rust_count >= 2 => is_rust_orphan(m, raw_contents),
            "js" if js_count >= 2 => is_js_orphan(m, raw_contents, &extra_js_refs),
            "python" if py_count >= 2 => is_py_orphan(m, raw_contents),
            _ => false,
        };
        if is_orphan {
            let _ = root_dir;
            orphans.push(m.rel_path.clone());
        }
    }

    orphans
}

fn is_rust_orphan(m: &ModuleMapEntry, raw_contents: &HashMap<String, String>) -> bool {
    let rel = &m.rel_path;
    if !rel.starts_with("src/") && !rel.contains("/src/") {
        return false;
    }
    let fname = rel.rsplit('/').next().unwrap_or(rel);
    if matches!(fname, "main.rs" | "lib.rs" | "build.rs") || rel.contains("/bin/") {
        return false;
    }
    let mod_name = if fname == "mod.rs" {
        let parts: Vec<&str> = rel.split('/').collect();
        if parts.len() >= 2 { parts[parts.len() - 2] } else { return false }
    } else {
        fname.strip_suffix(".rs").unwrap_or(fname)
    };

    let mod_decl = format!("mod {mod_name};");
    let mod_block = format!("mod {mod_name} {{");
    let path_attr = format!("{mod_name}.rs\"");

    for (other_rel, content) in raw_contents {
        if other_rel == rel || !other_rel.ends_with(".rs") {
            continue;
        }
        if content.contains(&mod_decl) || content.contains(&mod_block) || content.contains(&path_attr) {
            return false;
        }
    }
    true
}

fn is_js_orphan(
    m: &ModuleMapEntry,
    raw_contents: &HashMap<String, String>,
    extra_refs: &str,
) -> bool {
    let rel = &m.rel_path;
    let low = rel.to_ascii_lowercase();
    let fname = low.rsplit('/').next().unwrap_or(&low);
    if low.contains("/pages/")
        || low.starts_with("pages/")
        || low.contains("/routes/")
        || low.starts_with("routes/")
        || low.contains("/scripts/")
        || low.starts_with("scripts/")
        || fname.ends_with(".d.ts")
        || fname.contains(".config.")
        || matches!(
            fname,
            "index.js" | "index.ts" | "index.jsx" | "index.tsx" | "index.mjs" | "index.cjs"
                | "main.js" | "main.ts" | "main.jsx" | "main.tsx"
                | "app.js" | "app.ts" | "app.jsx" | "app.tsx"
                | "server.js" | "server.ts" | "worker.js" | "worker.ts" | "cli.js" | "cli.ts"
        )
    {
        return false;
    }
    let stem = fname.split('.').next().unwrap_or(fname);
    if extra_refs.contains(stem) {
        return false;
    }
    let slash_stem = format!("/{stem}");
    let dot_stem = format!("./{stem}");
    for (other_rel, content) in raw_contents {
        if other_rel == rel {
            continue;
        }
        if content.contains(&slash_stem) || content.contains(&dot_stem) {
            return false;
        }
    }
    true
}

fn is_py_orphan(m: &ModuleMapEntry, raw_contents: &HashMap<String, String>) -> bool {
    let rel = &m.rel_path;
    let low = rel.to_ascii_lowercase();
    let fname = low.rsplit('/').next().unwrap_or(&low);
    if low.contains("/scripts/")
        || low.starts_with("scripts/")
        || low.contains("/migrations/")
        || matches!(
            fname,
            "__init__.py" | "__main__.py" | "main.py" | "app.py" | "cli.py"
                | "setup.py" | "manage.py" | "conftest.py" | "wsgi.py" | "asgi.py"
        )
    {
        return false;
    }
    let stem = fname.strip_suffix(".py").unwrap_or(fname);
    let pat1 = format!("import {stem}");
    let pat2 = format!("from {stem}");
    let pat3 = format!(".{stem} import");
    let pat4 = format!(".{stem}\n");
    for (other_rel, content) in raw_contents {
        if other_rel == rel || !other_rel.ends_with(".py") {
            continue;
        }
        if content.contains(&pat1)
            || content.contains(&pat2)
            || content.contains(&pat3)
            || content.contains(&pat4)
        {
            return false;
        }
    }
    true
}

fn detect_duplicate_free_fns(modules: &[ModuleMapEntry]) -> Vec<DuplicateSymbolGroup> {
    let mut index: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for m in modules {
        if m.is_test {
            continue;
        }
        for f in &m.free_fns {
            if f.name.len() < 10 || is_generic_fn_name(&f.name) {
                continue;
            }
            index
                .entry((m.lang.clone(), f.name.clone()))
                .or_default()
                .push(format!("{}:{}", m.rel_path, f.line));
        }
    }
    index
        .into_iter()
        .filter(|(_, locs)| locs.len() >= 2)
        .map(|((lang, symbol), locations)| DuplicateSymbolGroup {
            lang,
            symbol,
            locations,
        })
        .collect()
}

fn is_generic_fn_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.starts_with("test_")
        || low.starts_with("bench_")
        || low.starts_with("handle_")
        || low.starts_with("render_")
        || matches!(
            low.as_str(),
            "initialize" | "configure" | "middleware" | "deserialize" | "serialize" | "lint_source"
        )
}

fn audit_forbidden_imports<F>(
    root_dir: &Path,
    cfg: &AsmlintConfig,
    modules: &[ModuleMapEntry],
    is_in_scope: &F,
    diags: &mut Vec<UnifiedDiagnostic>,
) where
    F: Fn(&Path) -> bool,
{
    for m in modules {
        if !is_in_scope(&m.abs_path) {
            continue;
        }
        for rule in &cfg.forbid_imports {
            if !AsmlintConfig::matches_glob_path(&rule.from, &m.abs_path, root_dir) {
                continue;
            }
            for imp in &m.local_imports {
                let target_rel = resolve_local_import(&m.rel_path, imp, &m.lang, modules);
                let hits = target_rel
                    .as_deref()
                    .is_some_and(|tr| AsmlintConfig::matches_glob_path(&rule.to, Path::new(tr), Path::new("")))
                    || AsmlintConfig::matches_glob_path(&rule.to, Path::new(imp), Path::new(""));
                if hits {
                    let why = rule
                        .reason
                        .as_deref()
                        .unwrap_or("Importación prohibida por regla arquitectónica `forbid_imports` en `.asmlint.toml`.");
                    diags.push(
                        UnifiedDiagnostic::new(
                            static_lang_label(&m.lang),
                            "STRUCTURAL_FORBIDDEN_IMPORT",
                            &m.abs_path,
                            1,
                            1,
                            format!(
                                "Acoplamiento prohibido: `{}` importa `{}` (regla `{}` -> `{}`). {}",
                                m.rel_path,
                                target_rel.as_deref().unwrap_or(imp),
                                rule.from,
                                rule.to,
                                why
                            ),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Invierta la dependencia mediante un trait/interfaz en la capa permitida o mueva el tipo compartido."),
                    );
                }
            }
        }
    }
}

fn resolve_local_import(
    from_rel: &str,
    imp: &str,
    lang: &str,
    modules: &[ModuleMapEntry],
) -> Option<String> {
    let dir = from_rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    match lang {
        "rust" => resolve_rust_import(dir, imp, modules),
        "js" => resolve_js_import(dir, imp, modules),
        "python" => resolve_py_import(dir, imp, modules),
        _ => None,
    }
}

fn resolve_rust_import(dir: &str, imp: &str, modules: &[ModuleMapEntry]) -> Option<String> {
    let candidates: Vec<String> = if let Some(name) = imp.strip_prefix("mod::") {
        if dir.is_empty() {
            vec![format!("{name}.rs"), format!("{name}/mod.rs")]
        } else {
            vec![format!("{dir}/{name}.rs"), format!("{dir}/{name}/mod.rs")]
        }
    } else if let Some(rest) = imp.strip_prefix("crate::") {
        let path_part = rest.replace("::", "/");
        let first = rest.split("::").next().unwrap_or(rest);
        vec![
            format!("src/{path_part}.rs"),
            format!("src/{path_part}/mod.rs"),
            format!("src/{first}.rs"),
            format!("src/{first}/mod.rs"),
        ]
    } else {
        let name = imp.strip_prefix("super::")?;
        let parent = dir.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        if parent.is_empty() {
            vec![format!("{name}.rs"), format!("{name}/mod.rs")]
        } else {
            vec![format!("{parent}/{name}.rs"), format!("{parent}/{name}/mod.rs")]
        }
    };

    candidates
        .into_iter()
        .find(|cand| modules.iter().any(|m| m.rel_path == *cand))
}

fn resolve_js_import(dir: &str, imp: &str, modules: &[ModuleMapEntry]) -> Option<String> {
    if !imp.starts_with('.') {
        return None;
    }
    let joined = normalize_rel_join(dir, imp);
    let base = joined
        .trim_end_matches(".js")
        .trim_end_matches(".ts")
        .trim_end_matches(".tsx")
        .trim_end_matches(".jsx");
    for ext in [".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.js"] {
        let cand = format!("{base}{ext}");
        if modules.iter().any(|m| m.rel_path == cand) {
            return Some(cand);
        }
    }
    None
}

fn resolve_py_import(dir: &str, imp: &str, modules: &[ModuleMapEntry]) -> Option<String> {
    let trimmed = imp.trim_start_matches('.');
    let path_part = trimmed.replace('.', "/");
    let candidates = if imp.starts_with('.') && !dir.is_empty() {
        vec![
            format!("{dir}/{path_part}.py"),
            format!("{dir}/{path_part}/__init__.py"),
        ]
    } else {
        vec![
            format!("{path_part}.py"),
            format!("{path_part}/__init__.py"),
            format!("src/{path_part}.py"),
        ]
    };
    candidates
        .into_iter()
        .find(|cand| modules.iter().any(|m| m.rel_path == *cand))
}

fn normalize_rel_join(base_dir: &str, rel_spec: &str) -> String {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for seg in rel_spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn read_project_external_deps(root_dir: &Path) -> HashMap<String, String> {
    let mut deps = HashMap::new();
    // Cargo.toml
    if let Ok(raw) = fs::read_to_string(root_dir.join("Cargo.toml"))
        && let Ok(val) = toml::from_str::<toml::Value>(&raw)
        && let Some(tbl) = val.get("dependencies").and_then(|v| v.as_table())
    {
        for (k, v) in tbl {
            let ver = v
                .as_str()
                .or_else(|| v.get("version").and_then(|vv| vv.as_str()))
                .unwrap_or("*");
            deps.insert(k.clone(), ver.to_string());
            deps.insert(k.replace('-', "_"), ver.to_string());
        }
    }
    // package.json
    if let Ok(raw) = fs::read_to_string(root_dir.join("package.json"))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        for section in ["dependencies", "devDependencies"] {
            if let Some(obj) = val.get(section).and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    deps.insert(k.clone(), v.as_str().unwrap_or("*").to_string());
                }
            }
        }
    }
    // requirements.txt
    if let Ok(raw) = fs::read_to_string(root_dir.join("requirements.txt")) {
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let (name, ver) = t
                .split_once("==")
                .or_else(|| t.split_once(">="))
                .unwrap_or((t, "*"));
            deps.insert(name.trim().to_ascii_lowercase(), ver.trim().to_string());
        }
    }
    deps
}

fn is_stdlib_import(lang: &str, name: &str) -> bool {
    match lang {
        "rust" => matches!(name, "std" | "core" | "alloc" | "proc_macro" | "test"),
        "python" => matches!(
            name,
            "os" | "sys" | "re" | "json" | "math" | "time" | "datetime" | "pathlib" | "typing"
                | "collections" | "itertools" | "functools" | "subprocess" | "hashlib" | "io"
                | "logging" | "unittest" | "dataclasses" | "enum" | "abc" | "asyncio" | "urllib"
                | "http" | "socket" | "shutil" | "tempfile" | "argparse" | "csv" | "sqlite3"
                | "threading" | "multiprocessing" | "random" | "string" | "struct" | "uuid"
        ),
        "js" => name.starts_with("node:")
            || matches!(
                name,
                "fs" | "path" | "http" | "https" | "crypto" | "os" | "url" | "util" | "stream"
                    | "events" | "child_process" | "buffer" | "assert"
            ),
        _ => false,
    }
}

fn collect_portability_warnings(rel: &str, src: &str, out: &mut Vec<String>) {
    if src.contains("C:\\") || src.contains("D:\\") || src.contains("/Users/") {
        out.push(format!("{rel}: contiene ruta absoluta específica de máquina."));
    }
    if src.contains("static mut ") {
        out.push(format!("{rel}: depende de estado global mutable (`static mut`)."));
    }
    if src.contains("std::env::var(") || src.contains("process.env.") || src.contains("os.environ[") {
        out.push(format!("{rel}: lee variables de entorno del host (verificar configuración en destino)."));
    }
}

fn find_related_test_files(internal_files: &[String], modules: &[ModuleMapEntry]) -> Vec<String> {
    let stems: Vec<String> = internal_files
        .iter()
        .filter_map(|rel| {
            let f = rel.rsplit('/').next().unwrap_or(rel);
            let stem = f.split('.').next().unwrap_or(f);
            if stem == "mod" || stem == "index" {
                None
            } else {
                Some(stem.to_ascii_lowercase())
            }
        })
        .collect();
    let mut found = Vec::new();
    for m in modules {
        if !m.is_test {
            continue;
        }
        let low = m.rel_path.to_ascii_lowercase();
        if stems.iter().any(|s| low.contains(s)) {
            found.push(m.rel_path.clone());
        }
    }
    found
}

//! Bloque D: Bóveda Local de Módulos Certificados y Trazables (`asmlint vault`).
//! Permite reutilizar módulos entre proyectos acelerando desarrollo con IA bajo 4 salvaguardas:
//! 1. Compuerta de calidad obligatoria (0 Error / 0 Security / 0 Complejidad al exportar).
//! 2. Los tests viajan con el módulo (bloqueado sin tests salvo `--allow-untested` => `experimental`).
//! 3. Huella SHA-256 + `.asmlint_modules.lock` en el proyecto destino (detecta deriva local).
//! 4. Propagación de alertas `yank`: si una versión se marca con bug (`vault yank`), todo proyecto
//!    que la tenga importada recibe `VAULT_MODULE_YANKED` (Security, bloquea `--gate`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};
use crate::polyglot::structural_engine::{ModuleDepsReport, StructuralEngine};
use crate::polyglot::PolyglotDispatcher;

pub const DEFAULT_MODULES_LOCK_FILE: &str = ".asmlint_modules.lock";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultFileHash {
    pub rel_path: String,
    pub sha256: String,
    pub is_test: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultManifest {
    pub name: String,
    pub version: String,
    pub lang: String,
    /// `"certified"` | `"experimental"` | `"yanked"`
    pub status: String,
    #[serde(default)]
    pub yank_reason: Option<String>,
    pub source_project: String,
    pub entry_file: String,
    pub has_tests: bool,
    pub external_deps: Vec<String>,
    pub public_types: Vec<String>,
    pub public_fns: Vec<String>,
    pub portability_warnings: Vec<String>,
    pub files: Vec<VaultFileHash>,
    pub bundle_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledVaultFile {
    pub installed_path: String,
    pub original_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledVaultModule {
    pub name: String,
    pub version: String,
    pub status: String,
    pub bundle_sha256: String,
    pub external_deps: Vec<String>,
    pub files: Vec<InstalledVaultFile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectModulesLock {
    pub schema_version: String,
    pub modules: Vec<InstalledVaultModule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultImportResult {
    pub name: String,
    pub version: String,
    pub status: String,
    pub installed_files: Vec<String>,
    pub external_deps: Vec<String>,
    pub public_types: Vec<String>,
    pub public_fns: Vec<String>,
    pub lock_file: String,
}

pub struct ModuleVault;

impl ModuleVault {
    /// Resuelve la carpeta de la bóveda (`--vault-dir` > `ASMLINT_VAULT_DIR` > `<HOME>/.asmlint/vault`).
    pub fn resolve_vault_dir(override_dir: Option<&Path>) -> PathBuf {
        if let Some(d) = override_dir {
            return d.to_path_buf();
        }
        if let Ok(env_dir) = std::env::var("ASMLINT_VAULT_DIR")
            && !env_dir.trim().is_empty()
        {
            return PathBuf::from(env_dir);
        }
        let home = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".asmlint").join("vault")
    }

    /// Exporta un módulo validado (y su cierre transitivo + tests) a la bóveda local.
    pub fn export_module(
        root_dir: &Path,
        entry_file: &Path,
        name: &str,
        version: &str,
        allow_untested: bool,
        vault_dir: &Path,
    ) -> Result<VaultManifest, String> {
        validate_module_ident(name, "nombre de módulo")?;
        validate_module_ident(version, "versión")?;

        let deps: ModuleDepsReport = StructuralEngine::analyze_module_deps(root_dir, entry_file)?;

        if !deps.has_tests && !allow_untested {
            return Err(format!(
                "Exportación bloqueada: '{}' no incluye tests unitarios ni #[cfg(test)]. \
                 Los tests deben viajar con el módulo para evitar masificar bugs silenciosos \
                 (o use --allow-untested para marcarlo como 'experimental').",
                deps.entry_file
            ));
        }

        // Compuerta estática obligatoria sobre todo el cierre del módulo
        let mut closure_paths: Vec<(String, PathBuf, bool)> = Vec::new();
        for rel in &deps.internal_files {
            closure_paths.push((rel.clone(), root_dir.join(rel), false));
        }
        for rel in &deps.test_files {
            if !closure_paths.iter().any(|(r, _, _)| r == rel) {
                closure_paths.push((rel.clone(), root_dir.join(rel), true));
            }
        }

        let blockers = audit_closure_gate(&closure_paths);
        if !blockers.is_empty() {
            return Err(format!(
                "Exportación bloqueada por compuerta asmlint ({} hallazgo(s) bloqueante(s)):\n{}",
                blockers.len(),
                blockers.join("\n")
            ));
        }

        let pkg_dir = vault_dir.join(name).join(version);
        let files_dir = pkg_dir.join("files");
        fs::create_dir_all(&files_dir)
            .map_err(|e| format!("No se pudo crear '{}': {}", files_dir.display(), e))?;

        let mut hashed_files = Vec::new();
        let mut bundle_material = String::new();
        for (rel, abs, is_test) in &closure_paths {
            let bytes = fs::read(abs)
                .map_err(|e| format!("Error leyendo '{}': {}", abs.display(), e))?;
            let digest = sha256_hex(&bytes);
            let dst = files_dir.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Error creando '{}': {}", parent.display(), e))?;
            }
            fs::write(&dst, &bytes)
                .map_err(|e| format!("Error escribiendo '{}': {}", dst.display(), e))?;
            bundle_material.push_str(rel);
            bundle_material.push(':');
            bundle_material.push_str(&digest);
            bundle_material.push('\n');
            hashed_files.push(VaultFileHash {
                rel_path: rel.clone(),
                sha256: digest,
                is_test: *is_test,
            });
        }

        let status = if deps.has_tests { "certified" } else { "experimental" };
        let manifest = VaultManifest {
            name: name.to_string(),
            version: version.to_string(),
            lang: deps.lang,
            status: status.to_string(),
            yank_reason: None,
            source_project: root_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string(),
            entry_file: deps.entry_file,
            has_tests: deps.has_tests,
            external_deps: deps.external_deps,
            public_types: deps.public_types,
            public_fns: deps.public_fns,
            portability_warnings: deps.portability_warnings,
            files: hashed_files,
            bundle_sha256: sha256_hex(bundle_material.as_bytes()),
        };

        let json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("Error serializando manifest: {e}"))?;
        fs::write(pkg_dir.join("manifest.json"), json)
            .map_err(|e| format!("Error guardando manifest.json: {e}"))?;

        Ok(manifest)
    }

    /// Lista todos los manifiestos almacenados en la bóveda local.
    pub fn list_vault(vault_dir: &Path) -> Vec<VaultManifest> {
        let mut manifests = Vec::new();
        let Ok(mod_dirs) = fs::read_dir(vault_dir) else {
            return manifests;
        };
        for mod_entry in mod_dirs.flatten() {
            let mod_path = mod_entry.path();
            if !mod_path.is_dir() {
                continue;
            }
            let Ok(ver_dirs) = fs::read_dir(&mod_path) else {
                continue;
            };
            for ver_entry in ver_dirs.flatten() {
                let mf_path = ver_entry.path().join("manifest.json");
                if let Ok(raw) = fs::read_to_string(&mf_path)
                    && let Ok(mf) = serde_json::from_str::<VaultManifest>(&raw)
                {
                    manifests.push(mf);
                }
            }
        }
        manifests.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| cmp_semver(&a.version, &b.version)));
        manifests
    }

    /// Marca una versión específica en la bóveda como `yanked` (con bug/vulnerabilidad conocida).
    pub fn yank_module(
        vault_dir: &Path,
        name: &str,
        version: &str,
        reason: &str,
    ) -> Result<VaultManifest, String> {
        let mf_path = vault_dir.join(name).join(version).join("manifest.json");
        let raw = fs::read_to_string(&mf_path)
            .map_err(|_| format!("Módulo '{}@{}' no encontrado en '{}'.", name, version, vault_dir.display()))?;
        let mut mf: VaultManifest =
            serde_json::from_str(&raw).map_err(|e| format!("Manifest inválido: {e}"))?;
        mf.status = "yanked".to_string();
        mf.yank_reason = Some(if reason.trim().is_empty() {
            "Marcado como yanked por defecto de calidad/seguridad".to_string()
        } else {
            reason.trim().to_string()
        });
        let updated = serde_json::to_string_pretty(&mf)
            .map_err(|e| format!("Error serializando manifest: {e}"))?;
        fs::write(&mf_path, updated).map_err(|e| format!("Error escribiendo manifest: {e}"))?;
        Ok(mf)
    }

    /// Importa un módulo certificado desde la bóveda hacia `dest_dir` y registra huella en `.asmlint_modules.lock`.
    pub fn import_module(
        vault_dir: &Path,
        project_root: &Path,
        dest_dir: &Path,
        spec: &str,
        force: bool,
    ) -> Result<VaultImportResult, String> {
        let (name, req_ver) = match spec.split_once('@') {
            Some((n, v)) => (n.trim(), Some(v.trim())),
            None => (spec.trim(), None),
        };
        let manifests = Self::list_vault(vault_dir);
        let matching: Vec<&VaultManifest> = manifests.iter().filter(|m| m.name == name).collect();
        if matching.is_empty() {
            return Err(format!("Módulo '{}' no existe en la bóveda '{}'.", name, vault_dir.display()));
        }

        let selected = if let Some(v) = req_ver {
            matching
                .into_iter()
                .find(|m| m.version == v)
                .ok_or_else(|| format!("Versión '{}@{}' no encontrada en la bóveda.", name, v))?
        } else {
            matching
                .into_iter()
                .filter(|m| m.status != "yanked")
                .max_by(|a, b| cmp_semver(&a.version, &b.version))
                .ok_or_else(|| format!("Todas las versiones de '{}' están marcadas como yanked.", name))?
        };

        if selected.status == "yanked" {
            let reason = selected
                .yank_reason
                .as_deref()
                .unwrap_or("versión retirada por bug/seguridad");
            return Err(format!(
                "Importación bloqueada: '{}@{}' está YANKED ({}).",
                selected.name, selected.version, reason
            ));
        }

        let src_files_dir = vault_dir
            .join(&selected.name)
            .join(&selected.version)
            .join("files");

        // Verificar integridad SHA-256 y colisiones antes de copiar
        let mut copy_plan: Vec<(PathBuf, PathBuf, String, Vec<u8>)> = Vec::new();
        for f in &selected.files {
            let src_file = src_files_dir.join(&f.rel_path);
            let bytes = fs::read(&src_file)
                .map_err(|e| format!("Archivo corrupto o ausente en bóveda '{}': {}", src_file.display(), e))?;
            let actual_sha = sha256_hex(&bytes);
            if actual_sha != f.sha256 {
                return Err(format!(
                    "Integridad comprometida en bóveda: SHA-256 de '{}' no coincide con manifest.",
                    f.rel_path
                ));
            }
            let flat_rel = strip_leading_src(&f.rel_path);
            let dst_file = dest_dir.join(flat_rel);
            if dst_file.exists() && !force {
                return Err(format!(
                    "Destino '{}' ya existe (use --force para sobrescribir).",
                    dst_file.display()
                ));
            }
            copy_plan.push((src_file, dst_file, actual_sha, bytes));
        }

        let mut installed_records = Vec::new();
        let mut installed_paths = Vec::new();
        for (_, dst_file, sha, bytes) in copy_plan {
            if let Some(parent) = dst_file.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Error creando '{}': {}", parent.display(), e))?;
            }
            fs::write(&dst_file, &bytes)
                .map_err(|e| format!("Error escribiendo '{}': {}", dst_file.display(), e))?;
            let rel_inst = dst_file
                .strip_prefix(project_root)
                .unwrap_or(&dst_file)
                .to_string_lossy()
                .replace('\\', "/");
            installed_paths.push(rel_inst.clone());
            installed_records.push(InstalledVaultFile {
                installed_path: rel_inst,
                original_sha256: sha,
            });
        }

        let lock_path = project_root.join(DEFAULT_MODULES_LOCK_FILE);
        let mut lock = fs::read_to_string(&lock_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<ProjectModulesLock>(&raw).ok())
            .unwrap_or_else(|| ProjectModulesLock {
                schema_version: "1".to_string(),
                modules: Vec::new(),
            });
        lock.schema_version = "1".to_string();
        lock.modules.retain(|m| m.name != selected.name);
        lock.modules.push(InstalledVaultModule {
            name: selected.name.clone(),
            version: selected.version.clone(),
            status: selected.status.clone(),
            bundle_sha256: selected.bundle_sha256.clone(),
            external_deps: selected.external_deps.clone(),
            files: installed_records,
        });
        let lock_json = serde_json::to_string_pretty(&lock)
            .map_err(|e| format!("Error serializando lock: {e}"))?;
        fs::write(&lock_path, lock_json)
            .map_err(|e| format!("Error escribiendo '{}': {}", lock_path.display(), e))?;

        Ok(VaultImportResult {
            name: selected.name.clone(),
            version: selected.version.clone(),
            status: selected.status.clone(),
            installed_files: installed_paths,
            external_deps: selected.external_deps.clone(),
            public_types: selected.public_types.clone(),
            public_fns: selected.public_fns.clone(),
            lock_file: lock_path.display().to_string(),
        })
    }

    /// Audita `.asmlint_modules.lock` en un proyecto contra la bóveda local (detecta yanked, outdated y deriva local).
    pub fn audit_project_lock(
        project_root: &Path,
        vault_override: Option<&Path>,
    ) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();
        let lock_path = project_root.join(DEFAULT_MODULES_LOCK_FILE);
        let Ok(raw) = fs::read_to_string(&lock_path) else {
            return diags;
        };
        let Ok(lock) = serde_json::from_str::<ProjectModulesLock>(&raw) else {
            return diags;
        };

        let vault_dir = Self::resolve_vault_dir(vault_override);
        let vault_manifests = Self::list_vault(&vault_dir);
        let mut latest_safe: BTreeMap<&str, &VaultManifest> = BTreeMap::new();
        for mf in &vault_manifests {
            if mf.status != "yanked" {
                let replace = latest_safe
                    .get(mf.name.as_str())
                    .is_none_or(|cur| cmp_semver(&mf.version, &cur.version).is_gt());
                if replace {
                    latest_safe.insert(mf.name.as_str(), mf);
                }
            }
        }

        for inst in &lock.modules {
            // 1. Verificar si esta versión fue marcada como yanked en la bóveda
            if let Some(mf) = vault_manifests
                .iter()
                .find(|m| m.name == inst.name && m.version == inst.version)
            {
                if mf.status == "yanked" {
                    let reason = mf
                        .yank_reason
                        .as_deref()
                        .unwrap_or("defecto crítico reportado en bóveda");
                    let fix_hint = match latest_safe.get(inst.name.as_str()) {
                        Some(newer) => format!(
                            "Actualice a `{}@{}` con `asmlint vault import {}@{} --to <dir> --force`.",
                            newer.name, newer.version, newer.name, newer.version
                        ),
                        None => "Revise o parchee el módulo localmente; aún no existe versión segura en la bóveda.".to_string(),
                    };
                    diags.push(
                        UnifiedDiagnostic::new(
                            "vault",
                            "VAULT_MODULE_YANKED",
                            &lock_path,
                            1,
                            1,
                            format!(
                                "Módulo importado `{}@{}` fue marcado YANKED en la bóveda: {}",
                                inst.name, inst.version, reason
                            ),
                            DiagnosticSeverity::Security,
                        )
                        .with_suggestion(fix_hint),
                    );
                } else if let Some(newer) = latest_safe.get(inst.name.as_str())
                    && cmp_semver(&newer.version, &inst.version).is_gt()
                {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "vault",
                            "VAULT_MODULE_OUTDATED",
                            &lock_path,
                            1,
                            1,
                            format!(
                                "Módulo importado `{}@{}` tiene una versión más reciente disponible en bóveda (`{}`).",
                                inst.name, inst.version, newer.version
                            ),
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion(format!(
                            "Evalúe actualizar con `asmlint vault import {}@{} --to <dir> --force`.",
                            newer.name, newer.version
                        )),
                    );
                }
            }

            // 2. Verificar deriva local (SHA-256)
            for f in &inst.files {
                let abs = project_root.join(&f.installed_path);
                if let Ok(bytes) = fs::read(&abs) {
                    let actual = sha256_hex(&bytes);
                    if actual != f.original_sha256 {
                        diags.push(UnifiedDiagnostic::new(
                            "vault",
                            "VAULT_MODULE_MODIFIED",
                            &abs,
                            1,
                            1,
                            format!(
                                "Archivo `{}` importado de `{}@{}` fue modificado localmente (variante local respecto al SHA-256 original).",
                                f.installed_path, inst.name, inst.version
                            ),
                            DiagnosticSeverity::Note,
                        ));
                    }
                }
            }
        }

        diags
    }

    pub fn format_list_lin(manifests: &[VaultManifest]) -> String {
        if manifests.is_empty() {
            return "VAULT:EMPTY|COUNT:0".to_string();
        }
        let mut out = format!("VAULT:COUNT:{}[\n", manifests.len());
        for m in manifests {
            let reason = m
                .yank_reason
                .as_deref()
                .map(|r| format!("|YANK:{r}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  {}@{}|{}|{}|FILES:{}|TESTS:{}|EXT:[{}]|PUB:[{}]{}\n",
                m.name,
                m.version,
                m.status.to_uppercase(),
                m.lang,
                m.files.len(),
                if m.has_tests { "Y" } else { "N" },
                m.external_deps.join(","),
                m.public_fns.join(","),
                reason
            ));
        }
        out.push(']');
        out
    }
}

fn validate_module_ident(s: &str, label: &str) -> Result<(), String> {
    if s.is_empty()
        || s.contains("..")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "Valor inválido para {} '{}': use solo letras, dígitos, '.', '-' o '_'.",
            label, s
        ));
    }
    Ok(())
}

fn strip_leading_src(rel: &str) -> &str {
    rel.strip_prefix("src/").unwrap_or(rel)
}

fn audit_closure_gate(closure: &[(String, PathBuf, bool)]) -> Vec<String> {
    let mut blockers = Vec::new();
    for (rel, abs, _) in closure {
        let Ok(raw) = fs::read(abs) else {
            blockers.push(format!("{rel}: no se pudo leer archivo"));
            continue;
        };
        let lang = PolyglotDispatcher::detect_language(abs, &raw);
        let diags = PolyglotDispatcher::lint_bytes(abs, &raw, lang);
        for d in diags {
            if matches!(d.severity, DiagnosticSeverity::Error | DiagnosticSeverity::Security)
                || d.code.starts_with("COMPLEXITY_")
            {
                blockers.push(format!("{}:{} [{}] {}", rel, d.line, d.code, d.message));
            }
        }
    }
    blockers
}

fn cmp_semver(a: &str, b: &str) -> std::cmp::Ordering {
    let pa: Vec<u64> = a.split('.').map(|s| s.parse::<u64>().unwrap_or(0)).collect();
    let pb: Vec<u64> = b.split('.').map(|s| s.parse::<u64>().unwrap_or(0)).collect();
    pa.cmp(&pb).then_with(|| a.cmp(b))
}

/// Implementación SHA-256 pura en Rust (FIPS 180-4) sin dependencias externas.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        let delta = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(delta[i]);
        }
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{:08x}", word));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

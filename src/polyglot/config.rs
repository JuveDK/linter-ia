use serde::Deserialize;
use std::path::Path;

/// Regla de frontera arquitectónica en `.asmlint.toml`: prohíbe que módulos en `from` importen `to`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ForbidImportRule {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Configuración opcional por repositorio leída desde `.asmlint.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AsmlintConfig {
    /// Activa la regla opt-in `RUST_NO_LIBM_IN_PROD` fuera de `#[cfg(test)]`.
    pub no_libm: bool,
    /// Pasa `--offline` a `cargo clippy` en `cross_verify` para evitar bloqueos de red.
    pub offline: bool,
    /// Valida `--no-default-features` en `cross_verify` si `Cargo.toml` define `[features]`.
    pub check_no_default_features: bool,
    /// Combinaciones adicionales de `--features` a validar en `cross_verify`.
    pub features_matrix: Vec<String>,
    /// Umbral opcional de complejidad ciclomática por proyecto.
    pub max_cyclomatic: Option<usize>,
    /// Rutas/globs declarados como hot-path explícito.
    pub hot_path_files: Vec<String>,
    /// Rutas/globs declarados como cold-path (suprime advertencias `RUST_HOT_PATH_*`).
    pub cold_path_files: Vec<String>,
    /// Rutas/globs a excluir del escaneo de directorios (ej. `["OBSOLETOS/**", "_backup*/**"]`).
    pub exclude_paths: Vec<String>,
    /// Rutas/globs marcados como fronteras estables (bloquean ediciones en `--changed`/`--changed-hunks`/`--gate`).
    pub frozen_files: Vec<String>,
    /// Reglas de dirección de dependencias entre capas (ej. `from = "src/core/**"`, `to = "src/ui/**"`).
    pub forbid_imports: Vec<ForbidImportRule>,
}

impl Default for AsmlintConfig {
    fn default() -> Self {
        Self {
            no_libm: false,
            offline: false,
            check_no_default_features: true,
            features_matrix: Vec::new(),
            max_cyclomatic: None,
            hot_path_files: Vec::new(),
            cold_path_files: Vec::new(),
            exclude_paths: Vec::new(),
            frozen_files: Vec::new(),
            forbid_imports: Vec::new(),
        }
    }
}

impl AsmlintConfig {
    /// Verifica si una ruta coincide con un patrón glob relativo a `root`.
    pub fn matches_glob_path(raw_pat: &str, path: &Path, root: &Path) -> bool {
        let rel = path.strip_prefix(root).unwrap_or(path);
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        let full_norm = path.to_string_lossy().replace('\\', "/");
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        let p = raw_pat.replace('\\', "/");
        let p_trim = p.trim_end_matches('/');
        let dir_prefix = p_trim.strip_suffix("/**").unwrap_or(p_trim);
        glob_match(p_trim, &rel_norm)
            || glob_match(dir_prefix, &rel_norm)
            || rel_norm.starts_with(&format!("{dir_prefix}/"))
            || glob_match(&format!("*/{p_trim}"), &full_norm)
            || (!dir_prefix.contains('/') && glob_match(dir_prefix, name))
    }

    /// Verifica si `path` (relativo a `root`) está protegido en `frozen_files`.
    pub fn is_frozen_file(&self, path: &Path, root: &Path) -> bool {
        !self.frozen_files.is_empty()
            && self
                .frozen_files
                .iter()
                .any(|pat| Self::matches_glob_path(pat, path, root))
    }

    /// SUG-040: Verifica si `path` (relativo a `root`) coincide con algún patrón en `exclude_paths`.
    pub fn is_excluded(&self, path: &Path, root: &Path) -> bool {
        !self.exclude_paths.is_empty()
            && self
                .exclude_paths
                .iter()
                .any(|raw_pat| Self::matches_glob_path(raw_pat, path, root))
    }
    /// Verifica si `path` coincide con algún patrón en `cold_path_files` (soporte glob `*`).
    pub fn is_cold_path(&self, path: &Path) -> bool {
        if self.cold_path_files.is_empty() {
            return false;
        }
        let norm = path.to_string_lossy().replace('\\', "/");
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        self.cold_path_files.iter().any(|pat| {
            let p = pat.replace('\\', "/");
            glob_match(&p, &norm)
                || glob_match(&format!("*/{p}"), &norm)
                || (!p.contains('/') && glob_match(&p, file_name))
        })
    }

    /// Busca `.asmlint.toml` desde `start_path` hacia arriba (hasta 8 niveles).
    /// Si no existe o es inválido, devuelve `AsmlintConfig::default()`.
    pub fn load_from_ancestors(start_path: &Path) -> Self {
        let start_dir = if start_path.is_file() {
            start_path.parent().unwrap_or(start_path)
        } else {
            start_path
        };

        let mut cur = Some(start_dir);
        for _ in 0..8 {
            let Some(dir) = cur else { break };
            let candidate = dir.join(".asmlint.toml");
            if candidate.is_file() {
                if let Ok(raw) = std::fs::read_to_string(&candidate)
                    && let Ok(cfg) = toml::from_str::<Self>(&raw)
                {
                    return cfg;
                }
                break;
            }
            cur = dir.parent();
        }
        Self::default()
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_and_toml_parse() {
        let def = AsmlintConfig::default();
        assert!(!def.no_libm);
        assert!(!def.offline);
        assert!(def.check_no_default_features);
        assert!(def.features_matrix.is_empty());
        assert!(def.cold_path_files.is_empty());

        let parsed: AsmlintConfig = toml::from_str(
            r#"
            no_libm = true
            offline = true
            check_no_default_features = false
            features_matrix = ["cpu-only", "gpu-vulkan"]
            max_cyclomatic = 15
            cold_path_files = ["src/main.rs", "src/*_loader.rs"]
            exclude_paths = ["OBSOLETOS/**", "_backup*/**"]
            "#,
        )
        .expect("toml válido");
        assert!(parsed.no_libm);
        assert!(parsed.offline);
        assert!(!parsed.check_no_default_features);
        assert_eq!(parsed.features_matrix, vec!["cpu-only", "gpu-vulkan"]);
        assert_eq!(parsed.max_cyclomatic, Some(15));
        assert!(parsed.is_cold_path(Path::new("/repo/src/main.rs")));
        assert!(parsed.is_cold_path(Path::new(r"D:\repo\src\model_loader.rs")));
        assert!(!parsed.is_cold_path(Path::new("/repo/src/hot_kernel.rs")));
        assert!(parsed.is_excluded(Path::new("/repo/OBSOLETOS"), Path::new("/repo")));
        assert!(parsed.is_excluded(Path::new("/repo/OBSOLETOS/usb/cpu_asm.rs"), Path::new("/repo")));
        assert!(parsed.is_excluded(Path::new("/repo/_backup_old/a.rs"), Path::new("/repo")));
        assert!(!parsed.is_excluded(Path::new("/repo/src/cpu_asm.rs"), Path::new("/repo")));
    }
}

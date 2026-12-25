use serde::Deserialize;
use std::path::Path;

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
        }
    }
}

impl AsmlintConfig {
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
    }
}

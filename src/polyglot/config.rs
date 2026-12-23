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
}

impl Default for AsmlintConfig {
    fn default() -> Self {
        Self {
            no_libm: false,
            offline: false,
            check_no_default_features: true,
            features_matrix: Vec::new(),
            max_cyclomatic: None,
        }
    }
}

impl AsmlintConfig {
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

        let parsed: AsmlintConfig = toml::from_str(
            r#"
            no_libm = true
            offline = true
            check_no_default_features = false
            features_matrix = ["cpu-only", "gpu-vulkan"]
            max_cyclomatic = 15
            "#,
        )
        .expect("toml válido");
        assert!(parsed.no_libm);
        assert!(parsed.offline);
        assert!(!parsed.check_no_default_features);
        assert_eq!(parsed.features_matrix, vec!["cpu-only", "gpu-vulkan"]);
        assert_eq!(parsed.max_cyclomatic, Some(15));
    }
}

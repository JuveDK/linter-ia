use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

pub struct BreachLogger {
    file_path: String,
}

impl BreachLogger {
    pub fn new(root_dir: &str) -> Self {
        let path = Path::new(root_dir).join(".asmlint_breaches.md");
        Self {
            file_path: path.to_string_lossy().to_string(),
        }
    }

    pub fn init_header_if_needed(&self) {
        if !Path::new(&self.file_path).exists()
            && let Ok(mut f) = OpenOptions::new().create(true).write(true).truncate(true).open(&self.file_path) {
                let _ = writeln!(
                    f,
                    "# Registro Forense de Brechas Adversariales // asmlint\n\n\
                     Archivo generado automáticamente al lado del núcleo.\n\
                     Contiene los vectores que lograron evadir reglas o generar inconsistencias.\n\n\
                     ---\n"
                );
            }
    }

    pub fn record_breach(
        &self,
        round: usize,
        rule_target: &str,
        payload_asm: &str,
    ) {
        self.init_header_if_needed();

        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.file_path) {
            let _ = writeln!(f, "### [BREACH #{:02}] Regla Objetivo: {}", round, rule_target);
            let _ = writeln!(f, "```nasm\n{}\n```\n", payload_asm.trim());
        }
    }
}

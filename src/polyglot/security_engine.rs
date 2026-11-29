//! Escáner genérico de seguridad anti-fuga de secretos y placeholders en activos públicos y código fuente.

use std::path::Path;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic};

pub struct SecurityLinter;

impl SecurityLinter {
    /// Audita secretos expuestos, tokens hardcodeados, credenciales en URLs y placeholders sin resolver.
    pub fn lint_content(path: &Path, content: &str, is_public_asset: bool) -> Vec<UnifiedDiagnostic> {
        let mut diagnostics = Vec::new();
        let bytes = content.as_bytes();

        // Detección rápida de bytes NUL binarios (no auditar si accidentalmente entra buffer no textual)
        if bytes.iter().take(512).any(|&b| b == 0) {
            return diagnostics;
        }

        for (idx, line) in content.lines().enumerate() {
            let line_num = (idx + 1) as u32;
            Self::scan_line_secrets(path, line, line_num, &mut diagnostics);

            if is_public_asset {
                Self::scan_public_placeholders(path, line, line_num, &mut diagnostics);
            }
        }

        diagnostics
    }

    fn scan_line_secrets(
        path: &Path,
        line: &str,
        line_num: u32,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }

        // 1. Claves privadas PEM embebidas
        if Self::has_pem_private_key_header(trimmed) {
            diags.push(
                UnifiedDiagnostic::new(
                    "sec",
                    "SEC_PRIVATE_KEY_EXPOSED",
                    path,
                    line_num,
                    1,
                    "Clave privada PEM embebida directamente en archivo fuente o activo.",
                    DiagnosticSeverity::Security,
                )
                .with_suggestion("Elimine la clave privada del repositorio, rótela inmediatamente e inyéctela vía variables de entorno o secreto cifrado."),
            );
        }

        // 2. Prefijos conocidos de tokens/API keys de proveedores
        let prefixed_sigs: &[(&str, usize, &str)] = &[
            ("AKIA", 20, "AWS Access Key ID"),
            ("ASIA", 20, "AWS Temporary Access Key"),
            ("ghp_", 24, "GitHub Personal Access Token"),
            ("gho_", 24, "GitHub OAuth Token"),
            ("github_pat_", 30, "GitHub Fine-Grained PAT"),
            ("sk_live_", 20, "Stripe Live Secret Key"),
            ("rk_live_", 20, "Stripe Restricted Live Key"),
            ("AIza", 35, "Google/Gemini/Firebase API Key"),
            ("sk-proj-", 24, "OpenAI Project API Key"),
            ("sk-ant-", 24, "Anthropic API Key"),
            ("xoxb-", 24, "Slack Bot Token"),
            ("xoxp-", 24, "Slack User Token"),
            ("SG.", 32, "SendGrid API Key"),
            ("hf_", 28, "HuggingFace Access Token"),
        ];

        for &(prefix, min_len, label) in prefixed_sigs {
            if let Some(col) = Self::find_prefixed_token(line, prefix, min_len) {
                diags.push(
                    UnifiedDiagnostic::new(
                        "sec",
                        "SEC_PUBLIC_SECRET_OR_PLACEHOLDER",
                        path,
                        line_num,
                        col,
                        format!("Posible credencial expuesta ({label}) detectada con prefijo '{prefix}'."),
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Mueva el secreto a un almacén seguro/variables de entorno del servidor y rote la credencial."),
                );
            }
        }

        // 3. Token formato Bot (<8-11 dígitos>:<30+ chars alfanuméricos/_->)
        if let Some(col) = Self::find_bot_token_literal(line) {
            diags.push(
                UnifiedDiagnostic::new(
                    "sec",
                    "SEC_PUBLIC_SECRET_OR_PLACEHOLDER",
                    path,
                    line_num,
                    col,
                    "Literal con formato de token de Bot (<id>:<secret>) embebido en código o configuración.",
                    DiagnosticSeverity::Security,
                )
                .with_suggestion("Reemplace el literal por una lectura desde entorno/binding privado y revoque el token si fue expuesto."),
            );
        }

        // 4. JWT hardcodeado (eyJ... . eyJ... . ...)
        if let Some(col) = Self::find_jwt_literal(line) {
            diags.push(
                UnifiedDiagnostic::new(
                    "sec",
                    "SEC_PUBLIC_SECRET_OR_PLACEHOLDER",
                    path,
                    line_num,
                    col,
                    "Token JWT hardcodeado detectado en literal.",
                    DiagnosticSeverity::Security,
                )
                .with_suggestion("Evite incrustar JWTs estáticos; obténgalos dinámicamente tras autenticación."),
            );
        }

        // 5. Credenciales en URI (scheme://user:password@host)
        if let Some(col) = Self::find_uri_embedded_credentials(line) {
            diags.push(
                UnifiedDiagnostic::new(
                    "sec",
                    "SEC_PUBLIC_SECRET_OR_PLACEHOLDER",
                    path,
                    line_num,
                    col,
                    "Credenciales embebidas directamente en URI (usuario:contraseña@host).",
                    DiagnosticSeverity::Security,
                )
                .with_suggestion("Extraiga usuario y contraseña a secretos de entorno en tiempo de ejecución."),
            );
        }

        // 6. Asignación literal a identificadores sensibles (*API_KEY*, *SECRET*, *TOKEN*, *PASSWORD*)
        if let Some((key_name, col)) = Self::find_sensitive_assignment(line) {
            diags.push(
                UnifiedDiagnostic::new(
                    "sec",
                    "SEC_PUBLIC_SECRET_OR_PLACEHOLDER",
                    path,
                    line_num,
                    col,
                    format!("Valor secreto literal asignado a identificador sensible '{key_name}'."),
                    DiagnosticSeverity::Security,
                )
                .with_suggestion("Lea la credencial desde variables de entorno, gestor de secretos o bindings del servidor."),
            );
        }
    }

    fn scan_public_placeholders(
        path: &Path,
        line: &str,
        line_num: u32,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let lower = line.to_ascii_lowercase();

        // 1. Placeholders tipo __PLACEHOLDER_NAME__ sin reemplazar
        if let Some((tok, col)) = Self::find_dunder_placeholder(line) {
            diags.push(
                UnifiedDiagnostic::new(
                    "sec",
                    "SEC_PUBLIC_SECRET_OR_PLACEHOLDER",
                    path,
                    line_num,
                    col,
                    format!("Placeholder sin reemplazar '{tok}' expuesto en archivo público/desplegable."),
                    DiagnosticSeverity::Error,
                )
                .with_suggestion("Sustituya la variable de plantilla en el paso de build o elimine el marcador antes de publicar."),
            );
        }

        // 2. Placeholders evidentes de borrador en assets públicos
        for marker in ["CHANGEME", "REPLACE_ME", "YOUR_API_KEY", "YOUR_TOKEN", "TU_TELEFONO", "TU_DOMINIO"] {
            if let Some(pos) = line.find(marker) {
                diags.push(
                    UnifiedDiagnostic::new(
                        "sec",
                        "SEC_PUBLIC_SECRET_OR_PLACEHOLDER",
                        path,
                        line_num,
                        (pos + 1) as u32,
                        format!("Marcador provisional '{marker}' sin sustituir en activo público."),
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Complete el valor real de producción antes del despliegue."),
                );
            }
        }

        // 3. TODO / FIXME visibles en HTML/JSON/config pública (ignorar comentarios JS/CSS normales salvo HTML visible)
        let ext_is_html = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "html" | "htm"));
        if ext_is_html && !line.trim_start().starts_with("//") && !line.trim_start().starts_with("<!--") {
            for marker in ["TODO", "FIXME"] {
                if let Some(col) = Self::find_word_token(line, marker) {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "sec",
                            "SEC_PUBLIC_SECRET_OR_PLACEHOLDER",
                            path,
                            line_num,
                            col,
                            format!("Marcador pendiente '{marker}' expuesto en contenido HTML visible."),
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Resuelva o retire el marcador antes de publicar la página."),
                    );
                }
            }
        }

        // 4. Números de teléfono ficticios en enlaces wa.me / tel:
        for scheme in ["wa.me/", "tel:"] {
            if let Some(pos) = lower.find(scheme) {
                let after = &lower[pos + scheme.len()..];
                let digits: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '+' || *c == '-' || *c == ' ')
                    .filter(|c| c.is_ascii_digit())
                    .collect();
                if Self::is_dummy_phone_digits(&digits) {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "sec",
                            "SEC_PUBLIC_SECRET_OR_PLACEHOLDER",
                            path,
                            line_num,
                            (pos + 1) as u32,
                            format!("Número telefónico de ejemplo/placeholder ('{digits}') en enlace '{scheme}'."),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Configure el número de contacto real en formato E.164 antes de desplegar."),
                    );
                }
            }
        }

        // 5. Endpoint example.com o localhost hardcodeado en atributos/fetch de activos desplegables
        if (lower.contains("fetch(") || lower.contains("action=") || lower.contains("src=") || lower.contains("href="))
            && (lower.contains("://example.com") || lower.contains("://localhost:") || lower.contains("://127.0.0.1:"))
        {
            let col = lower
                .find("://example.com")
                .or_else(|| lower.find("://localhost:"))
                .or_else(|| lower.find("://127.0.0.1:"))
                .unwrap_or(0) as u32
                + 1;
            diags.push(
                UnifiedDiagnostic::new(
                    "sec",
                    "SEC_PUBLIC_LOCAL_OR_EXAMPLE_URL",
                    path,
                    line_num,
                    col,
                    "URL local (localhost/127.0.0.1) o de ejemplo (example.com) detectada en activo frontend.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Use rutas relativas ('/api/...') o configuración inyectada según entorno."),
            );
        }
    }

    fn find_prefixed_token(line: &str, prefix: &str, min_len: usize) -> Option<u32> {
        let bytes = line.as_bytes();
        let mut search = 0usize;
        while let Some(rel) = line[search..].find(prefix) {
            let abs = search + rel;
            let prev_ok = abs == 0
                || !bytes[abs - 1].is_ascii_alphanumeric() && bytes[abs - 1] != b'_';
            if prev_ok {
                let mut end = abs + prefix.len();
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
                {
                    end += 1;
                }
                let tok = &line[abs..end];
                if tok.len() >= min_len && !Self::looks_like_placeholder_text(tok) {
                    return Some((abs + 1) as u32);
                }
            }
            search = abs + prefix.len();
        }
        None
    }

    fn find_bot_token_literal(line: &str) -> Option<u32> {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                let start = i + 1;
                let mut end = start;
                while end < len && bytes[end] != q {
                    end += 1;
                }
                if end > start {
                    let cand = &line[start..end];
                    if let Some((left, right)) = cand.split_once(':')
                        && (8..=11).contains(&left.len())
                        && left.bytes().all(|b| b.is_ascii_digit())
                        && right.len() >= 30
                        && right
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    {
                        return Some((start + 1) as u32);
                    }
                }
                i = end.saturating_add(1);
            } else {
                i += 1;
            }
        }
        None
    }

    fn find_jwt_literal(line: &str) -> Option<u32> {
        let mut search = 0usize;
        while let Some(rel) = line[search..].find("eyJ") {
            let abs = search + rel;
            let tail = &line[abs..];
            let token_end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
                .unwrap_or(tail.len());
            let tok = &tail[..token_end];
            let mut parts = tok.split('.');
            if let (Some(h), Some(p), Some(s), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && h.len() >= 10
                && p.len() >= 10
                && s.len() >= 10
            {
                return Some((abs + 1) as u32);
            }
            search = abs + 3;
        }
        None
    }

    fn find_uri_embedded_credentials(line: &str) -> Option<u32> {
        let trimmed = line.trim();
        if trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with('#')
            || trimmed.starts_with("<!--")
        {
            return None;
        }
        let mut search = 0usize;
        while let Some(rel) = line[search..].find("://") {
            let abs = search + rel;
            let rest = &line[abs + 3..];
            let auth_end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '/' | '`' | ')' | ',' | ';')
                })
                .unwrap_or(rest.len());
            let authority = &rest[..auth_end];
            if let Some((creds, host)) = authority.split_once('@')
                && let Some((user, pass)) = creds.split_once(':')
                && !user.is_empty()
                && !pass.is_empty()
                && !host.is_empty()
                && !pass.contains("${")
                && !pass.contains("{{")
                && !Self::looks_like_placeholder_text(pass)
            {
                return Some((abs + 4) as u32);
            }
            search = abs + 3;
        }
        None
    }

    fn has_pem_private_key_header(trimmed: &str) -> bool {
        let begin_tag = concat!("-----BEGIN ", "");
        let end_tag = concat!("PRIVATE KEY", "-----");
        let Some(pos) = trimmed.find(begin_tag) else {
            return false;
        };
        let rest = &trimmed[pos + begin_tag.len()..];
        let Some(end_pos) = rest.find(end_tag) else {
            return false;
        };
        let algo = &rest[..end_pos];
        algo.len() <= 24
            && algo
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-')
    }

    fn find_sensitive_assignment(line: &str) -> Option<(String, u32)> {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("<!--") {
            return None;
        }
        let eq_pos = line.find('=')?;
        if line[eq_pos..].starts_with("==") || line[..eq_pos].ends_with('!') || line[..eq_pos].ends_with('<') || line[..eq_pos].ends_with('>') {
            return None;
        }
        let lhs = line[..eq_pos].trim();
        let ident = lhs
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        if ident.is_empty() {
            return None;
        }

        let upper = ident.to_ascii_uppercase();
        let is_sensitive_name = [
            "API_KEY",
            "APIKEY",
            "SECRET_KEY",
            "CLIENT_SECRET",
            "BOT_TOKEN",
            "AUTH_TOKEN",
            "ACCESS_TOKEN",
            "PRIVATE_KEY",
            "WEBHOOK_SECRET",
            "BRIDGE_SECRET",
            "JWT_SECRET",
            "SIGNING_KEY",
            "DB_PASSWORD",
            "DATABASE_PASSWORD",
        ]
        .iter()
        .any(|pat| upper.contains(pat))
            || upper == "PASSWORD"
            || upper == "SECRET";

        if !is_sensitive_name {
            return None;
        }

        let rhs = line[eq_pos + 1..].trim();
        let quote = if rhs.starts_with('"') {
            '"'
        } else if rhs.starts_with('\'') {
            '\''
        } else {
            return None;
        };

        let inner = &rhs[1..];
        let close = inner.find(quote)?;
        let val = &inner[..close];

        if val.len() < 10
            || val.contains("${")
            || val.contains("{{")
            || Self::looks_like_placeholder_text(val)
            || val.chars().all(|c| c == '*' || c == 'x' || c == 'X')
        {
            return None;
        }

        Some((ident.to_string(), (eq_pos + 2) as u32))
    }

    fn find_dunder_placeholder(line: &str) -> Option<(String, u32)> {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i + 5 < bytes.len() {
            if bytes[i] == b'_' && bytes[i + 1] == b'_' {
                let start = i;
                let mut p = i + 2;
                let mut has_upper = false;
                while p + 1 < bytes.len() {
                    if bytes[p] == b'_' && bytes[p + 1] == b'_' {
                        p += 2;
                        let tok = &line[start..p];
                        if has_upper
                            && tok.len() >= 7
                            && !matches!(tok, "__INITIAL_STATE__" | "__NEXT_DATA__" | "__NUXT__" | "__SVELTEKIT__")
                        {
                            return Some((tok.to_string(), (start + 1) as u32));
                        }
                        break;
                    }
                    let b = bytes[p];
                    if b.is_ascii_uppercase() {
                        has_upper = true;
                    } else if !b.is_ascii_digit() && b != b'_' {
                        break;
                    }
                    p += 1;
                }
                i = p.max(start + 2);
            } else {
                i += 1;
            }
        }
        None
    }

    fn find_word_token(line: &str, word: &str) -> Option<u32> {
        let bytes = line.as_bytes();
        let mut search = 0usize;
        while let Some(rel) = line[search..].find(word) {
            let abs = search + rel;
            let prev_ok = abs == 0 || (!bytes[abs - 1].is_ascii_alphanumeric() && bytes[abs - 1] != b'_');
            let after = abs + word.len();
            let next_ok = after >= bytes.len() || (!bytes[after].is_ascii_alphanumeric() && bytes[after] != b'_');
            if prev_ok && next_ok {
                return Some((abs + 1) as u32);
            }
            search = after;
        }
        None
    }

    fn looks_like_placeholder_text(s: &str) -> bool {
        let u = s.to_ascii_uppercase();
        u.contains("EXAMPLE")
            || u.contains("DUMMY")
            || u.contains("SAMPLE")
            || u.contains("PLACEHOLDER")
            || u.contains("YOUR_")
            || u.contains("CHANGEME")
            || u.contains("REPLACE_ME")
            || u.contains("XXXX")
    }

    fn is_dummy_phone_digits(digits: &str) -> bool {
        if digits.len() < 7 {
            return false;
        }
        if digits.contains("1234567") || digits.contains("0000000") || digits.contains("9999999") {
            return true;
        }
        let first = digits.as_bytes()[0];
        digits.bytes().all(|b| b == first)
    }
}

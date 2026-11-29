//! Motor de auditoría de integridad de datos locales: JSON, JSONL/NDJSON, CSV/TSV y TOML.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic, offset_to_line_col};

pub struct DataLinter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataKind {
    Json,
    Jsonl,
    Csv,
    Tsv,
    Toml,
}

impl DataLinter {
    pub fn lint_bytes(path: &Path, raw: &[u8], kind: DataKind) -> Vec<UnifiedDiagnostic> {
        let mut diags = Vec::new();

        // 1. Validación estricta de UTF-8 y bytes NUL antes de cualquier parseo
        let content_owned;
        let content = match std::str::from_utf8(raw) {
            Ok(s) => s,
            Err(e) => {
                let valid_prefix = &raw[..e.valid_up_to()];
                let line = valid_prefix.iter().filter(|&&b| b == b'\n').count() as u32 + 1;
                diags.push(
                    UnifiedDiagnostic::new(
                        "data",
                        "DATA_INVALID_UTF8",
                        path,
                        line,
                        1,
                        format!(
                            "Codificación UTF-8 inválida en byte {} (línea {}).",
                            e.valid_up_to(),
                            line
                        ),
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Re-codifique el archivo en UTF-8 válido sin secuencias truncadas o Windows-1252 crudo."),
                );
                content_owned = String::from_utf8_lossy(raw).into_owned();
                content_owned.as_str()
            }
        };

        if content.contains('\u{FFFD}') {
            let line = content
                .lines()
                .position(|l| l.contains('\u{FFFD}'))
                .map(|i| i as u32 + 1)
                .unwrap_or(1);
            diags.push(
                UnifiedDiagnostic::new(
                    "data",
                    "DATA_UTF8_REPLACEMENT_CHAR",
                    path,
                    line,
                    1,
                    "Carácter de reemplazo UTF-8 (U+FFFD) detectado: posible corrupción de encoding previa.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Verifique el archivo fuente original y re-exporte en UTF-8 limpio."),
            );
        }

        let stripped = content.strip_prefix('\u{FEFF}').unwrap_or(content);

        match kind {
            DataKind::Json => Self::lint_json(path, stripped, &mut diags),
            DataKind::Jsonl => Self::lint_jsonl(path, stripped, &mut diags),
            DataKind::Csv => Self::lint_delimited(path, stripped, None, &mut diags),
            DataKind::Tsv => Self::lint_delimited(path, stripped, Some('\t'), &mut diags),
            DataKind::Toml => Self::lint_toml(path, stripped, &mut diags),
        }

        diags
    }

    pub fn lint_json(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        if content.trim().is_empty() {
            diags.push(UnifiedDiagnostic::new(
                "data",
                "DATA_INTEGRITY_JSON_CSV",
                path,
                1,
                1,
                "Archivo JSON vacío: se esperaba un objeto o arreglo JSON válido.",
                DiagnosticSeverity::Error,
            ));
            return;
        }

        if let Err(err) = serde_json::from_str::<serde_json::Value>(content) {
            diags.push(
                UnifiedDiagnostic::new(
                    "data",
                    "DATA_INTEGRITY_JSON_CSV",
                    path,
                    err.line().max(1) as u32,
                    err.column().max(1) as u32,
                    format!("Sintaxis JSON inválida: {err}"),
                    DiagnosticSeverity::Error,
                )
                .with_suggestion("Corrija comas finales, comillas simples o llaves desbalanceadas."),
            );
            return;
        }

        Self::detect_duplicate_json_keys(path, content, 1, diags);
    }

    fn lint_jsonl(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        let mut valid_count = 0usize;
        let mut obj_count = 0usize;
        let mut key_freq: BTreeMap<String, usize> = BTreeMap::new();
        let mut record_keys: Vec<(u32, HashSet<String>)> = Vec::new();
        let mut saw_non_object = false;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_num = (idx + 1) as u32;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }

            match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(val) => {
                    valid_count += 1;
                    Self::detect_duplicate_json_keys(path, trimmed, line_num, diags);
                    if let Some(obj) = val.as_object() {
                        obj_count += 1;
                        let mut keys = HashSet::new();
                        for k in obj.keys() {
                            *key_freq.entry(k.clone()).or_insert(0) += 1;
                            keys.insert(k.clone());
                        }
                        record_keys.push((line_num, keys));
                    } else {
                        saw_non_object = true;
                    }
                }
                Err(err) => {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "data",
                            "DATA_INTEGRITY_JSON_CSV",
                            path,
                            line_num,
                            err.column().max(1) as u32,
                            format!("Registro JSONL corrupto en línea {line_num}: {err}"),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Asegure que cada línea no vacía sea un documento JSON independiente y completo."),
                    );
                }
            }
        }

        if valid_count == 0 && content.lines().all(|l| l.trim().is_empty()) {
            return;
        }

        if obj_count > 0 && saw_non_object {
            diags.push(UnifiedDiagnostic::new(
                "data",
                "DATA_JSONL_MIXED_TYPES",
                path,
                1,
                1,
                "El archivo JSONL mezcla objetos JSON con valores escalares/arreglos en líneas distintas.",
                DiagnosticSeverity::Warning,
            ));
        }

        // Análisis de deriva de esquema: claves presentes en >=75% de registros (mín. 3) ausentes en un registro
        if obj_count >= 4 {
            let core_keys: Vec<String> = key_freq
                .iter()
                .filter(|(_, count)| *count * 4 >= obj_count * 3 && **count < obj_count)
                .map(|(k, _)| k.clone())
                .collect();

            if !core_keys.is_empty() {
                for (line_num, keys) in record_keys {
                    let missing: Vec<&str> = core_keys
                        .iter()
                        .filter(|k| !keys.contains(*k))
                        .map(|s| s.as_str())
                        .collect();
                    if !missing.is_empty() {
                        diags.push(
                            UnifiedDiagnostic::new(
                                "data",
                                "DATA_JSONL_SCHEMA_DRIFT",
                                path,
                                line_num,
                                1,
                                format!(
                                    "Deriva de esquema en JSONL línea {}: faltan campos habituales [{}].",
                                    line_num,
                                    missing.join(", ")
                                ),
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion("Verifique si la fila quedó truncada o con nombre de campo inconsistente."),
                        );
                    }
                }
            }
        }
    }

    fn lint_delimited(
        path: &Path,
        content: &str,
        forced_delim: Option<char>,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        if content.trim().is_empty() {
            diags.push(UnifiedDiagnostic::new(
                "data",
                "DATA_INTEGRITY_JSON_CSV",
                path,
                1,
                1,
                "Archivo CSV/TSV vacío.",
                DiagnosticSeverity::Warning,
            ));
            return;
        }

        let delim = forced_delim.unwrap_or_else(|| Self::detect_csv_delimiter(content));
        let parsed = Self::parse_rfc4180(content, delim);

        for err in parsed.syntax_errors {
            diags.push(
                UnifiedDiagnostic::new(
                    "data",
                    "DATA_INTEGRITY_JSON_CSV",
                    path,
                    err.line,
                    err.col,
                    err.message,
                    DiagnosticSeverity::Error,
                )
                .with_suggestion("Escape comillas internas duplicándolas (\"\") y cierre todos los campos entrecomillados."),
            );
        }

        if let Some((header_line, headers)) = parsed.records.first() {
            let expected_cols = headers.len();
            let mut seen_headers = HashSet::new();
            for (c_idx, h) in headers.iter().enumerate() {
                let h_trim = h.trim();
                if h_trim.is_empty() {
                    diags.push(UnifiedDiagnostic::new(
                        "data",
                        "DATA_CSV_INVALID_HEADER",
                        path,
                        *header_line,
                        1,
                        format!("Columna {} del encabezado CSV está vacía.", c_idx + 1),
                        DiagnosticSeverity::Warning,
                    ));
                } else if !seen_headers.insert(h_trim.to_string()) {
                    diags.push(UnifiedDiagnostic::new(
                        "data",
                        "DATA_CSV_INVALID_HEADER",
                        path,
                        *header_line,
                        1,
                        format!("Columna de encabezado duplicada '{h_trim}' en CSV."),
                        DiagnosticSeverity::Warning,
                    ));
                }
            }

            for (row_line, cols) in parsed.records.iter().skip(1) {
                if cols.len() != expected_cols {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "data",
                            "DATA_INTEGRITY_JSON_CSV",
                            path,
                            *row_line,
                            1,
                            format!(
                                "Fila CSV en línea {} tiene {} columna(s), pero el encabezado define {}.",
                                row_line,
                                cols.len(),
                                expected_cols
                            ),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Revise delimitadores sin comillas dentro de texto o columnas faltantes/sobrantes."),
                    );
                }
            }
        }
    }

    fn lint_toml(path: &Path, content: &str, diags: &mut Vec<UnifiedDiagnostic>) {
        if let Err(err) = toml::from_str::<toml::Value>(content) {
            let (line, col) = err
                .span()
                .map(|sp| offset_to_line_col(content, sp.start))
                .unwrap_or((1, 1));
            diags.push(
                UnifiedDiagnostic::new(
                    "data",
                    "DATA_TOML_SYNTAX_ERROR",
                    path,
                    line,
                    col,
                    format!("Sintaxis TOML inválida: {}", err.message()),
                    DiagnosticSeverity::Error,
                )
                .with_suggestion("Corrija la sintaxis de claves, comillas o secciones [tabla] en el archivo TOML."),
            );
        }
    }

    /// Detecta claves duplicadas en objetos JSON (algo que serde_json silencia sobrescribiendo).
    fn detect_duplicate_json_keys(
        path: &Path,
        src: &str,
        base_line: u32,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let bytes = src.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        let mut line = base_line;
        let mut line_start = 0usize;

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Container {
            Object { expect_key: bool, after_colon: bool },
            Array,
        }

        let mut stack: Vec<(Container, HashSet<String>)> = Vec::new();

        while i < len {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                if b == b'\n' {
                    line += 1;
                    line_start = i + 1;
                }
                i += 1;
                continue;
            }

            match b {
                b'{' => {
                    if let Some((Container::Object { after_colon, .. }, _)) = stack.last_mut() {
                        *after_colon = false;
                    }
                    stack.push((
                        Container::Object {
                            expect_key: true,
                            after_colon: false,
                        },
                        HashSet::new(),
                    ));
                    i += 1;
                }
                b'}' => {
                    stack.pop();
                    i += 1;
                }
                b'[' => {
                    if let Some((Container::Object { after_colon, .. }, _)) = stack.last_mut() {
                        *after_colon = false;
                    }
                    stack.push((Container::Array, HashSet::new()));
                    i += 1;
                }
                b']' => {
                    stack.pop();
                    i += 1;
                }
                b':' => {
                    if let Some((Container::Object { expect_key, after_colon }, _)) = stack.last_mut() {
                        *expect_key = false;
                        *after_colon = true;
                    }
                    i += 1;
                }
                b',' => {
                    if let Some((Container::Object { expect_key, after_colon }, _)) = stack.last_mut() {
                        *expect_key = true;
                        *after_colon = false;
                    }
                    i += 1;
                }
                b'"' => {
                    let key_line = line;
                    let key_col = (i - line_start + 1) as u32;
                    let (parsed_str, next_i, new_line, new_line_start) =
                        Self::scan_json_string(src, i, line, line_start);
                    if let Some((Container::Object { expect_key, after_colon }, keys)) = stack.last_mut()
                    {
                        if *expect_key && !*after_colon {
                            if !keys.insert(parsed_str.clone()) {
                                diags.push(
                                    UnifiedDiagnostic::new(
                                        "data",
                                        "DATA_JSON_DUPLICATE_KEY",
                                        path,
                                        key_line,
                                        key_col,
                                        format!(
                                            "Clave JSON duplicada '{parsed_str}' en el mismo objeto: el último valor sobrescribirá silenciosamente al anterior."
                                        ),
                                        DiagnosticSeverity::Warning,
                                    )
                                    .with_suggestion("Elimine o renombre la clave duplicada."),
                                );
                            }
                            *expect_key = false;
                        } else {
                            *after_colon = false;
                        }
                    }
                    i = next_i;
                    line = new_line;
                    line_start = new_line_start;
                }
                _ => {
                    if let Some((Container::Object { after_colon, .. }, _)) = stack.last_mut() {
                        *after_colon = false;
                    }
                    i += 1;
                }
            }
        }
    }

    fn scan_json_string(
        src: &str,
        start_quote: usize,
        mut line: u32,
        mut line_start: usize,
    ) -> (String, usize, u32, usize) {
        let bytes = src.as_bytes();
        let len = bytes.len();
        let mut i = start_quote + 1;
        let mut out = String::new();
        while i < len {
            let b = bytes[i];
            if b == b'\\' && i + 1 < len {
                out.push(bytes[i + 1] as char);
                i += 2;
            } else if b == b'"' {
                i += 1;
                break;
            } else {
                if b == b'\n' {
                    line += 1;
                    line_start = i + 1;
                }
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        (out, i, line, line_start)
    }

    fn detect_csv_delimiter(content: &str) -> char {
        let first_line = content.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        let commas = Self::count_unquoted_delim(first_line, ',');
        let semis = Self::count_unquoted_delim(first_line, ';');
        let tabs = Self::count_unquoted_delim(first_line, '\t');
        if tabs > commas && tabs >= semis {
            '\t'
        } else if semis > commas && commas == 0 {
            ';'
        } else {
            ','
        }
    }

    fn count_unquoted_delim(line: &str, delim: char) -> usize {
        let mut in_q = false;
        let mut count = 0usize;
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '"' {
                if in_q && i + 1 < chars.len() && chars[i + 1] == '"' {
                    i += 2;
                    continue;
                }
                in_q = !in_q;
            } else if !in_q && chars[i] == delim {
                count += 1;
            }
            i += 1;
        }
        count
    }

    fn parse_rfc4180(content: &str, delim: char) -> CsvParseResult {
        let mut records: Vec<(u32, Vec<String>)> = Vec::new();
        let mut syntax_errors: Vec<CsvSyntaxError> = Vec::new();
        let chars: Vec<char> = content.chars().collect();
        let len = chars.len();

        let mut i = 0usize;
        let mut line = 1u32;
        let mut col = 1u32;

        let mut row: Vec<String> = Vec::new();
        let mut field = String::new();
        let mut row_start_line = 1u32;
        let mut field_start = true;
        let mut in_quotes = false;
        let mut quote_open_line = 1u32;
        let mut quote_open_col = 1u32;
        let mut just_closed_quote = false;

        while i < len {
            let c = chars[i];
            if in_quotes {
                if c == '"' {
                    if i + 1 < len && chars[i + 1] == '"' {
                        field.push('"');
                        i += 2;
                        col += 2;
                    } else {
                        in_quotes = false;
                        just_closed_quote = true;
                        i += 1;
                        col += 1;
                    }
                } else {
                    field.push(c);
                    if c == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
            } else if c == '"' && field_start {
                in_quotes = true;
                field_start = false;
                quote_open_line = line;
                quote_open_col = col;
                i += 1;
                col += 1;
            } else if c == delim {
                row.push(std::mem::take(&mut field));
                field_start = true;
                just_closed_quote = false;
                i += 1;
                col += 1;
            } else if c == '\r' || c == '\n' {
                if c == '\r' && i + 1 < len && chars[i + 1] == '\n' {
                    i += 1;
                }
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    records.push((row_start_line, std::mem::take(&mut row)));
                } else {
                    row.clear();
                }
                line += 1;
                col = 1;
                row_start_line = line;
                field_start = true;
                just_closed_quote = false;
                i += 1;
            } else {
                if just_closed_quote && c != ' ' && c != '\t' {
                    syntax_errors.push(CsvSyntaxError {
                        line,
                        col,
                        message: format!(
                            "Comillas mal cerradas o carácter inesperado '{}' tras campo CSV entrecomillado.",
                            c
                        ),
                    });
                    just_closed_quote = false;
                } else if c == '"' && !field_start {
                    syntax_errors.push(CsvSyntaxError {
                        line,
                        col,
                        message: "Comilla doble sin escapar dentro de campo CSV no entrecomillado.".to_string(),
                    });
                }
                field_start = false;
                field.push(c);
                i += 1;
                col += 1;
            }
        }

        if in_quotes {
            syntax_errors.push(CsvSyntaxError {
                line: quote_open_line,
                col: quote_open_col,
                message: "Campo CSV entrecomillado sin cerrar antes del fin de archivo (EOF).".to_string(),
            });
        }

        if !field.is_empty() || !row.is_empty() {
            row.push(field);
            if !(row.len() == 1 && row[0].is_empty()) {
                records.push((row_start_line, row));
            }
        }

        CsvParseResult {
            records,
            syntax_errors,
        }
    }
}

struct CsvSyntaxError {
    line: u32,
    col: u32,
    message: String,
}

struct CsvParseResult {
    records: Vec<(u32, Vec<String>)>,
    syntax_errors: Vec<CsvSyntaxError>,
}

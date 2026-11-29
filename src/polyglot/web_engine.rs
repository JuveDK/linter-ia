//! Motores AST/léxico para HTML5 y CSS3:
//! Cubre Mobile-First + JSON-LD (SUG-006), XSS DOM / inline scripts (SUG-010),
//! enlaces Zero-404 / wa.me / noopener (SUG-011), presupuesto 60fps (SUG-012),
//! accesibilidad A11y (SUG-014) y parches seguros `--fix` (SUG-016).

use std::collections::HashSet;
use std::path::Path;
use oxc_span::SourceType;

use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic, offset_to_line_col};
use crate::polyglot::js_engine::{ApiCallSite, JsLinter};

pub const PERF_BUDGET_BYTES: usize = 100 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextEditPatch {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
    pub description: &'static str,
}

#[derive(Debug, Default)]
pub struct WebAnalysisOutput {
    pub diagnostics: Vec<UnifiedDiagnostic>,
    pub api_calls: Vec<ApiCallSite>,
    pub autofixes: Vec<TextEditPatch>,
}

#[derive(Debug, Clone)]
struct HtmlAttr {
    name: String,
    value: Option<String>,
    /// Byte span del valor dentro de comillas (si tiene valor entrecomillado)
    value_span: Option<(usize, usize)>,
}

#[derive(Debug, Clone)]
struct OpenTagMeta {
    tag_name: String,
    line: u32,
    col: u32,
    has_text_or_img_alt: bool,
    attrs: Vec<HtmlAttr>,
}

struct PendingAnchorCheck {
    target_id: String,
    line: u32,
    col: u32,
}

pub struct WebLinter;

impl WebLinter {
    pub fn lint_html(path: &Path, content: &str) -> WebAnalysisOutput {
        let mut out = WebAnalysisOutput::default();
        let bytes = content.as_bytes();
        let len = bytes.len();

        if len > PERF_BUDGET_BYTES {
            out.diagnostics.push(
                UnifiedDiagnostic::new(
                    "web",
                    "WEB_PERF_BUDGET_60FPS",
                    path,
                    1,
                    1,
                    format!(
                        "Tamaño de documento HTML ({:.1} KB) supera el presupuesto móvil de 100 KB.",
                        len as f64 / 1024.0
                    ),
                    DiagnosticSeverity::Performance,
                )
                .with_suggestion("Divida activos pesados, minifique CSS/JS inline o cargue scripts diferidos."),
            );
        }

        let mut i = 0usize;
        let mut tag_stack: Vec<OpenTagMeta> = Vec::new();
        let mut declared_ids: HashSet<String> = HashSet::new();
        let mut label_for_ids: HashSet<String> = HashSet::new();
        let mut pending_anchors: Vec<PendingAnchorCheck> = Vec::new();
        let mut pending_form_controls: Vec<(String, u32, u32, Option<String>, bool, bool)> = Vec::new();
        let mut heading_levels: Vec<(u8, u32, u32)> = Vec::new();
        let mut h1_count = 0usize;

        let mut has_html_tag = false;
        let mut html_has_lang = false;
        let mut html_loc = (1u32, 1u32);
        let mut head_open_span: Option<(usize, usize)> = None;
        let mut has_viewport = false;
        let mut has_charset = false;
        let mut in_head = false;
        let mut in_label_depth = 0usize;

        let mut combined_css_blocks: Vec<(String, usize, Option<usize>)> = Vec::new();
        let mut linked_css_hrefs: Vec<String> = Vec::new();

        let disk_dir = if path.exists() { path.parent() } else { None };

        while i < len {
            if bytes[i] != b'<' {
                let text_start = i;
                while i < len && bytes[i] != b'<' {
                    i += 1;
                }
                let text_chunk = &content[text_start..i];
                if !text_chunk.trim().is_empty() {
                    for item in tag_stack.iter_mut().rev() {
                        item.has_text_or_img_alt = true;
                        if matches!(item.tag_name.as_str(), "button" | "a" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6") {
                            break;
                        }
                    }
                }
                continue;
            }

            // Comentario HTML <!-- ... -->
            if content[i..].starts_with("<!--") {
                if let Some(end_rel) = content[i + 4..].find("-->") {
                    i = i + 4 + end_rel + 3;
                } else {
                    let (line, col) = offset_to_line_col(content, i);
                    out.diagnostics.push(UnifiedDiagnostic::new(
                        "web",
                        "WEB_HTML_UNCLOSED_OR_MISMATCHED_TAG",
                        path,
                        line,
                        col,
                        "Comentario HTML '<!--' sin cierre '-->'.",
                        DiagnosticSeverity::Error,
                    ));
                    break;
                }
                continue;
            }

            // <!DOCTYPE ...> u otra declaración <!
            if i + 1 < len && (bytes[i + 1] == b'!' || bytes[i + 1] == b'?') {
                if let Some(gt) = find_tag_end(bytes, i + 2) {
                    i = gt + 1;
                } else {
                    break;
                }
                continue;
            }

            // Etiqueta de cierre </tag>
            if i + 1 < len && bytes[i + 1] == b'/' {
                let close_pos = i;
                if let Some(gt) = find_tag_end(bytes, i + 2) {
                    let close_name = content[i + 2..gt]
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    i = gt + 1;

                    if close_name == "head" {
                        in_head = false;
                    } else if close_name == "label" {
                        in_label_depth = in_label_depth.saturating_sub(1);
                    }

                    if let Some(match_pos) = tag_stack.iter().rposition(|t| t.tag_name == close_name) {
                        while tag_stack.len() - 1 > match_pos {
                            let unclosed = tag_stack.pop().unwrap();
                            if !is_implicitly_closable(&unclosed.tag_name) {
                                out.diagnostics.push(UnifiedDiagnostic::new(
                                    "web",
                                    "WEB_HTML_UNCLOSED_OR_MISMATCHED_TAG",
                                    path,
                                    unclosed.line,
                                    unclosed.col,
                                    format!(
                                        "Etiqueta HTML '<{}>' abierta sin cierre antes de '</{}>'.",
                                        unclosed.tag_name, close_name
                                    ),
                                    DiagnosticSeverity::Warning,
                                ));
                            }
                        }
                        if let Some(closed) = tag_stack.pop()
                            && (closed.tag_name == "button" || closed.tag_name == "a")
                            && !closed.has_text_or_img_alt
                        {
                            let has_a11y_label = has_non_empty_attr(&closed.attrs, "aria-label")
                                || has_non_empty_attr(&closed.attrs, "aria-labelledby")
                                || has_non_empty_attr(&closed.attrs, "title");
                            if !has_a11y_label {
                                out.diagnostics.push(
                                    UnifiedDiagnostic::new(
                                        "web",
                                        "WEB_A11Y_ESSENTIALS",
                                        path,
                                        closed.line,
                                        closed.col,
                                        format!(
                                            "Elemento interactivo '<{}>' sin texto visible ni 'aria-label'/'title' (inaccesible para lectores de pantalla).",
                                            closed.tag_name
                                        ),
                                        DiagnosticSeverity::Warning,
                                    )
                                    .with_suggestion("Agregue `aria-label=\"Descripción\"` o texto accesible interno."),
                                );
                            }
                        }
                    } else if !is_void_html_tag(&close_name) && !close_name.is_empty() {
                        let (line, col) = offset_to_line_col(content, close_pos);
                        out.diagnostics.push(UnifiedDiagnostic::new(
                            "web",
                            "WEB_HTML_UNCLOSED_OR_MISMATCHED_TAG",
                            path,
                            line,
                            col,
                            format!("Etiqueta de cierre '</{close_name}>' huérfana sin etiqueta de apertura coincidente."),
                            DiagnosticSeverity::Warning,
                        ));
                    }
                    continue;
                } else {
                    break;
                }
            }

            // Etiqueta de apertura <tag ...>
            let open_start = i;
            let Some((tag_name, attrs, self_closing, gt)) = parse_open_tag(content, open_start) else {
                i += 1;
                continue;
            };
            let open_end = gt + 1;
            let (line, col) = offset_to_line_col(content, open_start);
            i = open_end;

            if tag_name.is_empty() {
                continue;
            }

            // Registrar id="..." (detectando duplicados)
            if let Some(id_val) = attr_value(&attrs, "id")
                && !id_val.trim().is_empty()
            {
                let trimmed_id = id_val.trim().to_string();
                if !declared_ids.insert(trimmed_id.clone()) {
                    out.diagnostics.push(
                        UnifiedDiagnostic::new(
                            "web",
                            "WEB_HTML_DUPLICATE_ID",
                            path,
                            line,
                            col,
                            format!("Atributo id='{trimmed_id}' duplicado en el documento HTML."),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Use identificadores únicos; los duplicados rompen ARIA, etiquetas y enlaces ancla."),
                    );
                }
            }
            if tag_name == "a"
                && let Some(name_val) = attr_value(&attrs, "name")
                && !name_val.trim().is_empty()
            {
                declared_ids.insert(name_val.trim().to_string());
            }

            // Anidamiento interactivo prohibido en HTML5: <a> dentro de <button> o viceversa
            if matches!(tag_name.as_str(), "a" | "button")
                && tag_stack.iter().any(|p| matches!(p.tag_name.as_str(), "a" | "button"))
            {
                out.diagnostics.push(UnifiedDiagnostic::new(
                    "web",
                    "WEB_HTML_NESTED_INTERACTIVE",
                    path,
                    line,
                    col,
                    format!("Elemento interactivo '<{tag_name}>' anidado dentro de otro '<a/button>': HTML inválido y foco impredecible."),
                    DiagnosticSeverity::Error,
                ));
            }

            // Reglas por etiqueta específica
            match tag_name.as_str() {
                "html" => {
                    has_html_tag = true;
                    html_loc = (line, col);
                    html_has_lang = has_non_empty_attr(&attrs, "lang");
                }
                "head" => {
                    in_head = true;
                    if head_open_span.is_none() {
                        head_open_span = Some((open_start, open_end));
                    }
                }
                "meta" => {
                    if attr_value(&attrs, "charset").is_some() {
                        has_charset = true;
                    }
                    if attr_value(&attrs, "name")
                        .is_some_and(|n| n.eq_ignore_ascii_case("viewport"))
                    {
                        has_viewport = true;
                        let vp_content = attr_value(&attrs, "content").unwrap_or("").to_ascii_lowercase();
                        if !vp_content.contains("width=device-width") || !vp_content.contains("initial-scale=1") {
                            out.diagnostics.push(
                                UnifiedDiagnostic::new(
                                    "web",
                                    "WEB_MOBILE_FIRST_AUDIT",
                                    path,
                                    line,
                                    col,
                                    "Meta viewport incompleto: debe incluir `width=device-width, initial-scale=1.0`.",
                                    DiagnosticSeverity::Warning,
                                )
                                .with_suggestion("Use `<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">`."),
                            );
                        }
                        if vp_content.contains("user-scalable=no") || vp_content.contains("user-scalable=0") {
                            out.diagnostics.push(UnifiedDiagnostic::new(
                                "web",
                                "WEB_A11Y_ESSENTIALS",
                                path,
                                line,
                                col,
                                "Meta viewport con `user-scalable=no` bloquea zoom táctil de accesibilidad.",
                                DiagnosticSeverity::Warning,
                            ));
                        }
                    }
                }
                "link" => {
                    let rel = attr_value(&attrs, "rel").unwrap_or("").to_ascii_lowercase();
                    if rel.contains("stylesheet")
                        && let Some(href) = attr_value(&attrs, "href")
                    {
                        linked_css_hrefs.push(href.to_string());
                        if let Some(dir) = disk_dir {
                            Self::check_local_asset_exists(path, dir, href, line, col, &mut out.diagnostics);
                        }
                    }
                }
                "img" => {
                    let alt_attr = attr_value(&attrs, "alt");
                    if alt_attr.is_none() {
                        out.diagnostics.push(
                            UnifiedDiagnostic::new(
                                "web",
                                "WEB_A11Y_ESSENTIALS",
                                path,
                                line,
                                col,
                                "Etiqueta <img> sin atributo `alt` obligatorio.",
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion("Agregue `alt=\"descripción\"` o `alt=\"\"` si es puramente decorativa."),
                        );
                    } else if alt_attr.is_some_and(|a| !a.trim().is_empty()) {
                        for parent in tag_stack.iter_mut().rev() {
                            if matches!(parent.tag_name.as_str(), "button" | "a") {
                                parent.has_text_or_img_alt = true;
                                break;
                            }
                        }
                    }
                    if let Some(src) = attr_value(&attrs, "src") {
                        let is_svg = src.to_ascii_lowercase().contains(".svg") || src.starts_with("data:image/svg");
                        if !is_svg && (attr_value(&attrs, "width").is_none() || attr_value(&attrs, "height").is_none()) {
                            out.diagnostics.push(
                                UnifiedDiagnostic::new(
                                    "web",
                                    "WEB_PERF_BUDGET_60FPS",
                                    path,
                                    line,
                                    col,
                                    "<img> sin atributos explícitos `width` y `height` provoca Cumulative Layout Shift (CLS).",
                                    DiagnosticSeverity::Performance,
                                )
                                .with_suggestion("Defina dimensiones intrínsecas `width` y `height`."),
                            );
                        }
                        if let Some(dir) = disk_dir {
                            Self::check_local_asset_exists(path, dir, src, line, col, &mut out.diagnostics);
                        }
                    }
                }
                "a" | "area" => {
                    Self::audit_anchor_tag(
                        path,
                        &attrs,
                        gt,
                        line,
                        col,
                        &mut pending_anchors,
                        &mut out.diagnostics,
                        &mut out.autofixes,
                    );
                }
                "label" => {
                    in_label_depth += 1;
                    if let Some(for_id) = attr_value(&attrs, "for") {
                        label_for_ids.insert(for_id.trim().to_string());
                    }
                }
                "input" | "select" | "textarea" => {
                    let input_type = attr_value(&attrs, "type").unwrap_or("text").to_ascii_lowercase();
                    if tag_name != "input"
                        || !matches!(input_type.as_str(), "hidden" | "submit" | "button" | "reset" | "image")
                    {
                        let has_aria = has_non_empty_attr(&attrs, "aria-label")
                            || has_non_empty_attr(&attrs, "aria-labelledby")
                            || has_non_empty_attr(&attrs, "title")
                            || has_non_empty_attr(&attrs, "placeholder");
                        let strict_aria = has_non_empty_attr(&attrs, "aria-label")
                            || has_non_empty_attr(&attrs, "aria-labelledby")
                            || has_non_empty_attr(&attrs, "title");
                        let _ = has_aria;
                        pending_form_controls.push((
                            tag_name.clone(),
                            line,
                            col,
                            attr_value(&attrs, "id").map(|s| s.trim().to_string()),
                            in_label_depth > 0,
                            strict_aria,
                        ));
                    }
                }
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    let lvl = tag_name.as_bytes()[1] - b'0';
                    if lvl == 1 {
                        h1_count += 1;
                    }
                    heading_levels.push((lvl, line, col));
                }
                "div" | "span" | "p" | "li" => {
                    if attr_value(&attrs, "onclick").is_some()
                        && attr_value(&attrs, "role").is_none()
                        && attr_value(&attrs, "tabindex").is_none()
                    {
                        out.diagnostics.push(
                            UnifiedDiagnostic::new(
                                "web",
                                "WEB_A11Y_ESSENTIALS",
                                path,
                                line,
                                col,
                                format!("Elemento no semántico '<{tag_name} onclick=...>' carece de `role=\"button\"` y `tabindex=\"0\"` para navegación por teclado."),
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion("Use `<button type=\"button\">` nativo o añada `role=\"button\" tabindex=\"0\"`."),
                        );
                    }
                }
                "table" | "iframe" => {
                    if let Some(w_val) = attr_value(&attrs, "width")
                        && let Some(px) = parse_px_like_number(w_val)
                        && px > 360.0
                    {
                        out.diagnostics.push(UnifiedDiagnostic::new(
                            "web",
                            "WEB_MOBILE_FIRST_AUDIT",
                            path,
                            line,
                            col,
                            format!("Atributo fijo width='{w_val}' (> 360px) en <{tag_name}> rompe viewport móvil."),
                            DiagnosticSeverity::Warning,
                        ));
                    }
                }
                _ => {}
            }

            // Verificar tamaño de tap target si es elemento interactivo con inline style
            if Self::is_tap_target_tag(&tag_name, &attrs)
                && let Some(inline_style) = attr_value(&attrs, "style")
            {
                Self::audit_css_declarations_inline(path, inline_style, line, col, &mut out.diagnostics);
            }

            // Verificar atributos on* (event handlers) + href/src/action javascript:
            Self::audit_tag_security_attrs(path, &tag_name, &attrs, content, &mut out);

            // Manejo especial de elementos raw text: <script> y <style>
            if tag_name == "script" && !self_closing {
                let has_src = attr_value(&attrs, "src");
                let has_defer = has_bool_attr(&attrs, "defer");
                let has_async = has_bool_attr(&attrs, "async");
                let script_type = attr_value(&attrs, "type").unwrap_or("").to_ascii_lowercase();
                let is_module = script_type == "module";

                if let Some(src_url) = has_src {
                    if in_head && !has_defer && !has_async && !is_module {
                        out.diagnostics.push(
                            UnifiedDiagnostic::new(
                                "web",
                                "WEB_PERF_BUDGET_60FPS",
                                path,
                                line,
                                col,
                                format!("Script externo bloqueante '<script src=\"{src_url}\">' en <head> sin `defer`, `async` ni `type=\"module\"`."),
                                DiagnosticSeverity::Performance,
                            )
                            .with_suggestion("Agregue atributo `defer` (o ejecute `asmlint --fix`) para evitar bloqueo del primer pintado."),
                        );
                        out.autofixes.push(TextEditPatch {
                            start: gt,
                            end: gt,
                            replacement: " defer".to_string(),
                            description: "Agregar atributo defer a script en <head>",
                        });
                    }
                    if let Some(dir) = disk_dir {
                        Self::check_local_asset_exists(path, dir, src_url, line, col, &mut out.diagnostics);
                    }
                }

                // Leer contenido hasta </script>
                if let Some((body_end, next_i)) = find_raw_end_tag(content, open_end, "script") {
                    let body = &content[open_end..body_end];
                    let (body_line, body_col) = offset_to_line_col(content, open_end);
                    if script_type == "application/ld+json" {
                        Self::audit_json_ld(path, body, body_line, &mut out.diagnostics);
                    } else if has_src.is_none()
                        && (script_type.is_empty()
                            || script_type == "text/javascript"
                            || script_type == "application/javascript"
                            || script_type == "module")
                    {
                        let st = if is_module { SourceType::mjs() } else { SourceType::unambiguous() };
                        let js_out = JsLinter::analyze_full(path, body, Some(st), body_line, body_col, false);
                        out.diagnostics.extend(js_out.diagnostics);
                        out.api_calls.extend(js_out.api_calls);
                    }
                    i = next_i;
                }
                continue;
            }

            if tag_name == "style" && !self_closing
                && let Some((body_end, next_i)) = find_raw_end_tag(content, open_end, "style")
            {
                let css_body = &content[open_end..body_end];
                combined_css_blocks.push((css_body.to_string(), open_end, Some(open_end)));
                i = next_i;
                continue;
            }

            if !self_closing && !is_void_html_tag(&tag_name) {
                tag_stack.push(OpenTagMeta {
                    tag_name,
                    line,
                    col,
                    has_text_or_img_alt: false,
                    attrs,
                });
            }
        }

        // Cierre de etiquetas que quedaron abiertas en el documento
        for unclosed in tag_stack {
            if !is_implicitly_closable(&unclosed.tag_name) {
                out.diagnostics.push(UnifiedDiagnostic::new(
                    "web",
                    "WEB_HTML_UNCLOSED_OR_MISMATCHED_TAG",
                    path,
                    unclosed.line,
                    unclosed.col,
                    format!("Etiqueta '<{}>' quedó abierta al finalizar el documento HTML.", unclosed.tag_name),
                    DiagnosticSeverity::Warning,
                ));
            }
        }

        // Checks a nivel de documento HTML completo
        if has_html_tag {
            if !html_has_lang {
                out.diagnostics.push(
                    UnifiedDiagnostic::new(
                        "web",
                        "WEB_A11Y_ESSENTIALS",
                        path,
                        html_loc.0,
                        html_loc.1,
                        "Etiqueta raíz <html> carece de atributo `lang` (ej. `lang=\"es\"`).",
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Agregue `lang=\"es\"` o el código BCP-47 correspondiente en `<html>`."),
                );
            }
            if !has_charset {
                out.diagnostics.push(UnifiedDiagnostic::new(
                    "web",
                    "WEB_HTML_MISSING_CHARSET",
                    path,
                    html_loc.0,
                    html_loc.1,
                    "Documento HTML completo omite `<meta charset=\"UTF-8\">`.",
                    DiagnosticSeverity::Warning,
                ));
            }
            if !has_viewport {
                out.diagnostics.push(
                    UnifiedDiagnostic::new(
                        "web",
                        "WEB_MOBILE_FIRST_AUDIT",
                        path,
                        html_loc.0,
                        html_loc.1,
                        "Documento HTML omite `<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">` obligatorio para Mobile-First.",
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Inserte `<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">` dentro de `<head>`."),
                );
                if let Some((_, head_end)) = head_open_span {
                    out.autofixes.push(TextEditPatch {
                        start: head_end,
                        end: head_end,
                        replacement: "\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">".to_string(),
                        description: "Insertar meta viewport responsive en <head>",
                    });
                }
            }
        }

        // Verificar enlaces ancla internos #id (Zero-404)
        for anc in pending_anchors {
            if !declared_ids.contains(&anc.target_id) {
                out.diagnostics.push(
                    UnifiedDiagnostic::new(
                        "web",
                        "WEB_ZERO_404_LINKS",
                        path,
                        anc.line,
                        anc.col,
                        format!("Enlace ancla roto `href=\"#{}\"`: no existe ningún elemento con `id=\"{}\"` en el documento.", anc.target_id, anc.target_id),
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Corrija el destino del ancla o añada el `id` correspondiente."),
                );
            }
        }

        // Verificar controles de formulario sin <label> asociado ni aria-label
        for (tag, line, col, id_opt, inside_label, has_strict_aria) in pending_form_controls {
            let has_label_for = id_opt.as_ref().is_some_and(|id| label_for_ids.contains(id));
            if !inside_label && !has_label_for && !has_strict_aria {
                out.diagnostics.push(
                    UnifiedDiagnostic::new(
                        "web",
                        "WEB_A11Y_ESSENTIALS",
                        path,
                        line,
                        col,
                        format!("Control '<{tag}>' sin `<label for=...>` asociado ni `aria-label`/`title`."),
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion("Asocie un `<label for=\"...\">` o añada `aria-label`."),
                );
            }
        }

        // Jerarquía de encabezados (h1 único y sin saltos h1 -> h3)
        if h1_count > 1
            && let Some((_, line, col)) = heading_levels.iter().filter(|(l, _, _)| *l == 1).nth(1)
        {
            out.diagnostics.push(
                UnifiedDiagnostic::new(
                    "web",
                    "WEB_A11Y_ESSENTIALS",
                    path,
                    *line,
                    *col,
                    format!("Se detectaron {h1_count} etiquetas <h1> en el documento (se recomienda un único <h1> principal)."),
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Degrade los encabezados secundarios a <h2>..<h6>."),
            );
        }
        let mut prev_h = 0u8;
        for (lvl, line, col) in heading_levels {
            if prev_h > 0 && lvl > prev_h + 1 {
                out.diagnostics.push(
                    UnifiedDiagnostic::new(
                        "web",
                        "WEB_A11Y_ESSENTIALS",
                        path,
                        line,
                        col,
                        format!("Salto de jerarquía de encabezados: `<h{prev_h}>` seguido de `<h{lvl}>`."),
                        DiagnosticSeverity::Warning,
                    )
                    .with_suggestion(format!("Use `<h{}>` antes de pasar a `<h{lvl}>`.", prev_h + 1)),
                );
            }
            prev_h = lvl;
        }

        // Auditar CSS inline (<style>) + hojas CSS locales referenciadas para verificar overflow-x real
        let mut has_overflow_x_rule = false;
        let mut style_autofix_applied = false;
        for (css_text, doc_offset, html_base_opt) in &combined_css_blocks {
            let (base_line, _) = offset_to_line_col(content, *doc_offset);
            let css_res = Self::audit_css_internal(path, css_text, base_line, *html_base_opt, &mut out.diagnostics);
            if css_res.has_overflow_x_hidden {
                has_overflow_x_rule = true;
            }
            if !style_autofix_applied && let Some(patch) = css_res.overflow_patch {
                out.autofixes.push(patch);
                style_autofix_applied = true;
            }
        }

        if let Some(dir) = disk_dir {
            for href in &linked_css_hrefs {
                let rel = href.split(['?', '#']).next().unwrap_or(href);
                if !rel.starts_with("http") && !rel.starts_with("//") {
                    let css_path = dir.join(rel.trim_start_matches("./"));
                    if css_path.is_file()
                        && let Ok(css_src) = std::fs::read_to_string(&css_path)
                    {
                        let mut dummy_diags = Vec::new();
                        let css_res = Self::audit_css_internal(&css_path, &css_src, 1, None, &mut dummy_diags);
                        if css_res.has_overflow_x_hidden {
                            has_overflow_x_rule = true;
                        }
                    }
                }
            }
        }

        if has_html_tag && !combined_css_blocks.is_empty() && !has_overflow_x_rule {
            out.diagnostics.push(
                UnifiedDiagnostic::new(
                    "web",
                    "WEB_MOBILE_FIRST_AUDIT",
                    path,
                    html_loc.0,
                    html_loc.1,
                    "CSS en página no declara `overflow-x: hidden` (ni `overflow-x: clip`) en `html`/`body`: riesgo de scroll horizontal en móviles.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Agregue `overflow-x: hidden;` en la regla CSS de `body` o `html`."),
            );
        }

        Self::audit_html_js_second_level(path, content, &mut out.diagnostics);

        out
    }

    /// SUG-024: Auditoría universal de segundo nivel HTML+JS:
    /// 1) DEAD_CODE_DOM_JS: funciones JS sin callers/on* e IDs referenciados inexistentes en DOM.
    /// 2) DUPLICATE_LISTENER_OR_TIMER: addEventListener duplicados y setInterval sin clearInterval.
    /// 3) FRONTEND_BACKEND_CONTRACT: rutas fetch("/...") cruzadas contra .asmlint_contract.lock.
    fn audit_html_js_second_level(path: &Path, content: &str, diagnostics: &mut Vec<UnifiedDiagnostic>) {
        // Extraer bloques <script> inline (sin atributo src=)
        let mut script_blocks: Vec<(usize, String)> = Vec::new();
        let lower = content.to_ascii_lowercase();
        let mut search_pos = 0usize;
        while let Some(rel_start) = lower[search_pos..].find("<script") {
            let tag_start = search_pos + rel_start;
            let Some(rel_gt) = lower[tag_start..].find('>') else {
                break;
            };
            let open_tag = &lower[tag_start..tag_start + rel_gt + 1];
            let body_start = tag_start + rel_gt + 1;
            let Some(rel_end) = lower[body_start..].find("</script>") else {
                break;
            };
            let body_end = body_start + rel_end;
            if !open_tag.contains("src=") {
                script_blocks.push((body_start, content[body_start..body_end].to_string()));
            }
            search_pos = body_end + "</script>".len();
        }

        if script_blocks.is_empty() {
            return;
        }

        let all_js: String = script_blocks.iter().map(|(_, s)| s.as_str()).collect::<Vec<_>>().join("\n");

        // 1a) DEAD_CODE_DOM_JS: funciones JS declaradas sin callers ni atributos on*
        for (block_offset, js) in &script_blocks {
            for (rel_idx, line) in js.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("export ") {
                    continue;
                }
                let after_fn = trimmed
                    .strip_prefix("async function ")
                    .or_else(|| trimmed.strip_prefix("function "));
                if let Some(rest) = after_fn
                    && let Some(paren) = rest.find('(')
                {
                    let fn_name = rest[..paren].trim();
                    if !fn_name.is_empty()
                        && fn_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
                    {
                        let count = count_ident_occurrences(content, fn_name);
                        if count <= 1 {
                            let (base_line, _) = offset_to_line_col(content, *block_offset);
                            diagnostics.push(
                                UnifiedDiagnostic::new(
                                    "web",
                                    "DEAD_CODE_DOM_JS",
                                    path,
                                    base_line + rel_idx as u32,
                                    1,
                                    format!("Función JS `{fn_name}` declarada sin invocaciones ni manejadores `on*` en el documento."),
                                    DiagnosticSeverity::Warning,
                                )
                                .with_suggestion("Elimine la función muerta o conéctela a su evento/caller correspondiente."),
                            );
                        }
                    }
                }
            }
        }

        // 1b) DEAD_CODE_DOM_JS: IDs referenciados en JS sin elemento en el DOM
        let dom_ids = collect_dom_ids(content);
        for (block_offset, js) in &script_blocks {
            let (base_line, _) = offset_to_line_col(content, *block_offset);
            for (rel_idx, line) in js.lines().enumerate() {
                for id_ref in extract_dom_id_refs(line) {
                    if !dom_ids.contains(&id_ref) {
                        diagnostics.push(
                            UnifiedDiagnostic::new(
                                "web",
                                "DEAD_CODE_DOM_JS",
                                path,
                                base_line + rel_idx as u32,
                                1,
                                format!("Referencia JS al id `#{id_ref}` que no existe en el DOM del documento."),
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion(format!("Agregue `id=\"{id_ref}\"` en el HTML o corrija el selector.")),
                        );
                    }
                }
            }
        }

        // 2a) DUPLICATE_LISTENER_OR_TIMER: addEventListener duplicado sobre mismo target+evento
        let mut seen_listeners: std::collections::HashMap<(String, String), usize> =
            std::collections::HashMap::new();
        for (block_offset, js) in &script_blocks {
            let (base_line, _) = offset_to_line_col(content, *block_offset);
            for (rel_idx, line) in js.lines().enumerate() {
                if let Some((target, event)) = extract_add_event_listener(line) {
                    let key = (target.clone(), event.clone());
                    let count = seen_listeners.entry(key).or_insert(0);
                    *count += 1;
                    if *count == 2 {
                        diagnostics.push(
                            UnifiedDiagnostic::new(
                                "web",
                                "DUPLICATE_LISTENER_OR_TIMER",
                                path,
                                base_line + rel_idx as u32,
                                1,
                                format!("`addEventListener(\"{event}\")` duplicado sobre `{target}`."),
                                DiagnosticSeverity::Warning,
                            )
                            .with_suggestion("Consolide o elimine el listener duplicado para evitar ejecuciones múltiples."),
                        );
                    }
                }
            }
        }

        // 2b) DUPLICATE_LISTENER_OR_TIMER: setInterval sin clearInterval
        if all_js.contains("setInterval(") && !all_js.contains("clearInterval") {
            for (block_offset, js) in &script_blocks {
                if let Some(rel_idx) = js.lines().position(|l| l.contains("setInterval(")) {
                    let (base_line, _) = offset_to_line_col(content, *block_offset);
                    diagnostics.push(
                        UnifiedDiagnostic::new(
                            "web",
                            "DUPLICATE_LISTENER_OR_TIMER",
                            path,
                            base_line + rel_idx as u32,
                            1,
                            "`setInterval(...)` declarado sin ningún `clearInterval` en el documento: riesgo de fuga de timers.",
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Guarde el ID del timer y límpielo con `clearInterval(...)` cuando corresponda."),
                    );
                    break;
                }
            }
        }

        // 3) FRONTEND_BACKEND_CONTRACT: cruzar fetch("/...") contra .asmlint_contract.lock
        if let Some(lock_routes) = load_contract_lock_routes(path)
            && !lock_routes.is_empty()
        {
            for (block_offset, js) in &script_blocks {
                let (base_line, _) = offset_to_line_col(content, *block_offset);
                for (rel_idx, line) in js.lines().enumerate() {
                    for fetch_path in extract_relative_fetch_paths(line) {
                        let norm = fetch_path.split('?').next().unwrap_or(&fetch_path);
                        let matched = lock_routes.iter().any(|r| route_matches_lock(norm, &r.path));
                        if !matched {
                            diagnostics.push(
                                UnifiedDiagnostic::new(
                                    "web",
                                    "FRONTEND_BACKEND_CONTRACT",
                                    path,
                                    base_line + rel_idx as u32,
                                    1,
                                    format!("Ruta `fetch(\"{norm}\")` no encontrada en `.asmlint_contract.lock`."),
                                    DiagnosticSeverity::Warning,
                                )
                                .with_suggestion("Verifique la ruta en el backend o actualice `.asmlint_contract.lock` con `--freeze-contract`."),
                            );
                        }
                    }
                }
            }
        }
    }

    pub fn lint_css(path: &Path, content: &str) -> WebAnalysisOutput {
        let mut out = WebAnalysisOutput::default();
        if content.len() > PERF_BUDGET_BYTES {
            out.diagnostics.push(UnifiedDiagnostic::new(
                "css",
                "WEB_PERF_BUDGET_60FPS",
                path,
                1,
                1,
                format!(
                    "Hoja CSS ({:.1} KB) supera el presupuesto de 100 KB.",
                    content.len() as f64 / 1024.0
                ),
                DiagnosticSeverity::Performance,
            ));
        }

        let res = Self::audit_css_internal(path, content, 1, Some(0), &mut out.diagnostics);
        if res.saw_root_or_body_rule && !res.has_overflow_x_hidden {
            out.diagnostics.push(
                UnifiedDiagnostic::new(
                    "css",
                    "WEB_MOBILE_FIRST_AUDIT",
                    path,
                    1,
                    1,
                    "Regla CSS de `html`/`body` no declara `overflow-x: hidden` (ni `overflow-x: clip`): riesgo de desborde horizontal móvil.",
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Agregue `overflow-x: hidden;` en la regla de `body` o `html`."),
            );
            if let Some(patch) = res.overflow_patch {
                out.autofixes.push(patch);
            }
        }
        out
    }

    /// Aplica parches `--fix` deterministas sobre HTML o CSS (SUG-016) preservando formato.
    pub fn apply_autofixes(content: &str, mut patches: Vec<TextEditPatch>) -> (String, usize) {
        if patches.is_empty() {
            return (content.to_string(), 0);
        }
        // Ordenar descendente por posición para no invalidar offsets previos y eliminar duplicados exactos
        patches.sort_by(|a, b| b.start.cmp(&a.start).then_with(|| b.end.cmp(&a.end)));
        let mut result = content.to_string();
        let mut applied = 0usize;
        let mut last_start = usize::MAX;

        for patch in patches {
            if patch.start <= patch.end
                && patch.end <= result.len()
                && patch.end <= last_start
                && result.is_char_boundary(patch.start)
                && result.is_char_boundary(patch.end)
            {
                result.replace_range(patch.start..patch.end, &patch.replacement);
                last_start = patch.start;
                applied += 1;
            }
        }
        (result, applied)
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_anchor_tag(
        path: &Path,
        attrs: &[HtmlAttr],
        gt_offset: usize,
        line: u32,
        col: u32,
        pending_anchors: &mut Vec<PendingAnchorCheck>,
        diags: &mut Vec<UnifiedDiagnostic>,
        autofixes: &mut Vec<TextEditPatch>,
    ) {
        if let Some(href) = attr_value(attrs, "href") {
            let trimmed = href.trim();
            let lower = trimmed.to_ascii_lowercase();

            if let Some(frag) = trimmed.strip_prefix('#') {
                if !frag.is_empty() {
                    pending_anchors.push(PendingAnchorCheck {
                        target_id: frag.to_string(),
                        line,
                        col,
                    });
                }
            } else if lower.contains("wa.me/") || lower.contains("api.whatsapp.com/send") {
                let digits_part = if let Some(pos) = lower.find("wa.me/") {
                    let after = &trimmed[pos + "wa.me/".len()..];
                    after.split(['?', '#']).next().unwrap_or("")
                } else if let Some(pos) = lower.find("phone=") {
                    let after = &trimmed[pos + "phone=".len()..];
                    after.split(['&', '#']).next().unwrap_or("")
                } else {
                    ""
                };
                if digits_part.is_empty()
                    || !digits_part.bytes().all(|b| b.is_ascii_digit())
                    || !(7..=15).contains(&digits_part.len())
                {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "web",
                            "WEB_ZERO_404_LINKS",
                            path,
                            line,
                            col,
                            format!("Enlace WhatsApp `wa.me` inválido ('{digits_part}'): debe contener únicamente 7-15 dígitos E.164 sin '+' ni espacios."),
                            DiagnosticSeverity::Error,
                        )
                        .with_suggestion("Use formato `https://wa.me/569XXXXXXXX` (solo dígitos con código de país)."),
                    );
                }
            } else if let Some(tel) = lower.strip_prefix("tel:") {
                let clean_digits: String = tel.chars().filter(|c| c.is_ascii_digit()).collect();
                if !(7..=15).contains(&clean_digits.len()) {
                    diags.push(UnifiedDiagnostic::new(
                        "web",
                        "WEB_ZERO_404_LINKS",
                        path,
                        line,
                        col,
                        format!("Enlace `tel:` con formato numérico inválido ('{tel}')."),
                        DiagnosticSeverity::Error,
                    ));
                }
            }
        }

        if attr_value(attrs, "target").is_some_and(|t| t.trim().eq_ignore_ascii_case("_blank")) {
            if let Some(rel_attr) = attrs.iter().find(|a| a.name == "rel") {
                let rel_val = rel_attr.value.as_deref().unwrap_or("").to_ascii_lowercase();
                if !rel_val.split_whitespace().any(|w| w == "noopener") {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "web",
                            "WEB_ZERO_404_LINKS",
                            path,
                            line,
                            col,
                            "Enlace externo con `target=\"_blank\"` sin `rel=\"noopener\"` (riesgo reverse tabnabbing).",
                            DiagnosticSeverity::Security,
                        )
                        .with_suggestion("Incluya `noopener` en el atributo `rel`."),
                    );
                    if let Some((_, val_end)) = rel_attr.value_span {
                        let insert_txt = if rel_val.trim().is_empty() {
                            "noopener noreferrer"
                        } else {
                            " noopener"
                        };
                        autofixes.push(TextEditPatch {
                            start: val_end,
                            end: val_end,
                            replacement: insert_txt.to_string(),
                            description: "Agregar noopener en rel existente",
                        });
                    }
                }
            } else {
                diags.push(
                    UnifiedDiagnostic::new(
                        "web",
                        "WEB_ZERO_404_LINKS",
                        path,
                        line,
                        col,
                        "Enlace con `target=\"_blank\"` carece de atributo `rel=\"noopener noreferrer\"`.",
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Agregue `rel=\"noopener noreferrer\"` (reparable automáticamente con `--fix`)."),
                );
                autofixes.push(TextEditPatch {
                    start: gt_offset,
                    end: gt_offset,
                    replacement: " rel=\"noopener noreferrer\"".to_string(),
                    description: "Insertar rel=\"noopener noreferrer\"",
                });
            }
        }
    }

    fn audit_tag_security_attrs(
        path: &Path,
        tag_name: &str,
        attrs: &[HtmlAttr],
        content: &str,
        out: &mut WebAnalysisOutput,
    ) {
        for attr in attrs {
            let Some(val) = attr.value.as_deref() else {
                continue;
            };
            let trimmed = val.trim();
            let lower = trimmed.to_ascii_lowercase();

            if matches!(attr.name.as_str(), "href" | "src" | "action" | "formaction")
                && lower.starts_with("javascript:")
            {
                let (line, col) = attr
                    .value_span
                    .map(|(s, _)| offset_to_line_col(content, s))
                    .unwrap_or((1, 1));
                out.diagnostics.push(
                    UnifiedDiagnostic::new(
                        "web",
                        "WEB_XSS_UNSAFE_INNERHTML",
                        path,
                        line,
                        col,
                        format!("Atributo `<{tag_name} {}=\"javascript:...\">` ejecuta JS inline y habilita XSS.", attr.name),
                        DiagnosticSeverity::Security,
                    )
                    .with_suggestion("Use un manejador de evento seguro o un `<button type=\"button\">`."),
                );
            } else if attr.name.starts_with("on") && attr.name.len() > 2 && !trimmed.is_empty() {
                let (line, col) = attr
                    .value_span
                    .map(|(s, _)| offset_to_line_col(content, s))
                    .unwrap_or((1, 1));
                let js_out = JsLinter::analyze_full(
                    path,
                    trimmed,
                    Some(SourceType::script()),
                    line,
                    col,
                    true,
                );
                out.diagnostics.extend(js_out.diagnostics);
                out.api_calls.extend(js_out.api_calls);
            }
        }
    }

    fn audit_json_ld(path: &Path, raw: &str, base_line: u32, diags: &mut Vec<UnifiedDiagnostic>) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            diags.push(UnifiedDiagnostic::new(
                "web",
                "WEB_MOBILE_FIRST_AUDIT",
                path,
                base_line,
                1,
                "Bloque JSON-LD `<script type=\"application/ld+json\">` vacío.",
                DiagnosticSeverity::Error,
            ));
            return;
        }
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(val) => {
                let obj_opt = val
                    .as_object()
                    .or_else(|| val.as_array().and_then(|arr| arr.first()).and_then(|v| v.as_object()));
                let Some(obj) = obj_opt else {
                    diags.push(UnifiedDiagnostic::new(
                        "web",
                        "WEB_MOBILE_FIRST_AUDIT",
                        path,
                        base_line,
                        1,
                        "JSON-LD debe ser un objeto JSON o arreglo de entidades Schema.org.",
                        DiagnosticSeverity::Error,
                    ));
                    return;
                };
                if !obj.contains_key("@context") || !obj.contains_key("@type") {
                    diags.push(
                        UnifiedDiagnostic::new(
                            "web",
                            "WEB_MOBILE_FIRST_AUDIT",
                            path,
                            base_line,
                            1,
                            "JSON-LD Schema.org incompleto: requiere `@context` y `@type`.",
                            DiagnosticSeverity::Warning,
                        )
                        .with_suggestion("Incluya `\"@context\": \"https://schema.org\"` y `\"@type\": \"...\"`."),
                    );
                }
            }
            Err(e) => {
                diags.push(
                    UnifiedDiagnostic::new(
                        "web",
                        "WEB_MOBILE_FIRST_AUDIT",
                        path,
                        base_line.saturating_add(e.line().saturating_sub(1) as u32),
                        e.column().max(1) as u32,
                        format!("JSON-LD (GEO/SEO) mal formado: {e}"),
                        DiagnosticSeverity::Error,
                    )
                    .with_suggestion("Corrija la sintaxis JSON dentro de `<script type=\"application/ld+json\">`."),
                );
            }
        }
    }

    fn check_local_asset_exists(
        doc_path: &Path,
        dir: &Path,
        url: &str,
        line: u32,
        col: u32,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let trimmed = url.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty()
            || trimmed.starts_with('/')
            || trimmed.starts_with('#')
            || trimmed.starts_with("{{")
            || trimmed.contains("${")
            || lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("data:")
            || lower.starts_with("blob:")
            || lower.starts_with("mailto:")
            || lower.starts_with("tel:")
        {
            return;
        }
        let rel = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
        let candidate = dir.join(rel.trim_start_matches("./"));
        if !candidate.exists() {
            diags.push(
                UnifiedDiagnostic::new(
                    "web",
                    "WEB_ZERO_404_LINKS",
                    doc_path,
                    line,
                    col,
                    format!("Recurso local referido '{rel}' no existe en disco respecto a '{}'.", dir.display()),
                    DiagnosticSeverity::Warning,
                )
                .with_suggestion("Verifique la ruta o el nombre del archivo de imagen/script/CSS."),
            );
        }
    }

    fn audit_css_declarations_inline(
        path: &Path,
        decls: &str,
        line: u32,
        col: u32,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) {
        let pairs = parse_css_declarations(decls);
        let has_max_width_100 = pairs.iter().any(|(k, v, _)| k == "max-width" && v.contains("100%"));
        let min_h_ok = pairs
            .iter()
            .find(|(k, _, _)| k == "min-height")
            .and_then(|(_, v, _)| parse_px_like_number(v))
            .is_some_and(|px| px >= 44.0);

        for (k, v, _) in &pairs {
            if k == "width" && !has_max_width_100 && let Some(px) = parse_px_like_number(v) && px > 360.0 {
                diags.push(UnifiedDiagnostic::new(
                    "web",
                    "WEB_MOBILE_FIRST_AUDIT",
                    path,
                    line,
                    col,
                    format!("Estilo inline fijo `width: {v}` (> 360px) sin `max-width: 100%`."),
                    DiagnosticSeverity::Warning,
                ));
            }
            if (k == "height" || k == "min-height") && !min_h_ok && let Some(px) = parse_px_like_number(v) && px > 0.0 && px < 44.0 {
                diags.push(UnifiedDiagnostic::new(
                    "web",
                    "WEB_MOBILE_FIRST_AUDIT",
                    path,
                    line,
                    col,
                    format!("Área táctil interactiva con `{k}: {v}` (< 44px recomendados en móvil)."),
                    DiagnosticSeverity::Warning,
                ));
            }
        }
    }

    fn audit_css_internal(
        path: &Path,
        css: &str,
        base_line: u32,
        doc_base_offset: Option<usize>,
        diags: &mut Vec<UnifiedDiagnostic>,
    ) -> CssAuditSummary {
        let mut summary = CssAuditSummary::default();
        let stripped = strip_css_comments_preserving_newlines(css);
        let bytes = stripped.as_bytes();
        let len = bytes.len();

        let mut i = 0usize;
        let mut brace_depth = 0usize;
        let mut in_keyframes = false;
        let mut keyframes_depth = 0usize;
        let mut in_desktop_media = false;
        let mut media_depth = 0usize;
        let mut selector_start = 0usize;
        let mut stack: Vec<(String, usize, usize)> = Vec::new(); // (header, header_start, body_start)

        while i < len {
            let b = bytes[i];
            if b == b'"' || b == b'\'' {
                i = skip_quoted(bytes, i);
                continue;
            }
            if b == b'{' {
                brace_depth += 1;
                let raw_header = stripped[selector_start..i].trim();
                let header_lower = raw_header.to_ascii_lowercase();
                if header_lower.starts_with("@keyframes") || header_lower.starts_with("@-webkit-keyframes") {
                    in_keyframes = true;
                    keyframes_depth = brace_depth;
                } else if header_lower.starts_with("@media") && header_lower.contains("min-width") {
                    in_desktop_media = true;
                    media_depth = brace_depth;
                }
                stack.push((raw_header.to_string(), selector_start, i + 1));
                selector_start = i + 1;
            } else if b == b'}' {
                if let Some((header, header_start, body_start)) = stack.pop() {
                    let decl_body = &stripped[body_start..i];
                    let header_lower = header.to_ascii_lowercase();

                    if !header_lower.starts_with('@') {
                        let decls = parse_css_declarations(decl_body);
                        let is_root_or_body = selector_targets_root_or_body(&header_lower);
                        if is_root_or_body {
                            summary.saw_root_or_body_rule = true;
                        }

                        let has_overflow_x = decls.iter().any(|(k, v, _)| {
                            (k == "overflow-x" || k == "overflow")
                                && (v.contains("hidden") || v.contains("clip"))
                        });
                        if is_root_or_body && has_overflow_x {
                            summary.has_overflow_x_hidden = true;
                        }
                        if is_root_or_body
                            && !has_overflow_x
                            && summary.overflow_patch.is_none()
                            && let Some(base_off) = doc_base_offset
                        {
                            let insert_at = base_off + i;
                            let repl = if decl_body.contains('\n') {
                                "\n  overflow-x: hidden;\n"
                            } else {
                                " overflow-x: hidden;"
                            };
                            summary.overflow_patch = Some(TextEditPatch {
                                start: insert_at,
                                end: insert_at,
                                replacement: repl.to_string(),
                                description: "Agregar overflow-x: hidden en regla CSS body/html",
                            });
                        }

                        if in_keyframes {
                            for (k, _v, rel_off) in &decls {
                                if is_layout_animating_css_prop(k) {
                                    let (rel_line, col) = offset_to_line_col(&stripped, body_start + *rel_off);
                                    diags.push(
                                        UnifiedDiagnostic::new(
                                            "css",
                                            "WEB_PERF_BUDGET_60FPS",
                                            path,
                                            base_line + rel_line - 1,
                                            col,
                                            format!("@keyframes anima propiedad de layout '{k}': provoca reflow por frame en vez de 60 fps GPU."),
                                            DiagnosticSeverity::Performance,
                                        )
                                        .with_suggestion("Anime `transform` y/o `opacity` para composición por GPU sin reflow."),
                                    );
                                }
                            }
                        } else {
                            let has_max_w_100 = decls.iter().any(|(k, v, _)| k == "max-width" && v.contains("100%"));
                            let min_h_safe = decls
                                .iter()
                                .find(|(k, _, _)| k == "min-height")
                                .and_then(|(_, v, _)| parse_px_like_number(v))
                                .is_some_and(|px| px >= 44.0);
                            let is_tap_sel = selector_targets_tap_element(&header_lower);

                            for (k, v, rel_off) in &decls {
                                let (rel_line, col) = offset_to_line_col(&stripped, body_start + *rel_off);
                                let line = base_line + rel_line - 1;

                                if k == "width"
                                    && !in_desktop_media
                                    && !has_max_w_100
                                    && let Some(px) = parse_px_like_number(v)
                                    && px > 360.0
                                {
                                    diags.push(
                                        UnifiedDiagnostic::new(
                                            "css",
                                            "WEB_MOBILE_FIRST_AUDIT",
                                            path,
                                            line,
                                            col,
                                            format!("Regla '{header}' fija `width: {v}` (> 360px) sin `max-width: 100%` ni `@media (min-width: ...)`."),
                                            DiagnosticSeverity::Warning,
                                        )
                                        .with_suggestion("Añada `max-width: 100%;` o use unidades fluidas (`min(100%, ...)`)."),
                                    );
                                }

                                if is_tap_sel
                                    && (k == "height" || k == "min-height")
                                    && !min_h_safe
                                    && let Some(px) = parse_px_like_number(v)
                                    && px > 0.0
                                    && px < 44.0
                                {
                                    diags.push(
                                        UnifiedDiagnostic::new(
                                            "css",
                                            "WEB_MOBILE_FIRST_AUDIT",
                                            path,
                                            line,
                                            col,
                                            format!("Selector interactivo '{header}' con `{k}: {v}` < 44px mínimos de área táctil."),
                                            DiagnosticSeverity::Warning,
                                        )
                                        .with_suggestion("Establezca al menos `min-height: 44px;` en botones y CTAs táctiles."),
                                    );
                                }

                                if (k == "transition" || k == "transition-property")
                                    && v.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                                        .any(|tok| tok == "all")
                                {
                                    diags.push(
                                        UnifiedDiagnostic::new(
                                            "css",
                                            "WEB_PERF_BUDGET_60FPS",
                                            path,
                                            line,
                                            col,
                                            format!("`{k}: all` en '{header}' observa todas las propiedades CSS y degrada rendimiento de composición."),
                                            DiagnosticSeverity::Performance,
                                        )
                                        .with_suggestion("Indique únicamente las propiedades animadas (ej. `transition: transform 0.2s, opacity 0.2s;`)."),
                                    );
                                }

                                if k.contains("height") && v.contains("100vh") && !decls.iter().any(|(_, dv, _)| dv.contains("100dvh") || dv.contains("100svh")) {
                                    diags.push(
                                        UnifiedDiagnostic::new(
                                            "css",
                                            "WEB_MOBILE_VIEWPORT_VH",
                                            path,
                                            line,
                                            col,
                                            format!("Uso de `100vh` sin respaldo `100dvh` en '{header}': la barra del navegador móvil recorta contenido."),
                                            DiagnosticSeverity::Note,
                                        )
                                        .with_suggestion("Declare `height: 100vh; height: 100dvh;` (o `min-height: 100dvh;`)."),
                                    );
                                }
                            }
                        }
                        let _ = header_start;
                    }
                } else {
                    let (rel_line, col) = offset_to_line_col(&stripped, i);
                    diags.push(UnifiedDiagnostic::new(
                        "css",
                        "WEB_CSS_SYNTAX_ERROR",
                        path,
                        base_line + rel_line - 1,
                        col,
                        "Llave de cierre '}' inesperada en bloque CSS.",
                        DiagnosticSeverity::Error,
                    ));
                }

                if in_keyframes && brace_depth == keyframes_depth {
                    in_keyframes = false;
                }
                if in_desktop_media && brace_depth == media_depth {
                    in_desktop_media = false;
                }
                brace_depth = brace_depth.saturating_sub(1);
                selector_start = i + 1;
            }
            i += 1;
        }

        if let Some((header, header_start, _)) = stack.last() {
            let (rel_line, col) = offset_to_line_col(&stripped, *header_start);
            diags.push(UnifiedDiagnostic::new(
                "css",
                "WEB_CSS_SYNTAX_ERROR",
                path,
                base_line + rel_line - 1,
                col,
                format!("Bloque CSS '{header}' sin cerrar ('}}' faltante antes de EOF)."),
                DiagnosticSeverity::Error,
            ));
        }

        summary
    }

    fn is_tap_target_tag(tag_name: &str, attrs: &[HtmlAttr]) -> bool {
        if tag_name == "button" {
            return true;
        }
        if tag_name == "input"
            && attr_value(attrs, "type")
                .is_some_and(|t| matches!(t.to_ascii_lowercase().as_str(), "submit" | "button" | "reset"))
        {
            return true;
        }
        if attr_value(attrs, "role").is_some_and(|r| r.eq_ignore_ascii_case("button")) {
            return true;
        }
        attr_value(attrs, "class").is_some_and(|c| {
            c.split_whitespace()
                .any(|cls| matches!(cls.to_ascii_lowercase().as_str(), "btn" | "cta" | "button"))
        })
    }
}

#[derive(Default)]
struct CssAuditSummary {
    has_overflow_x_hidden: bool,
    saw_root_or_body_rule: bool,
    overflow_patch: Option<TextEditPatch>,
}

fn find_tag_end(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_open_tag(content: &str, open_start: usize) -> Option<(String, Vec<HtmlAttr>, bool, usize)> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut i = open_start + 1;
    if i >= len || !bytes[i].is_ascii_alphabetic() {
        return None;
    }
    let name_start = i;
    while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_') {
        i += 1;
    }
    let tag_name = content[name_start..i].to_ascii_lowercase();
    let mut attrs = Vec::new();
    let mut self_closing = false;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            return None;
        }
        if bytes[i] == b'/' {
            self_closing = true;
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && bytes[i] == b'>' {
                return Some((tag_name, attrs, true, i));
            }
            continue;
        }
        if bytes[i] == b'>' {
            return Some((tag_name, attrs, self_closing, i));
        }

        let attr_start = i;
        while i < len
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == attr_start {
            i += 1;
            continue;
        }
        let attr_name = content[attr_start..i].to_ascii_lowercase();

        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = None;
        let mut value_span = None;
        if i < len && bytes[i] == b'=' {
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                let v_start = i + 1;
                i = v_start;
                while i < len && bytes[i] != q {
                    i += 1;
                }
                let v_end = i;
                value = Some(content[v_start..v_end].to_string());
                value_span = Some((v_start, v_end));
                if i < len && bytes[i] == q {
                    i += 1;
                }
            } else {
                let v_start = i;
                while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = Some(content[v_start..i].to_string());
                value_span = Some((v_start, i));
            }
        }
        attrs.push(HtmlAttr {
            name: attr_name,
            value,
            value_span,
        });
    }

    None
}

fn find_raw_end_tag(content: &str, from: usize, tag: &str) -> Option<(usize, usize)> {
    let lower_tail = content[from..].to_ascii_lowercase();
    let needle = format!("</{tag}");
    let mut search = 0usize;
    while let Some(rel) = lower_tail[search..].find(&needle) {
        let abs_in_tail = search + rel;
        let after = abs_in_tail + needle.len();
        let bytes = lower_tail.as_bytes();
        if after < bytes.len()
            && (bytes[after] == b'>' || bytes[after].is_ascii_whitespace())
            && let Some(gt_rel) = bytes[after..].iter().position(|&b| b == b'>')
        {
            return Some((from + abs_in_tail, from + after + gt_rel + 1));
        }
        search = after;
    }
    None
}

fn is_void_html_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area" | "base" | "br" | "col" | "embed" | "hr" | "img" | "input" | "link" | "meta" | "param" | "source" | "track" | "wbr"
    )
}

fn is_implicitly_closable(tag: &str) -> bool {
    matches!(tag, "li" | "dt" | "dd" | "p" | "option" | "tr" | "td" | "th")
}

fn attr_value<'a>(attrs: &'a [HtmlAttr], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.name == name)
        .and_then(|a| a.value.as_deref())
}

fn has_bool_attr(attrs: &[HtmlAttr], name: &str) -> bool {
    attrs.iter().any(|a| a.name == name)
}

fn has_non_empty_attr(attrs: &[HtmlAttr], name: &str) -> bool {
    attr_value(attrs, name).is_some_and(|v| !v.trim().is_empty())
}

fn strip_css_comments_preserving_newlines(css: &str) -> String {
    let bytes = css.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            out.push_str("  ");
            i += 2;
            while i < bytes.len() {
                if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    out.push_str("  ");
                    i += 2;
                    break;
                }
                out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                i += 1;
            }
        } else {
            let ch = css[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn skip_quoted(bytes: &[u8], start: usize) -> usize {
    let q = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
        } else if bytes[i] == q {
            return i + 1;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn parse_css_declarations(body: &str) -> Vec<(String, String, usize)> {
    let mut res = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut stmt_start = 0usize;
    let mut paren_depth = 0usize;

    while i <= bytes.len() {
        let at_end = i == bytes.len();
        if !at_end && (bytes[i] == b'"' || bytes[i] == b'\'') {
            i = skip_quoted(bytes, i);
            continue;
        }
        if !at_end && bytes[i] == b'(' {
            paren_depth += 1;
        } else if !at_end && bytes[i] == b')' {
            paren_depth = paren_depth.saturating_sub(1);
        } else if at_end || (bytes[i] == b';' && paren_depth == 0) {
            let decl = &body[stmt_start..i];
            if let Some(colon) = decl.find(':') {
                let prop = decl[..colon].trim().to_ascii_lowercase();
                let val = decl[colon + 1..].trim().to_ascii_lowercase();
                if !prop.is_empty() && !prop.starts_with("--") {
                    let prop_offset = stmt_start + decl[..colon].len() - decl[..colon].trim_start().len();
                    res.push((prop, val, prop_offset));
                }
            }
            stmt_start = i + 1;
        }
        i += 1;
    }
    res
}

fn parse_px_like_number(val: &str) -> Option<f64> {
    let first_tok = val.split_whitespace().next()?;
    let stripped = first_tok.strip_suffix("px").unwrap_or_else(|| {
        if first_tok.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            first_tok
        } else {
            ""
        }
    });
    if stripped.is_empty() {
        return None;
    }
    stripped.parse::<f64>().ok()
}

fn selector_targets_root_or_body(header_lower: &str) -> bool {
    header_lower.split(',').any(|sel| {
        let s = sel.trim();
        matches!(s, "html" | "body" | ":root" | "html, body")
    })
}

fn selector_targets_tap_element(header_lower: &str) -> bool {
    header_lower.split(',').any(|sel| {
        let s = sel.trim();
        s == "button"
            || s.ends_with(" button")
            || s.contains(".btn")
            || s.contains(".cta")
            || s.contains("[role=\"button\"]")
            || s.contains("[role='button']")
            || s.contains("input[type=\"submit\"]")
            || s.contains("input[type=\"button\"]")
    })
}

fn is_layout_animating_css_prop(prop: &str) -> bool {
    matches!(
        prop,
        "top"
            | "left"
            | "right"
            | "bottom"
            | "width"
            | "height"
            | "min-width"
            | "max-width"
            | "min-height"
            | "max-height"
            | "margin"
            | "margin-top"
            | "margin-left"
            | "margin-right"
            | "margin-bottom"
            | "padding"
            | "padding-top"
            | "padding-left"
            | "padding-right"
            | "padding-bottom"
            | "font-size"
            | "border-width"
    )
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn count_ident_occurrences(haystack: &str, ident: &str) -> usize {
    if ident.is_empty() {
        return 0;
    }
    let bytes = haystack.as_bytes();
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(ident) {
        let start = pos + rel;
        let end = start + ident.len();
        let left_ok = start == 0 || !is_ident_char(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_char(bytes[end]);
        if left_ok && right_ok {
            count += 1;
        }
        pos = end;
    }
    count
}

fn collect_dom_ids(html: &str) -> std::collections::HashSet<String> {
    let mut ids = std::collections::HashSet::new();
    for pat in ["id=\"", "id='", ".id = \"", ".id = '", ".id=\"", ".id='"] {
        let quote = if pat.ends_with('"') { '"' } else { '\'' };
        let mut pos = 0usize;
        while let Some(rel) = html[pos..].find(pat) {
            let val_start = pos + rel + pat.len();
            if let Some(rel_end) = html[val_start..].find(quote) {
                let id_val = html[val_start..val_start + rel_end].trim();
                if !id_val.is_empty() && !id_val.contains("${") {
                    ids.insert(id_val.to_string());
                }
                pos = val_start + rel_end + 1;
            } else {
                break;
            }
        }
    }
    ids
}

fn extract_dom_id_refs(line: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for pat in [
        "getElementById(\"",
        "getElementById('",
        "querySelector(\"#",
        "querySelector('#",
        "$(\"#",
        "$('#",
    ] {
        let quote = if pat.contains('"') { '"' } else { '\'' };
        let mut pos = 0usize;
        while let Some(rel) = line[pos..].find(pat) {
            let val_start = pos + rel + pat.len();
            if let Some(rel_end) = line[val_start..].find(quote) {
                let id_val = line[val_start..val_start + rel_end].trim();
                if !id_val.is_empty()
                    && id_val
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    refs.push(id_val.to_string());
                }
                pos = val_start + rel_end + 1;
            } else {
                break;
            }
        }
    }
    refs
}

fn extract_add_event_listener(line: &str) -> Option<(String, String)> {
    let idx = line.find(".addEventListener(")?;
    let before = line[..idx].trim();
    let target = before
        .split(|c: char| c.is_whitespace() || c == ';' || c == '{' || c == '}')
        .next_back()?
        .trim()
        .to_string();
    if target.is_empty() {
        return None;
    }
    let after = line[idx + ".addEventListener(".len()..].trim_start();
    let quote = after.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &after[1..];
    let end_q = rest.find(quote)?;
    let event = rest[..end_q].trim().to_string();
    if event.is_empty() {
        return None;
    }
    Some((target, event))
}

fn load_contract_lock_routes(file_path: &Path) -> Option<Vec<crate::polyglot::contracts_engine::LockedRoute>> {
    let mut dir_opt = file_path.parent();
    for _ in 0..5 {
        let dir = dir_opt?;
        let candidate = dir.join(crate::polyglot::contracts_engine::DEFAULT_CONTRACT_LOCK_FILE);
        if candidate.is_file()
            && let Ok(raw) = std::fs::read_to_string(&candidate)
            && let Ok(snap) = serde_json::from_str::<crate::polyglot::contracts_engine::ContractLockSnapshot>(&raw)
        {
            return Some(snap.routes);
        }
        dir_opt = dir.parent();
    }
    None
}

fn extract_relative_fetch_paths(line: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for pat in ["fetch(\"/", "fetch('/"] {
        let quote = if pat.contains('"') { '"' } else { '\'' };
        let mut pos = 0usize;
        while let Some(rel) = line[pos..].find(pat) {
            let val_start = pos + rel + pat.len() - 1; // incluye '/'
            if let Some(rel_end) = line[val_start..].find(quote) {
                let p = line[val_start..val_start + rel_end].trim();
                if p.starts_with('/') && !p.starts_with("//") {
                    paths.push(p.to_string());
                }
                pos = val_start + rel_end + 1;
            } else {
                break;
            }
        }
    }
    paths
}

fn route_matches_lock(fetch_path: &str, lock_path: &str) -> bool {
    if fetch_path == lock_path {
        return true;
    }
    let f_segs: Vec<&str> = fetch_path.trim_matches('/').split('/').collect();
    let l_segs: Vec<&str> = lock_path.trim_matches('/').split('/').collect();
    if f_segs.len() != l_segs.len() {
        return false;
    }
    f_segs.iter().zip(l_segs.iter()).all(|(f, l)| {
        f == l || l.starts_with(':') || (l.starts_with('{') && l.ends_with('}'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn sug_024_detects_dead_code_dom_js_and_duplicate_listener_and_timer() {
        let html = r#"<!DOCTYPE html>
<html lang="es">
<head><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Test</title></head>
<body>
  <button id="btn-ok" onclick="usedFn()">OK</button>
  <script>
    function usedFn() { return 1; }
    function unusedHelper() { return 2; }
    const el = document.getElementById("missing-id");
    const btn = document.getElementById("btn-ok");
    btn.addEventListener("click", usedFn);
    btn.addEventListener("click", usedFn);
    setInterval(() => {}, 1000);
  </script>
</body>
</html>"#;
        let out = WebLinter::lint_html(&PathBuf::from("index.html"), html);
        let rules: Vec<&str> = out.diagnostics.iter().map(|d| d.code.as_str()).collect();
        assert!(rules.contains(&"DEAD_CODE_DOM_JS"), "Expected DEAD_CODE_DOM_JS in {rules:?}");
        assert!(
            rules.contains(&"DUPLICATE_LISTENER_OR_TIMER"),
            "Expected DUPLICATE_LISTENER_OR_TIMER in {rules:?}"
        );
        assert!(
            !out.diagnostics.iter().any(|d| d.message.contains("usedFn")),
            "usedFn should not be flagged as dead code"
        );
        assert!(
            out.diagnostics.iter().any(|d| d.message.contains("unusedHelper")),
            "unusedHelper should be flagged as dead code"
        );
        assert!(
            out.diagnostics.iter().any(|d| d.message.contains("missing-id")),
            "missing-id should be flagged as missing DOM id"
        );
    }
}

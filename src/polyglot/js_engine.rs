//! Motor AST ECMAScript / TypeScript / JSX en Rust puro basado en `oxc_parser`.
//! Alimenta archivos `.js/.mjs/.cjs/.jsx/.ts/.mts/.cts/.tsx`, bloques `<script>`,
//! JS embebido en Rust (`r#"..."#`), Cloudflare Workers y contratos Frontend ↔ Backend.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::{GetSpan, SourceType};
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator};
use oxc_syntax::scope::ScopeFlags;

use crate::polyglot::diagnostic::{DiagnosticSeverity, UnifiedDiagnostic, offset_to_line_col};

#[derive(Debug, Clone)]
pub struct ApiCallSite {
    pub file: PathBuf,
    pub line: u32,
    pub col: u32,
    pub method: String,
    pub raw_path: String,
}

#[derive(Debug, Clone)]
pub struct DeclaredApiRoute {
    pub file: PathBuf,
    pub line: u32,
    pub col: u32,
    pub method: String,
    pub raw_path: String,
}

#[derive(Debug, Clone)]
pub struct ApiPayloadCall {
    pub file: PathBuf,
    pub line: u32,
    pub col: u32,
    pub method: String,
    pub raw_path: String,
    pub keys: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct WorkerAstSignals {
    pub is_worker_module: bool,
    pub fetch_handler_loc: Option<(u32, u32)>,
    pub fetch_has_top_try_catch: bool,
    pub fetch_unwrapped_throwing_loc: Option<(u32, u32)>,
    pub handles_options: bool,
    pub uses_cors_headers: bool,
    pub env_bindings_used: Vec<(String, u32, u32)>,
    pub module_mutable_leaks: Vec<(String, u32, u32)>,
    pub unawaited_worker_side_effects: Vec<(String, u32, u32)>,
}

#[derive(Debug, Default, Clone)]
pub struct JsAnalysisOutput {
    pub diagnostics: Vec<UnifiedDiagnostic>,
    pub api_calls: Vec<ApiCallSite>,
    pub payload_calls: Vec<ApiPayloadCall>,
    pub declared_routes: Vec<DeclaredApiRoute>,
    pub worker_signals: WorkerAstSignals,
}

pub struct JsLinter;

impl JsLinter {
    /// Punto de entrada principal para archivos JS/TS independientes.
    pub fn lint_source(path: &Path, content: &str) -> Vec<UnifiedDiagnostic> {
        Self::analyze_full(path, content, None, 1, 1, false).diagnostics
    }

    /// Analiza código JS/TS retornando diagnósticos + contratos HTTP + señales Cloudflare Worker.
    pub fn analyze_full(
        path: &Path,
        content: &str,
        forced_source_type: Option<SourceType>,
        base_line: u32,
        base_col: u32,
        allow_return_outside_fn: bool,
    ) -> JsAnalysisOutput {
        let mut output = JsAnalysisOutput::default();
        if content.trim().is_empty() {
            return output;
        }

        let source_type = forced_source_type.unwrap_or_else(|| {
            SourceType::from_path(path).unwrap_or_else(|_| SourceType::unambiguous())
        });

        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, content, source_type)
            .with_options(ParseOptions {
                parse_regular_expression: true,
                allow_return_outside_function: allow_return_outside_fn,
                ..ParseOptions::default()
            })
            .parse();

        // 1. Errores de sintaxis reportados por OXC (con posición exacta mapeada)
        for diag in &parsed.diagnostics {
            let offset = diag
                .labels
                .first()
                .map(|l| l.offset() as usize)
                .unwrap_or(0);
            let (line, col) = map_pos(content, offset, base_line, base_col);
            let msg = diag.message.as_ref();
            output.diagnostics.push(
                UnifiedDiagnostic::new(
                    "js",
                    "JS_SYNTAX_ERROR",
                    path,
                    line,
                    col,
                    format!("Error de sintaxis ECMAScript/TS: {msg}"),
                    DiagnosticSeverity::Error,
                )
                .with_suggestion("Corrija la sintaxis según el punto exacto indicado por el parser AST."),
            );
        }

        // Si hubo error fatal sin AST útil, detener análisis semántico para no emitir cascadas falsas
        if parsed.fatal_error {
            return output;
        }

        // Recolectar nombres de `let` / `var` mutables a nivel de módulo (fuga de estado en Workers)
        let mut module_mut_vars = HashSet::new();
        for stmt in &parsed.program.body {
            if let Statement::VariableDeclaration(decl) = stmt
                && matches!(decl.kind, VariableDeclarationKind::Let | VariableDeclarationKind::Var)
            {
                for d in &decl.declarations {
                    collect_binding_names(&d.id, &mut module_mut_vars);
                }
            }
        }

        let mut visitor = JsAstVisitor {
            path: path.to_path_buf(),
            source: content,
            base_line,
            base_col,
            module_mut_vars,
            output: &mut output,
            try_depth: 0,
            async_depth: 0,
            loop_depth: 0,
            in_worker_fetch: false,
            in_wait_until_depth: 0,
            worker_env_param: None,
            current_method_hint: None,
        };

        visitor.visit_program(&parsed.program);
        output
    }
}

struct JsAstVisitor<'a, 'out> {
    path: PathBuf,
    source: &'a str,
    base_line: u32,
    base_col: u32,
    module_mut_vars: HashSet<String>,
    output: &'out mut JsAnalysisOutput,
    try_depth: usize,
    async_depth: usize,
    loop_depth: usize,
    in_worker_fetch: bool,
    in_wait_until_depth: usize,
    worker_env_param: Option<String>,
    current_method_hint: Option<String>,
}

impl<'a, 'out> JsAstVisitor<'a, 'out> {
    fn pos(&self, span_start: u32) -> (u32, u32) {
        map_pos(self.source, span_start as usize, self.base_line, self.base_col)
    }

    fn push_diag(
        &mut self,
        code: &str,
        span_start: u32,
        message: impl Into<String>,
        severity: DiagnosticSeverity,
        suggestion: Option<&str>,
    ) {
        let (line, col) = self.pos(span_start);
        let mut d = UnifiedDiagnostic::new("js", code, &self.path, line, col, message, severity);
        if let Some(s) = suggestion {
            d = d.with_suggestion(s);
        }
        self.output.diagnostics.push(d);
    }

    fn analyze_worker_fetch_statements(
        &mut self,
        stmts: &[Statement<'a>],
        fn_span_start: u32,
        env_param: Option<String>,
    ) -> (bool, Option<String>) {
        self.output.worker_signals.is_worker_module = true;
        self.output.worker_signals.fetch_handler_loc = Some(self.pos(fn_span_start));

        let has_top_try = stmts
            .iter()
            .any(|st| matches!(st, Statement::TryStatement(t) if t.handler.is_some()));
        let first_unwrapped = stmts
            .iter()
            .filter(|st| !matches!(st, Statement::TryStatement(t) if t.handler.is_some()))
            .find(|st| !matches!(st, Statement::EmptyStatement(_)));

        let fully_wrapped = has_top_try
            && stmts.iter().all(|st| {
                matches!(
                    st,
                    Statement::TryStatement(_)
                        | Statement::EmptyStatement(_)
                        | Statement::VariableDeclaration(_)
                        | Statement::FunctionDeclaration(_)
                        | Statement::IfStatement(_)
                )
            });

        if has_top_try && (fully_wrapped || first_unwrapped.is_none()) {
            self.output.worker_signals.fetch_has_top_try_catch = true;
        } else if !has_top_try {
            self.output.worker_signals.fetch_has_top_try_catch = false;
            self.output.worker_signals.fetch_unwrapped_throwing_loc = Some(self.pos(fn_span_start));
        } else {
            self.output.worker_signals.fetch_has_top_try_catch = true;
        }

        let prev_in_worker = self.in_worker_fetch;
        let prev_env = self.worker_env_param.take();
        self.in_worker_fetch = true;
        self.worker_env_param = env_param;
        (prev_in_worker, prev_env)
    }

    fn inspect_export_default_worker(&mut self, expr_obj: &ObjectExpression<'a>) {
        for prop_kind in &expr_obj.properties {
            if let ObjectPropertyKind::ObjectProperty(prop) = prop_kind
                && property_key_name(&prop.key) == Some("fetch")
            {
                let env_param = extract_worker_env_param(&prop.value);
                match &prop.value {
                    Expression::FunctionExpression(f) => {
                        if let Some(body) = &f.body {
                            let prev_async = self.async_depth;
                            if f.r#async {
                                self.async_depth += 1;
                            }
                            let (prev_in_worker, prev_env) =
                                self.analyze_worker_fetch_statements(&body.statements, f.span.start, env_param);
                            self.visit_function_body(body);
                            self.in_worker_fetch = prev_in_worker;
                            self.worker_env_param = prev_env;
                            self.async_depth = prev_async;
                        }
                        return;
                    }
                    Expression::ArrowFunctionExpression(af) => {
                        let prev_async = self.async_depth;
                        if af.r#async {
                            self.async_depth += 1;
                        }
                        if let ArrowFunctionBody::FunctionBody(body) = &af.body {
                            let (prev_in_worker, prev_env) =
                                self.analyze_worker_fetch_statements(&body.statements, af.span.start, env_param);
                            self.visit_arrow_function_body(&af.body);
                            self.in_worker_fetch = prev_in_worker;
                            self.worker_env_param = prev_env;
                        } else {
                            self.analyze_worker_fetch_statements(&[], af.span.start, env_param);
                            self.visit_arrow_function_body(&af.body);
                            self.in_worker_fetch = false;
                            self.worker_env_param = None;
                        }
                        self.async_depth = prev_async;
                        return;
                    }
                    _ => {}
                }
            }
        }
    }

    fn inspect_call_site(&mut self, call: &CallExpression<'a>) {
        let (obj_chain, method_name) = callee_chain(&call.callee);

        // 1. DOM XSS Sinks: insertAdjacentHTML / document.write / eval / setTimeout("...")
        if method_name == "insertAdjacentHTML"
            && let Some(arg) = call.arguments.get(1).and_then(arg_as_expr)
            && !is_static_safe_html_expr(arg)
        {
            self.push_diag(
                "WEB_XSS_UNSAFE_INNERHTML",
                call.span.start,
                "insertAdjacentHTML() recibe HTML dinámico no sanitizado: vector crítico de XSS.",
                DiagnosticSeverity::Security,
                Some("Construya nodos DOM con createElement() + textContent o sanitice explícitamente la entrada."),
            );
        }

        if obj_chain.as_deref() == Some("document")
            && matches!(method_name.as_str(), "write" | "writeln")
        {
            self.push_diag(
                "WEB_XSS_UNSAFE_INNERHTML",
                call.span.start,
                format!("document.{method_name}() inyecta HTML sin parser seguro y bloquea el renderizado."),
                DiagnosticSeverity::Security,
                Some("Reemplace document.write por manipulación DOM segura (append/textContent)."),
            );
        }

        if obj_chain.is_none() && method_name == "eval" {
            self.push_diag(
                "JS_UNSAFE_DYNAMIC_EVAL",
                call.span.start,
                "Uso de eval(): permite ejecución arbitraria de código (XSS/RCE) e impide optimización JIT.",
                DiagnosticSeverity::Security,
                Some("Elimine eval() usando JSON.parse() o funciones tipadas explícitas."),
            );
        }

        if obj_chain.is_none()
            && matches!(method_name.as_str(), "setTimeout" | "setInterval")
            && let Some(first_expr) = call.arguments.first().and_then(arg_as_expr)
            && matches!(first_expr, Expression::StringLiteral(_) | Expression::TemplateLiteral(_))
        {
            self.push_diag(
                "JS_UNSAFE_DYNAMIC_EVAL",
                call.span.start,
                format!("{method_name}() con cadena de texto actúa como eval() implícito y viola CSP."),
                DiagnosticSeverity::Security,
                Some("Pase una referencia a función o flecha `() => { ... }` como primer argumento."),
            );
        }

        // 2. JSON.parse sin try/catch cercano
        if obj_chain.as_deref() == Some("JSON") && method_name == "parse" && self.try_depth == 0 {
            self.push_diag(
                "JS_UNGUARDED_JSON_PARSE",
                call.span.start,
                "JSON.parse() fuera de bloque try/catch: una entrada malformada lanzará SyntaxError no capturado.",
                DiagnosticSeverity::Warning,
                Some("Envuelva JSON.parse() en try { ... } catch { ... } para devolver un fallback o error controlado."),
            );
        }

        // 3. postMessage(msg, "*") y addEventListener("message", fn) sin verificar origin
        if method_name == "postMessage"
            && let Some(origin_arg) = call.arguments.get(1).and_then(arg_as_expr)
            && literal_string_value(origin_arg).as_deref() == Some("*")
        {
            self.push_diag(
                "JS_INSECURE_POSTMESSAGE",
                call.span.start,
                "postMessage(..., '*') con origen comodín: cualquier iframe/ventana maliciosa puede interceptar el mensaje.",
                DiagnosticSeverity::Security,
                Some("Especifique el targetOrigin exacto (ej. window.location.origin)."),
            );
        }

        if method_name == "addEventListener"
            && let Some(ev_arg) = call.arguments.first().and_then(arg_as_expr)
            && literal_string_value(ev_arg).as_deref() == Some("message")
            && let Some(handler_arg) = call.arguments.get(1).and_then(arg_as_expr)
        {
            let h_span = handler_arg.span();
            let handler_src = &self.source[h_span.start as usize..(h_span.end as usize).min(self.source.len())];
            if !handler_src.contains("origin") {
                self.push_diag(
                    "JS_INSECURE_POSTMESSAGE",
                    call.span.start,
                    "Listener de eventos 'message' no valida event.origin antes de procesar datos.",
                    DiagnosticSeverity::Security,
                    Some("Valide `if (event.origin !== expectedOrigin) return;` al inicio del listener."),
                );
            }
        }

        // 4. Extracción de contratos API Frontend (fetch / Request / axios / EventSource)
        if obj_chain.is_none() && method_name == "fetch"
            && let Some(url_arg) = call.arguments.first().and_then(arg_as_expr)
            && let Some(raw_path) = extract_route_path_from_expr(url_arg)
        {
            let init_expr = call.arguments.get(1).and_then(arg_as_expr);
            let method = init_expr
                .and_then(extract_method_from_init)
                .unwrap_or_else(|| "GET".to_string());
            let (line, col) = self.pos(call.span.start);
            if let Some(keys) = init_expr.and_then(extract_body_keys_from_init)
                && !keys.is_empty()
            {
                self.output.payload_calls.push(ApiPayloadCall {
                    file: self.path.clone(),
                    line,
                    col,
                    method: method.clone(),
                    raw_path: raw_path.clone(),
                    keys,
                });
            }
            self.output.api_calls.push(ApiCallSite {
                file: self.path.clone(),
                line,
                col,
                method,
                raw_path,
            });
        } else if obj_chain.as_deref() == Some("axios")
            && matches!(method_name.as_str(), "get" | "post" | "put" | "delete" | "patch")
            && let Some(url_arg) = call.arguments.first().and_then(arg_as_expr)
            && let Some(raw_path) = extract_route_path_from_expr(url_arg)
        {
            let (line, col) = self.pos(call.span.start);
            let method = method_name.to_ascii_uppercase();
            if let Some(Expression::ObjectExpression(obj)) = call.arguments.get(1).and_then(arg_as_expr) {
                let keys = extract_object_keys(obj);
                if !keys.is_empty() {
                    self.output.payload_calls.push(ApiPayloadCall {
                        file: self.path.clone(),
                        line,
                        col,
                        method: method.clone(),
                        raw_path: raw_path.clone(),
                        keys,
                    });
                }
            }
            self.output.api_calls.push(ApiCallSite {
                file: self.path.clone(),
                line,
                col,
                method,
                raw_path,
            });
        } else if obj_chain.is_none()
            && method_name == "EventSource"
            && let Some(url_arg) = call.arguments.first().and_then(arg_as_expr)
            && let Some(raw_path) = extract_route_path_from_expr(url_arg)
        {
            let (line, col) = self.pos(call.span.start);
            self.output.api_calls.push(ApiCallSite {
                file: self.path.clone(),
                line,
                col,
                method: "GET".to_string(),
                raw_path,
            });
        }

        // 5. Detección de rutas declaradas en Express / Hono / itty-router / Cloudflare Workers
        if matches!(
            method_name.as_str(),
            "get" | "post" | "put" | "delete" | "patch" | "all" | "options"
        ) && call.arguments.len() >= 2
            && let Some(router_name) = obj_chain.as_deref()
            && matches!(router_name, "app" | "router" | "api" | "server" | "hono")
            && let Some(path_expr) = call.arguments.first().and_then(arg_as_expr)
            && let Some(raw_path) = extract_route_path_from_expr(path_expr)
        {
            let (line, col) = self.pos(call.span.start);
            let m = if method_name == "all" {
                "ANY".to_string()
            } else {
                method_name.to_ascii_uppercase()
            };
            if m == "OPTIONS" {
                self.output.worker_signals.handles_options = true;
            }
            self.output.declared_routes.push(DeclaredApiRoute {
                file: self.path.clone(),
                line,
                col,
                method: m,
                raw_path,
            });
        }

        // pathname.startsWith("/api/...") en routers manuales de Workers
        if method_name == "startsWith"
            && let Some(arg0) = call.arguments.first().and_then(arg_as_expr)
            && let Some(route_str) = extract_route_path_from_expr(arg0)
            && match &call.callee {
                Expression::StaticMemberExpression(m) => is_pathname_expr(&m.object),
                _ => false,
            }
        {
            let (line, col) = self.pos(call.span.start);
            let m = self.current_method_hint.clone().unwrap_or_else(|| "ANY".to_string());
            self.output.declared_routes.push(DeclaredApiRoute {
                file: self.path.clone(),
                line,
                col,
                method: m,
                raw_path: route_str,
            });
        }

        // Header CORS o verificación OPTIONS
        for arg in &call.arguments {
            if let Some(expr) = arg_as_expr(arg)
                && let Some(s) = literal_string_value(expr)
                && s.eq_ignore_ascii_case("Access-Control-Allow-Origin")
            {
                self.output.worker_signals.uses_cors_headers = true;
            }
        }
    }
}

impl<'a, 'out> Visit<'a> for JsAstVisitor<'a, 'out> {
    fn visit_export_default_declaration(&mut self, it: &ExportDefaultDeclaration<'a>) {
        if let ExportDefaultDeclarationKind::ObjectExpression(obj) = &it.declaration {
            self.inspect_export_default_worker(obj);
            return;
        }
        walk::walk_export_default_declaration(self, it);
    }

    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        let prev_async = self.async_depth;
        if it.r#async {
            self.async_depth += 1;
        }
        walk::walk_function(self, it, flags);
        self.async_depth = prev_async;
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        let prev_async = self.async_depth;
        if it.r#async {
            self.async_depth += 1;
        }
        walk::walk_arrow_function_expression(self, it);
        self.async_depth = prev_async;
    }

    fn visit_try_statement(&mut self, it: &TryStatement<'a>) {
        self.try_depth += 1;
        self.visit_block_statement(&it.block);
        self.try_depth -= 1;

        if let Some(handler) = &it.handler {
            self.visit_catch_clause(handler);
        }
        if let Some(finalizer) = &it.finalizer {
            self.visit_block_statement(finalizer);
        }
    }

    fn visit_catch_clause(&mut self, it: &CatchClause<'a>) {
        if it.body.body.is_empty() {
            let start = (it.body.span.start as usize).min(self.source.len());
            let end = (it.body.span.end as usize).min(self.source.len());
            let slice = &self.source[start..end];
            if !slice.contains("//") && !slice.contains("/*") {
                self.push_diag(
                    "JS_EMPTY_CATCH_BLOCK",
                    it.span.start,
                    "Bloque catch vacío oculta excepciones silenciosamente.",
                    DiagnosticSeverity::Warning,
                    Some("Registre el error o manéjelo; si es intencional, documente un comentario dentro del catch."),
                );
            }
        }
        walk::walk_catch_clause(self, it);
    }

    fn visit_block_statement(&mut self, it: &BlockStatement<'a>) {
        let mut terminated = false;
        for stmt in &it.body {
            if terminated {
                let is_hoisted_or_empty = matches!(
                    stmt,
                    Statement::FunctionDeclaration(_)
                        | Statement::TSTypeAliasDeclaration(_)
                        | Statement::TSInterfaceDeclaration(_)
                        | Statement::EmptyStatement(_)
                );
                if !is_hoisted_or_empty {
                    self.push_diag(
                        "JS_UNREACHABLE_CODE",
                        stmt.span().start,
                        "Código inalcanzable tras sentencia terminadora (return/throw/break/continue).",
                        DiagnosticSeverity::Warning,
                        Some("Elimine el código muerto o revise la bifurcación lógica."),
                    );
                    break;
                }
            }

            if matches!(
                stmt,
                Statement::ReturnStatement(_)
                    | Statement::ThrowStatement(_)
                    | Statement::BreakStatement(_)
                    | Statement::ContinueStatement(_)
            ) {
                terminated = true;
            }
        }
        walk::walk_block_statement(self, it);
    }

    fn visit_expression_statement(&mut self, it: &ExpressionStatement<'a>) {
        if let Expression::CallExpression(call) = &it.expression {
            let (obj_chain, method) = callee_chain(&call.callee);

            // Llamada asíncrona obvia sin await dentro de función async (no retornada ni asignada)
            if self.async_depth > 0
                && self.in_wait_until_depth == 0
                && ((obj_chain.is_none() && method == "fetch")
                    || (matches!(method.as_str(), "json" | "text" | "arrayBuffer") && call.arguments.is_empty()))
            {
                self.push_diag(
                    "JS_UNHANDLED_PROMISE_CALL",
                    call.span.start,
                    format!("Llamada asíncrona '{method}(...)' sin `await`, retorno ni manejo en función async."),
                    DiagnosticSeverity::Warning,
                    Some("Anteponga `await` o encadene `.catch(...)` / `ctx.waitUntil(...)`."),
                );
            } else if self.in_wait_until_depth == 0
                && ((obj_chain.is_none() && method == "fetch")
                    || (method == "then" && call.arguments.len() < 2))
            {
                // Regla Oxlint `typescript/no-floating-promises`: Promise suelta sin .catch() ni manejador de rechazo
                self.push_diag(
                    "JS_FLOATING_PROMISE",
                    call.span.start,
                    format!("Promesa flotante (`{method}(...)`) sin `await`, retorno ni `.catch(...)`."),
                    DiagnosticSeverity::Warning,
                    Some("Maneje rechazos con `.catch(...)`, `await`, o márquela explícitamente con `void` si es fire-and-forget."),
                );
            }

            // En Cloudflare Workers: side effects sin await ni ctx.waitUntil()
            if self.in_worker_fetch && self.in_wait_until_depth == 0 {
                let env_prefix = format!("{}.", self.worker_env_param.as_deref().unwrap_or("env"));
                let is_cf_side_effect = (obj_chain.is_none() && method == "fetch")
                    || (obj_chain
                        .as_deref()
                        .is_some_and(|c| c.starts_with(&env_prefix))
                        && matches!(method.as_str(), "put" | "delete" | "send" | "run"));
                if is_cf_side_effect {
                    let (line, col) = self.pos(call.span.start);
                    self.output
                        .worker_signals
                        .unawaited_worker_side_effects
                        .push((method.clone(), line, col));
                }
            }
        }
        walk::walk_expression_statement(self, it);
    }

    fn visit_for_statement(&mut self, it: &ForStatement<'a>) {
        if let Some(ForStatementInit::VariableDeclaration(decl)) = &it.init
            && decl.kind == VariableDeclarationKind::Var
        {
            self.push_diag(
                "JS_LOOP_VAR_CLOSURE_BUG",
                decl.span.start,
                "Variable de bucle declarada con `var`: riesgo de captura compartida en closures/callbacks asíncronos.",
                DiagnosticSeverity::Warning,
                Some("Sustituya `var` por `let` para crear enlace por iteración."),
            );
        }
        self.loop_depth += 1;
        walk::walk_for_statement(self, it);
        self.loop_depth -= 1;
    }

    fn visit_while_statement(&mut self, it: &WhileStatement<'a>) {
        self.loop_depth += 1;
        walk::walk_while_statement(self, it);
        self.loop_depth -= 1;
    }

    fn visit_if_statement(&mut self, it: &IfStatement<'a>) {
        let prev_hint = self.current_method_hint.clone();
        if let Some(m) = extract_method_guard_from_expr(&it.test) {
            if m == "OPTIONS" {
                self.output.worker_signals.handles_options = true;
            }
            self.current_method_hint = Some(m);
        }
        self.visit_expression(&it.test);
        self.visit_statement(&it.consequent);
        self.current_method_hint = prev_hint;
        if let Some(alt) = &it.alternate {
            self.visit_statement(alt);
        }
    }

    fn visit_switch_case(&mut self, it: &SwitchCase<'a>) {
        if let Some(test) = &it.test
            && literal_string_value(test).as_deref() == Some("OPTIONS")
        {
            self.output.worker_signals.handles_options = true;
        }
        walk::walk_switch_case(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let (_, method) = callee_chain(&it.callee);
        let is_wait_until = method == "waitUntil";
        if is_wait_until {
            self.in_wait_until_depth += 1;
        }

        // Mutación de colección global en Worker (cache.set / list.push)
        if self.in_worker_fetch
            && matches!(method.as_str(), "push" | "pop" | "set" | "delete" | "clear" | "splice" | "add")
            && let Some(root) = root_ident_of_expr(&it.callee)
            && self.module_mut_vars.contains(root)
        {
            let (line, col) = self.pos(it.span.start);
            self.output
                .worker_signals
                .module_mutable_leaks
                .push((root.to_string(), line, col));
        }

        self.inspect_call_site(it);
        walk::walk_call_expression(self, it);

        if is_wait_until {
            self.in_wait_until_depth -= 1;
        }
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &it.callee {
            let name = id.name.as_str();
            if name == "Function" {
                self.push_diag(
                    "JS_UNSAFE_DYNAMIC_EVAL",
                    it.span.start,
                    "Uso de `new Function(...)`: equivalente a eval(), riesgo de ejecución arbitraria de código.",
                    DiagnosticSeverity::Security,
                    Some("Reemplace la generación dinámica de código por funciones o mapas explícitos."),
                );
            } else if name == "RegExp"
                && let Some(first) = it.arguments.first().and_then(arg_as_expr)
                && !matches!(first, Expression::StringLiteral(_) | Expression::RegExpLiteral(_))
                && self.loop_depth > 0
            {
                self.push_diag(
                    "JS_DYNAMIC_REGEXP_IN_LOOP",
                    it.span.start,
                    "Construcción de `new RegExp(dinámico)` dentro de bucle: overhead de compilación y riesgo ReDoS.",
                    DiagnosticSeverity::Performance,
                    Some("Precompile la expresión regular fuera del bucle y escape entradas no confiables."),
                );
            } else if matches!(name, "Request" | "WebSocket")
                && let Some(first) = it.arguments.first().and_then(arg_as_expr)
                && let Some(raw_path) = extract_route_path_from_expr(first)
            {
                let method = if name == "WebSocket" {
                    "WS".to_string()
                } else {
                    it.arguments
                        .get(1)
                        .and_then(arg_as_expr)
                        .and_then(extract_method_from_init)
                        .unwrap_or_else(|| "GET".to_string())
                };
                let (line, col) = self.pos(it.span.start);
                self.output.api_calls.push(ApiCallSite {
                    file: self.path.clone(),
                    line,
                    col,
                    method,
                    raw_path,
                });
            }
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        if let Expression::Identifier(obj) = &it.object {
            let env_name = self.worker_env_param.as_deref().unwrap_or("env");
            if obj.name.as_str() == env_name {
                let (line, col) = self.pos(it.span.start);
                self.output.worker_signals.env_bindings_used.push((
                    it.property.name.to_string(),
                    line,
                    col,
                ));
            }
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if let Some(key_name) = property_key_name(&it.key) {
            if key_name.eq_ignore_ascii_case("Access-Control-Allow-Origin") {
                self.output.worker_signals.uses_cors_headers = true;
            }
            if key_name == "dangerouslySetInnerHTML"
                && let Expression::ObjectExpression(obj) = &it.value
            {
                for inner in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = inner
                        && property_key_name(&p.key) == Some("__html")
                        && !is_static_safe_html_expr(&p.value)
                    {
                        self.push_diag(
                            "WEB_XSS_UNSAFE_INNERHTML",
                            p.span.start,
                            "dangerouslySetInnerHTML con HTML dinámico sin sanitizar.",
                            DiagnosticSeverity::Security,
                            Some("Sanitice con DOMPurify o use elementos JSX nativos."),
                        );
                    }
                }
            }
        }
        walk::walk_object_property(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        // 1. Auto-asignación inútil `x = x`
        if it.operator == AssignmentOperator::Assign
            && let AssignmentTarget::AssignmentTargetIdentifier(lhs_id) = &it.left
            && let Expression::Identifier(rhs_id) = &it.right
            && lhs_id.name == rhs_id.name
        {
            self.push_diag(
                "JS_SELF_ASSIGNMENT",
                it.span.start,
                format!("Auto-asignación inútil '{} = {}' (probable error de escritura o falta de `this.`).", lhs_id.name, rhs_id.name),
                DiagnosticSeverity::Error,
                Some("Verifique si faltó `this.` o el objeto destino."),
            );
        }

        // 2. Mutación de estado global en Cloudflare Worker
        if self.in_worker_fetch
            && let Some(root) = assignment_root_ident(&it.left)
            && self.module_mut_vars.contains(root)
        {
            let (line, col) = self.pos(it.span.start);
            self.output
                .worker_signals
                .module_mutable_leaks
                .push((root.to_string(), line, col));
        }

        // 3. XSS sinks en asignación directa: innerHTML / outerHTML / location.href / __proto__
        match &it.left {
            AssignmentTarget::StaticMemberExpression(mem) => {
                let prop = mem.property.name.as_str();
                if matches!(prop, "innerHTML" | "outerHTML") && !is_static_safe_html_expr(&it.right) {
                    self.push_diag(
                        "WEB_XSS_UNSAFE_INNERHTML",
                        it.span.start,
                        format!("Asignación dinámica a `.{prop}` sin escape HTML: riesgo de XSS."),
                        DiagnosticSeverity::Security,
                        Some("Use `.textContent` para texto plano o construya nodos con `document.createElement()`."),
                    );
                } else if prop == "__proto__" {
                    self.push_diag(
                        "JS_PROTOTYPE_POLLUTION_RISK",
                        it.span.start,
                        "Asignación directa a `__proto__`: riesgo de Prototype Pollution.",
                        DiagnosticSeverity::Security,
                        Some("Use `Object.create(null)` o `Map` en lugar de mutar prototipos."),
                    );
                } else if (prop == "href" || prop == "location")
                    && is_user_tainted_expr(&it.right)
                {
                    self.push_diag(
                        "WEB_OPEN_REDIRECT_OR_XSS",
                        it.span.start,
                        "Redirección dinámica usando entrada potencialmente controlada por el usuario.",
                        DiagnosticSeverity::Security,
                        Some("Valide que la URL pertenezca a rutas relativas o orígenes permitidos antes de redirigir."),
                    );
                }
            }
            AssignmentTarget::ComputedMemberExpression(mem)
                if literal_string_value(&mem.expression).as_deref() == Some("__proto__") =>
            {
                self.push_diag(
                    "JS_PROTOTYPE_POLLUTION_RISK",
                    it.span.start,
                    "Escritura sobre clave `['__proto__']`: riesgo crítico de Prototype Pollution.",
                    DiagnosticSeverity::Security,
                    Some("Valide que las claves dinámicas no sean '__proto__', 'constructor' ni 'prototype'."),
                );
            }
            _ => {}
        }

        walk::walk_assignment_expression(self, it);
    }

    fn visit_binary_expression(&mut self, it: &BinaryExpression<'a>) {
        // Detección de rutas HTTP manuales en Workers / backends JS: url.pathname === "/api/..."
        if matches!(
            it.operator,
            BinaryOperator::StrictEquality | BinaryOperator::Equality
        ) {
            let route_opt = if is_pathname_expr(&it.left) {
                extract_route_path_from_expr(&it.right)
            } else if is_pathname_expr(&it.right) {
                extract_route_path_from_expr(&it.left)
            } else {
                None
            };
            if let Some(raw_path) = route_opt {
                let (line, col) = self.pos(it.span.start);
                let m = self.current_method_hint.clone().unwrap_or_else(|| "ANY".to_string());
                self.output.declared_routes.push(DeclaredApiRoute {
                    file: self.path.clone(),
                    line,
                    col,
                    method: m,
                    raw_path,
                });
            }
        }

        // Regla: comparación débil == / != (eximiendo `x == null` / `x != null`)
        if matches!(it.operator, BinaryOperator::Equality | BinaryOperator::Inequality) {
            let involves_null = matches!(it.left, Expression::NullLiteral(_))
                || matches!(it.right, Expression::NullLiteral(_));
            if !involves_null {
                self.push_diag(
                    "JS_LOOSE_EQUALITY",
                    it.span.start,
                    "Comparación débil (`==` / `!=`) expuesta a coerción implícita de tipos.",
                    DiagnosticSeverity::Warning,
                    Some("Use igualdad estricta (`===` / `!==`), salvo comprobación intencional `== null`."),
                );
            }
        }

        walk::walk_binary_expression(self, it);
    }
}

fn map_pos(content: &str, byte_offset: usize, base_line: u32, base_col: u32) -> (u32, u32) {
    let (rel_line, rel_col) = offset_to_line_col(content, byte_offset);
    let line = base_line.saturating_add(rel_line.saturating_sub(1));
    let col = if rel_line == 1 {
        base_col.saturating_add(rel_col.saturating_sub(1))
    } else {
        rel_col
    };
    (line, col)
}

fn collect_binding_names<'a>(pat: &BindingPattern<'a>, out: &mut HashSet<String>) {
    match pat {
        BindingPattern::BindingIdentifier(id) => {
            out.insert(id.name.to_string());
        }
        BindingPattern::ObjectPattern(obj) => {
            for p in &obj.properties {
                collect_binding_names(&p.value, out);
            }
            if let Some(rest) = &obj.rest {
                collect_binding_names(&rest.argument, out);
            }
        }
        BindingPattern::ArrayPattern(arr) => {
            for elem in arr.elements.iter().flatten() {
                collect_binding_names(elem, out);
            }
            if let Some(rest) = &arr.rest {
                collect_binding_names(&rest.argument, out);
            }
        }
        BindingPattern::AssignmentPattern(ap) => {
            collect_binding_names(&ap.left, out);
        }
    }
}

fn extract_worker_env_param<'a>(expr: &Expression<'a>) -> Option<String> {
    let params = match expr {
        Expression::FunctionExpression(f) => &f.params,
        Expression::ArrowFunctionExpression(af) => &af.params,
        _ => return None,
    };
    params.items.get(1).and_then(|p| match &p.pattern {
        BindingPattern::BindingIdentifier(id) => Some(id.name.to_string()),
        _ => None,
    })
}

fn property_key_name<'a>(key: &PropertyKey<'a>) -> Option<&'a str> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str()),
        PropertyKey::StaticStringLiteral(s) => s.value.as_str(),
        _ => None,
    }
}

fn arg_as_expr<'a, 'b>(arg: &'b Argument<'a>) -> Option<&'b Expression<'a>> {
    match arg {
        Argument::SpreadElement(_) => None,
        _ => arg.as_expression(),
    }
}

fn literal_string_value<'a>(expr: &Expression<'a>) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => s.value.as_str().map(|v| v.to_string()),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            let joined: String = t
                .quasis
                .iter()
                .map(|q| {
                    q.value
                        .cooked
                        .and_then(|c| c.as_str())
                        .unwrap_or(q.value.raw.as_str())
                })
                .collect();
            Some(joined)
        }
        Expression::ParenthesizedExpression(p) => literal_string_value(&p.expression),
        _ => None,
    }
}

fn is_static_safe_html_expr<'a>(expr: &Expression<'a>) -> bool {
    match expr {
        Expression::StringLiteral(s) => s.value.as_str().is_none_or(|v| !has_dangerous_static_html(v)),
        Expression::NumericLiteral(_) | Expression::BooleanLiteral(_) | Expression::NullLiteral(_) => true,
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            let joined: String = t.quasis.iter().map(|q| q.value.raw.as_str()).collect();
            !has_dangerous_static_html(&joined)
        }
        Expression::ParenthesizedExpression(p) => is_static_safe_html_expr(&p.expression),
        _ => false,
    }
}

fn has_dangerous_static_html(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("<script") || lower.contains("javascript:") || lower.contains("onerror=") || lower.contains("onload=")
}

fn is_user_tainted_expr<'a>(expr: &Expression<'a>) -> bool {
    match expr {
        Expression::CallExpression(call) => {
            let (chain, method) = callee_chain(&call.callee);
            method == "get"
                && chain
                    .as_deref()
                    .is_some_and(|c| c.contains("params") || c.contains("search"))
        }
        Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
            if let Some(expr_mem) = expr.as_member_expression()
                && let Some(prop_name) = expr_mem.static_property_name()
                && matches!(prop_name.as_str(), Some("value" | "hash" | "search"))
            {
                return true;
            }
            false
        }
        Expression::TemplateLiteral(t) => t.expressions.iter().any(is_user_tainted_expr),
        Expression::BinaryExpression(b) => is_user_tainted_expr(&b.left) || is_user_tainted_expr(&b.right),
        _ => false,
    }
}

fn callee_chain<'a>(callee: &Expression<'a>) -> (Option<String>, String) {
    match callee {
        Expression::Identifier(id) => (None, id.name.to_string()),
        Expression::StaticMemberExpression(mem) => {
            let chain = expr_dotted_name(&mem.object);
            (chain, mem.property.name.to_string())
        }
        Expression::ChainExpression(ch) => match &ch.expression {
            ChainElement::StaticMemberExpression(mem) => {
                (expr_dotted_name(&mem.object), mem.property.name.to_string())
            }
            _ => (None, String::new()),
        },
        _ => (None, String::new()),
    }
}

fn expr_dotted_name<'a>(expr: &Expression<'a>) -> Option<String> {
    match expr {
        Expression::Identifier(id) => Some(id.name.to_string()),
        Expression::StaticMemberExpression(mem) => {
            let prefix = expr_dotted_name(&mem.object)?;
            Some(format!("{prefix}.{}", mem.property.name))
        }
        Expression::ThisExpression(_) => Some("this".to_string()),
        _ => None,
    }
}

fn root_ident_of_expr<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    match expr {
        Expression::Identifier(id) => Some(id.name.as_str()),
        Expression::StaticMemberExpression(m) => root_ident_of_expr(&m.object),
        Expression::ComputedMemberExpression(m) => root_ident_of_expr(&m.object),
        _ => None,
    }
}

fn assignment_root_ident<'a>(target: &'a AssignmentTarget<'a>) -> Option<&'a str> {
    match target {
        AssignmentTarget::AssignmentTargetIdentifier(id) => Some(id.name.as_str()),
        AssignmentTarget::StaticMemberExpression(m) => root_ident_of_expr(&m.object),
        AssignmentTarget::ComputedMemberExpression(m) => root_ident_of_expr(&m.object),
        _ => None,
    }
}

fn extract_route_path_from_expr<'a>(expr: &Expression<'a>) -> Option<String> {
    if let Some(lit) = literal_string_value(expr) {
        return normalize_candidate_route(&lit);
    }
    if let Expression::TemplateLiteral(t) = expr {
        let mut combined = String::new();
        for (idx, q) in t.quasis.iter().enumerate() {
            combined.push_str(q.value.raw.as_str());
            if idx < t.expressions.len() {
                combined.push_str("${arg}");
            }
        }
        return normalize_candidate_route(&combined);
    }
    if let Expression::BinaryExpression(b) = expr
        && b.operator == BinaryOperator::Addition
    {
        return extract_route_path_from_expr(&b.left)
            .or_else(|| extract_route_path_from_expr(&b.right));
    }
    None
}

fn normalize_candidate_route(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return None;
    }
    // Si tiene prefijo dinámico tipo `${BASE_URL}/api/...`, extraer desde la primera '/'
    let trimmed = if trimmed.starts_with("${") {
        let slash = trimmed.find('/')?;
        &trimmed[slash..]
    } else {
        trimmed
    };
    // Si es URL completa, solo tratar como contrato local si apunta a localhost/127.0.0.1
    let path_part = if let Some(idx) = trimmed.find("://") {
        let after = &trimmed[idx + 3..];
        let lower_after = after.to_ascii_lowercase();
        if !lower_after.starts_with("localhost") && !lower_after.starts_with("127.0.0.1") {
            return None;
        }
        let slash = after.find('/')?;
        &after[slash..]
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return None;
    };

    let clean = path_part.split('?').next().unwrap_or(path_part);
    let clean = clean.split('#').next().unwrap_or(clean);
    if clean.starts_with('/') && clean.len() > 1 {
        Some(clean.to_string())
    } else {
        None
    }
}

fn extract_method_from_init<'a>(expr: &Expression<'a>) -> Option<String> {
    if let Expression::ObjectExpression(obj) = expr {
        for p in &obj.properties {
            if let ObjectPropertyKind::ObjectProperty(prop) = p
                && property_key_name(&prop.key) == Some("method")
                && let Some(val) = literal_string_value(&prop.value)
            {
                return Some(val.to_ascii_uppercase());
            }
        }
    }
    None
}

fn extract_body_keys_from_init<'a>(expr: &Expression<'a>) -> Option<Vec<String>> {
    if let Expression::ObjectExpression(obj) = expr {
        for p in &obj.properties {
            if let ObjectPropertyKind::ObjectProperty(prop) = p
                && property_key_name(&prop.key) == Some("body")
            {
                match &prop.value {
                    Expression::CallExpression(call) => {
                        let (chain, method) = callee_chain(&call.callee);
                        if chain.as_deref() == Some("JSON")
                            && method == "stringify"
                            && let Some(Expression::ObjectExpression(inner)) =
                                call.arguments.first().and_then(arg_as_expr)
                        {
                            return Some(extract_object_keys(inner));
                        }
                    }
                    Expression::ObjectExpression(inner) => {
                        return Some(extract_object_keys(inner));
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

fn extract_object_keys<'a>(obj: &ObjectExpression<'a>) -> Vec<String> {
    let mut keys = Vec::new();
    for p in &obj.properties {
        if let ObjectPropertyKind::ObjectProperty(prop) = p
            && let Some(name) = property_key_name(&prop.key)
            && !keys.iter().any(|k| k == name)
        {
            keys.push(name.to_string());
        }
    }
    keys
}

fn is_pathname_expr<'a>(expr: &Expression<'a>) -> bool {
    match expr {
        Expression::StaticMemberExpression(m) => m.property.name.as_str() == "pathname",
        Expression::Identifier(id) => {
            let n = id.name.as_str();
            n == "pathname" || n == "path"
        }
        _ => false,
    }
}

fn extract_method_guard_from_expr<'a>(expr: &Expression<'a>) -> Option<String> {
    match expr {
        Expression::BinaryExpression(b) => {
            if matches!(
                b.operator,
                BinaryOperator::StrictEquality | BinaryOperator::Equality
            ) {
                if let Some(m) = literal_string_value(&b.right)
                    && matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS" | "HEAD")
                {
                    return Some(m);
                }
                if let Some(m) = literal_string_value(&b.left)
                    && matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS" | "HEAD")
                {
                    return Some(m);
                }
            }
            None
        }
        Expression::LogicalExpression(l) => {
            extract_method_guard_from_expr(&l.left).or_else(|| extract_method_guard_from_expr(&l.right))
        }
        _ => None,
    }
}

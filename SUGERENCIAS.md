# 💡 Sugerencias de Mejora para ASMLint

Buzón centralizado de mejoras, falsos positivos/negativos y nuevas reglas detectadas por agentes IA al auditar proyectos.
Estados válidos: `PENDIENTE` | `ACEPTADA` | `IMPLEMENTADA` | `DESCARTADA`

---

### [SUG-001] Actualizar schema MCP asmlint_scan para modos políglota y PE64
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-16 02:46 | **Categoría:** `mcp_cli` | **Regla:** `N/A` | **Contexto:** `asmlint_mcp_server.py`
- **Detalle / Propuesta:** El schema y descripción de asmlint_scan (y asmlint_simplify) en asmlint_mcp_server.py mencionan solo archivos .asm, aunque el binario y SKILL.md ya soportan .rs, .go, .exe y .dll. Actualizar inputSchema y descripciones ayuda a que otras IAs invoquen el MCP también para Rust, Go y PE64.

### [SUG-002] Falso positivo asm::0x0017 y asm::0x0020 en bloques core::arch::asm! de Rust (.rs)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-21 16:49 | **Categoría:** `false_positive` | **Regla:** `0x0017,0x0020` | **Contexto:** `LLM-MTU2 / src/codec/scale_field_codec.rs (Rust edition 2024)`
- **Detalle / Propuesta:** Al escanear archivos Rust (.rs) con bloques `core::arch::asm!(...)`, el extractor Rust de `asmlint` dispara sistemáticamente `asm::0x0017` sobre cualquier bloque `asm!` (incluso en el reproductor mínimo `core::arch::asm!("nop", options(nostack));`) y `asm::0x0020` adicional cuando el bloque contiene un bucle con etiquetas/saltos (p. ej. `.p2align 5` / `2:` / `sub` / `jnz 2b`), mientras que ese mismo código ensamblador escaneado de forma independiente con cabecera `section .text` pasa con `0` errores (`LINT:OK|0_ERRORS`). Mejora propuesta: que el extractor de `asm!(...)` para `.rs` inyecte contexto de sección `.text` implícito (y entorno de fragmento inline) antes de pasar las instrucciones extraídas al motor x64.

### [SUG-003] Detectar std::thread::scope o thread::spawn en bucles calientes de inferencia
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-22 00:16 | **Categoría:** `new_rule` | **Regla:** `RUST_HOT_LOOP_THREAD_SCOPE` | **Contexto:** `LLM-MTU2 / src/exec/seesaw_executor.rs (Rust)`
- **Detalle / Propuesta:** Crear std::thread::scope o std::thread::spawn por bloque/token en bucles calientes de inferencia introduce overhead de kernel y sincronizacion; recomendar un pool persistente lock-free basado en epocas (parallel_for).

### [SUG-004] Detectar store(usize::MAX) sobre atomico consumido con fetch_add(1)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-22 00:16 | **Categoría:** `new_rule` | **Regla:** `RUST_ATOMIC_STORE_MAX_FETCH_ADD_WRAP` | **Contexto:** `LLM-MTU2 / src/platform/silicon_dispatch.rs (Rust)`
- **Detalle / Propuesta:** Escribir store(usize::MAX, Ordering::Release) para cancelar un contador compartido que workers concurrentes incrementan con fetch_add(1) provoca wraparound a 0 y doble ejecucion de tareas; recomendar fetch_max(n_tasks, Ordering::AcqRel).

### [SUG-005] Extractor y Validador AST de JS embebido en Rust (`r##"..."##`)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `RUST_EMBEDDED_JS_SYNTAX` | **Contexto:** `ShoppiLand (Atmatix) / backend_rust/src/main.rs`
- **Detalle / Propuesta:** Extraer bloques JavaScript embebidos en strings raw de Rust (ej. `/api/widget.js`) y validar sintaxis con parser AST en Rust puro (`oxc_parser` o `swc`) antes de compilar para evitar widgets rotos en runtime.

### [SUG-006] Auditor Mobile-First para HTML5 y CSS3
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `WEB_MOBILE_FIRST_AUDIT` | **Contexto:** `ShoppiLand (Atmatix) / entregas/atmatix/index.html`
- **Detalle / Propuesta:** Exigir `<meta name="viewport" content="width=device-width, initial-scale=1.0">` y `overflow-x: hidden`; alertar sobre `width > 360px` fijo sin `max-width: 100%`, botones/CTAs con altura menor a `44px` y JSON-LD (GEO) mal formado.

### [SUG-007] Validador de Contratos Frontend ↔ Backend Rust
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `FULLSTACK_API_CONTRACT` | **Contexto:** `ShoppiLand (Atmatix) / app/* ↔ backend_rust/src/main.rs`
- **Detalle / Propuesta:** Cruzar todas las rutas llamadas con `fetch("/api/...")` en HTML/JS contra las rutas y métodos (`GET`, `POST`, `OPTIONS`, `HEAD`, CORS) declarados en el servidor Rust.

### [SUG-008] Escáner Anti-Fuga de Secretos y Placeholders en carpetas públicas
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `SEC_PUBLIC_SECRET_OR_PLACEHOLDER` | **Contexto:** `ShoppiLand (Atmatix) / entregas/*, app/*`
- **Detalle / Propuesta:** Bloquear archivos en rutas desplegables que contengan tokens (`AI_API_KEY`, `TELEGRAM_BOT_TOKEN`, `BRIDGE_SECRET`) o placeholders sin reemplazar (`__ATMATIX_BASE__`, `56912345678`, `TODO`).

### [SUG-009] Reglas Rust Windows-Safe (`CREATE_NO_WINDOW` y `.unwrap()` en handlers HTTP)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `RUST_WIN_SUBSYSTEM_SAFE` | **Contexto:** `ShoppiLand (Atmatix) / backend_rust/src/main.rs`
- **Detalle / Propuesta:** Alertar si `Command::new(...)` en binarios `#![windows_subsystem = "windows"]` omite `.creation_flags(CREATE_NO_WINDOW)` y detectar `.unwrap()` dentro de handlers de red (`handle_client`) que puedan tumbar el servidor ante peticiones malformadas.

### [SUG-010] Seguridad XSS en HTML/JS (`innerHTML` sin sanitizar)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `WEB_XSS_UNSAFE_INNERHTML` | **Contexto:** `ShoppiLand (Atmatix) / entregas/*, app/*`
- **Detalle / Propuesta:** Detectar asignaciones a `innerHTML` con datos dinámicos (`URLSearchParams`, inputs de usuario o respuestas de API) sin escape HTML, recomendando `textContent` o sanitización explícita.

### [SUG-011] Validador Zero-404 de Anclas, Enlaces `wa.me` y `rel="noopener"`
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `WEB_ZERO_404_LINKS` | **Contexto:** `ShoppiLand (Atmatix) / entregas/atmatix/index.html`
- **Detalle / Propuesta:** Verificar que todo `href="#id"` exista como `id="..."` en el documento, que los enlaces `wa.me/` tengan número válido (solo dígitos) y que enlaces externos con `target="_blank"` incluyan `rel="noopener"`.

### [SUG-012] Presupuesto de Rendimiento Móvil (60 fps / Peso / `defer`)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `WEB_PERF_BUDGET_60FPS` | **Contexto:** `ShoppiLand (Atmatix) / entregas/*`
- **Detalle / Propuesta:** Alertar si una página/widget supera `100 KB`, si hay scripts externos sin `defer`, o si existen `@keyframes` animando propiedades de layout (`top`/`left`/`width`) en vez de `transform`/`opacity`.

### [SUG-013] Auditor de Cloudflare Workers (`worker.js` + `wrangler.toml`)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `CF_WORKER_INTEGRITY` | **Contexto:** `ShoppiLand (Atmatix) / Cloudflare Worker atmatix-bridge`
- **Detalle / Propuesta:** Verificar manejo de `OPTIONS`/CORS, `try/catch` global para evitar errores `500` crudos, y consistencia de bindings KV (`ATMATIX_KV`) entre código y `wrangler.toml`.

### [SUG-014] Accesibilidad Esencial (A11y) en HTML
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `WEB_A11Y_ESSENTIALS` | **Contexto:** `ShoppiLand (Atmatix) / entregas/*`
- **Detalle / Propuesta:** Exigir `lang` en `<html>`, `alt` en imágenes, `aria-label`/`title` en botones con solo ícono/SVG y jerarquía de encabezados (`h1` único).

### [SUG-015] Integridad de Datos Locales (`crm.json`, `chat_logs.jsonl`, `.csv`)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `new_rule` | **Regla:** `DATA_INTEGRITY_JSON_CSV` | **Contexto:** `ShoppiLand (Atmatix) / data/*, reportes/*`
- **Detalle / Propuesta:** Validar sintaxis estricta de `crm.json`, cada línea de `chat_logs.jsonl` y codificación UTF-8 / columnas válidas en archivos `.csv` antes de importarlos.

### [SUG-016] Salida Densa LIN (`LINT:OK / LINT:FAIL`) + `--fix` para Web/Fullstack
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-24 11:44 | **Categoría:** `mcp_cli` | **Regla:** `LIN_COMPACT_WEB_AUTOFIX` | **Contexto:** `Linter-IA / asmlint`
- **Detalle / Propuesta:** Extender el formato ultracompacto de 1 línea por hallazgo y el modo `--fix` seguro a las nuevas reglas web/fullstack (`defer`, `rel="noopener"`, `overflow-x: hidden`) para máximo ahorro de tokens.
### [SUG-017] No penalizar como alta complejidad ciclomática los `match` puros de mapeo constante (tablas lookup)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-27 13:36 | **Categoría:** `false_positive` | **Regla:** `rust::COMPLEXITY_HIGH_CYCLOMATIC` | **Contexto:** `Rust (lookup tables / enum-to-str match)`
- **Detalle / Propuesta:** Un `match` donde todos los brazos son literales constantes sin guards `if` ni bloques (ej. mapeo `usize`/`enum` -> `&'static str` o constante numérica) tiene complejidad cognitiva O(1) (tabla de salto), pero el contador ciclomático suma +1 por cada brazo y dispara `COMPLEXITY_HIGH_CYCLOMATIC` (ej. 33 > 18). Mejora propuesta: contabilizar un `match` de mapeo constante puro como complejidad 1, o emitir un aviso informativo sugiriendo convertirlo a un array `const TABLE: [...]` en vez de un error bloqueante de complejidad.

### [SUG-018] Detectar `#[inline(always)]` combinado con `#[target_feature(...)]` en funciones Rust
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-27 13:36 | **Categoría:** `polyglot_rust_go` | **Regla:** `rust::INLINE_ALWAYS_WITH_TARGET_FEATURE` | **Contexto:** `Rust SIMD / AVX2 / NEON`
- **Detalle / Propuesta:** Combinar `#[inline(always)]` con `#[target_feature(enable = "avx2")]` (u otra feature SIMD) en la misma función Rust falla en compilación en toolchains modernos o puede causar código inválido si el caller no tiene habilitada la feature. Ejemplo: `#[target_feature(enable = "avx2")] #[inline(always)] unsafe fn dot(...)`. Mejora propuesta: nueva regla que detecte ambos atributos sobre la misma `fn` y sugiera reemplazar `#[inline(always)]` por `#[inline]`.

### [SUG-019] Detectar shadowing de lifetime (`E0496`) entre `impl<'a>` y métodos `fn foo<'a>` en Rust
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-27 13:36 | **Categoría:** `polyglot_rust_go` | **Regla:** `rust::SHADOWED_IMPL_LIFETIME` | **Contexto:** `Rust generics & lifetimes`
- **Detalle / Propuesta:** Declarar un método `fn helper<'a>(...)` dentro de un bloque `impl<'a> MyType<'a>` produce `E0496` (lifetime shadowed) acompañado de falsos errores en cascada `E0502`/`E0597` de borrow checker. Mejora propuesta: detectar antes de `cargo check` cuando una función asociada o método dentro de `impl<'a, ...>` redeclara un parámetro de lifetime con el mismo nombre que el del bloque `impl`, sugiriendo renombrarlo (ej. `'b`).

### [SUG-020] Aviso de presión de registros (`OP_PHI` / `OP_LOAD` en bucle) en emisores SPIR-V
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-27 13:36 | **Categoría:** `new_rule` | **Regla:** `spirv::LOOP_REGISTER_PRESSURE_HINT` | **Contexto:** `Rust / SPIR-V compute shader emitters`
- **Detalle / Propuesta:** En emisores de compute shaders SPIR-V escritos en Rust/Go/TS, declarar demasiados `OP_PHI` o emitir bloques grandes de `OP_LOAD` consecutivos dentro de un bucle `OP_LOOP_MERGE` antes de consumir los datos eleva silenciosamente la presión de registros en GPUs (Pascal/mobile/low-VRAM) y reduce la ocupación de warps degradando el ancho de banda real sin ningún warning de compilación. Mejora propuesta: regla informativa (`W`/`I`) que audite bloques entre `OP_LOOP_MERGE` y el cierre del bucle en generadores SPIR-V cuando superen un umbral configurable de `OP_PHI` (>6) o `OP_LOAD` consecutivos sin consumo (>6).

### [SUG-021] Detector estático de 'Tests Teatro' (Anti-Trampas de IA para Tests)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-28 13:17 | **Categoría:** `ai_integrity` | **Regla:** `AI_TEST_BYPASS_OR_VACUOUS,AI_TEST_EXCESSIVE_MOCKING` | **Contexto:** `Polyglot (Rust, JS/TS, Python, Go)`
- **Detalle / Propuesta:** Añadir reglas estáticas para detectar tests complacientes o 'teatro' generados por IA: (1) funciones de test sin aserciones reales (assert/expect) o con tautologías (assert!(true), expect(1).toBe(1)), (2) mocks excesivos que reemplazan el propio sistema bajo prueba (SUT), (3) tests que solo verifican ausencia de excepción sin validar estado/salida, y (4) nuevos #[ignore] / .skip / pytest.mark.skip introducidos para ocultar fallos. Inspirado en verificación estricta de código agéntico (Uncle Bob).

### [SUG-022] Subcomando 'asmlint mutate' para Mutation Testing quirúrgico en Rust
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-28 13:17 | **Categoría:** `mcp_cli` | **Regla:** `asmlint mutate / --mutate` | **Contexto:** `asmlint CLI / MCP (Rust)`
- **Detalle / Propuesta:** Agregar subcomando 'asmlint mutate' (o flag --mutate --changed) en Rust nativo aprovechando los parsers/AST existentes. Inyecta mutaciones quirúrgicas sobre archivos modificados (invertir ==/!=, </<=, negar booleanos, omitir guard clauses), ejecuta el runner de tests del proyecto (cargo test, pytest, vitest, etc.) y reporta Mutation Score + líneas exactas con mutantes sobrevivientes (indicador de tests débiles o falsos positivos de IA).

### [SUG-023] Modo '--gate' (Veredicto binario PASS/FAIL para agentes autónomos)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-28 13:17 | **Categoría:** `mcp_cli` | **Regla:** `--gate / asmlint_gate` | **Contexto:** `asmlint CLI / MCP (Rust)`
- **Detalle / Propuesta:** Agregar modo '--gate' (y tool MCP equivalente) que emita un veredicto binario PASS/FAIL combinando: 0 errores críticos de asmlint_scan, complejidad dentro de umbral, contrato .asmlint_contract.lock sin drift, --strict-verify en verde y (opcional) Mutation Score >= umbral. Devuelve salida ultracompacta para que agentes IA se autocorrijan en bucle sin revisión manual línea por línea.

### [SUG-024] Auditoría de segundo nivel HTML+JS: código muerto DOM, listeners duplicados y contratos fetch
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-11-29 15:33 | **Categoría:** `web_css_html` | **Regla:** `DEAD_CODE_DOM_JS, DUPLICATE_LISTENER_OR_TIMER, FRONTEND_BACKEND_CONTRACT` | **Contexto:** `Universal HTML+JS`
- **Detalle / Propuesta:** Al auditar archivos HTML+JS (ej. index.html), asmlint_scan detecta avisos de primer nivel (catch vacíos, transition: all), pero no detecta: 1) DEAD_CODE_DOM_JS: funciones JS declaradas sin callers ni atributos on* en HTML, o IDs $(...) sin elemento en el DOM; 2) DUPLICATE_LISTENER_OR_TIMER: addEventListener duplicados sobre el mismo selector/ID y setInterval sin clearInterval; 3) FRONTEND_BACKEND_CONTRACT: cruzar rutas fetch("/api/...") en HTML/JS contra las rutas reales del servidor en .asmlint_contract.lock.
- **Implementación:** `audit_html_js_second_level()` en `src/polyglot/web_engine.rs`. Helpers universales: `count_ident_occurrences`, `collect_dom_ids`, `extract_dom_id_refs`, `extract_add_event_listener`, `load_contract_lock_routes`, `extract_relative_fetch_paths`, `route_matches_lock`. Test: `sug_024_detects_dead_code_dom_js_and_duplicate_listener_and_timer`.


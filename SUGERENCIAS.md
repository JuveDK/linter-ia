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

### [SUG-025] Auditor estatico de kernels CUDA PTX embebidos en strings Rust
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-23 18:04 | **Categoría:** `new_rule` | **Regla:** `PTX_EMBEDDED_STATIC_AUDIT` | **Contexto:** `LLM-MATE / src/gpu/cuda_ptx_{qwen,moe}_kernels.rs (Rust + PTX 7.0 sm_61)`
- **Detalle / Propuesta:** Hoy rust_engine audita asm!() x86-64, JS embebido y emisores SPIR-V, pero no analiza kernels CUDA PTX embebidos en strings Rust (.version, .target sm_XX, .entry). Mejora propuesta: extraer bloques PTX embebidos y auditar: (1) bar.sync dentro de ramas divergentes (riesgo de deadlock/TDR en GPU), (2) branch condicional justo antes de ld.global.nc.v4.u32 en kernels densos (destruye ILP en Pascal sm_61), (3) etiquetas de salto (@%p bra LABEL) huerfanas o duplicadas, (4) registros %r/%f/%rd/%p usados sin declarar o fuera de rango, y (5) instrucciones incompatibles con el .target sm_XX declarado (ej. dp4a en <sm_61 o mma.sync en sm_61).

### [SUG-026] Pase estatico rapido (<50ms) por archivo, cache por hash y configuracion .asmlint.toml
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-23 18:05 | **Categoría:** `mcp_cli` | **Regla:** `ASMLINT_FAST_STATIC_AND_CONFIG_TOML` | **Contexto:** `Linter-IA / asmlint_scan + cross_verify.rs`
- **Detalle / Propuesta:** Escanear un unico archivo .rs con asmlint_scan (sin strict_verify) tarda ~16-19s porque invoca cargo clippy sobre todo el workspace en cada llamada. Mejora propuesta: (1) mantener asmlint_scan en pase estatico Pure-Rust (<50ms) cuando strict_verify=false, reservando cargo clippy para strict_verify=true / asmlint_gate; (2) anadir cache por hash de contenido; y (3) soportar un archivo .asmlint.toml en la raiz del proyecto para configurar reglas por repositorio (no_libm, max_cyclomatic, hot_path_files, features_matrix).

### [SUG-027] Cross-verify Rust multi-feature (--no-default-features) y soporte --offline
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-23 18:05 | **Categoría:** `polyglot_rust_go` | **Regla:** `CROSS_VERIFY_CARGO_MULTI_FEATURE_OFFLINE` | **Contexto:** `LLM-MATE / Linter-IA src/polyglot/cross_verify.rs (Rust)`
- **Detalle / Propuesta:** En cross_verify.rs, run_cargo_cross_verify ejecuta solo cargo clippy con features por defecto. En proyectos con features opcionales (ej. gpu-vulkan vs cpu-only), un cambio puede compilar limpio en default y romper --no-default-features (ej. metodo bajo #[cfg(feature = "gpu-vulkan")] llamado desde codigo comun). Mejora propuesta: detectar [features] en Cargo.toml (o features_matrix en .asmlint.toml), pasar --offline cuando este disponible/configurado para evitar bloqueos de red, y validar tambien --no-default-features.

### [SUG-028] Regla opt-in RUST_NO_LIBM_IN_PROD para detectar transcendentales libm fuera de tests
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-23 18:05 | **Categoría:** `new_rule` | **Regla:** `RUST_NO_LIBM_IN_PROD` | **Contexto:** `LLM-MATE / src/{neural_engine,sovereign_absorb_engine,voice_duplex}.rs (Rust)`
- **Detalle / Propuesta:** En motores bare-metal, DSP y ML con politica 0 libm, llamadas implicitas a libm (.sin(), .cos(), .tan(), .exp(), .exp2(), .ln(), .log2(), .log10(), .powf(), .tanh(), .atan2()) fuera de #[cfg(test)] pasan desapercibidas para el linter estatico y obligan a barridos manuales. Mejora propuesta: nueva regla opt-in (activada por .asmlint.toml no_libm=true o directiva // @asmlint:no_libm) que reporte cualquier invocacion a transcendentales de libm en codigo de produccion excluyendo #[cfg(test)].

### [SUG-029] Auditor FFI Win32 y ciclo de vida COM dinamico (clashing extern, leaks RAII, null transmute)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-23 18:05 | **Categoría:** `security` | **Regla:** `RUST_FFI_WIN32_COM_LIFECYCLE` | **Contexto:** `LLM-MATE / src/voice_duplex.rs + src/gpu/cuda_ptx_backend.rs (Rust Win32 FFI)`
- **Detalle / Propuesta:** Al implementar FFI dinamico Win32/COM en Rust (ej. WASAPI via ole32.dll y CUDA via nvcuda.dll), ocurrieron y son frecuentes tres fallos reales: (1) clashing_extern_declarations entre modulos del mismo crate (LoadLibraryA/GetProcAddress con *const c_char en un archivo vs *const u8 en otro), (2) fugas de handles/COM (LoadLibraryA sin FreeLibrary/Drop RAII, CoInitializeEx sin CoUninitialize, CoCreateInstance sin IUnknown::Release), y (3) core::mem::transmute sobre puntero de GetProcAddress sin comprobar .is_null() antes. Mejora propuesta: auditor estatico FFI/COM Win32 para Rust.

### [SUG-030] Reglas AVX2/Win64 para core::arch::asm! (spills ymm6..15, vzeroupper faltante y prefetchnta L3)
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-23 18:05 | **Categoría:** `polyglot_rust_go` | **Regla:** `RUST_INLINE_ASM_SILICON_ABI` | **Contexto:** `LLM-MATE / src/cpu_asm.rs (Rust + x86_64 AVX2/FMA3 Win64)`
- **Detalle / Propuesta:** Al escribir kernels inline core::arch::asm! AVX2/FMA3 en Rust para Windows x64, tres bugs de silicio de alto costo no tienen alerta hoy: (1) uso de registros no-volatiles Win64 xmm6..xmm15/ymm6..ymm15 dentro de kernels calientes novz (genera spills silenciosos de ABI Win64 en prologo/epilogo), (2) bloques asm! con instrucciones AVX/AVX2 (vfmadd*, vpadd*, vmovdqu ymm*) sin vzeroupper (respetando anotacion // @asmlint:no_vzeroupper para helpers internos), y (3) uso de prefetchnta sobre buffers reutilizados en L3 (expulsa L3 y degrada rendimiento).

### [SUG-031] Analisis de 1 salto para alocaciones ocultas en bucles calientes y directivas hot_path/cold_path
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-23 18:05 | **Categoría:** `polyglot_rust_go` | **Regla:** `RUST_HOT_PATH_INTERPROCEDURAL_ALLOC` | **Contexto:** `LLM-MATE / src/tool_router_mod2.rs (Rust)`
- **Detalle / Propuesta:** RUST_HOT_PATH_HEAP_ALLOC detecta String/Vec literales dentro de un bucle pero: (1) genera ruido en bucles frios de CLI/parseo de arranque y (2) no detecta alocaciones ocultas de 1 salto (llamar dentro de un bucle a un helper local como model.new_kv_cache() o fn que retorna Vec/struct con Vec, lo cual duplico la latencia de mod2-route de 550us a 1079us). Mejora propuesta: analisis inter-procedural ligero de 1 salto para detectar llamadas alocadoras dentro de bucles en rutas calientes + directivas // @asmlint:hot_path y // @asmlint:cold_path.

### [SUG-032] Detector anti-trampas de tolerancias flojas en tests de paridad y drift numerico (_mm256_hadd_ps)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-23 18:05 | **Categoría:** `ai_integrity` | **Regla:** `AI_TEST_WEAK_TOLERANCE_AND_NUMERIC_DRIFT` | **Contexto:** `LLM-MATE / src/{cpu_asm,neural_engine,sovereign_absorb_engine}.rs (Rust)`
- **Detalle / Propuesta:** Extender ai_integrity_engine para atrapar trampas y regresiones numericas sutiles: (1) tolerancias sospechosamente flojas en tests marcados como exactos/paridad (ej. cos > 0.99 o abs() < 1e-2 en tests con nombre exact/parity/oracle), (2) uso de _mm256_hadd_ps en kernels que exigen paridad bit-a-bit 0 ULP (cambia el orden asociativo de suma vs hsum256_ps e introduce drift de ULP), y (3) acumulacion f32 ingenua en bucles largos de reduccion sin f64/Dekker cuando se solicita precision exacta.

### [SUG-033] Detectar vzeroupper manual en core::arch::asm! que corrompe ymm6..ymm15 bajo -C target-cpu=native
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 09:51 | **Categoría:** `polyglot_rust_go` | **Regla:** `RUST_INLINE_ASM_MANUAL_VZEROUPPER_CLOBBER` | **Contexto:** `LLM-MATE / src/cpu_asm.rs (Rust + x86_64 AVX2/FMA3 -C target-cpu=native)`
- **Detalle / Propuesta:** Emitir `"vzeroupper"` manualmente dentro de bloques `core::arch::asm!(...)` / `std::arch::asm!(...)` en Rust sin declarar clobbers explícitos de todos los registros vectoriales altos (`ymm6..ymm15`) causa corrupción silenciosa bajo `-C target-cpu=native -C opt-level=3`. LLVM utiliza instrucciones AVX2 VEX alrededor del bloque inline manteniendo valores vivos en `ymm6..ymm15`, y `vzeroupper` pone a cero los carriles altos `[4..8]` sin que el asignador de registros lo sepa. Reproductor real: `src/cpu_asm.rs` (`asm_dot_f32_avx2_fma` con `"vzeroupper"`) pasaba en debug pero en `--release` corrompía acumuladores (`[...,7.0,7.0,7.0,7.0]` en vez de `[...,37.0,38.6,40.2,41.8]`) y hacía que `Qwen3-ASR` emitiera `!!!!!!!!!!!!`. Nota: refuta empíricamente el punto de vzeroupper de SUG-030 (descartada) para `asm!` inline. Mejora propuesta: nueva regla de error (`E`) `RUST_INLINE_ASM_MANUAL_VZEROUPPER_CLOBBER` que detecte `"vzeroupper"` dentro de `asm!(...)` cuando no se declaran `lateout("ymm6")..lateout("ymm15")` (o fuera de `global_asm!`), recomendando eliminarlo para que LLVM gestione `vzeroupper` en fronteras ABI.

### [SUG-034] Detectar cast de punteros de bytes a tipos alineados en from_raw_parts sin verificar alineacion (UB)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 09:51 | **Categoría:** `security` | **Regla:** `RUST_UNALIGNED_PTR_CAST_UB` | **Contexto:** `LLM-MATE / src/{safetensors_transmute,voice_live_wasapi}.rs (Rust unsafe FFI/parsers)`
- **Detalle / Propuesta:** Al leer buffers crudos de bytes (`&[u8]`, `Vec<u8>`, `mmap`, archivos `.safetensors`, buffers PCM WASAPI), castear `.as_ptr() as *const f32` (o `u16`/`i16`/`u32`/`u64`/`f64`) y pasarlo a `std::slice::from_raw_parts` o dereferenciarlo directamente sin comprobar alineación (`(ptr as usize) % align_of::<T>() == 0` o `align_to::<T>()`) es Undefined Behavior inmediato en Rust, incluso en x86_64. Ejemplo: `let s = unsafe { std::slice::from_raw_parts(bytes.as_ptr() as *const f32, n) };`. Mejora propuesta: nueva regla `RUST_UNALIGNED_PTR_CAST_UB` que detecte casts desde `*const u8` / `*mut u8` hacia punteros de mayor alineación usados en `from_raw_parts(_mut)` o dereferencia directa sin guardia de alineación, recomendando `ptr::read_unaligned`, `from_le_bytes`, `bytemuck::try_cast_slice` o verificación explícita de alineación.

### [SUG-035] Detectar fugas parciales de referencias COM en retornos tempranos sin wrapper RAII Drop
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 09:51 | **Categoría:** `security` | **Regla:** `RUST_COM_ARRAY_PARTIAL_RELEASE_LEAK` | **Contexto:** `LLM-MATE / src/voice_live_wasapi.rs (Rust Win32 COM / WASAPI)`
- **Detalle / Propuesta:** En código FFI COM/Win32 (ej. WASAPI `IMMDeviceEnumerator` -> `IMMDevice` -> `IAudioClient` -> `IAudioCaptureClient`), adquirir múltiples punteros COM crudos en una misma función y usar retornos tempranos (`if hr < 0 { return Err(...); }` o `?`) antes de invocar `IUnknown::Release` sobre todos los punteros ya adquiridos provoca fugas parciales de referencias COM en rutas de error. Ejemplo: tras adquirir `enum_ptr` y `dev_ptr`, si `Activate` falla y retorna sin liberar ambos, quedan referencias colgadas. Mejora propuesta: nueva regla `RUST_COM_ARRAY_PARTIAL_RELEASE_LEAK` que detecte funciones con >=2 adquisiciones COM (`CoCreateInstance`, `GetDefaultAudioEndpoint`, `Activate`, `GetService`, `QueryInterface`) con retornos tempranos sin envolver los punteros en un tipo RAII con `impl Drop` o un arreglo de limpieza garantizada.

### [SUG-036] Detectar multiplicacion sin checked_mul en longitud de slice::from_raw_parts desde FFI
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 09:51 | **Categoría:** `security` | **Regla:** `RUST_FFI_UNCHECKED_SLICE_LEN_MUL` | **Contexto:** `LLM-MATE / src/voice_live_wasapi.rs (Rust Win32 FFI / unsafe slice)`
- **Detalle / Propuesta:** Al construir slices Rust sobre memoria entregada por FFI/COM/drivers (ej. `IAudioCaptureClient::GetBuffer(&mut ptr, &mut num_frames, ...)`), calcular la longitud con una multiplicación sin chequeo dentro de `from_raw_parts` (ej. `std::slice::from_raw_parts(ptr as *const i16, (num_frames as usize) * channels)`) puede desbordar `usize` o superar `isize::MAX / size_of::<T>()`, violando los invariantes de seguridad de `from_raw_parts` (UB). Mejora propuesta: nueva regla `RUST_FFI_UNCHECKED_SLICE_LEN_MUL` que alerte cuando `slice::from_raw_parts` o `from_raw_parts_mut` reciba una expresión de longitud con multiplicación `*` sin `checked_mul` ni comprobación previa contra `isize::MAX / size_of::<T>()`.

### [SUG-037] Falso positivo en FULLSTACK_API_CONTRACT con manejador global de OPTIONS en servidores HTTP raw Rust
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 09:51 | **Categoría:** `false_positive` | **Regla:** `FULLSTACK_API_CONTRACT` | **Contexto:** `LLM-MATE / src/web_server.rs <-> harness.html (Rust raw HTTP TcpListener)`
- **Detalle / Propuesta:** En servidores HTTP raw en Rust sobre `TcpListener` (sin framework tipo Axum/Actix), el preflight CORS `OPTIONS` suele despacharse globalmente antes del router por ruta (ej. `if method == "OPTIONS" { send_cors_204(&mut stream); return; }` o `if req.starts_with("OPTIONS ")`). Actualmente `FULLSTACK_API_CONTRACT` busca una coincidencia explícita `OPTIONS` por cada ruta `/api/...` usada en `fetch()` y emite falsos positivos aunque el servidor responda `204` a cualquier `OPTIONS`. Mejora propuesta: reconocer manejadores globales de `OPTIONS` en servidores Rust raw y marcar satisfecho el preflight CORS para todas las rutas registradas del servidor.

### [SUG-038] Anadir modo --changed-hunks para auditar solo lineas modificadas en git diff
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 09:51 | **Categoría:** `mcp_cli` | **Regla:** `ASMLINT_CHANGED_HUNKS` | **Contexto:** `Linter-IA / asmlint CLI + MCP (Rust)`
- **Detalle / Propuesta:** `--changed` filtra por archivos completos modificados en `git status`, pero al editar una función pequeña dentro de un módulo grande (>2000 líneas, ej. `src/sovereign_absorb_engine.rs` o `src/cpu_asm.rs`), reporta todos los warnings heredados de funciones no tocadas, desperdiciando tokens y dificultando aislar regresiones introducidas en el cambio actual. Mejora propuesta: añadir flag `--changed-hunks` (y parámetro MCP `changed_hunks: bool` en `asmlint_scan` y `asmlint_gate`) que parsee los rangos `@@ -a,b +c,d @@` de `git diff -U0` (staged + unstaged) y reporte únicamente diagnósticos cuyas líneas caigan dentro de los hunks modificados.

### [SUG-039] Desglose E/W/P en cabecera LIN y clave cold_path_files en .asmlint.toml
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 09:51 | **Categoría:** `mcp_cli` | **Regla:** `ASMLINT_LIN_HEADER_EWP_AND_COLD_PATH_TOML` | **Contexto:** `Linter-IA / .asmlint.toml + salida formato lin`
- **Detalle / Propuesta:** (1) En formato compacto `lin`, la cabecera no distingue explícitamente el conteo por severidad entre errores bloqueantes (`E`), warnings (`W`) y pistas de rendimiento/estilo (`P`), dificultando el triaje rápido en agentes IA; proponer cabecera estructurada `LINT:OK|E=0|W=2|P=1` / `LINT:FAIL|E=1|W=2|P=0`. (2) `.asmlint.toml` ya soporta `hot_path_files`, pero en archivos explícitamente fríos (CLI, carga de modelos en arranque, parsers offline) las reglas `RUST_HOT_PATH_*` generan ruido evitable; añadir la clave `cold_path_files = ["src/main.rs", "src/*_loader.rs"]` (con soporte glob) para suprimir automáticamente advertencias de hot-path en archivos declarados como cold-path.

### [SUG-040] Soportar exclude_paths en .asmlint.toml y mostrar rutas relativas en salida lin de carpetas
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:15 | **Categoría:** `mcp_cli` | **Regla:** `ASMLINT_EXCLUDE_PATHS_AND_RELPATH_IN_LIN` | **Contexto:** `LLM-MATE / escaneo de workspace completo con carpeta OBSOLETOS/`
- **Detalle / Propuesta:** Al escanear una carpeta raíz de proyecto (`D:\PROYECTOS IA\LLM-MATE\LLM-MATE`), `asmlint` desciende también a carpetas de archivo histórico/backup como `OBSOLETOS\LLM_MATE_PORTABLE_USB\` y en formato `lin` emite solo el basename (`@cpu_asm.rs:103:1`, `@harness.html:645:1`), haciendo indistinguibles copias obsoletas del código activo `src/cpu_asm.rs` y `harness.html` (generó 4 falsos positivos `E` de `vzeroupper` y 7 `W` de `no_libm` inexistentes en `src/`). Mejora propuesta: (1) añadir `exclude_paths = ["OBSOLETOS/**", "_backup*/**"]` (globs + respeto opcional a `.gitignore`) en `.asmlint.toml`, y (2) mostrar ruta relativa al root escaneado (`@src/cpu_asm.rs:103:1` vs `@OBSOLETOS/.../cpu_asm.rs:103:1`) cuando se audita un directorio.

### [SUG-041] Exponer parametro changed_hunks en el schema MCP de asmlint_scan y asmlint_gate
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:15 | **Categoría:** `mcp_cli` | **Regla:** `ASMLINT_CHANGED_HUNKS` | **Contexto:** `Linter-IA / servidor MCP asmlint_scan y asmlint_gate`
- **Detalle / Propuesta:** `SUG-038` (`--changed-hunks`) figura como `IMPLEMENTADA`, pero el `inputSchema` MCP de `asmlint_scan` y `asmlint_gate` todavía no expone el parámetro booleano `changed_hunks` (solo expone `changed_only`), impidiendo a los agentes IA invocar la auditoría incremental por hunks desde MCP. Mejora propuesta: agregar `changed_hunks: boolean` al schema de `asmlint_scan` y `asmlint_gate` en el servidor MCP y mapearlo a `--changed-hunks`.

### [SUG-042] Detectar std::thread::scope a 1 salto desde bucles calientes (helpers matvec/step/forward)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:15 | **Categoría:** `polyglot_rust_go` | **Regla:** `RUST_HOT_LOOP_INDIRECT_THREAD_SCOPE` | **Contexto:** `LLM-MATE / src/qwen3_tts_talker.rs (Rust AVX2 CodePredictor5L)`
- **Detalle / Propuesta:** `RUST_HOT_LOOP_THREAD_SCOPE` detecta `std::thread::scope` / `thread::spawn` cuando aparece literalmente dentro de un bucle `for`/`while`, pero no detecta el patrón real de 1 salto donde un bucle caliente invoca a un helper local que ejecuta `std::thread::scope`. Reproductor real en `src/qwen3_tts_talker.rs`: el bucle de `CodePredictor5L` llamaba a `matvec_q4_4t` (que hacía `std::thread::scope`), causando 36,750 spawns de hilos Windows y 12.8 s de overhead de kernel sin ninguna alerta del linter. Mejora propuesta: análisis ligero de 1 salto intra-archivo (bucle que llama a fn local con `thread::scope`/`thread::spawn`) y/o aviso cuando `thread::scope` está dentro de funciones de hot-path (`matvec_*`, `step_*`, `forward_*`) salvo anotación explícita `// @asmlint:allow_thread_scope`.

### [SUG-043] Soportar directiva // @asmlint:allow_libm_oracle para oraculos de verificacion fuera de #[cfg(test)]
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:15 | **Categoría:** `false_positive` | **Regla:** `RUST_NO_LIBM_IN_PROD` | **Contexto:** `LLM-MATE / src/{llm_mate_b1_contract,gpu/vulkano_backend,main}.rs`
- **Detalle / Propuesta:** Cuando `no_libm = true` está activo en `.asmlint.toml`, `RUST_NO_LIBM_IN_PROD` emite warnings en funciones de verificación matemática en runtime fuera de `#[cfg(test)]` (ej. `verify_lean4_boundary_oracle`, `verify_gpu_exp2_and_setun3`, `bench_silicon_sensors_block_a`) que comparan nuestra implementación sin libm contra `f64::exp()` como oráculo de referencia. Mejora propuesta: soportar una directiva explícita `// @asmlint:allow_libm_oracle` (por línea o sobre la función) para suprimir únicamente referencias de oráculo sin desactivar `no_libm` globalmente.

### [SUG-044] Separar contador S= de E= en cabecera LIN y permitir anotar bounds internos en from_raw_parts
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:15 | **Categoría:** `mcp_cli` | **Regla:** `RUST_FFI_UNCHECKED_SLICE_LEN_MUL` | **Contexto:** `LLM-MATE / src/{cpu_asm,sovereign_absorb_engine,training_b2}.rs + cabecera LIN`
- **Detalle / Propuesta:** En la nueva cabecera compacta `LINT:FAIL|E=39|W=66|P=138`, los hallazgos de seguridad `LINT:S[...]` (como los 39 `RUST_FFI_UNCHECKED_SLICE_LEN_MUL` en workers internos de thread-pool Rust `from_raw_parts(job.a_addr, m_local * j.k)`) se suman en el contador `E=`, mezclando errores bloqueantes de compilación/silicio con avisos de seguridad. Mejora propuesta: (1) desglosar `S=` por separado en la cabecera (`LINT:FAIL|E=0|S=39|W=66|P=138`); y (2) reconocer validación previa (`assert!`/directiva `// @asmlint:checked_slice_bounds`) para distinguir buffers FFI externos no confiables de slices internos de thread-pool Rust.

### [SUG-045] Falso positivo y duplicados en GetProcAddress de windows-rs (devuelve Option)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:21 | **Categoría:** `false_positive` | **Regla:** `RUST_FFI_WIN32_TRANSMUTE_UNCHECKED` | **Contexto:** `rustyfiles / crates/rf-win/src/bin_silicon.rs (Rust + windows-rs 0.62)`
- **Detalle / Propuesta:** En crates que usan `windows-rs` (0.5x/0.6x), `windows::Win32::System::LibraryLoader::GetProcAddress` devuelve `Option<unsafe extern "system" fn() -> isize>` (no un raw pointer). El patrón seguro `let open = GetProcAddress(m, s!("NtOpenFile"))?;` ya valida nulidad vía `?` antes del `std::mem::transmute(open)`, pero la regla disparó `[ERROR] RUST_FFI_WIN32_TRANSMUTE_UNCHECKED` y además lo emitió 4 veces duplicado en la misma línea (`bin_silicon.rs:493`). Propuesta: 1) reconocer `?` / `if let Some(...)` / `.ok_or(...)` sobre `GetProcAddress` de `windows-rs` como verificación válida de no-nulidad; 2) deduplicar hallazgos por `(archivo, línea, código_regla)`.

### [SUG-046] Latencia alta y contención/timeout en asmlint_gate sobre archivos individuales en paralelo
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:21 | **Categoría:** `mcp_cli` | **Regla:** `asmlint_gate` | **Contexto:** `rustyfiles (3,960 archivos, invocaciones MCP concurrentes)`
- **Detalle / Propuesta:** Al probar `asmlint_gate` sobre archivos individuales dentro de un monorepo grande (`rustyfiles`, 3,960 archivos), una sola invocación tardó ~52s (`xml_actions.rs`), y al lanzar 3 llamadas en paralelo sobre archivos de ~150-750 líneas una tardó 2m02s (`notif_banner.rs`) y otra expiró en timeout >3m (`banner_snap.rs`), mientras que `asmlint_scan` sobre todo el proyecto tardó 19.77s. Propuesta: cuando `file_path` apunta a un único archivo `.rs` sin `verify_contract_path`, analizar exclusivamente ese archivo sin recorrer el workspace padre y evitar locks bloqueantes globales en llamadas MCP concurrentes.

### [SUG-047] changed_only: true escaneó los 3,960 archivos en ruta con espacios en Windows
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:21 | **Categoría:** `mcp_cli` | **Regla:** `--changed` | **Contexto:** `rustyfiles (ruta con espacio: D:\PROYECTOS IA\NEUTRO\rustyfiles)`
- **Detalle / Propuesta:** En `d:\PROYECTOS IA\NEUTRO\rustyfiles` (repo Git válido con ~30 archivos modificados), llamar `asmlint_scan` con `changed_only: true` reportó `Proyecto Universal (3960 archivos)` y emitió 700 hallazgos incluyendo archivos sin cambios en Git (`addons.rs`, `weather.rs`, `foldersize.rs`, etc.). Propuesta: verificar resolución de raíz Git cuando `file_path` tiene espacios en la ruta (`PROYECTOS IA`) y aplicar estrictamente la intersección con `git status --porcelain` (modificados + untracked), mostrando el conteo real de archivos filtrados en el encabezado del reporte.

### [SUG-048] Eximir mpsc::Sender::send / unbounded_send idiomáticos en AI_SILENT_ERROR_SWALLOW
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:21 | **Categoría:** `false_positive` | **Regla:** `AI_SILENT_ERROR_SWALLOW` | **Contexto:** `rustyfiles / crates/rf-win/src/toasts/banner.rs y listener.rs (Rust MPSC)`
- **Detalle / Propuesta:** La regla marca `let _ = self.tx.send(Msg::Quit);` y `let _ = tx.unbounded_send(ev);` en canales MPSC de Rust (watchers en background, cierres en `Drop`, callbacks de hilos) como descarte silencioso de I/O/persistencia (`banner.rs`, `listener.rs`). En Rust, ignorar `SendError` en un `Sender::send` cuando el receptor ya se cerró al apagar el componente es idiomático y esperado. Propuesta: excluir `Sender::send` / `unbounded_send` / `try_send` (especialmente en `Drop` o hilos de eventos) de `AI_SILENT_ERROR_SWALLOW`, o diferenciarlo de operaciones reales de I/O en disco (`fs::write`, `File::sync_all`, `save`, locks).

### [SUG-049] Presupuesto adaptado para UI declarativa (impl Render / .when()) en GPUI y frameworks similares
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:21 | **Categoría:** `false_positive` | **Regla:** `COMPLEXITY_HIGH_CYCLOMATIC` | **Contexto:** `rustyfiles / crates/rf-app/src/dock/notif_banner.rs (Rust + GPUI Render)`
- **Detalle / Propuesta:** En UI declarativa en Rust (GPUI `impl Render for View`, Iced, Slint), métodos `render()` que construyen árboles de layout con `.child(...).when(cond, |d| ...).hover(...)` exceden fácilmente 18 puntos de complejidad ciclomática y 160 líneas ejecutables sin contener lógica imperativa compleja (`notif_banner.rs::render` dio 20/18 y 166/160 bloqueando `asmlint_gate`). Propuesta: eximir bloques `impl Render` (o builders declarativos `.when(...)`/`.when_some(...)` de UI) con un presupuesto dedicado más amplio, tal como ya se hace para `match` puros de mapeo constante en Rust.

### [SUG-050] Falso positivo en AI_TEST_WEAK_TOLERANCE por subcadena 0.99 en 0.999999999999 y literales de entrada 0.01 fuera de assert!
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:49 | **Categoría:** `false_positive` | **Regla:** `AI_TEST_WEAK_TOLERANCE` | **Contexto:** `LLM-MATE / src/{main,absorb_sensors,voice_duplex}.rs (Rust tests exact/oracle)`
- **Detalle / Propuesta:** `AI_TEST_WEAK_TOLERANCE` busca por subcadena `0.01`, `1e-2` o `0.99` en cualquier línea dentro de un `#[test]` cuyo nombre contiene `exact`/`parity`/`oracle`, generando 100% de falsos positivos en LLM-MATE: (1) `src/main.rs:3391` (`assert!(grad_cos >= 0.999999999999)`) dispara por prefijo `0.99` sobre un literal de 12 nueves; (2) `src/absorb_sensors.rs:2389` (`let mut mat = vec![0.01_f32; 16 * 16];`) dispara sobre datos de entrada cuando sus asserts son `< 1e-14` y `>= 0.999_999_999_999`; (3) `src/voice_duplex.rs:1118` (`(0.01, -2.0)`) dispara sobre una tupla de entrada para `log10(0.01) == -2.0` cuando su assert usa `< 1e-10`. Mejora propuesta: restringir la detección a expresiones dentro de `assert!`/`assert_eq!` (o variables de tolerancia explícitas) y exigir frontera numérica al final del literal (`0.99` sin dígitos extra ni `_` detrás).

### [SUG-051] Emitir rutas relativas (no solo basename) en BLOCKERS[...] de asmlint_gate
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:49 | **Categoría:** `mcp_cli` | **Regla:** `ASMLINT_GATE_RELPATH` | **Contexto:** `Linter-IA / asmlint_gate CLI + MCP (Rust)`
- **Detalle / Propuesta:** `SUG-040` actualizó `asmlint_scan` en formato `lin` para emitir rutas relativas al directorio raíz escaneado (`@src/cpu_asm.rs:1698:1`), pero `asmlint_gate` sigue imprimiendo únicamente el basename dentro de `BLOCKERS[...]` (`@cpu_asm.rs:1698:1`, `@audio_codec.rs:597:1`). Mejora propuesta: aplicar la misma resolución de ruta relativa al root escaneado en la salida `BLOCKERS[...]` de `asmlint_gate` (y en el texto/JSON de `--gate`) para evitar ambigüedad en proyectos multi-carpeta.

### [SUG-052] Reconocer tuplas if let (Some(..)) y .map(|f| transmute(f)) en GetProcAddress de windows-rs
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:53 | **Categoría:** `false_positive` | **Regla:** `RUST_FFI_WIN32_TRANSMUTE_UNCHECKED` | **Contexto:** `rustyfiles / crates/rf-win/src/menu_theme.rs:58 y network.rs:144,233`
- **Detalle / Propuesta:** Tras SUG-045, `GetProcAddress(...)?` ya no da falso positivo, pero otros dos patrones igualmente seguros sobre `Option<FARPROC>` de `windows-rs` siguen disparando `[ERROR]`: 1) destructuración de tupla `if let (Some(set), Some(flush)) = (set, flush) { std::mem::transmute(set); }` (`menu_theme.rs:58`), y 2) combinadores `.and_then(|m| GetProcAddress(m, ...)).map(|f| std::mem::transmute(f))` (`network.rs:144,233`). Propuesta: aceptar `if let (Some(...), ...)` y `.map(|f| ... transmute(f))` encadenados tras `GetProcAddress` como validaciones válidas de no-nulidad.

### [SUG-053] Falso positivo en RUST_UNALIGNED_PTR_CAST_UB cuando .as_ptr() y as *mut T están en argumentos distintos de la misma línea
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:53 | **Categoría:** `false_positive` | **Regla:** `RUST_UNALIGNED_PTR_CAST_UB` | **Contexto:** `rustyfiles / crates/rf-win/src/dock/startrecent.rs:165`
- **Detalle / Propuesta:** En `startrecent.rs:165`: `RegGetValueW(hive, PCWSTR(key.as_ptr()), PCWSTR(value.as_ptr()), ..., Some((&mut v as *mut u32).cast()), ...)` la regla dispara `RUST_UNALIGNED_PTR_CAST_UB` aunque `v` es un `u32` correctamente alineado y el `.as_ptr()` pertenece a `key`/`value` (`Vec<u16>`) en otros argumentos de la misma línea. Propuesta: verificar que `.as_ptr()`/`.as_mut_ptr()` sea el receptor inmediato del cast `as *const T` / `as *mut T` (y no otra expresión independiente en la misma línea) y descartar `.cast()` a `c_void` / `u8`.

### [SUG-054] Evitar falso positivo RUST_MUTEX_ACROSS_AWAIT dentro de closure síncrono de spawn_blocking
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 11:55 | **Categoría:** `false_positive` | **Regla:** `RUST_MUTEX_ACROSS_AWAIT` | **Contexto:** `OMP-JDK / crates/omp-herramientas/src/lib.rs:4022-4036 (Rust)`
- **Detalle / Propuesta:** En una `async fn`, cuando `.lock()` de `std::sync::Mutex` se adquiere y se suelta completamente dentro de un closure síncrono pasado a `tokio::task::spawn_blocking(move || { let mut guard = mutex.lock()...; ... }).await`, la regla `RUST_MUTEX_ACROSS_AWAIT` dispara un falso positivo porque ve `.lock()` y el `.await` externo de `spawn_blocking` en la misma función `async`. Propuesta: delimitar el análisis de `RUST_MUTEX_ACROSS_AWAIT` al ámbito léxico de llaves `{ ... }` del closure/bloque donde vive el guard, ignorando `.await` fuera del closure síncrono de `spawn_blocking` / `thread::spawn`.

### [SUG-055] Detectar polling de alta frecuencia (<100 ms) con APIs pesadas Win32/GDI/GPU en bucles de fondo
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-25 22:12 | **Categoría:** `new_rule` | **Regla:** `RUST_HIGH_FREQ_POLL_HEAVY_WIN32` | **Contexto:** `JDK-Files / crates/rf-win/src/dock/shatter.rs (Rust)`
- **Detalle / Propuesta:** Detecta bucles (`loop` / `while`) con `thread::sleep(Duration::from_millis(<100))` o timers `<100ms` que invocan APIs Win32/DWM/GDI/GPU costosas en reposo (`BitBlt` con `CAPTUREBLT`, `UpdateSubresource`, `EnumWindows`, `CreateToolhelp32Snapshot`, `DwmGetWindowAttribute`). En JDK-Files (`crates/rf-win/src/dock/shatter.rs`), `BitBlt` + `UpdateSubresource` cada 45 ms + `EnumWindows` cada 65 ms + `sleep(16ms)` quemaba 18.2% de un núcleo CPU en reposo (25 s en 2.5 min) y ~183 MB/s de subida GPU innecesaria. Mejora propuesta: alertar cuando un bucle de fondo combine intervalos <100 ms con estas llamadas, sugiriendo espera dirigida por eventos (`recv_timeout` / `MsgWaitForMultipleObjects`), cadencia idle >=200 ms y subida GPU diferida solo al evento real.

### [SUG-056] Detectar asignaciones de heap (.to_lowercase/.to_string/format!) dentro de comparadores sort_by
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:12 | **Categoría:** `new_rule` | **Regla:** `RUST_SORT_BY_ALLOCATING_KEY` | **Contexto:** `JDK-Files / settings_view.rs & lockers.rs (Rust)`
- **Detalle / Propuesta:** Detecta `.sort_by(|a, b| ...)` o `.sort_unstable_by(|a, b| ...)` cuyo comparador realice asignaciones de heap en cada comparación (`.to_lowercase()`, `.to_uppercase()`, `.to_string()`, `format!()`, `.to_ascii_lowercase()`). Esto provoca O(N log N) asignaciones en heap en lugar de O(N). Ejemplo real encontrado en JDK-Files: `out.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()).then_with(|| a.cmp(b)))` en `settings_view.rs:4645` (lista completa de fuentes) y `lockers.rs:44,172`. Mejora propuesta: sugerir `.sort_by_cached_key(...)` o comparación case-insensitive sin allocaciones.

### [SUG-057] Detectar re-parseo COM/WinRT o formateo+Mutex sin caché de estado previo dentro de bucles de polling
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-25 22:12 | **Categoría:** `new_rule` | **Regla:** `RUST_POLL_LOOP_UNCACHED_RPC_REPARSE` | **Contexto:** `JDK-Files / toasts/banner.rs & inputlang.rs (Rust)`
- **Detalle / Propuesta:** Detecta bucles periódicos (polling con `recv_timeout`, `timer().await` o `thread::sleep`) que consultan colecciones o estados COM/WinRT (`GetNotificationsAsync`, `GetActiveProfile`, `WlanGetAvailableNetworkList`) y en cada iteración parsean/formatean todos los ítems o adquieren un `Mutex` global sin comparar primero el ID o estado crudo anterior. En JDK-Files: `toasts/banner.rs` ejecutaba ~10 llamadas COM por cada notificación vieja cada 1.2 s (578 ms CPU idle) y `inputlang.rs` ejecutaba `format!` + `Mutex::lock` cada 250 ms aunque el IME no cambiara. Mejora propuesta: emitir aviso de rendimiento cuando un bucle de polling invoque `format!`/parseo COM sobre toda la colección sin short-circuit por cambio de ID/valor.

### [SUG-058] Detectar PeekMessageW + thread::sleep en bucles STA en lugar de MsgWaitForMultipleObjects
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:12 | **Categoría:** `new_rule` | **Regla:** `RUST_SLEEP_IN_STA_MESSAGE_LOOP` | **Contexto:** `JDK-Files / crates/rf-win/src/inputlang.rs (Rust)`
- **Detalle / Propuesta:** Detecta hilos Win32 STA/COM que drenan mensajes con `while PeekMessageW(..., PM_REMOVE)` y luego duermen con `std::thread::sleep(...)` dentro de un bucle infinito. Esto añade latencia artificial al despacho de mensajes COM/Windows y genera wakeups periódicos ciegos. Ejemplo real: `crates/rf-win/src/inputlang.rs:365-378`. Mejora propuesta: sugerir `MsgWaitForMultipleObjects(None, false, timeout_ms, QS_ALLINPUT)` o `GetMessageW` para despertar instantáneamente ante mensajes sin consumir ciclos en reposo.

### [SUG-059] Eximir MutexGuard temporal de una línea en RUST_MUTEX_ACROSS_AWAIT y worker pools en OnceLock::get_or_init
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:12 | **Categoría:** `false_positive` | **Regla:** `RUST_MUTEX_ACROSS_AWAIT` | **Contexto:** `JDK-Files / sftp.rs & foldersize.rs (Rust)`
- **Detalle / Propuesta:** Dos refinamientos de precisión detectados en el SWE-sweep de JDK-Files: (1) `RUST_MUTEX_ACROSS_AWAIT` en `crates/rf-win/src/sftp.rs:271,287` reporta expresiones temporales de una sola línea como `let typed = passwords().lock().unwrap().remove(&target);` donde el `MutexGuard` temporal se destruye al finalizar el statement `;` ANTES del `.await` posterior — solo debería alertar si el `MutexGuard` se guarda en una variable que sigue viva al cruzar `.await`. (2) `RUST_HOT_LOOP_THREAD_SCOPE` en `crates/rf-win/src/foldersize.rs:219` reporta la inicialización de un worker pool (`for k in 0..n { thread::spawn(...) }`) dentro de `OnceLock::get_or_init` — debería eximir bucles encerrados en `OnceLock::get_or_init`, `LazyLock::new` u `Once::call_once` ya que se ejecutan una sola vez al inicio del proceso.

### [SUG-060] Detectar allocaciones de heap (String/Vec/format!) dentro de callbacks EnumWindows/EnumChildWindows
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_ENUM_WINDOWS_HEAP_ALLOC` | **Contexto:** `JDK-Files / crates/rf-win/src/dock/shatter.rs (Rust/Win32)`
- **Detalle / Propuesta:** Detecta `String::from_utf16_lossy`, `.to_string()`, `format!()` o `Vec::new()` dentro de callbacks `extern "system" fn` pasados a `EnumWindows`, `EnumChildWindows` o `EnumDisplayMonitors`. En Windows pueden existir 200-500 ventanas top-level; allocar en heap por ventana dentro de un enumerador periódico genera miles de allocaciones/seg y presión sobre L1/allocator. Mejora propuesta: recomendar buffers en stack (`[u16; 64]` + conversión UTF-16->ASCII en `[u8; 64]` sin heap) para filtrar clases/títulos antes de allocar.

### [SUG-061] Detectar request_animation_frame()/window.refresh() incondicional dentro de render()
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_UNCONDITIONAL_RAF_LOOP` | **Contexto:** `JDK-Files / crates/rf-app (Rust/GPUI)`
- **Detalle / Propuesta:** Detecta llamadas incondicionales a `window.request_animation_frame()`, `window.refresh()` o `ctx.request_repaint()` dentro de `fn render(...)` / `impl Render` sin una guarda condicional de animación activa o estado sucio (`if animating`, `if !settled`, etc.). Un `request_animation_frame` sin condición de parada convierte una UI retenida (GPUI/egui/winit) en un bucle continuo de 60-240 FPS quemando CPU y GPU en reposo absoluto.

### [SUG-062] Detectar búsquedas lineales Vec::contains / .iter().any() anidadas en bucles (O(N*M))
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_VEC_CONTAINS_IN_LOOP` | **Contexto:** `JDK-Files / lockers.rs & banner.rs (Rust)`
- **Detalle / Propuesta:** Detecta búsqueda lineal `vec.contains(...)` o `vec.iter().any(|x| x.id == ...)` dentro de un bucle `for`/`while` sobre otra colección sin cota pequeña constante (complejidad O(N*M) cuadrática). Ejemplos vistos en `lockers.rs` y `toasts/banner.rs` (`!ids.contains(&t.id)` dentro de `retain`). Mejora propuesta: sugerir `HashSet` (o `sort` + `dedup` / `binary_search`) cuando ambos lados son dinámicos.

### [SUG-063] Detectar posibles fugas de handles GDI (GetDC/CreateCompatibleDC/CreateDIBSection) en retornos tempranos sin RAII
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_WIN32_GDI_HANDLE_LEAK_PATH` | **Contexto:** `JDK-Files / crates/rf-win (Rust/Win32 GDI)`
- **Detalle / Propuesta:** Detecta adquisición de recursos GDI (`GetDC`, `CreateCompatibleDC`, `CreateDIBSection`, `CreateCompatibleBitmap`, `CreateSolidBrush`, `SelectObject`) en funciones con retornos tempranos (`?`, `return`) que no liberen el handle mediante un wrapper RAII (`impl Drop`) con `ReleaseDC`/`DeleteDC`/`DeleteObject`. Windows impone un límite estricto de 10,000 handles GDI por proceso; una fuga leve en un bucle de refresco corrompe todo el renderizado tras minutos u horas.

### [SUG-064] Detectar subidas D3D11 UpdateSubresource de pantalla completa dentro de bucles en reposo
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_D3D11_FULLSCREEN_UPLOAD_IN_LOOP` | **Contexto:** `JDK-Files / crates/rf-win/src/dock/shatter.rs (Rust/D3D11)`
- **Detalle / Propuesta:** Detecta `UpdateSubresource` o `Map(..., D3D11_MAP_WRITE_DISCARD)` sobre texturas full-screen (`GetSystemMetrics(SM_CXSCREEN)`) dentro de un bucle periódico en reposo, cuando el frame solo se consume esporádicamente o recortado (`CopySubresourceRegion`). En JDK-Files esto transfería ~183 MB/s continuos CPU->GPU en reposo y ocupaba 16 MB permanentes de VRAM. Sugerencia: mantener el ring en RAM (DIBSection) y crear `D3D11_USAGE_IMMUTABLE` con `D3D11_SUBRESOURCE_DATA` solo del rectángulo recortado bajo evento.

### [SUG-065] Detectar descarte de eventos de FileWatcher SQLite/WAL basado únicamente en metadata().modified()/len() en NTFS
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_NTFS_METADATA_STAMP_ON_WAL` | **Contexto:** `JDK-Files / crates/rf-win/src/toasts/banner.rs (Rust/Windows NTFS)`
- **Detalle / Propuesta:** Detecta lógica de watcher que descarta eventos de `ReadDirectoryChangesW` / `notify` sobre bases SQLite (`*.db`, `*.sqlite`, `wpndatabase.db`) comparando solo `fs::metadata().modified()` o `.len()`. En NTFS de Windows, SQLite en modo WAL (`-wal` abierto por servicios como `WpnUserService`) escribe datos sin actualizar inmediatamente los metadatos NTFS de fecha/tamaño, provocando pérdida silenciosa de eventos. Mejora propuesta: advertir que cambios WAL deben disparar lectura o usar fallback poll / lectura de cabecera WAL.

### [SUG-066] Exigir guard RAII Drop emparejado para timeBeginPeriod/timeEndPeriod
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_HIGH_RES_TIMER_WITHOUT_RAII` | **Contexto:** `JDK-Files / crates/rf-win/src/dock/shatter.rs (Rust/WinMM)`
- **Detalle / Propuesta:** Detecta `timeBeginPeriod(...)` invocado sin un guard RAII (`impl Drop` que llame a `timeEndPeriod` con el mismo valor) o invocado repetidamente dentro de un bucle. Si una función retorna por error o hace panic sin `timeEndPeriod`, el contador interno del multimedia timer de Windows queda desbalanceado durante toda la vida del proceso.

### [SUG-067] Detectar I/O síncrono de disco/red o Command::output() dentro de render() y handlers de UI
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_UI_THREAD_SYNC_IO_OR_PROCESS` | **Contexto:** `JDK-Files / crates/rf-app (Rust/UI)`
- **Detalle / Propuesta:** Detecta llamadas síncronas bloqueantes de disco, red o subprocesos (`std::fs::read*`, `std::fs::write`, `std::fs::read_dir`, `std::fs::metadata`, `Command::new(...).output()`, `TcpStream::connect`) directamente dentro de métodos `fn render(...)`, `fn paint(...)` o callbacks de eventos de UI GPUI/egui/iced (fuera de `background_spawn` / `thread::spawn`). Aunque compilan sin error, introducen micro-tirones (frame hitches) en discos ocupados o carpetas de red.

### [SUG-068] Detectar HashSet/HashMap/Vec con solo insert/push sin eviction/retain en bucles residentes de larga duración
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_UNBOUNDED_DAEMON_CACHE_GROWTH` | **Contexto:** `JDK-Files / toasts/banner.rs & dock watchers (Rust)`
- **Detalle / Propuesta:** Detecta colecciones de estado en hilos residentes (`HashSet`/`HashMap`/`Vec` en bucles infinitos de daemons/watchers como `seen: HashSet<u32>` o cachés de iconos/ventanas) donde solo existe `.insert(...)`/`.push(...)` sin `.retain(...)`, `.remove(...)`, límite de capacidad `MAX_*` o política LRU/eviction. En procesos residentes 24/7 (docks, shells, servicios), producen fugas silenciosas de memoria tras días de ejecución.

### [SUG-069] Detectar IAsyncOperation::join()/get() bloqueantes de WinRT en hilo principal o bucles frecuentes sin backoff
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_WINRT_BLOCKING_JOIN_HOT_LOOP` | **Contexto:** `JDK-Files / crates/rf-win/src/toasts (Rust/WinRT)`
- **Detalle / Propuesta:** Detecta invocaciones bloqueantes WinRT `.join()` / `.get()` sobre `IAsyncOperation` (ej. `GetNotificationsAsync().join()`, `RequestAccessAsync().get()`) dentro del hilo principal o en bucles frecuentes sin timeout ni detección de cuelgue. Si el servicio del sistema (`WpnUserService`, `ShellExperienceHost`) tarda o se congela, el hilo queda bloqueado indefinidamente. Sugerencia: aislar en hilo trabajador dedicado y aplicar backoff cuando falle o supere un umbral de latencia.

### [SUG-070] Detectar bucles de reintento infinito con sleep fijo corto (<=500ms) sin backoff exponencial ni límite
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_RETRY_LOOP_WITHOUT_BACKOFF` | **Contexto:** `JDK-Files / crates/rf-win/src/sysstatus & watchers (Rust)`
- **Detalle / Propuesta:** Detecta bucles de reintento (`loop { match op() { Err(_) => sleep(const), ... } }`) que reintentan indefinidamente con un intervalo fijo corto (<=500 ms) sin exponential backoff ni límite máximo de intentos ante errores persistentes (ej. hardware ausente, `ACCESS_DENIED`, servicio detenido). Genera consumo constante de CPU y spam de syscalls en máquinas donde el recurso nunca estará disponible.

### [SUG-071] Detectar Regex::new(), std::env::var() o inicializaciones invariantes costosas dentro de bucles
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_LOOP_INVARIANT_EXPENSIVE_INIT` | **Contexto:** `JDK-Files / crates/rf-win (Rust)`
- **Detalle / Propuesta:** Detecta construcciones costosas repetidas dentro de bucles (`Regex::new(...)`, `std::env::var(...)`, `serde_json::from_str` sobre constantes, `LoadLibraryW` sin cachear en `OnceLock`). Ejemplo visto en `jumplist.rs` (`std::env::var("SystemRoot")` por llamada) y watchers de red/archivos. Mejora propuesta: sugerir elevar fuera del bucle o cachear en `OnceLock` / `LazyLock`.

### [SUG-072] Detectar silenciamiento/ocultación de subsistemas del SO sin verificación de listener activo ni restauración RAII
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `new_rule` | **Regla:** `RUST_OS_SUBSYSTEM_MUTE_WITHOUT_GUARD` | **Contexto:** `JDK-Files / crates/rf-app/src/dock/notif_banner.rs (Rust/WinRT)`
- **Detalle / Propuesta:** Detecta código que silencia o toma control exclusivo de un subsistema del SO (`IQuietHoursSettings::SelectProfile`, ocultar `Shell_TrayWnd`, capturar hotkeys globales) sin una guarda previa verificando que el listener/reemplazo esté operativo (`access_ok` / `Allowed`) y sin restauración garantizada en `Drop` / panic hook. En JDK-Files, activar `PriorityOnly` antes de confirmar `UserNotificationListenerAccessStatus::Allowed` dejó las notificaciones de Windows mudas permanentemente.

### [SUG-073] No confundir desreferencia (*ptr) con multiplicación (*) en RUST_FFI_UNCHECKED_SLICE_LEN_MUL y excluir #[cfg(test)] en COM_LEAK
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-25 22:14 | **Categoría:** `false_positive` | **Regla:** `RUST_FFI_UNCHECKED_SLICE_LEN_MUL` | **Contexto:** `JDK-Files / sysstatus/wifi.rs & pkgverbs.rs (Rust/FFI)`
- **Detalle / Propuesta:** En `crates/rf-win/src/sysstatus/wifi.rs` líneas 227, 243 y 314, la regla `RUST_FFI_UNCHECKED_SLICE_LEN_MUL` disparó sobre `std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), (*list).dwNumberOfItems as usize)`. No existe ninguna multiplicación aritmética en el argumento de longitud: el carácter `*` detectado por el patrón es el operador unario de desreferencia `(*list)`. Además, `RUST_FFI_WIN32_COM_LEAK` en `pkgverbs.rs:707` reportó un `CoInitializeEx` dentro de un `#[test] #[ignore]` manual. Mejora propuesta: (1) distinguir `*` multiplicación binaria (`expr * expr`) de `(*ptr)` desreferencia unaria en el segundo argumento de `from_raw_parts`; (2) reducir severidad o ignorar `RUST_FFI_WIN32_COM_LEAK` dentro de bloques `#[cfg(test)]`.

### [SUG-074] Excluir clones O(1) de Arc/Rc/SharedString/ScrollHandle en bucles declarativos UI de RUST_HOT_PATH_CLONE
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-26 19:25 | **Categoría:** `false_positive` | **Regla:** `RUST_HOT_PATH_CLONE` | **Contexto:** `JDK-Files / workspace.rs, radial_menu.rs, fluent_menu.rs (Rust/GPUI)`
- **Detalle / Propuesta:** En bucles de construcción de UI de GPUI (ej. `workspace.rs:9308,9347`, `radial_menu.rs:303,309,949`, `fluent_menu.rs:1330,1332`), `RUST_HOT_PATH_CLONE` dispara sobre `.clone()` de tipos ref-counted O(1) (`Arc`, `Rc`, `SharedString`, `ScrollHandle`, `Entity`, `WeakEntity`) necesarios para capturar datos en closures `on_click` dentro de `fn render` (<= 36 ítems). Mejora propuesta: excluir tipos ref-counted baratos conocidos (o detectar `.clone()` de variables usadas únicamente en closures de eventos UI) y reducir ruido dentro de `impl Render` sobre colecciones pequeñas.

### [SUG-075] No marcar heap alloc dentro de closures on_click ni en bucles sobre slices const pequeños en UI
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-26 19:25 | **Categoría:** `false_positive` | **Regla:** `RUST_HOT_PATH_HEAP_ALLOC` | **Contexto:** `JDK-Files / radial_settings_ui.rs:515,548 (Rust/GPUI)`
- **Detalle / Propuesta:** En `radial_settings_ui.rs:515,548`, `RUST_HOT_PATH_HEAP_ALLOC` reportó `format!("{v}")` y `hex_str.to_string()` dentro de bucles sobre arrays `const` de 4 presets y 10 swatches de color; además `hex_str.to_string()` está dentro de un closure `.on_click(move |_, _, cx| ...)` que NO se ejecuta por iteración del bucle sino solo cuando el usuario hace clic. Mejora propuesta: ignorar asignaciones dentro de closures de callbacks UI (`on_click`, `on_mouse_down`, `tooltip`) y no marcar como hot path bucles sobre slices `const` cortos (<= 16 elementos) en funciones de vista/configuración.

### [SUG-076] Rebajar RUST_UNDOCUMENTED_UNSAFE a Warning dentro de #[cfg(test)] manteniendo FAIL en producción
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-26 19:25 | **Categoría:** `false_positive` | **Regla:** `RUST_UNDOCUMENTED_UNSAFE` | **Contexto:** `JDK-Files / crates/rf-win/src/dock/island.rs:512 (Rust tests)`
- **Detalle / Propuesta:** En `crates/rf-win/src/dock/island.rs:512`, un `unsafe { let _ = DestroyWindow(h1); }` dentro de `#[cfg(test)] mod tests` disparó `LINT:FAIL|S=1` (`RUST_UNDOCUMENTED_UNSAFE`), igualando la severidad bloqueante de producción. Mejora propuesta: mantener `Security/FAIL` estricto en código de producción, pero rebajar a `Warning` (o hacer opt-in con `--strict-tests`) los bloques `unsafe` de limpieza de recursos dentro de `#[cfg(test)]`.

### [SUG-077] Ajustar presupuesto ciclomático/longitud para builders declarativos UI (.when / vec.push(card))
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-26 19:25 | **Categoría:** `false_positive` | **Regla:** `COMPLEXITY_HIGH_CYCLOMATIC` | **Contexto:** `JDK-Files / radial_menu.rs & radial_settings_ui.rs (Rust/GPUI)`
- **Detalle / Propuesta:** En `radial_menu.rs::render` (44 > 36) y `radial_settings_ui.rs::push_cards` (190 > 160), el código declarativo secuencial de construcción de UI (`.when(...)`, `.when_some(...)`, `v.push(card(...))`) infla artificialmente las métricas ciclomáticas y de longitud de God Function aunque la complejidad cognitiva real es plana y lineal. Mejora propuesta: ponderar menor costo ciclomático a encadenamientos declarativos `.when()`/`.when_some()` sin anidamiento y a secuencias lineales de `vec.push(card(...))` en funciones de vista UI.

### [SUG-078] Detectar SetWindowPos en bucle sobre múltiples ventanas sin BeginDeferWindowPos/EndDeferWindowPos
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-26 19:25 | **Categoría:** `new_rule` | **Regla:** `RUST_WIN32_SETPOS_IN_LOOP_WITHOUT_DEFER` | **Contexto:** `JDK-Files / crates/rf-win/src/dock/island.rs & host.rs (Rust/Win32)`
- **Detalle / Propuesta:** En `crates/rf-app/src/dock/host.rs` (`slide_tuck` y `apply_layout`), mover varias ventanas Win32 (`left`, `middle`, `right` del dock) con llamadas individuales a `SetWindowPos` dentro de un bucle `for` hacía que DWM compusiera cada ventana en ciclos distintos, provocando saltos visibles y desfase entre islas. Al migrar a `BeginDeferWindowPos` + `DeferWindowPos` + `EndDeferWindowPos` (`island::place_batch`), las 3 ventanas se movieron en una sola transacción atómica VSync. Mejora propuesta: detectar llamadas a `SetWindowPos` dentro de bucles `for`/`while` sobre colecciones de HWNDs sin `BeginDeferWindowPos` y sugerir posicionamiento por lote atómico.

### [SUG-079] Detectar SetWindowPos(SWP_FRAMECHANGED)/SendMessageW síncrono dentro de open_window_sync (re-entrancia RefCell)
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-26 19:25 | **Categoría:** `new_rule` | **Regla:** `RUST_GPUI_REENTRANT_WIN32_IN_OPEN_WINDOW` | **Contexto:** `JDK-Files / crates/rf-app/src/radial_menu.rs (Rust/GPUI/Win32)`
- **Detalle / Propuesta:** En `radial_menu.rs`, llamar `SetWindowPos(hwnd, ..., SWP_FRAMECHANGED)` síncronamente dentro del closure de `cx.open_window_sync(...)` disparó `WM_MOVE`/`WM_SIZE` re-entrante contra el `App` de GPUI, causando error en runtime `gpui::window ERROR: RefCell already borrowed`. La solución fue envolver la llamada en `cx.defer(move |_| ...)`. Mejora propuesta: detectar llamadas Win32 que envían mensajes síncronos (`SetWindowPos` con `SWP_FRAMECHANGED`, `SendMessageW`, `MoveWindow`, `ShowWindow`) dentro de closures de `open_window` / `open_window_sync` / `update_window` sin diferir con `cx.defer`.

### [SUG-080] Detectar cx.global::<T>() sin inicialización garantizada en módulos multi-binario (panic en runtime)
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-26 19:25 | **Categoría:** `new_rule` | **Regla:** `RUST_GPUI_UNCHECKED_GLOBAL_PANIC` | **Contexto:** `JDK-Files / crates/rf-app/src/look/mod.rs (Rust/GPUI)`
- **Detalle / Propuesta:** En `crates/rf-app/src/look/mod.rs`, `ctx_menu.rs` invocó `LookManager::show` desde `rustyfiles.exe`, donde `cx.global::<LookSettings>()` causó panic y cierre inmediato de toda la aplicación (`no state of type LookSettings exists`) porque solo `directlook.exe` lo inicializaba. Mejora propuesta: detectar llamadas a `cx.global::<T>()` / `cx.global_mut::<T>()` en módulos compartidos multi-binario o handlers de menú/preview cuando `T` no se inicializa en el entrypoint de todos los binarios del crate, sugiriendo `cx.try_global::<T>()` o un accessor lazy `get(cx)` con inicialización `Default`.

### [SUG-081] Detectar indexación por literales mágicos en arrays heterogéneos de columnas/métricas ([f32; N])
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-26 19:25 | **Categoría:** `new_rule` | **Regla:** `RUST_MAGIC_COLUMN_INDEX_ACCESS` | **Contexto:** `JDK-Files / crates/rf-app/src/folder_view.rs:9803 (Rust)`
- **Detalle / Propuesta:** En `folder_view.rs:9803`, se escribió `let avail_px = (cw[0] - 32.0)` asumiendo que el índice `0` del array `[f32; 12]` era la columna Nombre, cuando en realidad `cw[0]` era `Modified` (~130 px) y la columna Nombre venía de `self.name_now(cx)`. Resultado: todos los nombres se recortaban con `…` aunque sobraban 800 px. Mejora propuesta: advertir cuando un array posicional de tamaño >= 4 (`[f32; N]` o `[u16; N]`) que representa campos heterogéneos (columnas, métricas) se indexa con literales numéricos mágicos (`arr[0]`, `arr[5]`) fuera de su tabla de mapeo en lugar de constantes o un `enum` tipado.

### [SUG-082] Detectar texto/íconos white() fijos sobre overlays transparentes o sin contraste derivado de la luminancia del fondo
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-26 19:26 | **Categoría:** `new_rule` | **Regla:** `RUST_UI_CONTRAST_WHITE_ON_TRANSPARENT` | **Contexto:** `JDK-Files / radial_menu.rs & dock/notif_banner.rs (Rust/GPUI)`
- **Detalle / Propuesta:** Dos bugs reales de contraste en JDK-Files: (1) `notif_banner.rs` elegía texto/íconos según el tema global y no según la luminancia real de la tarjeta (`bg.l < 0.50`), dejando notificaciones ilegibles; (2) `radial_menu.rs` pintaba íconos flotantes en `white()` sobre `WindowBackgroundAppearance::Transparent` sin disco de fondo, volviéndolos invisibles sobre nombres de archivo blancos. Mejora propuesta: detectar `white()` / `rgb(0xFFFFFF)` / `hsla(_, _, >0.9, _)` hardcoded como `text_color` en overlays `Transparent` sin fondo o tarjetas sin derivación de contraste por luminancia del fondo real.

### [SUG-083] Detectar asimetría de alturas (.h/.min_h) entre estado colapsado (rail) y expandido que causa saltos verticales en hover
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-26 19:26 | **Categoría:** `new_rule` | **Regla:** `RUST_UI_COLLAPSED_EXPANDED_HEIGHT_DRIFT` | **Contexto:** `JDK-Files / crates/rf-app/src/workspace.rs (Rust/GPUI)`
- **Detalle / Propuesta:** En `workspace.rs::render_sidebar`, la barra colapsada (`rail == true`) tenía 3 asimetrías verticales respecto a la vista expandida (`rail == false`): un botón extra encima de `Inicio` (+30 px), filas de `36 px` vs `32 px` (-4 px × 15 filas), y cabeceras de `17 px` vs `32 px`. Al acercar el mouse al rail y expandirse el panel, los íconos saltaban 2–3 posiciones verticales. Mejora propuesta: detectar en funciones `render_*` con flags de colapso (`rail`, `collapsed`, `mini`) cuando la altura `.h(...)`/`.min_h(...)` o el número de hijos previos cambia según ese flag, alertando de layout shift vertical al expandir.

### [SUG-084] Advertir lectura de ScrollHandle::max_offset().y sin fallback de primer frame (valor 0.0 antes del layout)
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-26 19:26 | **Categoría:** `new_rule` | **Regla:** `RUST_GPUI_SCROLL_MAX_OFFSET_FIRST_FRAME` | **Contexto:** `JDK-Files / crates/rf-app/src/fluent_menu.rs (Rust/GPUI)`
- **Detalle / Propuesta:** En `fluent_menu.rs` (y otras listas GPUI), en el primer frame de renderizado antes del primer pass de layout, `scroll_handle.max_offset().y` devuelve `0.0`. Si la lógica de indicadores de scroll (flechas arriba/abajo, sombras de overflow) depende únicamente de `offset < max_offset`, los indicadores desaparecen en el frame inicial. Mejora propuesta: detectar lecturas de `.max_offset().y` en `render*` sin manejo del caso `<= 0.0` o sin fallback estimado de altura de contenido (`full - cap`).

### [SUG-085] Detectar pre-compilación mismatch Div vs Stateful<Div> en early returns de fn render -> impl IntoElement
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-26 19:26 | **Categoría:** `polyglot_rust_go` | **Regla:** `RUST_GPUI_EARLY_RETURN_INTO_ELEMENT_MISMATCH` | **Contexto:** `JDK-Files / crates/rf-app/src/radial_menu.rs:804 (Rust/GPUI)`
- **Detalle / Propuesta:** En `radial_menu.rs:804`, un early return `return div().size_full();` (`Div`) combinado con un retorno final `div().id("...").size_full()` (`Stateful<Div>`) dentro de `fn render(...) -> impl IntoElement` rompió la compilación `E0308` tras varios minutos de build. Mejora propuesta: añadir un chequeo estático ultrarrápido (<5 ms) para funciones Rust con retorno `-> impl IntoElement` que detecte early returns `return div()` sin `.id(...)` mezclados con retorno final `.id(...)` (o sin `.into_any_element()`), atrapando el mismatch antes de invocar `cargo build`.

### [SUG-086] Validación cross-file de campos de struct Settings contra tablas FIELD_NAMES/FIELDS_ON de reset
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-26 19:26 | **Categoría:** `data_contracts` | **Regla:** `RUST_SETTINGS_SCHEMA_RESET_DRIFT` | **Contexto:** `JDK-Files / settings.rs <-> settings_reset.rs (Rust)`
- **Detalle / Propuesta:** En proyectos Rust con `struct Settings` y una tabla hermana de reset/metadatos (`settings_reset.rs` con `FIELD_NAMES` / `FIELDS_ON`), añadir un campo público en `Settings` y olvidarlo en la tabla de reset rompe silenciosamente el botón «Restablecer sección» o los tests de completitud. Mejora propuesta: regla cross-file de contrato de esquema que detecte structs `Settings`/`Config` acompañados de listas `FIELD_NAMES`/`FIELDS_ON` en el mismo crate y reporte de inmediato campos faltantes o huérfanos.

### [SUG-087] Detectar escrituras directas en claves de registro propiedad de SYSTEM/TrustedInstaller en scripts PowerShell
- **Estado:** `IMPLEMENTADA`
- **Fecha:** 2026-12-26 19:26 | **Categoría:** `devops_sql_py` | **Regla:** `PS_SYSTEM_PROTECTED_REGISTRY_WRITE` | **Contexto:** `JDK-Files / aplicar_optimizacion_sistema.ps1 (PowerShell/Windows)`
- **Detalle / Propuesta:** En `aplicar_optimizacion_sistema.ps1`, escribir directamente con `Set-ItemProperty` en `HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes` falló con `Access denied` incluso ejecutando PowerShell como Administrador, porque esas claves pertenecen a `NT AUTHORITY\SYSTEM`. Mejora propuesta: en el analizador PowerShell/Batch de `asmlint`, detectar `Set-ItemProperty`/`New-ItemProperty`/`reg add` apuntando a subárboles propiedad de SYSTEM/TrustedInstaller (`...\Power\User\PowerSchemes`, `...\Services\TrustedInstaller`, `SAM`, `SECURITY`) y recomendar usar la CLI soportada (`powercfg`) o una tarea programada bajo `NT AUTHORITY\SYSTEM`.

### [SUG-088] Detectar overdraw de cola en animaciones D3D11/overlays sin culling temprano por alpha < eps
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-26 19:26 | **Categoría:** `new_rule` | **Regla:** `RUST_D3D11_ANIMATION_TAIL_OVERDRAW` | **Contexto:** `JDK-Files / crates/rf-win/src/dock/shatter.rs & shatter_mesh.rs (Rust/D3D11)`
- **Detalle / Propuesta:** En `shatter.rs` y `shatter_mesh.rs`, las animaciones Direct3D 11 / DirectComposition seguían mapeando buffers, llamando `Draw` + `Present` + `DwmFlush` durante los últimos frames casi invisibles (`alpha < 0.015`), consumiendo GPU/CPU innecesariamente al cerrar ventanas. Mejora propuesta: detectar loops de renderizado de efectos/overlays con `alpha` decreciente en función del tiempo que llaman `Present`/`Draw` sin umbral de corte temprano (`if alpha < eps`) ni eliminación temprana cuando el buffer de vértices queda vacío.

### [SUG-089] Detectar rellenos con alpha >= 0.72 sobre ventanas Acrylic/Mica/Blurred que anulan la transparencia real
- **Estado:** `DESCARTADA`
- **Fecha:** 2026-12-26 19:26 | **Categoría:** `new_rule` | **Regla:** `RUST_TRANSLUCENT_SURFACE_OPAQUE_FILL_OVERRIDE` | **Contexto:** `JDK-Files / crates/rf-app/src/theme.rs::popup_fill (Rust/GPUI/DWM)`
- **Detalle / Propuesta:** En `crates/rf-app/src/theme.rs::popup_fill`, un relleno `hsla(..., 0.80)` pintado sobre ventanas con `WindowBackgroundAppearance::Blurred` / `Acrylic` / `Mica` / `PopupGlass` hacía que todos los menús contextuales y desplegables se vieran completamente sólidos/opacos anulando el material traslúcido de Windows. Al bajarlo a `0.36–0.52`, la transparencia real volvió a funcionar. Mejora propuesta: detectar rellenos de fondo con `alpha >= 0.72` aplicados sobre superficies `Blurred`/`Acrylic`/`Mica`/`Glass` y advertir que anulan el efecto de transparencia del compositor.


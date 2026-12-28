---
name: asmlint
description: Super Linter Quirúrgico Universal (ASM x86/x64, PE64, Rust, Go, JS/TS vía OXC AST, HTML5/CSS3, Python, Lean 4, SQL, Shell/PS/Batch, YAML/Docker, JSON/CSV/TOML, Cloudflare Workers, Integridad Anti-Trampas IA, Complejidad, Contratos/Payload + Frozen Lock, Cross-Verify y SARIF/JSON). Úsalo SIEMPRE que analices, escribas o refactorices proyectos o archivos individuales en cualquier stack soportado.
---

# ⚡ Habilidad ASMLint: Super Linter Quirúrgico Universal

Esta habilidad audita proyectos completos o archivos individuales desde silicio x86_64/PE64 hasta Fullstack Web, Rust, Go, Python, Lean 4, DevOps/SQL y verificación formal de contratos e integridad de código generado por IA.

## 🧠 Filosofía y Cobertura Universal
> **DIRECTIVA FUNDACIONAL:** En proyectos de bajo nivel, **es siempre superior recrear las rutinas y contratos por completo sin intervenciones ajenas ni librerías de terceros**.
>
> 1. Cuando `asmlint` reporte advertencias del tipo `ExternalAbiBoundary (0x000B)`:
>    - En kernels bare-metal autónomos: anota la función con contratos explícitos:
>      ```nasm
>      ; @asmlint:pure_simd
>      ; @asmlint:preserves rbx, r12, rdx
>      ; @asmlint:pure_kernel
>      mi_kernel_vectorial:
>      ```
>    - Presupuesto de stack Windows x64 (`0x0007`): detecta reservas `>= 4096` bytes sin llamada a `__chkstk`.
> 2. **Política de Auto-Reparación Segura (`asmlint_fix` / `--fix`)**:
>    - En ASM (`.asm`): `cld`, `align 32`, `vzeroupper`.
>    - En Web (`.html`, `.htm`, `.css` o carpetas): `defer` en `<head>`, `rel="noopener noreferrer"` en `target="_blank"`, `<meta name="viewport">`, `overflow-x: hidden`.
>    - NUNCA altera lógica de negocio ni binarios ejecutables PE.
> 3. **Rust (`.rs`) y Go (`.go`)**:
>    - Silicio, concurrencia, `Command::new` bajo `windows_subsystem`, `.unwrap()` en handlers HTTP/red, `thread::sleep` en `async`, slicing literal de bytes UTF-8 (`RUST_UTF8_BYTE_SLICE_PANIC`), casts truncantes `.len() as u8/u16` (`RUST_LOSSY_INT_CAST`), `#[inline(always)]` + `#[target_feature]` (`RUST_INLINE_ALWAYS_WITH_TARGET_FEATURE`), shadowing de lifetime en `impl<'a>` (`RUST_SHADOWED_IMPL_LIFETIME`), `asm!(...)` anidado y JS embebido en raw strings (`r#"..."#`).
> 4. **Web / Fullstack / Datos / Cloudflare**:
>    - JS/TS (`oxc_parser`, incl. promesas flotantes `JS_FLOATING_PROMISE`), HTML5/CSS3 (Mobile-First, XSS, Zero-404, 60fps, A11y, y segundo nivel HTML+JS: `DEAD_CODE_DOM_JS`, `DUPLICATE_LISTENER_OR_TIMER`, `FRONTEND_BACKEND_CONTRACT` contra `.asmlint_contract.lock`), secretos/placeholders, JSON/JSONL/CSV/TOML, Workers + `wrangler.*`, y cruce `fetch()`/`axios` ↔ Backend **con validación de campos de payload JSON** (`FULLSTACK_API_PAYLOAD_MISMATCH`).
> 5. **Integridad Anti-Trampas IA + Tests Teatro + Taint/Footguns (`ai_integrity_engine`)**:
>    - Detecta stubs (`AI_PLACEHOLDER_STUB`), Tests Teatro (sin aserciones reales, solo `.unwrap()`/`.not.toThrow()`, tautologías `assert_eq!(1,1)`/`expect(1).toBe(1)`/`assert 1 == 1`, `#[ignore]`/`.skip`/`xit`/`pytest.skip()` sin motivo en `AI_TEST_BYPASS_OR_VACUOUS` y abuso de mocks en `AI_TEST_EXCESSIVE_MOCKING`), supresiones ciegas (`AI_GLOBAL_SUPPRESSION_ABUSE`), `let _ = ...` en I/O/locks (`AI_SILENT_ERROR_SWALLOW`), flujo taint intra-función SQL/CMD (`AI_TAINT_FLOW_INJECTION`) y TLS/CORS inseguros (`AI_INSECURE_TLS_OR_CORS`).
> 6. **Lean 4 (`.lean`), Python (`.py`), SQL (`.sql`), Shell/PS/Batch, YAML/GHA y Docker**:
>    - **Lean 4**: `sorry`/`admit`/`sorryAx`, `axiom`/`opaque` sin cuerpo, `unsafe`/`@[implemented_by]`/`@[extern]`/`native_decide`, `@[csimp]` (`LEAN_CSIMP_SOUNDNESS_RISK`), `@[nolint]`/`addDecl` (`LEAN_LINTER_BYPASS_OR_METAPROG`), `#eval`/`#print` y `import` duplicados.
>    - **Python**: indentación mixta, delimitadores, defaults mutables `=[]`/`={}`, `except:` desnudo, `eval`/`exec`/`pickle`/`yaml.load`/`shell=True`, `md5`/`sha1`/`marshal`/`extractall` sin `filter=` (`PY_WEAK_CRYPTO_OR_TARFILE`), captura de bucle en `lambda` B023 (`PY_LOOP_VAR_CAPTURE`), `async def` sin `await` RUF029 (`PY_UNUSED_ASYNC`), f-strings SQL, bloqueos en `async` y `open()` sin `with`.
>    - **SQL / Shell / YAML-GHA (zizmor) / Docker**: `DELETE`/`UPDATE` sin `WHERE`, `curl | bash`, `rm -rf $VAR`, `iex`, claves YAML duplicadas, `${{ github.event.* }}` en `run:`, actions sin fijar, `permissions:` faltante o excesivo (`DEVOPS_GHA_EXCESSIVE_PERMISSIONS`), `actions/checkout` sin `persist-credentials: false`, `pull_request_target` + checkout del PR (`DEVOPS_GHA_PR_TARGET_CHECKOUT`), `FROM :latest` y `USER root`.
> 7. **Complejidad, SPIR-V, Frozen Contract Lock, Cross-Verify, Mutation Testing y `--gate`**:
>    - Complejidad ciclomática (eximiendo `match` puros de mapeo constante en Rust), profundidad de anidamiento, longitud por función y hint de presión de registros SPIR-V (`SPIRV_LOOP_REGISTER_PRESSURE_HINT`).
>    - `--freeze-contract` / `.asmlint_contract.lock` (`CONTRACT_FROZEN_DRIFT`) para impedir que un agente rompa rutas, bindings o símbolos públicos congelados.
>    - `--strict-verify` para doble verificación ortogonal (`cargo clippy`, `go vet`, `tsc`, `oxlint`, `ruff`, `lean`, `zizmor`, `hadolint`, `shellcheck`).
>    - `asmlint mutate` (`--mutate`, `--min-score`, `--max-mutants`, `--timeout`, `--test-cmd`) con restauración atómica RAII.
>    - `--gate` para veredicto binario ultracompacto `GATE:PASS|...` / `GATE:FAIL|...`.
>    - `--changed` / `--changed-hunks`, `--baseline` / `--write-baseline`, `--json` y `--sarif`.
> 8. **Coherencia Estructural Universal y Bóveda Local Trazable (`structural_engine` + `module_vault`)**:
>    - **Anti-olvido**: `STRUCTURAL_ORPHAN_MODULE` (archivos no conectados al grafo `mod`/`import`), `AI_EMPTY_ERROR_HANDLER` (`Err(_) => {}`, `catch {}`, `except: pass`, `if err != nil {}` sin comentario), `AI_DUMMY_RETURN_STUB` (retornos dummy con TODO o `def ...: pass` en producción) y `RUST_TRIVIAL_SAFETY_COMMENT`.
>    - **Mapa vivo y duplicados**: `asmlint map <dir> --lin` (foto compacta del presente sin historial), `STRUCTURAL_DUPLICATE_SYMBOL` (helpers libres duplicados entre archivos) y `asmlint module-deps <file> --lin` (cierre transitivo interno + dependencias externas + alertas de portabilidad).
>    - **Fronteras en `.asmlint.toml`**: `frozen_files` (`STRUCTURAL_BOUNDARY_VIOLATION` en `--changed`) y `forbid_imports` (`STRUCTURAL_FORBIDDEN_IMPORT` entre capas).
>    - **Bóveda trazable (`asmlint vault`)**: `export` (bloqueado si falla gate o sin tests salvo `--allow-untested`), `list`, `import` (escribe `.asmlint_modules.lock` con SHA-256) y `yank` (propaga `VAULT_MODULE_YANKED` en Security a todo proyecto que use la copia afectada).

## 🛠️ Herramientas MCP Disponibles

1. **`asmlint_scan`**:
   - Parámetros: `file_path`, `asm_code`, `format` (`'lin'`, `'json'`, `'sarif'`, `'text'`), `shm_sync`, `strict_verify`, `changed_only`, `changed_hunks`, `baseline_path`, `write_baseline_path`, `freeze_contract`, `verify_contract_path`.
2. **`asmlint_gate`**: veredicto binario `PASS`/`FAIL` (`file_path`, `format`, `changed_only`, `changed_hunks`, `strict_verify`, `baseline_path`, `verify_contract_path`, `mutate`, `min_score`, `max_mutants`, `test_cmd`).
3. **`asmlint_map`**: mapa estructural vivo del proyecto en formato LIN/JSON.
4. **`asmlint_module_deps`**: análisis de cierre transitivo, dependencias externas, contrato público y portabilidad de un módulo.
5. **`asmlint_vault`**: bóveda local trazable (`action: 'list' | 'export' | 'import' | 'yank'`).
6. **`asmlint_mutate`**: mutation testing quirúrgico (`file_path`, `format`, `changed_only`, `min_score`, `max_mutants`, `timeout_secs`, `test_cmd`).
7. **`asmlint_fix`**, **`asmlint_simplify`**, **`asmlint_get_snippet`**, **`asmlint_list_snippets`**.
8. **`asmlint_suggest`** *(herramienta MCP lazy)*: registra mejoras en [`SUGERENCIAS.md`](file:///d:/PROYECTOS%20IA/ATIGRAVITY-TOOLS/Linter-IA/SUGERENCIAS.md).

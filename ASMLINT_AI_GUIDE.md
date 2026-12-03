# ⚡ ASMLint: Protocolo y Guía Universal para Agentes IA

Este documento instruye a cualquier agente autónomo (Antigravity, Claude, GPT, Cursor, etc.) sobre cómo operar `asmlint` como **Super Linter Quirúrgico Universal** desde silicio x86/x64 y binarios PE64 hasta proyectos políglotas modernos (Rust, Go, JS/TS, HTML/CSS, Python, Lean 4, SQL, Shell/PS/Batch, YAML/GHA, Docker y Cloudflare Workers).

---

## 0. Manifiesto de Autonomía de Silicio y Calidad Real

> **DIRECTIVA FUNDACIONAL:**
> 1. **En bajo nivel (ASM/PE64):** Es superior recrear rutinas y contratos propios sin arrastrar deuda de convenciones ajenas. `asmlint` valida la física real de la CPU (decodificador, pipelines, ROB, TLB, caché, pila y ABI cuando cruza al SO).
>    - Ante `0x000B - ExternalAbiBoundary` en kernels autónomos, anotar contratos explícitos:
>      ```nasm
>      ; @asmlint:pure_simd
>      ; @asmlint:preserves rbx, r12, rdx
>      ; @asmlint:pure_kernel
>      asm_custom_kernel:
>      ```
> 2. **Cero Trampas de IA (`ai_integrity_engine`):** Prohibido silenciar diagnósticos con supresiones globales (`#![allow(warnings)]`, `@ts-nocheck`, `@ts-ignore`, `eslint-disable`, `# type: ignore`), dejar stubs (`todo!()`, `pass`), tests vacuos o `let _ = ...` en I/O/locks.
> 3. **Política de Auto-Reparación Segura (`--fix`):**
>    - **ASM (`.asm`)**: solo 3 correcciones deterministas de silicio (`cld`, `align 32`, `vzeroupper`). Nunca modifica ABI ni lógica de negocio.
>    - **Web (`.html`, `.htm`, `.css` o carpetas)**: `defer` en `<head>`, `rel="noopener noreferrer"` en `target="_blank"`, `<meta name="viewport">`, `overflow-x: hidden`.
>    - **PE64 (`.exe`/`.dll`)**: `--fix` bloqueado en seco. En barridos de carpetas, los binarios PE64 se excluyen automáticamente; para auditar un ejecutable, invocar `asmlint` directamente sobre la ruta del `.exe`/`.dll`.

---

## 1. Cobertura de Motores para Agentes

- **ASM x86/x64 + PE64**: ABI Win64, presupuesto de stack `>= 4096` sin `__chkstk` (`0x0007`), lectura de pila no inicializada, macro-fusión (`0x004D`), CFG + CALL-Graph + IAT en PE64.
- **Rust & Go**: hot-paths, `unsafe`, `windows_subsystem`, `.unwrap()` en red, `thread::sleep` en `async`, slicing literal de bytes UTF-8 (`RUST_UTF8_BYTE_SLICE_PANIC`), casts truncantes `.len() as u8/u16/i8/i16` (`RUST_LOSSY_INT_CAST`), `asm!(...)` anidado, JS embebido y concurrencia en Go.
- **JS/TS (`oxc_parser`), HTML5/CSS3, Cloudflare y Datos**: promesas flotantes (`JS_FLOATING_PROMISE`), XSS/A11y/60fps, auditoría HTML+JS de segundo nivel (`DEAD_CODE_DOM_JS`, `DUPLICATE_LISTENER_OR_TIMER`, `FRONTEND_BACKEND_CONTRACT` contra `.asmlint_contract.lock`), cruce `fetch()`/`axios` ↔ Backend con validación de payload JSON (`FULLSTACK_API_PAYLOAD_MISMATCH`), `wrangler.*`, JSON/JSONL/CSV/TOML.
- **Lean 4 (`.lean`)**: `sorry`/`admit`/`sorryAx`, `axiom`/`opaque` sin cuerpo, `unsafe`/`@[implemented_by]`/`@[extern]`/`native_decide`, `@[csimp]` (`LEAN_CSIMP_SOUNDNESS_RISK`), `@[nolint]`/`addDecl` (`LEAN_LINTER_BYPASS_OR_METAPROG`).
- **Python (`.py`)**: defaults mutables, `except:` desnudo, `eval`/`exec`/`pickle`/`yaml.load`/`shell=True`, `md5`/`sha1`/`marshal`/`extractall` sin `filter=` (`PY_WEAK_CRYPTO_OR_TARFILE`), captura de bucle en `lambda` B023 (`PY_LOOP_VAR_CAPTURE`), `async def` sin `await` RUF029 (`PY_UNUSED_ASYNC`).
- **SQL / Shell / YAML-GHA (`zizmor`) / Docker**: `DELETE`/`UPDATE` sin `WHERE`, `curl | bash`, `rm -rf $VAR`, `permissions:` excesivo/faltante (`DEVOPS_GHA_EXCESSIVE_PERMISSIONS`), `actions/checkout` sin `persist-credentials: false`, `pull_request_target` + checkout del PR (`DEVOPS_GHA_PR_TARGET_CHECKOUT`), `FROM :latest`, `USER root`.
- **Seguridad Taint/Footguns**: flujo taint intra-función SQL/CMD (`AI_TAINT_FLOW_INJECTION`) y TLS/CORS inseguros (`AI_INSECURE_TLS_OR_CORS`).
- **Gobernanza**: complejidad ciclomática/anidamiento, Frozen Contract Lock (`.asmlint_contract.lock`), `--strict-verify` (`cargo clippy`, `go vet`, `tsc`, `oxlint`, `ruff`, `lean`, `zizmor`, `hadolint`, `shellcheck`), `--changed`, `--baseline`, `--json` y `--sarif`.

---

## 2. Invocación desde Herramientas MCP (`asmlint-plugin`)

### A. `asmlint_scan`
```json
{
  "file_path": "d:\\ruta\\al\\proyecto_o_archivo",
  "format": "lin",
  "changed_only": false,
  "strict_verify": false,
  "shm_sync": false
}
```
Parámetros opcionales adicionales: `asm_code`, `baseline_path`, `write_baseline_path`, `freeze_contract`, `verify_contract_path`.
- **Éxito:** `LINT:OK|0_ERRORS`
- **Con hallazgos:** listado ultracompacto `LINT:FAIL|COUNT:N[...]`

### B. `asmlint_fix`
Aplica autofix seguro en `.asm` o `.html`/`.css` (nunca en binarios PE64):
```json
{ "file_path": "d:\\ruta\\al\\archivo.asm" }
```

### C. `asmlint_simplify`
Devuelve optimizaciones peephole x86/x64 para `file_path` o `asm_code`.

### D. `asmlint_get_snippet` y `asmlint_list_snippets`
Recupera o lista bloques ASM x64 canónicos (`win64_frame`, `memx_shm_writer`, `simd_avx2_copy`, etc.).

### E. `asmlint_suggest` *(lazy)*
Registra propuestas de mejora directamente en `SUGERENCIAS.md`.

---

## 3. Invocación por CLI Nativo

```bash
.\asmlint.exe <archivo_o_carpeta> --lin
.\asmlint.exe <archivo_o_carpeta> --json
.\asmlint.exe <archivo_o_carpeta> --sarif
.\asmlint.exe . --changed --lin
.\asmlint.exe . --freeze-contract
.\asmlint.exe . --verify-contract .asmlint_contract.lock --lin
.\asmlint.exe . --strict-verify --lin
.\asmlint.exe <archivo.exe | libreria.dll> --lin
.\asmlint.exe <archivo.asm | archivo.html> --fix
.\asmlint.exe <archivo.asm> --simplify
.\asmlint.exe --adversarial [--rounds 10]
```

---

## 4. Regla de Oro para Agentes IA

> **MANDATO:** Toda creación o refactorización en cualquier lenguaje soportado DEBE validarse con `asmlint_scan` (preferiblemente en formato `lin` para minimizar tokens) antes de dar la tarea por terminada. En proyectos con APIs o bindings críticos, congelar contratos con `--freeze-contract` antes de refactors masivos y validar con `--verify-contract` al finalizar.

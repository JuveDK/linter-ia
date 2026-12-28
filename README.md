# linter-ia (`asmlint`) — Super Linter Quirúrgico Universal en Rust Puro

[![CI](https://github.com/JuveDK/linter-ia/actions/workflows/ci.yml/badge.svg)](https://github.com/JuveDK/linter-ia/actions/workflows/ci.yml)
[![Release](https://github.com/JuveDK/linter-ia/actions/workflows/release.yml/badge.svg)](https://github.com/JuveDK/linter-ia/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Sistema de análisis estático de ultra-baja latencia implementado en **Rust nativo puro** (cero runtimes externos, integración Zero-Copy SHM con **MEMORIAx v3.0**). Audita desde silicio **x86/x64 Assembly (NASM/MASM/FASM)** y binarios **PE64 (`.exe`/`.dll`)** hasta proyectos completos en **Rust, Go, JS/TS (OXC AST), HTML5/CSS3, Python, Lean 4, SQL, Shell/PowerShell/Batch, YAML/GitHub Actions, Dockerfile, JSON/JSONL/CSV/TOML y Cloudflare Workers**.

---

## 🧠 Sobre el Proyecto y su Creador

> **No soy programador tradicional: dirijo Inteligencia Artificial para diseñar y construir software real.**

`linter-ia` (`asmlint`) nació de una necesidad práctica al desarrollar proyectos complejos con agentes IA: los modelos de lenguaje suelen cometer errores silenciosos cuando no se les audita con rigor — dejar funciones incompletas (`todo!()`, `pass`), escribir **"Tests Teatro"** sin aserciones reales, silenciar advertencias con `#![allow(warnings)]` o `@ts-ignore`, romper contratos entre frontend y backend, o cometer fallos de bajo nivel en Rust y ensamblador.

Este proyecto actúa como un **guardián técnico determinista en Rust nativo** pensado tanto para humanos como para agentes autónomos:
- **Anti-trampas IA (`ai_integrity_engine`)** + **Mutation Testing quirúrgico (`mutate`)** + **Veredicto binario (`--gate`)** para que la IA se autocorrija sin engañar.
- **Formato ultracompacto (`--lin`)**: pensado para consumir el mínimo de tokens dentro de la ventana de contexto de cualquier agente IA.
- **Universal y sin dependencias pesadas**: un único ejecutable compilado en Rust nativo.

---

## ⚡ Instalación en 1 Línea

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/JuveDK/linter-ia/master/install.ps1 | iex
```

**Linux / macOS:**
```bash
curl -fsSL https://raw.githubusercontent.com/JuveDK/linter-ia/master/install.sh | sh
```

**Vía Cargo (multiplataforma):**
```bash
cargo install --git https://github.com/JuveDK/linter-ia --locked
```

---

## ⚡ Arquitectura y Motores Políglotas (v3.1 Universal)

1. **ASM x86/x64 y Binarios PE64 (`.asm`, `.exe`, `.dll`)**:
   - **60+ reglas de silicio y microarquitectura**: ABI Win64, alineación `RSP % 16`, presupuesto de stack `>= 4096` sin `__chkstk` (`0x0007`), sombra de pila, lectura de ranuras no inicializadas (`0x001A`), corrupción de hoja (`0x001B`), `0x0020` con tolerancia a reordenamiento LLVM, `0x003B`, `0x003C`, `0x004C`, `0x004D` (macro-fusión) y `0x000B` (`ExternalAbiBoundary`).
   - **Desensamblado PE64 con CFG + CALL-Graph**: delimitación bifásica de funciones sin NOPs, mapeo IAT, resolución exacta RIP-relative y clasificación automática `@asmlint:pure_kernel`.
   - **Aislamiento en barrido de directorios**: al escanear carpetas, los binarios PE64 compilados (`.exe`/`.dll`/`.sys`) se excluyen automáticamente para evitar ruido de compilador; la auditoría PE64 directa sigue activa al pasar el archivo binario explícitamente.
   - **Anotaciones de contrato directo**: `@asmlint:preserves`, `@asmlint:pure_simd`, `@asmlint:pure_kernel`.
   - **Optimizador Peephole (`--simplify`) y Snippets Canónicos (`list-snippets` / `snippet`)**.

2. **Rust (`.rs`) y Go (`.go`)**:
   - **Rust**: auditoría de silicio (clones/allocations en hot-paths, `unsafe` indocumentados), `Command::new` bajo `windows_subsystem`, `.unwrap()` en handlers HTTP/red, `thread::sleep` en `async`, slicing literal de bytes UTF-8 (`RUST_UTF8_BYTE_SLICE_PANIC`), casts truncantes `.len() as u8/u16/i8/i16` (`RUST_LOSSY_INT_CAST`), bloques `asm!(...)` anidados y JS embebido en raw strings (`r#"..."#`).
   - **Go**: captura de variables en goroutines dentro de bucles, canales sin búfer, `defer` en bucles y descarte ciego de errores.

3. **Web, Fullstack, Datos y Cloudflare Workers**:
   - **JS/TS/JSX/TSX (`oxc_parser` AST)**: sintaxis, seguridad, promesas flotantes sin `await`/`.catch()` (`JS_FLOATING_PROMISE`) y análisis estructural en milisegundos.
   - **HTML5/CSS3**: Mobile-First, XSS, Zero-404, animaciones 60fps, accesibilidad (A11y), rendimiento y auditoría de segundo nivel HTML+JS (`DEAD_CODE_DOM_JS`, `DUPLICATE_LISTENER_OR_TIMER`, `FRONTEND_BACKEND_CONTRACT` contra `.asmlint_contract.lock`).
   - **Cruce Fullstack API + Payload**: verifica rutas `fetch()`/`axios` contra endpoints de backend e inspecciona coherencia de campos JSON (`FULLSTACK_API_PAYLOAD_MISMATCH`).
   - **Datos y Cloudflare**: validación de `JSON`/`JSONL`/`CSV`/`TOML`, secretos/placeholders y auditoría de `wrangler.toml`/`wrangler.jsonc` + Workers.

4. **Integridad Anti-Trampas IA + Taint/Footguns (`ai_integrity_engine`)**:
   - Detección de stubs/TODOs (`AI_PLACEHOLDER_STUB`), tests vacuos o `#[ignore]` sin justificación (`AI_TEST_BYPASS_OR_VACUOUS`), supresiones globales ciegas (`#![allow(warnings)]`, `@ts-nocheck`, `@ts-ignore`, `eslint-disable`, `# type: ignore`) (`AI_GLOBAL_SUPPRESSION_ABUSE`), silenciamiento de errores en I/O/locks (`AI_SILENT_ERROR_SWALLOW`), rastreo taint intra-función SQL/CMD (`AI_TAINT_FLOW_INJECTION`) y TLS/CORS inseguros (`AI_INSECURE_TLS_OR_CORS`).

5. **Lean 4 (`.lean`)**:
   - Detecta `sorry`/`admit`/`sorryAx` (`LEAN_SORRY_OR_ADMIT`), `axiom`/`opaque` sin cuerpo, `unsafe`/`@[implemented_by]`/`@[extern]`/`native_decide`, `@[csimp]` (`LEAN_CSIMP_SOUNDNESS_RISK`), `@[nolint]` y metaprogramación `addDecl` (`LEAN_LINTER_BYPASS_OR_METAPROG`), `#eval`/`#print` residuales e `import` duplicados.

6. **Python (`.py`)**:
   - Indentación mixta, delimitadores, argumentos por defecto mutables (`=[]`/`={}`), `except:` desnudo, `eval`/`exec`/`pickle`/`yaml.load`/`shell=True`, criptografía débil y `tarfile.extractall()` sin `filter=` (`PY_WEAK_CRYPTO_OR_TARFILE`), captura de variable de bucle en `lambda` B023 (`PY_LOOP_VAR_CAPTURE`), `async def` sin `await` RUF029 (`PY_UNUSED_ASYNC`), f-strings SQL, bloqueos en `async` y `open()` sin `with`.

7. **SQL, Shell/PowerShell/Batch, YAML/GitHub Actions y Dockerfile**:
   - **SQL**: `DELETE`/`UPDATE` sin `WHERE`, inyecciones y malas prácticas.
   - **Shell/PS/Batch**: `curl | bash`, `rm -rf $VAR`, `Invoke-Expression`/`iex`.
   - **GitHub Actions (reglas tipo `zizmor`)**: `${{ github.event.* }}` en `run:`, actions sin fijar, `permissions:` faltante o excesivo (`DEVOPS_GHA_EXCESSIVE_PERMISSIONS`), `actions/checkout` sin `persist-credentials: false` (`DEVOPS_GHA_CHECKOUT_PERSIST_CREDS`) y `pull_request_target` + checkout del PR (`DEVOPS_GHA_PR_TARGET_CHECKOUT`).
   - **YAML y Docker**: claves YAML duplicadas, `FROM :latest` y `USER root`.

8. **Complejidad, Contratos Congelados, Cross-Verify y CI**:
   - **Presupuesto de Complejidad (`complexity_engine`)**: complejidad ciclomática, profundidad de anidamiento y longitud por función.
   - **Frozen Contract Lock**: `--freeze-contract` genera `.asmlint_contract.lock` y `--verify-contract` detecta drift de rutas, bindings o símbolos públicos (`CONTRACT_FROZEN_DRIFT`).
   - **Doble Verificación Ortogonal (`--strict-verify`)**: invoca linters/compiladores oficiales instalados (`cargo clippy`, `go vet`, `tsc`, `oxlint`, `ruff`, `lean`, `zizmor`, `hadolint`, `shellcheck`).
   - **Integración CI/Git**: `--changed` (solo archivos modificados en Git), `--baseline` / `--write-baseline`, `--lin`, `--json` y `--sarif` (v2.1.0).

9. **Autofix Quirúrgico Seguro (`--fix` / MCP `asmlint_fix`)**:
   - **ASM (`.asm`)**: solo 3 correcciones físicas deterministas (`cld`, `align 32`, `vzeroupper`). Nunca modifica contratos ABI ni lógica de negocio.
   - **Web (`.html`, `.htm`, `.css` o carpetas)**: `defer` en `<head>`, `rel="noopener noreferrer"` en `target="_blank"`, `<meta name="viewport">` y `overflow-x: hidden`.
   - **Bloqueo de Seguridad PE64**: bloquea `--fix` sobre `.exe`/`.dll`.

10. **Interoperabilidad Zero-Copy SHM con MEMORIAx v3.0**:
    - Sincronización directa de diagnósticos en `Local\MEMORIAx_SHM` mediante `--shm`.

---

## 🚀 Uso del CLI

```bash
# Auditar archivo individual o proyecto completo
asmlint <archivo_o_carpeta>

# Salida ultracompacta LIN (para agentes IA)
asmlint <archivo_o_carpeta> --lin

# Formatos estructurados para CI / GitHub Code Scanning
asmlint <archivo_o_carpeta> --json
asmlint <archivo_o_carpeta> --sarif

# Auditar solo archivos modificados en Git
asmlint . --changed --lin

# Baseline para deuda heredada
asmlint . --write-baseline .asmlint_baseline.json
asmlint . --baseline .asmlint_baseline.json --lin

# Congelar y verificar contratos (rutas, bindings, símbolos públicos)
asmlint . --freeze-contract
asmlint . --verify-contract .asmlint_contract.lock --lin

# Doble verificación ortogonal con herramientas nativas instaladas
asmlint . --strict-verify --lin

# Veredicto binario PASS/FAIL para agentes autónomos (--gate)
asmlint . --gate --changed --strict-verify

# Mapa estructural vivo (módulos, tipos, funciones, huérfanos y duplicados)
asmlint map . --lin
asmlint module-deps src/mi_modulo.rs --lin

# Bóveda local trazable de módulos certificados (export/list/import/yank)
asmlint vault export src/mi_modulo.rs --as mi_modulo --version 1.0.0 --lin
asmlint vault list --lin
asmlint vault import mi_modulo --to ../otro_proyecto/src --lin
asmlint vault yank mi_modulo@1.0.0 --reason "Bug corregido en 1.0.1" --lin

# Mutation Testing quirúrgico en Rust nativo (con restauración atómica)
asmlint mutate . --changed --min-score 80 --max-mutants 25 --lin

# Auditoría directa de binario PE64
asmlint <programa.exe | libreria.dll> --lin

# Autofix seguro (ASM o Web; bloqueado en PE64)
asmlint <archivo.asm | archivo.html | carpeta> --fix

# Sincronización con MEMORIAx SHM
asmlint <archivo_o_carpeta> --shm

# Simplificador Peephole y Snippets Canónicos (ASM)
asmlint <archivo.asm> --simplify
asmlint list-snippets
asmlint snippet win64_frame

# Suite Adversarial Red Team (consola externa interactiva)
asmlint --adversarial [--rounds 10]
.\ejecutar_adversarial.bat
```

---

## 🛠️ Plugin MCP (`asmlint-plugin`)

El servidor MCP (`plugin/asmlint_mcp_server.py`) expone 11 herramientas JSON-RPC 2.0:

| Herramienta | Propósito |
| :--- | :--- |
| `asmlint_scan` | Escaneo universal (`file_path`, `asm_code`, `format`, `shm_sync`, `strict_verify`, `changed_only`, `changed_hunks`, `baseline_path`, `write_baseline_path`, `freeze_contract`, `verify_contract_path`). |
| `asmlint_gate` | Veredicto binario `PASS`/`FAIL` combinando scan + complejidad + contract lock + fronteras + `--strict-verify` + `--mutate` opcional. |
| `asmlint_map` | Mapa estructural vivo del proyecto en LIN/JSON (módulos, tipos, funciones públicas, imports, módulos huérfanos y helpers duplicados). |
| `asmlint_module_deps` | Cierre transitivo de archivos internos, dependencias externas exactas, contrato público, tests y alertas de portabilidad de un módulo. |
| `asmlint_vault` | Bóveda local trazable de módulos certificados (`list`/`export`/`import`/`yank`) con tests obligatorios, SHA-256 y propagación de alertas `VAULT_MODULE_YANKED`. |
| `asmlint_mutate` | Mutation testing quirúrgico sobre archivos productivos (o `--changed`) con restauración atómica y reporte de sobrevivientes. |
| `asmlint_fix` | Autofix seguro de silicio (ASM) y saneamiento HTML/CSS. |
| `asmlint_simplify` | Sugerencias de optimización peephole x86/x64. |
| `asmlint_get_snippet` | Bloques canónicos ASM x64 certificados. |
| `asmlint_list_snippets` | Catálogo de snippets disponibles. |
| `asmlint_suggest` | Registra mejoras propuestas en [`SUGERENCIAS.md`](SUGERENCIAS.md). |

> **Uso responsable de `asmlint vault` (anti-masificación de bugs):** La bóveda está pensada para piezas pequeñas, puras y bien probadas (parsers, utilidades IPC/red, helpers de OS). `export` exige pasar la compuerta estática y llevar tests unitarios (`certified`); `import` registra `.asmlint_modules.lock` con SHA-256 para detectar deriva local (`VAULT_MODULE_MODIFIED`) y propagar alertas críticas (`VAULT_MODULE_YANKED`) a todos los proyectos afectados si se descubre un defecto posterior.

---

## ⚔️ Suite Adversarial & Diccionario LIN

- **Red Team Loop**: protocolo LIN v4.0 sobre `ureq` + `serde` (Rust puro) con confirmación explícita en consola externa (`s/N`) y registro forense en [`.asmlint_breaches.md`](.asmlint_breaches.md).
- **Diccionario LIN v4.0**: ver [`LIN_DICTIONARY.md`](LIN_DICTIONARY.md) y la guía para agentes en [`ASMLINT_AI_GUIDE.md`](ASMLINT_AI_GUIDE.md).

---

## 🔧 Compilación, Pruebas y Sincronización del Plugin

```powershell
# Verificación estricta y tests (37 tests integrados)
cargo clippy --all-targets -- -D warnings
cargo test --quiet
cargo build --release

# Dogfooding sobre el propio repositorio
.\asmlint.exe src --lin
.\asmlint.exe plugin --lin
```

Tras compilar en `--release`, sincronizar `asmlint.exe` y `.agents/skills/asmlint/SKILL.md` hacia `%USERPROFILE%\.gemini\config\plugins\asmlint-plugin\` verificando coincidencia exacta por SHA-256.

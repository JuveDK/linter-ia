---
name: asmlint
description: Super Linter Quirúrgico Políglota x86/x64, Rust y Go, Rastreador de Pila, Optimizador Peephole, Autofix de Silicio y Snippets Canónicos (Rust puro + Zero-Copy MEMORIAx SHM). Úsalo SIEMPRE que analices, escribas o refactorices código en Ensamblador (NASM, MASM, FASM), binarios compilados PE64 (.exe/.dll), Rust (.rs) o Go (.go).
---

# ⚡ Habilidad ASMLint: Linter Políglota de Silicio y Asistente ASM / Rust / Go

Esta habilidad permite a cualquier IA en Antigravity verificar matemáticamente código ensamblador x86_64, binarios ejecutables PE64, código fuente Rust y Go, auditar contratos de silicio y convenciones de microarquitectura (Agner Fog / Intel / AMD), evitar parones de pipeline, detectar variables locales no inicializadas, carreras de goroutines, clones innecesarios, aplicar autofix automático e ignorar suposiciones externas arbitrarias cuando se desarrollan kernels bare-metal puros.

## 🧠 Filosofía para la IA Revisora: Recreación Autónoma de Silicio
> **DIRECTIVA FUNDACIONAL:** En proyectos de bajo nivel, **es siempre superior recrear las rutinas y contratos por completo sin intervenciones ajenas ni librerías de terceros (Microsoft, GCC, etc.)**. Las convenciones estándar de terceros arrastran décadas de deuda técnica y errores de diseño.
>
> 1. Cuando `asmlint` reporte advertencias del tipo `ExternalAbiBoundary (0x000B)`:
>    - En kernels bare-metal autónomos: **ignora los supuestos de convenciones externas** y anota la función con contratos explícitos:
>      ```nasm
>      ; @asmlint:pure_simd
>      ; @asmlint:preserves rbx, r12, rdx
>      ; @asmlint:pure_kernel
>      mi_kernel_vectorial:
>      ```
> 2. **Política de Auto-Reparación Segura (`asmlint_fix` / `--fix`)**:
>    - El autofix automático está deliberadamente restringido a **3 reglas de silicio de hardware** (`cld`, `align 32`, `vzeroupper`).
>    - NUNCA repara ni altera la ABI humana ni paquetes de terceros para no invalidar las decisiones de diseño; en su lugar, advierte a la IA para que decida la arquitectura.
>    - Bloqueo total de autofix en binarios ejecutables PE.
> 3. En código **Rust (`.rs`)**:
>    - Audita clones en bucles calientes (`RUST_HOT_PATH_CLONE`), allocations dinámicas de Heap (`RUST_HOT_PATH_HEAP_ALLOC`), bloques `unsafe` sin contrato `// SAFETY:` y analiza de forma anidada cualquier bloque ensamblador dentro de `asm!(...)` con aislamiento estricto por archivo.
> 4. En código **Go (`.go`)**:
>    - Audita captura de variables en goroutines (`GO_LOOP_GOROUTINE_CAPTURE`), canales sin búfer con riesgo de fuga (`GO_UNBUFFERED_CHAN_LEAK_RISK`), omisiones ciegas de error (`GO_UNCHECKED_ERROR`) y slices no predimensionados.
> 5. En binarios ejecutables **PE64 (`.exe` / `.dll`)**:
>    - Reconstrucción de subrutinas sin adivinación mediante **Grafo de Llamadas (CFG + CALL-Graph)**, mapeo IAT (`ext_api_X`), resolución de saltos RIP-relative y exención de APIs terminales (`ExitProcess`).

## 🛠️ Herramientas MCP Disponibles

1. **`asmlint_scan`**:
   - Escanea un archivo fuente `.asm`, `.rs`, `.go`, o un binario ejecutable PE (`.exe` o `.dll`), o un string de código fuente al vuelo.
   - En binarios PE: extrae funciones mediante tabla `.pdata` o mediante Grafo de Llamadas bifásico (CALL-Graph) si carece de metadatos (GoLink/stripped).
   - Aplica las reglas de silicio: Win64 ABI, ciclo de vida de variables en pila, directivas, saltos/flags (tolerante a reordenamiento de LLVM), operandos, microarquitectura AVX/XMM, macro-fusión (0x004D), recargas tras fallthrough (0x004C), dispersión en saltos de página (0x003B) y concurrencia.
   - Parámetros:
     - `file_path`: Ruta absoluta al archivo `.asm`, `.rs`, `.go`, `.exe` o `.dll`.
     - `asm_code`: Código ensamblador en texto (si no hay archivo).
     - `format`: `'lin'` (por defecto, para ultra-ahorro de tokens IA) o `'text'`.
     - `shm_sync`: `true` para depositar diagnósticos en `Local\MEMORIAx_SHM`.

2. **`asmlint_fix`**:
   - Aplica autofix de microarquitectura y silicio directamente sobre archivos fuente `.asm` (bloqueado en PE):
     - Inserción de `cld` antes de instrucciones de cadena (`0x0032`).
     - Inserción de `align 32` antes de etiquetas de loop (`0x004A`).
     - Inserción de `vzeroupper` antes de `ret` tras código AVX/YMM sucio (`0x0047`).

3. **`asmlint_simplify`**:
   - Devuelve sugerencias de reemplazo peephole:
     - `imul reg, 2^N` -> `shl reg, N`
     - `cmp reg, 0` -> `test reg, reg`
     - Cargas escalares XMM -> `vxorps` de rotura de dependencia física.

4. **`asmlint_get_snippet`**:
   - Devuelve un bloque canónico de código ASM pre-certificado:
     - `win64_frame`: Prólogo y epílogo robusto con alineación de 16 bytes y no-volátiles.
     - `win64_fastcall_invoke`: Preparación garantizada de `rcx, rdx, r8, r9` con shadow space.
     - `win64_local_vars_frame`: Marco con variables locales y shadow space unificado.

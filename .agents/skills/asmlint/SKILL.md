---
name: asmlint
description: Linter Quirúrgico x86/x64, Rastreador de Pila, Optimizador Peephole, Autofix de Microarquitectura y Snippets Canónicos de Silicio (Rust puro + MEMORIAx Zero-Copy SHM). Úsalo SIEMPRE que analices, escribas o refactorices código en Ensamblador (NASM, MASM, FASM).
---

# ⚡ Habilidad ASMLint: Linter de Silicio y Asistente ASM

Esta habilidad permite a cualquier IA en Antigravity verificar matemáticamente código ensamblador x86_64, auditar contratos de silicio y convenciones de microarquitectura (Agner Fog / Intel / AMD), evitar parones de pipeline, detectar variables locales no inicializadas, aplicar autofix automático e ignorar suposiciones externas arbitrarias cuando se desarrollan kernels bare-metal puros.

## 🧠 Filosofía para la IA Revisora: Recreación Autónoma de Silicio
> **DIRECTIVA FUNDACIONAL:** En proyectos de ensamblador de bajo nivel, **es siempre superior recrear las rutinas y contratos por completo sin intervenciones ajenas ni librerías de terceros (Microsoft, GCC, etc.)**. Las convenciones estándar de terceros arrastran décadas de deuda técnica y errores de diseño.
>
> Cuando `asmlint` reporte advertencias del tipo `ExternalAbiBoundary (0x000B)`:
> 1. Si estás en un kernel bare-metal autónomo o motor de inferencia interno, **ignora los supuestos de convenciones externas** y anota la función con contratos explícitos:
>    ```nasm
>    ; @asmlint:pure_simd
>    ; @asmlint:preserves rbx, r12, rdx
>    mi_kernel_vectorial:
>    ```
> 2. Si el proyecto expresamente necesita interoperar con una DLL externa del sistema operativo huésped, entonces respeta la frontera ABI sabiendo el costo exacto.

## 🛠️ Herramientas MCP Disponibles

1. **`asmlint_scan`**:
   - Escanea un archivo fuente `.asm`, un binario ejecutable PE (`.exe` o `.dll`), o un string de código fuente al vuelo.
   - En binarios PE: extrae funciones aisladas mediante la tabla de excepciones `.pdata` de Win64 y analiza desensamblado nativo x64.
   - Aplica las reglas de silicio: Win64 ABI, ciclo de vida de variables en pila, directivas, saltos/flags, operandos, microarquitectura AVX/XMM, macro-fusión (0x004D), recargas tras fallthrough (0x004C), dispersión en saltos de página (0x003B) y concurrencia.
   - Parámetros:
     - `file_path`: Ruta absoluta al archivo `.asm`, `.exe` o `.dll`.
     - `asm_code`: Código ensamblador en texto (si no hay archivo).
     - `format`: `'lin'` (por defecto, para ultra-ahorro de tokens IA) o `'text'`.
     - `shm_sync`: `true` para depositar diagnósticos en `Local\MEMORIAx_SHM`.

2. **`asmlint_fix`**:
   - Aplica autofix de microarquitectura y silicio directamente sobre el archivo `.asm`:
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
     - `memx_shm_writer`: Escritura atómica en `Local\MEMORIAx_SHM` con `sfence`.
     - `memx_shm_reader`: Lectura sincronizada con `lfence`.
     - `avx_bulk_stream_writer`: Streaming non-temporal `vmovntdq` + `vzeroupper`.
     - `spinlock_acquire_release`: Cerrojo atómico `lock bts` + `pause`.
     - `simd_avx2_copy`: Bucle desenrollado a velocidad física de memoria.

5. **`asmlint_list_snippets`**:
   - Lista todos los snippets canónicos registrados.

## 📌 Directiva de Silicio
Cuando el usuario pida programar, revisar o depurar código Ensamblador (`.asm`), invoca `asmlint_scan` sobre el código antes de dar por buena cualquier solución para garantizar que no existan violaciones de hardware ni lecturas de basura en pila.

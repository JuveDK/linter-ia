# ⚡ ASMLint: Protocolo y Guía Universal para Agentes IA

Este documento instruye a cualquier Inteligencia Artificial o Agente Autónomo (Antigravity, Claude, GPT, Cursor, etc.) sobre cómo interactuar con `asmlint` y garantizar estabilidad absoluta de silicio en código x86/x64 Assembly.

---

## 1. ¿Por Qué es Obligatorio Usar ASMLint?

El desarrollo de bajo nivel no perdona *bypasses* cosméticos. Si una IA genera código ensamblador con:
* Pila desalineada (`RSP % 16 != 0` antes de `call`),
* Omisión de los 32 bytes de shadow space (`sub rsp, 28h`),
* Destrucción no resguardada de registros no-volátiles (`RBX, RSI, RDI, RBP, R12-R15`),
* Lectura de basura no inicializada en ranuras de pila (`[rsp + offset]`),
* Falsas dependencias XMM escalares o falta de `vzeroupper` en transiciones AVX,

el programa detonará violaciones de acceso de hardware (`0xC0000005`), fallos `#GP` o parones severos en el pipeline de la CPU.

---

## 2. Invocación desde Herramientas MCP (Model Context Protocol)

El plugin oficial `asmlint-plugin` expone las siguientes 4 herramientas MCP JSON-RPC 2.0:

### A. `asmlint_scan`
Escanea código ensamblador (archivo en disco o string directo en memoria):
```json
{
  "file_path": "d:\\ruta\\al\\archivo.asm",
  "format": "lin",
  "shm_sync": true
}
```
* **Respuesta en Éxito:** `LINT:OK|0_ERRORS` (1 token consumido).
* **Respuesta con Errores:**
  ```text
  LINT:FAIL|COUNT:1[
    L24:0x01F4|ERR|0x0008|MissingFunctionEpilogue
  ]
  ```

### B. `asmlint_simplify`
Analiza microarquitectura y devuelve optimizaciones peephole automáticas:
```json
{
  "asm_code": "imul rax, 8\nmovss xmm0, dword ptr [rsp + 16]"
}
```

### C. `asmlint_get_snippet`
Recupera plantillas canónicas certificadas de silicio:
```json
{
  "snippet_name": "win64_frame"
}
```
Snippets disponibles:
1. `win64_frame` (Prólogo/epílogo robusto, alineación 16B y no-volátiles).
2. `win64_fastcall_invoke` (Shadow space y balance automático de llamada).
3. `win64_local_vars_frame` (Marco local con shadow space unificado).
4. `memx_shm_writer` (Escritura atómica en `Local\MEMORIAx_SHM` con `sfence`).
5. `memx_shm_reader` (Lectura sincronizada con `lfence`).
6. `avx_bulk_stream_writer` (Streaming non-temporal masivo `vmovntdq` + `vzeroupper`).
7. `spinlock_acquire_release` (Cerrojo atómico `lock bts` + `pause`).
8. `simd_avx2_copy` (Bucle desenrollado a velocidad física de bus).

### D. `asmlint_list_snippets`
Lista todos los nombres y descripciones de los bloques canónicos disponibles.

---

## 3. Invocación por Línea de Comandos (CLI Nativo)

Cualquier agente con terminal de comandos puede ejecutar directamente el binario compilado:

```bash
# Análisis rápido en formato LIN ultracompacto:
.\asmlint.exe --lin archivo.asm

# Análisis con sincronización en MEMORIAx SHM:
.\asmlint.exe --shm archivo.asm

# Sugerencias peephole:
.\asmlint.exe --simplify archivo.asm

# Obtener snippet canónico:
.\asmlint.exe snippet win64_frame
```

---

## 4. Regla de Oro para Agentes IA
> **MANDATO:** Toda modificación, corrección o generación de rutinas en Ensamblador (`.asm`) DEBE ser validada ejecutando `asmlint_scan` antes de entregarla al usuario. Solo cuando el resultado sea `LINT:OK|0_ERRORS`, el código se considerará matemáticamente seguro para ejecución en silicio.

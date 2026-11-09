# ⚡ ASMLint: Protocolo y Guía Universal para Agentes IA

Este documento instruye a cualquier Inteligencia Artificial o Agente Autónomo (Antigravity, Claude, GPT, Cursor, etc.) sobre cómo interactuar con `asmlint` y garantizar estabilidad absoluta de silicio en código x86/x64 Assembly sin caer en sesgos ni dogmas de compiladores o convenciones humanas ajenas.

---

## 0. Manifiesto de Autonomía de Silicio para la IA Revisora

> **DIRECTIVA FUNDACIONAL:**
> En desarrollo de software en ensamblador de bajo nivel, **es siempre superior recrear las rutinas y contratos por completo sin intervenciones ajenas ni librerías de terceros (Microsoft, GCC, etc.)**. Las convenciones estándar externas arrastran décadas de deuda técnica y suposiciones ineficientes.
>
> 1. **Física del Procesador vs Convenciones Humanas:**
>    `asmlint` no valida "lo que un fabricante dice que es estándar", sino cómo responde físicamente la CPU a nivel de decodificador, pipelines, puertos de ejecución, buffers de reordenamiento (ROB), TLB y jerarquía de memoria caché.
> 2. **Evaluación de Advertencias de Frontera (`0x000B - ExternalAbiBoundary`):**
>    Cuando `asmlint` advierte sobre convenciones externas de Microsoft:
>    - **En motores y kernels bare-metal autónomos:** La IA debe ignorar esas advertencias y anotar sus contratos vectoriales propios:
>      ```nasm
>      ; @asmlint:pure_simd
>      ; @asmlint:preserves rbx, r12, rdx
>      asm_custom_kernel:
>      ```
>    - **En interfaces con el SO:** La IA debe cumplir los contratos externos únicamente cuando sea estrictamente obligatorio comunicarse con DLLs del sistema operativo huésped.

---

## 1. ¿Por Qué es Obligatorio Usar ASMLint?

El desarrollo de bajo nivel no perdona *bypasses* cosméticos. Si una IA genera código ensamblador con:
* Pila desalineada (`RSP % 16 != 0` antes de `call`),
* Destrucción no resguardada de registros no-volátiles sin contrato explícito,
* Lectura de basura no inicializada en ranuras de pila (`[rsp + offset]`),
* Falsas dependencias XMM escalares o falta de `vzeroupper` en transiciones AVX,
* Recargas redundantes tras fallthrough (`0x004C`) o ruptura de macro-fusión (`0x004D`),
* Saltos strided mayores a 4096 bytes en bucles sin prefetch (`0x003B`),

el programa detonará violaciones de acceso de hardware (`0xC0000005`), fallos `#GP` o parones severos en el pipeline de la CPU.

---

## 2. Invocación desde Herramientas MCP (Model Context Protocol)

El plugin oficial `asmlint-plugin` expone las siguientes 5 herramientas MCP JSON-RPC 2.0:

### A. `asmlint_scan`
Escanea código ensamblador (archivo `.asm`, binario PE `.exe`/`.dll`, o string directo en memoria):
```json
{
  "file_path": "d:\\ruta\\al\\archivo.asm", // o "d:\\ruta\\al\\programa.exe"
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

### B. `asmlint_fix`
Aplica parches automáticos seguros de microarquitectura (inyección de `cld`, `align 32` en loops y `vzeroupper` antes de `ret`):
```json
{
  "file_path": "d:\\ruta\\al\\archivo.asm"
}
```

### C. `asmlint_simplify`
Analiza microarquitectura y devuelve optimizaciones peephole automáticas:
```json
{
  "asm_code": "imul rax, 8\nmovss xmm0, dword ptr [rsp + 16]"
}
```

### D. `asmlint_get_snippet`
Recupera plantillas canónicas certificadas de silicio:
```json
{
  "snippet_name": "win64_frame"
}
```

### E. `asmlint_list_snippets`
Lista todos los nombres y descripciones de los bloques canónicos disponibles.

---

## 3. Invocación por Línea de Comandos (CLI Nativo)

```bash
# Análisis rápido en formato LIN ultracompacto:
.\asmlint.exe <archivo.asm> --lin

# Análisis con sincronización en MEMORIAx SHM:
.\asmlint.exe <archivo.asm> --shm

# Autofix quirúrgico de silicio:
.\asmlint.exe <archivo.asm> --fix

# Sugerencias peephole:
.\asmlint.exe <archivo.asm> --simplify

# Obtener snippet canónico:
.\asmlint.exe snippet win64_frame

# Lanzar suite adversarial Red Team (con confirmación en consola externa):
.\asmlint.exe --adversarial [--rounds 10]
```

---

## 4. Protocolo de Auditoría Adversarial (Auto-Mejora Continua)

Cuando se ejecute el comando `/asmlint-adversarial`:
1. Se abre una consola externa independiente con el título:
   `ASMLINT-ADVERSARIAL // RED-TEAM HACKER ENGINE // ATTACK-DEFENSE LOOP`
2. La terminal exige confirmación explícita del operador (`s/N`) antes de cualquier conexión de red.
3. El agente atacante utiliza el formato ultra-denso **LIN v4.0** especificando los invariantes a romper.
4. Cualquier fallo o falso negativo genera la señal de parada y queda registrado en `.asmlint_breaches.md` para auto-reparación del motor.

---

## 5. Regla de Oro para Agentes IA
> **MANDATO:** Toda modificación, corrección o generación de rutinas en Ensamblador (`.asm`) DEBE ser validada ejecutando `asmlint_scan` antes de entregarla al usuario. Solo cuando el resultado sea `LINT:OK|0_ERRORS`, el código se considerará matemáticamente seguro para ejecución en silicio.

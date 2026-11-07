---
name: asmlint
description: Linter Quirúrgico x86/x64, Rastreador de Pila, Optimizador Peephole y Snippets Canónicos de Silicio (Rust puro + MEMORIAx Zero-Copy SHM). Úsalo SIEMPRE que analices, escribas o refactorices código en Ensamblador (NASM, MASM, FASM).
---

# ⚡ Habilidad ASMLint: Linter de Silicio y Asistente ASM

Esta habilidad permite a cualquier IA en Antigravity verificar matemáticamente código ensamblador x86_64, auditar la convención Win64 ABI, evitar parones de microarquitectura (Agner Fog), detectar variables locales de pila no inicializadas y obtener bloques canónicos de silicio de ultra-alto rendimiento.

## 🚀 Flujo de Trabajo Rápido para IAs

### 1. Auditoría Rápida de Código ASM
Siempre que crees o edites código ensamblador, ejecuta la herramienta MCP `asmlint_scan` o el CLI en modo LIN para una verificación instantánea:

```bash
.\asmlint.exe --lin <archivo.asm>
```
* **Salida limpia (cero errores):** `LINT:OK|0_ERRORS`
* **Salida con problemas:** Devuelve la lista compacta de líneas y códigos de error exactos sin desperdiciar tokens.

### 2. Detección y Prevención de Violaciones Comunes
* **0x0001 (StackMisaligned):** Exige que `RSP % 16 == 0` antes de cualquier instrucción `call`.
* **0x0002 (MissingShadowSpace):** Exige al menos 32 bytes de reserva (`sub rsp, 28h` o superior) en el prólogo previo a invocar APIs Win32.
* **0x0003 (NonVolatileClobber):** Prohíbe modificar `RBX, RSI, RDI, RBP, R12-R15` sin preservarlos previamente con `push`.
* **0x001A (UninitializedStackRead):** Bloquea lecturas sobre variables locales de pila que no hayan recibido un valor antes.
* **0x0047 (MissingVZeroUpper):** Exige `vzeroupper` al terminar rutinas que emplean registros AVX (`ymm0-ymm15`).
* **0x0048 (XmmFalseDependency):** Rompe falsas dependencias de registros XMM escalares (`movss`) anteponiendo `vxorps`.

### 3. Uso de Bloques Canónicos Pre-Certificados
No inventes prólogos ni bucles desde cero si hay un snippet canónico probado:
* `asmlint snippet win64_frame`: Prólogo y epílogo robusto para funciones generales.
* `asmlint snippet win64_fastcall_invoke`: Preparación garantizada de llamadas Win32 con paso de argumentos en `RCX, RDX, R8, R9`.
* `asmlint snippet win64_local_vars_frame`: Marco local de pila para variables dinámicas y shadow space.
* `asmlint snippet memx_shm_writer`: Escritura atómica en `Local\MEMORIAx_SHM` con barreras `sfence`.
* `asmlint snippet simd_avx2_copy`: Bucle desenrollado para transferencias masivas a velocidad física de memoria.

### 4. Optimizador Peephole
Usa `asmlint_simplify` o `asmlint --simplify <archivo.asm>` para descubrir sustituciones de instrucciones de menor ciclo de reloj:
* `imul reg, 2^N` -> `shl reg, N`
* `cmp reg, 0` -> `test reg, reg`

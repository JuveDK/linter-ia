# asmlint (Linter Quirúrgico x86_64, Simplificador y Asistente ASM en Silicio)

Sistema de análisis estático, rastreo de ciclo de vida de variables locales, optimización peephole y biblioteca de bloques canónicos para **x86/x64 Assembly (NASM / MASM / FASM)** implementado en **Rust nativo puro**. Diseñado para operar con latencias de microsegundos (~135 µs) e integración Zero-Copy SHM con **MEMORIAx v3.0**.

---

## ⚡ Características Principales

1. **Catálogo Completo de 60 Reglas de Silicio & ABI Win64**:
   - Respaldo estricto de manuales de microarquitectura (Agner Fog, Intel 64/IA-32, AMD64).
   - Detección de desalineación de pila (`RSP % 16 != 0`), falta de shadow space (32B), sobreescritura de registros no-volátiles (`RBX, RSI, RDI, RBP, R12-R15`) y clobbering de argumentos (`RCX, RDX, R8, R9`).
   - Mitigación de parones de pipeline por falsas dependencias escalares en registros XMM y control de transiciones AVX con `vzeroupper`.
   - Control de sincronización y barreras de memoria (`sfence`, `lfence`, spinlocks con `pause` y validación de prefijo atómico `lock`).

2. **Rastreador de Marco de Pila y Ciclo de Vida de Variables**:
   - Análisis físico de ranuras de pila (`[rsp + offset]`, `[rbp - offset]`).
   - Detección de lecturas no inicializadas de variables locales en pila (`UninitializedStackRead`).
   - Detección de accesos fuera de rango del marco local (`StackFrameOutOfBounds`).
   - Detección de punteros locales colgantes retornados en `RAX` (`DanglingStackPointerReturn`).

3. **Optimizador Peephole**:
   - Reemplazo automático de multiplicaciones por desplazamientos lógicos (`imul reg, 2^N -> shl reg, N`).
   - Sustitución de comparaciones con cero por `test reg, reg` aptas para macro-fusión directa en decodificador.
   - Ruptura física de falsas dependencias en cargas XMM escalares (`vxorps`).

4. **Biblioteca de Snippets Canónicos Certificados**:
   - Marcos de función estándar Win64 (`win64_frame`, `win64_fastcall_invoke`, `win64_local_vars_frame`).
   - Protocolo de escritura y lectura atómica en memoria compartida (`memx_shm_writer`, `memx_shm_reader`).
   - Transferencia no-temporal masiva en streaming AVX2 (`avx_bulk_stream_writer`, `simd_avx2_copy`).
   - Cerrojos spinlock de bajo consumo (`spinlock_acquire_release`).

5. **Interoperabilidad Zero-Copy SHM**:
   - Conexión directa con la memoria de silicio de **MEMORIAx v3.0** (`Local\MEMORIAx_SHM`) para transmisión de diagnósticos instantánea a otros agentes o herramientas MCP.

---

## 🚀 Uso del CLI

### Análisis Estándar
```bash
asmlint <archivo.asm>
```

### Modo LIN (Consumo Ultracompacto para Agentes / Token-Purity)
```bash
asmlint <archivo.asm> --lin
# Salida en éxito: LINT:OK|0_ERRORS
# Salida con fallos: LINT:FAIL|COUNT:N[ ... ]
```

### Modo Memoria Compartida (MEMORIAx SHM)
```bash
asmlint <archivo.asm> --shm
```

### Modo Simplificador Peephole
```bash
asmlint <archivo.asm> --simplify
```

### Consultar Bloques Canónicos (Snippets)
```bash
asmlint list-snippets
asmlint snippet win64_frame
```

---

## 🧪 Pruebas Automatizadas y Calidad

El proyecto cuenta con una suite completa de pruebas unitarias y de integración que cubren los 7 grupos de reglas, dialectos y casos canónicos:

```bash
cargo test
cargo clippy --all-targets --all-features
```

* **Estado de Clippy:** 0 errores, 0 advertencias.
* **Tests:** 13/13 pruebas pasando al 100%.

# MAPA Maestro Definitivo: Linter ASM Quirúrgico de Silicio, Simplificador y Asistente (Rust + MEMORIAx)

Sistema de análisis estático, rastreo de ciclo de vida de variables locales, simplificación, autofix y generación de código de ultra-alto rendimiento para **x86/x64 Assembly (NASM / MASM / FASM)** implementado en **Rust nativo puro**. Integra conexión directa por **Zero-Copy SHM** a **MEMORIAx v3.0**, un catálogo exhaustivo de **reglas de silicio/ABI (respaldadas por los manuales de Agner Fog e Intel/AMD)**, un **Manifiesto Anti-Bypass de Silicio**, un motor de **simplificación peephole**, una **biblioteca de bloques canónicos pre-certificados** y un **rastreador dinámico de variables no estáticas en pila y registros**.

---

## 1. Manifiesto Anti-Bypass y Autonomía de Silicio (Garantía de Solución Real)

En desarrollo de bajo nivel, los *bypasses* cosméticos y la adopción ciega de convenciones de terceros (Microsoft, GCC) solo ocultan el problema hasta que la CPU detona un `Access Violation (0xC0000005)` o entra en degradación de microsegundos.

`asmlint` opera bajo el principio de **Verificación Física de Estado**:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          FILTRO ANTI-BYPASS DE ASMLINT                      │
├───────────────────────────────┬─────────────────────────────────────────────┤
│ ⊗ Bypass Falso / Dogma Ajeno  │ ⚡ Solución Real de Silicio (Exigida)        │
├───────────────────────────────┼─────────────────────────────────────────────┤
│ Forzar `and rsp, -16` a ciegas │ Calcular matemáticamente el delta acumulado │
│ rompiendo el puntero de marco │ para que `(stack_alloc + 8) % 16 == 0`.     │
├───────────────────────────────┼─────────────────────────────────────────────┤
│ Silenciar advertencias de AVX │ Verificar si `YMM` está sucio y exigir      │
│ o emitir `vzeroupper` erróneo │ `vzeroupper` para limpiar el estado en 0 ns.│
├───────────────────────────────┼─────────────────────────────────────────────┤
│ Cargar `movups` para evitar   │ Usar `vxorps` para romper físicamente la    │
│ falsas dependencias escalares │ falsa dependencia en la tabla RAT (0 ciclos)│
├───────────────────────────────┼─────────────────────────────────────────────┤
│ Rellenar con NOPs 0x90 simples│ Usar NOPs multibyte oficiales de hardware   │
│ que queman ciclos de ejecución│ descartados en el front-end del decodificador│
├───────────────────────────────┼─────────────────────────────────────────────┤
│ Asumir que la pila tiene ceros│ Exigir `mov [rsp + offset], val` antes de   │
│ al invocar variables locales  │ permitir cualquier lectura sobre esa ranura.│
├───────────────────────────────┼─────────────────────────────────────────────┤
│ Asumir convenciones de MSVC   │ Anotaciones de contrato directo en kernel:   │
│ forzadas sobre código vectorial│ `; @asmlint:pure_simd` / `@asmlint:preserves`│
└───────────────────────────────┴─────────────────────────────────────────────┘
```

---

## 2. Pilares del Sistema

0. **Arquitectura Políglota Unificada de Doble Capa:** Unificación en un solo binario del análisis de Ensamblador x64, binarios PE64, Rust (.rs) con inspección anidada de `asm!`, y Go (.go) con escape analysis y control de concurrencia, más orquestación transparente de Clippy y golangci-lint con aislamiento estricto por archivo.

1. **Linter Quirúrgico de Silicio:** Detección matemática de crashes de hardware, alineación de pila, contratos ABI, macro-fusión (`0x004D`), recargas redundantes tras fallthrough (`0x004C`), dispersión de memoria (`0x003B`), shadow space y transiciones AVX con `vzeroupper`.
2. **Motor Autofix Quirúrgico (`--fix`):** 
   - **Delimitación Estricta de Silicio:** Diseñado con rigor matemático. Solo aplica **3 transformaciones de silicio físicas certificadas**:
     1. Inyección de `cld` (`0x0032`) previo a instrucciones de cadena.
     2. Inyección de `align 32` (`0x004A`) en cabeceras de bucle.
     3. Inyección de `vzeroupper` (`0x0047`) antes de `ret` tras estado AVX sucio.
   - **No-Intervención en la ABI:** NUNCA altera convenciones humanas ni paquetes de terceros; emite advertencias informativas (`0x000B`) para que la IA decida la arquitectura.
   - **Guarda Anti-Corrupción:** Bloqueo absoluto de `--fix` sobre binarios PE (`.exe`/`.dll`).
3. **Rastreador de Variables Locales / Marco de Pila:** Monitoreo dinámico de ranuras en pila con validación de rango continuo (`offset >= s.offset && offset < s.offset + size`), exención legítima de shadow space/argumentos del llamador (`[rsp + 28h..]`) y retención de marco ante retornos múltiples.
4. **Simplificador de Microarquitectura (*Peephole Optimizer*):** Reemplazo de instrucciones lentas por primitivas óptimas de hardware.
5. **Bloques Canónicos Certificados (*Snippets de Silicio*):** Plantillas libres de defectos para llamadas, memoria compartida y copias SIMD.
6. **Interoperabilidad Zero-Copy SHM:** Conexión ultrarrápida con `MEMORIAx v3.0`.
7. **Suite Adversarial & Agente Red Team (LIN v4.0 + OpenAI-Compatible):** Arnés de pruebas de ataque/defensa en Rust nativo puro (`ureq` + `serde`), consola externa con título y telemetría en tiempo real, protocolo de comunicación IA⇔IA en **LIN v4.0**, cerrojo de autorización explícito para protección de saldo de API, lanzador de escritorio independiente (`ejecutar_adversarial.bat`) y reporte forense `.asmlint_breaches.md`.
8. **Marco Matemático Formal de Silicio (`MATHEMATICAL_FOUNDATIONS.md`):** Formalización de los invariantes de hardware: alineación modular $(\Delta_{\text{rsp}} + 8) \pmod{16} == 0$, límite de página física $(\text{offset} \gg 12) \neq 0$ y bitmasking $O(1)$ de registros volátiles.

---

## 3. Catálogo de Reglas y Novedades (Upgrades 1 a 4)

### Grupo I: Convención Win64 ABI & Contratos de Función
* `0x0001` - **`StackMisaligned`**: Pila desalineada a 16 bytes previa a `call` (`RSP & 0xF != 0`). *Exenta en llamadas a APIs terminales (`ExitProcess`, `TerminateProcess`).*
* `0x0002` - **`MissingShadowSpace`**: Omitir los 32 bytes de shadow space (`sub rsp, 28h`). *Exenta en llamadas a APIs terminales.*
* `0x0003` - **`NonVolatileClobber`**: Sobrescribir registros no-volátiles sin resguardo ni contrato `@asmlint:preserves`. *Inhibido en subrutinas `@asmlint:pure_kernel`.*
* `0x0004` - **`MissingNonVolatileRestore`**: `push` de no-volátil sin su respectivo `pop` antes de `ret`.
* `0x0005` - **`UnbalancedStackOnRet`**: Retornar con desfase acumulado en `rsp`.
* `0x0006` - **`RedundantShadowAllocation`**: Múltiples asignaciones de shadow space consecutivas.
* `0x0007` - **`ExcessiveStackAllocation`**: Asignación local $> 4096$ bytes sin llamar a `__chkstk`.
* `0x0008` - **`MissingFunctionEpilogue`**: Función que carece de `ret` o salto terminal.
* `0x0009` - **`CalleeArgumentClobber`**: Reutilizar `rcx, rdx, r8, r9` tras un `call` convencional no anotado.
* `0x000A` - **`InvalidRetImmediate`**: Uso de `ret N` en modo de 64 bits.
* `0x000B` - **`ExternalAbiBoundary`**: Llamada a API externa de Microsoft documentada para que la IA decida si ignora la convención o la recrea de forma autónoma.

### Grupo II: Flujo de Control y Saltos
* `0x0020` - **`JumpWithoutComparison`**: Salto condicional sin comparación previa. *Tolerante a reordenamiento de LLVM/rustc (`mov`/`lea` intermedios) y saltos encadenados mediante seguimiento de `last_flag_setter`.*

### Grupo V: Operandos, Memoria y Punteros
* `0x001A` - **`UninitializedStackRead`**: Lectura de ranura no inicializada. *Evaluación por rango continuo para escrituras SIMD y estructuras compuestas.*
* `0x001B` - **`StackFrameOutOfBounds`**: Escritura o lectura fuera del marco. *Exención legal de shadow space y zona de parámetros del llamador en funciones hoja.*
* `0x003A` - **`RipRelativeDisplacementOverflow`**: Desplazamiento RIP relativo fuera de rango.
* `0x003B` - **`StridedScatterOverhead`**: Operandos de memoria con escala o desplazamiento mayor a 4096 bytes dentro de bucles cerrados sin prefetch.
* `0x003C` - **`ZeroedPointerDereference`**: Desreferencia de registro en cero. *Corte estricto de propagación en ret, jmp, ud2 y call.*

### Grupo VI: Optimización de Microarquitectura
* `0x0047` - **`MissingVzeroupper`**: Transición de código AVX a SSE sin `vzeroupper` (Auto-reparable con `--fix`).
* `0x0049` - **`BrokenMacroFusion`**: Instrucciones intermedias que rompen el par de decodificación rápida `cmp/test` + `jcc`.
* `0x004A` - **`UnpaddedLoopTarget`**: Cabecera de bucle desalineada a 32 bytes (Auto-reparable con `--fix`).
* `0x004C` - **`RedundantReloadAfterFallthrough`**: Recarga innecesaria del mismo registro desde el mismo origen tras bifurcación o fallthrough en menos de 4 ciclos.
* `0x004D` - **`MacroFusionHazard`**: Instrucción neutral que no modifica flags (`mov`, `lea`, `nop`) colocada entre `cmp/test` y `jcc`, impidiendo la fusión en el front-end de la CPU y duplicando slots en el ROB.

---

## 4. Anotaciones de Contrato Directo (ABI Annotations)

Para proyectos bare-metal o recreación pura sin intervención ajena:
```nasm
; @asmlint:pure_simd
; @asmlint:preserves rbx, r12, rdx
; @asmlint:pure_kernel
asm_custom_kernel:
    ; el linter no emitirá falsos positivos de Win64 estándar
    ret
```

---

## 5. Arquitectura Implementada en Upgrade 4: Motor de Grafo de Silicio (CFG + CALL-Graph)

### Estado: IMPLEMENTADO Y CERTIFICADO EN PRODUCCIÓN
Para eliminar por completo la heurística y garantizar precisión matemática en binarios sin `.pdata`:
1. **Reconstructor de Grafo de Llamadas (Fase 1 - Pre-escaneo)**:
   - Indexar todos los destinos numéricos de instrucciones `CALL` y el `EntryPoint` del PE como raíces de funciones genuinas.
   - Detección de firmas de prólogo contiguas sin relleno NOP.
2. **Clasificador de Ámbito (Público vs Subrutina Privada)**:
   - Las funciones raíz (`EntryPoint`, exports) exigen estricto cumplimiento de Win64 ABI (`RSP % 16 == 0`, shadow space de 32 bytes).
   - Las subrutinas identificadas como privadas heredan automáticamente el contrato `@asmlint:pure_kernel` (cero advertencias por manipulación interna de argumentos o registros volátiles).
3. **Delimitación Estricta por Bloques Básicos (CFG Terminator)**:
   - El fin de una subrutina queda matemáticamente sellado por instrucciones terminales incondicionales (`ret`, `jmp` exterior, `ud2`), aislando su estado de pila del siguiente bloque.
4. **Mapeo IAT y Resolución RIP-Relative**:
   - Resolución de llamadas indirectas vía ranuras IAT (`base_iat_rva + idx * 8`) y corrección de la suma doble de `next_ip`.

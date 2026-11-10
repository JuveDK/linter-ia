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

0. **Arquitectura Políglota Unificada de Doble Capa:** Unificación en un solo binario del análisis de Ensamblador x64, binarios PE64, Rust (.rs) con inspección anidada de sm!, y Go (.go) con escape analysis y control de concurrencia, más orquestación transparente de Clippy y golangci-lint.


1. **Linter Quirúrgico de Silicio:** Detección matemática de crashes de hardware, alineación de pila, contratos ABI, macro-fusión (`0x004D`), recargas redundantes tras fallthrough (`0x004C`), dispersión de memoria (`0x003B`), shadow space y transiciones AVX con `vzeroupper`.
2. **Motor Autofix Quirúrgico (`--fix`):** Corrección automática de silicio sin alterar la lógica de negocio (inyección de `cld`, `align 32` en cabeceras de loops y `vzeroupper` antes de `ret`).
3. **Rastreador de Variables Locales / Marco de Pila:** Monitoreo dinámico de ranuras en pila y registros volátiles vivos.
4. **Simplificador de Microarquitectura (*Peephole Optimizer*):** Reemplazo de instrucciones lentas por primitivas óptimas de hardware.
5. **Bloques Canónicos Certificados (*Snippets de Silicio*):** Plantillas libres de defectos para llamadas, memoria compartida y copias SIMD.
6. **Interoperabilidad Zero-Copy SHM:** Conexión ultrarrápida con `MEMORIAx v3.0`.
7. **Suite Adversarial & Agente Red Team (LIN v4.0 + OpenAI-Compatible):** Arnés de pruebas de ataque/defensa en Rust nativo puro (`ureq` + `serde`), consola externa con título y telemetría en tiempo real, protocolo de comunicación IA⇔IA en **LIN v4.0**, cerrojo de autorización explícito para protección de saldo de API, lanzador de escritorio independiente (`ejecutar_adversarial.bat`) y reporte forense `.asmlint_breaches.md`.
8. **Marco Matemático Formal de Silicio (`MATHEMATICAL_FOUNDATIONS.md`):** Formalización de los invariantes de hardware: alineación modular $(\Delta_{\text{rsp}} + 8) \pmod{16} == 0$, límite de página física $(\text{offset} \gg 12) \neq 0$ y bitmasking $O(1)$ de registros volátiles.

---

## 3. Catálogo de Reglas y Novedades de la Upgrade 1

### Grupo I: Convención Win64 ABI & Contratos de Función
* `0x0001` - **`StackMisaligned`**: Pila desalineada a 16 bytes previa a `call` (`RSP & 0xF != 0`).
* `0x0002` - **`MissingShadowSpace`**: Omitir los 32 bytes de shadow space (`sub rsp, 28h`).
* `0x0003` - **`NonVolatileClobber`**: Sobrescribir registros no-volátiles sin resguardo ni contrato `@asmlint:preserves`.
* `0x0004` - **`MissingNonVolatileRestore`**: `push` de no-volátil sin su respectivo `pop` antes de `ret`.
* `0x0005` - **`UnbalancedStackOnRet`**: Retornar con desfase acumulado en `rsp`.
* `0x0006` - **`RedundantShadowAllocation`**: Múltiples asignaciones de shadow space consecutivas.
* `0x0007` - **`ExcessiveStackAllocation`**: Asignación local $> 4096$ bytes sin llamar a `__chkstk`.
* `0x0008` - **`MissingFunctionEpilogue`**: Función que carece de `ret` o salto terminal.
* `0x0009` - **`CalleeArgumentClobber`**: Reutilizar `rcx, rdx, r8, r9` tras un `call` convencional no anotado.
* `0x000A` - **`InvalidRetImmediate`**: Uso de `ret N` en modo de 64 bits.
* `0x000B` - **`ExternalAbiBoundary`** *(Nuevo)*: Llamada a API externa de Microsoft documentada para que la IA decida si ignora la convención o la recrea de forma autónoma.

### Grupo V: Operandos, Memoria y Punteros
* `0x003B` - **`StridedScatterOverhead`** *(Nuevo)*: Operandos de memoria con escala o desplazamiento mayor a 4096 bytes (límite de página) dentro de bucles cerrados sin prefetching previo.

### Grupo VI: Optimización de Microarquitectura
* `0x0049` - **`BrokenMacroFusion`**: Instrucciones intermedias que rompen el par de decodificación rápida `cmp/test` + `jcc`.
* `0x004C` - **`RedundantReloadAfterFallthrough`** *(Nuevo)*: Recarga innecesaria del mismo registro desde el mismo origen tras bifurcación o fallthrough en menos de 4 ciclos.
* `0x004D` - **`MacroFusionHazard`** *(Nuevo)*: Instrucción neutral que no modifica flags (`mov`, `lea`, `nop`) colocada entre `cmp/test` y `jcc`, impidiendo la fusión en el front-end de la CPU y duplicando slots en el ROB.

---

## 4. Anotaciones de Contrato Directo (ABI Annotations)

Para proyectos bare-metal o recreación pura sin intervención ajena:
```nasm
; @asmlint:pure_simd
; @asmlint:preserves rbx, r12, rdx
asm_custom_kernel:
    ; el linter no emitirá falsos positivos de Win64 estándar
    ret
```

---

## 5. Hoja de Ruta y Mejora Arquitectónica: Desensamblador Autónomo de Silicio (Anti-Adivinación en Binarios Stripped)

### El Problema de Silicio Identificado: "El desensamblador del linter tiene que adivinar"
Al analizar binarios compilados PE64 enlazados con herramientas mínimas como **GoLink** (que omiten las tablas de desenrollado `.pdata`/`.xdata` de Win64) o ejecutables stripped:
1. **Falsa acumulación de marcos de pila (`0x0005`)**: Si una subrutina hoja omite un prólogo estándar `push rbp / sub rsp`, el linter une el flujo con la función adyacente y acumula desplazamientos de pila erróneos al encontrar `ret`.
2. **Falsos positivos de clobber no-volátil (`0x0003`) y argumentos (`0x0009`)**: Las subrutinas privadas internas reutilizan registros volátiles o registros no-volátiles ya resguardados por la función invocadora, pero al desensamblar sin mapa de símbolos se auditan bajo el supuesto de que son funciones públicas exportadas de la ABI Win64.

### Especificación de Mejora: Motor de Grafo de Flujo (CFG + CALL-Graph)
Para eliminar por completo la heurística y garantizar precisión matemática en binarios sin `.pdata`:
1. **Reconstructor de Grafo de Llamadas (Fase 1 - Pre-escaneo)**:
   - Indexar todos los destinos numéricos de instrucciones `CALL` y el `EntryPoint` del PE como raíces de funciones genuinas.
2. **Clasificador de Ámbito (Público vs Subrutina Privada)**:
   - Las funciones raíz (`EntryPoint`, exports) exigen estricto cumplimiento de Win64 ABI (`RSP % 16 == 0`, shadow space de 32 bytes).
   - Las subrutinas identificadas como privadas heredan automáticamente el contrato `@asmlint:pure_kernel` (cero advertencias por manipulación interna de argumentos o registros volátiles).
3. **Delimitación Estricta por Bloques Básicos (CFG Terminator)**:
   - El fin de una subrutina queda matemáticamente sellado por instrucciones terminales incondicionales (`ret`, `jmp` exterior, `ud2`), aislando su estado de pila del siguiente bloque.

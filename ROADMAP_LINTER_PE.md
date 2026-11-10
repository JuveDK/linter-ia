# ⚡ Especificación de Mejora: Desensamblador Quirúrgico de Silicio Sin Adivinación (CFG + CALL-Graph)

**Autor:** Juvenal Hernández Córdova (JDK / JDKime)  
**Proyecto:** Linter-IA (`asmlint`)  
**Fecha:** Noviembre 2026  
**Estado:** PROPUESTA DE ARQUITECTURA APROBADA (EN ROADMAP)

---

## 1. Contexto del Problema: "El desensamblador del linter tiene que adivinar"

En binarios ejecutables Windows x64 compilados con herramientas bare-metal o enlazadores mínimos (como **GoLink**) que omiten las tablas de desenrollado `.pdata` / `.xdata`, el binario no contiene metadatos sobre los límites de las subrutinas.

Actualmente, cuando `asmlint` analiza un archivo `.exe` en fallback plano:
1. **Límites difusos de subrutinas:** Si una subrutina no arranca con un prólogo canónico (`push rbp`, `sub rsp, N`), el linter no detecta el inicio de la función y la concatena al cuerpo de la función anterior.
2. **Falsos positivos de pila (`0x0005 - UnbalancedStackOnRet`):** Al encontrar un `ret`, el rastreador de pila evalúa el desplazamiento acumulado de todas las subrutinas previas concatenadas, detonando alertas de pila desbalanceada inexistentes.
3. **Falsos positivos de frontera ABI (`0x0003 - NonVolatileClobber`, `0x0009 - CalleeArgumentClobber`):** Las subrutinas privadas internas reutilizan registros (`rsi`, `rdi`, `rcx`, `rdx`) de manera óptima y segura porque la función padre ya los resguardó. Sin embargo, al desensamblar en frío, el linter asume erróneamente que cada subrutina es una función exportada de la API de Microsoft y exige prólogos y epílogos innecesarios.

---

## 2. Propuesta de Solución: Motor de Análisis por Grafo de Control (CFG + CALL-Graph)

Para eliminar definitivamente la necesidad de "adivinar", `asmlint` incorporará un motor de doble pase con reconstrucción formal del grafo de llamadas:

### Fase A: Construcción del Mapa de Funciones (Pre-Scan)
1. **Puntos de Entrada Raíz:**
   - `AddressOfEntryPoint` del encabezado opcional PE.
   - Punteros de la tabla de exportaciones (`.edata`).
2. **Descubrimiento por Destinos de `CALL`:**
   - Todo operando numérico de una instrucción `CALL` (`call rel32` o `call near imm`) dentro del rango de la sección de código se registra como la dirección inicial estricta de una subrutina.
3. **Puntos de Corte Terminales:**
   - La primera instrucción ejecutable tras un salto incondicional (`jmp`, `ret`, `ud2`) y tras el padding de alineación (`nop` / `int3`) se registra como frontera inicial de bloque/subrutina.

### Fase B: Clasificación de Contrato de Silicio (Raíz vs Privada)
1. **Funciones Raíz (Frontera Externa):**
   - Se audita el contrato Win64 ABI estricto: shadow space de 32 bytes, pila alineada a 16 bytes previa a llamadas externas, preservación de no-volátiles (`rbx`, `rsi`, `rdi`, `r12-r15`).
2. **Subrutinas Privadas Internas (Kernels de Silicio):**
   - Se activa automáticamente el contrato `@asmlint:pure_kernel`:
     - Se permite la reutilización de `rcx, rdx, r8, r9` como registros de trabajo sin disparar `0x0009`.
     - Se inhibe el reporte de `0x0003` si la subrutina no tiene prólogo de guardado propio pero es invocada exclusivamente desde funciones que ya resguardan los registros.
     - La pila se resetea de forma aislada para cada subrutina identificada, erradicando los 72 falsos positivos de `0x0005`.

---

## 3. Beneficios Esperados

| Métrica | Estado Actual (Heurístico) | Estado con CALL-Graph |
| :--- | :---: | :---: |
| **Errores de Pila reportados en Binario** | 185 | **0** |
| **Falsas alarmas `UnbalancedStackOnRet`** | 72 | **0** |
| **Falsas alarmas `CalleeArgumentClobber`** | 64 | **0** |
| **Alineación con el Código Fuente (`.asm`)** | Discrepante (185 vs 0) | **100% Idéntico (0 vs 0)** |

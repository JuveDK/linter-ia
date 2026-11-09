# asmlint (Linter Quirúrgico x86_64, Simplificador, Autofix y Asistente ASM en Silicio)

Sistema de análisis estático, rastreo de ciclo de vida de variables locales, optimización peephole, motor de autofix y biblioteca de bloques canónicos para **x86/x64 Assembly (NASM / MASM / FASM)** implementado en **Rust nativo puro**. Diseñado para operar con latencias de microsegundos e integración Zero-Copy SHM con **MEMORIAx v3.0**.

---

## ⚡ Características Principales y Novedades (Upgrade 3: Motor Políglota Unificado)

0. **Arquitectura Políglota Universal (Rust, Go, ASM y PE64)**:
   - Despacho transparente por extensión y firma binaria: audita .asm, .rs, .go y .exe/.dll con un único ejecutable.
   - **En Rust (.rs)**: Auditoría de Silicio (clones en bucles, heap allocations ocultas, bloques unsafe indocumentados), inspección cruzada de bloques sm!(...) anidados, y orquestación del 100% de reglas oficiales de Clippy en JSON.
   - **En Go (.go)**: Detección de fugas de memoria y carreras por captura de goroutines en bucles, canales sin búfer y descarte ciego de errores.
   - **Resumen Anti-Alucinación para IAs**: Reporte ejecutivo claro que desglosa errores reales frente a bytes de padding NOP/INT3 del compilador.


1. **Auditoría Quirúrgica de Binarios Compilados PE (.exe / .dll)**:
   - Detección automática por firma mágica `MZ` de binarios portables ejecutables de 64 bits (`PE64`).
   - Desensamblado quirúrgico con `goblin` e `iced-x86` (sintaxis MASM).
   - Extracción de funciones reales mediante la tabla de excepciones de Win64 (`.pdata` / `RUNTIME_FUNCTION` de 12 bytes: `BeginAddress`, `EndAddress`, `UnwindInfoAddress`), aislando cada subrutina y eliminando avalanchas de falsos positivos (>300.000) provocadas por inlining, saltos tail-call y padding (`0xCC`/`0x90`).
   - Normalización de saltos internos (`.lbl_X`) y resolución limpia de llamadas a APIs externas (`call ext_api_<hex>`).
   - Permite a `asmlint` auto-auditarse a sí mismo directamente sobre el binario en disco (`asmlint asmlint.exe`) en solo 1.19 segundos.

2. **Blindaje de Pila y Operandos contra Vectores Adversariales (100% Block Rate)**:
   - **Desalineación encubierta de RSP (`0x001E`)**: Detección de desplazamientos impares en `lea rsp, [rsp + offset]`.
   - **Corrupción de zona de pila en funciones hoja (`0x001B`)**: Prohibición estricta de escrituras a `[rsp + N]` o `[rbp - N]` en funciones sin marco asignado (`allocated_frame_size == 0`), respetando la inexistencia de Red Zone en Windows x64.
   - **Desalineación dinámica con registros (`0x001F` / `0x0037`)**: Rastrear instrucciones `sub rsp, reg` y validar alineación SIMD estricta (16 bytes) para `movaps`, `movapd`, `movdqa`, `vmovaps`.
   - **Punteros no canónicos en modo usuario (`0x0036` / `0x001B`)**: Detección de accesos a direcciones fijas fuera del espacio canónico de usuario (`> 0x7FFFFFFF0000` o `< 0x10000`).
   - **Rastreo de alias de puntero de pila**: Neutralización de escrituras indirectas a través de registros secundarios (`mov rdi, rsp; sub rdi, 32; mov [rdi], val`).

3. **Catálogo de Reglas de Silicio & Contratos de Microarquitectura**:
   - Respaldo estricto de manuales de microarquitectura (Agner Fog, Intel 64/IA-32, AMD64).
   - Detección de desalineación de pila, shadow space, clobbering de no-volátiles y clobbering de argumentos.
   - **`0x004C` (`RedundantReloadAfterFallthrough`)**: Detección de registros recargados redundantemente tras bifurcaciones o fallthrough.
   - **`0x004D` (`MacroFusionHazard`)**: Alerta de instrucciones intermedias entre `cmp/test` y `jcc` que impiden la fusión de micro-ops en decodificadores Intel/AMD.
   - **`0x003B` (`StridedScatterOverhead`)**: Alerta de accesos de memoria con saltos de página (>4096B) en bucles cerrados sin prefetch.
   - **`0x000B` (`ExternalAbiBoundary`)**: Advertencia contextual de dependencia de librerías/convenciones de Microsoft para permitir a la IA recrear el componente de forma autónoma.

2. **Anotaciones de Contrato Directo de Silicio (`@asmlint:preserves`, `@asmlint:pure_simd`)**:
   - Emancipa el desarrollo bare-metal eliminando falsos positivos en funciones con contratos vectoriales y retornos extendidos en registros.

3. **Motor de Autofix Quirúrgico (`asmlint --fix` / MCP `asmlint_fix`)**:
   - Inserción automática de `cld` antes de instrucciones de cadena (`0x0032`).
   - Inserción automática de `align 32` antes de cabeceras de bucle (`0x004A`).
   - Inserción automática de `vzeroupper` antes de `ret` en rutinas con estado AVX sucio (`0x0047`).

4. **Rastreador de Marco de Pila y Ciclo de Vida de Variables**:
   - Detección de lecturas no inicializadas en pila (`UninitializedStackRead`).
   - Prevención de desbordamientos del marco (`StackFrameOutOfBounds`) y punteros colgantes (`DanglingStackPointerReturn`).

5. **Optimizador Peephole & Snippets Canónicos**:
   - Sustitución de multiplicaciones por shifts, comparaciones por `test` y ruptura de dependencias RAT con `vxorps`.
   - Biblioteca de plantillas pre-certificadas libres de defectos.

6. **Interoperabilidad Zero-Copy SHM con MEMORIAx v3.0**:
   - Diagnósticos depositados en `Local\MEMORIAx_SHM` a velocidad física de bus.

---

## ⚔️ Suite Adversarial & Agente Hacker (LIN v4.0 + OpenAI-Compatible)

Sistema de auto-mejora continua mediante un agente externo atacante con mentalidad de explotación x64 que intenta evadir reglas o causar crashes:

- **Protocolo IA⇔IA:** Comunicación en formato denso **LIN v4.0** con tabla de reglas de silicio a romper (`0x0001`, `0x0002`, `0x0003`, `0x004D`, `0x003B`) y respuesta estricta en código (`OUT:```asm`).
- **Arnés en Rust Puro:** Implementado con `ureq` y `serde` (cero dependencias C de OpenSSL/ring, cero sobrecarga Tokio).
- **Consola Externa con Título Visible:** Ejecución en terminal independiente de Windows (`title ASMLINT-ADVERSARIAL // RED-TEAM HACKER ENGINE`) con telemetría en tiempo real y contador de brechas/bloqueos en vivo.
- **Cerrojo Estricto de Confirmación y Protección de API:** Requiere aprobación manual explícita (`s/N`) directamente en la terminal antes de iniciar cualquier conexión HTTP o consumir tokens de la API. Si se cierra la ventana o se responde `N`, se aborta inmediatamente con cero peticiones enviadas.
- **Lanzador Independiente de Escritorio (`ejecutar_adversarial.bat`):** Permite invocar la suite de pruebas fuera del entorno headless de IDEs para visualizar directamente la consola interactiva con 10 rondas auditadas por defecto.
- **Registro Forense Silencioso:** Los vectores que logran burlar el análisis se guardan en `.asmlint_breaches.md` al lado del núcleo con el payload exacto para generar parches quirúrgicos.

---

## ⚡ Diccionario LIN v4.0 (Para Agentes IA)

Para agentes autónomos que consumen la salida --lin, consultar [LIN_DICTIONARY.md](LIN_DICTIONARY.md) para el parseo formal de operadores (⚡, ◉, ⊗), códigos de severidad (LINT:E, LINT:P, LINT:S) y la interpretación matemática de notas de silicio en binarios compilados.

---

## 🚀 Uso del CLI

```bash
# Análisis Estándar de código fuente ASM
asmlint <archivo.asm>

# Análisis Estándar de binario compilado PE (Auto-auditoría x64)
asmlint <programa.exe | libreria.dll>

# Modo LIN (Ultracompacto para Agentes IA)
asmlint <archivo.asm | binario.exe> --lin

# Autofix Quirúrgico
asmlint <archivo.asm> --fix

# Sincronización con MEMORIAx SHM
asmlint <archivo.asm> --shm

# Simplificador Peephole
asmlint <archivo.asm> --simplify

# Snippets Canónicos
asmlint list-snippets
asmlint snippet win64_frame

# Lanzar Suite Adversarial (Consola Externa Interactiva)
asmlint --adversarial [--rounds N]

# Lanzador Directo de Windows (1 Clic fuera de Antigravity)
.\ejecutar_adversarial.bat
```


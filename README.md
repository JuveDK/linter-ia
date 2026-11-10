# asmlint (Linter Quirúrgico x86_64, Simplificador, Autofix y Asistente ASM en Silicio)

Sistema de análisis estático, rastreo de ciclo de vida de variables locales, optimización peephole, motor de autofix y biblioteca de bloques canónicos para **x86/x64 Assembly (NASM / MASM / FASM)** implementado en **Rust nativo puro**. Diseñado para operar con latencias de microsegundos e integración Zero-Copy SHM con **MEMORIAx v3.0**.

---

## ⚡ Características Principales y Novedades (Upgrade 4: Grafo de Silicio CFG + Motor Políglota)

0. **Arquitectura Políglota Universal (Rust, Go, ASM y PE64)**:
   - Despacho transparente por extensión y firma binaria: audita `.asm`, `.rs`, `.go` y `.exe`/`.dll` con un único ejecutable.
   - **En Rust (`.rs`)**: Auditoría de Silicio (clones en bucles, heap allocations ocultas, bloques `unsafe` indocumentados), inspección cruzada de bloques `asm!(...)` anidados, y orquestación del 100% de reglas oficiales de Clippy en JSON con aislamiento estricto por archivo analizado (`belongs_to_current_file`).
   - **En Go (`.go`)**: Detección de fugas de memoria y carreras por captura de goroutines en bucles, canales sin búfer y descarte ciego de errores.
   - **Resumen Anti-Alucinación para IAs**: Reporte ejecutivo claro que desglosa errores reales frente a bytes de padding NOP/INT3 del compilador.

1. **Auditoría Quirúrgica de Binarios Compilados PE (.exe / .dll) con Grafo de Llamadas (CFG + CALL-Graph)**:
   - Detección automática por firma mágica `MZ` de binarios portables ejecutables de 64 bits (`PE64`).
   - **Delimitación de Funciones sin NOPs (Bifásica)**: Análisis de llamadas entrantes (`CALL-Graph`) y firmas de prólogo (`push rbx/rsi/rdi`, `sub rsp, N`). Separa con precisión subrutinas contiguas unidas por optimizadores sin relleno intermedio, erradicando falsas acumulaciones de marco de pila (`0x0005` y `0x0004`).
   - **Mapeo de la IAT (Import Address Table)**: Resolución directa de ranuras IAT (`base_iat_rva + idx * 8`) asociando llamadas indirectas a su API real (`ext_api_ExitProcess`, `ext_api_CloseHandle`, etc.) en lugar de direcciones numéricas crudas.
   - **Resolución Exacta RIP-Relative**: Eliminación de suma doble en `next_ip`, garantizando cálculo preciso de saltos y llamadas en 64 bits.
   - **Normalización de Saltos y Ámbitos**: Saltos intra-función etiquetados como `.fn_X` e inter-función como `sub_X.fn_Y`.
   - **Asignación Automática `@asmlint:pure_kernel`**: Las subrutinas privadas internas son clasificadas automáticamente como kernels de silicio puros, eliminando falsas alarmas de preservación de registros ya resguardados por la función invocadora raíz.
   - **Certificación en Producción**: Probado sobre binarios de producción (`LLM_PENTO_MOA.exe`), logrando **0 ERRORES CRÍTICOS** (`STATUS: PASS`).

2. **Blindaje de Pila y Operandos contra Vectores Adversariales (100% Block Rate)**:
   - **Desalineación encubierta de RSP (`0x001E`)**: Detección de desplazamientos impares en `lea rsp, [rsp + offset]`.
   - **Corrupción de zona de pila en funciones hoja (`0x001B`)**: Prohibición estricta de escrituras a `[rsp + N]` o `[rbp - N]` en funciones sin marco asignado, respetando la inexistencia de Red Zone en Windows x64.
   - **Acceso Legítimo a Argumentos del Llamador**: Exención para lecturas/escrituras en la zona de parámetros pasada por el llamador (`[rsp + 28h]`, `[rsp + 30h]`, etc.), evitando falsos positivos de desbordamiento de marco.
   - **Evaluación de Rango Continuo en Estructuras Locales (`0x001A`)**: Verificación por intervalo (`offset >= s.offset && offset < s.offset + size`), permitiendo inicializaciones SIMD en bloque (16/32 bytes) y posterior lectura de subcampos.
   - **Rastreo y Limpieza de Punteros Inválidos**: Limpieza de registros en transferencias `mov reg, reg`, llamadas y saltos a etiquetas.
   - **Preservación de Marco ante Múltiples Retornos**: Retención del marco asignado (`prologue_frame_size`) a lo largo de toda la función ante retornos tempranos.

3. **Catálogo de Reglas de Silicio & Contratos de Microarquitectura**:
   - Respaldo estricto de manuales de microarquitectura (Agner Fog, Intel 64/IA-32, AMD64).
   - **Tolerancia a Reordenamiento de Instrucciones LLVM (`0x0020 - JumpWithoutComparison`)**: Rastreo de estado activo de EFLAGS (`last_flag_setter`) tolerando instrucciones neutras (`mov`, `lea`) entre `cmp/test` y `jcc`, así como saltos encadenados (`cmp; je; jg`).
   - **Aislamiento de Registros en Cero (`0x003C - ZeroedPointerDereference`)**: Corte estricto de propagación de estado ante `ret`, `jmp` incondicional, `ud2` y `call`.
   - **Filtrado de NOPs de Hardware y TEB**: Exclusión de NOPs multibyte (`nop dword ptr [rax]`) y lecturas seguras de TLS/TEB (`gs:[30h]`).
   - **Exención de APIs Terminales Win64 ABI (`0x0001` / `0x0002`)**: APIs que destruyen el proceso (`ExitProcess`, `TerminateProcess`) quedan exentas de comprobación de alineación de retorno o shadow space.
   - **`0x004C` (`RedundantReloadAfterFallthrough`)**: Detección de registros recargados redundantemente tras bifurcaciones o fallthrough.
   - **`0x004D` (`MacroFusionHazard`)**: Alerta de instrucciones intermedias entre `cmp/test` y `jcc` que impiden la fusión de micro-ops en decodificadores Intel/AMD.
   - **`0x003B` (`StridedScatterOverhead`)**: Alerta de accesos de memoria con saltos de página (>4096B) en bucles cerrados sin prefetch.
   - **`0x000B` (`ExternalAbiBoundary`)**: Advertencia contextual de dependencia de librerías/convenciones de Microsoft para permitir a la IA recrear el componente de forma autónoma.

4. **Anotaciones de Contrato Directo de Silicio (`@asmlint:preserves`, `@asmlint:pure_simd`, `@asmlint:pure_kernel`)**:
   - Emancipa el desarrollo bare-metal eliminando falsos positivos en funciones con contratos vectoriales y retornos extendidos en registros.

5. **Motor de Autofix Quirúrgico (`asmlint --fix` / MCP `asmlint_fix`)**:
   - **Filosofía Anti-Dogma y Autonomía de Silicio**: El modo `--fix` está estrictamente delimitado a correcciones físicas de microarquitectura de silicio deterministas. **NUNCA modifica la ABI ni dependencias de terceros creadas por humanos**, ya que alterar contratos o estructuras externas a ciegas invalida la precisión arquitectónica. En su lugar, emite advertencias informativas (`0x000B`, etc.) para que la IA decida conscientemente si recrea el componente desde cero o cumple la convención externa.
   - **Reglas Físicas de Silicio Auto-Reparables (3 Reglas Exclusivas)**:
     1. Inserción de `cld` antes de operaciones de cadena para garantizar la dirección de incremento (`0x0032`).
     2. Inserción de `align 32` antes de cabeceras de bucle para optimización de caché de instrucciones (`0x004A`).
     3. Inserción de `vzeroupper` antes de `ret` en rutinas con estado AVX sucio para evitar penalizaciones de transición SSE-AVX (`0x0047`).
   - **Bloqueo de Seguridad sobre Binarios PE**: El motor bloquea en seco cualquier intento de ejecutar `--fix` sobre binarios compilados (`.exe` / `.dll`), protegiendo la integridad del archivo ejecutable.

6. **Optimizador Peephole & Snippets Canónicos**:
   - Sustitución de multiplicaciones por shifts, comparaciones por `test` y ruptura de dependencias RAT con `vxorps`.
   - Biblioteca de plantillas pre-certificadas libres de defectos.

7. **Interoperabilidad Zero-Copy SHM con MEMORIAx v3.0**:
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

Para agentes autónomos que consumen la salida `--lin`, consultar [LIN_DICTIONARY.md](LIN_DICTIONARY.md) para el parseo formal de operadores (⚡, ◉, ⊗), códigos de severidad (LINT:E, LINT:P, LINT:S) y la interpretación matemática de notas de silicio en binarios compilados.

---

## 🚀 Uso del CLI

```bash
# Análisis Estándar de código fuente ASM
asmlint <archivo.asm>

# Análisis Estándar de binario compilado PE (Auto-auditoría x64)
asmlint <programa.exe | libreria.dll>

# Modo LIN (Ultracompacto para Agentes IA)
asmlint <archivo.asm | binario.exe> --lin

# Autofix Quirúrgico de Silicio (Solo aplica a fuentes .asm; bloqueado en binarios PE)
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

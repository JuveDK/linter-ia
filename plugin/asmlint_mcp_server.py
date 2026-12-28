"""
Servidor MCP JSON-RPC 2.0 (stdio) para ASMLint
Permite a cualquier IA (Antigravity y externas) escanear código en múltiples lenguajes
(ASM x86/x64, PE64, Rust, Go, JS/TS, HTML/CSS, Python, Lean 4, SQL, Shell, YAML/Docker, Datos, Cloudflare),
aplicar autofix, obtener optimizaciones peephole, congelar contratos y recuperar snippets de silicio.
"""

import sys
import json
import subprocess
import os
import re
from datetime import datetime

if sys.platform == "win32":
    try:
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError, OSError):
        pass  # Entorno stdio sin soporte reconfigure

ASMLINT_EXE = r"d:\PROYECTOS IA\ATIGRAVITY-TOOLS\Linter-IA\asmlint.exe"
SUGGESTIONS_FILE = r"d:\PROYECTOS IA\ATIGRAVITY-TOOLS\Linter-IA\SUGERENCIAS.md"

TOOLS_DEFINITIONS = [
    {
        "name": "asmlint_scan",
        "description": "Super Linter Quirúrgico Universal: audita archivos o carpetas en ASM x86/x64, PE64, Rust (incl. asm! y JS embebido), Go, JS/TS/JSX/TSX (OXC AST), HTML5/CSS3, Python, Lean 4 (.lean), SQL, Shell/PowerShell/Batch, YAML/GitHub Actions, Dockerfile, JSON/JSONL/CSV/TOML, Cloudflare Workers + wrangler.*, Anti-trampas de IA, Complejidad, Contratos API + Payload + Frozen Lock (.asmlint_contract.lock) y Cross-Verify.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Ruta absoluta al archivo o carpeta del proyecto a analizar."
                },
                "asm_code": {
                    "type": "string",
                    "description": "Código fuente ASM en texto plano para analizar al vuelo (si se omite file_path)."
                },
                "format": {
                    "type": "string",
                    "enum": ["lin", "json", "sarif", "text"],
                    "description": "Formato de salida: 'lin' (ultracompacto), 'json', 'sarif' (v2.1.0) o 'text'."
                },
                "shm_sync": {
                    "type": "boolean",
                    "description": "Si es true, sincroniza los diagnósticos directamente en el sector de MEMORIAx v3.0 (Zero-Copy SHM)."
                },
                "strict_verify": {
                    "type": "boolean",
                    "description": "Si es true, activa doble verificación ortogonal (--strict-verify) con cargo/go vet/tsc/ruff/lean."
                },
                "changed_only": {
                    "type": "boolean",
                    "description": "Si es true, reporta únicamente diagnósticos sobre archivos modificados en Git (--changed)."
                },
                "changed_hunks": {
                    "type": "boolean",
                    "description": "Si es true, reporta únicamente diagnósticos en las líneas modificadas de git diff -U0 (--changed-hunks)."
                },
                "baseline_path": {
                    "type": "string",
                    "description": "Ruta a archivo baseline para suprimir deuda heredada (--baseline); pase 'default' para usar .asmlint_baseline.json."
                },
                "write_baseline_path": {
                    "type": "string",
                    "description": "Genera/actualiza el archivo baseline en esa ruta ('default' para .asmlint_baseline.json)."
                },
                "freeze_contract": {
                    "type": "boolean",
                    "description": "Si es true sobre una carpeta, congela rutas, bindings y símbolos públicos en .asmlint_contract.lock."
                },
                "verify_contract_path": {
                    "type": "string",
                    "description": "Ruta a un snapshot .asmlint_contract.lock explícito contra el cual verificar drift de contratos."
                }
            }
        }
    },
    {
        "name": "asmlint_fix",
        "description": "Aplica autofix seguro sobre archivos .asm (cld, align 32, vzeroupper), archivos web .html/.htm/.css (defer en scripts de head, rel=\"noopener noreferrer\", meta viewport, overflow-x: hidden) o carpetas completas (bloqueado en binarios PE).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Ruta absoluta al archivo (.asm, .html, .htm, .css) o carpeta en disco a corregir automáticamente."
                }
            },
            "required": ["file_path"]
        }
    },
    {
        "name": "asmlint_simplify",
        "description": "Analiza código ensamblador (.asm) y devuelve sugerencias de optimización peephole de microarquitectura (rotura de falsas dependencias vxorps, imul a shl, test en lugar de cmp, macro-fusión). Aplicable solo a fuentes ASM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Ruta al archivo .asm en disco."
                },
                "asm_code": {
                    "type": "string",
                    "description": "Código ensamblador en texto plano para optimizar al vuelo."
                }
            }
        }
    },
    {
        "name": "asmlint_get_snippet",
        "description": "Obtiene un bloque canónico de código ensamblador x64 pre-certificado libre de defectos de silicio y compatible con la ABI Win64 y MEMORIAx.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "snippet_name": {
                    "type": "string",
                    "description": "Nombre del snippet canónico: 'win64_frame', 'win64_fastcall_invoke', 'win64_local_vars_frame', 'memx_shm_writer', 'memx_shm_reader', 'avx_bulk_stream_writer', 'spinlock_acquire_release', 'simd_avx2_copy'."
                }
            },
            "required": ["snippet_name"]
        }
    },
    {
        "name": "asmlint_list_snippets",
        "description": "Lista todos los bloques de silicio canónicos pre-certificados disponibles en asmlint.",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "asmlint_gate",
        "description": "Modo --gate: emite un veredicto binario PASS/FAIL ultracompacto para agentes autónomos combinando 0 errores críticos/seguridad, presupuesto de complejidad, contrato .asmlint_contract.lock sin drift, --strict-verify y (opcional) Mutation Score >= umbral.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Ruta absoluta a la carpeta de proyecto o archivo a evaluar."
                },
                "format": {
                    "type": "string",
                    "enum": ["lin", "json"],
                    "description": "Formato del veredicto: 'lin' (default, ultracompacto) o 'json'."
                },
                "changed_only": {
                    "type": "boolean",
                    "description": "Si es true, evalúa únicamente archivos modificados en Git (--changed)."
                },
                "changed_hunks": {
                    "type": "boolean",
                    "description": "Si es true, evalúa únicamente las líneas modificadas en git diff -U0 (--changed-hunks)."
                },
                "strict_verify": {
                    "type": "boolean",
                    "description": "Si es true, incluye doble verificación ortogonal (--strict-verify)."
                },
                "baseline_path": {
                    "type": "string",
                    "description": "Ruta a baseline para suprimir deuda heredada ('default' para .asmlint_baseline.json)."
                },
                "verify_contract_path": {
                    "type": "string",
                    "description": "Ruta a snapshot .asmlint_contract.lock contra el cual verificar drift."
                },
                "mutate": {
                    "type": "boolean",
                    "description": "Si es true, ejecuta mutation testing quirúrgico y exige score >= min_score."
                },
                "min_score": {
                    "type": "number",
                    "description": "Porcentaje mínimo de Mutation Score requerido cuando mutate=true (default 80)."
                },
                "max_mutants": {
                    "type": "integer",
                    "description": "Límite máximo de mutantes a evaluar cuando mutate=true (default 25)."
                },
                "test_cmd": {
                    "type": "string",
                    "description": "Comando personalizado de pruebas para mutation testing (ej. 'cargo test --quiet')."
                }
            },
            "required": ["file_path"]
        }
    },
    {
        "name": "asmlint_mutate",
        "description": "Ejecuta Mutation Testing quirúrgico en Rust nativo (`asmlint mutate`) sobre archivos productivos (o --changed), restaurando atómicamente cada archivo tras probar cada mutante y reportando Mutation Score + líneas sobrevivientes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Ruta absoluta a la carpeta de proyecto o archivo fuente a mutar."
                },
                "format": {
                    "type": "string",
                    "enum": ["lin", "json", "text"],
                    "description": "Formato de salida: 'lin' (default), 'json' o 'text'."
                },
                "changed_only": {
                    "type": "boolean",
                    "description": "Si es true, muta únicamente archivos modificados en Git (--changed)."
                },
                "min_score": {
                    "type": "number",
                    "description": "Umbral mínimo de Mutation Score para PASS (default 80)."
                },
                "max_mutants": {
                    "type": "integer",
                    "description": "Cantidad máxima de mutantes a ejecutar (default 25)."
                },
                "timeout_secs": {
                    "type": "integer",
                    "description": "Timeout en segundos por cada ejecución de mutante (default 30)."
                },
                "test_cmd": {
                    "type": "string",
                    "description": "Comando personalizado del runner de pruebas (si se omite, se autodetecta)."
                }
            },
            "required": ["file_path"]
        }
    },
    {
        "name": "asmlint_suggest",
        "description": "Registra una sugerencia de mejora, falso positivo, falso negativo o nueva regla para el propio linter asmlint en SUGERENCIAS.md para revisión posterior.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {
                    "type": "string",
                    "description": "Título breve y específico de la mejora o problema detectado."
                },
                "category": {
                    "type": "string",
                    "enum": ["false_positive", "false_negative", "new_rule", "peephole", "polyglot_rust_go", "web_css_html", "security", "data_contracts", "cloudflare", "pe_cfg", "mcp_cli", "docs", "lean_formal", "ai_integrity", "devops_sql_py"],
                    "description": "Categoría de la sugerencia."
                },
                "description": {
                    "type": "string",
                    "description": "Detalle técnico: qué ocurrió, ejemplo mínimo reproductor y mejora propuesta."
                },
                "rule_code": {
                    "type": "string",
                    "description": "Código o ID de regla afectado si aplica (ej. '0x0001', 'RUST_HOT_PATH_CLONE')."
                },
                "source_context": {
                    "type": "string",
                    "description": "Proyecto, archivo o lenguaje origen (ej. 'kernel.asm', 'Rust', 'Lean 4')."
                }
            },
            "required": ["title", "category", "description"]
        }
    },
    {
        "name": "asmlint_map",
        "description": "Genera el mapa estructural vivo del proyecto (módulos, tipos públicos, funciones, imports, módulos huérfanos y helpers duplicados) en formato ultracompacto LIN o JSON sin historial.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Ruta absoluta a la carpeta del proyecto."
                },
                "format": {
                    "type": "string",
                    "enum": ["lin", "json", "text"],
                    "description": "Formato de salida: 'lin' (default, ultracompacto), 'json' o 'text'."
                }
            },
            "required": ["file_path"]
        }
    },
    {
        "name": "asmlint_module_deps",
        "description": "Calcula el cierre transitivo de archivos internos, dependencias externas exactas, contrato público, presencia de tests y alertas de portabilidad de un módulo antes de reutilizarlo.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Ruta absoluta al archivo de entrada del módulo."
                },
                "root_path": {
                    "type": "string",
                    "description": "Ruta raíz opcional del proyecto (si se omite, se infiere automáticamente)."
                },
                "format": {
                    "type": "string",
                    "enum": ["lin", "json", "text"],
                    "description": "Formato de salida: 'lin' (default), 'json' o 'text'."
                }
            },
            "required": ["file_path"]
        }
    },
    {
        "name": "asmlint_vault",
        "description": "Gestiona la bóveda local trazable de módulos certificados (`list`, `export`, `import`, `yank`) con compuerta de calidad, tests obligatorios, huella SHA-256 y propagación de alertas YANKED.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "export", "import", "yank"],
                    "description": "Operación a ejecutar en la bóveda local."
                },
                "file_path": {
                    "type": "string",
                    "description": "Para 'export': ruta al archivo de entrada del módulo."
                },
                "name": {
                    "type": "string",
                    "description": "Nombre del módulo (o 'nombre@version' en 'import'/'yank')."
                },
                "version": {
                    "type": "string",
                    "description": "Versión semántica para 'export' (default '1.0.0')."
                },
                "dest_dir": {
                    "type": "string",
                    "description": "Para 'import': carpeta destino donde instalar los archivos del módulo."
                },
                "root_path": {
                    "type": "string",
                    "description": "Ruta raíz opcional del proyecto origen/destino."
                },
                "reason": {
                    "type": "string",
                    "description": "Para 'yank': motivo del retiro o bug detectado."
                },
                "allow_untested": {
                    "type": "boolean",
                    "description": "Para 'export': permite exportar sin tests marcándolo como 'experimental'."
                },
                "force": {
                    "type": "boolean",
                    "description": "Para 'import': permite sobrescribir archivos existentes."
                },
                "vault_dir": {
                    "type": "string",
                    "description": "Ruta opcional personalizada de la bóveda (por defecto ~/.asmlint/vault)."
                },
                "format": {
                    "type": "string",
                    "enum": ["lin", "json", "text"],
                    "description": "Formato de salida: 'lin' (default), 'json' o 'text'."
                }
            },
            "required": ["action"]
        }
    }
]


def run_asmlint(args):
    cmd = [ASMLINT_EXE] + args
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    output = res.stdout
    if res.stderr:
        output += "\n" + res.stderr
    return output.strip(), res.returncode


def _build_scan_args(target_path, arguments):
    output_format = arguments.get("format", "lin")
    format_flags = {"lin": "--lin", "json": "--json", "sarif": "--sarif"}
    args = [target_path]
    if output_format in format_flags:
        args.append(format_flags[output_format])
    for key, flag in (
        ("shm_sync", "--shm"),
        ("strict_verify", "--strict-verify"),
        ("changed_only", "--changed"),
        ("changed_hunks", "--changed-hunks"),
        ("freeze_contract", "--freeze-contract"),
    ):
        if arguments.get(key):
            args.append(flag)
    for key, prefix in (
        ("baseline_path", "--baseline"),
        ("write_baseline_path", "--write-baseline"),
    ):
        val = arguments.get(key)
        if val:
            args.append(prefix if val == "default" else f"{prefix}={val}")
    verify_contract_path = arguments.get("verify_contract_path")
    if verify_contract_path:
        args.append(f"--verify-contract={verify_contract_path}")
    return args


def _handle_scan(arguments):
    file_path = arguments.get("file_path")
    asm_code = arguments.get("asm_code")
    temp_created = False
    target_path = file_path

    if not target_path and asm_code:
        temp_path = os.path.join(os.environ.get("TEMP", "."), "_asmlint_temp.asm")
        with open(temp_path, "w", encoding="utf-8") as f:
            f.write(asm_code)
        target_path = temp_path
        temp_created = True

    if not target_path:
        return {"content": [{"type": "text", "text": "Error: Debe proporcionar 'file_path' o 'asm_code'."}], "isError": True}

    args = _build_scan_args(target_path, arguments)
    try:
        out, _ = run_asmlint(args)
        return {"content": [{"type": "text", "text": out}]}
    finally:
        if temp_created and os.path.exists(target_path):
            try:
                os.remove(target_path)
            except OSError:
                pass  # Limpieza temporal no crítica


def _handle_fix(arguments):
    file_path = arguments.get("file_path")
    if not file_path or not os.path.exists(file_path):
        return {"content": [{"type": "text", "text": f"Error: Archivo '{file_path}' no encontrado."}], "isError": True}
    out, _ = run_asmlint([file_path, "--fix"])
    return {"content": [{"type": "text", "text": out}]}


def _handle_simplify(arguments):
    file_path = arguments.get("file_path")
    asm_code = arguments.get("asm_code")
    temp_created = False
    target_path = file_path

    if not target_path and asm_code:
        temp_path = os.path.join(os.environ.get("TEMP", "."), "_asmlint_temp_sim.asm")
        with open(temp_path, "w", encoding="utf-8") as f:
            f.write(asm_code)
        target_path = temp_path
        temp_created = True

    if not target_path:
        return {"content": [{"type": "text", "text": "Error: Debe proporcionar 'file_path' o 'asm_code'."}], "isError": True}

    try:
        out, _ = run_asmlint([target_path, "--simplify"])
        return {"content": [{"type": "text", "text": out}]}
    finally:
        if temp_created and os.path.exists(target_path):
            try:
                os.remove(target_path)
            except OSError:
                pass  # Limpieza temporal no crítica


def _handle_suggest(arguments):
    title = (arguments.get("title") or "").strip()
    category = (arguments.get("category") or "new_rule").strip()
    description = (arguments.get("description") or "").strip()
    rule_code = (arguments.get("rule_code") or "N/A").strip()
    source_context = (arguments.get("source_context") or "N/A").strip()

    if not title or not description:
        return {"content": [{"type": "text", "text": "Error: 'title' y 'description' son obligatorios."}], "isError": True}

    header = (
        "# 💡 Sugerencias de Mejora para ASMLint\n\n"
        "Buzón centralizado de mejoras, falsos positivos/negativos y nuevas reglas detectadas por agentes IA al auditar proyectos.\n"
        "Estados válidos: `PENDIENTE` | `ACEPTADA` | `IMPLEMENTADA` | `DESCARTADA`\n\n"
        "---\n\n"
    )

    os.makedirs(os.path.dirname(SUGGESTIONS_FILE), exist_ok=True)
    if os.path.exists(SUGGESTIONS_FILE):
        with open(SUGGESTIONS_FILE, "r", encoding="utf-8") as f:
            existing = f.read()
    else:
        existing = header

    ids = [int(m) for m in re.findall(r"### \[SUG-(\d+)\]", existing)]
    sug_id = f"SUG-{(max(ids) + 1) if ids else 1:03d}"
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")

    entry = (
        f"### [{sug_id}] {title}\n"
        f"- **Estado:** `PENDIENTE`\n"
        f"- **Fecha:** {ts} | **Categoría:** `{category}` | **Regla:** `{rule_code}` | **Contexto:** `{source_context}`\n"
        f"- **Detalle / Propuesta:** {description}\n\n"
    )

    prefix = header if not existing.strip() else (existing if existing.endswith("\n") else existing + "\n")
    with open(SUGGESTIONS_FILE, "w", encoding="utf-8") as f:
        f.write(prefix + entry)

    return {"content": [{"type": "text", "text": f"SUGGEST:OK|ID:{sug_id}|FILE:{SUGGESTIONS_FILE}"}]}


def _handle_gate(arguments):
    file_path = arguments.get("file_path")
    if not file_path:
        return {"content": [{"type": "text", "text": "Error: 'file_path' es obligatorio para asmlint_gate."}], "isError": True}
    args = [file_path, "--gate"]
    if arguments.get("format") == "json":
        args.append("--json")
    else:
        args.append("--lin")
    for key, flag in (
        ("changed_only", "--changed"),
        ("changed_hunks", "--changed-hunks"),
        ("strict_verify", "--strict-verify"),
        ("mutate", "--mutate"),
    ):
        if arguments.get(key):
            args.append(flag)
    baseline_path = arguments.get("baseline_path")
    if baseline_path:
        args.append("--baseline" if baseline_path == "default" else f"--baseline={baseline_path}")
    verify_contract_path = arguments.get("verify_contract_path")
    if verify_contract_path:
        args.append(f"--verify-contract={verify_contract_path}")
    if arguments.get("min_score") is not None:
        args.append(f"--min-score={arguments['min_score']}")
    if arguments.get("max_mutants") is not None:
        args.append(f"--max-mutants={arguments['max_mutants']}")
    if arguments.get("test_cmd"):
        args.append(f"--test-cmd={arguments['test_cmd']}")
    out, _ = run_asmlint(args)
    return {"content": [{"type": "text", "text": out}]}


def _handle_mutate(arguments):
    file_path = arguments.get("file_path")
    if not file_path:
        return {"content": [{"type": "text", "text": "Error: 'file_path' es obligatorio para asmlint_mutate."}], "isError": True}
    args = ["mutate", file_path]
    output_format = arguments.get("format", "lin")
    if output_format == "json":
        args.append("--json")
    elif output_format == "lin":
        args.append("--lin")
    if arguments.get("changed_only"):
        args.append("--changed")
    if arguments.get("min_score") is not None:
        args.append(f"--min-score={arguments['min_score']}")
    if arguments.get("max_mutants") is not None:
        args.append(f"--max-mutants={arguments['max_mutants']}")
    if arguments.get("timeout_secs") is not None:
        args.append(f"--timeout={arguments['timeout_secs']}")
    if arguments.get("test_cmd"):
        args.append(f"--test-cmd={arguments['test_cmd']}")
    out, _ = run_asmlint(args)
    return {"content": [{"type": "text", "text": out}]}


def _handle_map(arguments):
    file_path = arguments.get("file_path")
    if not file_path:
        return {"content": [{"type": "text", "text": "Error: 'file_path' es obligatorio para asmlint_map."}], "isError": True}
    args = ["map", file_path]
    fmt = arguments.get("format", "lin")
    if fmt == "json":
        args.append("--json")
    elif fmt == "lin":
        args.append("--lin")
    out, _ = run_asmlint(args)
    return {"content": [{"type": "text", "text": out}]}


def _handle_module_deps(arguments):
    file_path = arguments.get("file_path")
    if not file_path:
        return {"content": [{"type": "text", "text": "Error: 'file_path' es obligatorio para asmlint_module_deps."}], "isError": True}
    args = ["module-deps", file_path]
    if arguments.get("root_path"):
        args.append(f"--root={arguments['root_path']}")
    fmt = arguments.get("format", "lin")
    if fmt == "json":
        args.append("--json")
    elif fmt == "lin":
        args.append("--lin")
    out, _ = run_asmlint(args)
    return {"content": [{"type": "text", "text": out}]}


def _build_vault_action_args(action, arguments):
    if action == "list":
        return ["vault", "list"], None
    if action == "export":
        if not arguments.get("file_path") or not arguments.get("name"):
            return None, "Error: 'file_path' y 'name' son obligatorios para vault export."
        args = ["vault", "export", arguments["file_path"], f"--as={arguments['name']}"]
        if arguments.get("version"):
            args.append(f"--version={arguments['version']}")
        if arguments.get("allow_untested"):
            args.append("--allow-untested")
        return args, None
    if action == "import":
        if not arguments.get("name") or not arguments.get("dest_dir"):
            return None, "Error: 'name' y 'dest_dir' son obligatorios para vault import."
        args = ["vault", "import", arguments["name"], f"--to={arguments['dest_dir']}"]
        if arguments.get("force"):
            args.append("--force")
        return args, None
    if action == "yank":
        if not arguments.get("name"):
            return None, "Error: 'name' ('modulo@version') es obligatorio para vault yank."
        args = ["vault", "yank", arguments["name"]]
        if arguments.get("reason"):
            args.append(f"--reason={arguments['reason']}")
        return args, None
    return None, "Error: 'action' debe ser list, export, import o yank."


def _handle_vault(arguments):
    args, err = _build_vault_action_args(arguments.get("action"), arguments)
    if err:
        return {"content": [{"type": "text", "text": err}], "isError": True}
    for key, flag in (("root_path", "--root"), ("vault_dir", "--vault-dir")):
        if arguments.get(key):
            args.append(f"{flag}={arguments[key]}")
    fmt_flag = {"json": "--json", "lin": "--lin"}.get(arguments.get("format", "lin"))
    if fmt_flag:
        args.append(fmt_flag)
    out, _ = run_asmlint(args)
    return {"content": [{"type": "text", "text": out}]}


TOOL_HANDLERS = {
    "asmlint_scan": _handle_scan,
    "asmlint_fix": _handle_fix,
    "asmlint_simplify": _handle_simplify,
    "asmlint_get_snippet": lambda args: {"content": [{"type": "text", "text": run_asmlint(["snippet", args.get("snippet_name", "").strip()])[0]}]},
    "asmlint_list_snippets": lambda _args: {"content": [{"type": "text", "text": run_asmlint(["list-snippets"])[0]}]},
    "asmlint_gate": _handle_gate,
    "asmlint_mutate": _handle_mutate,
    "asmlint_suggest": _handle_suggest,
    "asmlint_map": _handle_map,
    "asmlint_module_deps": _handle_module_deps,
    "asmlint_vault": _handle_vault,
}


def handle_tool_call(tool_name, arguments):
    handler = TOOL_HANDLERS.get(tool_name)
    if handler is None:
        return {"content": [{"type": "text", "text": f"Herramienta desconocida: {tool_name}"}], "isError": True}
    return handler(arguments)


def main():
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue

        try:
            req = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue

        method = req.get("method")
        msg_id = req.get("id")

        if method == "initialize":
            res = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "asmlint-server",
                        "version": "0.3.0"
                    }
                }
            }
            sys.stdout.write(json.dumps(res) + "\n")
            sys.stdout.flush()

        elif method == "tools/list":
            res = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": TOOLS_DEFINITIONS
                }
            }
            sys.stdout.write(json.dumps(res) + "\n")
            sys.stdout.flush()

        elif method == "tools/call":
            params = req.get("params", {})
            name = params.get("name")
            args = params.get("arguments", {})
            result = handle_tool_call(name, args)
            res = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": result
            }
            sys.stdout.write(json.dumps(res) + "\n")
            sys.stdout.flush()

        elif method == "notifications/initialized":
            pass

        else:
            if msg_id is not None:
                res = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32601,
                        "message": f"Método no soportado: {method}"
                    }
                }
                sys.stdout.write(json.dumps(res) + "\n")
                sys.stdout.flush()


if __name__ == "__main__":
    main()

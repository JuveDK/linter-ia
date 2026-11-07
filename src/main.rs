use std::env;
use std::fs;
use std::time::Instant;

use asmlint::parser::Parser;
use asmlint::rules::RuleEngine;
use asmlint::simplifier::PeepholeOptimizer;
use asmlint::snippets::{get_snippet, SNIPPETS};
use asmlint::output::lin_format::format_report_lin;
use asmlint::shm::MemoriaxShm;
use asmlint::output::shm_writer::write_diagnostics_to_shm;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        println!("ASMLint v0.1.0 - Linter Quirúrgico x64 de Silicio (Rust + MEMORIAx SHM)");
        println!("Uso:");
        println!("  asmlint <archivo.asm> [--lin] [--shm] [--simplify]");
        println!("  asmlint snippet <nombre_snippet>");
        println!("  asmlint list-snippets");
        if args.len() < 2 {
            std::process::exit(1);
        } else {
            return;
        }
    }

    if args[1] == "list-snippets" {
        println!("=== Snippets Canónicos de Silicio Disponibles ===");
        for s in SNIPPETS {
            println!("• {:<25} : {}", s.name, s.description);
        }
        return;
    }

    if args[1] == "snippet" {
        if args.len() < 3 {
            eprintln!("Error: Debe especificar el nombre del snippet.");
            return;
        }
        if let Some(s) = get_snippet(&args[2]) {
            println!("; === Snippet: {} ===", s.name);
            println!("; {}", s.description);
            println!("{}", s.code);
        } else {
            eprintln!("Error: Snippet '{}' no encontrado.", args[2]);
        }
        return;
    }

    // Extraer argumentos: encontrar el primer argumento posicional que no comience con '-'
    // y que no sea subcomando conocido ('snippet', 'list-snippets')
    let mut file_path_opt: Option<&String> = None;
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if !arg.starts_with('-') && arg != "snippet" && arg != "list-snippets" {
            file_path_opt = Some(arg);
            break;
        }
        i += 1;
    }

    let file_path = match file_path_opt {
        Some(fp) => fp,
        None => {
            eprintln!("Error: Debe especificar un archivo .asm para analizar.");
            std::process::exit(1);
        }
    };

    let is_lin_mode = args.iter().any(|a| a == "--lin");
    let is_shm_mode = args.iter().any(|a| a == "--shm");
    let is_simplify_mode = args.iter().any(|a| a == "--simplify");

    let source = match fs::read(file_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error al leer '{}': {}", file_path, e);
            std::process::exit(1);
        }
    };

    let start = Instant::now();

    let mut parser = Parser::new(&source);
    let lines = parser.parse_all();

    let engine = RuleEngine::new_all_rules();
    let issues = engine.analyze(1, &lines);

    let duration = start.elapsed();

    if is_shm_mode {
        match MemoriaxShm::open() {
            Ok(shm) => {
                let _ = write_diagnostics_to_shm(&shm, &issues);
                if !is_lin_mode {
                    println!("MEMORIAx SHM: Diagnósticos sincronizados exitosamente (Magic 0x{:08X})", shm.header().magic);
                }
            }
            Err(e) => {
                if !is_lin_mode {
                    eprintln!("MEMORIAx SHM: {}", e);
                }
            }
        }
    }

    if is_simplify_mode {
        let optimizer = PeepholeOptimizer::new();
        let suggestions = optimizer.optimize(&lines);
        if is_lin_mode {
            println!("SIMPLIFY:COUNT:{}[\n", suggestions.len());
            for s in &suggestions {
                println!("  L{}|{} -> {}|{}", s.line, s.original, s.replacement.replace('\n', "; "), s.performance_gain);
            }
            println!("]");
        } else {
            println!("=== Sugerencias de Optimización Peephole ({}) ===", suggestions.len());
            for s in &suggestions {
                println!("• Línea {}: '{}' -> '{}'", s.line, s.original, s.replacement);
                println!("  Ganancia: {}", s.performance_gain);
            }
            println!("==================================================");
        }
        return;
    }

    if is_lin_mode {
        println!("{}", format_report_lin(&issues));
    } else {
        println!("=== Reporte ASMLint Quirúrgico ===");
        println!("Archivo: {} ({} bytes)", file_path, source.len());
        println!("Tiempo de análisis: {:.2?}", duration);
        println!("Hallazgos encontrados: {}", issues.len());
        println!("--------------------------------------------------");
        for issue in &issues {
            let sev = match issue.severity {
                1 => "ERROR",
                2 => "ADVERTENCIA",
                _ => "NOTA",
            };
            println!("[{}] Línea {}: Offset 0x{:04X} -> Regla 0x{:04X}", sev, issue.line_number, issue.byte_offset, issue.error_code);
        }
        println!("==================================================");
    }

    // Salir con código 1 si se detectaron errores críticos de severidad 1
    let has_critical_errors = issues.iter().any(|i| i.severity == 1);
    if has_critical_errors {
        std::process::exit(1);
    }
}

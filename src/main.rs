use std::env;
use std::fs;
use std::time::Instant;

use asmlint::parser::Parser;
use asmlint::rules::RuleEngine;
use asmlint::pe::PeDisasmLinter;
use asmlint::simplifier::PeepholeOptimizer;
use asmlint::snippets::{get_snippet, SNIPPETS};
use asmlint::output::lin_format::format_report_lin;
use asmlint::shm::MemoriaxShm;
use asmlint::output::shm_writer::write_diagnostics_to_shm;
use asmlint::adversarial::runner::AdversarialRunner;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        println!("ASMLint v0.1.0 - Super Linter Desensamblador x64 de Silicio (Rust + MEMORIAx SHM)");
        println!("Uso:");
        println!("  asmlint <archivo.asm | programa.exe | libreria.dll> [--lin] [--shm] [--simplify] [--fix]");
        println!("  asmlint snippet <nombre_snippet>");
        println!("  asmlint list-snippets");
        println!("  asmlint --adversarial [--rounds N]");
        if args.len() < 2 {
            std::process::exit(1);
        } else {
            return;
        }
    }

    // Manejo de subcomandos y flags de nivel superior
    if args.iter().any(|a| a == "--adversarial") {
        let mut rounds = 10;
        let mut headless = false;
        let mut spawn_ui = false;
        let mut idx = 1;
        while idx < args.len() {
            match args[idx].as_str() {
                "--rounds" => {
                    if idx + 1 < args.len() {
                        rounds = args[idx + 1].parse::<usize>().unwrap_or(10);
                        idx += 1;
                    }
                }
                "--headless" => {
                    headless = true;
                }
                "--spawn-ui" => {
                    spawn_ui = true;
                }
                val if val != "--adversarial" && !val.starts_with('-') => {
                    if let Ok(r) = val.parse::<usize>() {
                        rounds = r;
                    }
                }
                _ => {}
            }
            idx += 1;
        }

        if spawn_ui {
            match AdversarialRunner::spawn_external_console(rounds) {
                Ok(_) => {
                    println!("[+] Monitor visual adversarial lanzado en tu pantalla de Windows.");
                    return;
                }
                Err(e) => {
                    eprintln!("[!] Error abriendo consola externa ({}).", e);
                }
            }
        }

        if !headless {
            // Por defecto intentar abrir la consola visible; si falla o no es posible, corre interactivo
            if AdversarialRunner::spawn_external_console(rounds).is_ok() {
                println!("[+] Monitor visual adversarial lanzado en tu pantalla de Windows.");
                return;
            }
        }

        let mut runner = AdversarialRunner::with_options(rounds, None, None, None);
        runner.run_interactive_loop();
        return;
    }

    if args[1] == "--adversarial-runner" {
        let mut rounds = 10;
        let mut url: Option<String> = None;
        let mut model: Option<String> = None;
        let mut key: Option<String> = None;

        let mut idx = 2;
        while idx < args.len() {
            match args[idx].as_str() {
                "--rounds" => {
                    if idx + 1 < args.len() {
                        rounds = args[idx + 1].parse::<usize>().unwrap_or(10);
                        idx += 1;
                    }
                }
                "--url" => {
                    if idx + 1 < args.len() {
                        url = Some(args[idx + 1].clone());
                        idx += 1;
                    }
                }
                "--model" => {
                    if idx + 1 < args.len() {
                        model = Some(args[idx + 1].clone());
                        idx += 1;
                    }
                }
                "--key" => {
                    if idx + 1 < args.len() {
                        key = Some(args[idx + 1].clone());
                        idx += 1;
                    }
                }
                _ => {}
            }
            idx += 1;
        }

        let mut runner = AdversarialRunner::with_options(rounds, url, model, key);
        runner.run_interactive_loop();
        return;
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
    let is_fix_mode = args.iter().any(|a| a == "--fix");

    let source = match fs::read(file_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error al leer '{}': {}", file_path, e);
            std::process::exit(1);
        }
    };

    let start = Instant::now();

    // Detección automática: ¿Es un binario PE ejecutable (.exe / .dll) o código fuente .asm?
    let is_pe = PeDisasmLinter::is_pe_binary(&source);

    let (issues, parsed_lines_opt) = if is_pe {
        let pe_linter = PeDisasmLinter::new();
        match pe_linter.lint_pe_bytes(&source) {
            Ok(pe_issues) => (pe_issues, None),
            Err(e) => {
                eprintln!("Error analizando binario PE '{}': {}", file_path, e);
                std::process::exit(1);
            }
        }
    } else {
        let mut parser = Parser::new(&source);
        let lines = parser.parse_all();
        let engine = RuleEngine::new_all_rules();
        let analyzed_issues = engine.analyze(1, &lines);
        (analyzed_issues, Some(lines))
    };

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

    
    if is_fix_mode {
        let source_str = String::from_utf8_lossy(&source).to_string();
        let mut fix_count = 0;

        let raw_lines: Vec<&str> = source_str.lines().collect();
        let mut new_lines = Vec::new();

        let needs_cld_lines: std::collections::HashSet<u32> = issues.iter().filter(|i| i.error_code == 0x0032).map(|i| i.line_number).collect();
        let unaligned_loop_lines: std::collections::HashSet<u32> = issues.iter().filter(|i| i.error_code == 0x004A).map(|i| i.line_number).collect();
        let missing_vzeroupper_lines: std::collections::HashSet<u32> = issues.iter().filter(|i| i.error_code == 0x0047).map(|i| i.line_number).collect();

        for (idx, line_content) in raw_lines.iter().enumerate() {
            let current_line_num = (idx + 1) as u32;

            if unaligned_loop_lines.contains(&current_line_num) {
                new_lines.push("    align 32".to_string());
                fix_count += 1;
            }

            if needs_cld_lines.contains(&current_line_num) {
                new_lines.push("    cld".to_string());
                fix_count += 1;
            }

            if missing_vzeroupper_lines.contains(&current_line_num) {
                new_lines.push("    vzeroupper".to_string());
                fix_count += 1;
            }

            new_lines.push(line_content.to_string());
        }

        if fix_count > 0 {
            let fixed_content = new_lines.join("\r\n") + "\r\n";
            match fs::write(file_path, fixed_content) {
                Ok(_) => {
                    println!("[asmlint --fix] {} parches quirurgicos de silicio aplicados exitosamente en '{}'.", fix_count, file_path);
                }
                Err(e) => {
                    eprintln!("Error al aplicar parches en '{}': {}", file_path, e);
                    std::process::exit(1);
                }
            }
        } else {
            println!("[asmlint --fix] No se requirieron parches automaticos (el codigo esta limpio o no tiene reglas auto-reparables).");
        }
        return;
    }

    if is_simplify_mode {
        if let Some(lines) = &parsed_lines_opt {
            let optimizer = PeepholeOptimizer::new();
            let suggestions = optimizer.optimize(lines);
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
        } else {
            eprintln!("Error: --simplify solo es aplicable sobre código fuente .asm, no sobre binarios compilados.");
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

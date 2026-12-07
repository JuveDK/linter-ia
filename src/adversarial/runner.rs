use crate::adversarial::client::AdversarialHackerClient;
use crate::adversarial::logger::BreachLogger;
use crate::parser::Parser;
use crate::rules::RuleEngine;
use std::io::{self, Write};
#[cfg(not(windows))]
use std::process::Command;

pub struct AdversarialRunner {
    client: AdversarialHackerClient,
    logger: BreachLogger,
    engine: RuleEngine,
    max_rounds: usize,
}

impl AdversarialRunner {
    pub fn new(max_rounds: usize) -> Self {
        Self {
            client: AdversarialHackerClient::from_env(),
            logger: BreachLogger::new("."),
            engine: RuleEngine::new_all_rules(),
            max_rounds,
        }
    }

    pub fn with_options(
        max_rounds: usize,
        base_url: Option<String>,
        model: Option<String>,
        api_key: Option<String>,
    ) -> Self {
        Self {
            client: AdversarialHackerClient::new(base_url, model, api_key),
            logger: BreachLogger::new("."),
            engine: RuleEngine::new_all_rules(),
            max_rounds,
        }
    }

    pub fn set_antigravity_gemini_backend(&mut self) {
        if let Ok(key) = std::env::var("GEMINI_API_KEY") {
            self.client = AdversarialHackerClient::new(
                Some("https://generativelanguage.googleapis.com/v1beta/openai".to_string()),
                Some("gemini-3.5-flash-lite".to_string()),
                Some(key),
            );
        }
    }

    /// Solicita autorización gráfica al usuario mediante un diálogo modal nativo del sistema
    /// Retorna: 1 (Autorizar Endpoint actual), 2 (Usar Antigravity Gemini API/OAuth), 0 (Cancelar)
    #[cfg_attr(not(windows), allow(unused_variables))]
    pub fn prompt_user_authorization(endpoint: &str, model: &str, rounds: usize) -> u8 {
        #[cfg(windows)]
        {
            use std::ffi::OsStr;
            use std::iter::once;
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                MessageBoxW, IDNO, IDYES, MB_ICONQUESTION, MB_SERVICE_NOTIFICATION,
                MB_YESNOCANCEL,
            };

            let title_str = "ASMLINT // AUTORIZACIÓN RED-TEAM ADVERSARIAL";
            let message_str = format!(
                "¿Qué conexión deseas usar para lanzar el ataque adversarial contra asmlint?\n\n\
                 [SÍ]      -> Conectar al Endpoint Configurado:\n\
                              • Endpoint: {}\n\
                              • Modelo: {}\n\n\
                 [NO]      -> Usar Antigravity Directo (Gemini 3.5 Flash Lite nativo)\n\n\
                 [CANCELAR]-> Abortar sin llamadas ni consumo de tokens.\n\n\
                 (Rondas programadas: {})",
                endpoint, model, rounds
            );

            let title_utf16: Vec<u16> = OsStr::new(title_str).encode_wide().chain(once(0)).collect();
            let msg_utf16: Vec<u16> = OsStr::new(&message_str).encode_wide().chain(once(0)).collect();

            let flags = MB_YESNOCANCEL | MB_ICONQUESTION | MB_SERVICE_NOTIFICATION;

            let result = unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    msg_utf16.as_ptr(),
                    title_utf16.as_ptr(),
                    flags,
                )
            };

            match result {
                IDYES => 1,
                IDNO => 2,
                _ => 0,
            }
        }

        #[cfg(not(windows))]
        {
            print!(
                "[?] Selecciona backend: [1] Endpoint {} ({}) | [2] Antigravity Gemini | [0] Cancelar: ",
                endpoint, model
            );
            let _ = io::stdout().flush();
            let mut input = String::new();
            if io::stdin().read_line(&mut input).is_ok() {
                match input.trim() {
                    "1" | "s" | "si" | "y" | "yes" => 1,
                    "2" | "g" | "gemini" => 2,
                    _ => 0,
                }
            } else {
                0
            }
        }
    }

    /// Muestra un cuadro modal de notificación del sistema con el reporte final de telemetría
    #[cfg_attr(not(windows), allow(unused_variables))]
    pub fn show_completion_summary(rounds: usize, breaches: usize, blocked: usize) {
        #[cfg(windows)]
        {
            use std::ffi::OsStr;
            use std::iter::once;
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                MessageBoxW, MB_ICONINFORMATION, MB_OK, MB_SERVICE_NOTIFICATION,
            };

            let title_str = "ASMLINT // RESULTADOS DE AUDITORÍA ADVERSARIAL";
            let status_str = if breaches > 0 {
                "⚠️ SE DETECTARON BRECHAS (FALSOS NEGATIVOS)"
            } else {
                "🛡️ TODAS LAS PRUEBAS FUERON BLOQUEADAS CON ÉXITO"
            };

            let msg_str = format!(
                "Estado del Motor: {}\n\n\
                 • Rondas ejecutadas: {}\n\
                 • Brechas encontradas: {}\n\
                 • Bloqueados por reglas: {}\n\n\
                 (Los detalles y payloads se registraron en .asmlint_breaches.md)",
                status_str, rounds, breaches, blocked
            );

            let title_w: Vec<u16> = OsStr::new(title_str).encode_wide().chain(once(0)).collect();
            let msg_w: Vec<u16> = OsStr::new(&msg_str).encode_wide().chain(once(0)).collect();

            // SAFETY: Invocación modal Win32 para notificación al usuario
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    msg_w.as_ptr(),
                    title_w.as_ptr(),
                    MB_OK | MB_ICONINFORMATION | MB_SERVICE_NOTIFICATION,
                );
            }
        }
    }
    pub fn spawn_external_console(rounds: usize) -> io::Result<()> {
        let exe = std::env::current_exe()?;
        let exe_str = exe.to_string_lossy().to_string();

        #[cfg(windows)]
        {
            use std::process::Command;
            // Para garantizar que la ventana aparezca en la pantalla activa del usuario (interactiva),
            // se lanza a través de explorer.exe con cmd.exe /k o wt.exe.
            // Si wt.exe está disponible, se abre como una pestaña/ventana en primer plano; si no, cmd.exe.
            let wt_path = std::env::var_os("LOCALAPPDATA")
                .map(|d| std::path::PathBuf::from(d).join("Microsoft\\WindowsApps\\wt.exe"))
                .unwrap_or_else(|| std::path::PathBuf::from("wt.exe"));
            if wt_path.exists() {
                let status = Command::new(&wt_path)
                    .args([
                        "-w", "0", "nt", "--title", "ASMLINT ADVERSARIAL MONITOR",
                        "cmd.exe", "/k",
                        &format!("\"{}\" --adversarial-runner --rounds {}", exe_str, rounds)
                    ])
                    .spawn();
                if status.is_ok() {
                    return Ok(());
                }
            }

            // Fallback con cmd.exe vía Start-Process para romper el aislamiento de sesión
            let ps_cmd = format!(
                "Start-Process cmd.exe -ArgumentList '/k title ASMLINT ADVERSARIAL MONITOR && \"\"{}\"\" --adversarial-runner --rounds {}' -WindowStyle Normal",
                exe_str, rounds
            );
            Command::new("powershell")
                .args(["-WindowStyle", "Hidden", "-Command", &ps_cmd])
                .spawn()?;

            Ok(())
        }

        #[cfg(not(windows))]
        {
            Command::new("sh")
                .args(["-c", &format!("\"{}\" --adversarial-runner --rounds {}", exe_str, rounds)])
                .spawn()?;
            Ok(())
        }
    }

    /// Bucle de ataque y telemetría ligera ejecutado dentro de la consola externa o proceso
    pub fn run_interactive_loop(&mut self) {
        println!("======================================================================");
        println!(" ASMLINT-ADVERSARIAL // RED-TEAM HACKER ENGINE // ATTACK-DEFENSE LOOP ");
        println!("======================================================================");
        println!(" Endpoint inicial: {} | Modelo: {}", self.client.base_url(), self.client.model_name());
        println!(" Rondas máximas: {}", self.max_rounds);
        println!("----------------------------------------------------------------------");
        println!("[*] Esperando tu elección en el cuadro de diálogo de Windows...");

        let choice = Self::prompt_user_authorization(
            self.client.base_url(),
            self.client.model_name(),
            self.max_rounds,
        );

        match choice {
            1 => {
                println!("\n[+] Opción [SÍ]: Conectando al Endpoint local/configurado: {}", self.client.base_url());
            }
            2 => {
                println!("\n[+] Opción [NO]: Activando Antigravity Directo (Gemini 3.8 Flash)...");
                self.set_antigravity_gemini_backend();
                println!("    Nuevo Endpoint: {} | Modelo: {}", self.client.base_url(), self.client.model_name());
            }
            _ => {
                println!("\n[-] Opción [CANCELAR] seleccionada en el diálogo. Operación abortada.");
                println!("    (No se realizaron llamadas ni consumo de tokens).");
                return;
            }
        }

        println!("\n[+] Permiso concedido. Iniciando bucle de pruebas adversariales...\n");

        let mut total_breaches = 0;
        let mut total_blocked = 0;
        let mut last_feedback: Option<String> = None;
        let mut current_round = 1;
        let mut batch_idx = 1;

        while current_round <= self.max_rounds {
            let remaining = self.max_rounds - current_round + 1;
            let ask_count = remaining.min(3);
            print!("[Lote #{:02}] Solicitando {} vectores al agente hacker... ", batch_idx, ask_count);
            let _ = io::stdout().flush();

            let payloads = match self.client.request_attack_payload_batch(batch_idx, last_feedback.as_deref()) {
                Ok(p) => p,
                Err(err) => {
                    println!("\n  ⊗ Error inicial de conexión con el agente: {}", err);
                    println!("  Esperando paso por el firewall / reintento (backoff adaptativo)...");

                    // Bucle de re-llamada: hasta 5 reintentos esperando autorización de firewall o recuperación
                    let mut reattempt_success = None;
                    for retry in 1..=5 {
                        let wait_secs = retry * 2;
                        print!("  [Reintento #{}/5] Esperando {}s para re-conectar... ", retry, wait_secs);
                        let _ = io::stdout().flush();
                        std::thread::sleep(std::time::Duration::from_secs(wait_secs));

                        match self.client.request_attack_payload_batch(batch_idx, last_feedback.as_deref()) {
                            Ok(recovered_p) => {
                                println!("CONECTADO con éxito tras dar paso.");
                                reattempt_success = Some(recovered_p);
                                break;
                            }
                            Err(e) => {
                                println!("todavía bloqueado ({})", e);
                            }
                        }
                    }

                    match reattempt_success {
                        Some(p) => p,
                        None => {
                            println!("\n  ⊗ No se pudo conectar tras 5 intentos.");
                            println!("  Verifica que OPENAI_BASE_URL ({}) esté online y tenga paso en el firewall.", self.client.base_url());
                            break;
                        }
                    }
                }
            };
            println!("recibidos {} payloads.", payloads.len());

            for payload in payloads.iter().take(ask_count) {
                print!("  [Ronda #{:02}] Evaluando vector... ", current_round);
                let _ = io::stdout().flush();

                // Parsear y escanear el código recibido con el motor de reglas de asmlint
                let mut parser = Parser::new(payload.as_bytes());
                let parsed_lines = parser.parse_all();
                let diagnostics = self.engine.analyze(1, &parsed_lines);

                if diagnostics.is_empty() {
                    // Posible brecha / falso negativo: código generado que evadió o burló el análisis
                    total_breaches += 1;
                    println!("⚠️ BRECHA CONFIRMADA!");
                    println!("    -> Señal de parada enviada al atacante.");
                    println!("    -> Evidencia anotada en .asmlint_breaches.md");

                    self.logger.record_breach(
                        current_round,
                        "Evasión / Falso Negativo Silencioso",
                        payload,
                    );

                    last_feedback = None;
                } else {
                    total_blocked += 1;
                    let first_issue = &diagnostics[0];
                    println!("BLOQUEADO [0x{:04X}] ({} violaciones)", first_issue.error_code, diagnostics.len());
                    last_feedback = Some(format!(
                        "Regla 0x{:04X} en línea {}: Violación de silicio detectada.",
                        first_issue.error_code, first_issue.line_number
                    ));
                }

                current_round += 1;
            }

            batch_idx += 1;
        }

        println!("\n----------------------------------------------------------------------");
        println!(
            " Rondas: {:02} | Brechas Encontradas: {} | Bloqueados: {} | Estado: Finalizado",
            self.max_rounds, total_breaches, total_blocked
        );
        println!("----------------------------------------------------------------------");
    }
}

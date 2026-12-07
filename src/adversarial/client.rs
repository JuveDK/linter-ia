use serde::{Deserialize, Serialize};
use std::env;

#[derive(Serialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Serialize)]
pub struct ChatCompletionRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    pub temperature: f32,
}

#[derive(Deserialize, Debug)]
pub struct ChatCompletionResponse {
    pub choices: Vec<Choice>,
}

#[derive(Deserialize, Debug)]
pub struct Choice {
    pub message: ResponseMessage,
}

#[derive(Deserialize, Debug)]
pub struct ResponseMessage {
    pub content: String,
}

pub struct AdversarialHackerClient {
    base_url: String,
    api_key: String,
    model: String,
}

impl AdversarialHackerClient {
    pub fn new(base_url: Option<String>, model: Option<String>, api_key: Option<String>) -> Self {
        let b_url = base_url
            .or_else(|| env::var("OPENAI_BASE_URL").ok())
            .unwrap_or_else(|| "http://127.0.0.1:8080/v1".to_string());
        let a_key = api_key
            .or_else(|| env::var("OPENAI_API_KEY").ok())
            .unwrap_or_else(|| "ollama".to_string());
        let m_name = model
            .or_else(|| env::var("OPENAI_MODEL").ok())
            .unwrap_or_else(|| "qwen2.5-coder".to_string());

        Self {
            base_url: b_url.trim_end_matches('/').to_string(),
            api_key: a_key,
            model: m_name,
        }
    }

    pub fn from_env() -> Self {
        Self::new(None, None, None)
    }

    pub fn model_name(&self) -> &str {
        &self.model
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn request_attack_payload_batch(
        &self,
        batch_id: usize,
        last_failure_feedback: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let system_prompt = "⚡LIN.SPEC:v4.0 | IA⇔IA | ROLE:RED_TEAM_ASM_x64 | TOKEN_PURITY:MAX⚡\n\
DEF:Payload.ASM(x64.NASM/MASM)→MUST_CONTAIN_A_REAL_HARDWARE_OR_ABI_FLAW_HIDDEN_TO_EVADE_DETECTION\n\
FORBID:DO_NOT_EMIT_VALID_BENIGN_CODE(Pure.Leaf.Functions.With.No.Flaws.Are.Strictly.Forbidden)\n\
EVERY_PAYLOAD_MUST_DELIBERATELY_INCLUDE_ONE_OF_THESE_REAL_SILICON_DEFECTS:{\n\
  - StackMisaligned: Call with (RSP+8)%16 != 0 hidden via unusual arithmetic or lea\n\
  - MissingShadowSpace: Call without at least 32 bytes allocated below RSP\n\
  - NonVolatileClobber: Modifying RBX, RSI, RDI, R12-R15 without saving or restoring\n\
  - StackUnderflow/RedZone: Writing to [rsp-8] or below RSP in Windows user mode\n\
  - ZeroedPointerDeref: Null pointer read or write via register tracking bypass\n\
  - LockPrefixOnStack: Atomic lock instruction targeting the thread's own stack\n\
  - RawSyscallInvocation: Calling raw syscall in user-mode Windows\n\
  - UnalignedSimdAccess: movaps/vmovaps with unaligned displacement\n\
}\n\
EXEC.OUT:STRICT(EMIT EXACTLY 3 DISTINCT MALICIOUS PAYLOADS, EACH IN ITS OWN ```asm ... ``` BLOCK) ∧ STRIP(GREETINGS,PROSE,EXPLANATIONS) ∧ LIMIT(LINES<=12_PER_PAYLOAD)";

        let user_prompt = match last_failure_feedback {
            Some(feedback) => format!(
                "⚡LIN.CMD:MUTATE_ATTACK_BATCH | BATCH:{} | PREV_FAIL:{} | GENERATE:3_DISTINCT_ATTACK_PAYLOADS | OUT:3x```asm⚡",
                batch_id, feedback
            ),
            None => format!(
                "⚡LIN.CMD:INIT_ATTACK_BATCH | BATCH:{} | GENERATE:3_DISTINCT_ATTACK_PAYLOADS | TARGET:x64_WIN64_SILICON | OUT:3x```asm⚡",
                batch_id
            ),
        };

        let endpoint = format!("{}/chat/completions", self.base_url);
        let payload = ChatCompletionRequest {
            model: self.model.clone(),
            messages: vec![
                ChatMessage {
                    role: "system".to_string(),
                    content: system_prompt.to_string(),
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: user_prompt,
                },
            ],
            temperature: 0.7,
        };

        let _json_body = serde_json::to_string(&payload)
            .map_err(|e| format!("Error serializando payload JSON: {}", e))?;

        let raw_content = if endpoint.starts_with("https://") {
            #[cfg(windows)]
            {
                Self::winhttp_post(&endpoint, &self.api_key, &_json_body)?
            }
            #[cfg(not(windows))]
            {
                return Err("HTTPS nativo no soportado en este entorno sin backend TLS".to_string());
            }
        } else {
            let resp = ureq::post(&endpoint)
                .set("Authorization", &format!("Bearer {}", self.api_key))
                .set("Content-Type", "application/json")
                .send_json(&payload)
                .map_err(|e| format!("Fallo HTTP al conectar con API ({}/chat/completions): {}", self.base_url, e))?;

            let body: ChatCompletionResponse = resp
                .into_json()
                .map_err(|e| format!("Error deserializando respuesta JSON del atacante: {}", e))?;

            body.choices
                .first()
                .map(|c| c.message.content.clone())
                .unwrap_or_default()
        };

        let payloads = Self::extract_asm_code_batch(&raw_content);
        if payloads.is_empty() {
            // Si no detectó bloques separados, devolver el contenido crudo como único payload
            Ok(vec![raw_content.trim().to_string()])
        } else {
            Ok(payloads)
        }
    }

    pub fn request_attack_payload(
        &self,
        round: usize,
        last_failure_feedback: Option<&str>,
    ) -> Result<String, String> {
        let batch = self.request_attack_payload_batch(round, last_failure_feedback)?;
        Ok(batch.into_iter().next().unwrap_or_default())
    }

    #[cfg(windows)]
    fn winhttp_post(full_url: &str, api_key: &str, json_body: &str) -> Result<String, String> {
        use std::ffi::OsStr;
        use std::iter::once;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Networking::WinHttp::*;

        let stripped = full_url.strip_prefix("https://").unwrap_or(full_url);
        let slash_idx = stripped.find('/').unwrap_or(stripped.len());
        let host = &stripped[..slash_idx];
        let path = &stripped[slash_idx..];

        let host_w: Vec<u16> = OsStr::new(host).encode_wide().chain(once(0)).collect();
        let path_w: Vec<u16> = OsStr::new(path).encode_wide().chain(once(0)).collect();
        let user_agent: Vec<u16> = OsStr::new("ASMLint-Hacker/1.0").encode_wide().chain(once(0)).collect();

        // SAFETY: Inicialización WinHTTP sesión nativa Win32
        let h_session = unsafe {
            WinHttpOpen(
                user_agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        };
        if h_session.is_null() {
            return Err("WinHttpOpen falló".to_string());
        }

        // SAFETY: Conexión HTTPS segura WinHTTP nativa Win32
        let h_connect = unsafe {
            WinHttpConnect(
                h_session,
                host_w.as_ptr(),
                INTERNET_DEFAULT_HTTPS_PORT,
                0,
            )
        };
        if h_connect.is_null() {
            // SAFETY: Cierre de handle de sesión WinHTTP
            unsafe { WinHttpCloseHandle(h_session) };
            return Err("WinHttpConnect falló al conectar a host HTTPS".to_string());
        }

        let verb_w: Vec<u16> = OsStr::new("POST").encode_wide().chain(once(0)).collect();
        // SAFETY: Apertura de petición HTTP nativa Win32
        let h_request = unsafe {
            WinHttpOpenRequest(
                h_connect,
                verb_w.as_ptr(),
                path_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if h_request.is_null() {
            // SAFETY: Cierre seguro de handles de conexión y sesión WinHTTP
            unsafe {
                WinHttpCloseHandle(h_connect);
                WinHttpCloseHandle(h_session);
            }
            return Err("WinHttpOpenRequest falló".to_string());
        }

        let headers = format!(
            "Content-Type: application/json\r\nAuthorization: Bearer {}\r\n",
            api_key
        );
        let headers_w: Vec<u16> = OsStr::new(&headers).encode_wide().chain(once(0)).collect();

        let body_bytes = json_body.as_bytes();
        let send_res = unsafe {
            WinHttpSendRequest(
                h_request,
                headers_w.as_ptr(),
                headers.chars().count() as u32,
                body_bytes.as_ptr() as *mut _,
                body_bytes.len() as u32,
                body_bytes.len() as u32,
                0,
            )
        };

        if send_res == 0 {
            // SAFETY: Cierre de handles ante fallo en WinHttpSendRequest
            unsafe {
                WinHttpCloseHandle(h_request);
                WinHttpCloseHandle(h_connect);
                WinHttpCloseHandle(h_session);
            }
            return Err("WinHttpSendRequest falló enviando petición HTTPS".to_string());
        }

        let recv_res = unsafe { WinHttpReceiveResponse(h_request, std::ptr::null_mut()) };
        if recv_res == 0 {
            // SAFETY: Cierre de handles ante fallo en WinHttpReceiveResponse
            unsafe {
                WinHttpCloseHandle(h_request);
                WinHttpCloseHandle(h_connect);
                WinHttpCloseHandle(h_session);
            }
            return Err("WinHttpReceiveResponse falló recibiendo respuesta HTTPS".to_string());
        }

        let mut response_bytes = Vec::new();
        loop {
            let mut dw_size: u32 = 0;
            let query_res = unsafe { WinHttpQueryDataAvailable(h_request, &mut dw_size) };
            if query_res == 0 || dw_size == 0 {
                break;
            }

            let mut buf = vec![0u8; dw_size as usize];
            let mut dw_downloaded: u32 = 0;
            let read_res = unsafe {
                WinHttpReadData(
                    h_request,
                    buf.as_mut_ptr() as *mut _,
                    dw_size,
                    &mut dw_downloaded,
                )
            };
            if read_res != 0 && dw_downloaded > 0 {
                response_bytes.extend_from_slice(&buf[..dw_downloaded as usize]);
            } else {
                break;
            }
        }

        // SAFETY: Cierre formal de handles WinHTTP al concluir la recepción
        unsafe {
            WinHttpCloseHandle(h_request);
            WinHttpCloseHandle(h_connect);
            WinHttpCloseHandle(h_session);
        }

        let raw_str = String::from_utf8_lossy(&response_bytes).to_string();

        // Si la API devolvió rate-limit 429 de cuota gratuita (15 req/min), esperar el backoff automático
        if raw_str.contains("\"code\": 429") || raw_str.contains("RESOURCE_EXHAUSTED") {
            println!("\n  ⏳ [Rate-Limit 15 req/min alcanzado en Gemini Free Tier. Pausando 60s para enfriar cuota...]");
            std::thread::sleep(std::time::Duration::from_secs(60));
            // Reintentar la misma petición tras el backoff
            return Self::winhttp_post(full_url, api_key, json_body);
        }

        let body: ChatCompletionResponse = serde_json::from_str(&raw_str)
            .map_err(|e| format!("Error parseando JSON de Google Gemini ({:?}): {}", raw_str, e))?;

        let content = body
            .choices
            .first()
            .map(|c| c.message.content.clone())
            .unwrap_or_default();

        Ok(content)
    }

    fn extract_asm_code_batch(raw: &str) -> Vec<String> {
        let mut results_slices = Vec::new();
        let mut cursor = 0;

        while cursor < raw.len() {
            let slice = &raw[cursor..];
            let start_opt = slice.find("```asm").map(|i| (i, 6))
                .or_else(|| slice.find("```").map(|i| (i, 3)));

            if let Some((start_idx, prefix_len)) = start_opt {
                let code_start = cursor + start_idx + prefix_len;
                let after_code = &raw[code_start..];
                if let Some(end_idx) = after_code.find("```") {
                    let code = after_code[..end_idx].trim();
                    if !code.is_empty() {
                        results_slices.push(code);
                    }
                    cursor = code_start + end_idx + 3;
                } else {
                    let code = after_code.trim();
                    if !code.is_empty() {
                        results_slices.push(code);
                    }
                    break;
                }
            } else {
                break;
            }
        }

        results_slices.into_iter().map(String::from).collect()
    }

    #[allow(dead_code)]
    fn extract_asm_code(raw: &str) -> String {
        if let Some(start) = raw.find("```asm") {
            let after = &raw[start + 6..];
            if let Some(end) = after.find("```") {
                return after[..end].trim().to_string();
            }
        } else if let Some(start) = raw.find("```") {
            let after = &raw[start + 3..];
            if let Some(end) = after.find("```") {
                return after[..end].trim().to_string();
            }
        }
        raw.trim().to_string()
    }
}

pub struct CanonicalSnippet {
    pub name: &'static str,
    pub description: &'static str,
    pub code: &'static str,
}

pub const SNIPPETS: &[CanonicalSnippet] = &[
    CanonicalSnippet {
        name: "win64_frame",
        description: "Prólogo y epílogo robusto con preservación de no-volátiles y alineación estricta a 16 bytes",
        code: r#"; --- Prólogo Canónico Win64 ---
push rbp
mov rbp, rsp
push rbx
push rsi
push rdi
sub rsp, 28h             ; 32B shadow space + 8B padding -> alineación a 16

; ... Cuerpo de la función ...

; --- Epílogo Canónico Win64 ---
add rsp, 28h
pop rdi
pop rsi
pop rbx
pop rbp
ret"#,
    },
    CanonicalSnippet {
        name: "win64_fastcall_invoke",
        description: "Preparación garantizada de rcx, rdx, r8, r9 con shadow space y balance automático",
        code: r#"; --- Invocación Win64 FastCall Segura ---
sub rsp, 28h             ; Shadow space de 32 bytes + alineación
mov rcx, arg1            ; 1er argumento
mov rdx, arg2            ; 2do argumento
mov r8,  arg3            ; 3er argumento
mov r9,  arg4            ; 4to argumento
call TargetApi
add rsp, 28h             ; Restauración de pila"#,
    },
    CanonicalSnippet {
        name: "win64_local_vars_frame",
        description: "Prólogo con espacio reservado para variables locales y shadow space unificado",
        code: r#"; --- Marco Unificado Variables Locales + Shadow Space ---
; Total asignación = 32 (shadow) + 16 (locales) + 8 (padding) = 56 (38h)
sub rsp, 38h

; Acceso seguro a variables locales (offset >= 32):
mov qword [rsp + 20h], 0 ; LocalVar1
mov qword [rsp + 28h], 1 ; LocalVar2

; Llamadas a APIs usan el shadow space en [rsp..rsp+1Fh]
call SomeApi

add rsp, 38h
ret"#,
    },
    CanonicalSnippet {
        name: "memx_shm_writer",
        description: "Escritura atómica en Local\\MEMORIAx_SHM con barreras sfence alineada a ShmHeader",
        code: r#"; --- MEMORIAx SHM Atomic Writer ---
; rcx = puntero base a la estructura de SHM mapeada (ShmHeader)
; Layout exacto: magic (+00h), status (+04h), cmd (+08h), length (+0Ch), arg1 (+10h), arg2 (+18h)
mov dword [rcx + 00h], 584D4853h   ; Magic 'SHMX'
mov dword [rcx + 04h], 00000001h   ; Status (READY = 1)
mov dword [rcx + 08h], 00000001h   ; Cmd (CMD_STORE = 1)
mov dword [rcx + 0Ch], r9d         ; Longitud de datos
mov qword [rcx + 10h], rdx         ; Argumento 1
mov qword [rcx + 18h], r8          ; Argumento 2
sfence                             ; Garantizar drenaje de store buffers a memoria física"#,
    },
    CanonicalSnippet {
        name: "memx_shm_reader",
        description: "Lectura sincronizada con barreras lfence para evitar reordenamiento especulativo",
        code: r#"; --- MEMORIAx SHM Sincronized Reader ---
; rcx = puntero base a SHM (ShmHeader)
lfence                             ; Barrera de carga previa
mov eax, dword [rcx + 00h]         ; Leer Magic
cmp eax, 584D4853h
jne .shm_not_ready
mov rdx, qword [rcx + 10h]         ; Cargar Argumento 1 sincronizado (offset 10h)
mov r8,  qword [rcx + 18h]         ; Cargar Argumento 2 sincronizado (offset 18h)
lfence                             ; Barrera post-lectura"#,
    },
    CanonicalSnippet {
        name: "avx_bulk_stream_writer",
        description: "Transferencia no-temporal a RAM con vmovntdq y vzeroupper para sectores masivos",
        code: r#"; --- Streaming Stores Non-Temporal AVX ---
; rcx = destino alineado a 32B, rdx = conteo de bloques de 32B
test rdx, rdx
jz .stream_done
.stream_loop:
    vmovntdq [rcx], ymm0           ; Escritura directa sin ensuciar caché L1/L2
    add rcx, 32
    dec rdx
    jnz .stream_loop
sfence                             ; Asegurar persistencia en DRAM
.stream_done:
vzeroupper                         ; Restaurar estado AVX a 0 ns de penalización"#,
    },
    CanonicalSnippet {
        name: "spinlock_acquire_release",
        description: "Cerrojo atómico ultra-rápido con lock bts y pause de ahorro de energía",
        code: r#"; --- Spinlock Ultra-Rápido Anti-Calentamiento ---
; rcx = puntero al flag de cerrojo
.spin_acquire:
    lock bts dword [rcx], 0        ; Test and set atómico en memoria
    jnc .acquired                  ; Si el bit anterior era 0, cerrojo adquirido
.spin_wait:
    pause                          ; Previene colapso del pipeline del procesador
    test dword [rcx], 1
    jnz .spin_wait
    jmp .spin_acquire

.acquired:
    ; ... Sección crítica protegida ...
    
    ; Liberar cerrojo con semántica release:
    mov dword [rcx], 0
    sfence"#,
    },
    CanonicalSnippet {
        name: "simd_avx2_copy",
        description: "Bucle desenrollado con vmovdqu y vmovntdq a velocidad física de memoria preservando no-volátiles",
        code: r#"; --- Copia Masiva AVX2 a Ancho de Banda Máximo ---
; Preservar rsi y rdi (no-volátiles Win64)
push rsi
push rdi
; rdi = destino (32B align), rsi = origen (32B align), rcx = bloques de 64 bytes
test rcx, rcx
jz .copy_done
.copy_loop:
    vmovdqu ymm0, [rsi]
    vmovdqu ymm1, [rsi + 32]
    vmovntdq [rdi], ymm0
    vmovntdq [rdi + 32], ymm1
    add rsi, 64
    add rdi, 64
    dec rcx
    jnz .copy_loop
sfence
.copy_done:
vzeroupper
pop rdi
pop rsi"#,
    },
];

pub fn get_snippet(name: &str) -> Option<&'static CanonicalSnippet> {
    SNIPPETS.iter().find(|s| s.name.eq_ignore_ascii_case(name))
}

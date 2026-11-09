; Archivo ASM reparado conforme al Manifiesto Anti-Bypass y Win64 ABI
default rel
section .text

global test_func
extern SomeApi

; @asmlint:pure_simd
test_func:
    ; Prólogo Win64 canónico: preserva no-volátiles y alinea pila a 16 bytes previa a call
    push rbp
    mov rbp, rsp
    push rbx             ; Preserva RBX
    sub rsp, 28h         ; Shadow space de 32 bytes + 8 bytes de padding -> RSP % 16 == 0

    ; Modificación segura de RBX
    mov rbx, 1234h

    ; Puesta a cero idiomática en vez de mov redundante
    xor eax, eax

    ; Llamada segura con shadow space y alineación garantizada
    call SomeApi

    ; Epílogo canónico Win64
    add rsp, 28h
    pop rbx
    pop rbp
    ret

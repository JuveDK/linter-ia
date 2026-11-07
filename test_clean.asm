; Bloque Canónico Win64 certificado por ASMLint
default rel
section .text

global test_func_clean
extern SomeApi

test_func_clean:
    push rbp
    mov rbp, rsp
    push rbx             ; Preserva no-volátil RBX
    sub rsp, 28h         ; Shadow space de 32B + alineación estricta a 16 bytes previa a call

    mov rbx, 1234h       ; Uso legítimo de RBX protegido
    xor eax, eax         ; Puesta a cero canónica

    call SomeApi         ; Pila alineada y shadow space garantizado

    add rsp, 28h         ; Balanceo de pila
    pop rbx              ; Restauración no-volátil
    pop rbp
    ret

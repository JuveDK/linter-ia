section .text
test_clobber_repro:
    sub rsp, 48
    call print_str
    jmp .mmap_step
.cpu_failed:
    call ExitProcess
.mmap_step:
    call asm_rdtsc
    call open_and_mmap_file
    test rax, rax
    jz .mmap_failed
    mov [mmap_size], rdx
.mmap_failed:
    add rsp, 48
    ret
use asmlint::parser::Parser;
use asmlint::rules::RuleEngine;
use asmlint::rules::win64_abi::*;
use asmlint::tracker::*;
use asmlint::rules::preprocessor::*;
use asmlint::rules::control_flow::*;
use asmlint::rules::operands::*;
use asmlint::rules::microarch::*;
use asmlint::rules::concurrency::*;
use asmlint::simplifier::PeepholeOptimizer;
use asmlint::snippets::get_snippet;
use asmlint::output::lin_format::format_report_lin;
use asmlint::LintIssue;

fn lint_code(asm: &str) -> Vec<LintIssue> {
    let mut parser = Parser::new(asm.as_bytes());
    let lines = parser.parse_all();
    let engine = RuleEngine::new_all_rules();
    engine.analyze(1, &lines)
}

// =========================================================================
// TEST GRUPO I: Win64 ABI & Stack Integrity
// =========================================================================
#[test]
fn test_grupo_1_win64_abi() {
    let asm = r#"
    section .text
    test_func:
        mov rbx, 1          ; Clobber de no-volátil sin push (0x0003)
        sub rsp, 28h        ; 1er shadow alloc
        sub rsp, 28h        ; Redundant shadow alloc (0x0006)
        call TargetApi      ; Callee clobber de rcx
        add rcx, 1          ; Lectura de rcx clobbered tras call RMW (0x0009)
        ret 16              ; Ret inmediato inválido en x64 (0x000A)
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();

    assert!(error_codes.contains(&ERR_NON_VOLATILE_CLOBBER), "Debe detectar NonVolatileClobber");
    assert!(error_codes.contains(&ERR_REDUNDANT_SHADOW_ALLOCATION), "Debe detectar RedundantShadowAllocation");
    assert!(error_codes.contains(&ERR_CALLEE_ARGUMENT_CLOBBER), "Debe detectar CalleeArgumentClobber");
    assert!(error_codes.contains(&ERR_INVALID_RET_IMMEDIATE), "Debe detectar InvalidRetImmediate");
}

#[test]
fn test_grupo_1_subreg_clobber() {
    let asm = r#"
    section .text
    func_subreg:
        xor ebx, ebx        ; Clobber de RBX a través de subregistro EBX (0x0003)
        ret
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();
    assert!(error_codes.contains(&ERR_NON_VOLATILE_CLOBBER), "Debe detectar clobber de subregistro EBX");
}

// =========================================================================
// TEST GRUPO II: Stack Frame & Variable Lifetime Tracker
// =========================================================================
#[test]
fn test_grupo_2_stack_tracker() {
    let asm = r#"
    section .text
    test_tracker:
        sub rsp, 40h
        mov rax, [rsp + 28h] ; Lectura de ranura local no inicializada
        mov [rsp + 80h], 1   ; Acceso fuera de límites del frame asignado (40h)
        push rbx             ; Push intermedio dentro del cuerpo (drift)
        lea rax, [rsp + 20h] ; Cargar dirección de variable local en rax
        ret                  ; Retornar puntero colgante a la pila
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();

    assert!(error_codes.contains(&ERR_UNINITIALIZED_STACK_READ), "Debe detectar UninitializedStackRead");
    assert!(error_codes.contains(&ERR_STACK_FRAME_OUT_OF_BOUNDS), "Debe detectar StackFrameOutOfBounds");
    assert!(error_codes.contains(&ERR_STACK_POINTER_DRIFT_MISALIGNMENT), "Debe detectar StackPointerDriftMisalignment");
    assert!(error_codes.contains(&ERR_DANGLING_STACK_POINTER_RETURN), "Debe detectar DanglingStackPointerReturn");
}

// =========================================================================
// TEST GRUPO III: Preprocesador, Macros y Símbolos
// =========================================================================
#[test]
fn test_grupo_3_preprocessor() {
    let asm = r#"
    section .text
    %macro my_macro 1
        mov rax, %1
    ; Falta %endmacro

    my_label:
        nop
    my_label:               ; Etiqueta duplicada
        nop
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();

    assert!(error_codes.contains(&ERR_UNCLOSED_MACRO), "Debe detectar UnclosedMacro");
    assert!(error_codes.contains(&ERR_DUPLICATE_LABEL_DEFINITION), "Debe detectar DuplicateLabelDefinition");
}

#[test]
fn test_grupo_3_standard_externs_no_false_positive() {
    let asm = r#"
    section .text
    global main
    main:
        sub rsp, 28h
        call ExitProcess    ; Símbolo estándar de Windows no debe dar UndefinedLabelTarget
        add rsp, 28h
        ret
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();
    assert!(!error_codes.contains(&ERR_UNDEFINED_LABEL_TARGET), "No debe marcar ExitProcess como indefinido");
}

// =========================================================================
// TEST GRUPO IV: Control de Flujo, Saltos y Flags
// =========================================================================
#[test]
fn test_grupo_4_control_flow() {
    let asm = r#"
    section .text
        loop my_target       ; Loop arcaico deprecado
        cmp rax, rax         ; Cmp contra sí mismo
        cmp rax, 0           ; Cmp innecesario
        mov rbx, 1
        jz my_target         ; Salto condicional tras mov (sin comparación previa)
    my_target:
        jmp $                ; Bucle infinito
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();

    assert!(error_codes.contains(&ERR_LOOP_INSTRUCTION_DEPRECATION), "Debe detectar LoopInstructionDeprecation");
    assert!(error_codes.contains(&ERR_CMP_SAME_REGISTER), "Debe detectar CmpSameRegister");
    assert!(error_codes.contains(&ERR_JUMP_WITHOUT_COMPARISON), "Debe detectar JumpWithoutComparison");
    assert!(error_codes.contains(&ERR_INFINITE_LOOP_DETECTED), "Debe detectar InfiniteLoopDetected");
}

// =========================================================================
// TEST GRUPO V: Operandos, Memoria y Punteros
// =========================================================================
// =========================================================================
// TEST GRUPO V: Operandos, Memoria y Punteros
// =========================================================================
#[test]
fn test_grupo_5_operands_and_memory() {
    let asm = r#"
    section .text
        mov rax, dword ptr [rsp] ; Discrepancia de tamaño (Reg 64 vs Mem 32)
        mov [rax], 1             ; Tamaño de memoria ambiguo
        movsb                    ; movsb sin cld previo
        mov rbx, [0]             ; Dereferencia de puntero nulo
        mov rdx, [rel my_var + 3] ; 0x0033: UnalignedRipRelativeData (desplazamiento 3 no alineado a 8)
    "#;
    let issues = lint_code(asm);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();

    assert!(error_codes.contains(&ERR_OPERAND_SIZE_MISMATCH), "Debe detectar OperandSizeMismatch");
    assert!(error_codes.contains(&ERR_AMBIGUOUS_MEMORY_SIZE), "Debe detectar AmbiguousMemorySize");
    assert!(error_codes.contains(&ERR_MISSING_DIRECTION_FLAG_CLEAR), "Debe detectar MissingDirectionFlagClear");
    assert!(error_codes.contains(&ERR_NULL_POINTER_DEREFERENCE), "Debe detectar NullPointerDereference");
    assert!(error_codes.contains(&ERR_UNALIGNED_RIP_RELATIVE_DATA), "Debe detectar UnalignedRipRelativeData");
}

#[test]
fn test_bt_instruction_jump_no_false_positive() {
    let asm = r#"
    section .text
        bt rax, 3
        jc my_label
    my_label:
        ret
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();
    assert!(!error_codes.contains(&ERR_JUMP_WITHOUT_COMPARISON), "bt seguido de jc no debe ser marcado como JumpWithoutComparison");
}

// =========================================================================
// TEST GRUPO VI: Microarquitectura Agner Fog
// =========================================================================
#[test]
fn test_grupo_6_microarchitecture() {
    let asm = r#"
    section .text
        mov rbx, rbx         ; Mov redundante
        mov r12, 0           ; Suboptimal zeroing
        enter 32, 0          ; Inefficient stack frame
        imul rax, 8          ; Multiplicación por potencia de 2 lenta
        vmovups ymm0, [rcx]  ; Ensuciar YMM
        call some_func       ; Call sin vzeroupper
        ret
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();

    assert!(error_codes.contains(&ERR_REDUNDANT_MOVE), "Debe detectar RedundantMove");
    assert!(error_codes.contains(&ERR_SUBOPTIMAL_ZEROING), "Debe detectar SuboptimalZeroing");
    assert!(error_codes.contains(&ERR_INEFFICIENT_STACK_FRAME), "Debe detectar InefficientStackFrame");
    assert!(error_codes.contains(&ERR_INEFFICIENT_MULTIPLICATION), "Debe detectar InefficientMultiplication");
    assert!(error_codes.contains(&ERR_MISSING_VZEROUPPER), "Debe detectar MissingVZeroUpper");
}

#[test]
fn test_grupo_6_mov_eax_eax_no_false_positive() {
    let asm = r#"
    section .text
        mov eax, eax         ; Idiom canónico de hardware para limpiar los 32 bits superiores en x64
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();
    assert!(!error_codes.contains(&ERR_REDUNDANT_MOVE), "mov eax, eax no debe ser marcado como redundante en x64");
}

// =========================================================================
// TEST GRUPO VII: Concurrencia y Sincronización SHM
// =========================================================================
#[test]
fn test_grupo_7_concurrency() {
    let asm = r#"
    section .text
    spin_wait_loop:
        lock add rax, rbx    ; Prefijo lock prohibido con operandos puramente de registro
        mov rax, [rcx]       ; Lectura de flag en spin-wait sin lfence
        jmp spin_wait_loop   ; Spinlock sin instrucción pause
    "#;
    let issues = lint_code(asm);
    println!("ISSUES TEST 5: {:?}", issues);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();

    assert!(error_codes.contains(&ERR_DANGEROUS_LOCK_PREFIX), "Debe detectar DangerousLockPrefix");
    assert!(error_codes.contains(&ERR_MISSING_READ_BARRIER), "Debe detectar MissingReadBarrier");
    assert!(error_codes.contains(&ERR_SPINLOCK_WITHOUT_PAUSE), "Debe detectar SpinlockWithoutPause");
}

// =========================================================================
// TEST PEEPHOLE OPTIMIZER & CANONICAL SNIPPETS
// =========================================================================
#[test]
fn test_peephole_and_snippets() {
    let asm = r#"
    section .text
        mov rax, 0
        imul rbx, 16
        cmp rcx, rcx
    "#;
    let mut parser = Parser::new(asm.as_bytes());
    let lines = parser.parse_all();
    let optimizer = PeepholeOptimizer::new();
    let suggestions = optimizer.optimize(&lines);

    assert_eq!(suggestions.len(), 3, "Debe generar 3 sugerencias peephole");
    assert_eq!(suggestions[0].replacement, "xor eax, eax");
    assert_eq!(suggestions[1].replacement, "shl rbx, 4");
    assert_eq!(suggestions[2].replacement, "test rcx, rcx");

    // Validar recuperación de snippet canónico
    let s = get_snippet("win64_frame");
    assert!(s.is_some(), "Debe existir el snippet canónico win64_frame");
    assert!(s.unwrap().code.contains("sub rsp, 28h"));
}

// =========================================================================
// TEST VALIDACIÓN LIMPIA: CERO FALSOS POSITIVOS EN CÓDIGO CANÓNICO
// =========================================================================
#[test]
fn test_clean_canonical_code_zero_errors() {
    let clean_asm = r#"
    section .text
    global my_clean_function
    my_clean_function:
        push rbp
        mov rbp, rsp
        push rbx
        sub rsp, 20h
        cld
        xor eax, eax
        add rsp, 20h
        pop rbx
        pop rbp
        ret
    "#;
    let issues = lint_code(clean_asm);
    let critical_errors: Vec<&LintIssue> = issues.iter().filter(|i| i.severity == 1).collect();
    assert!(critical_errors.is_empty(), "Código limpio canónico no debe disparar errores: {:?}", critical_errors);

    let lin_report = format_report_lin(&[]);
    assert_eq!(lin_report, "LINT:OK|0_ERRORS");
}


#[test]
fn test_grupo_6_obsolete_microcode_and_unproductive_spin() {
    let asm = r#"
    section .text
    poll_loop:
        cmp eax, 1
        jne poll_loop
        pushfq
        popfq
        ret
    "#;
    let issues = lint_code(asm);
    let error_codes: Vec<u16> = issues.iter().map(|i| i.error_code).collect();

    assert!(error_codes.contains(&WARN_UNPRODUCTIVE_SPIN_LOOP), "Debe detectar UnproductiveSpinLoop");
    assert!(error_codes.contains(&WARN_HEAVY_MICROCODE_SERIALIZATION), "Debe detectar HeavyMicrocodeSerialization");
}

#[test]
fn test_clean_canonical_pe_binary() {
    let path = std::path::Path::new(r"D:\PROYECTOS IA\LLM-MOA\LLM-PENTO-MOA\bin\LLM_PENTO_MOA.exe");
    if path.exists() {
        let linter = asmlint::pe::PeDisasmLinter::new();
        let (issues, _asm) = linter.lint_pe_bytes(&std::fs::read(path).unwrap()).unwrap();
        let crit_errors: Vec<_> = issues.iter().filter(|i| i.severity == 1).collect();
        assert_eq!(crit_errors.len(), 0, "LLM_PENTO_MOA.exe debe tener 0 errores críticos de silicio: {:?}", crit_errors);
    }
}

// =========================================================================
// TEST SUG-002 / SUG-003 / SUG-004: Motor Políglota Rust & Inline asm!
// =========================================================================
#[test]
fn test_sug002_rust_inline_asm_no_false_positives() {
    use asmlint::polyglot::rust_engine::RustLinter;

    let clean_rust_asm = r#"
pub unsafe fn scale_kernel(ptr: *const f32, mut n: usize) {
    // SAFETY: ptr es válido durante n iteraciones
    unsafe {
        core::arch::asm!("nop", options(nostack));
        core::arch::asm!(
            ".p2align 5",
            "2:",
            "vmovups ymm0, [{p}]",
            "add {p}, 32",
            "sub {cnt}, 1",
            "mov {tmp}, {cnt}",
            "jnz 2b",
            p = inout(reg) ptr => _,
            cnt = inout(reg) n => _,
            tmp = out(reg) _,
            out("ymm0") _,
            options(nostack),
            clobber_abi("win64"),
        );
    }
}
"#;
    let diags = RustLinter::lint_silicon_only(std::path::Path::new("scale_field_codec.rs"), clean_rust_asm);
    assert!(diags.is_empty(), "asm! inline limpio en Rust no debe disparar 0x0017/0x0020/0x0008 ni falsos positivos: {:?}", diags);

    let att_rust_asm = r#"
pub unsafe fn att_block() {
    // SAFETY: nop AT&T
    unsafe {
        core::arch::asm!("movq %rax, %rbx", options(att_syntax, nostack));
    }
}
"#;
    let att_diags = RustLinter::lint_silicon_only(std::path::Path::new("att.rs"), att_rust_asm);
    assert!(att_diags.is_empty(), "options(att_syntax) no debe evaluarse como sintaxis Intel: {:?}", att_diags);
}

#[test]
fn test_sug002_rust_inline_asm_still_catches_real_defects() {
    use asmlint::polyglot::rust_engine::RustLinter;

    let buggy_rust_asm = r#"
pub unsafe fn bad_call() {
    // SAFETY: prueba de defecto real en asm!
    unsafe {
        core::arch::asm!(
            "sub rsp, 20h",
            "call writefile",
            "add rsp, 20h"
        );
    }
}
"#;
    let diags = RustLinter::lint_silicon_only(std::path::Path::new("bad_asm.rs"), buggy_rust_asm);
    let codes: Vec<&str> = diags.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"0x0001"),
        "Un defecto real (0x0001 StackMisaligned) dentro de asm! debe seguir reportándose tras arreglar comas: {:?}", diags);
}

#[test]
fn test_sug003_rust_hot_loop_thread_scope() {
    use asmlint::polyglot::rust_engine::RustLinter;

    let rust_code = r#"
pub fn inference_loop(batches: &[Vec<f32>]) {
    for batch in batches {
        std::thread::scope(|s| {
            s.spawn(|| { let _ = batch.len(); });
        });
    }
    while cond() {
        std::thread::spawn(|| {});
    }
    // Comentario con std::thread::scope(|_| {}) en loop no debe disparar
    std::thread::scope(|s| {
        for batch in batches {
            s.spawn(move || { let _ = batch.len(); });
        }
    });
}
"#;
    let diags = RustLinter::lint_silicon_only(std::path::Path::new("seesaw_executor.rs"), rust_code);
    let scope_hits: Vec<_> = diags.iter().filter(|d| d.code == "RUST_HOT_LOOP_THREAD_SCOPE").collect();
    assert_eq!(scope_hits.len(), 2, "Debe detectar exactamente los 2 spawns/scopes dentro de bucle y no s.spawn dentro de scope externo: {:?}", scope_hits);
    assert_eq!(scope_hits[0].line, 4);
    assert_eq!(scope_hits[1].line, 9);
}

#[test]
fn test_sug004_rust_atomic_store_max_fetch_add_wrap() {
    use asmlint::polyglot::rust_engine::RustLinter;

    let rust_code = r#"
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Pool {
    next_task: AtomicUsize,
    other_flag: AtomicUsize,
}

impl Pool {
    pub fn worker(&self) -> usize {
        self.next_task.fetch_add(1, Ordering::AcqRel)
    }

    pub fn cancel(&self) {
        self.next_task
            .store(usize::MAX, Ordering::Release);
        self.other_flag.store(usize::MAX, Ordering::Release);
    }
}
"#;
    let diags = RustLinter::lint_silicon_only(std::path::Path::new("silicon_dispatch.rs"), rust_code);
    let wrap_hits: Vec<_> = diags.iter().filter(|d| d.code == "RUST_ATOMIC_STORE_MAX_FETCH_ADD_WRAP").collect();
    assert_eq!(wrap_hits.len(), 1, "Debe detectar exactamente el atómico que mezcla store(usize::MAX) y fetch_add(1), sin falso positivo en other_flag: {:?}", wrap_hits);
    assert_eq!(wrap_hits[0].line, 16);
}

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

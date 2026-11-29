use crate::LintIssue;
use crate::parser::{ParsedLine, Operand};
use crate::tracker::canonical_reg_name;
use super::LintRule;

pub const ERR_STACK_MISALIGNED: u16 = 0x0001;
pub const ERR_MISSING_SHADOW_SPACE: u16 = 0x0002;
pub const ERR_NON_VOLATILE_CLOBBER: u16 = 0x0003;
pub const ERR_MISSING_NON_VOLATILE_RESTORE: u16 = 0x0004;
pub const ERR_UNBALANCED_STACK_ON_RET: u16 = 0x0005;
pub const ERR_REDUNDANT_SHADOW_ALLOCATION: u16 = 0x0006;
pub const ERR_EXCESSIVE_STACK_ALLOCATION: u16 = 0x0007;
pub const ERR_MISSING_FUNCTION_EPILOGUE: u16 = 0x0008;
pub const ERR_CALLEE_ARGUMENT_CLOBBER: u16 = 0x0009;
pub const ERR_INVALID_RET_IMMEDIATE: u16 = 0x000A;
pub const WARN_EXTERNAL_ABI_BOUNDARY: u16 = 0x000B;
pub const WARN_INDIRECT_CALL_ABI_BOUNDARY: u16 = 0x000C;
pub const ERR_REDUNDANT_STACK_UNWIND: u16 = 0x000D;

const NON_VOLATILE_REGS: &[&str] = &[
    "rbx", "rsi", "rdi", "rbp", "r12", "r13", "r14", "r15"
];

const CALLEE_ARG_REGS: &[&str] = &[
    "rcx", "rdx", "r8", "r9"
];

const STANDARD_EXTERNAL_APIS: &[&str] = &[
    "exitprocess", "getstdhandle", "writefile", "readfile", "createfilea", "createfilew",
    "closehandle", "virtualalloc", "virtualfree", "virtualprotect", "loadlibrarya",
    "loadlibraryw", "getprocaddress", "messageboxa", "messageboxw", "printf", "puts",
    "malloc", "free", "memset", "memcpy", "memmove", "abort", "exit", "__chkstk",
    "rtlzeromemory", "rtlmovememory", "getlasterror", "setlasterror", "sleep",
    "openfilemappinga", "openfilemappingw", "mapviewoffile", "unmapviewoffile",
    "wsastartup", "wsacleanup", "socket", "closesocket", "bind", "listen", "accept",
    "recv", "send", "ioctlsocket", "select", "setsockopt",
    "getcurrentprocess", "getcurrentthread", "getcurrentprocessid", "getcurrentthreadid",
    "terminateprocess", "getmodulehandlea", "getmodulehandlew", "getmodulefilenamea",
    "getmodulefilenamew", "isdebuggerpresent", "outputdebugstringa", "outputdebugstringw"
];

const PROJECT_ASM_SYMBOLS: &[&str] = &[
    "open_and_mmap_file", "close_mmap", "get_mmap_file_size", "route_language_pento", "route_pento_tree", "route_pento_token",
    "check_cpu_features", "start_http_server", "http_stream_chunk", "main", "run_inference_step",
    "check_and_switch_model", "print_str", "print_u64", "print_float", "print_token_str", "append_u64_to_rdi",
    "forward_prefill_batch", "forward_token", "shm_memoriax_init", "shm_memoriax_publish", "shm_memoriax_close",
    "shm_memoriax_get_ptr", "shm_memoriax_check_prompt", "shm_memoriax_write_response", "init_multicore_engine",
    "dispatch_mat_vec_multicore", "set_multicore_mode", "asm_bpe_tokenize"
];

pub struct Win64AbiGroupRule;

impl LintRule for Win64AbiGroupRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut issues = Vec::new();
        let mut current_stack_alloc: i64 = 0;
        let mut consecutive_shadow_allocs = 0;
        let mut pushed_regs = std::collections::HashSet::new();
        let mut popped_regs = std::collections::HashSet::new();
        let mut clobbered_arg_regs = std::collections::HashSet::new();
        let mut extern_symbols = std::collections::HashSet::new();
        let mut in_function = false;
        let mut in_text_section = false;
        let mut function_has_ret = false;
        let mut last_inst_line = 0;
        let mut last_inst_offset = 0;
        let mut pending_preserves = std::collections::HashSet::new();
        let mut pending_pure_simd = false;
        let mut current_func_preserves = std::collections::HashSet::new();
        let mut current_func_pure_simd = false;
        let mut symbol_preserves: std::collections::HashMap<String, std::collections::HashSet<String>> = std::collections::HashMap::new();
        let mut symbol_pure_simd: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut rsp_restored_via_rbp = false;
        let mut prologue_done = false;
        let mut prologue_stack_alloc: i64 = 0;
        let mut prologue_saved_regs: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut pending_large_stack_alloc: Option<(u32, u32)> = None;
        let mut func_called_chkstk = false;

        for line in lines {
            match line {
                ParsedLine::Directive { name, args, .. } => {
                    let d = name.to_ascii_lowercase();
                    if d == "extern" {
                        for arg in args {
                            extern_symbols.insert(arg.to_ascii_lowercase());
                        }
                    } else if d == "section" || d == "segment" {
                        let sec_name = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                        in_text_section = sec_name == ".text" || sec_name.contains("text");
                        if !in_text_section {
                            if let Some((s_line, s_off)) = pending_large_stack_alloc.take() {
                                issues.push(LintIssue::new(
                                    file_id,
                                    s_line,
                                    s_off,
                                    ERR_EXCESSIVE_STACK_ALLOCATION,
                                    1,
                                ));
                            }
                            func_called_chkstk = false;
                            // Salimos de .text a .data/.rdata/.bss -> cerrar función previa si no tenía ret
                            in_function = false;
                        }
                    }
                }
                ParsedLine::Comment { text: c_text, .. } => {
                    let c_low = c_text.to_ascii_lowercase();
                    if c_low.contains("@asmlint:pure_simd") || c_low.contains("@asmlint:pure_kernel") {
                        pending_pure_simd = true;
                    }
                    if let Some(pos) = c_low.find("@asmlint:preserves") {
                        let rest = &c_low[pos + "@asmlint:preserves".len()..];
                        for item in rest.split(&[',', ' ', '\t', ';'][..]) {
                            let t = item.trim();
                            if !t.is_empty() {
                                let can = canonical_reg_name(t);
                                if !can.is_empty() {
                                    pending_preserves.insert(can.to_ascii_lowercase());
                                }
                            }
                        }
                    }
                }
                ParsedLine::Label { name, line: l, offset: o } => {
                    let is_local_label = name.starts_with('.');
                    if !is_local_label && in_text_section {
                        // Si ya estábamos en función en .text y no terminó en ret o jmp
                        if in_function && !function_has_ret && !current_func_pure_simd {
                            issues.push(LintIssue::new(
                                file_id,
                                last_inst_line,
                                last_inst_offset,
                                ERR_MISSING_FUNCTION_EPILOGUE,
                                1,
                            ));
                        }
                        if let Some((s_line, s_off)) = pending_large_stack_alloc.take() {
                            issues.push(LintIssue::new(
                                file_id,
                                s_line,
                                s_off,
                                ERR_EXCESSIVE_STACK_ALLOCATION,
                                1,
                            ));
                        }
                        func_called_chkstk = false;
                        in_function = true;
                        function_has_ret = false;
                        current_stack_alloc = 0;
                        prologue_done = false;
                        prologue_stack_alloc = 0;
                        prologue_saved_regs.clear();
                        consecutive_shadow_allocs = 0;
                        pushed_regs.clear();
                        popped_regs.clear();
                        clobbered_arg_regs.clear();
                        rsp_restored_via_rbp = false;
                        current_func_preserves = std::mem::take(&mut pending_preserves);
                        current_func_pure_simd = std::mem::take(&mut pending_pure_simd);
                        let name_low = name.to_ascii_lowercase();
                        if !current_func_preserves.is_empty() {
                            symbol_preserves.insert(name_low.clone(), current_func_preserves.clone());
                        }
                        if current_func_pure_simd {
                            symbol_pure_simd.insert(name_low);
                        }
                    }
                    last_inst_line = *l;
                    last_inst_offset = *o;
                }
                ParsedLine::Instruction(inst) => {
                    let mn = inst.mnemonic.to_ascii_lowercase();
                    let is_pad = mn == "nop" || mn == "int3" || mn == "int";

                    if !is_pad {
                        last_inst_line = inst.line;
                        last_inst_offset = inst.offset;
                    }

                    if function_has_ret && !is_pad && mn != "ret" && mn != "jmp" && mn != "ud2" {
                        // Código real tras un ret previo dentro de la misma función:
                        // Restaurar marco de pila del prólogo para la nueva rama
                        current_stack_alloc = prologue_stack_alloc;
                        pushed_regs = prologue_saved_regs.clone();
                        popped_regs.clear();
                        consecutive_shadow_allocs = 0;
                        clobbered_arg_regs.clear();
                        function_has_ret = false;
                    }

                    if !prologue_done && !is_pad {
                        let is_prologue_inst = match mn.as_str() {
                            "push" => true,
                            "sub" => inst.operands.first().is_some_and(|op| match op {
                                Operand::Reg(r) => r.eq_ignore_ascii_case("rsp"),
                                _ => false,
                            }),
                            "mov" if inst.operands.len() >= 2 => {
                                let is_rbp_rsp = matches!((&inst.operands[0], &inst.operands[1]), (Operand::Reg(d), Operand::Reg(s)) if d.eq_ignore_ascii_case("rbp") && s.eq_ignore_ascii_case("rsp"));
                                let is_nv_save = matches!((&inst.operands[0], &inst.operands[1]), (Operand::Mem(_), Operand::Reg(s)) if NON_VOLATILE_REGS.contains(&canonical_reg_name(s)));
                                is_rbp_rsp || is_nv_save
                            }
                            _ => false,
                        };
                        if !is_prologue_inst {
                            prologue_done = true;
                            prologue_stack_alloc = current_stack_alloc;
                        }
                    }

                    match mn.as_str() {
                        "sub" => {
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        current_stack_alloc += *val;

                                        // 0x0006 - RedundantShadowAllocation
                                        if *val == 0x20 || *val == 0x28 {
                                            consecutive_shadow_allocs += 1;
                                            if consecutive_shadow_allocs > 1 {
                                                issues.push(LintIssue::new(
                                                    file_id,
                                                    inst.line,
                                                    inst.offset,
                                                    ERR_REDUNDANT_SHADOW_ALLOCATION,
                                                    2,
                                                ));
                                            }
                                        } else {
                                            consecutive_shadow_allocs = 0;
                                        }

                                        // 0x0007 - ExcessiveStackAllocation (>= 4096 sin __chkstk en Windows x64)
                                        if current_stack_alloc >= 4096
                                            && !func_called_chkstk
                                            && pending_large_stack_alloc.is_none()
                                        {
                                            pending_large_stack_alloc = Some((inst.line, inst.offset));
                                        }
                                    }
                        }
                        "add" => {
                            let mut is_rsp = false;
                            if inst.operands.len() >= 2
                                && let (Operand::Reg(r), Operand::Imm(val)) = (&inst.operands[0], &inst.operands[1])
                                    && r.eq_ignore_ascii_case("rsp") {
                                        current_stack_alloc -= *val;
                                        consecutive_shadow_allocs = 0;
                                        is_rsp = true;

                                        // 0x000D: RedundantStackUnwind (add rsp tras mov rsp, rbp o leave)
                                        if rsp_restored_via_rbp {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_REDUNDANT_STACK_UNWIND,
                                                1, // Error
                                            ));
                                        }
                                    }
                            if !is_rsp {
                                // Si add opera sobre rcx/rdx/r8/r9, cuenta como RMW
                                if let Some(Operand::Reg(dst)) = inst.operands.first() {
                                    let can_dst = canonical_reg_name(dst);
                                    if clobbered_arg_regs.contains(can_dst) {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            inst.line,
                                            inst.offset,
                                            ERR_CALLEE_ARGUMENT_CLOBBER,
                                            1,
                                        ));
                                        clobbered_arg_regs.remove(can_dst);
                                    }
                                }
                            }
                        }
                        "push" => {
                            current_stack_alloc += 8;
                            consecutive_shadow_allocs = 0;
                            if let Some(Operand::Reg(r)) = inst.operands.first() {
                                let can_r = canonical_reg_name(r);
                                if NON_VOLATILE_REGS.contains(&can_r) {
                                    pushed_regs.insert(can_r.to_string());
                                    if !prologue_done {
                                        prologue_saved_regs.insert(can_r.to_string());
                                    }
                                }
                            }
                        }
                        "pop" => {
                            current_stack_alloc -= 8;
                            consecutive_shadow_allocs = 0;
                            if let Some(Operand::Reg(r)) = inst.operands.first() {
                                let can_r = canonical_reg_name(r);
                                if NON_VOLATILE_REGS.contains(&can_r) {
                                    popped_regs.insert(can_r.to_string());
                                }
                            }
                        }
                        "call" => {
                            consecutive_shadow_allocs = 0;

                            let mut target_preserves_opt: Option<std::collections::HashSet<String>> = None;
                            let mut is_pure_simd_target = false;
                            let mut is_standard_external_api = false;
                            let mut is_indirect_call = false;
                            let mut is_terminating_api = false;

                            if let Some(first_op) = inst.operands.first() {
                                match first_op {
                                    Operand::Reg(_) | Operand::Mem(_) => {
                                        is_indirect_call = true;
                                        issues.push(LintIssue::new(
                                            file_id,
                                            inst.line,
                                            inst.offset,
                                            WARN_INDIRECT_CALL_ABI_BOUNDARY,
                                            3, // Nota/Diagnóstico
                                        ));
                                    }
                                    Operand::LabelRef(target) => {
                                        let mut t_low = target.to_ascii_lowercase();
                                        if t_low.starts_with("__imp_") {
                                            t_low = t_low["__imp_".len()..].to_string();
                                        } else if t_low.starts_with("ext_api_") {
                                            t_low = t_low["ext_api_".len()..].to_string();
                                        } else if t_low.starts_with('_') && !t_low.starts_with("__") {
                                            t_low = t_low[1..].to_string();
                                        }

                                        if t_low.contains("chkstk") {
                                            func_called_chkstk = true;
                                            pending_large_stack_alloc = None;
                                        }
                                        if t_low.contains("exitprocess") || t_low.contains("terminateprocess") {
                                            function_has_ret = true;
                                            pushed_regs.clear();
                                            is_terminating_api = true;
                                        }
                                        if let Some(p) = symbol_preserves.get(&t_low) {
                                            target_preserves_opt = Some(p.clone());
                                        }
                                        if symbol_pure_simd.contains(&t_low) {
                                            is_pure_simd_target = true;
                                        }
                                        if STANDARD_EXTERNAL_APIS.contains(&t_low.as_str()) || extern_symbols.contains(&t_low) {
                                            is_standard_external_api = true;
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                WARN_EXTERNAL_ABI_BOUNDARY,
                                                3, // Diagnóstico contextual para la IA
                                            ));
                                        }
                                    }
                                    _ => {}
                                }
                            }

                            // 0x0002 - MissingShadowSpace y 0x0001 - StackMisaligned
                            // Diferenciación contextual de silicio:
                            // - Si es llamada externa a Windows / C ABI: severidad 1 (ERROR crítico por crash del SO).
                            // - Si es llamada interna baremetal del proyecto: severidad 2 (ADVERTENCIA para decisión de la IA).
                            let is_external_abi = is_standard_external_api || is_indirect_call;
                            let abi_severity = if is_external_abi { 1 } else { 2 };

                            if !is_terminating_api {
                                if current_stack_alloc < 32 {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_MISSING_SHADOW_SPACE,
                                        abi_severity,
                                    ));
                                }

                                if (current_stack_alloc + 8) % 16 != 0 {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_STACK_MISALIGNED,
                                        abi_severity,
                                    ));
                                }
                            } else {
                                current_stack_alloc = 0;
                            }

                            // Argument registers pasan a ser inválidos (clobbered) tras call a funciones externas o convencionales
                            // donde RDX/R8/R9 son volátiles y se destruyen.
                            let is_baremetal = !is_indirect_call && (is_pure_simd_target || current_func_pure_simd || target_preserves_opt.is_some() || if let Some(Operand::LabelRef(target)) = inst.operands.first() {
                                let t_low = target.to_ascii_lowercase();
                                t_low.starts_with("asm_") || PROJECT_ASM_SYMBOLS.contains(&t_low.as_str()) || t_low.starts_with('.')
                            } else {
                                false
                            });

                            if !is_baremetal || is_standard_external_api || is_indirect_call {
                                for reg in CALLEE_ARG_REGS {
                                    if let Some(target_p) = &target_preserves_opt
                                        && target_p.contains(*reg) {
                                            continue; // Preservado según contrato anotado
                                        }
                                    clobbered_arg_regs.insert(reg.to_string());
                                }
                            }
                        }
                        "leave" => {
                            rsp_restored_via_rbp = true;
                            current_stack_alloc = 0;
                        }
                        "ret" => {
                            function_has_ret = true;

                            // 0x000A - InvalidRetImmediate (ret N en 64-bit)
                            if !inst.operands.is_empty() {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_INVALID_RET_IMMEDIATE,
                                    1,
                                ));
                            }

                            // 0x0005 - UnbalancedStackOnRet
                            if current_stack_alloc != 0 {
                                issues.push(LintIssue::new(
                                    file_id,
                                    inst.line,
                                    inst.offset,
                                    ERR_UNBALANCED_STACK_ON_RET,
                                    1,
                                ));
                            }

                            // 0x0004 - MissingNonVolatileRestore
                            for reg in &pushed_regs {
                                if !popped_regs.contains(reg) {
                                    issues.push(LintIssue::new(
                                        file_id,
                                        inst.line,
                                        inst.offset,
                                        ERR_MISSING_NON_VOLATILE_RESTORE,
                                        1,
                                    ));
                                    break;
                                }
                            }
                        }
                        "jmp" => {
                            let is_local_jump = inst.operands.first().is_some_and(|op| match op {
                                Operand::LabelRef(l) => l.starts_with('.'),
                                _ => false,
                            });
                            if !is_local_jump {
                                function_has_ret = true;
                            }
                        }
                        "ud2" | "int3" | "int" => {
                            function_has_ret = true;
                        }
                        _ => {
                            if mn == "mov" && inst.operands.len() >= 2
                                && let (Operand::Reg(dst), Operand::Reg(src)) = (&inst.operands[0], &inst.operands[1])
                                    && dst.eq_ignore_ascii_case("rsp") && src.eq_ignore_ascii_case("rbp") {
                                        rsp_restored_via_rbp = true;
                                        current_stack_alloc = 0;
                                    }
                            if mn == "lea" && inst.operands.len() >= 2
                                && let (Operand::Reg(dst), Operand::Mem(_)) = (&inst.operands[0], &inst.operands[1])
                                    && dst.eq_ignore_ascii_case("rsp") {
                                        rsp_restored_via_rbp = true;
                                        current_stack_alloc = 0;
                                    }

                            // Monitoreo de 0x0003: NonVolatileClobber (usando canonical_reg_name para atrapar ebx, bl, edi, r12d, etc.)
                            if let Some(Operand::Reg(r)) = inst.operands.first() {
                                let can_r = canonical_reg_name(r);
                                if !current_func_pure_simd && NON_VOLATILE_REGS.contains(&can_r) && !pushed_regs.contains(can_r) && !current_func_preserves.contains(can_r)
                                    && matches!(mn.as_str(), "mov" | "xor" | "lea" | "add" | "sub" | "inc" | "dec" | "and" | "or" | "not" | "neg" | "shl" | "shr") {
                                        // Exceptuar mov rbp, rsp si se está configurando el marco
                                        let is_frame_setup = can_r == "rbp" && inst.operands.get(1).is_some_and(|op| match op {
                                            Operand::Reg(src) => canonical_reg_name(src) == "rsp",
                                            _ => false,
                                        });
                                        if !is_frame_setup {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_NON_VOLATILE_CLOBBER,
                                                1,
                                            ));
                                        }
                                    }
                            } else if mn == "mov" && inst.operands.len() >= 2 {
                                // Registro no-volátil guardado en ranura de pila: mov [rsp + off], rbx
                                if let (Operand::Mem(_), Operand::Reg(src)) = (&inst.operands[0], &inst.operands[1]) {
                                    let can_src = canonical_reg_name(src);
                                    if NON_VOLATILE_REGS.contains(&can_src) {
                                        pushed_regs.insert(can_src.to_string());
                                        if !prologue_done {
                                            prologue_saved_regs.insert(can_src.to_string());
                                        }
                                    }
                                }
                            }

                            // Monitoreo de 0x0009: CalleeArgumentClobber
                            // En instrucciones RMW (add, inc, dec, and, or, etc.) el operando destino [0] cuenta como lectura previa.
                            // NOTA DE SILICIO: 'xor reg, reg' NO es RMW de lectura; es el idiom de hardware de puesta a cero!
                            let is_zeroing_xor = mn == "xor" && inst.operands.len() == 2 && match (&inst.operands[0], &inst.operands[1]) {
                                (Operand::Reg(r1), Operand::Reg(r2)) => canonical_reg_name(r1) == canonical_reg_name(r2),
                                _ => false,
                            };
                            let is_rmw = !is_zeroing_xor && matches!(mn.as_str(), "add" | "sub" | "inc" | "dec" | "xor" | "and" | "or" | "shl" | "shr" | "sar");
                            if !current_func_pure_simd && is_rmw
                                && let Some(Operand::Reg(dst)) = inst.operands.first() {
                                    let can_dst = canonical_reg_name(dst);
                                    if clobbered_arg_regs.contains(can_dst) {
                                        issues.push(LintIssue::new(
                                            file_id,
                                            inst.line,
                                            inst.offset,
                                            ERR_CALLEE_ARGUMENT_CLOBBER,
                                            1, // Error
                                        ));
                                        clobbered_arg_regs.remove(can_dst);
                                    }
                                }

                            // Verificar si alguno de los operandos fuente lee el registro clobbered (excepto en zeroing xor)
                            if !current_func_pure_simd && !is_zeroing_xor && inst.operands.len() >= 2 {
                                for src_op in &inst.operands[1..] {
                                    if let Operand::Reg(r) = src_op {
                                        let can_r = canonical_reg_name(r);
                                        if clobbered_arg_regs.contains(can_r) {
                                            issues.push(LintIssue::new(
                                                file_id,
                                                inst.line,
                                                inst.offset,
                                                ERR_CALLEE_ARGUMENT_CLOBBER,
                                                1, // Error
                                            ));
                                            clobbered_arg_regs.remove(can_r);
                                        }
                                    } else if let Operand::Mem(m) = src_op {
                                        // Extraer tokens o palabras delimitadas de la memoria para evitar falsos positivos con identificadores
                                        // Ej: [rel buffer_rcx_data] no debe matchear "rcx", pero [rcx + 8] o [ecx] o [cl] sí debe matchear.
                                        let m_lower = m.to_ascii_lowercase();
                                        for &arg in CALLEE_ARG_REGS {
                                            if clobbered_arg_regs.contains(arg) {
                                                let is_match = m_lower.split(&['+', '-', '*', '/', ' ', '[', ']', ':'][..])
                                                    .any(|token| {
                                                        let t = token.trim();
                                                        canonical_reg_name(t) == arg
                                                    });
                                                if is_match {
                                                    issues.push(LintIssue::new(
                                                        file_id,
                                                        inst.line,
                                                        inst.offset,
                                                        ERR_CALLEE_ARGUMENT_CLOBBER,
                                                        1,
                                                    ));
                                                    clobbered_arg_regs.remove(arg);
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Si se reasigna el registro de argumento puramente (ej: mov rcx, val / lea rdx, [mem] / xor r9, r9), ya no está clobbered
                            if (!is_rmw || is_zeroing_xor)
                                && let Some(Operand::Reg(dst)) = inst.operands.first() {
                                    let can_dst = canonical_reg_name(dst);
                                    if CALLEE_ARG_REGS.contains(&can_dst) {
                                        clobbered_arg_regs.remove(can_dst);
                                    }
                                }
                        }
                    }
                }
            }
        }

        // Si terminó el archivo y la última función no tiene ret
        if let Some((s_line, s_off)) = pending_large_stack_alloc.take() {
            issues.push(LintIssue::new(
                file_id,
                s_line,
                s_off,
                ERR_EXCESSIVE_STACK_ALLOCATION,
                1,
            ));
        }
        if in_function && !function_has_ret && !current_func_pure_simd {
            issues.push(LintIssue::new(
                file_id,
                last_inst_line,
                last_inst_offset,
                ERR_MISSING_FUNCTION_EPILOGUE,
                1,
            ));
        }

        issues
    }
}

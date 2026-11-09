use crate::LintIssue;
use crate::parser::ParsedLine;
use super::LintRule;
use std::collections::{HashMap, HashSet};

pub const ERR_UNCLOSED_MACRO: u16 = 0x0010;
pub const ERR_UNCLOSED_CONDITIONAL: u16 = 0x0011;
pub const ERR_UNCLOSED_REPETITION: u16 = 0x0012;
pub const ERR_UNDEFINED_LABEL_TARGET: u16 = 0x0013;
pub const ERR_DUPLICATE_LABEL_DEFINITION: u16 = 0x0014;
pub const ERR_UNREFERENCED_LABEL: u16 = 0x0015;
pub const ERR_MISSING_GLOBAL_DECLARATION: u16 = 0x0016;
pub const ERR_MISSING_SECTION_DIRECTIVE: u16 = 0x0017;

const STANDARD_EXTERNAL_SYMBOLS: &[&str] = &[
    "exitprocess", "getstdhandle", "writefile", "readfile", "createfilea", "createfilew",
    "closehandle", "virtualalloc", "virtualfree", "virtualprotect", "loadlibrarya",
    "loadlibraryw", "getprocaddress", "messageboxa", "messageboxw", "printf", "puts",
    "malloc", "free", "memset", "memcpy", "memmove", "abort", "exit", "__chkstk",
    "rtlzeromemory", "rtlmovememory", "getlasterror", "setlasterror", "sleep",
    "openfilemappinga", "openfilemappingw", "mapviewoffile", "unmapviewoffile"
];

pub struct PreprocessorGroupRule;

impl LintRule for PreprocessorGroupRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut issues = Vec::new();

        let mut in_macro = false;
        let mut macro_start_line = 0;
        let mut macro_start_offset = 0;

        let mut conditional_depth = 0;
        let mut cond_start_line = 0;
        let mut cond_start_offset = 0;

        let mut rep_depth = 0;
        let mut rep_start_line = 0;
        let mut rep_start_offset = 0;

        let mut defined_labels: HashMap<String, (u32, u32)> = HashMap::new();
        let mut label_references: Vec<(String, u32, u32)> = Vec::new();
        let mut global_declarations: HashSet<String> = HashSet::new();
        let mut extern_declarations: HashSet<String> = HashSet::new();
        let mut has_section_directive = false;
        let mut first_code_line: Option<(u32, u32)> = None;

        let mut current_global_scope = String::new();

        for line in lines {
            match line {
                ParsedLine::Directive { name, args, line: l, offset: o } => {
                    let dir = name.to_ascii_lowercase();
                    if dir == "section" || dir == "segment" {
                        has_section_directive = true;
                    } else if dir == "global" || dir == "public" {
                        for arg in args {
                            global_declarations.insert(arg.to_ascii_lowercase());
                        }
                    } else if dir == "extern" || dir == "extrn" {
                        for arg in args {
                            extern_declarations.insert(arg.to_ascii_lowercase());
                        }
                    }

                    // Directivas NASM / MASM
                    if dir == "%macro" || dir == "macro" {
                        in_macro = true;
                        macro_start_line = *l;
                        macro_start_offset = *o;
                    } else if dir == "%endmacro" || dir == "endm" {
                        in_macro = false;
                    } else if dir == "%if" || dir == "%ifdef" || dir == "%ifndef" || dir == "if" || dir == "ifdef" || dir == "ifndef" {
                        if conditional_depth == 0 {
                            cond_start_line = *l;
                            cond_start_offset = *o;
                        }
                        conditional_depth += 1;
                    } else if dir == "%endif" || dir == "endif" {
                        if conditional_depth > 0 {
                            conditional_depth -= 1;
                        }
                    } else if dir == "%rep" {
                        if rep_depth == 0 {
                            rep_start_line = *l;
                            rep_start_offset = *o;
                        }
                        rep_depth += 1;
                    } else if dir == "%endrep"
                        && rep_depth > 0 {
                            rep_depth -= 1;
                        }
                }
                ParsedLine::Label { name, line: l, offset: o } => {
                    let label_name = name.to_ascii_lowercase();
                    
                    // Manejo de ámbito local (ej: .loop pertenece a current_global_scope)
                    let scoped_name = if label_name.starts_with('.') {
                        format!("{}{}", current_global_scope, label_name)
                    } else {
                        current_global_scope = label_name.clone();
                        label_name.clone()
                    };

                    if let Some(_prev) = defined_labels.get(&scoped_name) {
                        // 0x0014: DuplicateLabelDefinition
                        issues.push(LintIssue::new(
                            file_id,
                            *l,
                            *o,
                            ERR_DUPLICATE_LABEL_DEFINITION,
                            1,
                        ));
                    } else {
                        defined_labels.insert(scoped_name, (*l, *o));
                    }
                }
                ParsedLine::Instruction(inst) => {
                    if !has_section_directive && first_code_line.is_none() {
                        first_code_line = Some((inst.line, inst.offset));
                    }
                    let mn = inst.mnemonic.to_ascii_lowercase();
                    // Chequear saltos / calls que refieren a labels
                    if mn.starts_with('j') || mn == "call" {
                        for op in &inst.operands {
                            if let crate::parser::Operand::LabelRef(target) = op {
                                let t_lower = target.to_ascii_lowercase();
                                let target_scoped = if t_lower.starts_with('.') {
                                    format!("{}{}", current_global_scope, t_lower)
                                } else {
                                    t_lower
                                };
                                label_references.push((target_scoped, inst.line, inst.offset));
                            }
                        }
                    }
                }
                ParsedLine::Comment { .. } => {}
            }
        }

        // 0x0010: UnclosedMacro
        if in_macro {
            issues.push(LintIssue::new(
                file_id,
                macro_start_line,
                macro_start_offset,
                ERR_UNCLOSED_MACRO,
                1,
            ));
        }

        // 0x0011: UnclosedConditional
        if conditional_depth > 0 {
            issues.push(LintIssue::new(
                file_id,
                cond_start_line,
                cond_start_offset,
                ERR_UNCLOSED_CONDITIONAL,
                1,
            ));
        }

        // 0x0012: UnclosedRepetition
        if rep_depth > 0 {
            issues.push(LintIssue::new(
                file_id,
                rep_start_line,
                rep_start_offset,
                ERR_UNCLOSED_REPETITION,
                1,
            ));
        }

        // 0x0017: MissingSectionDirective
        if !has_section_directive
            && let Some((l, o)) = first_code_line {
                issues.push(LintIssue::new(
                    file_id,
                    l,
                    o,
                    ERR_MISSING_SECTION_DIRECTIVE,
                    2,
                ));
            }

        // 0x0013: UndefinedLabelTarget
        let mut referenced_labels_set = HashSet::new();
        for (target, line, offset) in &label_references {
            referenced_labels_set.insert(target.as_str());
            let is_defined = defined_labels.contains_key(target);
            let is_extern = extern_declarations.contains(target);
            let is_standard_sys = STANDARD_EXTERNAL_SYMBOLS.contains(&target.as_str());
            let is_special = target.starts_with("__") || target.starts_with("ext_api_") || target == "$";

            if !is_defined && !is_extern && !is_standard_sys && !is_special {
                issues.push(LintIssue::new(
                    file_id,
                    *line,
                    *offset,
                    ERR_UNDEFINED_LABEL_TARGET,
                    1,
                ));
            }
        }

        // 0x0015: UnreferencedLabel (etiquetas privadas no referenciadas)
        for (lbl, (l, o)) in &defined_labels {
            if (lbl.contains('.') || lbl.starts_with('.')) && !referenced_labels_set.contains(lbl.as_str()) {
                issues.push(LintIssue::new(
                    file_id,
                    *l,
                    *o,
                    ERR_UNREFERENCED_LABEL,
                    3, // Nota
                ));
            }
        }

        // 0x0016: MissingGlobalDeclaration (si hay main / entry point sin exportar)
        for (lbl, (l, o)) in &defined_labels {
            if (lbl == "main" || lbl == "_start" || lbl == "winmain") && !global_declarations.contains(lbl) {
                issues.push(LintIssue::new(
                    file_id,
                    *l,
                    *o,
                    ERR_MISSING_GLOBAL_DECLARATION,
                    2,
                ));
            }
        }

        issues
    }
}

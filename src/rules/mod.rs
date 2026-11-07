pub mod win64_abi;
pub mod operands;
pub mod preprocessor;
pub mod control_flow;
pub mod microarch;
pub mod concurrency;

use crate::LintIssue;
use crate::parser::ParsedLine;
use crate::tracker::StackFrameTrackerRule;

pub trait LintRule {
    fn check(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue>;
}

pub struct RuleEngine {
    rules: Vec<Box<dyn LintRule>>,
}

impl RuleEngine {
    pub fn new_all_rules() -> Self {
        Self {
            rules: vec![
                // Grupo I: Win64 ABI & Stack
                Box::new(win64_abi::Win64AbiGroupRule),
                // Grupo II: Rastreador de Variables Locales y Marco de Pila
                Box::new(StackFrameTrackerRule),
                // Grupo III: Preprocesador y Símbolos
                Box::new(preprocessor::PreprocessorGroupRule),
                // Grupo IV: Control de Flujo y Saltos
                Box::new(control_flow::ControlFlowGroupRule),
                // Grupo V: Operandos y Memoria
                Box::new(operands::OperandsAndPointersGroupRule),
                // Grupo VI: Microarquitectura Agner Fog / Intel
                Box::new(microarch::MicroarchitectureGroupRule),
                // Grupo VII: Concurrencia y Sincronización SHM
                Box::new(concurrency::ConcurrencyGroupRule),
            ],
        }
    }

    pub fn new_win64_default() -> Self {
        Self::new_all_rules()
    }

    pub fn analyze(&self, file_id: u32, lines: &[ParsedLine]) -> Vec<LintIssue> {
        let mut all_issues = Vec::new();
        for rule in &self.rules {
            all_issues.extend(rule.check(file_id, lines));
        }
        all_issues
    }
}

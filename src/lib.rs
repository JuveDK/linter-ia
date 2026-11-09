pub mod shm;
pub mod lexer;
pub mod parser;
pub mod tracker;
pub mod rules;
pub mod simplifier;
pub mod snippets;
pub mod output;
pub mod adversarial;
pub mod pe;
pub mod polyglot;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LintIssue {
    pub file_id: u32,
    pub line_number: u32,
    pub byte_offset: u32,
    pub error_code: u16,
    pub severity: u16, // 1 = Error, 2 = Warn, 3 = Note
}

impl LintIssue {
    pub const fn new(file_id: u32, line_number: u32, byte_offset: u32, error_code: u16, severity: u16) -> Self {
        Self {
            file_id,
            line_number,
            byte_offset,
            error_code,
            severity,
        }
    }
}

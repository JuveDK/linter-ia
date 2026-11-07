use crate::LintIssue;

pub const MAX_ISSUES_IN_SHM_SECTOR: usize = 256;

#[repr(C)]
pub struct DiagnosticsPacket {
    pub magic: u32,       // 'LINT' = 0x544E494C
    pub count: u32,
    pub total_detected: u32,
    pub reserved: u32,
    pub issues: [LintIssue; MAX_ISSUES_IN_SHM_SECTOR],
}

pub const DIAGNOSTICS_MAGIC: u32 = 0x544E494C;

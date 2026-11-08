use crate::LintIssue;
use std::fmt::Write;

pub fn format_issue_lin(issue: &LintIssue) -> String {
    let mut s = String::with_capacity(64);
    write_issue_lin(&mut s, issue);
    s
}

pub fn write_issue_lin(out: &mut String, issue: &LintIssue) {
    let sev_tag = match issue.severity {
        1 => "ERR",
        2 => "WARN",
        3 => "NOTE",
        _ => "INFO",
    };

    let rule_desc = match issue.error_code {
        0x0001 => "StackMisaligned",
        0x0002 => "MissingShadowSpace",
        0x0003 => "NonVolatileClobber",
        0x0004 => "MissingNonVolatileRestore",
        0x0005 => "UnbalancedStackOnRet",
        0x0006 => "RedundantShadowAllocation",
        0x0007 => "ExcessiveStackAllocation",
        0x0008 => "MissingFunctionEpilogue",
        0x0009 => "CalleeArgumentClobber",
        0x000A => "InvalidRetImmediate",
        0x000B => "ExternalAbiBoundary",
        0x000C => "IndirectCallAbiBoundary",
        0x000D => "RedundantStackUnwind",

        0x001A => "UninitializedStackRead",
        0x001B => "StackFrameOutOfBounds",
        0x001C => "DanglingStackPointerReturn",
        0x001D => "VolatileVariableClobberedByCall",
        0x001E => "StackPointerDriftMisalignment",
        0x001F => "CorruptedDynamicStackEpilogue",

        0x0010 => "UnclosedMacro",
        0x0011 => "UnclosedConditional",
        0x0012 => "UnclosedRepetition",
        0x0013 => "UndefinedLabelTarget",
        0x0014 => "DuplicateLabelDefinition",
        0x0015 => "UnreferencedLabel",
        0x0016 => "MissingGlobalDeclaration",
        0x0017 => "MissingSectionDirective",

        0x0020 => "JumpWithoutComparison",
        0x0021 => "SignedUnsignedMismatch",
        0x0022 => "DeadCodeAfterUnconditionalJump",
        0x0023 => "LoopInstructionDeprecation",
        0x0024 => "InfiniteLoopDetected",
        0x0025 => "JumpToNextInstruction",
        0x0026 => "InvertedBranchCondition",
        0x0027 => "RedundantComparison",
        0x0028 => "CmpSameRegister",
        0x0029 => "RawSyscallInvocation",

        0x0030 => "OperandSizeMismatch",
        0x0031 => "AmbiguousMemorySize",
        0x0032 => "MissingDirectionFlagClear",
        0x0033 => "UnalignedRipRelativeData",
        0x0034 => "RawBytesInsideCodeSection",
        0x0035 => "SelfModifyingCodeRisk",
        0x0036 => "NullPointerDereference",
        0x0037 => "MisalignedMemoryAccess",
        0x0038 => "InvalidSegmentOverride",
        0x0039 => "RipRelativeIndexForbidden",
        0x003A => "ExcessiveDisplacement",
        0x003B => "StridedScatterOverhead",
        0x003C => "ZeroedPointerDereference",

        0x0040 => "RedundantMove",
        0x0041 => "SuboptimalZeroing",
        0x0042 => "PartialRegisterStall",
        0x0043 => "ConsecutiveOverwrittenRegister",
        0x0044 => "InefficientStackFrame",
        0x0045 => "MultiByteNopOptimization",
        0x0046 => "InefficientMultiplication",
        0x0047 => "MissingVZeroUpper",
        0x0048 => "XmmFalseDependency",
        0x0049 => "BrokenMacroFusion",
        0x004A => "UnalignedLoopHeader",
        0x004B => "CachePollutionOnBulkWrite",
        0x004C => "RedundantReloadAfterFallthrough",
        0x004D => "MacroFusionHazard",
        0x004E => "DeadStackAllocation",
        0x004F => "UnproductiveSpinLoop",

        0x0050 => "MissingMemoryFence",
        0x0051 => "MissingReadBarrier",
        0x0052 => "DangerousLockPrefix",
        0x0053 => "AtomicRmwWithoutLock",
        0x0054 => "SpinlockWithoutPause",
        0x0055 => "LockPrefixOnStackMemory",
        0x0056 => "HeavyMicrocodeSerialization",

        _ => "UnknownRule",
    };

    let _ = write!(out, "L{}:0x{:04X}|{}|0x{:04X}|{}", issue.line_number, issue.byte_offset, sev_tag, issue.error_code, rule_desc);
}

pub fn format_report_lin(issues: &[LintIssue]) -> String {
    if issues.is_empty() {
        return "LINT:OK|0_ERRORS".to_string();
    }
    let mut out = String::with_capacity(issues.len() * 64 + 32);
    let _ = writeln!(out, "LINT:FAIL|COUNT:{}[", issues.len());
    for issue in issues {
        out.push_str("  ");
        write_issue_lin(&mut out, issue);
        out.push('\n');
    }
    out.push(']');
    out
}

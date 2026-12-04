//! Declarative x86_64 exception register-save frame contract.
//!
//! This module defines the memory layout expected from a future common
//! exception entry stub. It does not contain executable assembly or a Rust
//! exception dispatcher.

/// Number of 64-bit general-purpose registers saved by the common stub.
/// RSP is excluded because the active stack pointer is represented by the
/// frame location and, on a stack switch, by the CPU-pushed old-RSP tail.
pub const EXCEPTION_SAVED_GPR_COUNT: usize = 15;

/// Size of the complete general-purpose register save area in bytes.
pub const EXCEPTION_REGISTER_FRAME_SIZE: usize = EXCEPTION_SAVED_GPR_COUNT * 8;

/// Offset from the saved-register frame base to the normalized exception
/// frame (vector/error-code/RIP/CS/RFLAGS and optional stack-switch tail).
pub const EXCEPTION_FRAME_FROM_REGISTER_FRAME_OFFSET: usize = EXCEPTION_REGISTER_FRAME_SIZE;

/// Required alignment of RSP immediately before a System V AMD64 call.
pub const EXCEPTION_CALL_STACK_ALIGNMENT: u64 = 16;

/// RSP modulo 16 at entry to a System V AMD64 callee after CALL pushes RIP.
pub const EXCEPTION_SYSV_CALLEE_ENTRY_STACK_MOD: u64 = 8;

/// Bytes to subtract from the current stack pointer to align it for a Rust
/// `extern "C"` call under the System V AMD64 ABI.
///
/// The caller must retain the original exception-frame pointer separately;
/// this padding is temporary and must be undone before restoring the frame.
/// The returned value is in 0..16 and does not include the CALL return slot.
pub const fn exception_call_stack_padding(stack_pointer: u64) -> u8 {
    (stack_pointer % EXCEPTION_CALL_STACK_ALIGNMENT) as u8
}

/// General-purpose register values in the exact memory order expected after
/// a future stub pushes registers in this order:
/// RAX, RBX, RCX, RDX, RSI, RDI, RBP, R8, R9, R10, R11, R12, R13, R14, R15.
///
/// Since the x86 stack grows downward, the resulting frame starts with R15
/// and ends with RAX. RSP is intentionally not duplicated here.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExceptionStubRegisterFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
}

/// Byte offset of the normalized exception frame within the complete stub frame.
pub const EXCEPTION_STUB_FRAME_EXCEPTION_OFFSET: usize = EXCEPTION_FRAME_FROM_REGISTER_FRAME_OFFSET;

/// Complete fixed portion of the exception frame after all 15 GPRs are saved.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExceptionStubFrame {
    pub registers: ExceptionStubRegisterFrame,
    pub exception: crate::ExceptionStubFramePrefix,
}

/// Complete exception frame when the processor switched stacks.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExceptionStubFrameWithStackSwitch {
    pub common: ExceptionStubFrame,
    pub stack_switch: crate::ExceptionStubStackSwitchFrame,
}

/// Size of the fixed GPR + normalized exception frame.
pub const EXCEPTION_STUB_FRAME_SIZE: usize = core::mem::size_of::<ExceptionStubFrame>();

/// Size of the frame when the processor also supplied old RSP and SS.
pub const EXCEPTION_STUB_FRAME_STACK_SWITCH_SIZE: usize =
    core::mem::size_of::<ExceptionStubFrameWithStackSwitch>();

/// Absolute byte offsets of every saved GPR from the complete frame base.
pub const EXCEPTION_STUB_R15_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, r15);
pub const EXCEPTION_STUB_R14_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, r14);
pub const EXCEPTION_STUB_R13_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, r13);
pub const EXCEPTION_STUB_R12_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, r12);
pub const EXCEPTION_STUB_R11_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, r11);
pub const EXCEPTION_STUB_R10_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, r10);
pub const EXCEPTION_STUB_R9_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, r9);
pub const EXCEPTION_STUB_R8_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, r8);
pub const EXCEPTION_STUB_RBP_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, rbp);
pub const EXCEPTION_STUB_RDI_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, rdi);
pub const EXCEPTION_STUB_RSI_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, rsi);
pub const EXCEPTION_STUB_RDX_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, rdx);
pub const EXCEPTION_STUB_RCX_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, rcx);
pub const EXCEPTION_STUB_RBX_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, rbx);
pub const EXCEPTION_STUB_RAX_OFFSET: usize =
    core::mem::offset_of!(ExceptionStubFrame, registers)
        + core::mem::offset_of!(ExceptionStubRegisterFrame, rax);

/// Absolute offsets from the complete frame base to normalized CPU state.
pub const EXCEPTION_STUB_VECTOR_OFFSET: usize =
    EXCEPTION_STUB_FRAME_EXCEPTION_OFFSET + crate::EXCEPTION_FRAME_VECTOR_OFFSET;
pub const EXCEPTION_STUB_ERROR_CODE_OFFSET: usize =
    EXCEPTION_STUB_FRAME_EXCEPTION_OFFSET + crate::EXCEPTION_FRAME_ERROR_CODE_OFFSET;
pub const EXCEPTION_STUB_RIP_OFFSET: usize =
    EXCEPTION_STUB_FRAME_EXCEPTION_OFFSET + crate::EXCEPTION_FRAME_RIP_OFFSET;
pub const EXCEPTION_STUB_CS_OFFSET: usize =
    EXCEPTION_STUB_FRAME_EXCEPTION_OFFSET + crate::EXCEPTION_FRAME_CS_OFFSET;
pub const EXCEPTION_STUB_RFLAGS_OFFSET: usize =
    EXCEPTION_STUB_FRAME_EXCEPTION_OFFSET + crate::EXCEPTION_FRAME_RFLAGS_OFFSET;
pub const EXCEPTION_STUB_OLD_RSP_OFFSET: usize = EXCEPTION_STUB_FRAME_SIZE
    + core::mem::offset_of!(crate::ExceptionStubStackSwitchFrame, stack_pointer);
pub const EXCEPTION_STUB_OLD_SS_OFFSET: usize = EXCEPTION_STUB_FRAME_SIZE
    + core::mem::offset_of!(crate::ExceptionStubStackSwitchFrame, stack_segment);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_exception_frame_has_exact_size_and_offsets() {
        assert_eq!(core::mem::size_of::<ExceptionStubFrame>(), 160);
        assert_eq!(core::mem::align_of::<ExceptionStubFrame>(), 8);
        assert_eq!(
            core::mem::size_of::<ExceptionStubFrameWithStackSwitch>(),
            176
        );
        assert_eq!(
            core::mem::align_of::<ExceptionStubFrameWithStackSwitch>(),
            8
        );
        assert_eq!(EXCEPTION_STUB_FRAME_EXCEPTION_OFFSET, 120);
        assert_eq!(EXCEPTION_STUB_FRAME_SIZE, 160);
        assert_eq!(EXCEPTION_STUB_FRAME_STACK_SWITCH_SIZE, 176);
        assert_eq!(core::mem::offset_of!(ExceptionStubFrame, registers), 0);
        assert_eq!(core::mem::offset_of!(ExceptionStubFrame, exception), 120);
        assert_eq!(EXCEPTION_STUB_VECTOR_OFFSET, 120);
        assert_eq!(EXCEPTION_STUB_ERROR_CODE_OFFSET, 128);
        assert_eq!(EXCEPTION_STUB_RIP_OFFSET, 136);
        assert_eq!(EXCEPTION_STUB_CS_OFFSET, 144);
        assert_eq!(EXCEPTION_STUB_RFLAGS_OFFSET, 152);
        assert_eq!(EXCEPTION_STUB_R15_OFFSET, 0);
        assert_eq!(EXCEPTION_STUB_R14_OFFSET, 8);
        assert_eq!(EXCEPTION_STUB_R13_OFFSET, 16);
        assert_eq!(EXCEPTION_STUB_R12_OFFSET, 24);
        assert_eq!(EXCEPTION_STUB_R11_OFFSET, 32);
        assert_eq!(EXCEPTION_STUB_R10_OFFSET, 40);
        assert_eq!(EXCEPTION_STUB_R9_OFFSET, 48);
        assert_eq!(EXCEPTION_STUB_R8_OFFSET, 56);
        assert_eq!(EXCEPTION_STUB_RBP_OFFSET, 64);
        assert_eq!(EXCEPTION_STUB_RDI_OFFSET, 72);
        assert_eq!(EXCEPTION_STUB_RSI_OFFSET, 80);
        assert_eq!(EXCEPTION_STUB_RDX_OFFSET, 88);
        assert_eq!(EXCEPTION_STUB_RCX_OFFSET, 96);
        assert_eq!(EXCEPTION_STUB_RBX_OFFSET, 104);
        assert_eq!(EXCEPTION_STUB_RAX_OFFSET, 112);
    }

    #[test]
    fn stack_switch_tail_is_appended_only_in_extended_frame() {
        assert_eq!(
            core::mem::offset_of!(ExceptionStubFrameWithStackSwitch, common),
            0
        );
        assert_eq!(
            core::mem::offset_of!(ExceptionStubFrameWithStackSwitch, stack_switch),
            160
        );
        assert_eq!(EXCEPTION_STUB_OLD_RSP_OFFSET, 160);
        assert_eq!(EXCEPTION_STUB_OLD_SS_OFFSET, 168);
        assert_eq!(
            core::mem::size_of::<crate::ExceptionStubStackSwitchFrame>(),
            16
        );
    }

    #[test]
    fn call_stack_padding_aligns_all_possible_stack_residues() {
        let mut residue = 0;
        while residue < EXCEPTION_CALL_STACK_ALIGNMENT {
            let stack_pointer = 0x1000 + residue;
            let padding = exception_call_stack_padding(stack_pointer) as u64;
            assert_eq!((stack_pointer - padding) % 16, 0);
            assert_eq!(padding, residue);
            residue += 1;
        }
        assert_eq!(EXCEPTION_SYSV_CALLEE_ENTRY_STACK_MOD, 8);
    }

    #[test]
    fn register_frame_has_exact_size_and_alignment() {
        assert_eq!(core::mem::size_of::<ExceptionStubRegisterFrame>(), 120);
        assert_eq!(core::mem::align_of::<ExceptionStubRegisterFrame>(), 8);
        assert_eq!(EXCEPTION_SAVED_GPR_COUNT, 15);
        assert_eq!(EXCEPTION_REGISTER_FRAME_SIZE, 120);
        assert_eq!(EXCEPTION_FRAME_FROM_REGISTER_FRAME_OFFSET, 120);
    }

    #[test]
    fn register_frame_offsets_match_reverse_push_order() {
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, r15), 0);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, r14), 8);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, r13), 16);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, r12), 24);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, r11), 32);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, r10), 40);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, r9), 48);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, r8), 56);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, rbp), 64);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, rdi), 72);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, rsi), 80);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, rdx), 88);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, rcx), 96);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, rbx), 104);
        assert_eq!(core::mem::offset_of!(ExceptionStubRegisterFrame, rax), 112);
    }
}

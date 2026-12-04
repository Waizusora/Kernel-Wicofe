#![no_std]

//! AArch64-specific kernel boundary and translation-table primitives.

pub mod paging;

/// Architecture identifier used by the WBL handoff protocol.
pub const ARCHITECTURE_ID: u32 = 2;

/// Architectural register snapshot required before the AArch64 kernel handoff.
///
/// This is a read-only validation model. It does not program translation
/// registers, change exception masks, or switch exception levels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffCpuState {
    pub current_el: u64,
    pub aarch64_state: bool,
    pub daif: u64,
    pub sctlr_el1: u64,
    pub tcr_el1: u64,
    pub mair_el1: u64,
    pub ttbr0_el1: u64,
    pub ttbr1_el1: u64,
}

/// Capture the current AArch64 EL1 translation and exception state.
///
/// Returns an error without reading EL1-only registers when firmware is not
/// executing at EL1. This function never changes system registers.
///
/// # Safety
///
/// The caller must execute in AArch64 state with permission to read the
/// architectural system registers used by the ABI v2 handoff contract.
#[cfg(target_arch = "aarch64")]
pub unsafe fn capture_handoff_cpu_state() -> Result<HandoffCpuState, HandoffCpuStateError> {
    let current_el: u64;
    // SAFETY: the caller guarantees AArch64 privileged execution.
    unsafe {
        core::arch::asm!(
            "mrs {}, CurrentEL",
            out(reg) current_el,
            options(nomem, nostack, preserves_flags)
        );
    }
    if current_el & (0b11 << 2) != (0b01 << 2) {
        return Err(HandoffCpuStateError::UnsupportedExceptionLevel);
    }

    let daif: u64;
    let sctlr_el1: u64;
    let tcr_el1: u64;
    let mair_el1: u64;
    let ttbr0_el1: u64;
    let ttbr1_el1: u64;
    // SAFETY: CurrentEL was verified as EL1 before accessing EL1 registers.
    unsafe {
        core::arch::asm!("mrs {}, DAIF", out(reg) daif, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, SCTLR_EL1", out(reg) sctlr_el1, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, TCR_EL1", out(reg) tcr_el1, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, MAIR_EL1", out(reg) mair_el1, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, TTBR0_EL1", out(reg) ttbr0_el1, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, TTBR1_EL1", out(reg) ttbr1_el1, options(nomem, nostack, preserves_flags));
    }

    Ok(HandoffCpuState {
        current_el,
        aarch64_state: true,
        daif,
        sctlr_el1,
        tcr_el1,
        mair_el1,
        ttbr0_el1,
        ttbr1_el1,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandoffCpuStateError {
    UnsupportedExceptionLevel,
    NotAarch64State,
    ExceptionsNotMasked,
    TranslationDisabled,
    InvalidExecutionConfiguration,
    InvalidTranslationConfiguration,
    InvalidMemoryAttributes,
    MisalignedTranslationTable,
    TranslationRootMismatch,
}

/// Validate the CPU state against the AArch64 ABI v2 entry contract.
///
/// The expected translation regime is 4 KiB granules and 48-bit virtual
/// addresses for both TTBR0_EL1 and TTBR1_EL1. Attribute index zero is
/// Normal, Inner/Outer Write-Back cacheable memory (MAIR byte 0 = 0xff).
pub const fn validate_handoff_cpu_state(
    state: HandoffCpuState,
) -> Result<(), HandoffCpuStateError> {
    const CURRENT_EL_MASK: u64 = 0b11 << 2;
    const CURRENT_EL1: u64 = 0b01 << 2;
    const DAIF_MASK: u64 = 0b1111 << 6;
    const SCTLR_M: u64 = 1;
    const SCTLR_EE: u64 = 1 << 25;
    const TCR_T0SZ_MASK: u64 = 0b11_1111;
    const TCR_IRGN0_MASK: u64 = 0b11 << 8;
    const TCR_ORGN0_MASK: u64 = 0b11 << 10;
    const TCR_SH0_MASK: u64 = 0b11 << 12;
    const TCR_TG0_MASK: u64 = 0b11 << 14;
    const TCR_EPD0: u64 = 1 << 7;
    const TCR_T1SZ_MASK: u64 = 0b11_1111 << 16;
    const TCR_IRGN1_MASK: u64 = 0b11 << 24;
    const TCR_ORGN1_MASK: u64 = 0b11 << 26;
    const TCR_SH1_MASK: u64 = 0b11 << 28;
    const TCR_TG1_MASK: u64 = 0b11 << 30;
    const TCR_EPD1: u64 = 1 << 23;
    const TCR_TG1_4K: u64 = 0b10 << 30;
    const TCR_WBWA: u64 = 0b01;
    const TCR_INNER_SHAREABLE: u64 = 0b11;
    const TCR_IPS_MASK: u64 = 0b111 << 32;
    const TCR_IPS_48BIT: u64 = 0b101 << 32;
    const TCR_TBI0: u64 = 1 << 37;
    const TCR_TBI1: u64 = 1 << 38;
    const TCR_DS: u64 = 1 << 59;
    const TTBR_ADDRESS_ALIGNMENT_MASK: u64 = 0xfff;
    const TTBR_ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;

    if state.current_el & CURRENT_EL_MASK != CURRENT_EL1 {
        return Err(HandoffCpuStateError::UnsupportedExceptionLevel);
    }
    if !state.aarch64_state {
        return Err(HandoffCpuStateError::NotAarch64State);
    }
    if state.daif & DAIF_MASK != DAIF_MASK {
        return Err(HandoffCpuStateError::ExceptionsNotMasked);
    }
    if state.sctlr_el1 & SCTLR_M == 0 {
        return Err(HandoffCpuStateError::TranslationDisabled);
    }
    if state.sctlr_el1 & SCTLR_EE != 0 {
        return Err(HandoffCpuStateError::InvalidExecutionConfiguration);
    }
    if state.tcr_el1 & TCR_T0SZ_MASK != 16
        || state.tcr_el1 & TCR_EPD0 != 0
        || state.tcr_el1 & TCR_TG0_MASK != 0
        || (state.tcr_el1 & TCR_T1SZ_MASK) >> 16 != 16
        || state.tcr_el1 & TCR_EPD1 != 0
        || state.tcr_el1 & TCR_TG1_MASK != TCR_TG1_4K
        || (state.tcr_el1 & TCR_IRGN0_MASK) >> 8 != TCR_WBWA
        || (state.tcr_el1 & TCR_ORGN0_MASK) >> 10 != TCR_WBWA
        || (state.tcr_el1 & TCR_SH0_MASK) >> 12 != TCR_INNER_SHAREABLE
        || (state.tcr_el1 & TCR_IRGN1_MASK) >> 24 != TCR_WBWA
        || (state.tcr_el1 & TCR_ORGN1_MASK) >> 26 != TCR_WBWA
        || (state.tcr_el1 & TCR_SH1_MASK) >> 28 != TCR_INNER_SHAREABLE
        || (state.tcr_el1 & TCR_IPS_MASK) != TCR_IPS_48BIT
        || state.tcr_el1 & (TCR_TBI0 | TCR_TBI1 | TCR_DS) != 0
    {
        return Err(HandoffCpuStateError::InvalidTranslationConfiguration);
    }
    if state.mair_el1 & 0xff != 0xff {
        return Err(HandoffCpuStateError::InvalidMemoryAttributes);
    }
    if state.ttbr0_el1 & TTBR_ADDRESS_ALIGNMENT_MASK != 0
        || state.ttbr1_el1 & TTBR_ADDRESS_ALIGNMENT_MASK != 0
        || state.ttbr0_el1 & !(TTBR_ADDRESS_MASK | (0xffff << 48)) != 0
        || state.ttbr1_el1 & !(TTBR_ADDRESS_MASK | (0xffff << 48)) != 0
    {
        return Err(HandoffCpuStateError::MisalignedTranslationTable);
    }
    Ok(())
}

/// Verify that the active TTBR roots match the validated translation-table roots.
///
/// ASID fields are intentionally ignored; only the 48-bit physical base is compared.
pub const fn validate_handoff_translation_roots(
    state: HandoffCpuState,
    expected_ttbr0_root: u64,
    expected_ttbr1_root: u64,
) -> Result<(), HandoffCpuStateError> {
    const TTBR_ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
    if expected_ttbr0_root & 0xfff != 0
        || expected_ttbr1_root & 0xfff != 0
        || expected_ttbr0_root & !TTBR_ADDRESS_MASK != 0
        || expected_ttbr1_root & !TTBR_ADDRESS_MASK != 0
    {
        return Err(HandoffCpuStateError::MisalignedTranslationTable);
    }
    if state.ttbr0_el1 & TTBR_ADDRESS_MASK != expected_ttbr0_root
        || state.ttbr1_el1 & TTBR_ADDRESS_MASK != expected_ttbr1_root
    {
        return Err(HandoffCpuStateError::TranslationRootMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCR_WBWA: u64 = 0b01;
    const TCR_INNER_SHAREABLE: u64 = 0b11;
    const TCR_IPS_MASK: u64 = 0b111 << 32;
    const TCR_IPS_48BIT: u64 = 0b101 << 32;
    const TCR_TBI0: u64 = 1 << 37;
    const TCR_DS: u64 = 1 << 59;

    fn valid_handoff_state() -> HandoffCpuState {
        HandoffCpuState {
            current_el: 1 << 2,
            aarch64_state: true,
            daif: 0b1111 << 6,
            sctlr_el1: 1,
            tcr_el1: 16
                | (TCR_WBWA << 8)
                | (TCR_WBWA << 10)
                | (TCR_INNER_SHAREABLE << 12)
                | (16 << 16)
                | (TCR_WBWA << 24)
                | (TCR_WBWA << 26)
                | (TCR_INNER_SHAREABLE << 28)
                | (0b10 << 30)
                | TCR_IPS_48BIT,
            mair_el1: 0xff,
            ttbr0_el1: 0x1000,
            ttbr1_el1: 0x2000,
        }
    }

    #[test]
    fn accepts_valid_handoff_cpu_state() {
        assert_eq!(validate_handoff_cpu_state(valid_handoff_state()), Ok(()));
    }

    #[test]
    fn rejects_wrong_exception_level_and_execution_state() {
        let mut state = valid_handoff_state();
        state.current_el = 2 << 2;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::UnsupportedExceptionLevel)
        );
        state = valid_handoff_state();
        state.aarch64_state = false;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::NotAarch64State)
        );
    }

    #[test]
    fn rejects_unmasked_exceptions_and_disabled_translation() {
        let mut state = valid_handoff_state();
        state.daif &= !(1 << 7);
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::ExceptionsNotMasked)
        );
        state = valid_handoff_state();
        state.sctlr_el1 = 0;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::TranslationDisabled)
        );
    }

    #[test]
    fn rejects_big_endian_el1_data_access() {
        let mut state = valid_handoff_state();
        state.sctlr_el1 |= 1 << 25;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidExecutionConfiguration)
        );
    }

    #[test]
    fn rejects_disabled_translation_for_either_ttbr() {
        let mut state = valid_handoff_state();
        state.tcr_el1 |= 1 << 7;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidTranslationConfiguration)
        );
        state = valid_handoff_state();
        state.tcr_el1 |= 1 << 23;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidTranslationConfiguration)
        );
    }

    #[test]
    fn rejects_wrong_granule_address_size_and_memory_attributes() {
        let mut state = valid_handoff_state();
        state.tcr_el1 = 16 | (16 << 16) | (0b01 << 30);
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidTranslationConfiguration)
        );
        state = valid_handoff_state();
        state.mair_el1 = 0;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidMemoryAttributes)
        );
    }

    #[test]
    fn rejects_incompatible_walk_attributes_and_physical_address_size() {
        let mut state = valid_handoff_state();
        state.tcr_el1 &= !(0b11 << 8);
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidTranslationConfiguration)
        );
        state = valid_handoff_state();
        state.tcr_el1 = (state.tcr_el1 & !TCR_IPS_MASK) | (0b100 << 32);
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidTranslationConfiguration)
        );
        state = valid_handoff_state();
        state.tcr_el1 = (state.tcr_el1 & !TCR_IPS_MASK) | (0b110 << 32);
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidTranslationConfiguration)
        );
        state = valid_handoff_state();
        state.tcr_el1 |= TCR_DS;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidTranslationConfiguration)
        );
    }

    #[test]
    fn rejects_tagged_address_mode() {
        let mut state = valid_handoff_state();
        state.tcr_el1 |= TCR_TBI0;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidTranslationConfiguration)
        );
    }

    #[test]
    fn rejects_misaligned_translation_table_roots() {
        let mut state = valid_handoff_state();
        state.ttbr1_el1 |= 1;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::MisalignedTranslationTable)
        );
    }

    #[test]
    fn architecture_identifier_is_aarch64() {
        assert_eq!(ARCHITECTURE_ID, 2);
    }

    #[test]
    fn validates_ttbr_roots_against_built_roots() {
        let state = valid_handoff_state();
        assert_eq!(
            validate_handoff_translation_roots(state, 0x1000, 0x2000),
            Ok(())
        );
        assert_eq!(
            validate_handoff_translation_roots(state, 0x3000, 0x2000),
            Err(HandoffCpuStateError::TranslationRootMismatch)
        );
        assert_eq!(
            validate_handoff_translation_roots(state, 0x1001, 0x2000),
            Err(HandoffCpuStateError::MisalignedTranslationTable)
        );
    }
}

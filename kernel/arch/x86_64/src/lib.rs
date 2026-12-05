#![no_std]

//! x86_64-specific kernel boundary and paging primitives.

pub mod exception;
pub mod paging;

/// Architecture identifier used by the WBL handoff protocol.
pub const ARCHITECTURE_ID: u32 = 1;

/// Architectural register snapshot required before the x86_64 kernel handoff.
///
/// This is a read-only validation model. It does not change control registers,
/// descriptor tables, interrupt state, or the active page-table root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffCpuState {
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub rflags: u64,
    pub cs: u16,
}

/// Selectors reserved by the WBL/kernel x86_64 entry contract.
pub const KERNEL_CODE_SELECTOR: u16 = 0x08;
pub const KERNEL_DATA_SELECTOR: u16 = 0x10;

/// Null, flat 64-bit ring-0 code, and flat ring-0 data descriptors.
///
/// The code descriptor has L=1 and D=0. The data descriptor has L=0.
/// Both descriptors are present, base-zero, 4 GiB-granularity segments.
/// This table is a pure template: defining it does not execute LGDT.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelGdt {
    pub entries: [u64; 3],
}

pub const KERNEL_GDT: KernelGdt = KernelGdt {
    entries: [0, 0x00af_9a00_0000_ffff, 0x00cf_9200_0000_ffff],
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelGdtError {
    NullDescriptorNotZero,
    InvalidCodeDescriptor,
    InvalidDataDescriptor,
    InvalidMappingAddress,
    MappingTooSmall,
    MappingAddressOverflow,
}

/// Validate the fixed WBL-owned GDT template before copying it to mapped memory.
pub const fn validate_kernel_gdt(gdt: &KernelGdt) -> Result<(), KernelGdtError> {
    if gdt.entries[0] != 0 {
        return Err(KernelGdtError::NullDescriptorNotZero);
    }
    if gdt.entries[1] != KERNEL_GDT.entries[1] {
        return Err(KernelGdtError::InvalidCodeDescriptor);
    }
    if gdt.entries[2] != KERNEL_GDT.entries[2] {
        return Err(KernelGdtError::InvalidDataDescriptor);
    }
    Ok(())
}

/// Validate the GDT template and the complete writable allocation that will hold it.
pub const fn validate_kernel_gdt_mapping(
    gdt: &KernelGdt,
    base: u64,
    mapped_size: u64,
) -> Result<(), KernelGdtError> {
    match validate_kernel_gdt(gdt) {
        Ok(()) => {}
        Err(error) => return Err(error),
    }
    if kernel_gdt_pointer(base).is_none() {
        return Err(KernelGdtError::InvalidMappingAddress);
    }
    if mapped_size < core::mem::size_of::<KernelGdt>() as u64 {
        return Err(KernelGdtError::MappingTooSmall);
    }
    if base.checked_add(mapped_size - 1).is_none() {
        return Err(KernelGdtError::MappingAddressOverflow);
    }
    Ok(())
}

/// Packed operand format consumed by LGDT in 64-bit mode.
#[repr(C, packed)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DescriptorTablePointer {
    pub limit: u16,
    pub base: u64,
}

/// Construct the LGDT operand for a mapped, aligned WBL-owned GDT.
pub const fn kernel_gdt_pointer(base: u64) -> Option<DescriptorTablePointer> {
    let last_byte = match base.checked_add((core::mem::size_of::<KernelGdt>() - 1) as u64) {
        Some(address) => address,
        None => return None,
    };
    // WBL maps the GDT at its identity address in the low canonical half.
    if base == 0 || base % 8 != 0 || last_byte > 0x0000_7fff_ffff_ffff {
        return None;
    }
    Some(DescriptorTablePointer {
        limit: (core::mem::size_of::<KernelGdt>() - 1) as u16,
        base,
    })
}

/// Number of architectural interrupt and exception vectors in long mode.
pub const IDT_ENTRY_COUNT: usize = 256;
/// Present, DPL-0, 64-bit interrupt-gate attributes.
pub const IDT_INTERRUPT_GATE_ATTRIBUTES: u8 = 0x8e;
/// Present, DPL-0, 64-bit trap-gate attributes.
pub const IDT_TRAP_GATE_ATTRIBUTES: u8 = 0x8f;

/// Number of architecturally assigned exception vectors (0 through 31).
pub const X86_EXCEPTION_VECTOR_COUNT: u8 = 32;

/// Return whether an exception vector has a CPU-pushed error-code slot.
///
/// `Some(true)` means the processor pushes an error code; `Some(false)`
/// means it does not. `None` means the vector is not in the exception range.
/// Vector 29 is #VC (when implemented by the processor); vector 30 is #SX.
pub const fn exception_vector_has_error_code(vector: u8) -> Option<bool> {
    if vector >= X86_EXCEPTION_VECTOR_COUNT {
        return None;
    }

    match vector {
        8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30 => Some(true),
        _ => Some(false),
    }
}

/// Byte offsets in the normalized exception-stub frame, relative to its base.
pub const EXCEPTION_FRAME_VECTOR_OFFSET: usize = 0;
pub const EXCEPTION_FRAME_ERROR_CODE_OFFSET: usize = 8;
pub const EXCEPTION_FRAME_RIP_OFFSET: usize = 16;
pub const EXCEPTION_FRAME_CS_OFFSET: usize = 24;
pub const EXCEPTION_FRAME_RFLAGS_OFFSET: usize = 32;
pub const EXCEPTION_FRAME_OLD_RSP_OFFSET: usize = 40;
pub const EXCEPTION_FRAME_OLD_SS_OFFSET: usize = 48;
pub const EXCEPTION_FRAME_PREFIX_SIZE: usize = 40;
pub const EXCEPTION_FRAME_STACK_SWITCH_SIZE: usize = 56;

/// Fixed prefix produced by a future common exception stub.
///
/// The stub must push a vector and a normalized error-code slot before
/// entering common code. The CPU-provided instruction frame follows them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExceptionStubFramePrefix {
    pub vector: u64,
    pub error_code: u64,
    pub instruction_pointer: u64,
    pub code_segment: u64,
    pub rflags: u64,
}

/// Optional tail present when the CPU switched stacks for the exception.
///
/// This occurs on a privilege-level transition or when the IDT gate selects
/// a nonzero IST stack. The fields are not present in the prefix-only case.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExceptionStubStackSwitchFrame {
    pub stack_pointer: u64,
    pub stack_segment: u64,
}

/// Describes the normalized stack shape expected by a common exception stub.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExceptionStubFrameLayout {
    pub has_error_code: bool,
    pub has_stack_switch_tail: bool,
    pub size: usize,
}

/// Calculate the common-stub frame shape for an exception vector.
///
/// The interrupted CS value is pushed by the processor. In long mode,
/// the CPU also pushes old RSP and SS when CPL changes or a nonzero IST stack
/// is selected by the IDT gate. IST index is the gate's three-bit field.
pub const fn exception_stub_frame_layout(
    vector: u8,
    interrupted_cs: u16,
    ist_index: u8,
) -> Option<ExceptionStubFrameLayout> {
    let has_error_code = match exception_vector_has_error_code(vector) {
        Some(value) => value,
        None => return None,
    };
    if ist_index > 7 {
        return None;
    }
    let has_stack_switch_tail = (interrupted_cs & 0x3) != 0 || ist_index != 0;
    Some(ExceptionStubFrameLayout {
        has_error_code,
        has_stack_switch_tail,
        size: if has_stack_switch_tail {
            EXCEPTION_FRAME_STACK_SWITCH_SIZE
        } else {
            EXCEPTION_FRAME_PREFIX_SIZE
        },
    })
}

/// One 16-byte IA-32e IDT gate descriptor.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdtGate {
    pub offset_low: u16,
    pub selector: u16,
    pub ist: u8,
    pub attributes: u8,
    pub offset_middle: u16,
    pub offset_high: u32,
    pub reserved: u32,
}

impl IdtGate {
    /// Construct a gate targeting the kernel code selector.
    pub const fn new(handler: u64, attributes: u8, ist_index: u8) -> Self {
        Self {
            offset_low: handler as u16,
            selector: KERNEL_CODE_SELECTOR,
            // Preserve invalid high bits so validation can reject them; never mask silently.
            ist: ist_index,
            attributes,
            offset_middle: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }

    /// Reconstruct the 64-bit handler address.
    pub const fn handler_address(self) -> u64 {
        self.offset_low as u64
            | ((self.offset_middle as u64) << 16)
            | ((self.offset_high as u64) << 32)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdtGateError {
    NonCanonicalHandler,
    HandlerNotInKernelHalf,
    InvalidCodeSelector,
    InvalidIstIndex,
    InvalidGateAttributes,
    ReservedBitsNotZero,
}

/// Validate a present ring-0 64-bit interrupt or trap gate.
pub const fn validate_idt_gate(gate: IdtGate) -> Result<(), IdtGateError> {
    let handler = gate.handler_address();
    if !is_canonical_48(handler) {
        return Err(IdtGateError::NonCanonicalHandler);
    }
    if (handler >> 47) & 1 != 1 {
        return Err(IdtGateError::HandlerNotInKernelHalf);
    }
    if gate.selector != KERNEL_CODE_SELECTOR {
        return Err(IdtGateError::InvalidCodeSelector);
    }
    if gate.ist & !0x7 != 0 {
        return Err(IdtGateError::InvalidIstIndex);
    }
    if gate.attributes != IDT_INTERRUPT_GATE_ATTRIBUTES
        && gate.attributes != IDT_TRAP_GATE_ATTRIBUTES
    {
        return Err(IdtGateError::InvalidGateAttributes);
    }
    if gate.reserved != 0 {
        return Err(IdtGateError::ReservedBitsNotZero);
    }
    Ok(())
}

/// Packed operand format consumed by LIDT in 64-bit mode.
#[repr(C, packed)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct InterruptDescriptorTablePointer {
    pub limit: u16,
    pub base: u64,
}

/// Validate the complete 256-entry IDT backing range and construct its LIDT operand.
pub const fn interrupt_descriptor_table_pointer(
    base: u64,
    mapped_size: u64,
) -> Option<InterruptDescriptorTablePointer> {
    let table_size = (IDT_ENTRY_COUNT * core::mem::size_of::<IdtGate>()) as u64;
    let last_byte = match base.checked_add(table_size - 1) {
        Some(address) => address,
        None => return None,
    };
    if base == 0
        || base % 16 != 0
        || mapped_size < table_size
        || base.checked_add(mapped_size - 1).is_none()
        || last_byte > 0x0000_7fff_ffff_ffff
    {
        return None;
    }
    Some(InterruptDescriptorTablePointer {
        limit: (table_size - 1) as u16,
        base,
    })
}

/// Snapshot of the active x86_64 global descriptor table and segment selectors.
///
/// This records descriptor-table metadata only; it does not prove that the
/// referenced descriptors have the required type, privilege, or flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DescriptorTableState {
    pub base: u64,
    pub limit: u16,
    pub cs: u16,
    pub ss: u16,
    pub ds: u16,
    pub es: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorTableStateError {
    NullCodeSelector,
    CodeSelectorUsesLdt,
    CodeSelectorPrivilegeMismatch,
    CodeDescriptorOutsideTable,
    NullStackSelector,
    StackSelectorUsesLdt,
    StackSelectorPrivilegeMismatch,
    StackDescriptorOutsideTable,
    DataSelectorUsesLdt,
    DataDescriptorOutsideTable,
    DescriptorTableAddressOverflow,
}

/// Check that the current CS selector names an in-bounds GDT descriptor.
///
/// This is deliberately not a descriptor-content validator. WBL must install
/// its own known GDT before handoff rather than relying on firmware descriptors.
pub const fn validate_descriptor_table_state(
    state: DescriptorTableState,
) -> Result<(), DescriptorTableStateError> {
    if state.base.checked_add(state.limit as u64).is_none() {
        return Err(DescriptorTableStateError::DescriptorTableAddressOverflow);
    }
    if state.cs & !0b11 == 0 {
        return Err(DescriptorTableStateError::NullCodeSelector);
    }
    if state.cs & (1 << 2) != 0 {
        return Err(DescriptorTableStateError::CodeSelectorUsesLdt);
    }
    if state.cs & 0b11 != 0 {
        return Err(DescriptorTableStateError::CodeSelectorPrivilegeMismatch);
    }
    let descriptor_end = (state.cs & !0b111) as u32 + 7;
    if descriptor_end > state.limit as u32 {
        return Err(DescriptorTableStateError::CodeDescriptorOutsideTable);
    }

    // SS must name a non-null ring-0 GDT entry. Its descriptor contents are
    // intentionally not decoded here; this is a firmware-state bounds check.
    if state.ss & !0b11 == 0 {
        return Err(DescriptorTableStateError::NullStackSelector);
    }
    if state.ss & (1 << 2) != 0 {
        return Err(DescriptorTableStateError::StackSelectorUsesLdt);
    }
    if state.ss & 0b11 != 0 {
        return Err(DescriptorTableStateError::StackSelectorPrivilegeMismatch);
    }
    let stack_descriptor_end = (state.ss & !0b111) as u32 + 7;
    if stack_descriptor_end > state.limit as u32 {
        return Err(DescriptorTableStateError::StackDescriptorOutsideTable);
    }

    // DS and ES may legitimately be null in long mode. A non-null selector
    // must refer to a GDT entry because this snapshot does not capture LDTR.
    let data_selectors = [state.ds, state.es];
    let mut index = 0;
    while index < data_selectors.len() {
        let selector = data_selectors[index];
        if selector & !0b11 != 0 {
            if selector & (1 << 2) != 0 {
                return Err(DescriptorTableStateError::DataSelectorUsesLdt);
            }
            let data_descriptor_end = (selector & !0b111) as u32 + 7;
            if data_descriptor_end > state.limit as u32 {
                return Err(DescriptorTableStateError::DataDescriptorOutsideTable);
            }
        }
        index += 1;
    }
    Ok(())
}

/// Capture GDTR and the active code/data selectors without modifying them.
///
/// # Safety
///
/// The caller must execute in privileged x86_64 mode.
#[cfg(target_arch = "x86_64")]
pub unsafe fn capture_descriptor_table_state() -> DescriptorTableState {
    let mut gdtr = [0u8; 10];
    let cs: u16;
    let ss: u16;
    let ds: u16;
    let es: u16;
    // SAFETY: SGDT and segment-register moves are read-only privileged-state queries.
    unsafe {
        core::arch::asm!("sgdt [{}]", in(reg) gdtr.as_mut_ptr(), options(nostack, preserves_flags));
        core::arch::asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {0:x}, ss", out(reg) ss, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {0:x}, ds", out(reg) ds, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {0:x}, es", out(reg) es, options(nomem, nostack, preserves_flags));
    }
    DescriptorTableState {
        limit: u16::from_le_bytes([gdtr[0], gdtr[1]]),
        base: u64::from_le_bytes([
            gdtr[2], gdtr[3], gdtr[4], gdtr[5], gdtr[6], gdtr[7], gdtr[8], gdtr[9],
        ]),
        cs,
        ss,
        ds,
        es,
    }
}

/// Capture the current privileged CPU state without changing it.
///
/// # Safety
///
/// The caller must execute at CPL 0. Reading control registers and EFER from
/// an unprivileged context would fault.
#[cfg(target_arch = "x86_64")]
pub unsafe fn capture_handoff_cpu_state() -> HandoffCpuState {
    let cr0: u64;
    let cr3: u64;
    let cr4: u64;
    let rflags: u64;
    let cs: u16;
    let efer_low: u32;
    let efer_high: u32;

    // SAFETY: the caller guarantees CPL 0; these instructions only read state.
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(preserves_flags));
        core::arch::asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
        core::arch::asm!(
            "rdmsr",
            in("ecx") 0xc000_0080u32,
            out("eax") efer_low,
            out("edx") efer_high,
            options(nomem, nostack, preserves_flags)
        );
    }

    HandoffCpuState {
        cr0,
        cr3,
        cr4,
        efer: (u64::from(efer_high) << 32) | u64::from(efer_low),
        rflags,
        cs,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandoffCpuStateError {
    PagingDisabled,
    WriteProtectDisabled,
    PhysicalAddressExtensionsDisabled,
    FiveLevelPagingEnabled,
    LongModeDisabled,
    NoExecuteDisabled,
    InterruptsEnabled,
    DirectionFlagSet,
    NotRunningAtKernelPrivilege,
    UnsupportedPageTableMode,
    InvalidPageTableRoot,
    PageTableRootMismatch,
}

/// Validate the firmware CPU state against the x86_64 ABI v2 entry contract.
///
/// The caller must obtain a trustworthy register snapshot while executing at
/// CPL 0. This check cannot inspect GDT descriptor contents; WBL must establish
/// or independently verify flat 64-bit code/data descriptors before transfer.
pub const fn validate_handoff_cpu_state(
    state: HandoffCpuState,
) -> Result<(), HandoffCpuStateError> {
    const CR0_PG: u64 = 1 << 31;
    const CR0_WP: u64 = 1 << 16;
    const CR4_PAE: u64 = 1 << 5;
    const CR4_LA57: u64 = 1 << 12;
    const CR4_PCIDE: u64 = 1 << 17;
    const CR3_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
    const CR3_CACHE_FLAGS: u64 = (1 << 3) | (1 << 4);
    const EFER_LME: u64 = 1 << 8;
    const EFER_LMA: u64 = 1 << 10;
    const EFER_NXE: u64 = 1 << 11;
    const RFLAGS_IF: u64 = 1 << 9;
    const RFLAGS_DF: u64 = 1 << 10;

    if state.cr0 & CR0_PG == 0 {
        return Err(HandoffCpuStateError::PagingDisabled);
    }
    if state.cr0 & CR0_WP == 0 {
        return Err(HandoffCpuStateError::WriteProtectDisabled);
    }
    if state.cr4 & CR4_PAE == 0 {
        return Err(HandoffCpuStateError::PhysicalAddressExtensionsDisabled);
    }
    if state.cr4 & CR4_LA57 != 0 {
        return Err(HandoffCpuStateError::FiveLevelPagingEnabled);
    }
    if state.cr4 & CR4_PCIDE != 0 {
        return Err(HandoffCpuStateError::UnsupportedPageTableMode);
    }
    if state.cr3 & !(CR3_ADDRESS_MASK | CR3_CACHE_FLAGS) != 0 {
        return Err(HandoffCpuStateError::InvalidPageTableRoot);
    }
    if state.efer & (EFER_LME | EFER_LMA) != (EFER_LME | EFER_LMA) {
        return Err(HandoffCpuStateError::LongModeDisabled);
    }
    if state.efer & EFER_NXE == 0 {
        return Err(HandoffCpuStateError::NoExecuteDisabled);
    }
    if state.rflags & RFLAGS_IF != 0 {
        return Err(HandoffCpuStateError::InterruptsEnabled);
    }
    if state.rflags & RFLAGS_DF != 0 {
        return Err(HandoffCpuStateError::DirectionFlagSet);
    }
    if state.cs & 0b11 != 0 {
        return Err(HandoffCpuStateError::NotRunningAtKernelPrivilege);
    }
    Ok(())
}

/// Verify that the active CR3 root matches the root of the validated four-level table pool.
///
/// CR3 PWT/PCD cache-control bits are ignored when comparing the physical base.
/// This contract deliberately excludes PCID and five-level paging.
pub const fn validate_handoff_page_table_root(
    state: HandoffCpuState,
    expected_root_physical_address: u64,
) -> Result<(), HandoffCpuStateError> {
    const CR3_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

    // Root comparison is meaningful only after the complete CPU paging mode
    // has been checked. In particular, CR4.PCIDE and reserved CR3 bits must
    // not be silently ignored by the address-mask comparison below.
    match validate_handoff_cpu_state(state) {
        Ok(()) => {}
        Err(error) => return Err(error),
    }

    if expected_root_physical_address == 0
        || expected_root_physical_address & 0xfff != 0
        || expected_root_physical_address & !CR3_ADDRESS_MASK != 0
    {
        return Err(HandoffCpuStateError::InvalidPageTableRoot);
    }
    if state.cr3 & CR3_ADDRESS_MASK != expected_root_physical_address {
        return Err(HandoffCpuStateError::PageTableRootMismatch);
    }
    Ok(())
}

/// Register and segment state required at the x86_64 kernel entry point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelEntryState {
    pub boot_info: u64,
    pub stack_pointer: u64,
    pub instruction_pointer: u64,
    pub rflags: u64,
    pub cs: u16,
    pub ss: u16,
    pub ds: u16,
    pub es: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelEntryStateError {
    NullBootInfo,
    MisalignedBootInfo,
    NonCanonicalBootInfo,
    InvalidStackPointer,
    MisalignedStackPointer,
    NonCanonicalInstructionPointer,
    InvalidCodeSelector,
    InvalidDataSelector,
    InterruptsEnabled,
    DirectionFlagSet,
}

/// Return whether an address is canonical for four-level x86_64 paging.
pub const fn is_canonical_48(address: u64) -> bool {
    let upper = address >> 48;
    let sign = (address >> 47) & 1;
    (sign == 0 && upper == 0) || (sign == 1 && upper == 0xffff)
}

/// Validate the register and selector portion of the ABI v2 kernel entry state.
///
/// This does not prove that addresses are mapped or executable, that CR3 is
/// correct, or that the GDT contains the expected descriptors.
pub const fn validate_kernel_entry_state(
    state: KernelEntryState,
) -> Result<(), KernelEntryStateError> {
    const RFLAGS_IF: u64 = 1 << 9;
    const RFLAGS_DF: u64 = 1 << 10;

    if state.boot_info == 0 {
        return Err(KernelEntryStateError::NullBootInfo);
    }
    if state.boot_info % 8 != 0 {
        return Err(KernelEntryStateError::MisalignedBootInfo);
    }
    if !is_canonical_48(state.boot_info) || state.boot_info >> 47 != 0 {
        return Err(KernelEntryStateError::NonCanonicalBootInfo);
    }
    if state.stack_pointer == 0
        || !is_canonical_48(state.stack_pointer)
        || state.stack_pointer >> 47 != 0
    {
        return Err(KernelEntryStateError::InvalidStackPointer);
    }
    if state.stack_pointer % 16 != 0 {
        return Err(KernelEntryStateError::MisalignedStackPointer);
    }
    if !is_canonical_48(state.instruction_pointer) || (state.instruction_pointer >> 47) & 1 != 1 {
        return Err(KernelEntryStateError::NonCanonicalInstructionPointer);
    }
    if state.cs != KERNEL_CODE_SELECTOR {
        return Err(KernelEntryStateError::InvalidCodeSelector);
    }
    if state.ss != KERNEL_DATA_SELECTOR
        || state.ds != KERNEL_DATA_SELECTOR
        || state.es != KERNEL_DATA_SELECTOR
    {
        return Err(KernelEntryStateError::InvalidDataSelector);
    }
    if state.rflags & RFLAGS_IF != 0 {
        return Err(KernelEntryStateError::InterruptsEnabled);
    }
    if state.rflags & RFLAGS_DF != 0 {
        return Err(KernelEntryStateError::DirectionFlagSet);
    }
    Ok(())
}

/// Complete, side-effect-free preflight description for the x86_64 WBL handoff.
///
/// This validates the register contract together with the physical page-table
/// root and the WBL-owned GDT backing page. It does not load CR3, execute LGDT,
/// change segment selectors, or transfer control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelTransitionPlan {
    pub entry: KernelEntryState,
    pub page_table_root: u64,
    pub gdt_base: u64,
    pub gdt_mapped_size: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelTransitionPlanError {
    InvalidEntry(KernelEntryStateError),
    InvalidPageTableRoot,
    InvalidGdt(KernelGdtError),
}

/// Validate every address and descriptor input required by the x86_64
/// trampoline.
pub const fn validate_kernel_transition_plan(
    plan: KernelTransitionPlan,
) -> Result<(), KernelTransitionPlanError> {
    if let Err(error) = validate_kernel_entry_state(plan.entry) {
        return Err(KernelTransitionPlanError::InvalidEntry(error));
    }

    const CR3_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
    if plan.page_table_root == 0
        || plan.page_table_root & 0xfff != 0
        || plan.page_table_root & !CR3_ADDRESS_MASK != 0
    {
        return Err(KernelTransitionPlanError::InvalidPageTableRoot);
    }

    if let Err(error) =
        validate_kernel_gdt_mapping(&KERNEL_GDT, plan.gdt_base, plan.gdt_mapped_size)
    {
        return Err(KernelTransitionPlanError::InvalidGdt(error));
    }
    Ok(())
}

/// Stable byte offsets consumed by the x86_64 transition assembly.
pub const TRANSITION_CONTEXT_GDT_POINTER_OFFSET: usize = 0;
pub const TRANSITION_CONTEXT_PAGE_TABLE_ROOT_OFFSET: usize = 16;
pub const TRANSITION_CONTEXT_STACK_POINTER_OFFSET: usize = 24;
pub const TRANSITION_CONTEXT_INSTRUCTION_POINTER_OFFSET: usize = 32;
pub const TRANSITION_CONTEXT_BOOT_INFO_OFFSET: usize = 40;
pub const TRANSITION_CONTEXT_RFLAGS_OFFSET: usize = 48;
pub const TRANSITION_CONTEXT_CODE_SELECTOR_OFFSET: usize = 56;
pub const TRANSITION_CONTEXT_DATA_SELECTOR_OFFSET: usize = 58;
pub const TRANSITION_CONTEXT_SIZE: usize = 64;

/// Fixed-layout input block for the future non-returning x86_64 trampoline.
///
/// The first ten bytes are the packed LGDT operand. Six explicit padding
/// bytes place every subsequent 64-bit field at an eight-byte boundary.
/// The block and every referenced object must remain identity-mapped until
/// the trampoline has loaded the new CR3 and stopped reading this block.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct KernelTransitionContext {
    pub gdt_pointer: DescriptorTablePointer,
    _reserved_alignment: [u8; 6],
    pub page_table_root: u64,
    pub stack_pointer: u64,
    pub instruction_pointer: u64,
    pub boot_info: u64,
    pub rflags: u64,
    pub code_selector: u16,
    pub data_selector: u16,
    _reserved_tail: u32,
}

impl KernelTransitionContext {
    /// Build the assembly input block only after the complete plan is valid.
    pub const fn from_plan(plan: KernelTransitionPlan) -> Result<Self, KernelTransitionPlanError> {
        if let Err(error) = validate_kernel_transition_plan(plan) {
            return Err(error);
        }
        let gdt_pointer = match kernel_gdt_pointer(plan.gdt_base) {
            Some(pointer) => pointer,
            None => {
                return Err(KernelTransitionPlanError::InvalidGdt(
                    KernelGdtError::InvalidMappingAddress,
                ));
            }
        };
        Ok(Self {
            gdt_pointer,
            _reserved_alignment: [0; 6],
            page_table_root: plan.page_table_root,
            stack_pointer: plan.entry.stack_pointer,
            instruction_pointer: plan.entry.instruction_pointer,
            boot_info: plan.entry.boot_info,
            rflags: plan.entry.rflags,
            code_selector: plan.entry.cs,
            data_selector: plan.entry.ss,
            _reserved_tail: 0,
        })
    }
}

const _: () = assert!(
    core::mem::offset_of!(KernelTransitionContext, gdt_pointer)
        == TRANSITION_CONTEXT_GDT_POINTER_OFFSET
);
const _: () = assert!(
    core::mem::offset_of!(KernelTransitionContext, page_table_root)
        == TRANSITION_CONTEXT_PAGE_TABLE_ROOT_OFFSET
);
const _: () = assert!(
    core::mem::offset_of!(KernelTransitionContext, stack_pointer)
        == TRANSITION_CONTEXT_STACK_POINTER_OFFSET
);
const _: () = assert!(
    core::mem::offset_of!(KernelTransitionContext, instruction_pointer)
        == TRANSITION_CONTEXT_INSTRUCTION_POINTER_OFFSET
);
const _: () = assert!(
    core::mem::offset_of!(KernelTransitionContext, boot_info)
        == TRANSITION_CONTEXT_BOOT_INFO_OFFSET
);
const _: () = assert!(
    core::mem::offset_of!(KernelTransitionContext, rflags) == TRANSITION_CONTEXT_RFLAGS_OFFSET
);
const _: () = assert!(
    core::mem::offset_of!(KernelTransitionContext, code_selector)
        == TRANSITION_CONTEXT_CODE_SELECTOR_OFFSET
);
const _: () = assert!(
    core::mem::offset_of!(KernelTransitionContext, data_selector)
        == TRANSITION_CONTEXT_DATA_SELECTOR_OFFSET
);
const _: () = assert!(core::mem::size_of::<KernelTransitionContext>() == TRANSITION_CONTEXT_SIZE);
const _: () = assert!(core::mem::align_of::<KernelTransitionContext>() == 8);

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_handoff_state() -> HandoffCpuState {
        HandoffCpuState {
            cr0: (1 << 31) | (1 << 16),
            cr3: 0x1000,
            cr4: 1 << 5,
            efer: (1 << 8) | (1 << 10) | (1 << 11),
            rflags: 0x2,
            cs: 0x8,
        }
    }

    #[test]
    fn accepts_valid_handoff_cpu_state() {
        assert_eq!(validate_handoff_cpu_state(valid_handoff_state()), Ok(()));
    }

    #[test]
    fn rejects_missing_paging_and_write_protect() {
        let mut state = valid_handoff_state();
        state.cr0 &= !(1 << 31);
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::PagingDisabled)
        );
        state = valid_handoff_state();
        state.cr0 &= !(1 << 16);
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::WriteProtectDisabled)
        );
    }

    #[test]
    fn rejects_missing_pae_or_long_mode() {
        let mut state = valid_handoff_state();
        state.cr4 = 0;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::PhysicalAddressExtensionsDisabled)
        );
        state = valid_handoff_state();
        state.efer &= !(1 << 10);
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::LongModeDisabled)
        );
    }

    #[test]
    fn rejects_disabled_no_execute_enable() {
        let mut state = valid_handoff_state();
        state.efer &= !(1 << 11);
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::NoExecuteDisabled)
        );
    }

    #[test]
    fn rejects_five_level_paging_mode() {
        let mut state = valid_handoff_state();
        state.cr4 |= 1 << 12;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::FiveLevelPagingEnabled)
        );
    }

    #[test]
    fn rejects_unmasked_interrupts_direction_flag_and_nonzero_cpl() {
        let mut state = valid_handoff_state();
        state.rflags |= 1 << 9;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InterruptsEnabled)
        );
        state = valid_handoff_state();
        state.rflags |= 1 << 10;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::DirectionFlagSet)
        );
        state = valid_handoff_state();
        state.cs |= 3;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::NotRunningAtKernelPrivilege)
        );
    }

    fn valid_kernel_entry_state() -> KernelEntryState {
        KernelEntryState {
            boot_info: 0x80000,
            stack_pointer: 0x90000,
            instruction_pointer: 0xffff_ffff_8000_1000,
            rflags: 0x2,
            cs: KERNEL_CODE_SELECTOR,
            ss: KERNEL_DATA_SELECTOR,
            ds: KERNEL_DATA_SELECTOR,
            es: KERNEL_DATA_SELECTOR,
        }
    }

    #[test]
    fn accepts_valid_kernel_entry_register_contract() {
        assert_eq!(
            validate_kernel_entry_state(valid_kernel_entry_state()),
            Ok(())
        );
    }

    fn valid_kernel_transition_plan() -> KernelTransitionPlan {
        KernelTransitionPlan {
            entry: valid_kernel_entry_state(),
            page_table_root: 0x1000,
            gdt_base: 0x2000,
            gdt_mapped_size: 0x1000,
        }
    }

    #[test]
    fn accepts_complete_kernel_transition_plan() {
        assert_eq!(
            validate_kernel_transition_plan(valid_kernel_transition_plan()),
            Ok(())
        );
    }

    #[test]
    fn transition_context_has_stable_assembly_layout() {
        let context = KernelTransitionContext::from_plan(valid_kernel_transition_plan()).unwrap();
        assert_eq!(core::mem::size_of::<KernelTransitionContext>(), 64);
        assert_eq!(core::mem::align_of::<KernelTransitionContext>(), 8);
        assert_eq!(
            core::mem::offset_of!(KernelTransitionContext, gdt_pointer),
            0
        );
        assert_eq!(
            core::mem::offset_of!(KernelTransitionContext, page_table_root),
            16
        );
        assert_eq!(
            core::mem::offset_of!(KernelTransitionContext, stack_pointer),
            24
        );
        assert_eq!(
            core::mem::offset_of!(KernelTransitionContext, instruction_pointer),
            32
        );
        assert_eq!(
            core::mem::offset_of!(KernelTransitionContext, boot_info),
            40
        );
        assert_eq!(core::mem::offset_of!(KernelTransitionContext, rflags), 48);
        assert_eq!(
            core::mem::offset_of!(KernelTransitionContext, code_selector),
            56
        );
        assert_eq!(
            core::mem::offset_of!(KernelTransitionContext, data_selector),
            58
        );
        let limit = unsafe { core::ptr::addr_of!(context.gdt_pointer.limit).read_unaligned() };
        let base = unsafe { core::ptr::addr_of!(context.gdt_pointer.base).read_unaligned() };
        assert_eq!(limit, 23);
        assert_eq!(base, 0x2000);
        assert_eq!(context.page_table_root, 0x1000);
        assert_eq!(context.stack_pointer, 0x90000);
        assert_eq!(context.instruction_pointer, 0xffff_ffff_8000_1000);
        assert_eq!(context.boot_info, 0x80000);
        assert_eq!(context.rflags, 0x2);
        assert_eq!(context.code_selector, KERNEL_CODE_SELECTOR);
        assert_eq!(context.data_selector, KERNEL_DATA_SELECTOR);
    }

    #[test]
    fn transition_context_rejects_invalid_plan() {
        let mut plan = valid_kernel_transition_plan();
        plan.gdt_base = 0;
        assert!(matches!(
            KernelTransitionContext::from_plan(plan),
            Err(KernelTransitionPlanError::InvalidGdt(
                KernelGdtError::InvalidMappingAddress
            ))
        ));
    }

    #[test]
    fn rejects_invalid_transition_page_table_root() {
        let mut plan = valid_kernel_transition_plan();
        plan.page_table_root = 0;
        assert_eq!(
            validate_kernel_transition_plan(plan),
            Err(KernelTransitionPlanError::InvalidPageTableRoot)
        );
        plan = valid_kernel_transition_plan();
        plan.page_table_root += 1;
        assert_eq!(
            validate_kernel_transition_plan(plan),
            Err(KernelTransitionPlanError::InvalidPageTableRoot)
        );
    }

    #[test]
    fn rejects_invalid_transition_gdt_backing() {
        let mut plan = valid_kernel_transition_plan();
        plan.gdt_base = 0;
        assert_eq!(
            validate_kernel_transition_plan(plan),
            Err(KernelTransitionPlanError::InvalidGdt(
                KernelGdtError::InvalidMappingAddress
            ))
        );
        plan = valid_kernel_transition_plan();
        plan.gdt_mapped_size = 8;
        assert_eq!(
            validate_kernel_transition_plan(plan),
            Err(KernelTransitionPlanError::InvalidGdt(
                KernelGdtError::MappingTooSmall
            ))
        );
    }

    #[test]
    fn rejects_invalid_boot_info_and_stack_addresses() {
        let mut state = valid_kernel_entry_state();
        state.boot_info = 0;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::NullBootInfo)
        );
        state = valid_kernel_entry_state();
        state.boot_info += 1;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::MisalignedBootInfo)
        );
        state = valid_kernel_entry_state();
        state.boot_info = 0x0000_8000_0000_0000;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::NonCanonicalBootInfo)
        );
        state = valid_kernel_entry_state();
        state.stack_pointer = 0;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::InvalidStackPointer)
        );
        state = valid_kernel_entry_state();
        state.stack_pointer += 8;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::MisalignedStackPointer)
        );
    }

    #[test]
    fn rejects_invalid_entry_address_and_selectors() {
        let mut state = valid_kernel_entry_state();
        state.instruction_pointer = 0x8000;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::NonCanonicalInstructionPointer)
        );
        state = valid_kernel_entry_state();
        state.cs = 0x18;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::InvalidCodeSelector)
        );
        state = valid_kernel_entry_state();
        state.ss = 0;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::InvalidDataSelector)
        );
        state = valid_kernel_entry_state();
        state.ds = 0;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::InvalidDataSelector)
        );
        state = valid_kernel_entry_state();
        state.es = 0;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::InvalidDataSelector)
        );
    }

    #[test]
    fn rejects_enabled_interrupts_and_direction_flag_at_entry() {
        let mut state = valid_kernel_entry_state();
        state.rflags |= 1 << 9;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::InterruptsEnabled)
        );
        state = valid_kernel_entry_state();
        state.rflags |= 1 << 10;
        assert_eq!(
            validate_kernel_entry_state(state),
            Err(KernelEntryStateError::DirectionFlagSet)
        );
    }

    #[test]
    fn recognizes_four_level_canonical_address_halves() {
        assert!(is_canonical_48(0x0000_7fff_ffff_ffff));
        assert!(!is_canonical_48(0x0000_8000_0000_0000));
        assert!(is_canonical_48(0xffff_8000_0000_0000));
        assert!(is_canonical_48(0xffff_ffff_ffff_ffff));
        assert!(!is_canonical_48(0xffff_7fff_ffff_ffff));
    }

    #[test]
    fn validates_kernel_gdt_backing_mapping() {
        assert_eq!(
            validate_kernel_gdt_mapping(&KERNEL_GDT, 0x20_0000, 4096),
            Ok(())
        );
        assert_eq!(
            validate_kernel_gdt_mapping(&KERNEL_GDT, 0, 4096),
            Err(KernelGdtError::InvalidMappingAddress)
        );
        assert_eq!(
            validate_kernel_gdt_mapping(&KERNEL_GDT, 0x20_0000, 23),
            Err(KernelGdtError::MappingTooSmall)
        );
        assert_eq!(
            validate_kernel_gdt_mapping(&KERNEL_GDT, u64::MAX - 7, 4096),
            Err(KernelGdtError::InvalidMappingAddress)
        );
        assert_eq!(
            validate_kernel_gdt_mapping(&KERNEL_GDT, 0x20_0000, u64::MAX),
            Err(KernelGdtError::MappingAddressOverflow)
        );
        let mut invalid = KERNEL_GDT;
        invalid.entries[1] ^= 1 << 47;
        assert_eq!(
            validate_kernel_gdt_mapping(&invalid, 0x20_0000, 4096),
            Err(KernelGdtError::InvalidCodeDescriptor)
        );
    }

    #[test]
    fn kernel_gdt_pointer_uses_exact_table_limit_and_base() {
        let pointer = kernel_gdt_pointer(0x20_0000).unwrap();
        // Packed fields may be unaligned; read them without creating references.
        let limit = unsafe { core::ptr::addr_of!(pointer.limit).read_unaligned() };
        let base = unsafe { core::ptr::addr_of!(pointer.base).read_unaligned() };
        assert_eq!(limit, 23);
        assert_eq!(base, 0x20_0000);
        assert!(kernel_gdt_pointer(0).is_none());
        assert!(kernel_gdt_pointer(0x20_0001).is_none());
        assert!(kernel_gdt_pointer(0x0000_8000_0000_0000).is_none());
        assert!(kernel_gdt_pointer(u64::MAX - 7).is_none());
    }

    #[test]
    fn kernel_gdt_template_has_expected_selectors_and_layout() {
        assert_eq!(KERNEL_CODE_SELECTOR, 0x08);
        assert_eq!(KERNEL_DATA_SELECTOR, 0x10);
        assert_eq!(core::mem::size_of::<KernelGdt>(), 24);
        assert_eq!(core::mem::align_of::<KernelGdt>(), 8);
        assert_eq!(validate_kernel_gdt(&KERNEL_GDT), Ok(()));
    }

    #[test]
    fn kernel_gdt_validator_rejects_modified_descriptors() {
        let mut gdt = KERNEL_GDT;
        gdt.entries[0] = 1;
        assert_eq!(
            validate_kernel_gdt(&gdt),
            Err(KernelGdtError::NullDescriptorNotZero)
        );
        gdt = KERNEL_GDT;
        gdt.entries[1] ^= 1 << 47;
        assert_eq!(
            validate_kernel_gdt(&gdt),
            Err(KernelGdtError::InvalidCodeDescriptor)
        );
        gdt = KERNEL_GDT;
        gdt.entries[2] ^= 1 << 47;
        assert_eq!(
            validate_kernel_gdt(&gdt),
            Err(KernelGdtError::InvalidDataDescriptor)
        );
    }

    #[test]
    fn kernel_gdt_code_descriptor_has_exact_long_mode_attributes() {
        let code = KERNEL_GDT.entries[1];
        assert_eq!(code & 0xffff, 0xffff, "code limit low");
        assert_eq!((code >> 16) & 0xffff, 0, "code base low");
        assert_eq!((code >> 32) & 0xff, 0, "code base middle");
        assert_eq!((code >> 40) & 0xff, 0x9a, "present ring-0 executable code");
        assert_eq!((code >> 48) & 0xf, 0xf, "code limit high");
        assert_eq!((code >> 52) & 0xf, 0xa, "G=1, D=0, L=1, AVL=0");
        assert_eq!(code >> 56, 0, "code base high");
        assert_eq!(validate_kernel_gdt(&KERNEL_GDT), Ok(()));
    }

    #[test]
    fn kernel_gdt_data_descriptor_has_exact_flat_ring_zero_attributes() {
        let data = KERNEL_GDT.entries[2];
        assert_eq!(data & 0xffff, 0xffff, "data limit low");
        assert_eq!((data >> 16) & 0xffff, 0, "data base low");
        assert_eq!((data >> 32) & 0xff, 0, "data base middle");
        assert_eq!((data >> 40) & 0xff, 0x92, "present ring-0 writable data");
        assert_eq!((data >> 48) & 0xf, 0xf, "data limit high");
        assert_eq!((data >> 52) & 0xf, 0xc, "G=1, D=1, L=0, AVL=0");
        assert_eq!(data >> 56, 0, "data base high");
        assert_eq!(validate_kernel_gdt(&KERNEL_GDT), Ok(()));
    }

    #[test]
    fn kernel_gdt_validator_rejects_each_changed_code_attribute() {
        // P, DPL, S, executable/readable type, L, D/B, G, and base/limit
        // bits are all part of the fixed ABI descriptor contract.
        let changed_bits = [
            1u64 << 47, // Present
            1u64 << 45, // DPL
            1u64 << 44, // Descriptor type (S)
            1u64 << 43, // Executable type
            1u64 << 53, // Long mode
            1u64 << 54, // Default operand size
            1u64 << 55, // Granularity
            1u64 << 32, // Base
            1u64 << 48, // Limit
        ];
        let mut index = 0;
        while index < changed_bits.len() {
            let mut gdt = KERNEL_GDT;
            gdt.entries[1] ^= changed_bits[index];
            assert_eq!(
                validate_kernel_gdt(&gdt),
                Err(KernelGdtError::InvalidCodeDescriptor)
            );
            index += 1;
        }
    }

    #[test]
    fn kernel_gdt_validator_rejects_each_changed_data_attribute() {
        let changed_bits = [
            1u64 << 47, // Present
            1u64 << 45, // DPL
            1u64 << 44, // Descriptor type (S)
            1u64 << 41, // Writable data type
            1u64 << 55, // Granularity
            1u64 << 54, // Default operand size
            1u64 << 53, // Long mode (reserved for data segment)
            1u64 << 32, // Base
            1u64 << 48, // Limit
        ];
        let mut index = 0;
        while index < changed_bits.len() {
            let mut gdt = KERNEL_GDT;
            gdt.entries[2] ^= changed_bits[index];
            assert_eq!(
                validate_kernel_gdt(&gdt),
                Err(KernelGdtError::InvalidDataDescriptor)
            );
            index += 1;
        }
    }

    #[test]
    fn accepts_code_selector_within_gdt_bounds() {
        let state = DescriptorTableState {
            base: 0x1000,
            limit: 0x17,
            cs: 0x8,
            ss: 0x10,
            ds: 0x10,
            es: 0x10,
        };
        assert_eq!(validate_descriptor_table_state(state), Ok(()));
    }

    #[test]
    fn rejects_invalid_code_selector_and_gdt_bounds() {
        let mut state = DescriptorTableState {
            base: 0x1000,
            limit: 0x17,
            cs: 0x8,
            ss: 0x10,
            ds: 0x10,
            es: 0x10,
        };
        state.cs = 0;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::NullCodeSelector)
        );
        state.cs = 0x0c;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::CodeSelectorUsesLdt)
        );
        state.cs = 0x0b;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::CodeSelectorPrivilegeMismatch)
        );
        state.cs = 0x18;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::CodeDescriptorOutsideTable)
        );
        state.cs = 0x8;
        state.base = u64::MAX;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::DescriptorTableAddressOverflow)
        );
    }

    #[test]
    fn validates_stack_and_data_selectors_against_gdt_bounds() {
        let mut state = DescriptorTableState {
            base: 0x1000,
            limit: 0x17,
            cs: 0x8,
            ss: 0x10,
            ds: 0,
            es: 0x10,
        };
        assert_eq!(validate_descriptor_table_state(state), Ok(()));

        state.ss = 0;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::NullStackSelector)
        );
        state.ss = 0x14;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::StackSelectorUsesLdt)
        );
        state.ss = 0x13;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::StackSelectorPrivilegeMismatch)
        );
        state.ss = 0x18;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::StackDescriptorOutsideTable)
        );

        state.ss = 0x10;
        state.ds = 0x14;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::DataSelectorUsesLdt)
        );
        state.ds = 0x18;
        assert_eq!(
            validate_descriptor_table_state(state),
            Err(DescriptorTableStateError::DataDescriptorOutsideTable)
        );
    }

    #[test]
    fn exception_stub_frame_structures_match_documented_offsets() {
        assert_eq!(core::mem::size_of::<ExceptionStubFramePrefix>(), 40);
        assert_eq!(core::mem::align_of::<ExceptionStubFramePrefix>(), 8);
        assert_eq!(
            core::mem::offset_of!(ExceptionStubFramePrefix, vector),
            EXCEPTION_FRAME_VECTOR_OFFSET
        );
        assert_eq!(
            core::mem::offset_of!(ExceptionStubFramePrefix, error_code),
            EXCEPTION_FRAME_ERROR_CODE_OFFSET
        );
        assert_eq!(
            core::mem::offset_of!(ExceptionStubFramePrefix, instruction_pointer),
            EXCEPTION_FRAME_RIP_OFFSET
        );
        assert_eq!(
            core::mem::offset_of!(ExceptionStubFramePrefix, code_segment),
            EXCEPTION_FRAME_CS_OFFSET
        );
        assert_eq!(
            core::mem::offset_of!(ExceptionStubFramePrefix, rflags),
            EXCEPTION_FRAME_RFLAGS_OFFSET
        );
        assert_eq!(core::mem::size_of::<ExceptionStubStackSwitchFrame>(), 16);
        assert_eq!(EXCEPTION_FRAME_OLD_RSP_OFFSET, EXCEPTION_FRAME_PREFIX_SIZE);
        assert_eq!(
            EXCEPTION_FRAME_OLD_SS_OFFSET,
            EXCEPTION_FRAME_PREFIX_SIZE + 8
        );
        assert_eq!(
            EXCEPTION_FRAME_STACK_SWITCH_SIZE,
            EXCEPTION_FRAME_PREFIX_SIZE + 16
        );
    }

    #[test]
    fn exception_stub_layout_handles_error_codes_and_stack_switches() {
        let no_error_same_privilege = exception_stub_frame_layout(3, 0x08, 0).unwrap();
        assert!(!no_error_same_privilege.has_error_code);
        assert!(!no_error_same_privilege.has_stack_switch_tail);
        assert_eq!(no_error_same_privilege.size, 40);

        let error_same_privilege = exception_stub_frame_layout(14, 0x08, 0).unwrap();
        assert!(error_same_privilege.has_error_code);
        assert!(!error_same_privilege.has_stack_switch_tail);
        assert_eq!(error_same_privilege.size, 40);

        let no_error_privilege_change = exception_stub_frame_layout(3, 0x1b, 0).unwrap();
        assert!(!no_error_privilege_change.has_error_code);
        assert!(no_error_privilege_change.has_stack_switch_tail);
        assert_eq!(no_error_privilege_change.size, 56);

        let error_ist_switch = exception_stub_frame_layout(14, 0x08, 1).unwrap();
        assert!(error_ist_switch.has_error_code);
        assert!(error_ist_switch.has_stack_switch_tail);
        assert_eq!(error_ist_switch.size, 56);

        assert_eq!(exception_stub_frame_layout(32, 0x08, 0), None);
        assert_eq!(exception_stub_frame_layout(14, 0x08, 8), None);
    }

    #[test]
    fn exception_error_code_metadata_matches_architectural_vectors() {
        let error_code_vectors = [8, 10, 11, 12, 13, 14, 17, 21, 29, 30];
        let mut vector = 0u8;
        while vector < X86_EXCEPTION_VECTOR_COUNT {
            let mut expected = false;
            let mut index = 0;
            while index < error_code_vectors.len() {
                if vector == error_code_vectors[index] {
                    expected = true;
                }
                index += 1;
            }
            assert_eq!(exception_vector_has_error_code(vector), Some(expected));
            vector += 1;
        }
        assert_eq!(exception_vector_has_error_code(32), None);
        assert_eq!(exception_vector_has_error_code(u8::MAX), None);
    }

    #[test]
    fn idt_constructor_preserves_invalid_ist_bits_for_validation() {
        let gate = IdtGate::new(0xffff_ffff_8000_1000, 0x8e, 0x08);
        assert_eq!(gate.ist, 0x08);
        assert_eq!(validate_idt_gate(gate), Err(IdtGateError::InvalidIstIndex));
    }

    #[test]
    fn idt_gate_layout_matches_ia32e_descriptor_size() {
        assert_eq!(core::mem::size_of::<IdtGate>(), 16);
        assert_eq!(core::mem::align_of::<IdtGate>(), 1);
        assert_eq!(IDT_ENTRY_COUNT * core::mem::size_of::<IdtGate>(), 4096);
    }

    #[test]
    fn validates_kernel_interrupt_and_trap_gates() {
        let interrupt = IdtGate::new(0xffff_ffff_8000_1000, 0x8e, 0);
        assert_eq!(interrupt.handler_address(), 0xffff_ffff_8000_1000);
        assert_eq!(validate_idt_gate(interrupt), Ok(()));
        let trap = IdtGate::new(0xffff_ffff_8000_2000, 0x8f, 7);
        assert_eq!(trap.ist & 0x7, 7);
        assert_eq!(validate_idt_gate(trap), Ok(()));
    }

    #[test]
    fn rejects_invalid_idt_gate_fields() {
        let mut gate = IdtGate::new(0xffff_ffff_8000_1000, 0x8e, 0);
        gate.selector = KERNEL_DATA_SELECTOR;
        assert_eq!(
            validate_idt_gate(gate),
            Err(IdtGateError::InvalidCodeSelector)
        );
        gate = IdtGate::new(0xffff_ffff_8000_1000, 0x8e, 0);
        gate.attributes = 0xee;
        assert_eq!(
            validate_idt_gate(gate),
            Err(IdtGateError::InvalidGateAttributes)
        );
        gate = IdtGate::new(0xffff_ffff_8000_1000, 0x8e, 0);
        gate.reserved = 1;
        assert_eq!(
            validate_idt_gate(gate),
            Err(IdtGateError::ReservedBitsNotZero)
        );
        gate = IdtGate::new(0xffff_ffff_8000_1000, 0x8e, 0);
        gate.ist = 0x80;
        assert_eq!(validate_idt_gate(gate), Err(IdtGateError::InvalidIstIndex));
    }

    #[test]
    fn rejects_noncanonical_and_low_half_idt_handlers() {
        let gate = IdtGate::new(0x0000_8000_0000_0000, 0x8e, 0);
        assert_eq!(
            validate_idt_gate(gate),
            Err(IdtGateError::NonCanonicalHandler)
        );
        let gate = IdtGate::new(0x0000_0000_8000_1000, 0x8e, 0);
        assert_eq!(
            validate_idt_gate(gate),
            Err(IdtGateError::HandlerNotInKernelHalf)
        );
    }

    #[test]
    fn validates_complete_idt_pointer_range() {
        let pointer = interrupt_descriptor_table_pointer(0x20_0000, 4096).unwrap();
        let limit = pointer.limit;
        let base = pointer.base;
        assert_eq!(limit, 4095);
        assert_eq!(base, 0x20_0000);
        assert!(interrupt_descriptor_table_pointer(0x20_0008, 4096).is_none());
        assert!(interrupt_descriptor_table_pointer(0x20_0000, 4095).is_none());
        assert!(interrupt_descriptor_table_pointer(0, 4096).is_none());
        assert!(interrupt_descriptor_table_pointer(u64::MAX - 7, 4096).is_none());
    }

    #[test]
    fn architecture_identifier_is_x86_64() {
        assert_eq!(ARCHITECTURE_ID, 1);
    }

    #[test]
    fn validates_active_cr3_root_against_built_root() {
        let state = valid_handoff_state();
        assert_eq!(validate_handoff_page_table_root(state, 0x1000), Ok(()));
        assert_eq!(
            validate_handoff_page_table_root(state, 0x2000),
            Err(HandoffCpuStateError::PageTableRootMismatch)
        );
        assert_eq!(
            validate_handoff_page_table_root(state, 0x1001),
            Err(HandoffCpuStateError::InvalidPageTableRoot)
        );
        assert_eq!(
            validate_handoff_page_table_root(state, 0),
            Err(HandoffCpuStateError::InvalidPageTableRoot)
        );
    }

    #[test]
    fn root_validation_rejects_unsupported_cpu_paging_state() {
        let mut state = valid_handoff_state();
        state.cr4 |= 1 << 17;
        assert_eq!(
            validate_handoff_page_table_root(state, 0x1000),
            Err(HandoffCpuStateError::UnsupportedPageTableMode)
        );

        state = valid_handoff_state();
        state.cr3 |= 1;
        assert_eq!(
            validate_handoff_page_table_root(state, 0x1000),
            Err(HandoffCpuStateError::InvalidPageTableRoot)
        );

        state = valid_handoff_state();
        state.cr4 &= !(1 << 5);
        assert_eq!(
            validate_handoff_page_table_root(state, 0x1000),
            Err(HandoffCpuStateError::PhysicalAddressExtensionsDisabled)
        );
    }

    #[test]
    fn rejects_pcide_and_reserved_cr3_bits() {
        let mut state = valid_handoff_state();
        state.cr4 |= 1 << 17;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::UnsupportedPageTableMode)
        );
        state = valid_handoff_state();
        state.cr3 |= 1;
        assert_eq!(
            validate_handoff_cpu_state(state),
            Err(HandoffCpuStateError::InvalidPageTableRoot)
        );
    }
}

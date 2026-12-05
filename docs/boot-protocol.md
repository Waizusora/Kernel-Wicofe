# WBL boot protocol — ABI v2

Status: normative design contract for Milestone 1 and the implementation
baseline for Milestone 2. The UEFI execution path is not yet complete.
MUST, MUST NOT, SHOULD, and MAY describe requirements for WBL and the kernel.

## 1. Supported execution targets

- Firmware interface: UEFI 2.x, x86-64 and AArch64.
- Kernel image: ELF64, little-endian, ET_EXEC.
- x86-64 machine: EM_X86_64 (62).
- AArch64 machine: EM_AARCH64 (183).
- Kernel page size and loader allocation granularity: 4 KiB.
- Kernel physical allocation base and linked virtual base: 2 MiB aligned.
- WBL MUST reject an ELF class, byte order, machine, type, or program-header
  layout that does not match the active architecture.

Fixed linked virtual bases:

| Architecture | Kernel virtual base |
| --- | --- |
| x86-64 | 0xffffffff80000000 |
| AArch64 | 0xffff000000000000 |

The first PT_LOAD segment MUST begin at the architecture's fixed kernel
virtual base. The image span is the interval from that base to the highest
byte covered by PT_LOAD segments. WBL allocates one contiguous physical span,
zeroes it, and copies each loadable segment to the offset corresponding to
p_vaddr relative to the fixed base. p_paddr is ignored. WBL MUST reject
segments outside the image span, arithmetic overflow, invalid alignment,
overlapping load segments, writable-executable segments, and an entry point
not contained in an executable PT_LOAD segment. p_filesz MUST NOT exceed
p_memsz; the zero-filled tail represents BSS.

WBL MUST validate ELF headers and all program-header bounds before allocating
or copying. It MUST NOT interpret section headers as load instructions.
Dynamic linking, ET_DYN, relocations, kernel modules, and compressed images
are out of scope for ABI v2.

## 2. BootInfo ABI v2

Canonical definitions are in bootloader/common/src/lib.rs.

- Magic: 0x5749434f46454249.
- Version: 2.
- BootInfo size: 88 bytes; alignment: 8 bytes.
- MemoryRegion size: 24 bytes; alignment: 8 bytes.
- All fields are fixed-width integers. Addresses are integer addresses, never
  Rust pointers, usize, Rust enums, or bool.
- struct_size MUST equal 88 for version 2. Unknown versions are rejected.
- flags and reserved MUST be zero.
- memory_map_entry_size MUST equal 24. The array MUST contain at least one
  entry; its address MUST be nonzero and 8-byte aligned; its count MUST match.
- The map MUST be sorted by ascending physical address, page aligned,
  non-empty, non-overlapping, and free of address arithmetic overflow.
- Unknown memory kinds or attribute bits MUST be rejected by an ABI v2 kernel.

BootInfo fields:

| Field | Meaning |
| --- | --- |
| magic, version, struct_size | Identify and size the ABI |
| architecture | 1 x86-64, 2 AArch64 |
| flags, reserved | Must be zero in v2 |
| memory_map_address | Physical address of canonical region array |
| memory_map_entries | Number of regions |
| memory_map_entry_size | Bytes per region |
| kernel_physical_base | Physical base of contiguous kernel image |
| kernel_virtual_base | Fixed linked virtual base |
| kernel_image_size | Span of loaded image |
| kernel_entry | Virtual ELF entry point |
| acpi_rsdp_address | Physical ACPI RSDP address, or zero |

MemoryRegion fields are physical_start (u64), length (u64), kind (u32),
and attributes (u32). Kinds are project-defined: 1 usable, 2 reserved,
3 ACPI reclaim, 4 ACPI NVS, 5 MMIO, 6 framebuffer, 7 bootloader reclaim,
8 kernel, 9 boot information, and 10 firmware runtime. They are not numeric
aliases for UEFI EFI_MEMORY_TYPE values.

Attribute bits: write-back (bit 0), write-through (bit 1), write-combining
(bit 2), uncached (bit 3), and firmware-runtime (bit 4). Cacheability bits
are mutually exclusive. Runtime is independent and requires the region to
remain reserved. WBL translates UEFI attributes into this canonical
vocabulary; it MUST NOT copy an EFI_MEMORY_DESCRIPTOR into the ABI array.

## 3. Ownership and lifetime

Before ExitBootServices, WBL owns every allocation it makes. After a
successful ExitBootServices:

- Firmware boot services are unavailable; WBL MUST NOT call boot services.
- The kernel owns the loaded image, initial page tables, BootInfo, and
  canonical memory-map allocation.
- The kernel MUST treat USABLE as the only immediately allocatable kind.
- BOOTLOADER_RECLAIM becomes reusable only after the kernel has copied and
  validated all handoff data and no longer needs loader-owned data.
- ACPI_RECLAIM becomes reusable only after the kernel has parsed and retained
  required ACPI structures.
- ACPI_NVS, MMIO, FRAMEBUFFER, FIRMWARE_RUNTIME, and RESERVED remain
  unavailable to the general physical allocator.
- KERNEL and BOOT_INFO remain reserved for their live objects.
- The kernel MUST validate addresses and lengths before dereferencing them.

WBL MUST classify every physical range exactly once. Adjacent regions with
identical kind and attributes SHOULD be coalesced. Any overlap or unclassified
range is a loader error; WBL MUST fail closed rather than mark uncertain
memory as usable.

## 4. UEFI memory map and ExitBootServices

WBL obtains the final map using GetMemoryMap and passes a translated,
project-defined MemoryRegion array to the kernel.

1. WBL obtains the required map size and descriptor size.
2. It allocates a map buffer with additional capacity for at least eight
   descriptors, then calls GetMemoryMap again.
3. It records MapKey and immediately calls ExitBootServices(ImageHandle,
   MapKey). No allocation, protocol call, firmware logging, or other
   boot-service operation may occur between successful GetMemoryMap and
   ExitBootServices calls.
4. If ExitBootServices returns EFI_INVALID_PARAMETER, the map key is stale.
   WBL MUST reacquire the map and retry. It MUST NOT reuse the stale key.
5. If the map no longer fits, WBL allocates a larger buffer and repeats the
   complete map acquisition sequence.
6. Retries are bounded to eight attempts. Exhaustion or any other error
   terminates boot; there is no unsafe fallback.
7. After ExitBootServices succeeds, WBL MUST make no further boot-service
   calls. Runtime services are outside this ABI's initial scope.

All memory needed for the final handoff—including translated map, BootInfo,
kernel image, and page tables—MUST be allocated before final map acquisition.
The final map must describe those allocations with their correct reserved
kinds. Map-buffer growth must not require firmware services after exit.

## 5. Common handoff invariants

- CPU is executing at the kernel's linked virtual entry address.
- Kernel image and handoff data are mapped and accessible.
- A 4 KiB translation granule and 48-bit virtual address regime are used.
- Kernel entry is executable; data mappings are non-executable where supported.
- Initial page tables remain valid until the kernel explicitly replaces them.
- Handoff is non-returning. Returning from kernel entry is undefined.
- Interrupts are masked at entry. Kernel installs its own exception and
  interrupt handling before unmasking them.
- Kernel MUST NOT assume firmware console or device protocols remain usable.

## 6. x86-64 entry state

WBL enters in 64-bit long mode at CPL 0:

- RIP: kernel_entry.
- RDI: virtual address of BootInfo.
- RSP: 16-byte aligned, pointing to a reserved mapped bootstrap stack.
- RFLAGS.IF = 0 and RFLAGS.DF = 0.
- CR0.PG = 1, CR0.WP = 1, CR4.PAE = 1, and EFER.LME = 1.
- CR3 references WBL-owned initial page tables using four-level paging.
- Kernel image, bootstrap stack, BootInfo, and memory map are mapped.
- CS MUST equal the WBL GDT ring-0 64-bit code selector `0x08`.
- SS, DS, and ES MUST equal the flat ring-0 data selector `0x10`.
- RDI MUST contain the nonzero, 8-byte-aligned low-canonical virtual address of BootInfo.
- RSP MUST be a nonzero, 16-byte-aligned low-canonical address at the top of the mapped bootstrap stack.
- RIP MUST be the high-canonical linked kernel entry address.
- No general-purpose register other than RDI carries ABI data.

The WBL-owned x86-64 GDT template contains exactly three 8-byte entries:
a zero null descriptor, a present ring-0 executable/readable code descriptor
with L=1 and D=0, and a present ring-0 writable data descriptor with L=0.
Both non-null descriptors use base zero and a 4 GiB effective limit
(limit=0xffff with G=1). WBL allocates a dedicated page for this template,
copies the exact 24-byte table into it, and validates the copied descriptors
and the complete backing-page range before adding that page as a read-only
identity mapping. The LGDT operand is checked independently for alignment,
low-canonical address range, and exact table limit. The GDT is prepared but
not loaded: the current UEFI path does not execute LGDT or reload CS/SS/DS/ES.

The x86-64 architecture crate defines a 64-byte, 8-byte-aligned
`KernelTransitionContext` as the fixed input block for the future
non-returning trampoline. Its byte layout is:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 10 | packed LGDT operand (limit, then base) |
| 10 | 6 | zeroed alignment padding |
| 16 | 8 | page-table root physical address for CR3 |
| 24 | 8 | bootstrap stack pointer |
| 32 | 8 | kernel entry instruction pointer |
| 40 | 8 | BootInfo virtual address |
| 48 | 8 | RFLAGS value (IF and DF clear) |
| 56 | 2 | kernel code selector |
| 58 | 2 | kernel data selector |
| 60 | 4 | zeroed reserved tail |

Compile-time offset/size assertions and host unit tests bind this layout to
its published constants. The context constructor accepts only a validated
transition plan and initializes all reserved bytes to zero. The context,
trampoline code, GDT, current firmware stack, new bootstrap stack, page-table
pool, kernel entry, and BootInfo must remain reachable through the identity
mappings until the trampoline no longer needs their old-address references.
This data structure does not implement or execute the trampoline and does not
authorize changing CR3 or the active stack.

The architecture crate defines the 16-byte IA-32e IDT gate layout and pure
validators for present ring-0 interrupt/trap gates, kernel-half canonical
handler addresses, the kernel code selector, IST index, and reserved bits.
The gate constructor preserves the supplied IST byte so malformed reserved
bits remain detectable instead of being silently masked. A separate exception
metadata helper identifies the vectors for which the processor pushes an
error-code slot: 8, 10–14, 17, 21, 29, and 30. Vector 29 denotes #VC on
processors implementing it. Vectors outside 0–31 are not exceptions.

The architecture crate also specifies the common exception-stub frame prefix:
64-bit vector, normalized 64-bit error-code slot, RIP, CS, and RFLAGS at byte
offsets 0, 8, 16, 24, and 32. Stubs for vectors without a hardware error code
must synthesize a zero slot; vectors with a hardware error code must preserve
the CPU-provided value. The prefix is 40 bytes. When the CPU switches stacks
because CPL changes or the gate uses a nonzero IST index, the processor also
pushes old RSP and SS, extending the normalized frame to 56 bytes. The layout
helper reports whether that tail exists; consumers MUST NOT read it when the
helper reports no stack switch. These definitions do not implement assembly
stubs, save general-purpose registers, establish call-stack alignment, or
authorize loading the IDT.


### x86-64 exception register-save frame (design contract)

The architecture crate defines a 120-byte, 8-byte-aligned general-purpose
register frame for a future common exception stub. It contains all 15
general-purpose registers except RSP. Its memory order is R15, R14, R13, R12,
R11, R10, R9, R8, RBP, RDI, RSI, RDX, RCX, RBX, RAX; this corresponds to
pushing RAX through R15 in the reverse order documented by the type. The
normalized exception frame begins immediately after this register area, at
offset 120 from the register-frame base. RSP is not a duplicate field: the
current stack position is available from the frame pointer, while the
processor-saved old RSP/SS tail exists only on a privilege or IST stack switch.

This is a layout contract only. The kernel cross-check target is
`x86_64-unknown-none`. Rust documents that target's `extern "C"` as System V
AMD64, without a red zone, and its default code generation disables MMX/SSE
and floating-point/vector registers. The exception module records the
16-byte pre-CALL stack alignment and provides a pure helper to calculate
temporary downward padding for any current RSP residue. After CALL pushes the
return address, the Rust callee observes RSP modulo 16 equal to 8. The stub
must retain the original exception-frame pointer independently and remove
temporary padding before restoring the saved frame. It must also execute
CLD before entering Rust; IRETQ restores the interrupted RFLAGS, including
the original DF state.

These guarantees apply to code compiled for `x86_64-unknown-none`; the
`x86_64-unknown-uefi` target is not the kernel exception-handler target.
Any future target-feature opt-in, SIMD/FPU inline assembly, or separately
compiled handler must be audited independently. The current kernel build
baseline avoids compiler-generated SIMD/FPU instructions, so saving GPRs
alone is sufficient for the compiler-generated integer-only handler path.
Before introducing user mode, enabling SIMD/FPU in kernel code, or calling
code that can use that state, the kernel must add a defined XSAVE/FXSAVE
ownership and save/restore policy. No exception assembly stub, Rust handler,
IDT load, or interrupt unmasking is introduced by this stage.

The complete fixed exception frame is 160 bytes: the 120-byte GPR
save area followed by the 40-byte normalized exception prefix. When a
privilege or IST stack switch occurs, the optional 16-byte old-RSP/SS tail
extends it to 176 bytes. The architecture crate publishes byte offsets for
every saved GPR and normalized exception field, tied to the repr(C) structures
and covered by unit tests. This metadata is intended for future assembly
stubs; it does not implement those stubs or authorize loading the IDT. The
crate also validates the complete 256-entry (4 KiB) IDT backing range and
its LIDT operand. This is descriptor preparation only: no IDT is allocated or
loaded, no exception handler is installed, and no interrupt is unmasked.
Kernel MUST establish its own GDT, IDT, and page-table policy before relying
on firmware-created descriptor state. The initial stack is temporary and
must be replaced during early initialization.

The architecture crate exposes a pure validator for these register, selector,
canonical-address, and alignment requirements. It does not prove mapping
presence, executable permissions, CR3 contents, or GDT descriptor contents.

## 7. AArch64 entry state

WBL enters at EL1 in AArch64 state:

- PC: kernel_entry.
- x0: virtual address of BootInfo.
- SP: 16-byte aligned bootstrap stack.
- PSTATE.DAIF: all four exception classes masked.
- SCTLR_EL1.M = 1 and SCTLR_EL1.EE = 0 (EL1 data accesses are little-endian); translation uses 4 KiB granules and a 48-bit VA regime.
- TTBR0_EL1, TTBR1_EL1, TCR_EL1, and MAIR_EL1 describe WBL-owned initial
  page tables and memory attributes.
- Kernel image, bootstrap stack, BootInfo, and memory map are mapped.
- No general-purpose register other than x0 carries ABI data.

WBL performs required data-cache clean and instruction-cache synchronization
for the loaded image before branching. Kernel installs its own exception
vectors and establishes its memory-attribute and translation policy before
relying on initial tables. Entry at EL2 is not supported by ABI v2; WBL must
transition to EL1 or fail.

## 8. Validation and failure policy

Kernel validates magic, version, exact structure size, architecture, reserved
fields, map metadata, map ordering and ranges, kernel image bounds, entry
bounds, and optional ACPI pointer alignment before using the data. The complete
physical kernel image range MUST be covered by memory-map entries classified as
`KERNEL`; a partially reserved or `USABLE` image is rejected before allocator
construction. The complete backing range named by `memory_map_address` and
`memory_map_entries` MUST be covered by `BOOT_INFO` entries, so the kernel's
canonical memory-map storage cannot be returned by its frame allocator. The physical range `[boot_info_physical_address, boot_info_physical_address + sizeof(BootInfo))` MUST also be covered by `BOOT_INFO` entries. Kernel validation receives this physical address as an explicit argument, separate from the mapped Rust reference; it MUST NOT infer physical placement from a virtual pointer. The
 The early bitmap allocator's backing slice MUST be physically contained in the reserved `KERNEL` or `BOOT_INFO` region; the caller passes its physical base separately from the Rust slice reference. It MUST NOT reside in `USABLE` memory, because the allocator could otherwise allocate its own metadata.
host-side validator checks metadata and an already-accessible map slice; it
does not make an arbitrary physical address safe to dereference.

Malformed or unsupported handoff data is a fatal boot error. Kernel MUST NOT
continue with guessed addresses, partially accepted maps, or assumed
architecture.

## 9. Explicitly out of scope

ABI v2 does not standardize framebuffer geometry, SMP topology, entropy,
SMBIOS, device-tree handoff, runtime-service access, IOMMU state, hibernation,
secure-boot policy, or kernel command-line encoding. These require separate
versioned extensions and must not be placed in reserved fields.

## 10. UEFI application artifact status

The WBL UEFI application locates the filesystem on the same device from
which the firmware loaded the application, opens \EFI\WICOFE\KERNEL.ELF,
and reads it into a bounded UEFI pool allocation. The file size must be
nonzero and no larger than 64 MiB. WBL validates the ELF64 ET_EXEC headers
and PT_LOAD layout for the active architecture using the shared no_std ELF
parser.

WBL then allocates a contiguous physical span with a 2 MiB-aligned base,
bounded to 512 MiB plus alignment slack. The span is zeroed before PT_LOAD
file bytes are copied to their virtual-address-relative offsets; the zeroed
remainder of each segment supplies BSS. Unused prefix and suffix pages are
released when possible. The temporary file buffer and file handles are
released after the copy.

WBL allocates a separate UEFI page-table pool and invokes the
architecture-specific builder for the kernel PT_LOAD mappings. The pool is
retained on success, identity-mapped read/write and non-executable, and its
root physical address and used table count are recorded internally. WBL also
plans identity mappings for its loaded PE image with section-derived
permissions, the active firmware stack, BootInfo and canonical memory-map
storage, and a dedicated 64 KiB bootstrap stack. The bootstrap stack
allocation includes a 4 KiB guard page at its low-address end; only the
usable stack pages are mapped read/write and non-executable. The guard page
is deliberately omitted from the mapping plan.

The UEFI Boot Services table declaration includes the correctly positioned
ExitBootServices entry, but WBL does not call it yet. The page tables remain
inactive: WBL does not load CR3, program AArch64 MAIR/TCR/TTBR state, switch
to the bootstrap stack, or branch to the kernel. The memory map is refreshed
after current allocations, but this is not yet the final GetMemoryMap /
ExitBootServices transaction. Consequently, the kernel handoff is not
operational. A successful CI build proves PE/COFF compilation only; it does
not prove execution on firmware or QEMU.

The x86-64 and AArch64 architecture crates expose read-only CPU-state
capture primitives and pure validators for the ABI v2 kernel-entry state.
WBL invokes a separate firmware preflight after page-table preparation:

- x86-64 capture verifies that firmware is executing at CPL 0 with paging,
  PAE, and long mode active. The descriptor-table preflight checks that CS
  and SS reference in-bounds GDT entries, that SS is a ring-0 selector, and
  that each non-null DS/ES selector references an in-bounds GDT entry. Null
  DS/ES selectors are accepted; LDT selectors are rejected because WBL does
  not capture or validate LDTR state. Descriptor contents are not decoded.
  Firmware interrupt or direction-flag state is not required to match the
  kernel-entry ABI.
- AArch64 capture requires firmware to be executing in AArch64 state at EL1
  before reading EL1-only registers. EL2 firmware is rejected; an EL2-to-EL1
  transition is not implemented.
- Neither preflight changes control registers, translation registers,
  exception masks, active page tables, or the active stack.

These checks establish only that the current firmware execution environment
is within the supported preflight envelope. They do not establish the ABI v2
kernel-entry state. WBL still does not activate the prepared page tables,
program the final architecture state, switch to the bootstrap stack, perform
the final GetMemoryMap / ExitBootServices transaction, or branch to the
kernel. The handoff remains non-operational.


### x86-64 complete exception frame (design contract)

The architecture crate models the complete fixed portion of the future common
exception frame as a C-layout structure. From the frame base, the 15-register
save area occupies bytes 0–119; the normalized exception prefix starts at
byte 120. Its fields are vector at 120, error code at 128, RIP at 136, CS at
144, and RFLAGS at 152. The fixed frame is 160 bytes and is 8-byte aligned.

When the processor changes stacks because of a CPL transition or a nonzero
IST selection, old RSP and SS follow the fixed frame at offsets 160 and 168,
respectively, producing a 176-byte extended frame. The extended structure is
a distinct type: code handling a same-CPL, non-IST exception MUST NOT read
the optional tail. The frame types and offset tests specify the expected
memory representation only; they do not claim that a stub currently creates
these frames or that the IDT is installed.

The intended normalization sequence remains: an entry stub supplies a zero
error-code slot for vectors without a hardware error code, preserves the
hardware error code for vectors that have one, supplies the vector slot, and
saves GPRs in the documented reverse-push order. The eventual assembly
implementation MUST be checked against these byte offsets and must preserve
the original frame pointer across temporary call-stack alignment.

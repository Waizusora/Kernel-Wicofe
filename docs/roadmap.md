# Development roadmap

## Milestone 0 — repository foundation

- [x] MPL-2.0 license.
- [x] Rust workspace and stable toolchain configuration.
- [x] Initial WBL/kernel handoff data structures.
- [x] x86_64 and AArch64 crate boundaries.
- [x] CI format, host test, lint, and four-target compile checks.

## Milestone 1 — boot protocol specification

- [x] Define ELF64 ET_EXEC format, architecture IDs, and fixed load-address policy.
- [x] Specify versioned BootInfo ABI v2 and canonical memory-map types.
- [x] Specify memory ownership and UEFI ExitBootServices retry behavior.
- [x] Define x86-64 and AArch64 entry register, stack, paging, and interrupt state.
- [x] Add host-side ABI layout and malformed-handoff validation tests.

## Milestone 2 — UEFI WBL execution path

### 2A — image loading and mapping preparation

- [x] Add architecture-neutral UEFI application entry point and PE/COFF build targets.
- [x] Enumerate firmware protocols and load a kernel image from a defined filesystem.
- [x] Implement bounds-checked ELF64 ET_EXEC validation for x86-64 and AArch64.
- [x] Allocate a 2 MiB-aligned physical image span and copy validated PT_LOAD data.
- [x] Plan page-aligned PT_LOAD mappings with ELF-derived permissions.
- [x] Build and validate inactive x86_64 and AArch64 translation tables.
- [x] Include identity mappings for the WBL image, active firmware stack, BootInfo,
  canonical memory map, page-table pool, and dedicated bootstrap stack.
- [x] Reserve the bootstrap-stack guard page as unmapped.
- [x] Validate mapping coverage and required permissions for the kernel entry.

### 2B — architecture transition (in progress)

- [x] Add a side-effect-free x86_64 transition-plan preflight covering the
  kernel entry register contract, four-level page-table root address, and
  WBL-owned GDT backing page. This validates inputs only; it does not execute
  LGDT, load CR3, switch stacks, or transfer control.
- [x] Freeze and test the 64-byte x86_64 trampoline context layout,
  including the packed LGDT operand, page-table root, stack, entry, BootInfo,
  RFLAGS, and selectors. This is an ABI data contract only; no trampoline
  instructions are executed.
- [ ] Define and implement a non-returning x86_64 transition trampoline.
- [ ] Install the WBL-owned GDT and reload the required segment selectors.
- [ ] Activate the validated x86_64 page-table root and switch to the bootstrap stack.
- [ ] Define and implement a non-returning AArch64 transition trampoline.
- [ ] Program MAIR_EL1, TCR_EL1, TTBR0_EL1/TTBR1_EL1, and SCTLR_EL1 in the
  contractually required order, with required barriers and cache maintenance.
- [ ] Switch to the bootstrap stack and branch to the AArch64 kernel entry.
- [ ] Verify all trampoline instructions, literal pools, stack accesses, and
  handoff data remain reachable across each translation-state change.

### 2C — final UEFI memory-map transaction (not implemented)

- [ ] Complete all allocations and release temporary resources before the final map.
- [ ] Obtain and translate the final GetMemoryMap snapshot without allocating.
- [ ] Validate reservations for the kernel, WBL, page tables, bootstrap stack,
  GDT (x86_64), BootInfo, and canonical memory-map storage.
- [ ] Call ExitBootServices with the map key from that exact snapshot.
- [ ] Retry only on EFI_INVALID_PARAMETER by reacquiring and rebuilding the
  final map; do not call other Boot Services between a successful GetMemoryMap
  and its corresponding ExitBootServices attempt.
- [ ] Ensure the successful exit path uses no firmware protocol or Boot Services call.

### 2D — firmware boot validation (not implemented)

- [ ] Add reproducible QEMU/OVMF x86_64 boot tests.
- [ ] Add reproducible QEMU AArch64 UEFI boot tests.
- [ ] Verify both architectures reach a kernel-entry test marker with the
  documented register, stack, mapping, and interrupt state.
- [ ] Exercise malformed ELF, invalid mappings, memory-map growth, and
  ExitBootServices retry/failure paths.
- [ ] Retain CI format, workspace tests, Clippy, four-target cross-checks,
  and both UEFI PE/COFF build checks.

Milestone 2 is not complete until 2B, 2C, and 2D pass. Preparing valid page
tables is not equivalent to activating them, and a successful UEFI image build
is not evidence of a successful firmware boot.

## Milestone 3 — kernel entry and early architecture setup

- [ ] Establish CPU execution state and exception/interrupt vectors.
- [ ] Initialize physical memory management.
- [ ] Add serial/early-console diagnostics for both architectures.

## Later milestones

- Virtual memory, scheduler, process model, IPC, VFS, drivers, and syscall ABI.
- Define POSIX.1-2024 coverage and conformance tests incrementally.
- Integrate the separate Wlibc project only after the syscall ABI is versioned.

Milestones are sequential: do not begin the next milestone until the current
milestone's CI and stated acceptance checks pass.

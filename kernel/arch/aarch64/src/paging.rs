//! AArch64 four-level translation tables for 4 KiB pages.
//!
//! The builder operates on caller-owned, zeroable table storage. It does not
//! allocate physical memory, program translation registers, or enable MMU.

pub const PAGE_SIZE: u64 = 4096;
pub const ENTRIES_PER_TABLE: usize = 512;
pub const OUTPUT_ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
pub const VALID: u64 = 1 << 0;
pub const PAGE_DESCRIPTOR: u64 = 1 << 1;
pub const ATTR_INDEX_SHIFT: u32 = 2;
pub const INNER_SHAREABLE: u64 = 0b11 << 8;
pub const ACCESS_FLAG: u64 = 1 << 10;
pub const AP_EL1_READ_ONLY: u64 = 0b10 << 6;
pub const PXN: u64 = 1 << 53;
pub const UXN: u64 = 1 << 54;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagingError {
    MisalignedAddress,
    OutputAddressOutOfRange,
    InvalidAttributeIndex,
    NonCanonicalVirtualAddress,
    WritableExecutable,
    EmptyTablePool,
    InvalidTablePool,
    MisalignedTableStorage,
    TablePoolExhausted,
    DuplicateMapping,
    ConflictingPhysicalMapping,
    MissingBootInfoMapping,
    InvalidBootInfoMapping,
    MissingStackMapping,
    InvalidStackMapping,
    MissingInstructionMapping,
    InvalidInstructionMapping,
    InvalidTableTopology,
    InvalidRootTable,
    InvalidMemoryAttributes,
    MappingDescriptorMismatch,
    AddressOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageMapping {
    pub virtual_start: u64,
    pub physical_start: u64,
    pub page_count: u64,
    pub writable: bool,
    pub executable: bool,
    pub attribute_index: u8,
}

pub fn encode_page(
    output_address: u64,
    writable: bool,
    executable: bool,
    attribute_index: u8,
) -> Result<u64, PagingError> {
    if output_address % PAGE_SIZE != 0 {
        return Err(PagingError::MisalignedAddress);
    }
    if output_address & !OUTPUT_ADDRESS_MASK != 0 {
        return Err(PagingError::OutputAddressOutOfRange);
    }
    if attribute_index >= 8 {
        return Err(PagingError::InvalidAttributeIndex);
    }
    if writable && executable {
        return Err(PagingError::WritableExecutable);
    }
    let mut descriptor = output_address
        | VALID
        | PAGE_DESCRIPTOR
        | ((attribute_index as u64) << ATTR_INDEX_SHIFT)
        | INNER_SHAREABLE
        | ACCESS_FLAG
        | UXN;
    if !writable {
        descriptor |= AP_EL1_READ_ONLY;
    }
    if !executable {
        descriptor |= PXN;
    }
    Ok(descriptor)
}

/// Return level-0 through level-3 indexes for a canonical 48-bit VA.
pub fn translation_table_indices(virtual_address: u64) -> Result<[usize; 4], PagingError> {
    let upper = virtual_address >> 48;
    if upper != 0 && upper != 0xffff {
        return Err(PagingError::NonCanonicalVirtualAddress);
    }
    Ok([
        ((virtual_address >> 39) & 0x1ff) as usize,
        ((virtual_address >> 30) & 0x1ff) as usize,
        ((virtual_address >> 21) & 0x1ff) as usize,
        ((virtual_address >> 12) & 0x1ff) as usize,
    ])
}

/// Validate a complete mapping before sizing or mutating the table pool.
fn validate_mapping(mapping: &PageMapping) -> Result<u64, PagingError> {
    if mapping.page_count == 0 {
        return Err(PagingError::AddressOverflow);
    }
    if mapping.writable && mapping.executable {
        return Err(PagingError::WritableExecutable);
    }
    if mapping.virtual_start % PAGE_SIZE != 0 || mapping.physical_start % PAGE_SIZE != 0 {
        return Err(PagingError::MisalignedAddress);
    }
    let last_offset = (mapping.page_count - 1)
        .checked_mul(PAGE_SIZE)
        .ok_or(PagingError::AddressOverflow)?;
    let last_virtual = mapping
        .virtual_start
        .checked_add(last_offset)
        .ok_or(PagingError::AddressOverflow)?;
    let last_output = mapping
        .physical_start
        .checked_add(last_offset)
        .ok_or(PagingError::AddressOverflow)?;
    translation_table_indices(mapping.virtual_start)?;
    translation_table_indices(last_virtual)?;
    if mapping.virtual_start >> 48 != last_virtual >> 48 {
        return Err(PagingError::NonCanonicalVirtualAddress);
    }
    encode_page(
        last_output,
        mapping.writable,
        mapping.executable,
        mapping.attribute_index,
    )?;
    Ok(last_virtual)
}

/// Reject physical aliases whose effective access or memory attributes disagree.
fn validate_physical_aliases(mappings: &[PageMapping]) -> Result<(), PagingError> {
    for (index, left) in mappings.iter().enumerate() {
        let left_end = left
            .physical_start
            .checked_add(
                left.page_count
                    .checked_mul(PAGE_SIZE)
                    .ok_or(PagingError::AddressOverflow)?,
            )
            .ok_or(PagingError::AddressOverflow)?;
        for right in &mappings[index + 1..] {
            let right_end = right
                .physical_start
                .checked_add(
                    right
                        .page_count
                        .checked_mul(PAGE_SIZE)
                        .ok_or(PagingError::AddressOverflow)?,
                )
                .ok_or(PagingError::AddressOverflow)?;
            if left.physical_start < right_end
                && right.physical_start < left_end
                && (left.writable != right.writable
                    || left.executable != right.executable
                    || left.attribute_index != right.attribute_index)
            {
                return Err(PagingError::ConflictingPhysicalMapping);
            }
        }
    }
    Ok(())
}

/// Validate that the kernel entry, stack, and BootInfo are mapped safely.
///
/// boot_info_address and instruction_pointer identify bytes that must be
/// covered by their respective mappings. stack_pointer is the first byte
/// above the active stack, so the byte immediately below it must be mapped.
/// BootInfo is read-only/NX, the stack is writable/NX, and entry code is
/// read-only/executable. This checks mapping metadata only; it does not prove
/// that the supplied virtual table storage aliases the stated physical frames.
pub fn validate_kernel_entry_mappings(
    mappings: &[PageMapping],
    boot_info_address: u64,
    stack_pointer: u64,
    instruction_pointer: u64,
) -> Result<(), PagingError> {
    for mapping in mappings {
        validate_mapping(mapping)?;
    }
    validate_physical_aliases(mappings)?;

    let stack_address = stack_pointer
        .checked_sub(1)
        .ok_or(PagingError::InvalidStackMapping)?;

    let find_mapping = |address: u64| -> Option<&PageMapping> {
        mappings.iter().find(|mapping| {
            let length = mapping.page_count.checked_mul(PAGE_SIZE);
            let end = length.and_then(|size| mapping.virtual_start.checked_add(size));
            end.is_some_and(|end| mapping.virtual_start <= address && address < end)
        })
    };

    let boot_info = find_mapping(boot_info_address).ok_or(PagingError::MissingBootInfoMapping)?;
    if boot_info.writable || boot_info.executable {
        return Err(PagingError::InvalidBootInfoMapping);
    }

    let stack = find_mapping(stack_address).ok_or(PagingError::MissingStackMapping)?;
    if !stack.writable || stack.executable {
        return Err(PagingError::InvalidStackMapping);
    }

    let instruction =
        find_mapping(instruction_pointer).ok_or(PagingError::MissingInstructionMapping)?;
    if instruction.writable || !instruction.executable {
        return Err(PagingError::InvalidInstructionMapping);
    }

    Ok(())
}

/// Return a safe upper bound for the number of 4 KiB tables needed.
///
/// The count includes the root table and every intermediate table touched by
/// each mapping. Shared intermediate tables across separate mappings may be
/// counted more than once; the result is therefore suitable for allocation
/// without requiring a heap-backed set.
pub fn required_table_capacity(mappings: &[PageMapping]) -> Result<usize, PagingError> {
    let mut capacity = 1usize;
    for mapping in mappings {
        let last_address = validate_mapping(mapping)?;
        for shift in [39_u32, 30, 21] {
            let first = mapping.virtual_start >> shift;
            let last = last_address >> shift;
            let count =
                usize::try_from(last - first + 1).map_err(|_| PagingError::AddressOverflow)?;
            capacity = capacity
                .checked_add(count)
                .ok_or(PagingError::AddressOverflow)?;
        }
    }
    Ok(capacity)
}

/// Build mappings into a caller-provided pool of zeroed tables.
/// Address zero in the physical-address slice is the root L0 table.
/// The virtual storage slice must be page-aligned; its physical backing must
/// correspond, in order, to the supplied physical-address slice.
pub fn build_page_tables(
    tables: &mut [[u64; ENTRIES_PER_TABLE]],
    table_physical_addresses: &[u64],
    mappings: &[PageMapping],
) -> Result<usize, PagingError> {
    if tables.is_empty() || tables.len() != table_physical_addresses.len() {
        return Err(PagingError::EmptyTablePool);
    }
    validate_table_storage(tables)?;
    for (index, address) in table_physical_addresses.iter().enumerate() {
        if address % PAGE_SIZE != 0
            || address & !OUTPUT_ADDRESS_MASK != 0
            || table_physical_addresses[..index].contains(address)
        {
            return Err(PagingError::InvalidTablePool);
        }
    }
    for mapping in mappings {
        validate_mapping(mapping)?;
    }
    validate_physical_aliases(mappings)?;
    for table in tables.iter_mut() {
        table.fill(0);
    }

    let result = (|| {
        let mut used = 1usize;
        for mapping in mappings {
            for page in 0..mapping.page_count {
                let offset = page
                    .checked_mul(PAGE_SIZE)
                    .ok_or(PagingError::AddressOverflow)?;
                let va = mapping
                    .virtual_start
                    .checked_add(offset)
                    .ok_or(PagingError::AddressOverflow)?;
                let pa = mapping
                    .physical_start
                    .checked_add(offset)
                    .ok_or(PagingError::AddressOverflow)?;
                let leaf = encode_page(
                    pa,
                    mapping.writable,
                    mapping.executable,
                    mapping.attribute_index,
                )?;
                let indexes = translation_table_indices(va)?;
                let mut parent = 0usize;
                for slot in indexes.iter().take(3) {
                    let entry = tables[parent][*slot];
                    if entry & VALID != 0 {
                        let child_address = entry & OUTPUT_ADDRESS_MASK;
                        parent = table_physical_addresses[..used]
                            .iter()
                            .position(|address| *address == child_address)
                            .ok_or(PagingError::InvalidTablePool)?;
                    } else {
                        if used == tables.len() {
                            return Err(PagingError::TablePoolExhausted);
                        }
                        let child = used;
                        used += 1;
                        tables[parent][*slot] =
                            table_physical_addresses[child] | VALID | PAGE_DESCRIPTOR;
                        parent = child;
                    }
                }
                let leaf_slot = indexes[3];
                if tables[parent][leaf_slot] & VALID != 0 {
                    return Err(PagingError::DuplicateMapping);
                }
                tables[parent][leaf_slot] = leaf;
            }
        }
        validate_page_table_topology(tables, table_physical_addresses, used)?;
        Ok(used)
    })();
    if result.is_err() {
        for table in tables.iter_mut() {
            table.fill(0);
        }
    }
    result
}

/// Verify that the virtual backing slice is page-aligned and spans whole tables.
fn validate_table_storage(tables: &[[u64; ENTRIES_PER_TABLE]]) -> Result<(), PagingError> {
    if (tables.as_ptr() as usize) % PAGE_SIZE as usize != 0 {
        return Err(PagingError::MisalignedTableStorage);
    }
    let bytes = tables
        .len()
        .checked_mul(core::mem::size_of::<[u64; ENTRIES_PER_TABLE]>())
        .ok_or(PagingError::AddressOverflow)?;
    (tables.as_ptr() as usize)
        .checked_add(bytes)
        .ok_or(PagingError::AddressOverflow)?;
    Ok(())
}

/// Validate that every intermediate descriptor forms a unique tree inside the used pool.
///
/// This builder sets ACCESS_FLAG on every leaf page and leaves it clear on
/// table descriptors. The validator relies on that builder invariant to
/// distinguish L3 leaf mappings from intermediate-table references; ACCESS_FLAG
/// is not itself an architectural descriptor-type bit.
pub fn validate_page_table_topology(
    tables: &[[u64; ENTRIES_PER_TABLE]],
    table_physical_addresses: &[u64],
    used_table_count: usize,
) -> Result<(), PagingError> {
    if used_table_count == 0
        || used_table_count > tables.len()
        || tables.len() != table_physical_addresses.len()
    {
        return Err(PagingError::InvalidTableTopology);
    }
    validate_table_storage(tables).map_err(|_| PagingError::InvalidTableTopology)?;

    for (index, address) in table_physical_addresses.iter().enumerate() {
        if address % PAGE_SIZE != 0
            || address & !OUTPUT_ADDRESS_MASK != 0
            || table_physical_addresses[..index].contains(address)
        {
            return Err(PagingError::InvalidTableTopology);
        }
    }

    for (parent, table) in tables.iter().take(used_table_count).enumerate() {
        for entry in table {
            if entry & VALID == 0 {
                if *entry != 0 {
                    return Err(PagingError::InvalidTableTopology);
                }
                continue;
            }
            if entry & ACCESS_FLAG != 0 {
                let allowed_leaf_bits = OUTPUT_ADDRESS_MASK
                    | VALID
                    | PAGE_DESCRIPTOR
                    | (0b111 << ATTR_INDEX_SHIFT)
                    | (0b11 << 6)
                    | INNER_SHAREABLE
                    | ACCESS_FLAG
                    | PXN
                    | UXN;
                let access_permissions = entry & (0b11 << 6);
                if entry & !allowed_leaf_bits != 0
                    || entry & PAGE_DESCRIPTOR == 0
                    || entry & INNER_SHAREABLE != INNER_SHAREABLE
                    || entry & UXN == 0
                    || (access_permissions != 0 && access_permissions != AP_EL1_READ_ONLY)
                    || (access_permissions == 0 && entry & PXN == 0)
                {
                    return Err(PagingError::InvalidTableTopology);
                }
                continue;
            }
            if entry & PAGE_DESCRIPTOR == 0
                || entry & !(OUTPUT_ADDRESS_MASK | VALID | PAGE_DESCRIPTOR) != 0
            {
                return Err(PagingError::InvalidTableTopology);
            }
            let child_address = entry & OUTPUT_ADDRESS_MASK;
            let child = table_physical_addresses[..used_table_count]
                .iter()
                .position(|address| *address == child_address)
                .ok_or(PagingError::InvalidTableTopology)?;
            if child <= parent {
                return Err(PagingError::InvalidTableTopology);
            }
        }
    }

    for child_address in table_physical_addresses
        .iter()
        .take(used_table_count)
        .skip(1)
    {
        let mut references = 0usize;
        for table in tables.iter().take(used_table_count) {
            for entry in table {
                if entry & VALID != 0
                    && entry & ACCESS_FLAG == 0
                    && entry & PAGE_DESCRIPTOR != 0
                    && entry & OUTPUT_ADDRESS_MASK == *child_address
                {
                    references = references
                        .checked_add(1)
                        .ok_or(PagingError::InvalidTableTopology)?;
                }
            }
        }
        if references != 1 {
            return Err(PagingError::InvalidTableTopology);
        }
    }
    if tables
        .iter()
        .skip(used_table_count)
        .any(|table| table.iter().any(|entry| *entry != 0))
    {
        return Err(PagingError::InvalidTableTopology);
    }

    Ok(())
}

/// Validate built leaf descriptors against the supported MAIR contract.
///
/// ABI v2 currently defines only MAIR AttrIndx 0 as Normal, Inner/Outer
/// Write-Back cacheable memory (0xff). Other indices remain unsupported until
/// the boot contract defines their memory types. This is a metadata preflight.
pub fn validate_page_table_memory_attributes(
    tables: &[[u64; ENTRIES_PER_TABLE]],
    used_table_count: usize,
    mair_el1: u64,
) -> Result<(), PagingError> {
    if mair_el1 & 0xff != 0xff {
        return Err(PagingError::InvalidMemoryAttributes);
    }
    if used_table_count == 0 || used_table_count > tables.len() {
        return Err(PagingError::InvalidTableTopology);
    }
    for table in tables.iter().take(used_table_count) {
        for entry in table {
            if entry & VALID != 0 && entry & ACCESS_FLAG != 0 {
                let attribute_index = ((entry >> ATTR_INDEX_SHIFT) & 0b111) as u8;
                if attribute_index != 0 {
                    return Err(PagingError::InvalidMemoryAttributes);
                }
            }
        }
    }
    Ok(())
}

/// Verify that every requested mapping is represented by the exact leaf descriptors.
pub fn validate_page_table_mappings(
    tables: &[[u64; ENTRIES_PER_TABLE]],
    table_physical_addresses: &[u64],
    used_table_count: usize,
    mappings: &[PageMapping],
    mair_el1: u64,
) -> Result<(), PagingError> {
    validate_page_table_topology(tables, table_physical_addresses, used_table_count)?;
    validate_page_table_memory_attributes(tables, used_table_count, mair_el1)?;
    for mapping in mappings {
        validate_mapping(mapping)?;
    }
    validate_physical_aliases(mappings)?;

    let mut expected_leaf_count = 0usize;
    for mapping in mappings {
        expected_leaf_count = expected_leaf_count
            .checked_add(
                usize::try_from(mapping.page_count).map_err(|_| PagingError::AddressOverflow)?,
            )
            .ok_or(PagingError::AddressOverflow)?;
        for page in 0..mapping.page_count {
            let offset = page
                .checked_mul(PAGE_SIZE)
                .ok_or(PagingError::AddressOverflow)?;
            let virtual_address = mapping
                .virtual_start
                .checked_add(offset)
                .ok_or(PagingError::AddressOverflow)?;
            let physical_address = mapping
                .physical_start
                .checked_add(offset)
                .ok_or(PagingError::AddressOverflow)?;
            let indexes = translation_table_indices(virtual_address)?;
            let expected = encode_page(
                physical_address,
                mapping.writable,
                mapping.executable,
                mapping.attribute_index,
            )?;
            let mut table_index = 0usize;
            for slot in indexes.iter().take(3) {
                let descriptor = tables[table_index][*slot];
                let child_address = descriptor & OUTPUT_ADDRESS_MASK;
                table_index = table_physical_addresses[..used_table_count]
                    .iter()
                    .position(|address| *address == child_address)
                    .ok_or(PagingError::MappingDescriptorMismatch)?;
            }
            if tables[table_index][indexes[3]] != expected {
                return Err(PagingError::MappingDescriptorMismatch);
            }
        }
    }

    let actual_leaf_count = tables
        .iter()
        .take(used_table_count)
        .flat_map(|table| table.iter())
        .filter(|entry| **entry & VALID != 0 && **entry & ACCESS_FLAG != 0)
        .count();
    if actual_leaf_count != expected_leaf_count {
        return Err(PagingError::MappingDescriptorMismatch);
    }
    Ok(())
}

/// Validate that the supplied root address selects the first table in the pool.
///
/// The full pool topology is checked before the root is accepted. This is a
/// metadata preflight only; the caller must still guarantee that the virtual
/// table storage aliases the supplied physical frames.
pub fn validate_root_page_table(
    root_physical_address: u64,
    tables: &[[u64; ENTRIES_PER_TABLE]],
    table_physical_addresses: &[u64],
    used_table_count: usize,
) -> Result<(), PagingError> {
    if table_physical_addresses.first().copied() != Some(root_physical_address) {
        return Err(PagingError::InvalidRootTable);
    }
    validate_page_table_topology(tables, table_physical_addresses, used_table_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ops::{Deref, DerefMut};

    #[repr(C, align(4096))]
    struct AlignedTables<const N: usize>([[u64; ENTRIES_PER_TABLE]; N]);

    impl<const N: usize> AlignedTables<N> {
        fn new(fill: u64) -> Self {
            Self([[fill; ENTRIES_PER_TABLE]; N])
        }
    }

    impl<const N: usize> Deref for AlignedTables<N> {
        type Target = [[u64; ENTRIES_PER_TABLE]; N];

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl<const N: usize> DerefMut for AlignedTables<N> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }

    fn table_index(addresses: &[u64], entry: u64) -> usize {
        addresses
            .iter()
            .position(|address| *address == (entry & OUTPUT_ADDRESS_MASK))
            .unwrap()
    }

    #[test]
    fn rejects_misaligned_virtual_table_storage_before_mutation() {
        #[repr(C, align(4096))]
        struct RawStorage([u64; ENTRIES_PER_TABLE + 1]);

        let mut raw = RawStorage([u64::MAX; ENTRIES_PER_TABLE + 1]);
        // SAFETY: offsetting by one u64 leaves exactly one table-sized range
        // inside RawStorage; the resulting pointer is deliberately 8-byte,
        // rather than 4096-byte, aligned.
        let table_ptr = unsafe { raw.0.as_mut_ptr().add(1).cast::<[u64; ENTRIES_PER_TABLE]>() };
        // SAFETY: the range is in-bounds, properly aligned for u64 entries,
        // and exclusively borrowed for the lifetime of this slice.
        let tables = unsafe { core::slice::from_raw_parts_mut(table_ptr, 1) };
        assert_eq!(
            build_page_tables(tables, &[0x1000], &[]),
            Err(PagingError::MisalignedTableStorage)
        );
        assert!(raw.0.iter().all(|entry| *entry == u64::MAX));
    }

    #[test]
    fn table_capacity_covers_all_intermediate_tables() {
        let base = 0xffff_0000_0000_0000;
        let mappings = [
            PageMapping {
                virtual_start: base,
                physical_start: 0x20_0000,
                page_count: 513,
                writable: false,
                executable: true,
                attribute_index: 1,
            },
            PageMapping {
                virtual_start: base + 0x20_1000,
                physical_start: 0x40_0000,
                page_count: 1,
                writable: true,
                executable: false,
                attribute_index: 0,
            },
        ];
        let capacity = required_table_capacity(&mappings).unwrap();
        assert!(capacity >= 5);
        assert_eq!(
            required_table_capacity(&[PageMapping {
                page_count: 0,
                ..mappings[0]
            }]),
            Err(PagingError::AddressOverflow)
        );
    }

    #[test]
    fn accepts_low_and_high_canonical_addresses() {
        assert_eq!(
            translation_table_indices(0x0000_0000_4000_0000),
            Ok([0, 1, 0, 0])
        );
        assert_eq!(
            translation_table_indices(0xffff_0000_4000_0000),
            Ok([0, 1, 0, 0])
        );
        assert_eq!(
            translation_table_indices(0x0001_0000_0000_0000),
            Err(PagingError::NonCanonicalVirtualAddress)
        );
    }

    #[test]
    fn builds_low_half_identity_mapping() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let mapping = PageMapping {
            virtual_start: 0x4000_0000,
            physical_start: 0x4000_0000,
            page_count: 1,
            writable: true,
            executable: false,
            attribute_index: 0,
        };
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[mapping]),
            Ok(4)
        );
        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        let l1 = table_index(&addresses, tables[0][indexes[0]]);
        let l2 = table_index(&addresses, tables[l1][indexes[1]]);
        let l3 = table_index(&addresses, tables[l2][indexes[2]]);
        let leaf = tables[l3][indexes[3]];
        assert_eq!(leaf & OUTPUT_ADDRESS_MASK, mapping.physical_start);
        assert_ne!(leaf & VALID, 0);
    }

    #[test]
    fn builds_high_half_mappings_and_reuses_tables() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let base = 0xffff_0000_0000_0000;
        let mappings = [
            PageMapping {
                virtual_start: base,
                physical_start: 0x20_0000,
                page_count: 1,
                writable: false,
                executable: true,
                attribute_index: 1,
            },
            PageMapping {
                virtual_start: base + PAGE_SIZE,
                physical_start: 0x20_1000,
                page_count: 1,
                writable: true,
                executable: false,
                attribute_index: 0,
            },
        ];
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &mappings),
            Ok(4)
        );
        let i = translation_table_indices(base).unwrap();
        let l1 = table_index(&addresses, tables[0][i[0]]);
        let l2 = table_index(&addresses, tables[l1][i[1]]);
        let l3 = table_index(&addresses, tables[l2][i[2]]);
        let text = tables[l3][i[3]];
        let data = tables[l3][i[3] + 1];
        assert_ne!(text & VALID, 0);
        assert_eq!(text & AP_EL1_READ_ONLY, AP_EL1_READ_ONLY);
        assert_eq!(text & PXN, 0);
        assert_ne!(data & PXN, 0);
        assert_eq!(data & AP_EL1_READ_ONLY, 0);
    }

    #[test]
    fn validates_mapping_before_sizing_or_clearing_tables() {
        let wx = PageMapping {
            virtual_start: 0xffff_0000_0000_0000,
            physical_start: 0x20_0000,
            page_count: 1,
            writable: true,
            executable: true,
            attribute_index: 0,
        };
        assert_eq!(
            required_table_capacity(&[wx]),
            Err(PagingError::WritableExecutable)
        );
        let invalid_attribute = PageMapping {
            writable: false,
            executable: false,
            attribute_index: 8,
            ..wx
        };
        assert_eq!(
            required_table_capacity(&[invalid_attribute]),
            Err(PagingError::InvalidAttributeIndex)
        );

        let mut tables = AlignedTables::<4>::new(u64::MAX);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[wx]),
            Err(PagingError::WritableExecutable)
        );
        assert!(
            tables
                .iter()
                .all(|table| table.iter().all(|entry| *entry == u64::MAX))
        );
    }

    #[test]
    fn rejects_wx_duplicate_and_exhausted_pool() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let mapping = PageMapping {
            virtual_start: 0xffff_0000_0000_0000,
            physical_start: 0x20_0000,
            page_count: 1,
            writable: true,
            executable: true,
            attribute_index: 0,
        };
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[mapping]),
            Err(PagingError::WritableExecutable)
        );
        let valid = PageMapping {
            writable: false,
            executable: true,
            ..mapping
        };
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[valid, valid]),
            Err(PagingError::DuplicateMapping)
        );
        assert!(
            tables
                .iter()
                .all(|table| table.iter().all(|entry| *entry == 0))
        );
        let mut short = AlignedTables::<3>::new(0);
        assert_eq!(
            build_page_tables(&mut short.0, &addresses[..3], &[valid]),
            Err(PagingError::TablePoolExhausted)
        );
        assert!(
            short
                .iter()
                .all(|table| table.iter().all(|entry| *entry == 0))
        );
    }

    #[test]
    fn rejects_invalid_table_pool_and_noncanonical_address() {
        let mut tables = AlignedTables::<2>::new(0);
        assert_eq!(
            build_page_tables(&mut tables.0, &[0x1000, 0x1000], &[]),
            Err(PagingError::InvalidTablePool)
        );
        assert_eq!(
            translation_table_indices(0x0001_0000_0000_0000),
            Err(PagingError::NonCanonicalVirtualAddress)
        );
    }

    #[test]
    fn rejects_invalid_physical_table_address_lists() {
        let tables = AlignedTables::<2>::new(0);

        assert_eq!(
            validate_page_table_topology(&tables.0, &[0x1001, 0x2000], 1),
            Err(PagingError::InvalidTableTopology)
        );
        assert_eq!(
            validate_page_table_topology(&tables.0, &[0x1000, 0x1000], 1),
            Err(PagingError::InvalidTableTopology)
        );
        assert_eq!(
            validate_page_table_topology(&tables.0, &[0x0010_0000_0000_0000, 0x2000], 1),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn rejects_page_table_descriptors_outside_the_used_tree() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let mapping = PageMapping {
            virtual_start: 0xffff_0000_0000_0000,
            physical_start: 0x20_0000,
            page_count: 1,
            writable: false,
            executable: true,
            attribute_index: 1,
        };
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[mapping]),
            Ok(4)
        );
        assert_eq!(
            validate_page_table_topology(&tables.0, &addresses, 4),
            Ok(())
        );

        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        tables[0][indexes[0]] = 0x9000 | VALID | PAGE_DESCRIPTOR;
        assert_eq!(
            validate_page_table_topology(&tables.0, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn leaf_mapping_of_a_page_table_frame_is_not_a_table_reference() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let mapping = PageMapping {
            virtual_start: 0xffff_0000_0000_0000,
            physical_start: addresses[1],
            page_count: 1,
            writable: false,
            executable: true,
            attribute_index: 1,
        };

        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[mapping]),
            Ok(4)
        );
        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        let l1 = table_index(&addresses, tables[0][indexes[0]]);
        let l2 = table_index(&addresses, tables[l1][indexes[1]]);
        let l3 = table_index(&addresses, tables[l2][indexes[2]]);
        assert_ne!(tables[l3][indexes[3]] & ACCESS_FLAG, 0);
        assert_eq!(tables[l2][indexes[2]] & ACCESS_FLAG, 0);
        assert_eq!(
            validate_page_table_topology(&tables.0, &addresses, 4),
            Ok(())
        );
    }

    #[test]
    fn rejects_duplicate_and_unreachable_page_table_pages() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let mapping = PageMapping {
            virtual_start: 0xffff_0000_0000_0000,
            physical_start: 0x20_0000,
            page_count: 1,
            writable: false,
            executable: true,
            attribute_index: 1,
        };
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[mapping]),
            Ok(4)
        );
        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        let l1 = table_index(&addresses, tables[0][indexes[0]]);
        tables[l1][indexes[1]] = addresses[3] | VALID | PAGE_DESCRIPTOR;
        assert_eq!(
            validate_page_table_topology(&tables.0, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }
    #[test]
    fn rejects_leaf_descriptors_with_out_of_range_output_address() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let mapping = PageMapping {
            virtual_start: 0xffff_0000_0000_0000,
            physical_start: 0x20_0000,
            page_count: 1,
            writable: false,
            executable: true,
            attribute_index: 1,
        };
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[mapping]),
            Ok(4)
        );

        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        let l1 = table_index(&addresses, tables[0][indexes[0]]);
        let l2 = table_index(&addresses, tables[l1][indexes[1]]);
        let l3 = table_index(&addresses, tables[l2][indexes[2]]);
        tables[l3][indexes[3]] |= 1 << 48;
        assert_eq!(
            validate_page_table_topology(&tables.0, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn rejects_nonzero_invalid_descriptors_in_used_tables() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let mapping = PageMapping {
            virtual_start: 0xffff_0000_0000_0000,
            physical_start: 0x20_0000,
            page_count: 1,
            writable: false,
            executable: true,
            attribute_index: 1,
        };
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[mapping]),
            Ok(4)
        );

        tables[0][1] = ACCESS_FLAG;
        assert_eq!(
            validate_page_table_topology(&tables.0, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn rejects_descriptors_in_unused_pool_pages() {
        let mut tables = AlignedTables::<5>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000, 0x5000];
        let mapping = PageMapping {
            virtual_start: 0xffff_0000_0000_0000,
            physical_start: 0x20_0000,
            page_count: 1,
            writable: false,
            executable: true,
            attribute_index: 1,
        };
        assert_eq!(
            build_page_tables(&mut tables.0, &addresses, &[mapping]),
            Ok(4)
        );
        assert_eq!(
            validate_page_table_topology(&tables.0, &addresses, 4),
            Ok(())
        );

        tables[4][0] = VALID | PAGE_DESCRIPTOR;
        assert_eq!(
            validate_page_table_topology(&tables.0, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn rejects_overlapping_physical_aliases_with_conflicting_attributes() {
        let mappings = [
            PageMapping {
                virtual_start: 0x4000,
                physical_start: 0x8000,
                page_count: 2,
                writable: true,
                executable: false,
                attribute_index: 0,
            },
            PageMapping {
                virtual_start: 0x9000,
                physical_start: 0x9000,
                page_count: 1,
                writable: true,
                executable: false,
                attribute_index: 1,
            },
        ];
        assert_eq!(
            validate_physical_aliases(&mappings),
            Err(PagingError::ConflictingPhysicalMapping)
        );
    }

    #[test]
    fn accepts_overlapping_physical_aliases_with_identical_attributes() {
        let mappings = [
            PageMapping {
                virtual_start: 0x4000,
                physical_start: 0x8000,
                page_count: 2,
                writable: true,
                executable: false,
                attribute_index: 1,
            },
            PageMapping {
                virtual_start: 0x9000,
                physical_start: 0x9000,
                page_count: 1,
                writable: true,
                executable: false,
                attribute_index: 1,
            },
        ];
        assert_eq!(validate_physical_aliases(&mappings), Ok(()));
    }

    fn entry_mapping_fixtures() -> [PageMapping; 3] {
        [
            PageMapping {
                virtual_start: 0x1000,
                physical_start: 0x8000,
                page_count: 1,
                writable: false,
                executable: false,
                attribute_index: 0,
            },
            PageMapping {
                virtual_start: 0x2000,
                physical_start: 0x9000,
                page_count: 1,
                writable: true,
                executable: false,
                attribute_index: 0,
            },
            PageMapping {
                virtual_start: 0xffff_8000_0000_0000,
                physical_start: 0xa000,
                page_count: 1,
                writable: false,
                executable: true,
                attribute_index: 0,
            },
        ]
    }

    #[test]
    fn accepts_entry_stack_and_boot_info_with_safe_permissions() {
        assert_eq!(
            validate_kernel_entry_mappings(
                &entry_mapping_fixtures(),
                0x1000,
                0x3000,
                0xffff_8000_0000_0000,
            ),
            Ok(())
        );
    }

    #[test]
    fn rejects_missing_boot_info_mapping() {
        let mappings = &entry_mapping_fixtures()[1..];
        assert_eq!(
            validate_kernel_entry_mappings(mappings, 0x1000, 0x3000, 0xffff_8000_0000_0000),
            Err(PagingError::MissingBootInfoMapping)
        );
    }

    #[test]
    fn rejects_writable_boot_info_mapping() {
        let mut mappings = entry_mapping_fixtures();
        mappings[0].writable = true;
        assert_eq!(
            validate_kernel_entry_mappings(&mappings, 0x1000, 0x3000, 0xffff_8000_0000_0000),
            Err(PagingError::InvalidBootInfoMapping)
        );
    }

    #[test]
    fn rejects_missing_stack_mapping() {
        let mappings = &entry_mapping_fixtures()[..1];
        assert_eq!(
            validate_kernel_entry_mappings(mappings, 0x1000, 0x3000, 0xffff_8000_0000_0000),
            Err(PagingError::MissingStackMapping)
        );
    }

    #[test]
    fn rejects_executable_stack_mapping() {
        let mut mappings = entry_mapping_fixtures();
        mappings[1].writable = false;
        mappings[1].executable = true;
        assert_eq!(
            validate_kernel_entry_mappings(&mappings, 0x1000, 0x3000, 0xffff_8000_0000_0000),
            Err(PagingError::InvalidStackMapping)
        );
    }

    #[test]
    fn rejects_missing_instruction_mapping() {
        let mappings = &entry_mapping_fixtures()[..2];
        assert_eq!(
            validate_kernel_entry_mappings(mappings, 0x1000, 0x3000, 0xffff_8000_0000_0000),
            Err(PagingError::MissingInstructionMapping)
        );
    }

    #[test]
    fn rejects_writable_instruction_mapping() {
        let mut mappings = entry_mapping_fixtures();
        mappings[2].writable = true;
        mappings[2].executable = false;
        assert_eq!(
            validate_kernel_entry_mappings(&mappings, 0x1000, 0x3000, 0xffff_8000_0000_0000),
            Err(PagingError::InvalidInstructionMapping)
        );
    }

    #[test]
    fn rejects_zero_stack_pointer() {
        assert_eq!(
            validate_kernel_entry_mappings(
                &entry_mapping_fixtures(),
                0x1000,
                0,
                0xffff_8000_0000_0000,
            ),
            Err(PagingError::InvalidStackMapping)
        );
    }

    #[test]
    fn validates_leaf_memory_attributes_against_mair() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let mappings = [PageMapping {
            virtual_start: 0x4000,
            physical_start: 0x8000,
            page_count: 1,
            writable: false,
            executable: true,
            attribute_index: 0,
        }];
        let used = build_page_tables(&mut tables.0, &addresses, &mappings).unwrap();
        assert_eq!(
            validate_page_table_memory_attributes(&tables.0, used, 0xff),
            Ok(())
        );
        assert_eq!(
            validate_page_table_memory_attributes(&tables.0, used, 0),
            Err(PagingError::InvalidMemoryAttributes)
        );
        let indexes = translation_table_indices(0x4000).unwrap();
        let l1 = table_index(&addresses, tables[0][indexes[0]]);
        let l2 = table_index(&addresses, tables[l1][indexes[1]]);
        let l3 = table_index(&addresses, tables[l2][indexes[2]]);
        tables[l3][indexes[3]] |= 1 << ATTR_INDEX_SHIFT;
        assert_eq!(
            validate_page_table_memory_attributes(&tables.0, used, 0xff),
            Err(PagingError::InvalidMemoryAttributes)
        );
    }

    #[test]
    fn validates_built_leaf_descriptors_against_requested_mappings() {
        let mut tables = AlignedTables::<4>::new(0);
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        let mapping = PageMapping {
            virtual_start: 0xffff_0000_0000_0000,
            physical_start: 0x20_0000,
            page_count: 1,
            writable: false,
            executable: true,
            attribute_index: 0,
        };
        let used = build_page_tables(&mut tables.0, &addresses, &[mapping]).unwrap();
        assert_eq!(
            validate_page_table_mappings(&tables.0, &addresses, used, &[mapping], 0xff),
            Ok(())
        );
        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        let l1 = table_index(&addresses, tables[0][indexes[0]]);
        let l2 = table_index(&addresses, tables[l1][indexes[1]]);
        let l3 = table_index(&addresses, tables[l2][indexes[2]]);
        tables[l3][indexes[3]] |= 1 << ATTR_INDEX_SHIFT;
        assert_eq!(
            validate_page_table_mappings(&tables.0, &addresses, used, &[mapping], 0xff),
            Err(PagingError::InvalidMemoryAttributes)
        );
    }

    #[test]
    fn validates_root_table_identity_and_topology() {
        let tables = AlignedTables::<1>::new(0);
        let addresses = [0x1000];
        assert_eq!(
            validate_root_page_table(0x1000, &tables.0, &addresses, 1),
            Ok(())
        );
        assert_eq!(
            validate_root_page_table(0x2000, &tables.0, &addresses, 1),
            Err(PagingError::InvalidRootTable)
        );
    }
}

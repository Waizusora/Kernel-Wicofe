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
    TablePoolExhausted,
    DuplicateMapping,
    InvalidTableTopology,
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
pub fn build_page_tables(
    tables: &mut [[u64; ENTRIES_PER_TABLE]],
    table_physical_addresses: &[u64],
    table_levels: &mut [u8],
    mappings: &[PageMapping],
) -> Result<usize, PagingError> {
    if tables.is_empty()
        || tables.len() != table_physical_addresses.len()
        || tables.len() != table_levels.len()
    {
        return Err(PagingError::EmptyTablePool);
    }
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
    for table in tables.iter_mut() {
        table.fill(0);
    }
    table_levels.fill(u8::MAX);
    table_levels[0] = 0;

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
                    if entry & PAGE_DESCRIPTOR == 0
                        || entry & !(OUTPUT_ADDRESS_MASK | VALID | PAGE_DESCRIPTOR) != 0
                    {
                        return Err(PagingError::InvalidTablePool);
                    }
                    let child_address = entry & OUTPUT_ADDRESS_MASK;
                    let child = table_physical_addresses[..used]
                        .iter()
                        .position(|address| *address == child_address)
                        .ok_or(PagingError::InvalidTablePool)?;
                    let expected_level = table_levels[parent]
                        .checked_add(1)
                        .filter(|level| *level <= 3)
                        .ok_or(PagingError::InvalidTableTopology)?;
                    if table_levels[child] != expected_level {
                        return Err(PagingError::InvalidTableTopology);
                    }
                    parent = child;
                } else {
                    if used == tables.len() {
                        return Err(PagingError::TablePoolExhausted);
                    }
                    let child = used;
                    let child_level = table_levels[parent]
                        .checked_add(1)
                        .filter(|level| *level <= 3)
                        .ok_or(PagingError::InvalidTableTopology)?;
                    used += 1;
                    table_levels[child] = child_level;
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
    validate_page_table_topology(tables, table_physical_addresses, table_levels, used)?;
    Ok(used)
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
    table_levels: &[u8],
    used_table_count: usize,
) -> Result<(), PagingError> {
    if used_table_count == 0
        || used_table_count > tables.len()
        || tables.len() != table_physical_addresses.len()
        || tables.len() != table_levels.len()
        || table_levels[0] != 0
        || table_levels[..used_table_count]
            .iter()
            .any(|level| *level > 3)
        || table_levels[used_table_count..]
            .iter()
            .any(|level| *level != u8::MAX)
    {
        return Err(PagingError::InvalidTableTopology);
    }

    for (index, address) in table_physical_addresses.iter().enumerate() {
        if address % PAGE_SIZE != 0
            || address & !OUTPUT_ADDRESS_MASK != 0
            || table_physical_addresses[..index].contains(address)
        {
            return Err(PagingError::InvalidTableTopology);
        }
    }

    for (parent, table) in tables.iter().take(used_table_count).enumerate() {
        let level = table_levels[parent];
        for entry in table {
            if entry & VALID == 0 {
                if *entry != 0 {
                    return Err(PagingError::InvalidTableTopology);
                }
                continue;
            }

            if level < 3 {
                // At levels 0-2, a valid descriptor with bit[1] set is a
                // table descriptor. Block descriptors are unsupported here.
                // Do not use leaf-only attributes (such as AF) to classify it.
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
                if child <= parent || table_levels[child] != level + 1 {
                    return Err(PagingError::InvalidTableTopology);
                }
                continue;
            }

            // At level 3, bit[1] identifies a 4 KiB page descriptor.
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
                || entry & ACCESS_FLAG == 0
                || entry & INNER_SHAREABLE != INNER_SHAREABLE
                || entry & UXN == 0
                || (access_permissions != 0 && access_permissions != AP_EL1_READ_ONLY)
                || (access_permissions == 0 && entry & PXN == 0)
            {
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
        for (parent, table) in tables.iter().take(used_table_count).enumerate() {
            if table_levels[parent] == 3 {
                continue;
            }
            for entry in table {
                if entry & VALID != 0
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

#[cfg(test)]
mod tests {
    use super::*;

    fn build_page_tables(
        tables: &mut [[u64; ENTRIES_PER_TABLE]],
        addresses: &[u64],
        mappings: &[PageMapping],
    ) -> Result<usize, PagingError> {
        let mut levels = [u8::MAX; 8];
        super::build_page_tables(tables, addresses, &mut levels[..tables.len()], mappings)
    }

    fn validate_page_table_topology(
        tables: &[[u64; ENTRIES_PER_TABLE]],
        addresses: &[u64],
        used: usize,
    ) -> Result<(), PagingError> {
        let mut levels = [u8::MAX; 8];
        if tables.len() > levels.len() || used == 0 || used > tables.len() {
            return Err(PagingError::InvalidTableTopology);
        }
        levels[0] = 0;
        for parent in 0..used {
            let level = levels[parent];
            if level >= 3 {
                continue;
            }
            for entry in &tables[parent] {
                if entry & VALID == 0 || entry & PAGE_DESCRIPTOR == 0 {
                    continue;
                }
                let child_address = entry & OUTPUT_ADDRESS_MASK;
                if let Some(child) = addresses[..used]
                    .iter()
                    .position(|address| *address == child_address)
                {
                    if child > parent && levels[child] == u8::MAX {
                        levels[child] = level + 1;
                    }
                }
            }
        }
        super::validate_page_table_topology(tables, addresses, &levels[..tables.len()], used)
    }

    fn table_index(addresses: &[u64], entry: u64) -> usize {
        addresses
            .iter()
            .position(|address| *address == (entry & OUTPUT_ADDRESS_MASK))
            .unwrap()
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
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 4];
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
            build_page_tables(&mut tables, &addresses, &[mapping]),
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
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 4];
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
        assert_eq!(build_page_tables(&mut tables, &addresses, &mappings), Ok(4));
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

        let mut tables = [[u64::MAX; ENTRIES_PER_TABLE]; 4];
        let addresses = [0x1000, 0x2000, 0x3000, 0x4000];
        assert_eq!(
            build_page_tables(&mut tables, &addresses, &[wx]),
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
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 4];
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
            build_page_tables(&mut tables, &addresses, &[mapping]),
            Err(PagingError::WritableExecutable)
        );
        let valid = PageMapping {
            writable: false,
            executable: true,
            ..mapping
        };
        assert_eq!(
            build_page_tables(&mut tables, &addresses, &[valid, valid]),
            Err(PagingError::DuplicateMapping)
        );
        let mut short = [[0u64; ENTRIES_PER_TABLE]; 3];
        assert_eq!(
            build_page_tables(&mut short, &addresses[..3], &[valid]),
            Err(PagingError::TablePoolExhausted)
        );
    }

    #[test]
    fn rejects_invalid_table_pool_and_noncanonical_address() {
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 2];
        assert_eq!(
            build_page_tables(&mut tables, &[0x1000, 0x1000], &[]),
            Err(PagingError::InvalidTablePool)
        );
        assert_eq!(
            translation_table_indices(0x0001_0000_0000_0000),
            Err(PagingError::NonCanonicalVirtualAddress)
        );
    }

    #[test]
    fn rejects_invalid_physical_table_address_lists() {
        let tables = [[0u64; ENTRIES_PER_TABLE]; 2];

        assert_eq!(
            validate_page_table_topology(&tables, &[0x1001, 0x2000], 1),
            Err(PagingError::InvalidTableTopology)
        );
        assert_eq!(
            validate_page_table_topology(&tables, &[0x1000, 0x1000], 1),
            Err(PagingError::InvalidTableTopology)
        );
        assert_eq!(
            validate_page_table_topology(&tables, &[0x0010_0000_0000_0000, 0x2000], 1),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn rejects_page_table_descriptors_outside_the_used_tree() {
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 4];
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
            build_page_tables(&mut tables, &addresses, &[mapping]),
            Ok(4)
        );
        assert_eq!(validate_page_table_topology(&tables, &addresses, 4), Ok(()));

        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        tables[0][indexes[0]] = 0x9000 | VALID | PAGE_DESCRIPTOR;
        assert_eq!(
            validate_page_table_topology(&tables, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn leaf_mapping_of_a_page_table_frame_is_not_a_table_reference() {
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 4];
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
            build_page_tables(&mut tables, &addresses, &[mapping]),
            Ok(4)
        );
        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        let l1 = table_index(&addresses, tables[0][indexes[0]]);
        let l2 = table_index(&addresses, tables[l1][indexes[1]]);
        let l3 = table_index(&addresses, tables[l2][indexes[2]]);
        assert_ne!(tables[l3][indexes[3]] & ACCESS_FLAG, 0);
        assert_eq!(tables[l2][indexes[2]] & ACCESS_FLAG, 0);
        assert_eq!(validate_page_table_topology(&tables, &addresses, 4), Ok(()));
    }

    #[test]
    fn rejects_duplicate_and_unreachable_page_table_pages() {
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 4];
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
            build_page_tables(&mut tables, &addresses, &[mapping]),
            Ok(4)
        );
        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        let l1 = table_index(&addresses, tables[0][indexes[0]]);
        tables[l1][indexes[1]] = addresses[3] | VALID | PAGE_DESCRIPTOR;
        assert_eq!(
            validate_page_table_topology(&tables, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }
    #[test]
    fn rejects_leaf_like_descriptor_at_intermediate_level() {
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 1];
        let addresses = [0x1000];
        let levels = [0u8];
        tables[0][0] = 0x9000
            | VALID
            | PAGE_DESCRIPTOR
            | (1 << ATTR_INDEX_SHIFT)
            | AP_EL1_READ_ONLY
            | INNER_SHAREABLE
            | ACCESS_FLAG
            | UXN;

        assert_eq!(
            super::validate_page_table_topology(&tables, &addresses, &levels, 1),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn rejects_leaf_descriptors_with_out_of_range_output_address() {
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 4];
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
            build_page_tables(&mut tables, &addresses, &[mapping]),
            Ok(4)
        );

        let indexes = translation_table_indices(mapping.virtual_start).unwrap();
        let l1 = table_index(&addresses, tables[0][indexes[0]]);
        let l2 = table_index(&addresses, tables[l1][indexes[1]]);
        let l3 = table_index(&addresses, tables[l2][indexes[2]]);
        tables[l3][indexes[3]] |= 1 << 48;
        assert_eq!(
            validate_page_table_topology(&tables, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn rejects_nonzero_invalid_descriptors_in_used_tables() {
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 4];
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
            build_page_tables(&mut tables, &addresses, &[mapping]),
            Ok(4)
        );

        tables[0][1] = ACCESS_FLAG;
        assert_eq!(
            validate_page_table_topology(&tables, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }

    #[test]
    fn rejects_descriptors_in_unused_pool_pages() {
        let mut tables = [[0u64; ENTRIES_PER_TABLE]; 5];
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
            build_page_tables(&mut tables, &addresses, &[mapping]),
            Ok(4)
        );
        assert_eq!(validate_page_table_topology(&tables, &addresses, 4), Ok(()));

        tables[4][0] = VALID | PAGE_DESCRIPTOR;
        assert_eq!(
            validate_page_table_topology(&tables, &addresses, 4),
            Err(PagingError::InvalidTableTopology)
        );
    }
}

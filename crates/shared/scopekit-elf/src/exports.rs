//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Export walks and raw-scan facts, served by the re-extracted owner
//! (`owner::elf_exports`, `owner::elf_tables`, `owner::elf_rawscan`).
//! The crate types carry the owner's facts field for field; the
//! presence bit is the owner's getter bit for the caller's names.

use crate::ElfError;
use crate::classify::ElfAbi;
use crate::owner::elf_hash::ProofMeter;

#[cfg(test)]
use crate::owner::elf_tables::{
    intersect_raw_metadata_ranges, merge_raw_metadata_ranges, subtract_raw_zero_fill_projections,
};

/// Raw-scan facts of one ELF (owner `RawScanElfFacts`).
#[derive(Debug, PartialEq, Eq)]
pub struct RawScanElfFacts {
    /// The object's ABI.
    pub abi: ElfAbi,
    /// Wanted exports the walk counted, with their file offsets.
    pub exports: Vec<(String, u64)>,
    /// The `STT_FUNC` definitions among `exports`: the only offsets that
    /// may witness a function table (an IFUNC offset names its resolver).
    pub definition_exports: Vec<(String, u64)>,
    /// A caller-chosen presence name appears among the dynamic symbols
    /// in any symbol type, whatever `wanted` asked for.
    pub presence_present: bool,
    /// Sticky: the exports walk skipped a symbol it could not read.
    pub witness_fault: bool,
    /// File ranges excluded as raw-scan anchors.
    pub excluded_anchor_ranges: Vec<(u64, u64)>,
    /// Structural bytes the facts consumed, for budget charging.
    pub structural_bytes: u64,
    /// Work units the facts consumed, for budget charging.
    pub work_units: u64,
}

impl From<crate::owner::elf::RawScanElfFacts> for RawScanElfFacts {
    fn from(facts: crate::owner::elf::RawScanElfFacts) -> Self {
        Self {
            abi: facts.abi,
            exports: facts.exports,
            definition_exports: facts.definition_exports,
            presence_present: facts.getter_present,
            witness_fault: facts.witness_fault,
            excluded_anchor_ranges: facts.excluded_anchor_ranges,
            structural_bytes: facts.structural_bytes,
            work_units: facts.work_units,
        }
    }
}

/// One dynamic-symbol export walk (owner `ExportWalk`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExportWalk {
    /// Wanted names the whitelist counts, with their file offsets.
    pub exports: Vec<(String, u64)>,
    /// The `STT_FUNC` entries among `exports`.
    pub definition_exports: Vec<(String, u64)>,
    /// A caller-chosen presence name appears in any symbol type.
    pub presence_present: bool,
    /// The walk skipped a symbol it could not read or place.
    pub witness_fault: bool,
    /// A duplicate-export flood past the per-name bound.
    pub duplicate_flood: bool,
    /// A wanted name matches a present-but-uncovered dynamic symbol the
    /// walk did not count: its miss is unproven, never certain.
    pub uncovered: bool,
}

impl From<crate::owner::elf_exports::ExportWalk> for ExportWalk {
    fn from(walk: crate::owner::elf_exports::ExportWalk) -> Self {
        Self {
            exports: walk.exports,
            definition_exports: walk.definition_exports,
            presence_present: walk.getter_present,
            witness_fault: walk.witness_fault,
            duplicate_flood: walk.duplicate_flood,
            uncovered: walk.uncovered,
        }
    }
}

/// The owner's export walk over a parsed object, with `presence` as the
/// presence names.
pub(crate) fn export_walk(
    object: &object::File<'_>,
    wanted: &[&str],
    presence: &[&str],
) -> ExportWalk {
    crate::presence::with(presence, || {
        crate::owner::elf_exports::exports_matching_in_object(object, wanted)
    })
    .into()
}

/// Raw-scan facts from bytes already in memory (owner
/// `raw_scan_facts_from_bytes`).
pub(crate) fn raw_scan_facts_from_bytes(
    data: &[u8],
    wanted: &[&str],
    presence: &[&str],
    meter: &mut ProofMeter,
) -> Result<RawScanElfFacts, ElfError> {
    crate::presence::with(presence, || {
        crate::owner::elf_tables::raw_scan_facts_from_bytes(data, wanted, meter)
    })
    .map(RawScanElfFacts::from)
    .map_err(ElfError::from_owner)
}

// The owner's private `.eh_frame_hdr` pointer decoders, kept as
// test-only twins so this module's decoder tests keep exercising the
// exact owner text (`vendor-owner.py --check` pins each twin to the
// owner item byte for byte).
#[cfg(test)]
fn eh_pe_skip(data: &[u8], pos: usize, encoding: u8, address_size: usize) -> Option<usize> {
    if encoding == 0xff || encoding & 0x80 != 0 {
        return None;
    }
    match encoding & 0x0f {
        0x00 => data
            .len()
            .checked_sub(pos)
            .and_then(|left| (left >= address_size).then(|| pos + address_size)),
        0x02 | 0x0a => (data.len() >= pos + 2).then(|| pos + 2),
        0x03 | 0x0b => (data.len() >= pos + 4).then(|| pos + 4),
        0x04 | 0x0c => (data.len() >= pos + 8).then(|| pos + 8),
        0x01 | 0x09 => {
            let mut end = pos;
            loop {
                let byte = *data.get(end)?;
                end += 1;
                if byte & 0x80 == 0 {
                    break;
                }
                // A LEB128 longer than 10 bytes cannot be a 64-bit value.
                if end - pos > 10 {
                    return None;
                }
            }
            Some(end)
        }
        _ => None,
    }
}

#[cfg(test)]
fn eh_pe_read(
    data: &[u8],
    pos: usize,
    section_address: u64,
    encoding: u8,
    address_size: usize,
) -> Option<(u64, usize)> {
    if encoding == 0xff || encoding & 0x80 != 0 {
        return None;
    }
    let raw: i64 = match encoding & 0x0f {
        0x00 => {
            if address_size == 8 {
                i64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?)
            } else {
                i64::from(u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?))
            }
        }
        0x02 => i64::from(u16::from_le_bytes(data.get(pos..pos + 2)?.try_into().ok()?)),
        0x03 => i64::from(u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?)),
        0x04 => u64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?) as i64,
        0x0a => i64::from(i16::from_le_bytes(data.get(pos..pos + 2)?.try_into().ok()?)),
        0x0b => i64::from(i32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?)),
        0x0c => i64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?),
        0x01 => {
            let mut value: u64 = 0;
            let mut shift = 0;
            let mut end = pos;
            loop {
                let byte = *data.get(end)?;
                end += 1;
                if shift < 64 {
                    value |= u64::from(byte & 0x7f) << shift;
                }
                if byte & 0x80 == 0 {
                    break;
                }
                shift += 7;
                if end - pos > 10 {
                    return None;
                }
            }
            value as i64
        }
        0x09 => {
            let mut value: i64 = 0;
            let mut shift = 0;
            let mut end = pos;
            let byte = loop {
                let byte = *data.get(end)?;
                end += 1;
                if shift < 64 {
                    value |= i64::from(byte & 0x7f) << shift;
                }
                shift += 7;
                if byte & 0x80 == 0 {
                    break byte;
                }
                if end - pos > 10 {
                    return None;
                }
            };
            if shift < 64 && byte & 0x40 != 0 {
                value |= !0 << shift;
            }
            value
        }
        _ => return None,
    };
    let next = eh_pe_skip(data, pos, encoding, address_size)?;
    let base: i64 = match encoding & 0x70 {
        0x00 => 0,
        0x10 => (section_address as i64).wrapping_add(pos as i64),
        0x30 => section_address as i64,
        _ => return None,
    };
    Some((base.wrapping_add(raw) as u64, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_keeps_disjoint_sorted_intervals() {
        let mut ranges = vec![(10, 20), (0, 5), (15, 25), (30, 30), (5, 10)];
        let mut work = 0;
        merge_raw_metadata_ranges(&mut ranges, &mut work);
        // Touching ranges merge: [0,5] + [5,10] + [10,20] + [15,25].
        assert_eq!(ranges, vec![(0, 25), (30, 30)]);
        assert!(work > 0);
        let mut empty = Vec::new();
        merge_raw_metadata_ranges(&mut empty, &mut work);
        assert!(empty.is_empty());
    }

    #[test]
    fn intersect_clips_linearly() {
        let mut out = Vec::new();
        let mut work = 0;
        intersect_raw_metadata_ranges(&[(0, 10), (20, 30)], &[(5, 25)], &mut out, &mut work);
        assert_eq!(out, vec![(5, 10), (20, 25)]);
        assert!(work > 0);
    }

    #[test]
    fn subtract_removes_zero_fill_projections() {
        let mut work = 0;
        // Abutting the fill start keeps the byte: the fill covers
        // [10, 20), so [0, 10) survives whole.
        assert_eq!(
            subtract_raw_zero_fill_projections(vec![(0, 10)], &[(10, 20)], &mut work),
            vec![(0, 10)]
        );
        assert_eq!(
            subtract_raw_zero_fill_projections(vec![(0, 30)], &[(10, 20)], &mut work),
            vec![(0, 10), (20, 30)]
        );
        assert_eq!(
            subtract_raw_zero_fill_projections(vec![(12, 18)], &[(10, 20)], &mut work),
            Vec::<(u64, u64)>::new()
        );
    }

    #[test]
    fn eh_pointer_encodings_read_and_skip() {
        // Absolute 8/4/2/1-byte forms plus signed twins.
        let data = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // 0: abs64
            0x01, 0x02, 0x03, 0x04, // 8: abs32/uleb? no: fixed
        ];
        assert_eq!(eh_pe_skip(&data, 0, 0x00, 8), Some(8));
        assert_eq!(
            eh_pe_read(&data, 0, 0x4000, 0x00, 8).unwrap().0,
            0x8877_6655_4433_2211
        );
        assert_eq!(eh_pe_skip(&data, 8, 0x03, 8), Some(12));
        assert_eq!(
            eh_pe_read(&data, 8, 0x4000, 0x03, 8).unwrap().0,
            0x0403_0201
        );
        // Signed forms sign-extend.
        assert_eq!(
            eh_pe_read(&[0xff, 0xff], 0, 0, 0x0a, 8).unwrap().0,
            u64::MAX
        );
        assert_eq!(
            eh_pe_read(&[0xff, 0xff, 0xff, 0xff], 0, 0, 0x0b, 8)
                .unwrap()
                .0,
            u64::MAX
        );
        // Omitted, indirect and unknown encodings refuse.
        assert_eq!(eh_pe_skip(&data, 0, 0xff, 8), None);
        assert_eq!(eh_pe_skip(&data, 0, 0x80, 8), None);
        assert_eq!(eh_pe_skip(&data, 0, 0x05, 8), None);
        assert_eq!(eh_pe_read(&data, 0, 0, 0xff, 8), None);
        // Short data refuses.
        assert_eq!(eh_pe_skip(&data, 11, 0x03, 8), None);
        assert_eq!(eh_pe_read(&data, 11, 0, 0x03, 8), None);
    }

    #[test]
    fn eh_leb128_caps_at_ten_bytes_with_sign_extension() {
        // uleb128 0x3fff: [0xff, 0x7f].
        assert_eq!(eh_pe_read(&[0xff, 0x7f], 0, 0, 0x01, 8).unwrap().0, 0x3fff);
        // sleb128 -1: [0x7f].
        assert_eq!(eh_pe_read(&[0x7f], 0, 0, 0x09, 8).unwrap().0, u64::MAX);
        // sleb128 -128: [0x80, 0x7f].
        assert_eq!(
            eh_pe_read(&[0x80, 0x7f], 0, 0, 0x09, 8).unwrap().0,
            u64::MAX - 127
        );
        // Eleven continuation bytes cannot be a 64-bit value.
        let long = [0x80; 11];
        assert_eq!(eh_pe_skip(&long, 0, 0x01, 8), None);
        assert_eq!(eh_pe_read(&long, 0, 0, 0x01, 8), None);
        // Ten continuation bytes plus a terminator still parse (the
        // cap refuses the eleventh continuation, not the tenth).
        let mut eleven = [0x80; 11];
        eleven[10] = 0x01;
        assert_eq!(eh_pe_skip(&eleven, 0, 0x01, 8), Some(11));
        assert!(eh_pe_read(&eleven, 0, 0, 0x01, 8).is_some());
    }

    #[test]
    fn eh_bases_cover_absolute_pcrel_and_datarel() {
        let data = [0u8, 0, 0, 0, 0x10, 0x00];
        // pcrel: section address + position + raw.
        assert_eq!(
            eh_pe_read(&data, 4, 0x4000, 0x12, 8).unwrap(),
            (0x4000 + 4 + 0x10, 6)
        );
        // datarel: section address + raw.
        assert_eq!(
            eh_pe_read(&data, 4, 0x4000, 0x32, 8).unwrap(),
            (0x4000 + 0x10, 6)
        );
        // absolute: raw only.
        assert_eq!(eh_pe_read(&data, 4, 0x4000, 0x02, 8).unwrap(), (0x10, 6));
        // Unknown application bits refuse.
        assert_eq!(eh_pe_read(&data, 4, 0x4000, 0x22, 8), None);
        assert_eq!(eh_pe_read(&data, 4, 0x4000, 0x42, 8), None);
    }
}

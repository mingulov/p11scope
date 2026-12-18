//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Demand-paged queries: the readers that map a file today keep doing
//! so, queried with the same parse core as [`crate::ElfSnapshot`], so
//! facts and segment-range refusals agree exactly with the snapshot
//! (PT_INTERP validation is snapshot-side only). Parsed bytes are never
//! retained.

use crate::ElfError;
use crate::classify::{ElfAbi, classified_validated_object};
use crate::exports::{
    RawScanElfFacts, export_table_bytes, exports_matching_in_object, needed_libraries_in_object,
    raw_scan_facts_from_bytes,
};

#[allow(clippy::type_complexity)]
fn export_facts_from_mmap(
    mmap: &memmap2::Mmap,
    wanted: &[&str],
) -> Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), ElfError> {
    // The same segment-range validation the snapshot applies: without it,
    // `file_offset` translates through corrupt headers to offsets past EOF.
    let (object, abi, _) = classified_validated_object(mmap)?;
    let exports = exports_matching_in_object(&object, wanted, &[]).exports;
    Ok((abi, exports, export_table_bytes(&object, mmap.len() as u64)))
}

/// `(abi, exports)` for `wanted` without reading the whole file: the image is
/// demand-paged through a shared mapping and queried with the same
/// `object`-based core as [`crate::ElfSnapshot`], so facts and segment-range
/// refusals agree exactly with the snapshot oracle (PT_INTERP validation is
/// snapshot-side only). Returns the structural table bytes the query
/// logically consumed, for budget charging. Every mapping failure takes
/// the read-failure shape; parsed bytes are never retained.
// The tuple return is the frozen A5 API; no alias without a new public type.
#[allow(clippy::type_complexity)]
pub fn read_export_facts(
    file: &std::fs::File,
    wanted: &[&str],
) -> Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), ElfError> {
    // SAFETY: a read-only shared mapping of the file; the bytes are only read
    // through the parser's checked accessors, never written or retained.
    // This relies on memmap2's no-concurrent-modification contract: the file
    // must not be modified while mapped. A truncation landing mid-parse
    // raises SIGBUS and aborts the process rather than surfacing a catchable
    // error. The window is microseconds (parse, walk, and charge touch table
    // pages only); torn reads are fenced by the pin-before/after discipline
    // on the scan path, upgrades replace files by rename rather than in-place
    // truncation, and the residual exposure is the accepted ld.so-class risk
    // every consumer of a mapped executable shares.
    let mmap = unsafe { memmap2::Mmap::map(file) }.map_err(|error| ElfError::Read {
        detail: error.to_string(),
    })?;
    export_facts_from_mmap(&mmap, wanted)
}

/// The export-facts query with an explicit upper bound on the logical byte
/// range mapped from `file`. This is an admission bound, not a measurement of
/// disk reads, page faults, allocator use, or resident memory.
#[allow(clippy::type_complexity)]
pub fn read_export_facts_bounded(
    file: &std::fs::File,
    wanted: &[&str],
    max_mapped_bytes: u64,
) -> Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), ElfError> {
    let file_len = file
        .metadata()
        .map_err(|error| ElfError::Metadata {
            detail: error.to_string(),
        })?
        .len();
    if file_len > max_mapped_bytes {
        return Err(ElfError::Read {
            detail: format!(
                "file length {file_len} exceeds reserved mapped-byte bound {max_mapped_bytes}"
            ),
        });
    }
    let mapped_len = usize::try_from(file_len).map_err(|_| ElfError::Read {
        detail: format!("file length {file_len} does not fit address space"),
    })?;
    // SAFETY: the declared mapping is read-only and no longer than both the
    // current file and the caller's reservation. The same concurrent file
    // modification limitation documented on `read_export_facts` applies.
    let mmap =
        unsafe { memmap2::MmapOptions::new().len(mapped_len).map(file) }.map_err(|error| {
            ElfError::Read {
                detail: error.to_string(),
            }
        })?;
    export_facts_from_mmap(&mmap, wanted)
}

/// The raw-scan companion to `read_export_facts_bounded`, using the same
/// object parser and mapping bound. `presence` names caller-chosen symbols
/// whose mere presence is reported (see
/// [`RawScanElfFacts::presence_present`]).
pub fn read_raw_scan_facts_bounded(
    file: &std::fs::File,
    wanted: &[&str],
    presence: &[&str],
    max_mapped_bytes: u64,
) -> Result<RawScanElfFacts, ElfError> {
    let len = file
        .metadata()
        .map_err(|error| ElfError::Metadata {
            detail: error.to_string(),
        })?
        .len();
    if len > max_mapped_bytes {
        return Err(ElfError::MappedBoundExceeded {
            len,
            max: max_mapped_bytes,
        });
    }
    let len = usize::try_from(len).map_err(|_| ElfError::MappedLengthNotAddressable)?;
    // SAFETY: read-only and no longer than the current file/reservation;
    // the caller retains the pin-before/after discipline.
    let bytes = unsafe { memmap2::MmapOptions::new().len(len).map(file) }.map_err(|error| {
        ElfError::Read {
            detail: error.to_string(),
        }
    })?;
    raw_scan_facts_from_bytes(&bytes, wanted, presence)
}

/// DT_NEEDED library names of an ELF object, in dynamic-section order.
/// Parsed from a read-only mapping with the same classification and
/// segment-range validation as the export queries, so corrupt headers
/// refuse before any string is read. An object without a dynamic section
/// (statically linked) needs nothing and yields an empty list. Names are
/// returned verbatim; the caller decides which ones to resolve and how.
pub fn needed_libraries(file: &std::fs::File) -> Result<Vec<String>, ElfError> {
    // SAFETY: a read-only shared mapping of the file; the bytes are only read
    // through the parser's checked accessors, never written or retained.
    // This relies on memmap2's no-concurrent-modification contract, the same
    // residual exposure documented on `read_export_facts`.
    let mmap = unsafe { memmap2::Mmap::map(file) }.map_err(|error| ElfError::Read {
        detail: error.to_string(),
    })?;
    needed_libraries_from_mmap(&mmap)
}

fn needed_libraries_from_mmap(mmap: &memmap2::Mmap) -> Result<Vec<String>, ElfError> {
    let (object, _, _) = classified_validated_object(mmap)?;
    needed_libraries_in_object(&object)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    fn open(bytes: &[u8]) -> (std::fs::File, std::path::PathBuf) {
        let dir = fixture::unique_dir("mapped");
        let path = fixture::write_file(&dir, "case.so", bytes);
        (std::fs::File::open(&path).unwrap(), dir)
    }

    #[test]
    fn demand_paged_exports_agree_with_the_snapshot() {
        let dir = fixture::unique_dir("mapped-agree");
        let bytes = std::fs::read(fixture::gcc_provider(&dir, "provider")).unwrap();
        let (file, _dir) = open(&bytes);
        let wanted = ["C_GetFunctionList", "NSC_GetFunctionList", "C_NotThere"];
        let (abi, exports, charged) = read_export_facts(&file, &wanted).unwrap();
        assert_eq!(abi, ElfAbi::Lp64);
        assert_eq!(exports.len(), 2);
        assert!(charged > 0, "the query charges its structural tables");
        let snapshot = crate::ElfSnapshot::from_vec(bytes).unwrap();
        assert_eq!(snapshot.exports_matching(&wanted).unwrap(), exports);
        // The bounded twin with an exact reservation preserves facts.
        let len = file.metadata().unwrap().len();
        assert_eq!(
            read_export_facts_bounded(&file, &wanted, len).unwrap(),
            (abi, exports, charged)
        );
    }

    #[test]
    fn bounded_mapping_refuses_past_the_reservation() {
        let dir = fixture::unique_dir("mapped-bounded");
        let bytes = std::fs::read(fixture::gcc_provider(&dir, "provider")).unwrap();
        let (file, _dir) = open(&bytes);
        let len = file.metadata().unwrap().len();
        // An exact reservation admits (strict `>`).
        assert!(read_export_facts_bounded(&file, &[], len).is_ok());
        let error = read_export_facts_bounded(&file, &[], len - 1).unwrap_err();
        assert_eq!(
            error,
            ElfError::Read {
                detail: format!(
                    "file length {len} exceeds reserved mapped-byte bound {}",
                    len - 1
                )
            }
        );
        // The raw-scan twin reports the same bound without the prefix.
        assert_eq!(
            read_raw_scan_facts_bounded(&file, &[], &[], len - 1).unwrap_err(),
            ElfError::MappedBoundExceeded { len, max: len - 1 }
        );
    }

    #[test]
    fn table_charge_clamps_to_the_mapped_length() {
        // Overlapping dynamic tables whose raw sizes exceed the file:
        // the charge clamps to the mapped length instead of counting
        // the same bytes twice.
        let dir = fixture::unique_dir("mapped-clamp");
        let bytes = std::fs::read(fixture::gcc_provider(&dir, "provider")).unwrap();
        let len = bytes.len() as u64;
        let shoff = fixture::get_u64(&bytes, 0x28) as usize;
        let shentsize = fixture::get_u16(&bytes, 0x3a) as usize;
        let shnum = fixture::get_u16(&bytes, 0x3c) as usize;
        let mut patched = bytes.clone();
        for index in 0..shnum {
            let at = shoff + index * shentsize;
            let kind = u32::from_le_bytes(patched[at + 4..at + 8].try_into().unwrap());
            if kind == 11 || kind == 3 {
                let off = fixture::get_u64(&patched, at + 24);
                // Whole entries only, so the parser still reads them.
                fixture::put_u64(&mut patched, at + 32, (len - off) / 24 * 24);
            }
        }
        let (file, _dir) = open(&patched);
        let (_, _, charged) = read_export_facts(&file, &[]).unwrap();
        assert_eq!(charged, len, "overlapping tables clamp to the file");
    }

    #[test]
    fn raw_scan_bounded_matches_the_snapshot_facts() {
        let dir = fixture::unique_dir("mapped-raw");
        let bytes = std::fs::read(fixture::gcc_getter_provider(&dir, "getters")).unwrap();
        let (file, _dir) = open(&bytes);
        let len = file.metadata().unwrap().len();
        let facts = read_raw_scan_facts_bounded(
            &file,
            &["C_GetFunctionList"],
            &["C_GetInterface", "C_GetInterfaceList"],
            len,
        )
        .unwrap();
        assert_eq!(facts.abi, ElfAbi::Lp64);
        assert_eq!(facts.exports.len(), 1);
        assert!(facts.presence_present);
        assert!(!facts.witness_fault);
        let snapshot = crate::ElfSnapshot::from_vec(bytes).unwrap();
        let from_snapshot = snapshot
            .raw_scan_facts(
                &["C_GetFunctionList"],
                &["C_GetInterface", "C_GetInterfaceList"],
            )
            .unwrap();
        assert_eq!(facts.exports, from_snapshot.exports);
        assert_eq!(
            facts.excluded_anchor_ranges,
            from_snapshot.excluded_anchor_ranges
        );
        assert_eq!(facts.structural_bytes, from_snapshot.structural_bytes);
        assert_eq!(facts.work_units, from_snapshot.work_units);
    }

    #[test]
    fn needed_libraries_follow_dynamic_order_and_empty_static() {
        let dir = fixture::unique_dir("mapped-needed");
        let bytes = std::fs::read(fixture::gcc_libc_provider(&dir, "libcuser")).unwrap();
        let (file, _dir) = open(&bytes);
        let needed = needed_libraries(&file).unwrap();
        assert_eq!(needed, vec!["libc.so.6".to_string()]);
        // A hermetic executable without a dynamic section needs nothing.
        let bytes = std::fs::read(fixture::gcc(
            &dir,
            "static",
            "void entry_point(void) {}\n",
            &["-nostdlib", "-e", "entry_point"],
        ))
        .unwrap();
        let (file, _dir) = open(&bytes);
        assert_eq!(needed_libraries(&file).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn corrupt_dynamic_strings_refuse_with_named_errors() {
        let dir = fixture::unique_dir("mapped-corrupt");
        let bytes = std::fs::read(fixture::gcc_libc_provider(&dir, "libcuser")).unwrap();
        // The dynamic table is read from its section: a NEEDED offset
        // past the linked string table cannot be read.
        let sections = fixture::section_headers(&bytes);
        let dynamic = sections
            .iter()
            .find(|(kind, _, _, _)| *kind == 6)
            .expect("a dynamic section");
        let (dyn_off, dyn_size) = (dynamic.1, dynamic.2);
        let mut patched = bytes.clone();
        for entry in (0..dyn_size).step_by(16) {
            if fixture::get_u64(&patched, dyn_off + entry) == 1 {
                fixture::put_u64(&mut patched, dyn_off + entry + 8, 0xffffff);
            }
        }
        let (file, _dir) = open(&patched);
        assert_eq!(
            needed_libraries(&file).unwrap_err(),
            ElfError::InvalidNeededString
        );
        // A dynamic section linked nowhere refuses as a corrupt table.
        let shoff = fixture::get_u64(&bytes, 0x28) as usize;
        let shentsize = fixture::get_u16(&bytes, 0x3a) as usize;
        let shnum = fixture::get_u16(&bytes, 0x3c) as usize;
        let mut patched = bytes.clone();
        for index in 0..shnum {
            let at = shoff + index * shentsize;
            if u32::from_le_bytes(patched[at + 4..at + 8].try_into().unwrap()) == 6 {
                fixture::put_u32(&mut patched, at + 40, 9999);
            }
        }
        let (file, _dir) = open(&patched);
        assert_eq!(
            needed_libraries(&file).unwrap_err(),
            ElfError::InvalidDynamicTable
        );
        // A non-UTF-8 NEEDED name refuses explicitly.
        let mut patched = bytes.clone();
        let needle = b"libc.so.6";
        let mut found = false;
        for window in 0..patched.len().saturating_sub(needle.len()) {
            if patched[window..window + needle.len()] == *needle {
                patched[window] = 0xFF;
                found = true;
            }
        }
        assert!(found, "the NEEDED name occurs in the file");
        let (file, _dir) = open(&patched);
        assert_eq!(
            needed_libraries(&file).unwrap_err(),
            ElfError::NeededNotUtf8
        );
    }

    #[test]
    fn mapping_failures_take_the_read_failure_shape() {
        let dir = fixture::unique_dir("mapped-dir");
        let file = std::fs::File::open(&dir).unwrap();
        assert!(matches!(
            read_export_facts(&file, &[]).unwrap_err(),
            ElfError::Read { .. }
        ));
        assert!(matches!(
            needed_libraries(&file).unwrap_err(),
            ElfError::Read { .. }
        ));
    }
}

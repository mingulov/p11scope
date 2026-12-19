//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! File-taking queries, served by the re-extracted owner: bounded reads
//! that never map the file (a retained read up to the bound, else the
//! scattered ranged proof), each proof charged to the caller's
//! per-open [`ProofMeter`]. Facts and refusals are the owner's.

use crate::ElfError;
use crate::classify::ElfAbi;
use crate::exports::RawScanElfFacts;
use crate::owner::elf_hash::ProofMeter;

/// `(abi, exports, charged_bytes)` for `wanted` (owner
/// `read_export_facts`).
// The tuple return is the frozen A5 API; no alias without a new public type.
#[allow(clippy::type_complexity)]
pub fn read_export_facts(
    file: &std::fs::File,
    wanted: &[&str],
    meter: &mut ProofMeter,
) -> Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), ElfError> {
    crate::owner::elf_exports::read_export_facts(file, wanted, meter).map_err(ElfError::from_owner)
}

/// The export-facts query with an explicit bound on the bytes retained
/// from `file` (owner `read_export_facts_bounded`).
#[allow(clippy::type_complexity)]
pub fn read_export_facts_bounded(
    file: &std::fs::File,
    wanted: &[&str],
    max_retained_bytes: u64,
    meter: &mut ProofMeter,
) -> Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), ElfError> {
    crate::owner::elf_exports::read_export_facts_bounded(file, wanted, max_retained_bytes, meter)
        .map_err(ElfError::from_owner)
}

/// The raw-scan companion to [`read_export_facts_bounded`] (owner
/// `read_raw_scan_facts_bounded`). `presence` names caller-chosen
/// symbols whose mere presence is reported (see
/// [`RawScanElfFacts::presence_present`]).
pub fn read_raw_scan_facts_bounded(
    file: &std::fs::File,
    wanted: &[&str],
    presence: &[&str],
    max_retained_bytes: u64,
    meter: &mut ProofMeter,
) -> Result<RawScanElfFacts, ElfError> {
    crate::presence::with(presence, || {
        crate::owner::elf_rawscan::read_raw_scan_facts_bounded(
            file,
            wanted,
            max_retained_bytes,
            meter,
        )
    })
    .map(RawScanElfFacts::from)
    .map_err(ElfError::from_owner)
}

/// DT_NEEDED library names in dynamic-section order (owner
/// `needed_libraries`): the section and dynamic-segment views must
/// agree, else the names are unproven and the query refuses.
pub fn needed_libraries(
    file: &std::fs::File,
    meter: &mut ProofMeter,
) -> Result<Vec<String>, ElfError> {
    crate::owner::elf_needed::needed_libraries(file, meter).map_err(ElfError::from_owner)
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
        let (abi, exports, charged) =
            read_export_facts(&file, &wanted, &mut crate::ProofMeter::for_test()).unwrap();
        assert_eq!(abi, ElfAbi::Lp64);
        assert_eq!(exports.len(), 2);
        assert!(charged > 0, "the query charges its structural tables");
        let snapshot = crate::ElfSnapshot::from_vec(bytes).unwrap();
        assert_eq!(snapshot.exports_matching(&wanted).unwrap(), exports);
        // The bounded twin with an exact reservation preserves facts.
        let len = file.metadata().unwrap().len();
        assert_eq!(
            read_export_facts_bounded(&file, &wanted, len, &mut crate::ProofMeter::for_test())
                .unwrap(),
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
        assert!(
            read_export_facts_bounded(&file, &[], len, &mut crate::ProofMeter::for_test()).is_ok()
        );
        let error =
            read_export_facts_bounded(&file, &[], len - 1, &mut crate::ProofMeter::for_test())
                .unwrap_err();
        assert_eq!(
            error,
            ElfError::Read {
                detail: format!("file length {len} exceeds reserved byte bound {}", len - 1)
            }
        );
        // The raw-scan twin reports the same bound without the prefix.
        assert_eq!(
            read_raw_scan_facts_bounded(
                &file,
                &[],
                &[],
                len - 1,
                &mut crate::ProofMeter::for_test()
            )
            .unwrap_err(),
            ElfError::MappedBoundExceeded { len, max: len - 1 }
        );
    }

    #[test]
    fn overlapping_tables_past_the_file_refuse_as_unproven() {
        // Overlapping dynamic tables whose raw sizes exceed the file:
        // the v0.8.1 owner proves the exports witness incomplete and
        // refuses, where the mapped read clamped the charge to the
        // file length.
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
        let error = read_export_facts(&file, &[], &mut crate::ProofMeter::for_test()).unwrap_err();
        assert_eq!(
            error.reason(),
            "export facts unproven: the exports witness is incomplete; exports are unproven",
            "overlapping tables past the file refuse"
        );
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
            &mut crate::ProofMeter::for_test(),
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
                &mut crate::ProofMeter::for_test(),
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
        let needed = needed_libraries(&file, &mut crate::ProofMeter::for_test()).unwrap();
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
        assert_eq!(
            needed_libraries(&file, &mut crate::ProofMeter::for_test()).unwrap(),
            Vec::<String>::new()
        );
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
            needed_libraries(&file, &mut crate::ProofMeter::for_test()).unwrap_err(),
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
            needed_libraries(&file, &mut crate::ProofMeter::for_test()).unwrap_err(),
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
            needed_libraries(&file, &mut crate::ProofMeter::for_test()).unwrap_err(),
            ElfError::NeededNotUtf8
        );
    }

    #[test]
    fn mapping_failures_take_the_read_failure_shape() {
        // A directory fd: the v0.8.1 owner refuses any non-regular file
        // before reading (the mapped read failed in the mapping).
        let dir = fixture::unique_dir("mapped-dir");
        let file = std::fs::File::open(&dir).unwrap();
        assert_eq!(
            read_export_facts(&file, &[], &mut crate::ProofMeter::for_test()).unwrap_err(),
            ElfError::NotRegularFile
        );
        assert_eq!(
            needed_libraries(&file, &mut crate::ProofMeter::for_test()).unwrap_err(),
            ElfError::NotRegularFile
        );
    }
}

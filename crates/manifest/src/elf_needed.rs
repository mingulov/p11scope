//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! DT_NEEDED answers: the section walk, the loader's PT_DYNAMIC
//! view, and the agreement gate, whole-bytes and scattered.

use crate::elf::{
    MAX_BOUNDED_PROOF_BYTES, MAX_DT_NEEDED_ENTRIES, MAX_DT_NEEDED_NAME_BYTES,
    MAX_DT_NEEDED_TOTAL_BYTES, MAX_DYNAMIC_ENTRIES_SCANNED, exports_proof_within_prefix,
};
use crate::elf_hash::HashWorkBudget;
use crate::elf_snapshot::classified_validated_object;
use object::elf;
use object::read::elf::ProgramHeader as _;
use std::os::unix::fs::FileExt as _;

/// DT_NEEDED library names of an ELF object, in dynamic-section order.
/// Whole files parse from one capped retention with the same
/// classification and segment-range validation as the export queries,
/// so corrupt headers refuse before any string is read; files past
/// the retention resolve names from their fetched tables instead. An
/// object without a dynamic section (statically linked) needs nothing
/// and yields an empty list. Names are returned verbatim; the caller
/// decides which ones to resolve and how. Never a mapping.
pub fn needed_libraries(file: &std::fs::File) -> Result<Vec<String>, String> {
    needed_libraries_metered(file).0
}

/// [`needed_libraries`] with the agreement proof's spend on every
/// arm: `(result, hash bytes, hash steps)`. A looping caller debits
/// the meter per file so hostile chains cannot mint a fresh
/// allowance per sibling.
pub fn needed_libraries_metered(file: &std::fs::File) -> (Result<Vec<String>, String>, u64, u64) {
    // A file already past the retention resolves names straight from
    // its fetched tables: retention would only discard. Same names
    // either way (the ranged walk mirrors the contiguous one).
    let len = match file.metadata() {
        Ok(metadata) => metadata.len(),
        Err(error) => return (Err(format!("metadata failed: {error}")), 0, 0),
    };
    if len > MAX_BOUNDED_PROOF_BYTES {
        return needed_libraries_scattered(file);
    }
    match crate::identity::read_object_bytes_capped(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        MAX_BOUNDED_PROOF_BYTES,
    ) {
        Ok(crate::identity::CappedRead::Complete { data, .. }) => {
            needed_libraries_from_bytes(&data)
        }
        Ok(crate::identity::CappedRead::OverCap { .. }) => needed_libraries_scattered(file),
        Err(reason) => (Err(reason), 0, 0),
    }
}

/// [`needed_libraries`] from ranged reads past the retention: the
/// same ranged fetch and agreement the scattered inspection runs,
/// with the `DT_NEEDED` walk over the agreed strings.
fn needed_libraries_scattered(file: &std::fs::File) -> (Result<Vec<String>, String>, u64, u64) {
    let mut budget = HashWorkBudget::per_open();
    let proof = match crate::ranged::fetch_ranged_elf_with_proof_budget(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        &[],
        &mut budget,
    ) {
        Ok(proof) => proof,
        Err(reason) => return (Err(reason), budget.bytes_moved(), budget.steps_spent()),
    };
    let spend = (proof.hash_bytes, proof.hash_steps);
    let names = crate::ranged::needed_libraries_in_ranged(&proof.ranged, proof.agree);
    (names, spend.0, spend.1)
}

fn needed_libraries_from_bytes(data: &[u8]) -> (Result<Vec<String>, String>, u64, u64) {
    let (object, _, _) = match classified_validated_object(data) {
        Ok(validated) => validated,
        Err(reason) => return (Err(reason), 0, 0),
    };
    // The section walk first: structural bounds (entry floods,
    // over-long names, runaway totals) refuse with their specific
    // caps before any view comparison — hostile tables trip those
    // first.
    let names = match needed_libraries_in_object(&object) {
        Ok(names) => names,
        Err(reason) => return (Err(reason), 0, 0),
    };
    // The loader reads `PT_DYNAMIC`, never section headers: parse
    // that view (stopping at `DT_NULL`, strings bounded by
    // `DT_STRSZ`) and require exact agreement with the section
    // walk before any name returns — a split array or string view
    // names a decoy the loader never reads. Without a
    // `PT_DYNAMIC` segment the loader loads no dependencies, so
    // the answer is empty whatever the section table claims.
    let loader_names = match needed_libraries_loader_view(data, &object) {
        Ok(names) => names,
        Err(reason) => return (Err(reason), 0, 0),
    };
    let Some(loader_names) = loader_names else {
        return (Ok(Vec::new()), 0, 0);
    };
    if loader_names != names {
        return (
            Err(
                "the section and dynamic-segment views disagree; needed libraries are unproven"
                    .to_string(),
            ),
            0,
            0,
        );
    }
    // Then the agreement gate (ruling A, Devin 5): the symbol/hash
    // views must also agree before names return. Static files agree
    // vacuously and return empty, exactly as before.
    let mut hash_budget = HashWorkBudget::per_open();
    if !exports_proof_within_prefix(data, &mut hash_budget) {
        let reason = if hash_budget.exhausted() {
            "the hash-work budget was exhausted; needed libraries are unproven".to_string()
        } else {
            "the section and dynamic-segment views disagree; needed libraries are unproven"
                .to_string()
        };
        return (
            Err(reason),
            hash_budget.bytes_moved(),
            hash_budget.steps_spent(),
        );
    }
    (
        Ok(loader_names),
        hash_budget.bytes_moved(),
        hash_budget.steps_spent(),
    )
}

/// `DT_NEEDED` names from the loader's `PT_DYNAMIC` view over
/// retained `data`: entries stop at the first `DT_NULL` and every
/// string is bounded by the loader's `DT_STRTAB`/`DT_STRSZ` range.
/// `None` when no `PT_DYNAMIC` segment exists (the loader needs
/// nothing). The same flood caps and refusal messages as the
/// section walk.
fn needed_libraries_loader_view(
    data: &[u8],
    object: &object::File<'_>,
) -> Result<Option<Vec<String>>, String> {
    let class64 = matches!(object, object::File::Elf64(_));
    macro_rules! view {
        ($elf:expr) => {{
            let elf = $elf;
            let endian = elf.endian();
            let mut loads: Vec<(u64, u64, u64)> = Vec::new();
            let mut dynamic_range = None;
            for header in elf.elf_program_headers() {
                let (offset, filesz) = header.file_range(endian);
                match header.p_type(endian) {
                    elf::PT_LOAD => {
                        let vaddr: u64 = header.p_vaddr(endian).into();
                        loads.push((vaddr, offset, filesz));
                    }
                    elf::PT_DYNAMIC if dynamic_range.is_none() => {
                        let vaddr: u64 = header.p_vaddr(endian).into();
                        dynamic_range = Some((offset, vaddr, filesz));
                    }
                    _ => {}
                }
            }
            let Some((dyn_off, dyn_vaddr, dyn_filesz)) = dynamic_range else {
                return Ok(None);
            };
            // The loader reads the array at `p_vaddr` through the
            // loads, never at `p_offset`: a segment whose address
            // does not land on its file range names a decoy array.
            if !crate::elf_agreement::loader_dynamic_segment_agrees(
                &loads, dyn_vaddr, dyn_off, dyn_filesz,
            ) {
                return Err(
                    "the section and dynamic-segment views disagree; needed libraries are unproven"
                        .to_string(),
                );
            }
            let invalid_table = "invalid ELF dynamic table".to_string();
            let (Ok(dyn_off), Ok(dyn_filesz)) =
                (usize::try_from(dyn_off), usize::try_from(dyn_filesz))
            else {
                return Err(invalid_table);
            };
            let Some(dynamic_end) = dyn_off.checked_add(dyn_filesz) else {
                return Err(invalid_table);
            };
            let Some(dynamic) = data.get(dyn_off..dynamic_end) else {
                return Err(invalid_table);
            };
            let Some(tags) = crate::elf_agreement::parse_dynamic_tags(dynamic, class64) else {
                return Err(
                    "the section and dynamic-segment views disagree; needed libraries are unproven"
                        .to_string(),
                );
            };
            let Some(strtab_off) = crate::elf_agreement::translate_load_addr(&loads, tags.strtab)
            else {
                return Err("invalid DT_NEEDED string".to_string());
            };
            let (Ok(strtab_off), Ok(strsz)) =
                (usize::try_from(strtab_off), usize::try_from(tags.strsz))
            else {
                return Err("invalid DT_NEEDED string".to_string());
            };
            let Some(strings_end) = strtab_off.checked_add(strsz) else {
                return Err("invalid DT_NEEDED string".to_string());
            };
            let Some(strings) = data.get(strtab_off..strings_end) else {
                return Err("invalid DT_NEEDED string".to_string());
            };
            let entry_size = if class64 { 16usize } else { 8usize };
            let mut needed = Vec::new();
            let mut scanned = 0usize;
            let mut total_name_bytes = 0usize;
            for chunk in dynamic.chunks_exact(entry_size) {
                scanned += 1;
                if scanned > MAX_DYNAMIC_ENTRIES_SCANNED {
                    return Err(format!(
                        "ELF dynamic table exceeds {MAX_DYNAMIC_ENTRIES_SCANNED} entries"
                    ));
                }
                let (tag, value) = if class64 {
                    (
                        i64::from_le_bytes(chunk[0..8].try_into().unwrap()),
                        u64::from_le_bytes(chunk[8..16].try_into().unwrap()),
                    )
                } else {
                    (
                        i32::from_le_bytes(chunk[0..4].try_into().unwrap()) as i64,
                        u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as u64,
                    )
                };
                if tag == 0 {
                    break;
                }
                if tag != elf::DT_NEEDED {
                    continue;
                }
                if needed.len() >= MAX_DT_NEEDED_ENTRIES {
                    return Err(format!("DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}"));
                }
                let Ok(at) = usize::try_from(value) else {
                    return Err("invalid DT_NEEDED string".to_string());
                };
                let Some(tail) = strings.get(at..) else {
                    return Err("invalid DT_NEEDED string".to_string());
                };
                let Some(end) = tail.iter().position(|byte| *byte == 0) else {
                    return Err("invalid DT_NEEDED string".to_string());
                };
                let bytes = &tail[..end];
                if bytes.len() > MAX_DT_NEEDED_NAME_BYTES {
                    return Err(format!(
                        "DT_NEEDED name exceeds {MAX_DT_NEEDED_NAME_BYTES} bytes"
                    ));
                }
                total_name_bytes = total_name_bytes.saturating_add(bytes.len());
                if total_name_bytes > MAX_DT_NEEDED_TOTAL_BYTES {
                    return Err(format!(
                        "DT_NEEDED names exceed {MAX_DT_NEEDED_TOTAL_BYTES} bytes total"
                    ));
                }
                let name = std::str::from_utf8(bytes)
                    .map_err(|_| "DT_NEEDED name is not valid UTF-8".to_string())?;
                needed.push(name.to_string());
            }
            return Ok(Some(needed));
        }};
    }
    match object {
        object::File::Elf32(object) => view!(object),
        object::File::Elf64(object) => view!(object),
        _ => unreachable!("classified ELF"),
    }
}

pub(crate) fn needed_libraries_in_object(object: &object::File<'_>) -> Result<Vec<String>, String> {
    macro_rules! walk {
        ($elf:expr) => {{
            // Absent dynamic section means statically linked: no names.
            // Corrupt table data refuses instead of yielding a partial list.
            let table = $elf
                .elf_dynamic_table()
                .map_err(|_| "invalid ELF dynamic table".to_string())?;
            // Every allocation here is capped before it grows: the
            // scanned entries (time), the kept names (count), each
            // name (length), and their total. Real tables are dozens
            // of short names; only crafted floods refuse.
            let mut needed = Vec::new();
            let mut scanned = 0usize;
            let mut total_name_bytes = 0usize;
            for entry in table.iter() {
                scanned += 1;
                if scanned > MAX_DYNAMIC_ENTRIES_SCANNED {
                    return Err(format!(
                        "ELF dynamic table exceeds {MAX_DYNAMIC_ENTRIES_SCANNED} entries"
                    ));
                }
                // The loader stops at the terminator; entries past
                // it name no dependency on either view.
                if entry.tag == 0 {
                    break;
                }
                if entry.tag != elf::DT_NEEDED {
                    continue;
                }
                if needed.len() >= MAX_DT_NEEDED_ENTRIES {
                    return Err(format!("DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}"));
                }
                let bytes = table
                    .string(entry)
                    .map_err(|_| "invalid DT_NEEDED string".to_string())?;
                if bytes.len() > MAX_DT_NEEDED_NAME_BYTES {
                    return Err(format!(
                        "DT_NEEDED name exceeds {MAX_DT_NEEDED_NAME_BYTES} bytes"
                    ));
                }
                total_name_bytes = total_name_bytes.saturating_add(bytes.len());
                if total_name_bytes > MAX_DT_NEEDED_TOTAL_BYTES {
                    return Err(format!(
                        "DT_NEEDED names exceed {MAX_DT_NEEDED_TOTAL_BYTES} bytes total"
                    ));
                }
                let name = std::str::from_utf8(bytes)
                    .map_err(|_| "DT_NEEDED name is not valid UTF-8".to_string())?;
                needed.push(name.to_string());
            }
            return Ok(needed);
        }};
    }
    match object {
        object::File::Elf32(object) => walk!(object),
        object::File::Elf64(object) => walk!(object),
        _ => unreachable!("classified ELF"),
    }
}

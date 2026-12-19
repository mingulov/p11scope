//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One object's `DT_NEEDED` names and optional `DT_SONAME` through
//! bounded spans (header, program headers, dynamic array, string
//! table). The spans are charged to the caller's budgets — including
//! spans of failed parses — and refused before reading when they would
//! exceed the remaining allowances.

use std::fs::File;
use std::os::unix::fs::FileExt as _;

use crate::bytes::{le_u16, le_u32, le_u64};
use crate::owner::loader_view::{LoadSegment, LoaderView};

/// The `DT_NEEDED` names and optional `DT_SONAME` of one object, as raw
/// bytes (no UTF-8 requirement: the analysis name-tests bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeededFacts {
    pub needed: Vec<Vec<u8>>,
    pub soname: Option<Vec<u8>>,
}

/// Why one object's bounded read failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeededError {
    /// Bad magic, big-endian, truncated spans, an untranslatable
    /// string-table address, an unterminated name, or an I/O failure.
    Malformed,
    /// A span would exceed the per-analysis budget or the remaining
    /// per-capture allowance.
    OverBudget,
    /// A needed or soname string longer than the name limit.
    NameTooLong,
}

impl std::fmt::Display for NeededError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            NeededError::Malformed => "malformed",
            NeededError::OverBudget => "over budget",
            NeededError::NameTooLong => "name too long",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for NeededError {}

/// The caller's bounds for one [`read_needed`] parse: the total span
/// bytes one analysis may move, the total span bytes the capture may
/// still move past `capture_base`, and the longest accepted name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeededLimits {
    /// At most this many span bytes per analysis, charging every span
    /// read including duplicates and failed parses.
    pub max_analysis_bytes: u64,
    /// At most this many span bytes per capture past `capture_base`.
    pub max_capture_bytes: u64,
    /// A name longer than this many bytes fails the parse on its own.
    pub max_name_bytes: usize,
}

/// One bounded span read: bytes are charged before the read, so failed
/// parses still account for the spans they attempted, and no span can
/// over-allocate past the per-analysis budget. The remaining per-capture
/// allowance is checked before touching the file, so a starved analysis
/// refuses the span instead of over-reading past the capture cap.
struct BoundedReader<'a> {
    file: &'a File,
    charge: &'a mut u64,
    capture_base: u64,
    limits: &'a NeededLimits,
}

impl BoundedReader<'_> {
    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, NeededError> {
        *self.charge = self.charge.saturating_add(len as u64);
        if *self.charge > self.limits.max_analysis_bytes {
            return Err(NeededError::OverBudget);
        }
        if self.capture_base.saturating_add(*self.charge) > self.limits.max_capture_bytes {
            return Err(NeededError::OverBudget);
        }
        let mut buf = vec![0u8; len];
        self.file
            .read_exact_at(&mut buf, offset)
            .map_err(|_| NeededError::Malformed)?;
        Ok(buf)
    }
}

/// Read one object's `DT_NEEDED` names and optional `DT_SONAME`
/// through bounded spans (header, program headers, dynamic array,
/// string table). Every span is charged to `charge` (the per-analysis
/// total) including spans of failed parses, and refused before reading
/// when it would exceed the remaining per-capture allowance past
/// `capture_base`. Both 32- and 64-bit little-endian objects parse;
/// anything else — bad magic, big-endian, truncated spans, an
/// untranslatable string-table address, an unterminated name — is
/// `Malformed`. A name longer than the limit is `NameTooLong`. An
/// object with no program headers or no `PT_DYNAMIC` is honestly empty
/// (statically linked as far as `DT_NEEDED` shows), not malformed.
pub fn read_needed(
    file: &File,
    charge: &mut u64,
    capture_base: u64,
    limits: &NeededLimits,
) -> Result<NeededFacts, NeededError> {
    let mut reader = BoundedReader {
        file,
        charge,
        capture_base,
        limits,
    };
    let ehdr = reader.read_at(0, 64)?;
    if ehdr[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Err(NeededError::Malformed);
    }
    let bits32 = match ehdr[4] {
        1 => true,
        2 => false,
        _ => return Err(NeededError::Malformed),
    };
    if ehdr[5] != 1 {
        return Err(NeededError::Malformed);
    }
    let (phoff, phentsize, phnum) = if bits32 {
        (
            u64::from(le_u32(&ehdr[0x1c..0x20])),
            usize::from(le_u16(&ehdr[0x2a..0x2c])),
            le_u16(&ehdr[0x2c..0x2e]),
        )
    } else {
        (
            le_u64(&ehdr[0x20..0x28]),
            usize::from(le_u16(&ehdr[0x36..0x38])),
            le_u16(&ehdr[0x38..0x3a]),
        )
    };
    if phnum == 0 {
        return Ok(NeededFacts {
            needed: Vec::new(),
            soname: None,
        });
    }
    if phnum == 0xffff {
        return Err(NeededError::Malformed);
    }
    let min_entsize = if bits32 { 32 } else { 56 };
    if phentsize < min_entsize {
        return Err(NeededError::Malformed);
    }
    let phdrs = reader.read_at(phoff, usize::from(phnum) * phentsize)?;
    let mut loads = Vec::new();
    let mut dynamic: Option<(u64, u64, u64)> = None;
    let mut dynamics = 0;
    for index in 0..usize::from(phnum) {
        let base = index * phentsize;
        let p_type = le_u32(&phdrs[base..base + 4]);
        let word = |at32: usize, at64: usize| match bits32 {
            true => u64::from(le_u32(&phdrs[base + at32..base + at32 + 4])),
            false => le_u64(&phdrs[base + at64..base + at64 + 8]),
        };
        let (p_offset, p_vaddr, p_filesz) = (word(4, 8), word(8, 16), word(16, 32));
        if p_type == 1 {
            loads.push(LoadSegment {
                vaddr: p_vaddr,
                offset: p_offset,
                filesz: p_filesz,
                memsz: word(20, 40),
                executable: false,
            });
        } else if p_type == 2 {
            dynamics += 1;
            dynamic.get_or_insert((p_offset, p_vaddr, p_filesz));
        }
    }
    let Some((dyn_off, dyn_vaddr, dyn_filesz)) = dynamic else {
        return Ok(NeededFacts {
            needed: Vec::new(),
            soname: None,
        });
    };
    let entsize = if bits32 { 8u64 } else { 16u64 };
    if dyn_filesz % entsize != 0 {
        return Err(NeededError::Malformed);
    }
    let dyn_bytes = reader.read_at(dyn_off, dyn_filesz as usize)?;
    // Loader memory translates through the one loader view: a dynamic
    // array the loader does not read at `p_offset`, or an overlapping or
    // wrapping layout, is malformed here (never a wrong answer).
    let loader = LoaderView::new(loads).dynamic_segments(dynamics);
    if !loader.dynamic_segment_agrees(dyn_vaddr, dyn_off, dyn_filesz) {
        return Err(NeededError::Malformed);
    }
    let mut needed_offs: Vec<u64> = Vec::new();
    let mut soname_off: Option<u64> = None;
    let mut strtab_vaddr: Option<u64> = None;
    let mut strsz: Option<u64> = None;
    for chunk in dyn_bytes.chunks_exact(entsize as usize) {
        let (tag, val) = if bits32 {
            (
                u64::from(le_u32(&chunk[0..4])),
                u64::from(le_u32(&chunk[4..8])),
            )
        } else {
            (le_u64(&chunk[0..8]), le_u64(&chunk[8..16]))
        };
        match tag {
            0 => break,
            1 => needed_offs.push(val),
            5 => strtab_vaddr = Some(val),
            10 => strsz = Some(val),
            14 => soname_off = soname_off.or(Some(val)),
            _ => {}
        }
    }
    if needed_offs.is_empty() && soname_off.is_none() {
        return Ok(NeededFacts {
            needed: Vec::new(),
            soname: None,
        });
    }
    let (Some(strtab_vaddr), Some(strsz)) = (strtab_vaddr, strsz) else {
        return Err(NeededError::Malformed);
    };
    // The whole `[DT_STRTAB, + DT_STRSZ)` inside one load's file bytes,
    // refused before any strtab read or charge when it is not.
    let Some(strtab_off) = loader.file_offset(strtab_vaddr, strsz) else {
        return Err(NeededError::Malformed);
    };
    let strtab = reader.read_at(strtab_off, strsz as usize)?;
    let max_name_bytes = limits.max_name_bytes;
    let mut needed = Vec::with_capacity(needed_offs.len());
    for off in needed_offs {
        needed.push(extract_name(&strtab, off, max_name_bytes)?);
    }
    let soname = match soname_off {
        Some(off) => Some(extract_name(&strtab, off, max_name_bytes)?),
        None => None,
    };
    Ok(NeededFacts { needed, soname })
}

/// Extract one NUL-terminated name at a string-table offset. Offsets past
/// the table and unterminated tails are malformed; names over the limit
/// fail the parse on their own.
fn extract_name(strtab: &[u8], off: u64, max_name_bytes: usize) -> Result<Vec<u8>, NeededError> {
    let off = off as usize;
    if off >= strtab.len() {
        return Err(NeededError::Malformed);
    }
    let tail = &strtab[off..];
    let end = tail.iter().position(|byte| *byte == 0);
    let Some(end) = end else {
        return Err(NeededError::Malformed);
    };
    if end > max_name_bytes {
        return Err(NeededError::NameTooLong);
    }
    Ok(tail[..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    fn limits() -> NeededLimits {
        NeededLimits {
            max_analysis_bytes: 1024 * 1024,
            max_capture_bytes: 64 * 1024 * 1024,
            max_name_bytes: 255,
        }
    }

    fn read(
        bytes: &[u8],
        charge: &mut u64,
        capture_base: u64,
    ) -> (Result<NeededFacts, NeededError>, u64) {
        let dir = fixture::unique_dir("needed");
        let path = fixture::write_file(&dir, "case.so", bytes);
        let file = File::open(&path).unwrap();
        let outcome = read_needed(&file, charge, capture_base, &limits());
        let _ = std::fs::remove_dir_all(&dir);
        (outcome, *charge)
    }

    #[test]
    fn parses_direct_entries_64_and_32() {
        let mut charge = 0;
        let (facts, _) = read(&fixture::needed_fixture(), &mut charge, 0);
        let facts = facts.unwrap();
        assert_eq!(
            facts.needed,
            vec![b"libfoo.so.1".to_vec(), b"libbar.so.2".to_vec()]
        );
        assert_eq!(facts.soname, Some(b"libself.so.0".to_vec()));
        // header + phdrs + dynamic + strtab, all charged.
        assert_eq!(charge, 64 + 3 * 56 + 96 + 38);
        let mut charge = 0;
        let (facts, _) = read(&fixture::needed32_fixture(), &mut charge, 0);
        let facts = facts.unwrap();
        assert_eq!(facts.needed, vec![b"libfoo.so.1".to_vec()]);
        assert_eq!(facts.soname, Some(b"libself.so.0".to_vec()));
        assert_eq!(charge, 64 + 2 * 32 + 48 + 26);
    }

    #[test]
    fn stripped_section_headers_still_parse_via_program_headers() {
        // The walk is program-header based, not section based: a binary
        // with stripped section headers still yields its DT_NEEDED,
        // where a section-based dynamic-table lookup finds nothing.
        let dir = fixture::unique_dir("needed-stripped");
        let bytes = std::fs::read(fixture::gcc_libc_provider(&dir, "libcuser")).unwrap();
        let mut patched = bytes.clone();
        fixture::put_u16(&mut patched, 60, 0); // e_shnum = 0
        fixture::put_u64(&mut patched, 40, 0); // e_shoff = 0
        let path = fixture::write_file(&dir, "stripped.so", &patched);
        let file = File::open(&path).unwrap();
        // v0.8.1: the section view (none) and the dynamic-segment view
        // (libc) disagree, so the manifest lookup refuses instead of
        // answering empty.
        assert_eq!(
            p11scope_manifest::elf::ProofMeter::tallied(|meter| {
                p11scope_manifest::elf::needed_libraries(&file, meter)
            })
            .0
            .unwrap_err(),
            "the section and dynamic-segment views disagree; needed libraries are unproven",
            "section-based lookup refuses the disagreement"
        );
        let mut charge = 0;
        let facts = read_needed(&file, &mut charge, 0, &limits()).unwrap();
        assert_eq!(facts.needed, vec![b"libc.so.6".to_vec()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn static_shapes_are_honestly_empty() {
        // No program headers.
        let mut file = fixture::needed_fixture();
        fixture::put_u16(&mut file, 0x38, 0);
        let mut charge = 0;
        let (facts, charged) = read(&file, &mut charge, 0);
        assert_eq!(
            facts.unwrap(),
            NeededFacts {
                needed: Vec::new(),
                soname: None,
            }
        );
        assert_eq!(charged, 64, "only the header moved");
        // No PT_DYNAMIC (retagged as a second load).
        let mut file = fixture::needed_fixture();
        fixture::put_u32(&mut file, 176, 1);
        let mut charge = 0;
        let (facts, charged) = read(&file, &mut charge, 0);
        assert!(facts.unwrap().needed.is_empty());
        assert_eq!(charged, 64 + 3 * 56);
        // Dynamic array without names is empty, not malformed.
        let mut file = fixture::needed_fixture();
        for index in 0..5 {
            fixture::put_u64(&mut file, 0x200 + index * 16, 0);
            fixture::put_u64(&mut file, 0x200 + index * 16 + 8, 0);
        }
        let mut charge = 0;
        let (facts, _) = read(&file, &mut charge, 0);
        assert!(facts.unwrap().needed.is_empty());
    }

    #[test]
    fn malformed_inputs_refuse_with_charge_kept() {
        let mut bad_magic = fixture::needed_fixture();
        bad_magic[0] = 0;
        let mut big_endian = fixture::needed_fixture();
        big_endian[5] = 2;
        let mut xnum = fixture::needed_fixture();
        fixture::put_u16(&mut xnum, 0x38, 0xffff);
        let mut small_entsize = fixture::needed_fixture();
        fixture::put_u16(&mut small_entsize, 0x36, 55);
        for (case, bytes) in [
            ("bad-magic", bad_magic),
            ("big-endian", big_endian),
            ("xnum", xnum),
            ("small-entsize", small_entsize),
            ("short", vec![0x7fu8, b'E', b'L']),
        ] {
            let mut charge = 0;
            let (outcome, charged) = read(&bytes, &mut charge, 0);
            assert_eq!(outcome, Err(NeededError::Malformed), "{case}");
            assert_eq!(
                charged, 64,
                "{case}: the header span charges even on failure"
            );
        }
    }

    #[test]
    fn name_length_boundary_is_255() {
        // 255-byte name parses; 256 voids the parse on its own.
        for (len, ok) in [(255usize, true), (256, false)] {
            let name = vec![b'n'; len];
            let mut table = vec![0u8];
            table.extend_from_slice(&name);
            table.push(0);
            let mut file = fixture::needed_fixture();
            // Rewrite the first NEEDED to offset 1 of a fresh table and
            // point STRTAB/STRSZ at it.
            let at = 0x340;
            let mut grown = vec![0u8; at + table.len()];
            grown[..0x340].copy_from_slice(&file[..0x340]);
            grown[at..].copy_from_slice(&table);
            file = grown;
            fixture::put_u64(&mut file, 0x238, 0x400000 + at as u64); // STRTAB value
            fixture::put_u64(&mut file, 0x248, table.len() as u64); // STRSZ value
            let mut charge = 0;
            let (outcome, _) = read(&file, &mut charge, 0);
            if ok {
                assert_eq!(outcome.unwrap().needed[0], name);
            } else {
                assert_eq!(outcome, Err(NeededError::NameTooLong));
            }
        }
    }

    #[test]
    fn budgets_void_before_the_read() {
        let file = fixture::needed_fixture();
        // Per-analysis: the header alone exceeds the remaining allowance.
        let mut charge = 1024 * 1024 - 63;
        let (outcome, charged) = read(&file, &mut charge, 0);
        assert_eq!(outcome, Err(NeededError::OverBudget));
        assert_eq!(charged, 1024 * 1024 + 1, "charged before the refusal");
        // Exact fit admits.
        let mut charge = 1024 * 1024 - 64 - 3 * 56 - 96 - 38;
        let (outcome, charged) = read(&file, &mut charge, 0);
        assert!(outcome.is_ok());
        assert_eq!(charged, 1024 * 1024);
        // Per-capture: starved before the first span.
        let mut charge = 0;
        let (outcome, _) = read(&file, &mut charge, 64 * 1024 * 1024 - 63);
        assert_eq!(outcome, Err(NeededError::OverBudget));
    }

    #[test]
    fn first_dynamic_wins_and_null_terminates() {
        // Two PT_DYNAMICs: the v0.8.1 loader view doubts the layout
        // (glibc keeps the last), so the walk refuses as malformed.
        let mut bytes = fixture::needed_fixture();
        fixture::put_u16(&mut bytes, 0x38, 4);
        bytes.resize(0x400 + 56, 0);
        bytes[232..288].copy_from_slice(&fixture::needed_fixture()[176..232]);
        // Retarget the second dynamic array at an empty one.
        fixture::put_u64(&mut bytes, 232 + 8, 0x380);
        fixture::put_u64(&mut bytes, 232 + 32, 16);
        let mut charge = 0;
        let (facts, _) = read(&bytes, &mut charge, 0);
        assert_eq!(
            facts,
            Err(NeededError::Malformed),
            "a second dynamic array refuses"
        );
        // Entries past DT_NULL are ignored, even hostile ones.
        let mut bytes = fixture::needed_fixture();
        for (index, (tag, val)) in [
            (1u64, 1u64),
            (5, 0x400300),
            (10, 38),
            (0, 0),
            (1, 99999),
            (14, 25),
        ]
        .iter()
        .enumerate()
        {
            fixture::put_u64(&mut bytes, 0x200 + index * 16, *tag);
            fixture::put_u64(&mut bytes, 0x200 + index * 16 + 8, *val);
        }
        let mut charge = 0;
        let (facts, _) = read(&bytes, &mut charge, 0);
        let facts = facts.unwrap();
        assert_eq!(facts.needed, vec![b"libfoo.so.1".to_vec()]);
        assert_eq!(facts.soname, None);
        // Two DT_SONAMEs: the first wins.
        let mut bytes = fixture::needed_fixture();
        fixture::put_u64(&mut bytes, 0x250, 14);
        fixture::put_u64(&mut bytes, 0x258, 1); // offset of libfoo
        let mut charge = 0;
        let (facts, _) = read(&bytes, &mut charge, 0);
        assert_eq!(facts.unwrap().soname, Some(b"libself.so.0".to_vec()));
    }

    #[test]
    fn strtab_edges_are_exact() {
        // STRTAB exactly at the load end: outside, malformed.
        let mut bytes = fixture::needed_fixture();
        fixture::put_u64(&mut bytes, 0x238, 0x401000);
        let mut charge = 0;
        assert_eq!(read(&bytes, &mut charge, 0).0, Err(NeededError::Malformed));
        // STRTAB span ending exactly at the load end: admitted.
        let mut bytes = fixture::needed_fixture();
        bytes.resize(0x1000, 0);
        fixture::put_u64(&mut bytes, 0x248, 0x1000 - 0x300);
        let mut charge = 0;
        let (facts, charged) = read(&bytes, &mut charge, 0);
        assert!(facts.is_ok(), "exact end admits");
        assert_eq!(charged, 64 + 3 * 56 + 96 + (0x1000 - 0x300));
        // Exact capture fit admits.
        let bytes = fixture::needed_fixture();
        let mut charge = 0;
        let total = 64 + 3 * 56 + 96 + 38;
        let (facts, _) = read(&bytes, &mut charge, 64 * 1024 * 1024 - total);
        assert!(facts.is_ok());
    }

    #[test]
    fn dynamic_array_must_translate_to_its_offset() {
        // The loader reads PT_DYNAMIC at p_vaddr: when that does not map
        // to p_offset the two views disagree and the answer is refused.
        let mut charge = 0;
        assert!(read(&fixture::needed_fixture(), &mut charge, 0).0.is_ok());
        let mut file = fixture::needed_fixture();
        fixture::put_u64(&mut file, 192, 0x400208);
        let mut charge = 0;
        assert_eq!(read(&file, &mut charge, 0).0, Err(NeededError::Malformed));
    }

    #[test]
    fn strtab_translation_is_checked() {
        // STRTAB outside every load.
        let mut file = fixture::needed_fixture();
        fixture::put_u64(&mut file, 0x208, 0x900000);
        let mut charge = 0;
        assert_eq!(read(&file, &mut charge, 0).0, Err(NeededError::Malformed));
        // STRTAB span past its load's file-backed end.
        let mut file = fixture::needed_fixture();
        fixture::put_u64(&mut file, 0x218, 0x2000);
        let mut charge = 0;
        assert_eq!(read(&file, &mut charge, 0).0, Err(NeededError::Malformed));
        // Missing STRTAB with names wanted.
        let mut file = fixture::needed_fixture();
        fixture::put_u64(&mut file, 0x230, 99); // retag the STRTAB entry
        let mut charge = 0;
        assert_eq!(read(&file, &mut charge, 0).0, Err(NeededError::Malformed));
    }
}

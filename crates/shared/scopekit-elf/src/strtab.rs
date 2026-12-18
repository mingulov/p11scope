//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The cheap sound name pre-test before a whole-file parse: walk the
//! ELF header, program headers and `PT_DYNAMIC` (a few bounded preads)
//! to find the dynamic string table, and search it for caller-chosen
//! names. `Ok(false)` only when the table is found and holds no name
//! (an export needs its name there, so none can exist); every parse
//! doubt falls through to the full authoritative parse with `Ok(true)`,
//! never a false negative. I/O failures return `Err`.

use std::os::unix::fs::FileExt as _;

use crate::{ElfError, StrtabPhase};

const EHDR_64: usize = 64;
const PHDR_64: usize = 56;
const DYNAMIC_ENTRY: usize = 16;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const MAX_PHNUM: usize = 64;
const MAX_DYNAMIC: usize = 64;
const MAX_STRTAB: usize = 1024 * 1024;

/// Whether `file` may export one of `names`: search the dynamic string
/// table for any of them. `Ok(false)` is a certain negative (relocatable
/// or core file, no dynamic section, no string table, or the table holds
/// no name); `Ok(true)` falls through to the full parse. `names` are raw
/// bytes; a hit at any offset counts when followed by a trailing
/// delimiter (end of table, NUL, or a version `@`), because
/// suffix-shared string tables store a name inside a longer token.
pub fn may_export_names(file: &std::fs::File, names: &[&[u8]]) -> Result<bool, ElfError> {
    let mut ehdr = [0u8; EHDR_64];
    if file
        .read_at(&mut ehdr, 0)
        .map_err(|error| ElfError::StrtabRead {
            phase: StrtabPhase::Ehdr,
            detail: error.to_string(),
        })?
        < EHDR_64
    {
        return Ok(true);
    }
    if ehdr[0..4] != [0x7f, b'E', b'L', b'F'] || ehdr[4] != 2 || ehdr[5] != 1 {
        return Ok(true);
    }
    let word =
        |at: usize| -> u64 { u64::from_le_bytes(ehdr[at..at + 8].try_into().unwrap_or([0; 8])) };
    let half = |at: usize| -> usize {
        u16::from_le_bytes(ehdr[at..at + 2].try_into().unwrap_or([0; 2])) as usize
    };
    // Relocatable objects and core dumps can never be loaded as a
    // provider: certain negatives.
    let e_type = half(0x10);
    if e_type == 1 || e_type == 4 {
        return Ok(false);
    }
    let (phoff, phentsize, phnum) = (word(0x20), half(0x36), half(0x38));
    if phentsize < PHDR_64 || phnum == 0 || phnum > MAX_PHNUM {
        return Ok(true);
    }
    // One bounded read for all program headers.
    let mut phdrs = vec![0u8; phnum * phentsize];
    if file
        .read_at(&mut phdrs, phoff)
        .map_err(|error| ElfError::StrtabRead {
            phase: StrtabPhase::Phdr,
            detail: error.to_string(),
        })?
        < phdrs.len()
    {
        return Ok(true);
    }
    let mut segments = Vec::new();
    let mut dynamic = None;
    for index in 0..phnum {
        let phdr = &phdrs[index * phentsize..index * phentsize + PHDR_64];
        let field = |at: usize| -> u64 {
            u64::from_le_bytes(phdr[at..at + 8].try_into().unwrap_or([0; 8]))
        };
        let tag = u32::from_le_bytes(phdr[0..4].try_into().unwrap_or([0; 4]));
        if tag == PT_LOAD {
            segments.push((field(0x10), field(0x08), field(0x20)));
        } else if tag == PT_DYNAMIC && dynamic.is_none() {
            dynamic = Some((field(0x08), field(0x20)));
        }
    }
    let Some((dyn_offset, dyn_size)) = dynamic else {
        return Ok(false);
    };
    if dyn_size as usize > MAX_DYNAMIC * DYNAMIC_ENTRY {
        return Ok(true);
    }
    let mut strtab = None;
    let mut strsz = None;
    // One bounded read for the whole dynamic array, like the phdrs.
    let mut dynamics = vec![0u8; dyn_size as usize];
    if file
        .read_at(&mut dynamics, dyn_offset)
        .map_err(|error| ElfError::StrtabRead {
            phase: StrtabPhase::Dynamic,
            detail: error.to_string(),
        })?
        < dynamics.len()
    {
        return Ok(true);
    }
    for index in 0..MAX_DYNAMIC {
        let Some(entry) = dynamics.get(index * DYNAMIC_ENTRY..(index + 1) * DYNAMIC_ENTRY) else {
            break;
        };
        let tag = i64::from_le_bytes(entry[0..8].try_into().unwrap_or([0; 8]));
        let value = u64::from_le_bytes(entry[8..16].try_into().unwrap_or([0; 8]));
        if tag == 0 {
            break;
        }
        if tag == DT_STRTAB {
            strtab = Some(value);
        } else if tag == DT_STRSZ {
            strsz = Some(value);
        }
    }
    let (Some(strtab), Some(strsz)) = (strtab, strsz) else {
        return Ok(false);
    };
    if strsz == 0 || strsz as usize > MAX_STRTAB {
        return Ok(true);
    }
    let mut strtab_offset = None;
    for (vaddr, offset, filesz) in &segments {
        if strtab >= *vaddr && strtab.saturating_sub(*vaddr) < *filesz {
            strtab_offset = Some(offset.saturating_add(strtab - vaddr));
            break;
        }
    }
    let Some(strtab_offset) = strtab_offset else {
        return Ok(true);
    };
    let mut table = vec![0u8; strsz as usize];
    if file
        .read_at(&mut table, strtab_offset)
        .map_err(|error| ElfError::StrtabRead {
            phase: StrtabPhase::Strtab,
            detail: error.to_string(),
        })?
        != strsz as usize
    {
        return Ok(true);
    }
    // Suffix-shared string tables store a name inside a longer token:
    // search at any offset, requiring only the trailing delimiter (NUL
    // or the version `@`). A longer name that merely contains a wanted
    // name mid-word still passes this pre-test and is refused by the
    // full parse; the pre-test must never refuse a real hit.
    for name in names {
        if name.is_empty() {
            continue;
        }
        for at in 0..=table.len().saturating_sub(name.len()) {
            if table[at..].starts_with(name) {
                match table.get(at + name.len()) {
                    None | Some(0) | Some(b'@') => return Ok(true),
                    _ => {}
                }
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    const NAMES: &[&[u8]] = &[b"alpha", b"beta_function", b"gamma"];

    fn run(bytes: &[u8]) -> Result<bool, ElfError> {
        let dir = fixture::unique_dir("strtab");
        let path = fixture::write_file(&dir, "case.so", bytes);
        let file = std::fs::File::open(&path).unwrap();
        let outcome = may_export_names(&file, NAMES);
        let _ = std::fs::remove_dir_all(&dir);
        outcome
    }

    #[test]
    fn hits_need_only_a_trailing_delimiter() {
        // NUL-terminated hit.
        assert_eq!(run(&fixture::strtab_fixture(b"\0alpha\0other\0")), Ok(true));
        // Version-suffixed hit.
        assert_eq!(
            run(&fixture::strtab_fixture(b"\0beta_function@VER_1\0")),
            Ok(true)
        );
        // Hit at the exact end of the table.
        assert_eq!(run(&fixture::strtab_fixture(b"\0gamma")), Ok(true));
        // Suffix-shared: the name inside a longer token still hits.
        assert_eq!(run(&fixture::strtab_fixture(b"\0prefixalpha\0")), Ok(true));
        // Mid-word containment without a delimiter is not a hit.
        assert_eq!(
            run(&fixture::strtab_fixture(b"\0prefixalphax\0")),
            Ok(false)
        );
        // Absent names are a certain negative.
        assert_eq!(run(&fixture::strtab_fixture(b"\0delta\0")), Ok(false));
    }

    #[test]
    fn relocatable_core_and_dynamic_less_are_certain_negatives() {
        let mut rel_file = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u16(&mut rel_file, 0x10, 1); // ET_REL
        assert_eq!(run(&rel_file), Ok(false));
        let mut core = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u16(&mut core, 0x10, 4); // ET_CORE
        assert_eq!(run(&core), Ok(false));
        // ET_EXEC with the name still hits (only REL/CORE are negative).
        let mut exec = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u16(&mut exec, 0x10, 2);
        assert_eq!(run(&exec), Ok(true));
        // No PT_DYNAMIC: no names can exist.
        let mut nodyn = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u32(&mut nodyn, 120, 1);
        assert_eq!(run(&nodyn), Ok(false));
        // Dynamic array without STRTAB/STRSZ: no table to search.
        let mut nostrtab = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u64(&mut nostrtab, 0x200, 99);
        assert_eq!(run(&nostrtab), Ok(false));
        let mut nostrsz = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u64(&mut nostrsz, 0x210, 99);
        assert_eq!(run(&nostrsz), Ok(false));
    }

    #[test]
    fn every_parse_doubt_falls_through() {
        let good = fixture::strtab_fixture(b"\0delta\0");
        let mut bit32 = good.clone();
        bit32[4] = 1;
        let mut big_endian = good.clone();
        big_endian[5] = 2;
        let mut bad_magic = good.clone();
        bad_magic[0] = 0;
        let mut small_entsize = good.clone();
        fixture::put_u16(&mut small_entsize, 0x36, 55);
        let mut no_phdrs = good.clone();
        fixture::put_u16(&mut no_phdrs, 0x38, 0);
        let mut many_phdrs = good.clone();
        fixture::put_u16(&mut many_phdrs, 0x38, 65);
        let mut huge_dynamic = good.clone();
        fixture::put_u64(&mut huge_dynamic, 152, 65 * 16);
        let mut zero_strsz = good.clone();
        fixture::put_u64(&mut zero_strsz, 0x218, 0);
        let mut huge_strsz = good.clone();
        fixture::put_u64(&mut huge_strsz, 0x218, 1024 * 1024 + 1);
        let mut untranslatable = good.clone();
        fixture::put_u64(&mut untranslatable, 0x208, 0x900000);
        for (case, bytes) in [
            ("32-bit", bit32),
            ("big-endian", big_endian),
            ("bad-magic", bad_magic),
            ("short", good[..32].to_vec()),
            ("small-entsize", small_entsize),
            ("no-phdrs", no_phdrs),
            ("many-phdrs", many_phdrs),
            ("short-phdrs", good[..100].to_vec()),
            ("huge-dynamic", huge_dynamic),
            ("zero-strsz", zero_strsz),
            ("huge-strsz", huge_strsz),
            ("untranslatable", untranslatable),
        ] {
            assert_eq!(run(&bytes), Ok(true), "{case}");
        }
        // Boundary: 64 program headers still parse; a 1 MiB strsz still reads.
        let mut max_phdrs = good.clone();
        fixture::put_u16(&mut max_phdrs, 0x38, 64);
        assert_eq!(run(&max_phdrs), Ok(true), "short table read falls through");
        let mut max_strsz = fixture::strtab_fixture(&vec![0u8; 1024 * 1024]);
        assert_eq!(
            run(&max_strsz),
            Ok(false),
            "a 1 MiB zero table holds no name"
        );
        max_strsz[0x400..0x400 + 5].copy_from_slice(b"alpha");
        max_strsz[0x405] = 0;
        assert_eq!(run(&max_strsz), Ok(true));
    }

    #[test]
    fn oversized_tables_refuse_before_reading() {
        // 65 program headers with the bytes present: refused by count,
        // never read.
        let mut file = fixture::strtab_fixture(b"\0delta\0");
        fixture::put_u16(&mut file, 0x38, 65);
        file.resize(64 + 65 * 56 + 64, 0);
        assert_eq!(run(&file), Ok(true));
        // An oversized dynamic array with the bytes present: refused
        // by size, never read.
        let mut file = fixture::strtab_fixture(b"\0delta\0");
        fixture::put_u64(&mut file, 152, 65 * 16);
        file.resize(0x200 + 65 * 16 + 64, 0);
        assert_eq!(run(&file), Ok(true));
    }

    #[test]
    fn dynamic_null_terminates_the_tag_scan() {
        // STRTAB/STRSZ past a DT_NULL are invisible: no table to search.
        let mut file = fixture::strtab_fixture(b"\0alpha\0");
        for (index, (tag, val)) in [(0i64, 0u64), (5, 0x400400), (10, 7)].iter().enumerate() {
            fixture::put_u64(&mut file, 0x200 + index * 16, *tag as u64);
            fixture::put_u64(&mut file, 0x200 + index * 16 + 8, *val);
        }
        assert_eq!(run(&file), Ok(false));
    }

    #[test]
    fn empty_names_never_match_and_type_rules_first() {
        let file = fixture::strtab_fixture(b"\0alpha\0");
        let dir = fixture::unique_dir("strtab-empty");
        let path = fixture::write_file(&dir, "case.so", &file);
        let handle = std::fs::File::open(&path).unwrap();
        assert_eq!(may_export_names(&handle, &[b""]), Ok(false));
        assert_eq!(may_export_names(&handle, &[]), Ok(false));
        let _ = std::fs::remove_dir_all(&dir);
        // REL is negative even when the headers are otherwise garbage:
        // the type check precedes every span read.
        let mut rel = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u16(&mut rel, 0x10, 1);
        fixture::put_u16(&mut rel, 0x36, 0);
        fixture::put_u16(&mut rel, 0x38, 999);
        assert_eq!(run(&rel), Ok(false));
    }

    #[test]
    fn io_failures_are_errors_not_negatives() {
        // A directory fd fails the header pread: the caller must retry,
        // never cache this.
        let dir = fixture::unique_dir("strtab-dir");
        let file = std::fs::File::open(&dir).unwrap();
        let error = may_export_names(&file, NAMES).unwrap_err();
        assert!(matches!(
            error,
            ElfError::StrtabRead {
                phase: StrtabPhase::Ehdr,
                ..
            }
        ));
        assert!(error.reason().starts_with("ehdr: "));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

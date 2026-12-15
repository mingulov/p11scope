//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Load-edge tests: every extent the agreement and resolution
//! proofs read (symbol table, `[DT_STRTAB, +DT_STRSZ)`, the chosen
//! hash span of either style) must lie whole inside one load's
//! file-backed memory through the one loader view.
use super::*;

/// The SysV fixture of the matching-tables positive: nchain 8,
/// one chain `1 -> ... -> 7`, at file offset 0x3000.
fn sysv_at_0x3000(off: u64, len: usize) -> Option<Vec<u8>> {
    let mut table = [1u32.to_le_bytes(), 8u32.to_le_bytes()].concat();
    table.extend_from_slice(&1u32.to_le_bytes());
    for link in [0u32, 2, 3, 4, 5, 6, 7, 0] {
        table.extend_from_slice(&link.to_le_bytes());
    }
    let base = off.checked_sub(0x3000)?;
    table
        .get(base as usize..base as usize + len)
        .map(<[u8]>::to_vec)
}

/// The symbol table and the loader's string range each cross a
/// load edge on their own (start inside, tail in a gap), every
/// other extent inside a load: the agreement doubts each, and the
/// same tables under one covering load agree (control).
#[test]
fn agreement_doubts_a_symbol_or_string_table_crossing_the_load_edge() {
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 0x300),
        (elf::DT_HASH, 0x403_000),
        (elf::DT_SYMENT, 24),
        (0, 0),
    ]);
    let spans = SymbolViewSpans {
        dynsym: (0x1000, 192),
        strtab: (0x2000, 0x300),
        hash: Some((0x3000, 44)),
        gnu_hash: None,
    };
    let agrees = |loads: &[(u64, u64, u64)]| {
        dynamic_symbol_views_agree(
            &view(loads),
            spans,
            &dynamic,
            true,
            &mut HashReads::probed(&sysv_at_0x3000, &mut ProofMeter::for_test()),
        )
    };
    assert!(agrees(&[(0x400_000, 0, 0x10_000)]), "control agrees");
    for (shape, loads) in [
        (
            "symtab",
            [(0x400_000, 0, 0x1010), (0x401_100, 0x1100, 0x2000)],
        ),
        (
            "strtab",
            [(0x400_000, 0, 0x2010), (0x402_400, 0x2400, 0x1000)],
        ),
    ] {
        assert!(!agrees(&loads), "{shape} crossing the edge doubts");
    }
}

/// The GNU arm of the agreement obeys the same edge as SysV: the
/// one chosen-span check serves both styles.
#[test]
fn agreement_doubts_a_gnu_table_crossing_the_load_edge() {
    let gnu = gnu_fixture();
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x3000)?;
        gnu.get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 8),
        (elf::DT_SYMENT, 24),
        (elf::DT_GNU_HASH, 0x403_000),
        (0, 0),
    ]);
    let agrees = |filesz: u64| {
        dynamic_symbol_views_agree(
            &view(&[(0x400_000, 0, filesz)]),
            SymbolViewSpans {
                dynsym: (0x1000, 48),
                strtab: (0x2000, 8),
                hash: None,
                gnu_hash: Some((0x3000, gnu.len() as u64)),
            },
            &dynamic,
            true,
            &mut HashReads::probed(&read_at, &mut ProofMeter::for_test()),
        )
    };
    assert!(agrees(0x10_000), "control agrees");
    assert!(!agrees(0x3010), "the GNU tail past the load doubts");
}

/// One-bucket GNU table over symbols `[0, 1]` (symoffset 1, one
/// chain entry, terminator set): count 2.
fn gnu_fixture() -> Vec<u8> {
    let bloom_bit =
        |hash: u32| (1u64 << (u64::from(hash) & 63)) | (1u64 << (u64::from(hash >> 5) & 63));
    let mut gnu = vec![0u8; 16];
    gnu[0..4].copy_from_slice(&1u32.to_le_bytes());
    gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
    gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
    gnu[12..16].copy_from_slice(&5u32.to_le_bytes());
    gnu.extend_from_slice(&bloom_bit(gnu_hash(b"wanted")).to_le_bytes());
    gnu.extend_from_slice(&1u32.to_le_bytes());
    gnu.extend_from_slice(&((gnu_hash(b"wanted") & !1) | 1).to_le_bytes());
    gnu
}

/// Resolution reads the symbol table and the loader's strings
/// through the same edge: each crossing alone resolves nothing.
#[test]
fn resolution_doubts_a_symbol_or_string_table_crossing_the_load_edge() {
    let dynstr = b"\0wanted\0".to_vec();
    let mut dynsym = vec![0u8; 24];
    let mut entry = vec![0u8; 24];
    entry[0..4].copy_from_slice(&1u32.to_le_bytes());
    entry[4] = 0x12;
    entry[6..8].copy_from_slice(&1u16.to_le_bytes());
    entry[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    dynsym.extend_from_slice(&entry);
    let gnu = gnu_fixture();
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x3000)?;
        gnu.get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, dynstr.len() as u64),
        (elf::DT_SYMENT, 24),
        (elf::DT_GNU_HASH, 0x403_000),
        (0, 0),
    ]);
    let resolves = |loads: &[(u64, u64, u64)]| {
        let loader = view(loads);
        let views = SymbolViews {
            loader: &loader,
            spans: SymbolViewSpans {
                dynsym: (0x1000, dynsym.len() as u64),
                strtab: (0x2000, dynstr.len() as u64),
                hash: None,
                gnu_hash: Some((0x3000, gnu.len() as u64)),
            },
            dynamic: dynamic.as_slice(),
            class64: true,
            dynsym: dynsym.as_slice(),
            dynstr: dynstr.as_slice(),
        };
        found_names_resolve(
            &views,
            &["wanted"],
            &mut HashReads::probed(&read_at, &mut ProofMeter::for_test()),
        )
    };
    assert!(resolves(&[(0x400_000, 0, 0x10_000)]), "control resolves");
    for (shape, loads) in [
        (
            "symtab",
            [(0x400_000, 0, 0x1010), (0x401_100, 0x1100, 0x2000)],
        ),
        (
            "strtab",
            [(0x400_000, 0, 0x2004), (0x402_400, 0x2400, 0x1000)],
        ),
    ] {
        assert!(
            !resolves(&loads),
            "{shape} crossing the edge resolves nothing"
        );
    }
}

/// A chosen hash table whose tail sits past the containing
/// `PT_LOAD`'s file range: the loader reads zeros there, never
/// the file words, so the extent proof must doubt even though the
/// section and file hold a valid table.
#[test]
fn agreement_doubts_a_hash_table_crossing_the_load_edge() {
    // Same shape as the matching-tables positive, with the load
    // cut 16 bytes into the hash span: symtab/strtab stay inside,
    // only the hash tail crosses the memory edge.
    let loads = view(&[(0x400_000u64, 0u64, 0x3010u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 0x300),
        (elf::DT_HASH, 0x403_000),
        (elf::DT_SYMENT, 24),
        (0, 0),
    ]);
    let read_at = |off: u64, len: usize| {
        let mut table = [1u32.to_le_bytes(), 8u32.to_le_bytes()].concat();
        table.extend_from_slice(&1u32.to_le_bytes());
        for link in [0u32, 2, 3, 4, 5, 6, 7, 0] {
            table.extend_from_slice(&link.to_le_bytes());
        }
        let base = off.checked_sub(0x3000)?;
        table
            .get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    assert!(!dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 192),
            strtab: (0x2000, 0x300),
            hash: Some((0x3000, 44)),
            gnu_hash: None,
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

/// Resolution obeys the same memory edge: a GNU table crossing
/// the load boundary resolves nothing, however valid its file
/// bytes are.
#[test]
fn resolution_doubts_a_hash_table_crossing_the_load_edge() {
    let dynstr = b"\0wanted\0".to_vec();
    let mut entry = vec![0u8; 24];
    entry[0..4].copy_from_slice(&1u32.to_le_bytes());
    entry[4] = 0x12;
    entry[6..8].copy_from_slice(&1u16.to_le_bytes());
    entry[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    let mut dynsym = vec![0u8; 24];
    dynsym.extend_from_slice(&entry);
    let bloom_bit =
        |hash: u32| (1u64 << (u64::from(hash) & 63)) | (1u64 << (u64::from(hash >> 5) & 63));
    let mut gnu = vec![0u8; 16];
    gnu[0..4].copy_from_slice(&1u32.to_le_bytes());
    gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
    gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
    gnu[12..16].copy_from_slice(&5u32.to_le_bytes());
    gnu.extend_from_slice(&bloom_bit(gnu_hash(b"wanted")).to_le_bytes());
    gnu.extend_from_slice(&1u32.to_le_bytes());
    gnu.extend_from_slice(&((gnu_hash(b"wanted") & !1) | 1).to_le_bytes());
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x3000)?;
        gnu.get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    let loads = view(&[(0x400_000u64, 0u64, 0x3010u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, dynstr.len() as u64),
        (elf::DT_SYMENT, 24),
        (elf::DT_GNU_HASH, 0x403_000),
        (0, 0),
    ]);
    let views = SymbolViews {
        loader: &loads,
        spans: SymbolViewSpans {
            dynsym: (0x1000, dynsym.len() as u64),
            strtab: (0x2000, dynstr.len() as u64),
            hash: None,
            gnu_hash: Some((0x3000, gnu.len() as u64)),
        },
        dynamic: dynamic.as_slice(),
        class64: true,
        dynsym: dynsym.as_slice(),
        dynstr: dynstr.as_slice(),
    };
    // Positive control: the same table inside the load resolves.
    let full = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let mut control = views;
    control.loader = &full;
    assert!(found_names_resolve(
        &control,
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    assert!(!found_names_resolve(
        &views,
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

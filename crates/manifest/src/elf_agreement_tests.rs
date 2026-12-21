//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Agreement tests: matching tables agree, every mismatch shape
//! doubts, 32-bit layouts and GNU hash covered.
use super::*;

/// A plain loader view over `(vaddr, file_off, filesz)` loads
/// (memory size equal to the file size, not executable).
fn view(loads: &[(u64, u64, u64)]) -> LoaderView {
    LoaderView::new(
        loads
            .iter()
            .map(|&(vaddr, offset, filesz)| LoadSegment {
                vaddr,
                offset,
                filesz,
                memsz: filesz,
                executable: false,
            })
            .collect(),
    )
}

fn dyn64(entries: &[(i64, u64)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (tag, value) in entries {
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

/// Test-local GNU `dl_new_hash`: it only builds fixture tables,
/// while the crate resolves independently.
fn gnu_hash(name: &[u8]) -> u32 {
    let mut hash = 5381u32;
    for byte in name {
        hash = hash.wrapping_mul(33).wrapping_add(u32::from(*byte));
    }
    hash
}

fn dyn32(entries: &[(i64, u64)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (tag, value) in entries {
        bytes.extend_from_slice(&(*tag as i32).to_le_bytes());
        bytes.extend_from_slice(&(*value as u32).to_le_bytes());
    }
    bytes
}

#[test]
fn section_and_dynamic_views_agree_on_matching_tables() {
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 0x300),
        (elf::DT_HASH, 0x403_000),
        (elf::DT_SYMENT, 24),
        (0, 0),
    ]);
    // SysV nchain=8 with one chain [1 -> ... -> 7]: the walk
    // ends at index 7, count 8 over a proven structure; the
    // section span holds exactly those 8 (fix4 ruling A: the
    // section count must agree with the table count).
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
    assert!(dynamic_symbol_views_agree(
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

#[test]
fn agreement_doubts_every_mismatch_shape() {
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let table = [1u32.to_le_bytes(), 8u32.to_le_bytes()].concat();
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x3000)?;
        table
            .get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 0x300),
        (elf::DT_HASH, 0x403_000),
        (elf::DT_SYMENT, 24),
        (0, 0),
    ]);
    // Empty section table over a live runtime table: the decoy.
    assert!(!dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 0),
            strtab: (0x2000, 0x300),
            hash: Some((0x3000, 8)),
            gnu_hash: None,
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    // Truncated to one entry while the runtime holds eight.
    assert!(!dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 24),
            strtab: (0x2000, 0x300),
            hash: Some((0x3000, 8)),
            gnu_hash: None,
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    // Starts must match exactly, not merely overlap.
    assert!(!dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1080, 0x200),
            strtab: (0x2000, 0x300),
            hash: Some((0x3000, 8)),
            gnu_hash: None,
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    // The loader's strings must fit the section strings.
    assert!(!dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 0x200),
            strtab: (0x2000, 0x100),
            hash: Some((0x3000, 8)),
            gnu_hash: None,
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    // Missing string size, missing terminator, missing hash,
    // wrong stride, and an untranslatable address all doubt.
    for dynamic in [
        dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_HASH, 0x403_000),
            (0, 0),
        ]),
        dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (elf::DT_HASH, 0x403_000),
        ]),
        dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (0, 0),
        ]),
        dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (elf::DT_HASH, 0x403_000),
            (elf::DT_SYMENT, 32),
            (0, 0),
        ]),
        dyn64(&[
            (elf::DT_SYMTAB, 0x900_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (elf::DT_HASH, 0x403_000),
            (0, 0),
        ]),
    ] {
        assert!(!dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 0x200),
                strtab: (0x2000, 0x300),
                hash: Some((0x3000, 8)),
                gnu_hash: None,
            },
            &dynamic,
            true,
            &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
        ));
    }
    // A hash entry without its section cannot bound the count.
    assert!(!dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 0x200),
            strtab: (0x2000, 0x300),
            hash: None,
            gnu_hash: None,
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

/// A string table split across two exactly contiguous loads agrees
/// when the section starts at the bridged loader offset: the loader
/// reads one span, so the section walk sees what the loader
/// resolves. A section skewed off the bridged offset is still a
/// decoy and doubts.
#[test]
fn agreement_bridges_a_string_table_split_across_contiguous_loads() {
    let loads = view(&[
        (0x1000u64, 0u64, 0x1000u64),
        (0x2000u64, 0x1000u64, 0x1000u64),
    ]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x2100),
        (elf::DT_STRTAB, 0x1c00),
        (elf::DT_STRSZ, 0x800),
        (elf::DT_HASH, 0x2200),
        (elf::DT_SYMENT, 24),
        (0, 0),
    ]);
    // SysV nchain=8 with one chain [1 -> ... -> 7]: count 8 over a
    // proven structure; the section span holds exactly those 8.
    let read_at = |off: u64, len: usize| {
        let mut table = [1u32.to_le_bytes(), 8u32.to_le_bytes()].concat();
        table.extend_from_slice(&1u32.to_le_bytes());
        for link in [0u32, 2, 3, 4, 5, 6, 7, 0] {
            table.extend_from_slice(&link.to_le_bytes());
        }
        let base = off.checked_sub(0x1200)?;
        table
            .get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    let spans = SymbolViewSpans {
        dynsym: (0x1100, 192),
        strtab: (0x0c00, 0x800),
        hash: Some((0x1200, 44)),
        gnu_hash: None,
    };
    assert!(dynamic_symbol_views_agree(
        &loads,
        spans,
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    // The same span with the section off the bridged offset doubts.
    let skewed = SymbolViewSpans {
        strtab: (0x0c08, 0x800),
        ..spans
    };
    assert!(!dynamic_symbol_views_agree(
        &loads,
        skewed,
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

#[test]
fn agreement_covers_32_bit_layouts_and_gnu_hash() {
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let dynamic = dyn32(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 0x300),
        (elf::DT_HASH, 0x403_000),
        (elf::DT_SYMENT, 16),
        (0, 0),
    ]);
    // One bucket, chains [1 -> 2 -> 3]: the walk ends at index
    // 3, count 4 over a proven structure.
    let table = [
        1u32.to_le_bytes(),
        4u32.to_le_bytes(),
        1u32.to_le_bytes(),
        0u32.to_le_bytes(),
        2u32.to_le_bytes(),
        3u32.to_le_bytes(),
        0u32.to_le_bytes(),
    ]
    .concat();
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x3000)?;
        table
            .get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    // Four 16-byte symbols fit the 64-byte section span exactly.
    assert!(dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 64),
            strtab: (0x2000, 0x300),
            hash: Some((0x3000, 28)),
            gnu_hash: None,
        },
        &dynamic,
        false,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    // GNU-hash-only tables agree through the chain walk: three
    // 24-byte symbols fill the 72-byte span exactly (fix4 ruling A:
    // the section count must agree with the table count).
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 0x300),
        (elf::DT_GNU_HASH, 0x403_000),
        (0, 0),
    ]);
    let mut gnu = [0u8; 16 + 8 + 4 + 8];
    gnu[0..4].copy_from_slice(&1u32.to_le_bytes());
    gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
    gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
    gnu[28..32].copy_from_slice(&0u32.to_le_bytes());
    gnu[32..36].copy_from_slice(&1u32.to_le_bytes());
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x3000)?;
        gnu.get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    assert!(dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 72),
            strtab: (0x2000, 0x300),
            hash: None,
            gnu_hash: Some((0x3000, 36)),
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

#[test]
fn agreement_doubts_a_first_run_only_section_over_multibucket_gnu_hash() {
    // The savant-1 decoy: a section .dynsym covering only the
    // first bucket's run while the loader's table (later buckets)
    // holds more symbols. The full runtime extent (6 symbols)
    // overflows the first-run span (4 symbols), so the views
    // doubt; a first-run count would agree and clear a miss the
    // loader resolves.
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 0x300),
        (elf::DT_GNU_HASH, 0x403_000),
        (0, 0),
    ]);
    let mut gnu = [0u8; 16 + 8 + 8 + 20];
    gnu[0..4].copy_from_slice(&2u32.to_le_bytes());
    gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
    gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
    gnu[24..28].copy_from_slice(&1u32.to_le_bytes());
    gnu[28..32].copy_from_slice(&4u32.to_le_bytes());
    gnu[32..36].copy_from_slice(&0u32.to_le_bytes());
    gnu[36..40].copy_from_slice(&0u32.to_le_bytes());
    gnu[40..44].copy_from_slice(&1u32.to_le_bytes());
    gnu[44..48].copy_from_slice(&0u32.to_le_bytes());
    gnu[48..52].copy_from_slice(&1u32.to_le_bytes());
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x3000)?;
        gnu.get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    // Four 24-byte symbols fit the first run but not the table.
    assert!(!dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 96),
            strtab: (0x2000, 0x300),
            hash: None,
            gnu_hash: Some((0x3000, 52)),
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    // Six 24-byte symbols cover the whole runtime extent.
    assert!(dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 144),
            strtab: (0x2000, 0x300),
            hash: None,
            gnu_hash: Some((0x3000, 52)),
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

#[test]
fn agreement_requires_the_chosen_count_to_match() {
    // The loader reads GNU when its tag is present (fix4 ruling A):
    // the agreed count is the chosen table's alone. Three symbols
    // fit the valid SysV table yet doubt against the GNU count of
    // six, and the unchosen SysV count never bounds or clears.
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 0x300),
        (elf::DT_HASH, 0x403_000),
        (elf::DT_GNU_HASH, 0x404_000),
        (elf::DT_SYMENT, 24),
        (0, 0),
    ]);
    // SysV: one bucket, chains [1 -> 2], count 3.
    let sysv = [
        1u32.to_le_bytes(),
        3u32.to_le_bytes(),
        1u32.to_le_bytes(),
        0u32.to_le_bytes(),
        2u32.to_le_bytes(),
        0u32.to_le_bytes(),
    ]
    .concat();
    // GNU: two buckets, runs [1, 4) and [4, 6), count 6.
    let mut gnu = [0u8; 16 + 8 + 8 + 20];
    gnu[0..4].copy_from_slice(&2u32.to_le_bytes());
    gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
    gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
    gnu[24..28].copy_from_slice(&1u32.to_le_bytes());
    gnu[28..32].copy_from_slice(&4u32.to_le_bytes());
    gnu[32..36].copy_from_slice(&0u32.to_le_bytes());
    gnu[36..40].copy_from_slice(&0u32.to_le_bytes());
    gnu[40..44].copy_from_slice(&1u32.to_le_bytes());
    gnu[44..48].copy_from_slice(&0u32.to_le_bytes());
    gnu[48..52].copy_from_slice(&1u32.to_le_bytes());
    let read_at = |off: u64, len: usize| {
        let (table, base) = if off >= 0x4000 {
            (gnu.as_slice(), off - 0x4000)
        } else {
            (sysv.as_slice(), off.checked_sub(0x3000)?)
        };
        table
            .get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    let spans = |dynsym_len: u64| SymbolViewSpans {
        dynsym: (0x1000, dynsym_len),
        strtab: (0x2000, 0x300),
        hash: Some((0x3000, 24)),
        gnu_hash: Some((0x4000, 52)),
    };
    // Three symbols fit SysV but not the GNU extent: doubt, where
    // SysV-alone would agree and clear a miss the GNU table
    // resolves.
    assert!(!dynamic_symbol_views_agree(
        &loads,
        spans(72),
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    assert!(dynamic_symbol_views_agree(
        &loads,
        spans(144),
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

#[test]
fn resolution_uses_only_the_chosen_agreed_table() {
    // The loader reads GNU when its tag is present (fix4 ruling A):
    // a split SysV span is ignored while the agreed GNU table
    // resolves "wanted", but a split GNU span doubts even with a
    // fully agreeing SysV table beside it — the unchosen table is
    // never consulted. When both forms split, the same bytes prove
    // nothing.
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
    let mut sysv = vec![0u8; 20];
    sysv[0..4].copy_from_slice(&1u32.to_le_bytes());
    sysv[4..8].copy_from_slice(&2u32.to_le_bytes());
    sysv[8..12].copy_from_slice(&1u32.to_le_bytes());
    let read_at = |off: u64, len: usize| {
        let table = if (0x3000..0x4000).contains(&off) {
            (sysv.as_slice(), off.checked_sub(0x3000)?)
        } else {
            (gnu.as_slice(), off.checked_sub(0x4000)?)
        };
        table
            .0
            .get(table.1 as usize..table.1 as usize + len)
            .map(<[u8]>::to_vec)
    };
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, dynstr.len() as u64),
        (elf::DT_SYMENT, 24),
        (elf::DT_HASH, 0x403_000),
        (elf::DT_GNU_HASH, 0x404_000),
        (0, 0),
    ]);
    let views = |hash: Option<(u64, u64)>, gnu_hash: Option<(u64, u64)>| SymbolViews {
        loader: &loads,
        spans: SymbolViewSpans {
            dynsym: (0x1000, dynsym.len() as u64),
            strtab: (0x2000, dynstr.len() as u64),
            hash,
            gnu_hash,
        },
        dynamic: dynamic.as_slice(),
        class64: true,
        dynsym: dynsym.as_slice(),
        dynstr: dynstr.as_slice(),
    };
    let split = Some((0x3999, 16));
    let sysv_span = Some((0x3000, 20));
    let gnu_span = Some((0x4000, gnu.len() as u64));
    assert!(found_names_resolve(
        &views(split, gnu_span),
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    assert!(!found_names_resolve(
        &views(sysv_span, split),
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    assert!(!found_names_resolve(
        &views(split, split),
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

#[test]
fn resolution_parses_once_per_proof_not_per_name() {
    // Savant F1 (fix4 ruling B): duplicate twins must not multiply
    // hash I/O — one parse of the chosen table serves every name,
    // so 64 twins cost exactly the reads of one.
    use std::cell::Cell;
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
    let calls = Cell::new(0u64);
    let read_at = |off: u64, len: usize| {
        calls.set(calls.get() + 1);
        gnu.as_slice()
            .get(off as usize..off as usize + len)
            .map(<[u8]>::to_vec)
    };
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, dynstr.len() as u64),
        (elf::DT_SYMENT, 24),
        (elf::DT_GNU_HASH, 0x400_000),
        (0, 0),
    ]);
    let views = SymbolViews {
        loader: &loads,
        spans: SymbolViewSpans {
            dynsym: (0x1000, dynsym.len() as u64),
            strtab: (0x2000, dynstr.len() as u64),
            hash: None,
            gnu_hash: Some((0, gnu.len() as u64)),
        },
        dynamic: dynamic.as_slice(),
        class64: true,
        dynsym: dynsym.as_slice(),
        dynstr: dynstr.as_slice(),
    };
    assert!(found_names_resolve(
        &views,
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    let once = calls.get();
    assert!(once > 0, "the single-name proof reads the table");
    calls.set(0);
    assert!(found_names_resolve(
        &views,
        &["wanted"; 64],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    assert_eq!(
        calls.get(),
        once,
        "64 twins cost the reads of one name, not 64 lookups"
    );
}

#[test]
fn unterminated_dynamic_arrays_prove_nothing() {
    // No DT_NULL terminator: the tag parser refuses, so both the
    // extent agreement and the resolution proof doubt even with
    // agreeing spans.
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 8),
        (elf::DT_SYMENT, 24),
        (elf::DT_HASH, 0x403_000),
    ]);
    assert!(parse_dynamic_tags(&dynamic, true).is_none());
    let dynsym = vec![0u8; 48];
    let dynstr = b"\0x\0\0\0\0\0\0".to_vec();
    let views = SymbolViews {
        loader: &loads,
        spans: SymbolViewSpans {
            dynsym: (0x1000, 48),
            strtab: (0x2000, 8),
            hash: Some((0x3000, 20)),
            gnu_hash: None,
        },
        dynamic: dynamic.as_slice(),
        class64: true,
        dynsym: dynsym.as_slice(),
        dynstr: dynstr.as_slice(),
    };
    let read_at = |_: u64, _: usize| None;
    assert!(!found_names_resolve(
        &views,
        &["x"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    assert!(!dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: (0x1000, 48),
            strtab: (0x2000, 8),
            hash: Some((0x3000, 20)),
            gnu_hash: None,
        },
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

#[test]
fn string_sizes_past_the_section_span_doubt() {
    // DT_STRSZ runs past the section string span while every other
    // view agrees and the GNU table resolves "wanted": both the
    // extent agreement and the resolution proof still doubt.
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 108),
        (elf::DT_SYMENT, 24),
        (elf::DT_GNU_HASH, 0x404_000),
        (0, 0),
    ]);
    let spans = || SymbolViewSpans {
        dynsym: (0x1000, 48),
        strtab: (0x2000, 8),
        hash: None,
        gnu_hash: Some((0x4000, 32)),
    };
    let dynstr = b"\0wanted\0".to_vec();
    let mut entry = vec![0u8; 24];
    entry[0..4].copy_from_slice(&1u32.to_le_bytes());
    entry[4] = 0x12;
    entry[6..8].copy_from_slice(&1u16.to_le_bytes());
    entry[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    let mut dynsym = vec![0u8; 24];
    dynsym.extend_from_slice(&entry);
    let hash = gnu_hash(b"wanted");
    let mut gnu = vec![0u8; 16];
    gnu[0..4].copy_from_slice(&1u32.to_le_bytes());
    gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
    gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
    gnu[12..16].copy_from_slice(&5u32.to_le_bytes());
    let bloom = (1u64 << (u64::from(hash) & 63)) | (1u64 << (u64::from(hash >> 5) & 63));
    gnu.extend_from_slice(&bloom.to_le_bytes());
    gnu.extend_from_slice(&1u32.to_le_bytes());
    gnu.extend_from_slice(&((hash & !1) | 1).to_le_bytes());
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x4000)?;
        gnu.get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    assert!(!dynamic_symbol_views_agree(
        &loads,
        spans(),
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    let views = SymbolViews {
        loader: &loads,
        spans: spans(),
        dynamic: dynamic.as_slice(),
        class64: true,
        dynsym: dynsym.as_slice(),
        dynstr: dynstr.as_slice(),
    };
    assert!(!found_names_resolve(
        &views,
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    // Control: the same fixture with the size inside the span
    // agrees and resolves, so only the size trips the doubts.
    let fitting = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 8),
        (elf::DT_SYMENT, 24),
        (elf::DT_GNU_HASH, 0x404_000),
        (0, 0),
    ]);
    assert!(dynamic_symbol_views_agree(
        &loads,
        spans(),
        &fitting,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    let views = SymbolViews {
        dynamic: fitting.as_slice(),
        ..views
    };
    assert!(found_names_resolve(
        &views,
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

#[test]
fn string_size_short_of_the_section_span_doubts() {
    // The mirror hole: DT_STRSZ (8) is short of the section string
    // span (108) and the wanted name sits in the slack past
    // DT_STRSZ, where the loader reads zeros. Both proofs doubt;
    // the equal-size control agrees and resolves.
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let spans = SymbolViewSpans {
        dynsym: (0x1000, 48),
        strtab: (0x2000, 108),
        hash: None,
        gnu_hash: Some((0x4000, 32)),
    };
    let dynamic = |strsz: u64| {
        dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, strsz),
            (elf::DT_SYMENT, 24),
            (elf::DT_GNU_HASH, 0x404_000),
            (0, 0),
        ])
    };
    let mut dynstr = vec![0u8; 108];
    dynstr[50..56].copy_from_slice(b"wanted");
    let mut entry = vec![0u8; 24];
    entry[0..4].copy_from_slice(&50u32.to_le_bytes());
    entry[4] = 0x12;
    entry[6..8].copy_from_slice(&1u16.to_le_bytes());
    entry[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    let mut dynsym = vec![0u8; 24];
    dynsym.extend_from_slice(&entry);
    let hash = gnu_hash(b"wanted");
    let mut gnu = vec![0u8; 16];
    gnu[0..4].copy_from_slice(&1u32.to_le_bytes());
    gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
    gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
    gnu[12..16].copy_from_slice(&5u32.to_le_bytes());
    let bloom = (1u64 << (u64::from(hash) & 63)) | (1u64 << (u64::from(hash >> 5) & 63));
    gnu.extend_from_slice(&bloom.to_le_bytes());
    gnu.extend_from_slice(&1u32.to_le_bytes());
    gnu.extend_from_slice(&((hash & !1) | 1).to_le_bytes());
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x4000)?;
        gnu.get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    let slack = dynamic(8);
    assert!(!dynamic_symbol_views_agree(
        &loads,
        spans,
        &slack,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    let views = SymbolViews {
        loader: &loads,
        spans,
        dynamic: slack.as_slice(),
        class64: true,
        dynsym: dynsym.as_slice(),
        dynstr: dynstr.as_slice(),
    };
    assert!(!found_names_resolve(
        &views,
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    let fitting = dynamic(108);
    assert!(dynamic_symbol_views_agree(
        &loads,
        spans,
        &fitting,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    let views = SymbolViews {
        dynamic: fitting.as_slice(),
        ..views
    };
    assert!(found_names_resolve(
        &views,
        &["wanted"],
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

#[test]
fn agreement_requires_the_dynsym_count_to_match_the_table() {
    // Fix4 ruling A: the section count must AGREE with the chosen
    // table's count, not merely cover it. SysV count 3 over a
    // four-symbol section doubts; the three-symbol control agrees.
    let loads = view(&[(0x400_000u64, 0u64, 0x10_000u64)]);
    let dynamic = dyn64(&[
        (elf::DT_SYMTAB, 0x401_000),
        (elf::DT_STRTAB, 0x402_000),
        (elf::DT_STRSZ, 0x300),
        (elf::DT_HASH, 0x403_000),
        (elf::DT_SYMENT, 24),
        (0, 0),
    ]);
    // SysV: one bucket, chains [1 -> 2], count 3.
    let sysv = [
        1u32.to_le_bytes(),
        3u32.to_le_bytes(),
        1u32.to_le_bytes(),
        0u32.to_le_bytes(),
        2u32.to_le_bytes(),
        0u32.to_le_bytes(),
    ]
    .concat();
    let read_at = |off: u64, len: usize| {
        let base = off.checked_sub(0x3000)?;
        sysv.as_slice()
            .get(base as usize..base as usize + len)
            .map(<[u8]>::to_vec)
    };
    let spans = |dynsym_len: u64| SymbolViewSpans {
        dynsym: (0x1000, dynsym_len),
        strtab: (0x2000, 0x300),
        hash: Some((0x3000, 24)),
        gnu_hash: None,
    };
    assert!(!dynamic_symbol_views_agree(
        &loads,
        spans(96),
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
    assert!(dynamic_symbol_views_agree(
        &loads,
        spans(72),
        &dynamic,
        true,
        &mut HashReads::probed(&read_at, &mut ProofMeter::for_test())
    ));
}

#[path = "elf_agreement_edge_tests.rs"]
mod edge;

/// A gcc shared object needing `libm.so.6`, and the same bytes with its
/// first `PT_NOTE` header turned into a copy of its `PT_DYNAMIC`.
fn object_and_second_dynamic() -> (Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("p11-agree-twodyn-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (c, so) = (dir.join("twodyn.c"), dir.join("libtwodyn.so"));
    std::fs::write(&c, "int exported(void){return 1;}\n").unwrap();
    let built = std::process::Command::new("gcc")
        .args(["-shared", "-fPIC", "-Wl,--no-as-needed", "-lm", "-o"])
        .arg(&so)
        .arg(&c)
        .status()
        .unwrap();
    assert!(built.success());
    let bytes = std::fs::read(&so).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    let kind = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let headers = (0..phnum).map(|index| phoff + index * 56);
    let dynamic = headers
        .clone()
        .find(|at| kind(*at) == elf::PT_DYNAMIC)
        .unwrap();
    let note = headers
        .clone()
        .find(|at| kind(*at) == elf::PT_NOTE)
        .unwrap();
    let mut patched = bytes.clone();
    patched.copy_within(dynamic..dynamic + 56, note);
    (bytes, patched)
}

/// Devin fix10 F2, per site: the prefix agreement and the contiguous
/// `DT_NEEDED` loader view each doubt a second `PT_DYNAMIC` on their
/// own (glibc keeps the last, these readers the first); the unpatched
/// object agrees and names `libm.so.6`.
#[test]
fn a_second_dynamic_segment_doubts_the_prefix_and_needed_views() {
    let (bytes, patched) = object_and_second_dynamic();
    let agree = |data: &[u8]| ProofMeter::tallied(|m| exports_proof_within_prefix(data, m)).0;
    assert!(agree(&bytes), "the twin agrees");
    assert!(!agree(&patched), "a second PT_DYNAMIC doubts the agreement");
    let needed = |data: &[u8]| {
        let (object, _, _) = crate::elf_snapshot::classified_validated_object(data).unwrap();
        crate::elf_needed::needed_libraries_loader_view(data, &object)
    };
    let names = needed(&bytes).unwrap().unwrap();
    assert!(names.iter().any(|name| name == "libm.so.6"), "{names:?}");
    assert!(
        needed(&patched).is_err(),
        "a second PT_DYNAMIC refuses the needed view"
    );
}

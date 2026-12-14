//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Agreement tests: matching tables agree, every mismatch shape
//! doubts, 32-bit layouts and GNU hash covered.
use super::*;

    fn dyn64(entries: &[(i64, u64)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (tag, value) in entries {
            bytes.extend_from_slice(&tag.to_le_bytes());
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes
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
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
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
        // section span covers 8+.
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
                dynsym: (0x1000, 0x200),
                strtab: (0x2000, 0x300),
                hash: Some((0x3000, 44)),
                gnu_hash: None,
            },
            &dynamic,
            true,
            &read_at,
        ));
    }

    #[test]
    fn agreement_doubts_every_mismatch_shape() {
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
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
            &read_at,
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
            &read_at,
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
            &read_at,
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
            &read_at,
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
                &read_at,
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
            &read_at,
        ));
    }

    #[test]
    fn agreement_covers_32_bit_layouts_and_gnu_hash() {
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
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
            &read_at,
        ));
        // GNU-hash-only tables agree through the chain walk: three
        // 24-byte symbols fit the span.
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
                dynsym: (0x1000, 0x200),
                strtab: (0x2000, 0x300),
                hash: None,
                gnu_hash: Some((0x3000, 36)),
            },
            &dynamic,
            true,
            &read_at,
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
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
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
            &read_at,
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
            &read_at,
        ));
    }

    #[test]
    fn agreement_requires_every_present_hash_form_to_fit() {
        // Loaders may resolve through either table, so a small valid
        // SysV table never bounds a larger GNU table: the extent is
        // the largest proven one, and any invalid form doubts.
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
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
            &read_at
        ));
        assert!(dynamic_symbol_views_agree(
            &loads,
            spans(144),
            &dynamic,
            true,
            &read_at
        ));
    }

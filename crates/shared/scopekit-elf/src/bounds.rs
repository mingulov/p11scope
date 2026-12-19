//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The pre-parse table gate: header-table and dynamic-span sizes one ELF
//! parse will walk, read from the ELF header (plus section 0 for extended
//! counts, plus the already-bounded section table for the spans) before
//! any walked page is touched. Served by the re-extracted owner
//! (`owner::elf_tables`); this module types its refusals.

use crate::ElfError;
use crate::owner::elf_tables as owner;

/// Bound on an ELF program-header table any parse may walk (the owner's
/// `MAX_PROGRAM_TABLE_BYTES`).
pub const MAX_PROGRAM_TABLE_BYTES: u64 = crate::owner::elf::MAX_PROGRAM_TABLE_BYTES;

/// Bound on an ELF section-header table any parse may walk (the owner's
/// `MAX_SECTION_TABLE_BYTES`).
pub const MAX_SECTION_TABLE_BYTES: u64 = crate::owner::elf::MAX_SECTION_TABLE_BYTES;

/// Header-table and dynamic-span sizes one ELF parse will walk, read
/// from the ELF header (plus section 0 for extended counts, plus the
/// already-bounded section table for the spans) before any walked
/// page is touched. Field for field the owner's `ElfTableBounds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfTableBounds {
    /// ELF header bytes (64 for 64-bit, 52 for 32-bit).
    pub header_bytes: u64,
    /// Program-header table bytes (`e_phnum * e_phentsize`).
    pub program_table_bytes: u64,
    /// Section-header table bytes (`e_shnum * e_shentsize`).
    pub section_table_bytes: u64,
    /// Dynamic-symbol table bytes (sum of `SHT_DYNSYM` `sh_size`).
    pub dynsym_bytes: u64,
    /// Dynamic-string table bytes (linked `sh_size` per `SHT_DYNSYM`).
    pub dynstr_bytes: u64,
    /// Dynamic table bytes (sum of `SHT_DYNAMIC` `sh_size`).
    pub dynamic_bytes: u64,
    /// Program-header entries the parse will walk.
    pub program_entries: u64,
    /// Section-header entries the parse will walk.
    pub section_entries: u64,
}

impl From<owner::ElfTableBounds> for ElfTableBounds {
    fn from(bounds: owner::ElfTableBounds) -> Self {
        Self {
            header_bytes: bounds.header_bytes,
            program_table_bytes: bounds.program_table_bytes,
            section_table_bytes: bounds.section_table_bytes,
            dynsym_bytes: bounds.dynsym_bytes,
            dynstr_bytes: bounds.dynstr_bytes,
            dynamic_bytes: bounds.dynamic_bytes,
            program_entries: bounds.program_entries,
            section_entries: bounds.section_entries,
        }
    }
}

impl ElfTableBounds {
    pub(crate) fn to_owner(self) -> owner::ElfTableBounds {
        owner::ElfTableBounds {
            header_bytes: self.header_bytes,
            program_table_bytes: self.program_table_bytes,
            section_table_bytes: self.section_table_bytes,
            dynsym_bytes: self.dynsym_bytes,
            dynstr_bytes: self.dynstr_bytes,
            dynamic_bytes: self.dynamic_bytes,
            program_entries: self.program_entries,
            section_entries: self.section_entries,
        }
    }

    /// Bytes the admitted parse will walk: the header, both tables,
    /// and the dynamic spans (saturating).
    pub fn table_bytes(&self) -> u64 {
        self.to_owner().table_bytes()
    }

    /// Entries the admitted parse will walk (saturating).
    pub fn table_entries(&self) -> u64 {
        self.to_owner().table_entries()
    }

    /// The whole-window dynamic-span refusal: each span, then the walked
    /// total, against `window_bytes` (the owner's text, typed).
    pub fn span_refusal(&self, window_bytes: u64) -> Option<ElfError> {
        self.to_owner()
            .span_refusal(window_bytes)
            .map(ElfError::from_owner)
    }
}

/// Table bounds from one ELF header (and section 0 for extended
/// counts). Over-cap header tables refuse with the named gap refusal;
/// non-ELF and big-endian files refuse before any parse.
pub fn table_bounds_from_header(
    header: &[u8],
    section0: Option<&[u8]>,
) -> Result<ElfTableBounds, ElfError> {
    owner::table_bounds_from_header(header, section0)
        .map(ElfTableBounds::from)
        .map_err(ElfError::from_owner)
}

/// The section-header table's file range (owner `section_table_range`).
#[cfg(test)]
pub(crate) fn section_table_range(header: &[u8], bounds: &ElfTableBounds) -> Option<(u64, usize)> {
    owner::section_table_range(header, &bounds.to_owner())
}

/// The bounded table probe over `file`: the ELF header, section 0 and
/// the section table, sized and capped before any parse. Returns the
/// outcome plus the probe bytes read, so refusals charge exactly what
/// moved.
pub fn read_table_bounds(file: &std::fs::File) -> (Result<ElfTableBounds, ElfError>, u64) {
    let (outcome, read) = owner::read_table_bounds(file);
    (
        outcome
            .map(ElfTableBounds::from)
            .map_err(ElfError::from_owner),
        read,
    )
}

/// [`read_table_bounds`] with an injectable positioned reader. `file_len`
/// is the file length for lying-span clamping (`u64::MAX` fails closed
/// when unknown).
pub fn read_table_bounds_with(
    reader: impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
    file_len: u64,
) -> (Result<ElfTableBounds, ElfError>, u64) {
    let (outcome, read) = owner::read_table_bounds_with(reader, file_len);
    (
        outcome
            .map(ElfTableBounds::from)
            .map_err(ElfError::from_owner),
        read,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    fn header64(phnum: u16, phentsize: u16, shnum: u16, shentsize: u16, shoff: u64) -> Vec<u8> {
        let mut header = vec![0u8; 64];
        header[0..4].copy_from_slice(b"\x7fELF");
        header[4] = 2;
        header[5] = 1;
        header[6] = 1;
        fixture::put_u64(&mut header, 40, shoff);
        fixture::put_u16(&mut header, 54, phentsize);
        fixture::put_u16(&mut header, 56, phnum);
        fixture::put_u16(&mut header, 58, shentsize);
        fixture::put_u16(&mut header, 60, shnum);
        header
    }

    #[test]
    fn table_bounds_admit_a_small_header() {
        let header = header64(8, 56, 30, 64, 0x1000);
        let bounds = table_bounds_from_header(&header, None).unwrap();
        assert_eq!(bounds.header_bytes, 64);
        assert_eq!(bounds.program_table_bytes, 8 * 56);
        assert_eq!(bounds.section_table_bytes, 30 * 64);
        assert_eq!(bounds.program_entries, 8);
        assert_eq!(bounds.section_entries, 30);
        assert_eq!(bounds.dynsym_bytes, 0);
        assert_eq!(
            bounds.table_bytes(),
            64 + 8 * 56 + 30 * 64,
            "spans are zero before the section-table sizing"
        );
        assert_eq!(bounds.table_entries(), 38);
        assert_eq!(bounds.span_refusal(u64::MAX), None);
    }

    #[test]
    fn table_caps_refuse_over_cap_and_admit_at_cap() {
        // 64 KiB is 1,170 entries at 56 bytes with 16 bytes spare: the
        // boundary is on bytes, so 1,171 entries (65,576 bytes) refuse.
        let at = header64(1170, 56, 0, 64, 0);
        let bounds = table_bounds_from_header(&at, None).unwrap();
        assert_eq!(bounds.program_table_bytes, 1170 * 56);
        let over = header64(1171, 56, 0, 64, 0);
        assert_eq!(
            table_bounds_from_header(&over, None).unwrap_err(),
            ElfError::ProgramTableTooBig {
                table_bytes: 1171 * 56
            }
        );
        // 1 MiB is exactly 16,384 entries at 64 bytes.
        let at = header64(1, 56, 16384, 64, 0x1000);
        let bounds = table_bounds_from_header(&at, None).unwrap();
        assert_eq!(bounds.section_table_bytes, 1024 * 1024);
        let over = header64(1, 56, 16385, 64, 0x1000);
        assert_eq!(
            table_bounds_from_header(&over, None).unwrap_err(),
            ElfError::SectionTableTooBig {
                table_bytes: 16385 * 64
            }
        );
    }

    #[test]
    fn format_refusals_precede_any_parse() {
        assert!(matches!(
            table_bounds_from_header(b"#!/bin/sh\n", None).unwrap_err(),
            ElfError::Unparseable { .. }
        ));
        assert!(matches!(
            table_bounds_from_header(b"", None).unwrap_err(),
            ElfError::Unparseable { .. }
        ));
        assert_eq!(
            table_bounds_from_header(b"MZ stub", None).unwrap_err(),
            ElfError::NotElf {
                format: "Pe".to_string()
            }
        );
        let mut big_endian = header64(1, 56, 0, 64, 0);
        big_endian[5] = 2;
        assert_eq!(
            table_bounds_from_header(&big_endian, None).unwrap_err(),
            ElfError::NotLittleEndian
        );
        let mut bad_class = header64(1, 56, 0, 64, 0);
        bad_class[4] = 3;
        assert!(matches!(
            table_bounds_from_header(&bad_class, None).unwrap_err(),
            ElfError::Unparseable { .. }
        ));
    }

    #[test]
    fn unreadable_headers_admit_with_zero_bounds() {
        // Short header: admit, the parser fails fast.
        let short = header64(8, 56, 30, 64, 0x1000)[..32].to_vec();
        let bounds = table_bounds_from_header(&short, None).unwrap();
        assert_eq!(bounds.header_bytes, 0);
        assert_eq!(bounds.table_bytes(), 0);
        assert_eq!(bounds.table_entries(), 0);
        // Wrong entry sizes zero that table's count (PN_XNUM with a zero
        // program size must not bill a billion-entry walk).
        let zero_ph = header64(0xffff, 0, 0, 64, 0);
        let bounds = table_bounds_from_header(&zero_ph, None).unwrap();
        assert_eq!(bounds.program_entries, 0);
        assert_eq!(bounds.program_table_bytes, 0);
        assert_eq!(
            bounds.header_bytes, 64,
            "admitted with bounds, not unreadable"
        );
        let zero_sh = header64(1, 56, 100, 0, 0x1000);
        let bounds = table_bounds_from_header(&zero_sh, None).unwrap();
        assert_eq!(bounds.section_entries, 0);
        // Extended counts without section 0 admit.
        let xnum = header64(0xffff, 56, 0, 64, 0);
        let bounds = table_bounds_from_header(&xnum, None).unwrap();
        assert_eq!(bounds.table_entries(), 0);
        // Zero section count with no table offset: no section table.
        let no_table = header64(1, 56, 0, 64, 0);
        let bounds = table_bounds_from_header(&no_table, None).unwrap();
        assert_eq!(bounds.section_entries, 0);
        assert_eq!(bounds.section_table_bytes, 0);
    }

    #[test]
    fn extended_counts_read_section0() {
        let mut section0 = vec![0u8; 64];
        fixture::put_u32(&mut section0, 44, 1000); // sh_info: real phnum
        fixture::put_u64(&mut section0, 32, 40); // sh_size: real shnum
        let header = header64(0xffff, 56, 0, 64, 0x1000);
        let bounds = table_bounds_from_header(&header, Some(&section0)).unwrap();
        assert_eq!(bounds.program_entries, 1000);
        assert_eq!(bounds.program_table_bytes, 1000 * 56);
        assert_eq!(bounds.section_entries, 40);
        // A short section 0 admits instead of reading the counts.
        let bounds = table_bounds_from_header(&header, Some(&section0[..32])).unwrap();
        assert_eq!(bounds.table_entries(), 0);
    }

    #[test]
    fn table_sum_saturates_at_the_first_step() {
        // One overflowing step with zeros after it: a wrapping add
        // would come back near zero instead of pinning at the cap.
        let bounds = ElfTableBounds {
            header_bytes: u64::MAX,
            program_table_bytes: 1,
            section_table_bytes: 0,
            dynsym_bytes: 0,
            dynstr_bytes: 0,
            dynamic_bytes: 0,
            program_entries: u64::MAX,
            section_entries: 1,
        };
        assert_eq!(bounds.table_bytes(), u64::MAX);
        assert_eq!(bounds.table_entries(), u64::MAX);
    }

    #[test]
    fn extended_phnum_reads_section0_beside_a_real_shnum() {
        // PN_XNUM alone (a real e_shnum) must still read section 0 for
        // the program-header count.
        let mut section0 = vec![0u8; 64];
        fixture::put_u32(&mut section0, 44, 1000); // sh_info: real phnum
        let header = header64(0xffff, 56, 3, 64, 0x1000);
        let bounds = table_bounds_from_header(&header, Some(&section0)).unwrap();
        assert_eq!(bounds.program_entries, 1000);
        assert_eq!(bounds.program_table_bytes, 1000 * 56);
        assert_eq!(bounds.section_entries, 3);
    }

    #[test]
    fn span_refusal_checks_spans_before_the_total() {
        let bounds = ElfTableBounds {
            header_bytes: 64,
            program_table_bytes: 100,
            section_table_bytes: 100,
            dynsym_bytes: 10,
            dynstr_bytes: 20,
            dynamic_bytes: 30,
            program_entries: 2,
            section_entries: 2,
        };
        assert_eq!(bounds.span_refusal(1000), None);
        assert_eq!(
            bounds.span_refusal(25),
            Some(ElfError::DynamicSpan {
                span_bytes: 30,
                window_bytes: 25
            }),
            "dynsym(10) and dynstr(20) fit; dynamic(30) names the refusal"
        );
        assert_eq!(
            bounds.span_refusal(15),
            Some(ElfError::DynstrSpan {
                span_bytes: 20,
                window_bytes: 15
            })
        );
        assert_eq!(
            bounds.span_refusal(9),
            Some(ElfError::DynsymSpan {
                span_bytes: 10,
                window_bytes: 9
            })
        );
        // Every span fits but the walked total does not.
        assert_eq!(
            bounds.span_refusal(65),
            Some(ElfError::TablesSpan {
                table_bytes: 64 + 100 + 100 + 10 + 20 + 30,
                window_bytes: 65
            })
        );
        // A span exactly the window still fits (strict `>`): dynsym
        // 10 fits window 10, and the refusal names dynstr 20.
        assert_eq!(
            bounds.span_refusal(10),
            Some(ElfError::DynstrSpan {
                span_bytes: 20,
                window_bytes: 10
            })
        );
        // Exact fit admits.
        assert_eq!(bounds.span_refusal(64 + 100 + 100 + 10 + 20 + 30), None);
    }

    #[test]
    fn table_arithmetic_saturates() {
        let bounds = ElfTableBounds {
            header_bytes: u64::MAX,
            program_table_bytes: u64::MAX,
            section_table_bytes: u64::MAX,
            dynsym_bytes: u64::MAX,
            dynstr_bytes: u64::MAX,
            dynamic_bytes: u64::MAX,
            program_entries: u64::MAX,
            section_entries: u64::MAX,
        };
        assert_eq!(bounds.table_bytes(), u64::MAX);
        assert_eq!(bounds.table_entries(), u64::MAX);
    }

    #[test]
    fn probe_reads_only_the_header_and_section0() {
        let file = needed_like();
        let (outcome, moved) = read_table_bounds_with(
            |buf, offset| {
                use std::io::Read as _;
                let mut slice = &file[offset as usize..];
                slice.read(buf)
            },
            file.len() as u64,
        );
        let bounds = outcome.unwrap();
        // 64 header bytes + one 64-byte section 0 + the 30-entry table.
        assert_eq!(bounds.section_entries, 30);
        assert_eq!(bounds.program_entries, 5, "extended count via section 0");
        assert_eq!(moved, 64 + 64 + 30 * 64);
    }

    /// A header with a real section table: 30 entries, entry 1 a
    /// `SHT_DYNSYM` of 0x200 bytes linked at entry 2, entry 2 the
    ///256-byte string table, entry 3 a `SHT_DYNAMIC` of 0x80 bytes.
    fn needed_like() -> Vec<u8> {
        let mut file = vec![0u8; 0x1000 + 30 * 64];
        file[0..4].copy_from_slice(b"\x7fELF");
        file[4] = 2;
        file[5] = 1;
        file[6] = 1;
        fixture::put_u64(&mut file, 40, 0x1000); // e_shoff
        fixture::put_u16(&mut file, 54, 56);
        fixture::put_u16(&mut file, 56, 0xffff); // PN_XNUM: the probe reads section 0
        fixture::put_u16(&mut file, 58, 64);
        fixture::put_u16(&mut file, 60, 30);
        fixture::put_u32(&mut file, 0x1000 + 44, 5); // section 0 sh_info: real phnum
        let sh = |index: usize| 0x1000 + index * 64;
        fixture::put_u32(&mut file, sh(1) + 4, 11); // SHT_DYNSYM
        fixture::put_u64(&mut file, sh(1) + 32, 0x200);
        fixture::put_u32(&mut file, sh(1) + 40, 2); // sh_link
        fixture::put_u64(&mut file, sh(2) + 32, 0x100);
        fixture::put_u32(&mut file, sh(3) + 4, 6); // SHT_DYNAMIC
        fixture::put_u64(&mut file, sh(3) + 32, 0x80);
        file
    }

    #[test]
    fn probe_sizes_dynamic_spans_and_clamps_lying_ones() {
        let file = needed_like();
        let run = |bytes: &[u8], len: u64| {
            read_table_bounds_with(
                |buf, offset| {
                    use std::io::Read as _;
                    let mut slice = &bytes[offset as usize..];
                    slice.read(buf)
                },
                len,
            )
            .0
            .unwrap()
        };
        let bounds = run(&file, file.len() as u64);
        assert_eq!(bounds.dynsym_bytes, 0x200);
        assert_eq!(bounds.dynstr_bytes, 0x100);
        assert_eq!(bounds.dynamic_bytes, 0x80);
        // A span claiming more than the file is lying: sizes as zero.
        let bounds = run(&file, 0x40);
        assert_eq!(bounds.dynsym_bytes, 0);
        assert_eq!(bounds.dynstr_bytes, 0);
        assert_eq!(bounds.dynamic_bytes, 0);
        // The clamp is strict: a span exactly the file length stands.
        let bounds = run(&file, 0x100);
        assert_eq!(bounds.dynsym_bytes, 0, "0x200 > 0x100 still clamps");
        assert_eq!(bounds.dynstr_bytes, 0x100);
        assert_eq!(bounds.dynamic_bytes, 0x80);
        // A truncated section table sizes as zeros and admits.
        let bounds = run(&file[..0x1100], 0x1100);
        assert_eq!(bounds.dynsym_bytes, 0);
        assert_eq!(bounds.section_entries, 30, "counts still stand");
    }

    #[test]
    fn unlinked_dynsym_sizes_no_string_table() {
        // A SHT_DYNSYM with sh_link 0 names no string table: even when
        // section 0 itself carries a size, it contributes nothing.
        let mut file = needed_like();
        fixture::put_u64(&mut file, 0x1000 + 32, 0x50); // section 0 size
        fixture::put_u32(&mut file, 0x1000 + 64 + 40, 0); // dynsym link = 0
        let (outcome, _) = read_table_bounds_with(
            |buf, offset| {
                use std::io::Read as _;
                let mut slice = &file[offset as usize..];
                slice.read(buf)
            },
            file.len() as u64,
        );
        let bounds = outcome.unwrap();
        assert_eq!(bounds.dynsym_bytes, 0x200);
        assert_eq!(bounds.dynstr_bytes, 0, "link 0 sizes nothing");
    }

    #[test]
    fn section_table_range_needs_a_nonzero_offset() {
        let bounds = ElfTableBounds {
            header_bytes: 64,
            program_table_bytes: 56,
            section_table_bytes: 1920,
            dynsym_bytes: 0,
            dynstr_bytes: 0,
            dynamic_bytes: 0,
            program_entries: 1,
            section_entries: 30,
        };
        let no_offset = header64(1, 56, 30, 64, 0);
        assert_eq!(section_table_range(&no_offset, &bounds), None);
        let placed = header64(1, 56, 30, 64, 0x1000);
        assert_eq!(section_table_range(&placed, &bounds), Some((0x1000, 1920)));
        let empty = ElfTableBounds {
            section_table_bytes: 0,
            ..bounds
        };
        assert_eq!(section_table_range(&placed, &empty), None);
    }

    #[test]
    fn probe_reader_failure_refuses_as_a_read_error() {
        let (outcome, moved) =
            read_table_bounds_with(|_, _| Err(std::io::Error::other("stalled")), 1024);
        assert_eq!(
            outcome.unwrap_err(),
            ElfError::Read {
                detail: "stalled".to_string()
            }
        );
        assert_eq!(moved, 0);
    }
}

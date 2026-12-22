//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Every relocation form, before, during and after the loader's work, over
//! one hand-built file: `[words]` at link address [`DATA`].
use super::*;
use std::io::Write as _;

const LINKED: u64 = 0x10000;
/// The data segment starts inside a file page that also ends the segment
/// before it, and is linked one page further on.
const DATA_AT: u64 = 0x2348;
const DATA: u64 = LINKED + 0x1000 + DATA_AT;
const LOADED: u64 = 0x7f12_3450_0000;
const LOADED32: u64 = 0xf7d0_0000;

struct Image {
    width: usize,
    machine: u16,
    words: Vec<u64>,
    /// The dynamic array's (address tag, size tag) and the table.
    table: Option<(u32, u32, Vec<u64>)>,
    /// The symbol table's second entry: weak or not, both undefined.
    weak: bool,
}

impl Image {
    fn put(&self, out: &mut [u8], at: u64, words: &[u64]) {
        for (index, value) in words.iter().enumerate() {
            let at = at as usize + index * self.width;
            out[at..at + self.width].copy_from_slice(&value.to_le_bytes()[..self.width]);
        }
    }

    fn file(&self) -> std::fs::File {
        let (dynamic_at, table_at, symbols_at) = (0x200u64, 0x600u64, 0x300u64);
        let mut out = vec![0u8; 0x3000];
        let len = out.len() as u64;
        let wide = self.width == 8;
        out[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if wide { 2 } else { 1 }, 1, 1]);
        out[16] = 3;
        out[18..20].copy_from_slice(&self.machine.to_le_bytes());
        let (header, entry, entry_at) = if wide { (64, 56, 54) } else { (52, 32, 42) };
        self.put(&mut out, if wide { 32 } else { 28 }, &[header]);
        out[entry_at] = entry;
        out[entry_at + 2] = 3;
        let segments = [
            (1u32, 0, LINKED, DATA_AT),
            (1, DATA_AT, DATA, len - DATA_AT),
            (2, dynamic_at, LINKED + dynamic_at, 0x100),
        ];
        for (index, (kind, offset, address, size)) in segments.into_iter().enumerate() {
            let at = header + index as u64 * u64::from(entry);
            out[at as usize..at as usize + 4].copy_from_slice(&kind.to_le_bytes());
            let first = if wide { 8 } else { 4 };
            self.put(
                &mut out,
                at + first,
                &[offset, address, address, size, size],
            );
        }
        if let Some((tag, size_tag, table)) = &self.table {
            let size = (table.len() * self.width) as u64;
            let tags = [
                u64::from(*tag),
                LINKED + table_at,
                u64::from(*size_tag),
                size,
                6,
                LINKED + symbols_at,
            ];
            self.put(&mut out, dynamic_at, &tags);
            self.put(&mut out, table_at, table);
        }
        let info_at = if wide {
            0x300 + 24 + 4
        } else {
            0x300 + 16 + 12
        };
        out[info_at] = if self.weak { 0x22 } else { 0x12 };
        self.put(&mut out, DATA_AT, &self.words);
        let path = std::env::temp_dir().join(format!(
            "loader-filled-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&out)
            .unwrap();
        let file = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }

    fn span(&self) -> LoaderFilledSpan {
        let len = (self.words.len() * self.width) as u64;
        read_loader_filled_span(&self.file(), DATA_AT, len, Extent::All, &mut |_| Ok(())).unwrap()
    }
}

/// One table with slots 1 and 2 filled by the loader: raw, half done, done.
fn check(image: &Image, load: u64, finished: [u64; 2]) {
    let span = image.span();
    let address = load + (DATA - LINKED);
    let raw = image.words.clone();
    assert!(span.unfinished_in(&raw, address), "link-time numbers");
    let mut half = raw.clone();
    half[1] = finished[0];
    assert!(span.unfinished_in(&half, address), "half done");
    let mut done = half.clone();
    done[2] = finished[1];
    assert!(!span.unfinished_in(&done, address), "done");
    // Relative words are completed from the file, others stay open.
    let relative = span
        .fills
        .values()
        .all(|fill| matches!(fill, Fill::Relative(_)));
    for state in [&raw, &half, &done] {
        let mut copy = state.clone();
        let before = span.unfinished_in(state, address);
        assert_eq!(span.complete(&mut copy, address) > 0, before && relative);
        assert_eq!(&copy, if relative { &done } else { state });
    }
    // The program put its own function there later.
    done[1] = load + 0x9999;
    assert!(
        !span.unfinished_in(&done, address),
        "changed by the program"
    );
}

#[test]
fn relative_entries_with_their_own_addend() {
    // The file's own words may repeat the addend or stay zero.
    for in_place in [[0x10100, 0x10200], [0, 0]] {
        let image = Image {
            width: 8,
            machine: elf::EM_X86_64,
            words: vec![3, in_place[0], in_place[1], 0],
            table: Some((7, 8, vec![DATA + 8, 8, 0x10100, DATA + 16, 8, 0x10200])),
            weak: false,
        };
        check(&image, LOADED, [LOADED + 0x100, LOADED + 0x200]);
    }
}

#[test]
fn relative_entries_with_the_addend_in_place() {
    let image = Image {
        width: 4,
        machine: elf::EM_386,
        words: vec![3, 0x10100, 0x10200, 0],
        table: Some((17, 18, vec![DATA + 4, 8, DATA + 8, 8])),
        weak: false,
    };
    check(&image, LOADED32, [LOADED32 + 0x100, LOADED32 + 0x200]);
}

#[test]
fn compact_relative_entries() {
    compact_relative_entries_under((36, 35));
}

#[test]
fn compact_relative_entries_for_the_librarys_own_start_code() {
    // The tags in Playwright's Firefox builds of libsoftokn3.so.
    compact_relative_entries_under((0x0800_0024, 0x0800_0023));
}

fn compact_relative_entries_under(tags: (u32, u32)) {
    // An address and then a bitmap; or the bitmap covering both.
    for table in [vec![DATA + 8, 0b11], vec![DATA - 8, 0b1101]] {
        let words = if table[1] == 0b11 {
            vec![3, 0x10100, 0x10200, 0]
        } else {
            vec![0x10300, 0x10100, 0x10200, 0]
        };
        let image = Image {
            width: 8,
            machine: elf::EM_X86_64,
            words,
            table: Some((tags.0, tags.1, table.clone())),
            weak: false,
        };
        if table[1] == 0b11 {
            check(&image, LOADED, [LOADED + 0x100, LOADED + 0x200]);
        } else {
            let done = [0x10300, LOADED + 0x100, LOADED + 0x200, 0];
            assert!(!image.span().unfinished_in(&done, LOADED + (DATA - LINKED)));
            assert!(
                image
                    .span()
                    .unfinished_in(&image.words, LOADED + (DATA - LINKED))
            );
        }
    }
}

#[test]
fn symbols_and_indirect_functions() {
    // R_X86_64_64, GLOB_DAT and IRELATIVE: only the loader knows the value,
    // which may lie in another library.
    for kind in [1 | 1 << 32, 6 | 1 << 32, 37] {
        let image = Image {
            width: 8,
            machine: elf::EM_X86_64,
            words: vec![3, 0, 0, 0],
            table: Some((7, 8, vec![DATA + 8, kind, 0, DATA + 16, kind, 0])),
            weak: false,
        };
        check(&image, LOADED, [0x7fff_0000_1000, 0x7fff_0000_2000]);
    }
    // i386 keeps a symbol's addend in place.
    let image = Image {
        width: 4,
        machine: elf::EM_386,
        words: vec![3, 0x10, 0x20, 0],
        table: Some((17, 18, vec![DATA + 4, 1 | 1 << 8, DATA + 8, 1 | 1 << 8])),
        weak: false,
    };
    check(&image, LOADED32, [0xf000_1000, 0xf000_2000]);
}

#[test]
fn an_absent_weak_symbol_stays_zero() {
    let image = |weak| Image {
        width: 8,
        machine: elf::EM_X86_64,
        words: vec![3, 0, 0, 0],
        table: Some((7, 8, vec![DATA + 8, 1 | 1 << 32, 0])),
        weak,
    };
    let words = [3, 0, 0, 0];
    assert!(
        !image(true)
            .span()
            .unfinished_in(&words, LOADED + (DATA - LINKED))
    );
    assert!(
        image(false)
            .span()
            .unfinished_in(&words, LOADED + (DATA - LINKED))
    );
}

#[test]
fn words_the_loader_does_not_fill_are_finished_as_they_are() {
    let mut image = Image {
        width: 8,
        machine: elf::EM_X86_64,
        words: vec![3, 0x10100, 0, 0],
        table: None,
        weak: false,
    };
    // No relocation at all, one elsewhere, a lazily bound call slot.
    for table in [
        None,
        Some((7, 8, vec![DATA + 0x100, 8, 0x10100])),
        Some((7, 8, vec![DATA + 8, 7 | 1 << 32, 0])),
    ] {
        image.table = table;
        assert!(
            !image
                .span()
                .unfinished_in(&image.words, LOADED + (DATA - LINKED))
        );
    }
    // A program loaded at its link address: its numbers are right as they are.
    image.table = Some((7, 8, vec![DATA + 8, 8, 0x10100]));
    assert!(!image.span().unfinished_in(&image.words, DATA));
    // The caller's limit stops the read.
    let refused = read_loader_filled_span(&image.file(), DATA_AT, 32, Extent::All, &mut |_| {
        Err("no more".into())
    });
    assert_eq!(refused, Err("no more".to_string()));
}

#[test]
fn the_end_of_a_table_tells_whether_the_loader_is_at_work() {
    // 300 entries for other words, then the span's own: only the end is read.
    let mut table: Vec<u64> = (0..300).flat_map(|n| [0x20000 + n * 8, 8, 1]).collect();
    table.extend([DATA + 8, 8, 0x10100]);
    let mut image = Image {
        width: 8,
        machine: elf::EM_X86_64,
        words: vec![3, 0x10100, 0, 0],
        table: Some((7, 8, table.clone())),
        weak: false,
    };
    let mut read = 0;
    let mut ends = |image: &Image| {
        read = 0;
        let mut charge = |bytes| {
            read += bytes;
            Ok(())
        };
        let span =
            read_loader_filled_span(&image.file(), DATA_AT, 32, Extent::Ends, &mut charge).unwrap();
        (span, read)
    };
    let (span, some) = ends(&image);
    assert!(span.unfinished_in(&image.words, LOADED + (DATA - LINKED)));
    assert!(!span.is_empty());
    let all = read_loader_filled_span(&image.file(), DATA_AT, 32, Extent::All, &mut |_| Ok(()));
    assert_eq!(all.unwrap(), span);
    // The span's entry far from the end is not seen there.
    table.rotate_right(3);
    image.table = Some((7, 8, table));
    let (span, same) = ends(&image);
    assert!(span.is_empty());
    let table = 301 * 24;
    assert!(some.max(same) < table, "{some} {same}");
}

#[test]
fn a_mapping_starts_at_the_page_before_its_segment() {
    let image = Image {
        width: 8,
        machine: elf::EM_X86_64,
        words: vec![3, 0x10100, 0x10200, 0],
        table: Some((7, 8, vec![DATA + 8, 8, 0x10100, DATA + 16, 8, 0x10200])),
        weak: false,
    };
    let page = DATA_AT & !0xfff;
    let (len, address) = (
        DATA_AT - page + 32,
        LOADED + (DATA - LINKED) - (DATA_AT - page),
    );
    let span =
        read_loader_filled_span(&image.file(), page, len, Extent::All, &mut |_| Ok(())).unwrap();
    let mut memory = vec![0; ((DATA_AT - page) / 8) as usize];
    memory.extend(&image.words);
    assert!(span.unfinished_in(&memory, address));
    assert_eq!(span.complete(&mut memory, address), 2);
    assert_eq!(
        memory[memory.len() - 3..],
        [LOADED + 0x100, LOADED + 0x200, 0]
    );
}

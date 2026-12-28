//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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
        self.file_with_symbol(0, 0)
    }

    /// The second symbol lies in `section` (0: in none) at `value`.
    fn file_with_symbol(&self, section: u16, value: u64) -> std::fs::File {
        self.file_with_symbol_of(elf::STT_FUNC, section, value)
    }

    fn file_with_symbol_of(&self, kind: u8, section: u16, value: u64) -> std::fs::File {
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
        // The second symbol's info byte: 24 + 4 there, 16 + 12 with 32 bits.
        out[0x300 + 28] = if self.weak { 0x20 } else { 0x10 } | kind;
        let (section_at, value_at) = if wide {
            (24 + 6, 24 + 8)
        } else {
            (16 + 14, 16 + 4)
        };
        out[0x300 + section_at..0x300 + section_at + 2].copy_from_slice(&section.to_le_bytes());
        self.put(&mut out, 0x300 + value_at, &[value]);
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

    /// The span of the words in a process that loaded the file at `load`.
    fn span(&self, load: u64) -> LoaderFilledSpan {
        let len = (self.words.len() * self.width) as u64;
        spans(self, &loaded(load), (load + (DATA - LINKED), len))
    }
}

fn spans(image: &Image, mappings: &[FileMapping], span: (u64, u64)) -> LoaderFilledSpan {
    let mut spans = read_loader_filled(&image.file(), mappings, &[span], &mut |_| Ok(())).unwrap();
    spans.pop().unwrap()
}

/// The two segments' mappings. Both show the page that the segments share.
fn loaded(load: u64) -> [FileMapping; 2] {
    let page = DATA_AT & !0xfff;
    [
        FileMapping {
            start: load,
            end: load + page + 0x1000,
            offset: 0,
        },
        FileMapping {
            start: load + 0x1000 + page,
            end: load + 0x1000 + page + 0x1000,
            offset: page,
        },
    ]
}

/// One table with slots 1 and 2 filled by the loader: raw, half done, done.
fn check(image: &Image, load: u64, finished: [u64; 2]) {
    let span = image.span(load);
    let raw = image.words.clone();
    assert!(span.unfinished(0..4, &raw), "link-time numbers");
    let mut half = raw.clone();
    half[1] = finished[0];
    assert!(span.unfinished(0..4, &half), "half done");
    assert!(!span.unfinished(0..2, &half), "the done half");
    assert!(span.unfinished(2..4, &half), "the other half");
    let mut done = half.clone();
    done[2] = finished[1];
    assert!(!span.unfinished(0..4, &done), "done");
    // Relative words are completed from the file, others stay open.
    let relative = (span.filled.iter()).all(|word| matches!(word.fill, Fill::Relative(_)));
    for state in [&raw, &half, &done] {
        let mut copy = state.clone();
        let before = span.unfinished(0..4, state);
        assert_eq!(span.complete(&mut copy) > 0, before && relative);
        assert_eq!(&copy, if relative { &done } else { state });
    }
    // The program put its own function there later.
    done[1] = load + 0x9999;
    assert!(!span.unfinished(0..4, &done), "changed by the program");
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
            assert!(!image.span(LOADED).unfinished(0..4, &done));
            assert!(image.span(LOADED).unfinished(0..4, &image.words));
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
    assert!(!image(true).span(LOADED).unfinished(0..4, &words));
    assert!(image(false).span(LOADED).unfinished(0..4, &words));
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
        assert!(!image.span(LOADED).unfinished(0..4, &image.words));
    }
    // A program loaded at its link address: its numbers are right as they are.
    image.table = Some((7, 8, vec![DATA + 8, 8, 0x10100]));
    assert!(!image.span(LINKED).unfinished(0..4, &image.words));
    // The caller's limit stops the read.
    let refused = read_loader_filled(&image.file(), &[], &[(DATA, 32)], &mut |_| {
        Err("no more".into())
    });
    assert_eq!(refused, Err(LoaderFilledError::from("no more")));
}

#[test]
fn a_page_of_two_segments_is_read_as_the_mapping_says() {
    let image = Image {
        width: 8,
        machine: elf::EM_X86_64,
        words: vec![3, 0x10100, 0x10200, 0],
        table: Some((7, 8, vec![DATA + 8, 8, 0x10100, DATA + 16, 8, 0x10200])),
        weak: false,
    };
    let lead = DATA_AT & 0xfff;
    let first = (lead / 8) as usize;
    let mut page = vec![0; first];
    page.extend(&image.words);
    let [text, data] = loaded(LOADED);
    // The data segment's mapping starts at the page, before the segment.
    let span = spans(&image, &[text, data], (data.start, lead + 32));
    let mut memory = page.clone();
    memory[0] = 7;
    span.clear_dead(&mut memory);
    assert_eq!(memory, page, "only what precedes the segment is cleared");
    assert!(span.unfinished(first..first + 4, &memory));
    assert_eq!(span.complete(&mut memory), 2);
    assert_eq!(
        memory[first..],
        [3, LOADED + 0x100, LOADED + 0x200, 0],
        "the values the loader writes"
    );
    // The other segment's mapping shows the same bytes. Nothing uses them, the
    // loader never touches them, and no value follows from them.
    let span = spans(&image, &[text, data], (text.end - 0x1000, lead + 32));
    let mut memory = page.clone();
    assert!(!span.unfinished(0..memory.len(), &memory));
    assert_eq!(span.complete(&mut memory), 0);
    assert_eq!(memory, page);
    span.clear_dead(&mut memory);
    assert!(memory.iter().all(|word| *word == 0));
}

#[test]
fn without_a_whole_load_no_value_is_told() {
    let image = Image {
        width: 8,
        machine: elf::EM_X86_64,
        words: vec![3, 0x10100, 0x10200, 0],
        table: Some((7, 8, vec![DATA + 8, 8, 0x10100, DATA + 16, 8, 0x10200])),
        weak: false,
    };
    let [text, data] = loaded(LOADED);
    let at = (data.start + (DATA_AT & 0xfff), 32);
    let moved = FileMapping {
        start: text.start - 0x5000,
        end: text.end - 0x5000,
        ..text
    };
    for mappings in [vec![data], vec![moved, data]] {
        let span = spans(&image, &mappings, at);
        let mut memory = image.words.clone();
        assert_eq!(span.complete(&mut memory), 0);
        assert!(span.unfinished(0..4, &memory), "still link-time numbers");
        let done = [3, LOADED + 0x100, LOADED + 0x200, 0];
        assert!(!span.unfinished(0..4, &done));
    }
    // Two loads of one file: each address belongs to its own.
    let second = LOADED + 0x100_0000;
    let mappings = [loaded(LOADED), loaded(second)].concat();
    for load in [LOADED, second] {
        let mut memory = image.words.clone();
        let at = (load + (DATA - LINKED), 32);
        spans(&image, &mappings, at).complete(&mut memory);
        assert_eq!(memory[1], load + 0x100);
    }
}

#[test]
fn repeated_relocations_of_one_word_take_no_more_room_and_end() {
    // Eight bytes that name 63 words, all over again from the same address.
    let repeated = |times| Image {
        width: 8,
        machine: elf::EM_X86_64,
        words: vec![0x10100; 64],
        table: Some((36, 35, [DATA, u64::MAX].repeat(times))),
        weak: false,
    };
    let image = repeated(400);
    let span = image.span(LOADED);
    assert_eq!(span.filled.len(), 64);
    assert!(span.filled.capacity() < 128);
    assert!(span.filled.capacity() <= 256, "{}", span.filled.capacity());
    let mut memory = image.words.clone();
    assert_eq!(span.complete(&mut memory), 64);
    assert_eq!(memory, [LOADED + 0x100; 64]);
    // Every span costs its share of the work, so this many are too much.
    let at = (LOADED + (DATA - LINKED), 512);
    let read = |spans: usize| {
        let spans = vec![at; spans];
        read_loader_filled(&image.file(), &loaded(LOADED), &spans, &mut |_| Ok(()))
    };
    assert!(read(8).is_ok());
    assert_eq!(read(2000), Err(LoaderFilledError::TooMuchWork));
    // The last relocation of a word decides, also when the list was cut down.
    let mut table = [DATA + 8, 8, 0x10100].repeat(300);
    table.extend([DATA + 8, 8, 0x10200]);
    let last = Image {
        table: Some((7, 8, table)),
        ..repeated(0)
    };
    let mut memory = last.words.clone();
    assert_eq!(last.span(LOADED).complete(&mut memory), 1);
    assert_eq!(memory[1], LOADED + 0x200);
}

/// A file that nobody has loaded may make less work, and all of it counts
/// together.
#[test]
fn a_file_that_nobody_loaded_makes_bounded_work() {
    let image = |times| Image {
        width: 8,
        machine: elf::EM_X86_64,
        words: vec![0x10100; 64],
        table: Some((36, 35, [DATA, u64::MAX].repeat(times))),
        weak: false,
    };
    let at = (LOADED + (DATA - LINKED), 512);
    let read =
        |spans: usize| read_file_filled(&image(400).file(), &loaded(LOADED), &vec![at; spans]);
    assert!(read(8).is_ok());
    assert_eq!(read(200), Err(LoaderFilledError::TooMuchWork));
}

/// The symbols of the file itself have addresses, for a file that nobody has
/// loaded. In a process another library may have the same symbol.
#[test]
fn a_symbol_of_the_file_itself_is_an_address() {
    for (machine, width, kind, tags, loaded_at) in [
        (elf::EM_X86_64, 8, elf::R_X86_64_64, (7, 8), LOADED),
        (elf::EM_AARCH64, 8, elf::R_AARCH64_ABS64, (7, 8), LOADED),
        (elf::EM_386, 4, elf::R_386_32, (17, 18), LOADED32),
    ] {
        for (section, value) in [(0u16, 0x10100u64), (5, 0x10100)] {
            let with_addend = width == 8;
            let info = if with_addend {
                1 << 32 | u64::from(kind)
            } else {
                1 << 8 | u64::from(kind)
            };
            let mut table = vec![DATA, info];
            table.extend(with_addend.then_some(0x20));
            let image = Image {
                width,
                machine,
                words: vec![if with_addend { 0 } else { 0x20 }; 2],
                table: Some((tags.0, tags.1, table)),
                weak: false,
            };
            let file = image.file_with_symbol(section, value);
            let at = (loaded_at + (DATA - LINKED), 2 * width as u64);
            let told = read_file_filled(&file, &loaded(loaded_at), &[at]).unwrap();
            // With an addend it is a place inside something: no answer.
            let by = if section == 0 {
                FilledBy::TheLoaderAlone
            } else {
                FilledBy::TheFile
            };
            assert_eq!(told[0].filled_by(0), Some(by));
            assert_eq!(told[0].filled_by(1), None);
            let mut memory = image.words.clone();
            let changed = told[0].complete(&mut memory);
            let expected = loaded_at + 0x100 + 0x20;
            assert_eq!(
                (changed, memory[0] == expected),
                match section {
                    0 => (0, false),
                    _ => (1, true),
                },
                "{machine} {section}"
            );
            assert!(told[0].unfinished(0..1, &image.words));
            let mut memory = image.words.clone();
            let spans = read_loader_filled(&file, &loaded(loaded_at), &[at], &mut |_| Ok(()));
            assert_eq!(spans.unwrap()[0].complete(&mut memory), 0, "{machine}");
        }
    }
}

/// The file names a function of another library. A weak one may be nowhere, and
/// in a process only the loader knows any of them.
#[test]
fn a_symbol_of_another_file_is_told_as_such() {
    let info = 1 << 32 | u64::from(elf::R_X86_64_64);
    for (weak, expected) in [(false, Some(FilledBy::AnotherFile)), (true, None)] {
        let image = Image {
            width: 8,
            machine: elf::EM_X86_64,
            words: vec![0; 4],
            table: Some((7, 8, vec![DATA + 16, info, 0])),
            weak,
        };
        let file = image.file();
        let at = (LOADED + (DATA - LINKED), 32);
        let told = read_file_filled(&file, &loaded(LOADED), &[at]).unwrap();
        assert_eq!(told[0].filled_by(2), expected);
        assert_eq!(told[0].part(1..4).filled_by(1), expected);
        assert_eq!(told[0].unfinished(2..3, &image.words), !weak);
        let spans = read_loader_filled(&file, &loaded(LOADED), &[at], &mut |_| Ok(()));
        let in_a_process = expected.map(|_| FilledBy::TheLoaderAlone);
        assert_eq!(spans.unwrap()[0].filled_by(2), in_a_process);
    }
}

/// Only what can be a function is told as one. A pointer into the data of
/// another library can also lead behind its start.
#[test]
fn data_of_another_file_is_no_function() {
    let info = 1 << 32 | u64::from(elf::R_X86_64_64);
    let (function, data) = (FilledBy::AnotherFile, FilledBy::DataOfAnotherFile);
    for (kind, start, behind) in [
        (elf::STT_FUNC, function, FilledBy::TheLoaderAlone),
        (elf::STT_GNU_IFUNC, function, FilledBy::TheLoaderAlone),
        (elf::STT_NOTYPE, function, FilledBy::TheLoaderAlone),
        (elf::STT_OBJECT, data, data),
        (elf::STT_COMMON, data, data),
        (elf::STT_TLS, data, data),
    ] {
        let image = Image {
            width: 8,
            machine: elf::EM_X86_64,
            words: vec![0; 4],
            table: Some((7, 8, vec![DATA + 8, info, 0, DATA + 16, info, 2])),
            weak: false,
        };
        let file = image.file_with_symbol_of(kind, 0, 0);
        let at = (LOADED + (DATA - LINKED), 32);
        let told = read_file_filled(&file, &loaded(LOADED), &[at]).unwrap();
        assert_eq!(told[0].filled_by(1), Some(start), "type {kind}");
        assert_eq!(told[0].filled_by(2), Some(behind), "type {kind}");
        assert!(told[0].unfinished(1..2, &image.words));
        let mut memory = image.words.clone();
        assert_eq!(told[0].complete(&mut memory), 0);
    }
}

/// A part of a span tells the same words as the whole of it.
#[test]
fn a_part_of_a_span_is_completed_alike() {
    let table = (0..8).flat_map(|word| [DATA + 8 * word, 8, 0x10100 + word]);
    let image = Image {
        width: 8,
        machine: elf::EM_X86_64,
        words: vec![7; 8],
        table: Some((7, 8, table.collect())),
        weak: false,
    };
    let span = image.span(LOADED);
    let mut whole = image.words.clone();
    span.complete(&mut whole);
    let mut parts = image.words.clone();
    for words in [0..3, 3..4, 4..8] {
        span.part(words.clone()).complete(&mut parts[words]);
    }
    assert_eq!(whole, parts);
}

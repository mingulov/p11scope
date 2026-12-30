//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The rule for tables over made-up words. A value says what it leads to.

use crate::*;
use pkcs11_module::LinuxLayout;

const BASE: u64 = 0x7000_0000;
const FUNCTION: u64 = 0x1000;
const ELSEWHERE: u64 = 0x2000;
const DATA: u64 = 0x3000;
const UNKNOWN: u64 = 0x4000;
/// Exported by the library as `C_Sign`, the field 42 of every table.
const SIGN: u64 = FUNCTION + 0xf00;
const SIGN_FIELD: usize = 42;

struct Words {
    left: u64,
    /// Addresses at which no table can be.
    headers: Vec<u64>,
    /// Words that are addresses, whatever they look like.
    addresses: Vec<u64>,
    /// Whether tables are kept.
    keeps: bool,
}

impl Words {
    fn new() -> Self {
        Self {
            left: u64::MAX,
            headers: Vec::new(),
            addresses: Vec::new(),
            keeps: true,
        }
    }
}

impl Work for Words {
    fn spend(&mut self, words: u64) -> bool {
        let left = self.left.checked_sub(words);
        self.left = left.unwrap_or(self.left);
        left.is_some()
    }

    fn go_on(&mut self) -> bool {
        self.left > 0
    }
}

impl TableSource for Words {
    type Place = u64;
    type Kept = (u64, Table<u64>);

    fn field(&mut self, _: u64, _: usize, value: u64) -> Field<u64> {
        match value & 0xf000 {
            _ if value == 0 => Field::Empty,
            FUNCTION => Field::Here(value),
            ELSEWHERE => Field::InAnotherLibrary(Vec::new()),
            UNKNOWN => Field::NotKnown,
            _ => Field::NotCode,
        }
    }

    fn own_names(&self, _: u64, value: u64) -> Vec<usize> {
        if value == SIGN {
            vec![SIGN_FIELD]
        } else {
            vec![]
        }
    }

    fn can_be_table(&self, at: u64) -> bool {
        !self.headers.contains(&at)
    }

    fn is_address(&self, at: u64) -> bool {
        self.addresses.contains(&at)
    }

    fn keep(&mut self, at: u64, table: Table<u64>) -> Result<Self::Kept, Stopped> {
        if self.keeps {
            Ok((at, table))
        } else {
            Err(Stopped::InTable)
        }
    }
}

const LAYOUTS: [LinuxLayout; 2] = [LinuxLayout::Lp64, LinuxLayout::Ilp32];

fn bytes(layout: LinuxLayout, words: &[u64]) -> Vec<u8> {
    let width = layout.word_bytes();
    let words = words.iter().map(|word| word.to_le_bytes());
    words.flat_map(|word| word[..width].to_vec()).collect()
}

/// A version and `count` fields that are all functions.
fn table(version: (u8, u8), count: usize) -> Vec<u64> {
    let mut words = vec![u64::from(u16::from_le_bytes([version.0, version.1]))];
    words.extend((0..count as u64).map(|number| FUNCTION + number));
    words
}

fn read(words: &[u64], found_by: FoundBy) -> Option<Table<u64>> {
    let read = |layout| {
        table_at(
            layout,
            &bytes(layout, words),
            BASE,
            found_by,
            &mut Words::new(),
        )
        .unwrap()
    };
    let told = read(LAYOUTS[0]);
    assert_eq!(told, read(LAYOUTS[1]));
    told
}

fn swept(words: &[u64], from: usize) -> (Vec<(u64, Table<u64>)>, Swept) {
    let layout = LinuxLayout::Lp64;
    let words = bytes(layout, words);
    sweep_tables(layout, &words, BASE, from * 8, &mut Words::new())
}

/// The words end before the list that the version stands for. What is there can
/// still rule it out; what is not there proves nothing.
#[test]
fn a_list_that_is_cut_off_is_ruled_out_only_by_a_word_that_is_there() {
    for (behind, ruled_out) in [(&[][..], false), (&[0, 0], false), (&[0, 7], true)] {
        let mut words = table((3, 2), 68);
        words.extend(behind);
        let told = read(&words, FoundBy::Search).unwrap();
        assert_eq!(told.fields.len(), 68, "{behind:?}");
        assert_eq!((told.complete, told.longer_ruled_out), (false, ruled_out));
    }
}

#[test]
fn every_version_has_its_number_of_fields() {
    for (version, fields, complete) in [
        ((2, 0), 67, true),
        ((2, 20), 68, true),
        ((2, 40), 68, true),
        ((2, 41), 68, false),
        ((3, 0), 92, true),
        ((3, 1), 92, true),
        ((3, 2), 104, true),
        ((3, 3), 104, false),
    ] {
        let told = read(&table(version, fields), FoundBy::Search).unwrap();
        assert_eq!((told.version, told.fields.len()), (version, fields));
        assert_eq!(told.complete, complete, "{version:?}");
        assert!(!told.longer_ruled_out && !told.by_names_only);
        // One field short is no table, except for the old part of a 3.x one.
        let short = read(&table(version, fields - 1), FoundBy::Search);
        let old_part = short.map(|short| (short.fields.len(), short.complete));
        assert_eq!(old_part, (version.0 == 3).then_some((68, false)));
    }
    for word in [0, 1, 4, 0x0204, 0x1_2802, u64::MAX] {
        assert_eq!(table_shape(word), None, "{word:#x}");
    }
}

/// The table keeps all its other functions, and says which one is elsewhere.
#[test]
fn a_function_of_another_library_spoils_no_table() {
    for field in [0, 3, 67] {
        let mut words = table((2, 40), 68);
        words[field + 1] = ELSEWHERE;
        let told = read(&words, FoundBy::Search).unwrap();
        assert!(told.complete);
        for (number, it) in told.fields.iter().enumerate() {
            let here = Field::Here(FUNCTION + number as u64);
            let expected = if number == field {
                Field::InAnotherLibrary(Vec::new())
            } else {
                here
            };
            assert_eq!(*it, expected);
        }
    }
    // A table that leads wholly into another library is still a table:
    // every field is told, but nothing of it can be hooked here.
    let mut words = vec![ELSEWHERE; 69];
    words[0] = 0x2802;
    let told = read(&words, FoundBy::Search).unwrap();
    assert!(told.complete);
    assert_eq!(told.fields.len(), 68);
    assert!(
        told.fields
            .iter()
            .all(|field| matches!(field, Field::InAnotherLibrary(_))),
        "{:?}",
        told.fields
    );
}

#[test]
fn a_field_that_is_no_function_refuses_a_table() {
    for wrong in [DATA, UNKNOWN] {
        for field in [0, 67] {
            for version in [(2, 40), (3, 0)] {
                let mut words = table(version, 92);
                words[field + 1] = wrong;
                assert_eq!(read(&words, FoundBy::Address), None, "{version:?} {field}");
            }
        }
    }
    let mut empty = vec![0; 69];
    empty[0] = 0x2802;
    assert_eq!(read(&empty, FoundBy::Address), None);
}

/// Some providers put a 3.x version over their old table. What follows it is
/// no field then.
#[test]
fn a_new_version_over_an_old_table_gives_the_old_table() {
    for (wrong, field, ruled_out) in [
        (DATA, 68, true),
        (DATA, 91, true),
        // The 92 fields of 3.0 are still possible.
        (DATA, 92, false),
        (UNKNOWN, 70, false),
    ] {
        let mut words = table((3, 2), 104);
        words[field + 1] = wrong;
        let told = read(&words, FoundBy::Search).unwrap();
        assert_eq!((told.version, told.fields.len()), ((3, 2), 68));
        assert_eq!((told.complete, told.longer_ruled_out), (false, ruled_out));
    }
    // One function is no table, unless the library gave out the address.
    let mut words = vec![0; 105];
    (words[0], words[1], words[80]) = (0x0203, FUNCTION, DATA);
    assert_eq!(read(&words, FoundBy::Search), None);
    assert_eq!(read(&words, FoundBy::Address).unwrap().fields.len(), 68);
}

#[test]
fn a_search_finds_every_table_and_goes_over_empty_words() {
    let mut words = vec![0; 5000];
    words.extend(table((2, 40), 68));
    words.extend([DATA, 0, 0]);
    words.extend(table((3, 2), 104));
    let (tables, told) = swept(&words, 0);
    let places: Vec<_> = tables
        .iter()
        .map(|(at, table)| (*at, table.version))
        .collect();
    let second = 5000 + 69 + 3;
    assert_eq!(
        places,
        [(BASE + 5000 * 8, (2, 40)), (BASE + second * 8, (3, 2))]
    );
    let all = words.len() as u64;
    assert_eq!((told.words, told.finished, told.stopped), (all, true, None));
    // The empty words are paid for like the others.
    let layout = LinuxLayout::Lp64;
    let mut source = Words::new();
    source.left = 4999;
    let (tables, told) = sweep_tables(layout, &bytes(layout, &words), BASE, 0, &mut source);
    assert!(tables.is_empty());
    assert_eq!((told.words, told.stopped), (4096, Some(Stopped::Walking)));
}

/// The version of such a table can be wrong, and other fields too.
#[test]
fn a_function_at_the_place_of_its_name_shows_a_table() {
    let mut words = vec![0x99; 1];
    words.extend(vec![DATA; 68]);
    words[SIGN_FIELD + 1] = SIGN;
    words[5] = FUNCTION;
    let (tables, _) = swept(&words, 0);
    let [(at, told)] = &tables[..] else {
        panic!("{tables:?}");
    };
    assert_eq!((*at, told.fields.len()), (BASE, 68));
    assert!(told.by_names_only && !told.complete);
    assert_eq!(told.fields[SIGN_FIELD], Field::Here(SIGN));
    assert_eq!(
        (&told.fields[4], &told.fields[5]),
        (&Field::Here(FUNCTION), &Field::NotCode)
    );
    // The words before were searched already: the table is found all the same,
    // but not where an earlier search has seen the name.
    assert_eq!(swept(&words, SIGN_FIELD).0.len(), 1);
    assert_eq!(swept(&words, SIGN_FIELD + 2).0.len(), 0);
    // The file's own headers are no table.
    let layout = LinuxLayout::Lp64;
    let mut source = Words::new();
    source.headers = vec![BASE + 8 * (SIGN_FIELD as u64 + 1)];
    let (tables, _) = sweep_tables(layout, &bytes(layout, &words), BASE, 0, &mut source);
    assert!(tables.is_empty());
}

/// In a file an address can be as small as a version.
#[test]
fn an_address_is_no_version() {
    let layout = LinuxLayout::Lp64;
    let bytes = bytes(layout, &table((2, 40), 68));
    let mut source = Words::new();
    source.addresses = vec![BASE];
    let (tables, told) = sweep_tables(layout, &bytes, BASE, 0, &mut source);
    assert!(tables.is_empty() && told.finished);
}

/// A proven table that has the name at another field is the better answer.
#[test]
fn a_table_known_by_a_name_gives_way_to_a_proven_one() {
    let mut words = vec![0; 60];
    words.extend(table((2, 40), 68));
    words[60 + 11] = SIGN;
    let (tables, _) = swept(&words, 0);
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].0, BASE + 60 * 8);
    assert!(!tables[0].1.by_names_only);
}

#[test]
fn a_table_that_cannot_be_kept_ends_the_search_there() {
    let mut words = vec![DATA; 7];
    words.extend(table((2, 40), 68));
    let layout = LinuxLayout::Lp64;
    let mut source = Words::new();
    source.keeps = false;
    let (tables, told) = sweep_tables(layout, &bytes(layout, &words), BASE, 0, &mut source);
    assert!(tables.is_empty());
    let expected = Swept {
        words: 7,
        finished: false,
        stopped: Some(Stopped::InTable),
    };
    assert_eq!(told, expected);
}

#[test]
fn interfaces_are_read_in_order_and_a_stop_is_no_end() {
    for layout in LAYOUTS {
        let words = [0, 0, 11, BASE, 1, 12, BASE + 8, 2];
        let bytes = bytes(layout, &words);
        let width = layout.word_bytes() as u64;
        let sweep = |answer| {
            let mut told = Vec::new();
            let swept = sweep_interfaces(layout, &bytes, BASE, 0, &mut Words::new(), |_, it| {
                if ![BASE, BASE + 8].contains(&it.table) {
                    return Looked::Done;
                }
                told.push(it);
                answer
            });
            (told, swept)
        };
        let expected = |word: u64, name, table, flags| Interface {
            at: BASE + word * width,
            name,
            table,
            flags,
        };
        let both = vec![expected(2, 11, BASE, 1), expected(5, 12, BASE + 8, 2)];
        let (told, swept) = sweep(Looked::Done);
        assert_eq!((told, swept.finished), (both.clone(), true));
        let (told, swept) = sweep(Looked::Refused);
        assert_eq!(
            (told, swept.finished, swept.stopped),
            (both.clone(), false, None)
        );
        let (told, swept) = sweep(Looked::Stop);
        assert_eq!(
            (told, swept.finished, swept.words),
            (both[..1].to_vec(), false, 2)
        );
    }
}

#[test]
fn an_export_lookup_asks_every_spelling_of_every_function() {
    let wanted = export_spellings();
    assert_eq!(wanted.len(), function_names().len() * 6);
    for name in function_names() {
        let rest = &name[2..];
        for prefix in PREFIXES {
            for form in FORMS {
                let spelling = format!("{prefix}{rest}{form}");
                assert!(wanted.contains(&spelling.as_str()), "missing {spelling}");
                assert_eq!(standard_name_of(&spelling), Some(*name), "{spelling}");
            }
        }
    }
    assert_eq!(
        standard_name_of("C_Initialize@@NSS_3.4"),
        Some("C_Initialize")
    );
    assert_eq!(standard_name_of("not_a_function"), None);
}

#[test]
fn addresses_are_read_only_as_far_as_the_version_goes() {
    for layout in LAYOUTS {
        let mut words = table((2, 40), 80);
        words[2] = 0;
        let bytes = bytes(layout, &words);
        assert_eq!(table_addresses(&bytes, layout, 68).unwrap().len(), 67);
        assert_eq!(table_addresses(&bytes, layout, 69), None);
        assert_eq!(table_addresses(&bytes[..40], layout, 68), None);
        let width = layout.word_bytes();
        assert_eq!(whole_table_bytes(&bytes, layout), Some(69 * width));
        assert_eq!(old_part_bytes(&bytes, layout), None);
        let new = self::bytes(layout, &table((3, 2), 0));
        assert_eq!(whole_table_bytes(&new, layout), Some(105 * width));
        assert_eq!(old_part_bytes(&new, layout), Some(69 * width));
    }
}

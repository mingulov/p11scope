//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Function tables and interfaces belong to a provider instance. A change
//! of permissions between two readable words must not lose either row.

use super::{BracketFixture, CaptureWorkBudget, ElfAbi, FileIdentity, ScannedInterface};
use std::os::unix::fs::FileExt as _;

// BracketFixture's scripted maps and byte file only. The first page holds
// the ELF headers and code; four more hold non-instruction data. The file
// and any second view lack the original view's relocated pointers.
pub(super) const BASE: u64 = 0x3000;
pub(super) const DATA: u64 = BASE + 0x1000;
pub(super) const NAME: u64 = DATA + 0x2000 - 4;
const COPY: u64 = 0x9000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Load {
    Ordinary,
    Packed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Normal,
    Read,
    Table,
    Interface,
    Name,
    Rx,
    Mixed,
    ReverseMixed,
    MixedCopy,
    InterfaceCopy,
    UnreadableCopy,
    ReadWithUnreadableCopy,
}

use Load::{Ordinary, Packed};
use Mode::{
    Interface, InterfaceCopy, Mixed, MixedCopy, Name, Normal, Read, ReadWithUnreadableCopy,
    ReverseMixed, Rx, Table, UnreadableCopy,
};

// A PT_LOAD for code and one for data, or one executable PT_LOAD for
// both. In either file the data section is allocated and non-executable.
fn provider(width: usize, load: Load) -> Vec<u8> {
    let mut elf = BracketFixture::minimal_provider_elf(width);
    elf.resize(0x5000, 0);
    let mut put = |at: usize, n: usize, word: u64| {
        elf[at..at + n].copy_from_slice(&word.to_le_bytes()[..n]);
    };
    let (ph, ph_size, sh_size, counts) = match width {
        8 => (64, 56, 64, 56),
        4 => (52, 32, 40, 44),
        _ => unreachable!(),
    };
    put(24 + width, width, ph as u64);
    put(24 + 2 * width, width, 0x200);
    put(counts, 2, if load == Packed { 1 } else { 2 });
    put(counts + 4, 2, 4);
    put(counts + 6, 2, 3);
    let mut segment = |at, offset, size, flags| {
        put(at, 4, 1); // PT_LOAD
        put(at + if width == 8 { 4 } else { 24 }, 4, flags);
        for (i, value) in [offset, offset, offset, size, size].into_iter().enumerate() {
            put(at + (i + 1) * width, width, value);
        }
        put(at + ph_size - width, width, 0x1000);
    };
    match load {
        Ordinary => {
            segment(ph, 0, 0x1000, 5);
            segment(ph + ph_size, 0x1000, 0x4000, 6);
        }
        Packed => segment(ph, 0, 0x5000, 5),
    }
    let names = b"\0.text\0.data\0.shstrtab\0";
    for (i, (name, kind, flags, offset, size)) in [
        (1, 1, 6, 0x800, 0x800),
        (7, 1, 2, 0x1000, 0x4000),
        // Keep the string table outside both LOADs. Otherwise the
        // ordinary code segment also contains described data.
        (13, 3, 0, 0x5000, names.len() as u64),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x200 + (i + 1) * sh_size;
        put(at, 4, name);
        put(at + 4, 4, kind);
        put(at + 8, width, flags);
        put(at + 8 + width, width, if flags == 0 { 0 } else { offset });
        put(at + 8 + 2 * width, width, offset);
        put(at + 8 + 3 * width, width, size);
    }
    elf.extend_from_slice(names);
    elf
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Case {
    pub(super) width: usize,
    load: Load,
    pub(super) mode: Mode,
    version: (u8, u8),
    slots: usize,
    pub(super) table: u64,
    interface: u64,
    flags: u64,
}

impl Case {
    pub(super) fn new(width: usize, load: Load, mode: Mode) -> Self {
        Self {
            width,
            load,
            mode,
            version: (2, 40),
            slots: 68,
            table: DATA + 0x1000 - width as u64,
            interface: DATA + 0x3000 - width as u64,
            flags: 0,
        }
    }

    pub(super) fn fixture(self) -> BracketFixture {
        let mut f = BracketFixture::new(self.width, false);
        let id = FileIdentity { dev: 37, ino: 9 };
        f.mapped = Some((id, id));
        let mut elf = provider(self.width, self.load);
        let version = (self.table - BASE) as usize;
        elf[version..version + 2].copy_from_slice(&[self.version.0, self.version.1]);
        let name = (NAME - BASE) as usize;
        elf[name..name + 8].copy_from_slice(b"PKCS 11\0");
        std::fs::write(&f.path, &elf).unwrap();
        f.mem.write_all_at(&elf[..0x5000], BASE).unwrap();
        let word = |address, value: u64| {
            f.mem
                .write_all_at(&value.to_le_bytes()[..self.width], address)
                .unwrap();
        };
        for i in 0..self.slots {
            word(
                self.table + ((i + 1) * self.width) as u64,
                BASE + 0x800 + i as u64 * 4,
            );
        }
        for (i, value) in [NAME, self.table, self.flags].into_iter().enumerate() {
            word(self.interface + (i * self.width) as u64, value);
        }

        let identity = f
            .maps_a
            .lines()
            .next()
            .unwrap()
            .split_once("00000000 ")
            .unwrap()
            .1;
        let mut maps = format!("3000-4000 r-xp 00000000 {identity}\n");
        let ranges: &[(u64, &str)] = match self.mode {
            Normal if self.load == Ordinary => &[(0x8000, "rw-p")],
            Normal | Rx | UnreadableCopy => &[(0x8000, "r-xp")],
            Read | ReadWithUnreadableCopy => &[(0x8000, "r--p")],
            Table => &[(0x5000, "r--p"), (0x6000, "rw-p"), (0x8000, "r--p")],
            Interface => &[(0x7000, "r--p"), (0x8000, "rw-p")],
            Name => &[(0x6000, "r--p"), (0x8000, "rw-p")],
            Mixed | MixedCopy => &[(0x5000, "r-xp"), (0x8000, "r--p")],
            ReverseMixed => &[(0x5000, "r--p"), (0x8000, "r-xp")],
            InterfaceCopy => &[(0x6000, "r--p"), (0x7000, "r-xp"), (0x8000, "r--p")],
        };
        let mut start = DATA;
        for &(end, perm) in ranges {
            maps.push_str(&format!(
                "{start:x}-{end:x} {perm} {:08x} {identity}\n",
                start - BASE
            ));
            start = end;
        }
        if matches!(
            self.mode,
            MixedCopy | InterfaceCopy | UnreadableCopy | ReadWithUnreadableCopy
        ) {
            let perm = if matches!(self.mode, UnreadableCopy | ReadWithUnreadableCopy) {
                "--xp"
            } else {
                "r-xp"
            };
            maps.push_str(&format!("9000-d000 {perm} 00001000 {identity}\n"));
            f.mem.write_all_at(&elf[0x1000..0x5000], COPY).unwrap();
        }
        f.maps_a = maps;
        f.maps_b.clone_from(&f.maps_a);
        f
    }

    fn check(self) -> Result<(), String> {
        self.check_fixture(&mut self.fixture())
    }

    pub(super) fn check_fixture(self, f: &mut BracketFixture) -> Result<(), String> {
        let outcome = f.run(&mut CaptureWorkBudget::default())?;
        let [m] = outcome.modules() else {
            return Err(format!(
                "{} modules, skips {:?}",
                outcome.modules().len(),
                outcome.skipped()
            ));
        };
        let abi = if self.width == 8 {
            ElfAbi::Lp64
        } else {
            ElfAbi::Ilp32
        };
        assert_eq!(m.decoder_abi, Some(abi));
        assert_eq!(m.path, f.path.display().to_string());
        assert!(m.table_decode_attempted);
        let [t] = m.tables.as_slice() else {
            return Err(format!(
                "{} tables, {} interfaces, {} skips",
                m.tables.len(),
                m.interfaces.len(),
                outcome.skipped().len()
            ));
        };
        if (t.walk, t.entries.len()) != ("full", self.slots) {
            return Err(format!("{} with {} entries", t.walk, t.entries.len()));
        }
        assert_eq!(t.version, self.version);
        assert_eq!(t.address, self.table);
        assert_eq!(t.file_offset, Some(self.table - BASE));
        assert!(t.null_entries.is_empty() && t.unpinned.is_empty());
        assert!(!t.live_return && !t.manifest_supported);
        for (i, entry) in t.entries.iter().enumerate() {
            assert_eq!(crate::kinds::function_id(entry.name), Some(i as u32));
            assert_eq!(entry.object, m.key);
            assert_eq!(entry.object_path, m.path);
            assert_eq!(entry.file_offset, 0x800 + i as u64 * 4);
        }
        // The name reader is deliberately bounded by its first mapping.
        // A split name is independent of the triple's presence and link.
        let split_name = matches!(self.mode, Table | Name | InterfaceCopy);
        let expected = ScannedInterface {
            index: 0,
            name_class: if split_name {
                "unreadable"
            } else {
                "exact_standard"
            },
            name_lossy: (!split_name).then(|| "PKCS 11".to_owned()),
            name_private: (!split_name).then(|| b"PKCS 11".to_vec()),
            flags: self.flags,
            table: Some(0),
        };
        if m.interfaces != [expected] {
            return Err(format!(
                "interfaces {:?}, {} skips",
                m.interfaces,
                outcome.skipped().len()
            ));
        }
        let gap = matches!(self.mode, UnreadableCopy | ReadWithUnreadableCopy);
        let completion = (
            m.tables_scan_finished,
            m.tables_decode_stopped,
            outcome.skipped().len(),
        );
        if completion != (!gap, gap, usize::from(gap)) {
            return Err(format!("(finished, stopped, skips) = {completion:?}"));
        }
        if gap {
            assert_eq!(outcome.skipped()[0].subject, m.path);
            assert!(super::scan_skip_truncates(&outcome.skipped()[0].reason));
        }
        Ok(())
    }
}

// Exercise all boundaries even when earlier ones fail. Report one example
// per distinct wrong result so a missing suffix is distinguishable from a
// lost table and from a silently dropped interface.
fn check_cases(expected: usize, cases: impl IntoIterator<Item = Case>) {
    let mut failures = std::collections::BTreeMap::new();
    let mut total = 0;
    for case in cases {
        total += 1;
        if let Err(reason) = case.check() {
            failures.entry(reason).or_insert((0, case)).0 += 1;
        }
    }
    assert_eq!(total, expected);
    assert!(
        failures.is_empty(),
        "out of {total} cases (count, first case): {failures:#?}"
    );
}

#[test]
fn readable_controls_and_bounded_names() {
    for width in [8, 4] {
        check_cases(
            5,
            [
                Case::new(width, Ordinary, Normal),
                Case::new(width, Ordinary, Read),
                Case::new(width, Packed, Read),
                Case::new(width, Ordinary, Name),
                Case::new(width, Packed, Name),
            ],
        );
    }
}

// All four table sizes must also succeed when either endpoint touches
// the boundary. In particular a 68-slot prefix is not a full 3.x walk.
const VERSIONS: [((u8, u8), usize); 4] = [((2, 0), 67), ((2, 40), 68), ((3, 0), 92), ((3, 2), 104)];

fn table_boundaries(expected: usize, boundaries: impl Fn(usize) -> Vec<usize>) {
    let mut cases = Vec::new();
    for width in [8, 4] {
        for (version, slots) in VERSIONS {
            for before in boundaries(slots) {
                for load in [Ordinary, Packed] {
                    cases.push(Case {
                        version,
                        slots,
                        table: DATA + 0x1000 - (before * width) as u64,
                        ..Case::new(width, load, Table)
                    });
                }
            }
        }
    }
    check_cases(expected, cases);
}

#[test]
fn complete_tables_at_either_edge() {
    table_boundaries(32, |slots| vec![0, slots + 1]);
}

#[test]
fn table_at_every_readable_word_boundary() {
    table_boundaries(1324, |slots| (1..=slots).collect());
}

#[derive(Debug)]
pub(super) enum Barrier {
    Hole,
    Unreadable,
    OtherProvider,
    Disjoint,
}

pub(super) fn each_break(mut visit: impl FnMut(Case, Barrier, &mut BracketFixture, String)) {
    use Barrier::{Disjoint, Hole, OtherProvider, Unreadable};

    for width in [8, 4] {
        for load in [Ordinary, Packed] {
            for (mode, start, end, offset) in [
                (Table, "5000", "6000", "00002000"),
                (Interface, "7000", "8000", "00004000"),
            ] {
                let case = Case::new(width, load, mode);
                for replacement in [Hole, Unreadable, OtherProvider, Disjoint] {
                    let mut f = case.fixture();
                    let line = f
                        .maps_a
                        .lines()
                        .find(|line| line.starts_with(start))
                        .unwrap();
                    let (_, identity) = line.split_once(&format!("{offset} ")).unwrap();
                    let range = match replacement {
                        Hole => String::new(),
                        Unreadable => format!("{start}-{end} ---p {offset} {identity}\n"),
                        OtherProvider => {
                            format!("{start}-{end} r--p {offset} 08:02 999 /other.so\n")
                        }
                        Disjoint => {
                            // The same file offsets are still covered, but
                            // only at a different address in this view.
                            let mut bytes = [0; 4096];
                            f.mem
                                .read_exact_at(&mut bytes, u64::from_str_radix(start, 16).unwrap())
                                .unwrap();
                            f.mem.write_all_at(&bytes, COPY).unwrap();
                            format!("9000-a000 r--p {offset} {identity}\n")
                        }
                    };
                    let mut maps = f.maps_a.replace(&format!("{line}\n"), "");
                    maps.push_str(&range);
                    let mut lines: Vec<_> = maps.lines().collect();
                    lines.sort_unstable();
                    let readable = f.maps_a.clone();
                    f.maps_a = lines.join("\n") + "\n";
                    f.maps_b.clone_from(&f.maps_a);
                    visit(case, replacement, &mut f, readable);
                }
            }
        }
    }
}

#[test]
fn no_join_across_a_hole_nonreadable_page_or_another_provider() {
    each_break(|case, replacement, f, _| {
        let mode = case.mode;
        let outcome = f.run(&mut CaptureWorkBudget::default()).unwrap();
        let [m] = outcome.modules() else {
            panic!("{case:?}: {:?}", outcome.skipped())
        };
        assert!(m.table_decode_attempted);
        assert_eq!(
            m.tables.len(),
            usize::from(mode == Interface),
            "{case:?} {replacement:?}"
        );
        assert!(m.interfaces.is_empty(), "{case:?} {replacement:?}");
    });
}

#[test]
fn interface_at_every_readable_word_boundary() {
    let mut cases = Vec::new();
    for width in [8, 4] {
        for before in [1, 2] {
            for load in [Ordinary, Packed] {
                // A zero-initialized missing final word must not pass.
                for flags in [0, 1] {
                    cases.push(Case {
                        interface: DATA + 0x3000 - (before * width) as u64,
                        flags,
                        ..Case::new(width, load, Interface)
                    });
                }
            }
        }
    }
    check_cases(16, cases);
}

#[test]
fn described_data_in_executable_views() {
    check_cases(
        6,
        [8, 4].into_iter().flat_map(|width| {
            [
                Case::new(width, Ordinary, Rx),
                Case::new(width, Packed, Normal),
                Case::new(width, Packed, Rx),
            ]
        }),
    );
}

#[test]
fn mixed_permissions_and_distinct_copies() {
    check_cases(
        20,
        [8, 4].into_iter().flat_map(|width| {
            [Ordinary, Packed].into_iter().flat_map(move |load| {
                [
                    Mixed,
                    ReverseMixed,
                    MixedCopy,
                    InterfaceCopy,
                    UnreadableCopy,
                ]
                .map(|mode| Case::new(width, load, mode))
            })
        }),
    );
}

// Keep the relocated view entirely readable so a missing table can't
// mask the independent requirement to report an unexamined second copy.
#[test]
fn unreadable_copy_keeps_the_good_view_and_marks_the_scan_incomplete() {
    check_cases(
        4,
        [8, 4].into_iter().flat_map(|width| {
            [Ordinary, Packed].map(move |load| Case::new(width, load, ReadWithUnreadableCopy))
        }),
    );
}

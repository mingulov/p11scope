//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Compare the complete typed trace at each cut with the same open
//! uninterrupted. The fixture reader serves only the declared ranges.
use super::fixture::{Grant, Ledger, Reader, open};
use super::{
    Attempt, Complete, Debit, Fault, FileBuild, Goal, InspectedObject, MAX_RETAINED_OBJECT_BYTES,
    Names, Part, Phase, Positioned, ProofMeter, ProofSpend, RangedElf, RangedSection,
    RawScanElfFacts, Sha256, Site, Stop, Tables, Work,
};
use crate::elf::ElfAbi;
use crate::ranged::request_fixture::{Model, NAMES, SECTIONS, WANTED};
use sha2::Digest as _;

fn check_screen(out: Complete, wide: bool, snapshot: bool) -> RawScanElfFacts {
    let Complete::Screen(screen) = out else {
        panic!("missing facts")
    };
    assert_eq!(screen.headers.sections.len(), 11);
    assert_eq!(screen.headers.programs.len(), if wide { 168 } else { 96 });
    assert_eq!(&screen.headers.programs[..4], &1u32.to_le_bytes());
    assert_eq!(screen.snapshot.is_some(), snapshot);
    let facts = screen.facts;
    assert_eq!(facts.abi, if wide { ElfAbi::Lp64 } else { ElfAbi::Ilp32 });
    assert_eq!(facts.definition_exports, [(WANTED[0].to_owned(), 1400)]);
    assert_eq!(facts.exports, facts.definition_exports);
    assert!(!facts.witness_fault);
    assert_eq!(
        facts.excluded_anchor_ranges,
        if wide {
            vec![(0, 232), (1600, 1608), (1800, 1808)]
        } else {
            // ELF32's 52-byte header leaves 12 bytes before e_phoff.
            vec![(0, 52), (64, 160), (1600, 1608), (1800, 1808)]
        }
    );
    facts
}

#[test]
fn one_walk_matches_snapshot_and_contiguous_proof_on_both_abis() {
    for wide in [false, true] {
        for extended in [false, true] {
            let model = Model::new(wide, extended, false);
            let (facts, proof) = ProofMeter::tallied(|meter| {
                crate::elf_tables::raw_scan_facts_from_bytes(&model.data, WANTED, meter)
            });
            let facts = facts.unwrap();
            assert!(proof.bytes > 0 && proof.steps > 0);
            for goal in [Goal::Raw, Goal::Snapshot, Goal::Inspect] {
                let (mut b, mut r, mut g) = open(model.clone(), goal);
                let out = b.advance(&mut r, &mut g).unwrap();
                assert_eq!(g.ledger.moved(), b.moved());
                assert_eq!(g.ledger.proof(), b.proof());
                assert_eq!(b.next_read(), None);
                assert_eq!(g.ledger.debits.iter().map(|d| d.entries).sum::<u64>(), 14);
                let bounds = crate::elf_snapshot::gate_table_bounds(&model.data).unwrap();
                assert_eq!(
                    g.ledger.debits.iter().map(|d| d.table_bytes).sum::<u64>(),
                    bounds.table_bytes()
                );
                assert!(out.retained_bytes() > size_of::<Complete>());
                match goal {
                    Goal::Inspect => {
                        let Complete::Inspected(object) = out else {
                            panic!()
                        };
                        assert_eq!(
                            object,
                            crate::identity::inspect_settled(
                                &model.data,
                                Sha256::digest(&model.data).into(),
                                WANTED
                            )
                            .unwrap()
                        );
                        assert_eq!(g.ledger.calls, [(Site::Digest, 0, 4096)]);
                        assert_eq!(b.proof(), ProofSpend::default());
                    }
                    _ => {
                        assert_eq!(check_screen(out, wide, goal == Goal::Snapshot), facts);
                        assert_eq!(
                            g.ledger.debits.iter().map(|d| d.walk).sum::<u64>() + 14,
                            facts.work_units
                        );
                        assert_eq!(b.proof(), proof);
                        if goal == Goal::Raw {
                            assert_eq!(g.ledger.calls.last(), Some(&(Site::Hash, 1344, 20)));
                        } else {
                            assert_eq!(g.ledger.calls, [(Site::Snapshot, 0, 4096)]);
                        }
                    }
                }
                assert_eq!(
                    b.advance(&mut r, &mut g).unwrap_err(),
                    Stop::Refused(Fault::LostInput)
                );
            }
        }
    }
}

#[test]
fn format_decline_pays_each_proof_and_each_name_exactly_once() {
    for wide in [false, true] {
        let model = Model::new(wide, true, true);
        let (mut b, mut r, mut g) = open(model, Goal::Raw);
        let out = b.advance(&mut r, &mut g).unwrap();
        check_screen(out, wide, false);
        assert_eq!(
            &g.ledger.calls[g.ledger.calls.len() - 5..],
            [
                (Site::Hash, 1344, 20),
                (Site::Fallback, 0, 4096),
                (Site::Name, 4097, 9),
                (Site::Name, 4102, 9),
                (Site::Name, 4108, 9)
            ]
        );
        assert!(
            !g.ledger
                .calls
                .iter()
                .any(|(s, ..)| *s == Site::Payload(Part::Names))
        );
        let proofs: Vec<_> = g
            .ledger
            .debits
            .iter()
            .map(|d| d.hash)
            .filter(|p| p.bytes > 0)
            .collect();
        assert_eq!(proofs.len(), 2);
        assert_eq!(proofs[0], proofs[1]);
        assert!(proofs[0].steps > 0);
        assert_eq!(g.ledger.proof(), b.proof());
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Inspected(InspectedObject),
    Facts(RawScanElfFacts),
}

fn answer(value: Complete) -> Answer {
    match value {
        Complete::Screen(screen) => Answer::Facts(screen.facts),
        Complete::Inspected(object) => Answer::Inspected(object),
    }
}

fn inputs() -> [(Goal, bool); 4] {
    [
        (Goal::Raw, false),
        (Goal::Raw, true),
        (Goal::Snapshot, false),
        (Goal::Inspect, false),
    ]
}

// All headers, payloads, the probe, fallback, individual GOT
// windows and whole inputs see the same cut twins.
#[test]
fn each_range_survives_or_refuses_at_its_own_offset() {
    for (goal, tail) in inputs() {
        let model = Model::new(true, true, tail);
        let (mut original, mut plain, mut full) = open(model.clone(), goal);
        let expected = answer(original.advance(&mut plain, &mut full).unwrap());
        let mut start = 0;
        for (i, &(site, off, n)) in full.ledger.calls.iter().enumerate() {
            assert!(n > 1);
            for fault in [
                None,
                Some((Ok(Attempt::Moved(0)), Fault::Short(site))),
                Some((Err(Stop::Refused(Fault::Read(site))), Fault::Read(site))),
                Some((
                    Err(Stop::Refused(Fault::Denied("cut"))),
                    Fault::Denied("cut"),
                )),
                Some((Ok(Attempt::Moved(n)), Fault::Read(site))),
            ] {
                let (mut b, mut r, mut g) = open(model.clone(), goal);
                g.moves = start + 1;
                let empty = b.retained_bytes();
                assert_eq!(b.advance(&mut r, &mut g).unwrap_err(), Stop::Yield("bytes"));
                assert_eq!(b.next_read(), Some((site, off + 1)));
                assert_eq!(b.moved(), (start + 1) as u64);
                assert!(b.retained_bytes() > empty);
                let mut trace = full.ledger.calls[..i].to_vec();
                trace.push((site, off, 1));
                assert_eq!(g.ledger.calls, trace);
                g.moves = usize::MAX;
                if let Some((inject, reason)) = fault {
                    r.fault = Some(inject);
                    assert_eq!(
                        b.advance(&mut r, &mut g).unwrap_err(),
                        Stop::Refused(reason)
                    );
                    assert_eq!(b.moved(), (start + 1) as u64);
                    trace.push((site, off + 1, 0));
                    assert_eq!(b.proof(), g.ledger.proof());
                    assert_eq!(
                        b.advance(&mut r, &mut g).unwrap_err(),
                        Stop::Refused(Fault::LostInput)
                    );
                } else {
                    r.interrupts = 2;
                    trace.extend([
                        (site, off + 1, 0),
                        (site, off + 1, 0),
                        (site, off + 1, n - 1),
                    ]);
                    trace.extend_from_slice(&full.ledger.calls[i + 1..]);
                    assert_eq!(answer(b.advance(&mut r, &mut g).unwrap()), expected);
                    assert_eq!(b.moved(), original.moved());
                    assert_eq!(g.ledger.debits, full.ledger.debits);
                    assert_eq!(b.proof(), original.proof());
                }
                assert_eq!(g.ledger.calls, trace);
            }
            start += n;
        }
    }
}

#[test]
fn partial_work_and_post_parse_cuts_never_redo_a_range() {
    for (goal, tail) in inputs() {
        let model = Model::new(true, true, tail);
        let (mut one, mut reader, mut full) = open(model.clone(), goal);
        let expected = answer(one.advance(&mut reader, &mut full).unwrap());
        let units: u64 = full.ledger.debits.iter().map(|d| d.units()).sum();
        let (mut b, mut r, mut g) = open(model, goal);
        g.units = 0;
        for _ in 0..units {
            assert_eq!(b.advance(&mut r, &mut g).unwrap_err(), Stop::Yield("work"));
            assert_eq!(g.units, 0);
            assert!(b.retained_bytes() > size_of::<FileBuild>());
            assert_eq!(b.moved(), g.ledger.moved());
            g.units = 1;
        }
        assert_eq!(answer(b.advance(&mut r, &mut g).unwrap()), expected);
        assert_eq!(b.proof(), one.proof());
        assert_eq!(g.units, 0);
        assert_eq!(g.ledger, full.ledger);
    }
}

#[test]
fn a_hundred_interruptions_may_resume_but_the_next_refuses() {
    let (mut b, mut r, mut g) = open(Model::new(true, false, false), Goal::Inspect);
    r.interrupts = 100;
    g.moves = 1;
    assert_eq!(b.advance(&mut r, &mut g).unwrap_err(), Stop::Yield("bytes"));
    assert_eq!(g.ledger.calls.len(), 101);
    assert_eq!(b.moved(), 1);
    r.interrupts = 101;
    g.moves = 4095;
    assert_eq!(
        b.advance(&mut r, &mut g).unwrap_err(),
        Stop::Refused(Fault::Interrupted(Site::Digest))
    );
    let mut trace = vec![(Site::Digest, 0, 0); 100];
    trace.push((Site::Digest, 0, 1));
    trace.extend([(Site::Digest, 1, 0); 101]);
    assert_eq!(g.ledger.calls, trace);
    assert_eq!(b.moved(), 1);
}

#[test]
fn digest_and_bytes_must_both_survive_a_cut() {
    for lose in 0..5 {
        let (mut b, mut r, mut g) = open(Model::new(true, false, false), Goal::Inspect);
        if lose < 3 {
            g.moves = 320;
        } else {
            g.units = 0;
        }
        let cut = if lose < 3 { "bytes" } else { "work" };
        assert_eq!(b.advance(&mut r, &mut g).unwrap_err(), Stop::Yield(cut));
        match lose {
            0 | 3 => b.hash = None,
            1 => b.piece.data.clear(),
            2 => b.moved = 0,
            4 => {
                let Phase::ParsePin(data) = &mut b.phase else {
                    panic!()
                };
                data.clear();
            }
            _ => unreachable!(),
        }
        g.moves = 4096;
        g.units = u64::MAX;
        assert_eq!(
            b.advance(&mut r, &mut g).unwrap_err(),
            Stop::Refused(Fault::LostInput)
        );
        assert_eq!(g.ledger.calls.len(), 1);
    }
}

#[test]
fn exhausted_or_disagreeing_proof_never_mints_another_attempt() {
    // With no matching name, resolution holds vacuously. Agreement
    // alone must still decide whether the negative can be published.
    let (mut negative, mut r, mut g) = open(Model::new(true, false, true), Goal::Raw);
    negative.wanted = vec!["C_Login"];
    r.model.data[1348] = 3;
    assert_eq!(
        negative.advance(&mut r, &mut g).unwrap_err(),
        Stop::Refused(Fault::Hash)
    );
    assert_eq!(g.ledger.calls.last(), Some(&(Site::Hash, 1344, 20)));
    for kind in 0..4 {
        let (mut b, mut r, mut g) = open(Model::new(true, false, true), Goal::Raw);
        let mut fallback = false;
        match kind {
            // Damage the declared count, then only the export bucket.
            0 => r.model.data[1348] = 3,
            1 => {
                // Both buckets keep the extent. The sole definition
                // is reachable only from the wrong one.
                r.model.data[SECTIONS + 6 * 64 + 32] = 24;
                r.model.data[1344] = 2;
                r.model.data[1352] = 0;
                r.model.data[1356] = 1;
            }
            2 => {
                assert!(
                    b.meter
                        .spend_steps(crate::elf::MAX_HASH_CHAIN_SYMBOLS as u64)
                );
            }
            3 => {
                let (mut once, mut plain, mut work) =
                    open(Model::new(true, false, false), Goal::Raw);
                once.advance(&mut plain, &mut work).unwrap();
                let steps = once.proof().steps;
                assert!(
                    b.meter
                        .spend_steps(crate::elf::MAX_HASH_CHAIN_SYMBOLS as u64 - steps)
                );
                fallback = true;
            }
            _ => unreachable!(),
        }
        let failure = b.advance(&mut r, &mut g).unwrap_err();
        if fallback {
            assert!(matches!(failure, Stop::Refused(Fault::Format(_))));
        } else {
            assert_eq!(failure, Stop::Refused(Fault::Hash));
        }
        assert_eq!(
            g.ledger.calls.iter().any(|(s, ..)| *s == Site::Fallback),
            fallback
        );
        assert_eq!(b.proof().exhausted, kind >= 2);
        assert_eq!(g.ledger.proof().exhausted, kind >= 2);
        assert_eq!(b.proof().bytes, g.ledger.proof().bytes);
        assert!(b.proof().bytes > 0);
    }
}

#[test]
fn table_gates_precede_payloads_and_never_reserve_physical_bytes() {
    let model = Model::new(true, false, false);
    let bounds = crate::elf_snapshot::gate_table_bounds(&model.data).unwrap();
    let (mut b, mut r, mut g) = open(model.clone(), Goal::Raw);
    b.window = bounds.table_bytes() - 1;
    let reason = bounds.span_refusal(b.window).unwrap();
    assert_eq!(
        b.advance(&mut r, &mut g).unwrap_err(),
        Stop::Refused(Fault::Format(reason))
    );
    assert_eq!(
        g.ledger.calls,
        [
            (Site::Header, 0, 64),
            (Site::Sections, SECTIONS as u64, 704)
        ]
    );
    let (mut b, mut r, mut g) = open(model.clone(), Goal::Raw);
    b.window = bounds.table_bytes();
    check_screen(b.advance(&mut r, &mut g).unwrap(), true, false);
    let (mut b, mut r, mut g) = open(model.clone(), Goal::Raw);
    b.retention = 818;
    assert_eq!(
        b.advance(&mut r, &mut g).unwrap_err(),
        Stop::Refused(Fault::Retention)
    );
    assert_eq!(b.moved(), 768);
    let (mut b, mut r, mut g) = open(model, Goal::Raw);
    b.retention = 819;
    check_screen(b.advance(&mut r, &mut g).unwrap(), true, false);
    for (at, count) in [(56, 1171u16), (60, 16385)] {
        let (mut b, mut r, mut g) = open(Model::new(true, false, false), Goal::Raw);
        r.model.data[at..at + 2].copy_from_slice(&count.to_le_bytes());
        let reason = crate::elf_snapshot::gate_table_bounds(&r.model.data).unwrap_err();
        assert_eq!(
            b.advance(&mut r, &mut g).unwrap_err(),
            Stop::Refused(Fault::Format(reason))
        );
        assert_eq!(g.ledger.calls, [(Site::Header, 0, 64)]);
        assert!(g.ledger.debits.is_empty());
    }
}

#[test]
fn neither_parser_clears_an_unknown_name_or_accepts_the_wrong_string_table() {
    let table = SECTIONS + 5 * 64;
    let section = SECTIONS + 10 * 64;
    for (at, value) in [
        (62, 0),
        (62, 11),
        (table + 4, 1),
        (section, 21),
        (section, 22),
        (table + 32, 20),   // ".got.plt" lacks the terminating zero
        (table + 24, 4076), // final byte outside the file
        (table + 24, u64::MAX),
    ] {
        for goal in [Goal::Raw, Goal::Snapshot] {
            let (mut b, mut r, mut g) = open(Model::new(true, false, false), goal);
            let n = if at == 62 {
                2
            } else if at == section || at == table + 4 {
                4
            } else {
                8
            };
            r.model.data[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
            let error = b.advance(&mut r, &mut g).unwrap_err();
            assert_eq!(error, Stop::Refused(Fault::Name), "{goal:?} {at} {value}");
            assert!(g.ledger.calls.iter().all(|(s, ..)| *s != Site::Fallback));
        }
    }
}

#[test]
fn names_use_only_the_remaining_suffix_and_distinguish_both_terminators() {
    use crate::elf_rawscan::got_name;
    for name in [b".got\0".as_slice(), b".got.plt\0".as_slice()] {
        for len in 0..name.len() {
            assert_eq!(got_name(&name[..len]), None);
        }
        assert_eq!(got_name(name), Some(true));
    }
    for clear in [
        b".got.\0".as_slice(),
        b".goto".as_slice(),
        b".got.plt_".as_slice(),
        b".d".as_slice(),
    ] {
        assert_eq!(got_name(clear), Some(false));
    }
    let mut model = Model::new(true, false, true);
    model.name_base -= 4;
    model.data[4092..].copy_from_slice(&NAMES[..4]);
    let offset = SECTIONS + 5 * 64 + 24;
    model.data[offset..offset + 8].copy_from_slice(&4092u64.to_le_bytes());
    let (mut b, mut r, mut g) = open(model, Goal::Raw);
    check_screen(b.advance(&mut r, &mut g).unwrap(), true, false);
    assert_eq!(
        &g.ledger.calls[g.ledger.calls.len() - 3..],
        [
            (Site::Name, 4096, 6),
            (Site::Name, 4098, 9),
            (Site::Name, 4104, 9)
        ]
    );
}

#[test]
fn name_replay_requires_one_checked_window_for_each_parser_question() {
    let model = Model::new(true, false, false);
    let bytes = &model.data;
    let class = crate::ranged::requests::classify(bytes).unwrap();
    let header = class.header(bytes, None).unwrap();
    let sections = header.parse_table(&bytes[SECTIONS..]).unwrap();
    let mut names = Names::collect(header, &sections, model.length).unwrap();
    let replay = |n: &Names, offset, size, count| {
        n.with_reader(|read| {
            for i in 0..count {
                let _answer = read([offset, 1106, 1112, 1112][i], size);
            }
            Ok(())
        })
    };
    assert_eq!(replay(&names, 1101, 9, 3), Err(Fault::Name));
    assert_eq!(names.supply(b".got"), Err(Fault::Name));
    assert_eq!(names.next(bytes), Ok(None));
    assert_eq!(names.supply(b""), Err(Fault::Name));
    assert_eq!(replay(&names, 1101, 9, 3), Ok(()));
    for (off, size, n) in [(1100, 9, 3), (1101, 8, 3), (1101, 9, 2), (1101, 9, 4)] {
        assert_eq!(replay(&names, off, size, n), Err(Fault::Name));
    }
    assert_eq!(names.validate(&bytes[..1111], false), Err(Fault::Name));
}

#[test]
fn metadata_only_still_checks_sections_without_hash_or_export_work() {
    for goal in [Goal::Raw, Goal::Snapshot] {
        let (_, mut reader, mut grant) = open(Model::new(true, false, false), goal);
        reader.model.data[1348] = 3;
        let mut b = FileBuild::new(goal, &[], 4096, 65536, 4096);
        let Complete::Screen(screen) = b.advance(&mut reader, &mut grant).unwrap() else {
            panic!()
        };
        assert!(screen.facts.exports.is_empty() && screen.facts.definition_exports.is_empty());
        assert_eq!(
            screen.facts.excluded_anchor_ranges,
            [(0, 232), (1600, 1608), (1800, 1808)]
        );
        assert_eq!(b.proof(), ProofSpend::default());
        assert!(
            !grant
                .ledger
                .calls
                .iter()
                .any(|(s, ..)| matches!(s, Site::Hash | Site::Fallback))
        );
    }
}

#[test]
fn a_reader_cannot_revive_a_stopped_debit_or_accept_an_invalid_grant() {
    struct Bad(u64);
    impl Work for Bad {
        fn pay(&mut self, _: Debit, _: u64) -> Result<u64, Stop> {
            Ok(self.0)
        }
    }
    impl Positioned<Bad> for Reader {
        fn once(
            &mut self,
            _: &mut Bad,
            site: Site,
            off: u64,
            buf: &mut [u8],
        ) -> Result<Attempt, Stop> {
            self.once(&mut Grant::full(), site, off, buf)
        }
    }
    for n in [0, u64::MAX] {
        let (mut b, mut r, _) = open(Model::new(true, false, false), Goal::Raw);
        assert_eq!(
            b.advance(&mut r, &mut Bad(n)).unwrap_err(),
            Stop::Refused(Fault::LostInput)
        );
        let mut grant = Grant::full();
        assert_eq!(
            b.advance(&mut r, &mut grant).unwrap_err(),
            Stop::Refused(Fault::LostInput)
        );
        assert_eq!(grant.ledger, Ledger::default());
        assert_eq!(b.next_read(), None);
        assert_eq!(b.moved(), 64);
    }
}

#[test]
fn out_of_file_ranges_stop_before_the_first_impossible_attempt() {
    for (field, offset, site) in [
        (32, 3930, Site::Programs),
        (40, 3800, Site::Sections),
        (40, u64::MAX, Site::Sections),
        (SECTIONS + 64 + 24, 4049, Site::Payload(Part::Dynsym)),
        (SECTIONS + 6 * 64 + 24, 4077, Site::Hash),
        (64 + 2 * 56 + 8, 4085, Site::Payload(Part::Interpreter)),
    ] {
        let (mut b, mut r, mut g) = open(Model::new(true, false, false), Goal::Raw);
        r.model.data[field..field + 8].copy_from_slice(&offset.to_le_bytes());
        assert_eq!(
            b.advance(&mut r, &mut g).unwrap_err(),
            Stop::Refused(Fault::Range(site)),
            "{site:?}"
        );
        assert!(!g.ledger.calls.iter().any(|(s, ..)| *s == site));
        assert_eq!(b.moved(), g.ledger.moved());
    }
    let (mut b, mut r, mut g) = open(Model::new(true, true, false), Goal::Raw);
    b.length = 2090;
    assert_eq!(
        b.advance(&mut r, &mut g).unwrap_err(),
        Stop::Refused(Fault::Range(Site::SectionZero))
    );
    assert_eq!(g.ledger.calls, [(Site::Header, 0, 64)]);
}

#[test]
fn the_prefix_must_still_cover_its_tables_after_a_decline() {
    let (mut b, mut r, mut g) = open(Model::new(true, false, true), Goal::Raw);
    b.retention = SECTIONS as u64;
    assert_eq!(
        b.advance(&mut r, &mut g).unwrap_err(),
        Stop::Refused(Fault::Retention)
    );
    assert_eq!(g.ledger.calls.last(), Some(&(Site::Fallback, 0, SECTIONS)));
    assert_eq!(g.ledger.proof(), b.proof());
    let b = FileBuild::new(Goal::Raw, WANTED, 8192, u64::MAX, u64::MAX);
    assert_eq!(b.retention, 128 * 1024 * 1024);
    assert_eq!((b.goal(), b.length()), (Goal::Raw, 8192));
    for goal in [Goal::Snapshot, Goal::Inspect] {
        let mut b = FileBuild::new(goal, WANTED, MAX_RETAINED_OBJECT_BYTES + 1, 1, 1);
        assert_eq!(b.piece.len, 1024 * 1024 * 1024);
        b.piece.len = 4096;
        let (_, mut r, mut g) = open(Model::new(true, false, false), goal);
        assert_eq!(
            b.advance(&mut r, &mut g).unwrap_err(),
            Stop::Refused(Fault::Retention)
        );
        assert_eq!(b.moved(), 4096);
    }
}

#[test]
fn retention_counts_spare_capacity_and_every_parkable_result() {
    macro_rules! grow {
        ($holder:expr,$v:expr) => {{
            let before = $holder.retained_bytes();
            let cap = $v.capacity();
            let unit = size_of_val(&$v[..1]);
            $v.reserve(cap + 1);
            let extra = ($v.capacity() - cap) * unit;
            assert_eq!($holder.retained_bytes(), before + extra);
        }};
    }
    for (goal, tail) in inputs() {
        let (mut b, mut r, mut g) = open(Model::new(true, true, tail), goal);
        let empty = b.retained_bytes();
        assert_eq!(empty, size_of::<FileBuild>() + size_of::<&str>());
        g.moves = 1;
        b.advance(&mut r, &mut g).unwrap_err();
        assert_eq!(b.retained_bytes(), empty + b.piece.data.capacity());
        grow!(b, b.piece.data);
        grow!(b, b.wanted);
        g.moves = usize::MAX;
        let mut answer = b.advance(&mut r, &mut g).unwrap();
        if let Complete::Inspected(object) = &mut answer {
            object.identity.note = Some(String::with_capacity(400));
        }
        let size = answer.retained_bytes();
        assert!(size > size_of::<Complete>());
        match &mut answer {
            Complete::Screen(screen) => {
                let facts = &mut screen.facts;
                let sym = |v: &Vec<(String, u64)>| {
                    v.capacity() * size_of::<(String, u64)>() + v[0].0.capacity()
                };
                let expected = size_of::<Complete>()
                    + screen.headers.programs.capacity()
                    + screen.headers.sections.capacity() * size_of::<RangedSection>()
                    + sym(&facts.exports)
                    + sym(&facts.definition_exports)
                    + facts.excluded_anchor_ranges.capacity() * 16
                    + screen.snapshot.as_ref().map_or(0, |s| {
                        s.data.capacity() + s.executable_ranges.capacity() * 16
                    });
                assert_eq!(size, expected);
            }
            Complete::Inspected(object) => {
                let id = &object.identity;
                let text = |s: &Option<String>| s.as_ref().map_or(0, String::capacity);
                let sym = |v: &Vec<(String, u64)>| {
                    v.capacity() * size_of::<(String, u64)>() + v[0].0.capacity()
                };
                let expected = size_of::<Complete>()
                    + text(&id.note)
                    + text(&id.value)
                    + text(&id.sha256)
                    + 16 * object.executable_ranges.capacity()
                    + 8 * object.function_starts.capacity()
                    + sym(&object.exports)
                    + sym(&object.definition_exports);
                assert_eq!(size, expected);
            }
        }
        let base = b.retained_bytes();
        b.finish(Ok(answer));
        let boxed = size_of::<Result<Complete, Fault>>();
        assert_eq!(
            b.retained_bytes(),
            base + boxed + size - size_of::<Complete>()
        );
        b.finish(Err(Fault::Format(String::with_capacity(1500))));
        assert_eq!(b.retained_bytes(), base + boxed + 1500);
        b.finish(Err(Fault::Hash));
        assert_eq!(b.retained_bytes(), base + boxed);
    }
}

#[test]
fn parse_state_retains_supplied_bytes_through_every_transition() {
    for (goal, tail) in inputs() {
        let (mut b, mut r, mut g) = open(Model::new(true, true, tail), goal);
        let empty = b.retained_bytes();
        if goal != Goal::Raw {
            g.units = 0;
            assert_eq!(b.advance(&mut r, &mut g).unwrap_err(), Stop::Yield("work"));
            assert_eq!(b.retained_bytes(), empty + 4096);
            continue;
        }
        let mut last_payload = 0;
        for _ in 0..24 {
            let Some((site, _)) = b.next_read() else {
                break;
            };
            let n = b.piece.len - b.piece.data.len();
            assert!(n > 0);
            let kept = b.retained_bytes() - empty;
            if matches!(b.phase, Phase::Programs(..)) {
                assert!(b.names.retained_bytes() >= 3 * 9);
            }
            match &b.phase {
                Phase::Header | Phase::Sections(_) => assert_eq!(kept, 0),
                Phase::SectionZero(..) => assert_eq!(kept, 64),
                Phase::Programs(_, sections) => assert_eq!(
                    kept,
                    sections.capacity() * size_of::<RangedSection>() + b.names.retained_bytes()
                ),
                Phase::Payload(t, _) => {
                    assert!(kept > last_payload);
                    last_payload = kept;
                    assert_eq!(
                        kept,
                        168 + b.names.retained_bytes() + size_of::<Tables>() + t.retained_bytes()
                    );
                }
                Phase::Hash(obj, _) => {
                    let vectors = obj.loads.capacity() * size_of::<crate::ranged::RangedLoad>()
                        + obj.sections.capacity() * size_of::<RangedSection>()
                        + obj.executable_ranges.capacity() * 16;
                    let payloads = 48 + 19 + 48 + 8 + 96 + 12 + if tail { 0 } else { 21 };
                    assert_eq!(
                        kept,
                        168 + b.names.retained_bytes()
                            + size_of::<RangedElf>()
                            + vectors
                            + payloads
                    );
                }
                Phase::Prefix | Phase::Name(_) => {
                    let heads = 168 + b.headers.sections.capacity() * size_of::<RangedSection>();
                    assert_eq!(
                        kept,
                        heads
                            + b.names.retained_bytes()
                            + if site == Site::Name { 4096 } else { 0 }
                    );
                }
                phase => panic!("{phase:?}"),
            }
            g.moves = n;
            match b.advance(&mut r, &mut g) {
                Ok(result) => {
                    check_screen(result, true, false);
                    break;
                }
                Err(stop) => assert_eq!(stop, Stop::Yield("bytes")),
            }
        }
        assert!(matches!(b.phase, Phase::Done));
    }
}

#[test]
fn only_allocated_program_bits_need_an_anchor_name() {
    for (field, val) in [(4, 7), (8, 0)] {
        let mut model = Model::new(true, false, true);
        let at = SECTIONS + 9 * 64;
        model.data[at] = 255;
        model.data[at + field] = val;
        let (mut b, mut r, mut g) = open(model, Goal::Raw);
        let Complete::Screen(screen) = b.advance(&mut r, &mut g).unwrap() else {
            panic!()
        };
        assert_eq!(screen.facts.exports, [(WANTED[0].to_owned(), 1400)]);
        assert_eq!(
            g.ledger
                .calls
                .iter()
                .filter(|(site, ..)| *site == Site::Name)
                .copied()
                .collect::<Vec<_>>(),
            [(Site::Name, 4097, 9), (Site::Name, 4108, 9)]
        );
    }
}

#[test]
fn hash_reads_require_matching_file_headers() {
    use object::elf;
    for wide in [false, true] {
        let word = if wide { 8 } else { 4 };
        let stride = if wide { 24 } else { 16 };
        let sh = if wide { 64 } else { 40 };
        let set_tag_word = |model: &mut Model, i: usize, n: u64| {
            let at = 1200 + i * word;
            model.data[at..at + word].copy_from_slice(&n.to_le_bytes()[..word]);
        };
        let model = Model::new(wide, false, false);
        let (mut reference, mut r, mut g) = open(model.clone(), Goal::Raw);
        reference.advance(&mut r, &mut g).unwrap();
        let mut before_hash = g.ledger.calls;
        assert_eq!(before_hash.pop(), Some((Site::Hash, 1344, 20)));

        // No tag, mismatch, missing section or unterminated tags.
        for (index, value) in [
            (6, elf::DT_DEBUG as u64),
            (7, 1345),
            (7, 4096),
            (1, 705),
            (3, 801),
            (5, 18),
            (5, 20),
            (9, stride + 1),
            (6, elf::DT_GNU_HASH as u64),
            (10, elf::DT_DEBUG as u64),
        ] {
            let (mut b, mut r, mut g) = open(model.clone(), Goal::Raw);
            set_tag_word(&mut r.model, index, value);
            assert_eq!(
                b.advance(&mut r, &mut g).unwrap_err(),
                Stop::Refused(Fault::Hash)
            );
            assert_eq!(g.ledger.calls, before_hash, "word {index} = {value}");
            assert_eq!(b.proof(), ProofSpend::default());
            assert_eq!(b.moved(), g.ledger.moved());
        }

        // Both styles are present. Only the selected GNU bytes may be
        // read, even when they fail the subsequent proof.
        let (mut b, mut r, mut g) = open(model, Goal::Raw);
        set_tag_word(&mut r.model, 8, elf::DT_GNU_HASH as u64);
        set_tag_word(&mut r.model, 9, 1800);
        let kind = SECTIONS + 10 * sh + 4;
        r.model.data[kind..kind + 4].copy_from_slice(&elf::SHT_GNU_HASH.to_le_bytes());
        assert_eq!(
            b.advance(&mut r, &mut g).unwrap_err(),
            Stop::Refused(Fault::Hash)
        );
        before_hash.push((Site::Hash, 1800, 8));
        assert_eq!(g.ledger.calls, before_hash);
    }
}

#[test]
fn hash_sections_the_dynamic_view_never_names_are_never_candidates() {
    use object::elf;
    for wide in [false, true] {
        let word = if wide { 8 } else { 4 };
        let sh = if wide { 64 } else { 40 };
        let sysv_offset = SECTIONS + 6 * sh + 8 + 2 * word;
        // The SysV section claims bytes past end of file (4077 + 20).
        // Only when `DT_HASH` selects it is that claim a range fault;
        // without the tag (or with a GNU tag and no GNU section) the
        // section is not the loader's table: no range check, no read.
        // A claim ending exactly at end of file is in range, and its
        // tag mismatch then refuses without reading; so does an empty
        // claim past it, as every empty range does.
        for (tag, offset, size, expected) in [
            (
                elf::DT_HASH as u64,
                4077u64,
                20u64,
                Fault::Range(Site::Hash),
            ),
            (elf::DT_HASH as u64, 4076, 20, Fault::Hash),
            (elf::DT_HASH as u64, 5000, 0, Fault::Hash),
            (elf::DT_DEBUG as u64, 4077, 20, Fault::Hash),
            (elf::DT_GNU_HASH as u64, 4077, 20, Fault::Hash),
        ] {
            let (mut b, mut r, mut g) = open(Model::new(wide, false, false), Goal::Raw);
            let at = 1200 + 6 * word;
            r.model.data[at..at + word].copy_from_slice(&tag.to_le_bytes()[..word]);
            r.model.data[sysv_offset..sysv_offset + word]
                .copy_from_slice(&offset.to_le_bytes()[..word]);
            r.model.data[sysv_offset + word..sysv_offset + 2 * word]
                .copy_from_slice(&size.to_le_bytes()[..word]);
            assert_eq!(
                b.advance(&mut r, &mut g).unwrap_err(),
                Stop::Refused(expected),
                "wide {wide} tag {tag} offset {offset}"
            );
            assert!(!g.ledger.calls.iter().any(|(s, ..)| *s == Site::Hash));
            assert_eq!(b.proof(), ProofSpend::default());
            assert_eq!(b.moved(), g.ledger.moved());
        }
    }
}

#[test]
fn hash_reads_require_the_exact_loader_string_range() {
    for wide in [false, true] {
        let word = if wide { 8 } else { 4 };
        let set_tag_word = |model: &mut Model, i: usize, n: u64| {
            let at = 1200 + i * word;
            model.data[at..at + word].copy_from_slice(&n.to_le_bytes()[..word]);
        };
        // `DT_STRTAB` one past the section start with `DT_STRSZ` one
        // shorter ends where the section ends: only the start check
        // separates it from the section's string range.
        let strings = b"\0C_GetFunctionList\0".len() as u64;
        let (mut b, mut r, mut g) = open(Model::new(wide, false, false), Goal::Raw);
        set_tag_word(&mut r.model, 3, 801);
        set_tag_word(&mut r.model, 5, strings - 1);
        assert_eq!(
            b.advance(&mut r, &mut g).unwrap_err(),
            Stop::Refused(Fault::Hash)
        );
        assert!(!g.ledger.calls.iter().any(|(s, ..)| *s == Site::Hash));
        assert_eq!(b.proof(), ProofSpend::default());
        assert_eq!(b.moved(), g.ledger.moved());
    }
}

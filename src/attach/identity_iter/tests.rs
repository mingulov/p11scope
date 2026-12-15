//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/identity_iter.rs

#[test]
fn d3b_scope_replacement_clears_shrinking_and_disjoint_sets() {
    let mut state = ScopeBitmap::default();
    let mut bitmap = vec![0u64; SCOPE_WORDS];
    for scope in [vec![1, 2, 65], vec![2], vec![128], vec![]] {
        state
            .replace_with(
                &scope,
                |word, bits| {
                    bitmap[word as usize] = bits;
                    Ok::<_, ()>(())
                },
                || (),
            )
            .unwrap();
        assert!(state.ready());
        let actual: BTreeSet<_> = (0..192)
            .filter(|pid| scope_test_bit(&bitmap, *pid))
            .collect();
        assert_eq!(
            actual,
            scope.into_iter().collect(),
            "scope retained an earlier pass"
        );
    }
}

#[test]
fn d3b_failed_scope_replacement_disables_runs_and_can_clear_partial_writes() {
    let mut state = ScopeBitmap::default();
    let mut bitmap = vec![0u64; SCOPE_WORDS];
    state
        .replace_with(
            &[1],
            |word, bits| {
                bitmap[word as usize] = bits;
                Ok::<_, ()>(())
            },
            || (),
        )
        .unwrap();
    assert!(
        state
            .replace_with(
                &[65, 128],
                |word, bits| {
                    bitmap[word as usize] = bits;
                    if word == 2 { Err(()) } else { Ok(()) }
                },
                || ()
            )
            .is_err()
    );
    assert!(!state.ready(), "partially replaced scope authorized a run");
    state
        .replace_with(
            &[192],
            |word, bits| {
                bitmap[word as usize] = bits;
                Ok::<_, ()>(())
            },
            || (),
        )
        .unwrap();
    assert_eq!(bitmap[..4], [0, 0, 0, 1]);
    assert!(
        state
            .replace_with(&[u32::MAX], |_, _| Ok::<_, ()>(()), || ())
            .is_err()
    );
    assert!(
        !state.ready(),
        "invalid scope retained earlier authorization"
    );
}

use super::*;
use std::time::Duration;

fn record(
    kind: u8,
    a: u32,
    start: u64,
    end: u64,
    verdict: u32,
    generation: u32,
) -> [u8; RECORD_LEN] {
    let mut out = [0u8; RECORD_LEN];
    out[0..2].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
    out[2] = RECORD_VERSION;
    out[3] = kind;
    out[4..8].copy_from_slice(&a.to_le_bytes());
    out[8..16].copy_from_slice(&start.to_le_bytes());
    out[16..24].copy_from_slice(&end.to_le_bytes());
    out[24..28].copy_from_slice(&verdict.to_le_bytes());
    out[28..32].copy_from_slice(&generation.to_le_bytes());
    out
}

fn end(generation: u32) -> [u8; RECORD_LEN] {
    record(KIND_END, 0, 0, 0, 0, generation)
}

fn target_expect(scope: &BTreeSet<u32>) -> Expect<'_> {
    Expect {
        generation: 7,
        slots: 4,
        scope,
        enforce_scope: true,
        mode: RunMode::WholeSystem,
        run: RunKind::Target,
    }
}

fn anchor_expect(scope: &BTreeSet<u32>) -> Expect<'_> {
    Expect {
        generation: 7,
        slots: 4,
        scope,
        enforce_scope: true,
        mode: RunMode::WholeSystem,
        run: RunKind::Anchor,
    }
}

#[test]
fn target_run_parses_to_exact_range_map() {
    let scope: BTreeSet<u32> = [100, 200].into_iter().collect();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7));
    bytes.extend_from_slice(&record(KIND_VMA, 100, 0x3000, 0x4000, VERDICT_NONE, 7));
    bytes.extend_from_slice(&record(KIND_VMA, 200, 0x1000, 0x2000, 1, 7));
    bytes.extend_from_slice(&end(7));
    let run = parse(&bytes, &target_expect(&scope)).expect("valid target run");
    assert!(oracle_accepts(&bytes, &target_expect(&scope)));
    assert_run_matches_bytes(&bytes, &target_expect(&scope), &run);
    assert_eq!(run.demoted_pids, BTreeSet::new());
    assert!(run.anchors.is_empty());
    assert_eq!(
        run.by_pid
            .get(&100)
            .expect("pid 100")
            .get(&(0x1000, 0x2000)),
        Some(&TargetVerdict::Slot(3))
    );
    assert_eq!(
        run.by_pid
            .get(&100)
            .expect("pid 100")
            .get(&(0x3000, 0x4000)),
        Some(&TargetVerdict::Unmatched)
    );
    assert_eq!(
        run.by_pid
            .get(&200)
            .expect("pid 200")
            .get(&(0x1000, 0x2000)),
        Some(&TargetVerdict::Slot(1))
    );
}

#[test]
fn anchor_run_parses_outcomes_and_aliases() {
    let scope = BTreeSet::new();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7));
    // DUP names the aliased slot in `start`; repeated identically.
    let mut dup = record(KIND_ANCHOR, 1, 0, 0, ANCHOR_DUP, 7);
    dup[8..16].copy_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&dup);
    bytes.extend_from_slice(&dup);
    bytes.extend_from_slice(&record(KIND_ANCHOR, 2, 0, 0, ANCHOR_FULL, 7));
    bytes.extend_from_slice(&record(KIND_ANCHOR, 99, 0, 0, ANCHOR_BAD_SHAPE, 7));
    bytes.extend_from_slice(&end(7));
    let run = parse(&bytes, &anchor_expect(&scope)).expect("valid anchor run");
    assert!(oracle_accepts(&bytes, &anchor_expect(&scope)));
    assert_run_matches_bytes(&bytes, &anchor_expect(&scope), &run);
    // Slot 1 repeats (identical DUP): allowed, collapses to one outcome.
    assert_eq!(run.anchors.get(&0), Some(&AnchorOutcome::Ok));
    assert_eq!(run.anchors.get(&1), Some(&AnchorOutcome::Dup(0)));
    assert_eq!(run.anchors.get(&2), Some(&AnchorOutcome::Full));
    // Slot 99 is outside the 4 installed slots: reported separately.
    assert!(!run.anchors.contains_key(&99));
    assert_eq!(run.outer_bad_shape, BTreeSet::from([99]));
    assert!(run.by_pid.is_empty());
}

#[test]
fn parser_table_rejects_every_anomaly() {
    let scope: BTreeSet<u32> = [100].into_iter().collect();
    let good_vma = || record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7);
    let anchor_ok = || record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7);
    let cases: Vec<(&str, Vec<u8>, RunKind, RunMode, Invalid)> = vec![
        (
            "length",
            vec![0u8; 31],
            RunKind::Target,
            RunMode::WholeSystem,
            Invalid::Length,
        ),
        (
            "empty",
            vec![],
            RunKind::Target,
            RunMode::WholeSystem,
            Invalid::MissingEnd,
        ),
        (
            "missing-end",
            good_vma().to_vec(),
            RunKind::Target,
            RunMode::WholeSystem,
            Invalid::MissingEnd,
        ),
        (
            "end-not-last",
            [end(7).to_vec(), good_vma().to_vec(), end(7).to_vec()].concat(),
            RunKind::Target,
            RunMode::WholeSystem,
            Invalid::EndNotLast,
        ),
        (
            "two-ends",
            [end(7).to_vec(), end(7).to_vec()].concat(),
            RunKind::Target,
            RunMode::WholeSystem,
            Invalid::EndNotLast,
        ),
        (
            "end-payload",
            record(KIND_END, 1, 0, 0, 0, 7).to_vec(),
            RunKind::Target,
            RunMode::WholeSystem,
            Invalid::EndPayload,
        ),
    ];
    for (name, bytes, run, mode, want) in cases {
        let expect = Expect {
            generation: 7,
            slots: 4,
            scope: &scope,
            enforce_scope: true,
            mode,
            run,
        };
        assert_eq!(parse(&bytes, &expect), Err(want), "{name}");
    }
    // Single-record corruptions of an otherwise valid two-record stream.
    let corrupt = |mut rec: [u8; RECORD_LEN], at: usize, value: u8| {
        rec[at] = value;
        [rec.to_vec(), end(7).to_vec()].concat()
    };
    let field_cases: Vec<(&str, Vec<u8>, Invalid)> = vec![
        ("magic-lo", corrupt(good_vma(), 0, 0x51), Invalid::Magic),
        ("magic-hi", corrupt(good_vma(), 1, 0x48), Invalid::Magic),
        ("version", corrupt(good_vma(), 2, 2), Invalid::Version),
        ("kind-unknown", corrupt(good_vma(), 3, 9), Invalid::Kind),
        (
            "kind-anchor-in-target",
            corrupt(good_vma(), 3, KIND_ANCHOR),
            Invalid::WrongRunKind,
        ),
        ("generation", corrupt(good_vma(), 28, 8), Invalid::Gen),
        (
            "start-gte-end",
            [
                record(KIND_VMA, 100, 0x2000, 0x2000, 3, 7).to_vec(),
                end(7).to_vec(),
            ]
            .concat(),
            Invalid::RangeOrder,
        ),
        (
            "start-unaligned",
            [
                record(KIND_VMA, 100, 0x1001, 0x2000, 3, 7).to_vec(),
                end(7).to_vec(),
            ]
            .concat(),
            Invalid::RangeAlign,
        ),
        (
            "end-unaligned",
            [
                record(KIND_VMA, 100, 0x1000, 0x2001, 3, 7).to_vec(),
                end(7).to_vec(),
            ]
            .concat(),
            Invalid::RangeAlign,
        ),
        (
            "pointer-start",
            [
                record(
                    KIND_VMA,
                    100,
                    0xffff_8000_0000_0000,
                    0xffff_8000_0001_0000,
                    3,
                    7,
                )
                .to_vec(),
                end(7).to_vec(),
            ]
            .concat(),
            Invalid::PointerShape,
        ),
        (
            "verdict-range",
            [
                record(KIND_VMA, 100, 0x1000, 0x2000, 4, 7).to_vec(),
                end(7).to_vec(),
            ]
            .concat(),
            Invalid::VerdictRange,
        ),
        (
            "tgid-scope",
            [
                record(KIND_VMA, 101, 0x1000, 0x2000, 3, 7).to_vec(),
                end(7).to_vec(),
            ]
            .concat(),
            Invalid::TgidScope,
        ),
    ];
    for (name, bytes, want) in field_cases {
        let expect = target_expect(&scope);
        assert_eq!(parse(&bytes, &expect), Err(want), "{name}");
    }
    // Order and mode rules need two VMA records.
    let pair = |first: u32, second: u32| {
        [
            record(KIND_VMA, first, 0x1000, 0x2000, 3, 7).to_vec(),
            record(KIND_VMA, second, 0x1000, 0x2000, 3, 7).to_vec(),
            end(7).to_vec(),
        ]
        .concat()
    };
    let wide: BTreeSet<u32> = [100, 200].into_iter().collect();
    let whole = Expect {
        generation: 7,
        slots: 4,
        scope: &wide,
        enforce_scope: true,
        mode: RunMode::WholeSystem,
        run: RunKind::Target,
    };
    assert_eq!(parse(&pair(200, 100), &whole), Err(Invalid::TgidOrder));
    parse(&pair(100, 200), &whole).expect("ascending tgids parse");
    parse(&pair(100, 100), &whole).expect("same-tgid repeats parse");
    let per_pid = Expect {
        generation: 7,
        slots: 4,
        scope: &wide,
        enforce_scope: true,
        mode: RunMode::PerPid,
        run: RunKind::Target,
    };
    assert_eq!(parse(&pair(100, 200), &per_pid), Err(Invalid::MultiTgid));
    parse(&pair(100, 100), &per_pid).expect("per-pid single tgid parses");
    // Anchor payload rules.
    let empty_scope = BTreeSet::new();
    let anchor = anchor_expect(&empty_scope);
    let bad_dup_other = {
        let mut rec = record(KIND_ANCHOR, 1, 0, 0, ANCHOR_DUP, 7);
        rec[8..16].copy_from_slice(&9u64.to_le_bytes());
        [rec.to_vec(), end(7).to_vec()].concat()
    };
    assert_eq!(parse(&bad_dup_other, &anchor), Err(Invalid::VerdictRange));
    let bad_dup_end = {
        let mut rec = record(KIND_ANCHOR, 1, 0, 0, ANCHOR_DUP, 7);
        rec[16..24].copy_from_slice(&1u64.to_le_bytes());
        [rec.to_vec(), end(7).to_vec()].concat()
    };
    assert_eq!(parse(&bad_dup_end, &anchor), Err(Invalid::AnchorPayload));
    let bad_ok_slot = [
        record(KIND_ANCHOR, 4, 0, 0, ANCHOR_OK, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    assert_eq!(parse(&bad_ok_slot, &anchor), Err(Invalid::VerdictRange));
    let bad_verdict = [record(KIND_ANCHOR, 0, 0, 0, 9, 7).to_vec(), end(7).to_vec()].concat();
    assert_eq!(parse(&bad_verdict, &anchor), Err(Invalid::VerdictRange));
    let vma_in_anchor = [good_vma().to_vec(), end(7).to_vec()].concat();
    assert_eq!(parse(&vma_in_anchor, &anchor), Err(Invalid::WrongRunKind));
    let anchor_in_target = [anchor_ok().to_vec(), end(7).to_vec()].concat();
    assert_eq!(
        parse(&anchor_in_target, &target_expect(&scope)),
        Err(Invalid::WrongRunKind)
    );
}

/// Pidfd-bound nested runs cannot name the emitted
/// initial-namespace tgid in the scope, so the parser must accept
/// out-of-scope tgids when enforcement is off, while still rejecting
/// them when it is on.
#[test]
fn parse_scope_enforcement_is_selectable() {
    let scope: BTreeSet<u32> = [100].into_iter().collect();
    let bytes = [
        record(KIND_VMA, 101, 0x1000, 0x2000, 3, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let enforced = Expect {
        generation: 7,
        slots: 4,
        scope: &scope,
        enforce_scope: true,
        mode: RunMode::WholeSystem,
        run: RunKind::Target,
    };
    assert_eq!(parse(&bytes, &enforced), Err(Invalid::TgidScope));
    let unenforced = Expect {
        enforce_scope: false,
        ..enforced
    };
    let run = parse(&bytes, &unenforced).expect("unenforced out-of-scope parses");
    assert_eq!(run.by_pid.len(), 1, "one emitter parsed");
    assert!(run.by_pid.contains_key(&101), "emitter keyed by tgid");
}

/// The sole-emitter matcher takes exactly-one-emitter runs and
/// refuses empty and multi-emitter runs (the latter is impossible
/// past the single-tgid walk shape, and fails closed here anyway).
#[test]
fn sole_target_records_matches_exactly_one_emitter() {
    let run_with = |tgids: &[u32]| {
        let mut records = Vec::new();
        for tgid in tgids {
            records.extend(record(KIND_VMA, *tgid, 0x1000, 0x2000, 3, 7));
        }
        records.extend(end(7));
        let scope: BTreeSet<u32> = tgids.iter().copied().collect();
        parse(
            &records,
            &Expect {
                generation: 7,
                slots: 4,
                scope: &scope,
                enforce_scope: false,
                mode: RunMode::WholeSystem,
                run: RunKind::Target,
            },
        )
        .expect("emitters parse")
    };
    let none_run = run_with(&[]);
    assert!(
        sole_target_records(&none_run).is_none(),
        "no emitter is unvisited"
    );
    let one_run = run_with(&[4242]);
    let sole = sole_target_records(&one_run).expect("one emitter matches");
    assert_eq!(sole.len(), 1, "one range verdict");
    let two_run = run_with(&[4242, 4243]);
    assert!(
        sole_target_records(&two_run).is_none(),
        "two emitters refuse"
    );
}

/// The config tgid is our own pid where numbering agrees (the BPF
/// check verifies the pidfd binding), else the zero wildcard (a
/// nested observer cannot name its initial-namespace tgid).
#[test]
fn observer_tgid_for_config_wildcards_when_nested() {
    assert_eq!(
        observer_tgid_for_config(),
        std::process::id(),
        "agreed numbering names ourselves"
    );
    let nested = crate::pidns::test_seam::with_numbering(
        crate::pidns::test_seam::nested(),
        observer_tgid_for_config,
    );
    assert_eq!(nested, 0, "nested numbering wildcards");
}

/// The permissive bitmap is sticky and its fixture twin only flips
/// the flag; a selective replace resets it.
#[test]
fn scope_bitmap_permissive_is_sticky() {
    let mut bitmap = ScopeBitmap::default();
    assert!(!bitmap.permissive, "selective by default");
    bitmap.replace_permissive_fixture();
    assert!(bitmap.permissive, "fixture twin sets");
    bitmap.replace_permissive_fixture();
    assert!(bitmap.permissive, "second call stays");
    bitmap
        .fixture_replace_observed(&[7], |_, _| {})
        .expect("selective replace works");
    assert!(!bitmap.permissive, "selective resets");
}

/// The parser must validate the expectation itself, not just the
/// stream: `slots` past the kernel capacity admits impossible slots,
/// and a generation wider than the u32 record field makes distinct
/// passes accept identical records.
#[test]
fn parse_validates_expect_width_and_slots() {
    let scope: BTreeSet<u32> = [100].into_iter().collect();
    let bytes = [
        record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let oversized = Expect {
        generation: 7,
        slots: ANCHOR_SLOTS + 1,
        scope: &scope,
        enforce_scope: true,
        mode: RunMode::WholeSystem,
        run: RunKind::Target,
    };
    assert_eq!(
        parse(&bytes, &oversized),
        Err(Invalid::ExpectSlots),
        "slots past ANCHOR_SLOTS must reject the run"
    );
    let wide = Expect {
        generation: 0x1_0000_0007,
        slots: 4,
        scope: &scope,
        enforce_scope: true,
        mode: RunMode::WholeSystem,
        run: RunKind::Target,
    };
    assert_eq!(
        parse(&bytes, &wide),
        Err(Invalid::ExpectGen),
        "a generation wider than u32 must reject the run"
    );
    // Boundary accepts: exactly the capacity, exactly u32::MAX, and
    // the zero-slot all-NONE target run stay valid.
    let full = Expect {
        generation: 7,
        slots: ANCHOR_SLOTS,
        scope: &scope,
        enforce_scope: true,
        mode: RunMode::WholeSystem,
        run: RunKind::Target,
    };
    parse(&bytes, &full).expect("slots == ANCHOR_SLOTS parses");
    let gen_bytes = [
        record(KIND_VMA, 100, 0x1000, 0x2000, 3, u32::MAX).to_vec(),
        end(u32::MAX).to_vec(),
    ]
    .concat();
    let max_gen = Expect {
        generation: u64::from(u32::MAX),
        slots: 4,
        scope: &scope,
        enforce_scope: true,
        mode: RunMode::WholeSystem,
        run: RunKind::Target,
    };
    parse(&gen_bytes, &max_gen).expect("generation == u32::MAX parses");
    let none_bytes = [
        record(KIND_VMA, 100, 0x1000, 0x2000, VERDICT_NONE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let zero_slots = Expect {
        generation: 7,
        slots: 0,
        scope: &scope,
        enforce_scope: true,
        mode: RunMode::WholeSystem,
        run: RunKind::Target,
    };
    parse(&none_bytes, &zero_slots).expect("zero slots admit NONE-only runs");
}

#[test]
fn conflicting_duplicates_demote_one_pid_not_the_run() {
    let scope: BTreeSet<u32> = [100, 200].into_iter().collect();
    let bytes = [
        record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7).to_vec(),
        record(KIND_VMA, 100, 0x3000, 0x4000, 1, 7).to_vec(),
        record(KIND_VMA, 100, 0x1000, 0x2000, VERDICT_NONE, 7).to_vec(),
        record(KIND_VMA, 200, 0x1000, 0x2000, 2, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let run = parse(&bytes, &target_expect(&scope)).expect("demotion is not run failure");
    assert_eq!(run.demoted_pids, BTreeSet::from([100]));
    assert!(
        !run.by_pid.contains_key(&100),
        "demoted pid drops its records"
    );
    assert_eq!(
        run.by_pid
            .get(&200)
            .expect("pid 200")
            .get(&(0x1000, 0x2000)),
        Some(&TargetVerdict::Slot(2))
    );
}

#[test]
fn identical_duplicates_are_accepted() {
    let scope: BTreeSet<u32> = [100].into_iter().collect();
    let bytes = [
        record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7).to_vec(),
        record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let run = parse(&bytes, &target_expect(&scope)).expect("identical duplicates parse");
    assert!(run.demoted_pids.is_empty());
    assert_eq!(run.by_pid.get(&100).expect("pid 100").len(), 1);
}

/// A current-gen slot changing inode must surface as a distinct
/// `Conflict` outcome — never a second `OK`.
#[test]
fn anchor_conflict_outcome_marks_slot_contested() {
    let empty_scope = BTreeSet::new();
    let anchor = anchor_expect(&empty_scope);
    let bytes = [
        record(KIND_ANCHOR, 0, 0, 0, ANCHOR_CONFLICT, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let run = parse(&bytes, &anchor).expect("CONFLICT must parse to a contested slot");
    assert_eq!(run.anchors.get(&0), Some(&AnchorOutcome::Conflict));
    // A contested slot never counts as installed, even beside an OK:
    // mixed repeats still downgrade the slot.
    let bytes = [
        record(KIND_ANCHOR, 1, 0, 0, ANCHOR_OK, 7).to_vec(),
        record(KIND_ANCHOR, 1, 0, 0, ANCHOR_CONFLICT, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let run = parse(&bytes, &anchor).expect("mixed repeats stay per-key");
    assert_eq!(run.anchors.get(&1), Some(&AnchorOutcome::BadShape));
    // Identical CONFLICT repeats collapse like any other outcome.
    let bytes = [
        record(KIND_ANCHOR, 2, 0, 0, ANCHOR_CONFLICT, 7).to_vec(),
        record(KIND_ANCHOR, 2, 0, 0, ANCHOR_CONFLICT, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let run = parse(&bytes, &anchor).expect("identical repeats collapse");
    assert_eq!(run.anchors.get(&2), Some(&AnchorOutcome::Conflict));
    // CONFLICT carries no payload and names a real slot.
    let mut dirty = record(KIND_ANCHOR, 0, 0, 0, ANCHOR_CONFLICT, 7);
    dirty[8] = 1;
    assert_eq!(
        parse(&[dirty.to_vec(), end(7).to_vec()].concat(), &anchor),
        Err(Invalid::AnchorPayload)
    );
    let wide = [
        record(KIND_ANCHOR, 4, 0, 0, ANCHOR_CONFLICT, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    assert_eq!(parse(&wide, &anchor), Err(Invalid::VerdictRange));
}

/// Each address endpoint is guarded independently at exactly 2^56:
/// `start` at the guard rejects even with a higher end, `end` at the
/// guard rejects even with a lower start, and the highest fully
/// below-guard range parses. (A coarser guard such as 2^57 would admit
/// the contract-forbidden range between them.)
#[test]
fn pointer_guard_rejects_each_endpoint_at_2pow56() {
    let scope: BTreeSet<u32> = [100].into_iter().collect();
    let expect = target_expect(&scope);
    let guarded = POINTER_GUARD;
    // start exactly at the guard.
    let bytes = [
        record(KIND_VMA, 100, guarded, guarded + 0x1000, 3, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    assert_eq!(parse(&bytes, &expect), Err(Invalid::PointerShape));
    // end exactly at the guard.
    let bytes = [
        record(KIND_VMA, 100, guarded - 0x1000, guarded, 3, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    assert_eq!(parse(&bytes, &expect), Err(Invalid::PointerShape));
    // A forbidden range strictly between 2^56 and 2^57.
    let bytes = [
        record(KIND_VMA, 100, guarded + 0x1000, guarded + 0x2000, 3, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    assert_eq!(parse(&bytes, &expect), Err(Invalid::PointerShape));
    // The highest fully below-guard range parses.
    let bytes = [
        record(KIND_VMA, 100, guarded - 0x2000, guarded - 0x1000, 3, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    parse(&bytes, &expect).expect("below-guard range parses");
    // Anchor address fields get the same per-endpoint guard (checked
    // before payload shape, so the guard names the failure).
    let empty = BTreeSet::new();
    let anchor = anchor_expect(&empty);
    let mut start_guarded = record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7);
    start_guarded[8..16].copy_from_slice(&guarded.to_le_bytes());
    assert_eq!(
        parse(&[start_guarded.to_vec(), end(7).to_vec()].concat(), &anchor),
        Err(Invalid::PointerShape)
    );
    let mut end_guarded = record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7);
    end_guarded[16..24].copy_from_slice(&guarded.to_le_bytes());
    assert_eq!(
        parse(&[end_guarded.to_vec(), end(7).to_vec()].concat(), &anchor),
        Err(Invalid::PointerShape)
    );
}

/// Structural decode, pinned: legal single-bit flips yield *different*
/// valid runs rather than rejections. `Slot(2)→Slot(3)` flips one bit
/// of the verdict word; `FULL(2)→OK(0)` clears one bit. (By contrast
/// `NONE→Slot` needs 30 bits.) This is the documented
/// structural-decode-not-authentication property, not a gap.
#[test]
fn legal_single_bit_flips_yield_different_valid_runs() {
    let scope: BTreeSet<u32> = [100].into_iter().collect();
    let expect = target_expect(&scope);
    let vma = record(KIND_VMA, 100, 0x1000, 0x2000, 2, 7);
    assert_eq!(vma[24], 0x02);
    let before =
        parse(&[vma.to_vec(), end(7).to_vec()].concat(), &expect).expect("original verdict parses");
    assert_eq!(
        before
            .by_pid
            .get(&100)
            .and_then(|ranges| ranges.get(&(0x1000, 0x2000))),
        Some(&TargetVerdict::Slot(2))
    );
    let mut flipped = vma;
    flipped[24] = 0x03;
    let after = parse(&[flipped.to_vec(), end(7).to_vec()].concat(), &expect)
        .expect("in-range verdict flip stays valid");
    assert_eq!(
        after
            .by_pid
            .get(&100)
            .and_then(|ranges| ranges.get(&(0x1000, 0x2000))),
        Some(&TargetVerdict::Slot(3))
    );
    assert_ne!(
        before, after,
        "the flip must change the run, not merely stay valid"
    );
    let empty = BTreeSet::new();
    let anchor = anchor_expect(&empty);
    let full = record(KIND_ANCHOR, 0, 0, 0, ANCHOR_FULL, 7);
    assert_eq!(full[24], 0x02);
    let before =
        parse(&[full.to_vec(), end(7).to_vec()].concat(), &anchor).expect("original FULL parses");
    assert_eq!(before.anchors.get(&0), Some(&AnchorOutcome::Full));
    let mut cleared = full;
    cleared[24] = 0x00;
    let after = parse(&[cleared.to_vec(), end(7).to_vec()].concat(), &anchor)
        .expect("FULL->OK single-bit clear stays valid");
    assert_eq!(after.anchors.get(&0), Some(&AnchorOutcome::Ok));
    assert_ne!(
        before, after,
        "the clear must change the run, not merely stay valid"
    );
}

/// `Dup` must alias an installed slot: self-reference, cycles, and
/// missing/failed destinations all fail the run — bounds checks alone
/// do not establish "aliases an installed slot".
#[test]
fn anchor_alias_graph_is_validated_after_conflicts() {
    let empty = BTreeSet::new();
    let anchor = anchor_expect(&empty);
    let dup = |slot: u32, dest: u32| {
        let mut rec = record(KIND_ANCHOR, slot, 0, 0, ANCHOR_DUP, 7);
        rec[8..16].copy_from_slice(&u64::from(dest).to_le_bytes());
        rec.to_vec()
    };
    // Self-DUP.
    let bytes = [dup(1, 1), end(7).to_vec()].concat();
    assert_eq!(parse(&bytes, &anchor), Err(Invalid::Alias));
    // Missing destination: {1: Dup(2)} with no slot 2.
    let bytes = [dup(1, 2), end(7).to_vec()].concat();
    assert_eq!(parse(&bytes, &anchor), Err(Invalid::Alias));
    // Reciprocal cycle.
    let bytes = [dup(1, 2), dup(2, 1), end(7).to_vec()].concat();
    assert_eq!(parse(&bytes, &anchor), Err(Invalid::Alias));
    // Longer cycle through an installed-looking chain.
    let bytes = [
        record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7).to_vec(),
        dup(1, 2),
        dup(2, 3),
        dup(3, 1),
        end(7).to_vec(),
    ]
    .concat();
    assert_eq!(parse(&bytes, &anchor), Err(Invalid::Alias));
    // DUP to a failed destination.
    let bytes = [
        record(KIND_ANCHOR, 2, 0, 0, ANCHOR_FULL, 7).to_vec(),
        dup(1, 2),
        end(7).to_vec(),
    ]
    .concat();
    assert_eq!(parse(&bytes, &anchor), Err(Invalid::Alias));
    // DUP to a contested destination.
    let bytes = [
        record(KIND_ANCHOR, 2, 0, 0, ANCHOR_CONFLICT, 7).to_vec(),
        dup(1, 2),
        end(7).to_vec(),
    ]
    .concat();
    assert_eq!(parse(&bytes, &anchor), Err(Invalid::Alias));
    // DUP to a destination later downgraded by conflict.
    let bytes = [
        record(KIND_ANCHOR, 2, 0, 0, ANCHOR_OK, 7).to_vec(),
        record(KIND_ANCHOR, 2, 0, 0, ANCHOR_FULL, 7).to_vec(),
        dup(1, 2),
        end(7).to_vec(),
    ]
    .concat();
    assert_eq!(parse(&bytes, &anchor), Err(Invalid::Alias));
}

/// Valid aliases are exposed resolved to their installed root, so
/// consumers never chase chains.
#[test]
fn anchor_aliases_resolve_to_installed_root() {
    let empty = BTreeSet::new();
    let anchor = anchor_expect(&empty);
    let dup = |slot: u32, dest: u32| {
        let mut rec = record(KIND_ANCHOR, slot, 0, 0, ANCHOR_DUP, 7);
        rec[8..16].copy_from_slice(&u64::from(dest).to_le_bytes());
        rec.to_vec()
    };
    let bytes = [
        record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7).to_vec(),
        dup(2, 0),
        dup(1, 2),
        end(7).to_vec(),
    ]
    .concat();
    let run = parse(&bytes, &anchor).expect("rooted chains parse");
    assert_eq!(run.anchors.get(&0), Some(&AnchorOutcome::Ok));
    assert_eq!(run.anchors.get(&1), Some(&AnchorOutcome::Dup(0)));
    assert_eq!(run.anchors.get(&2), Some(&AnchorOutcome::Dup(0)));
    assert!(oracle_accepts(&bytes, &anchor));
    assert_run_matches_bytes(&bytes, &anchor, &run);
}

/// Out-of-range `BAD_SHAPE` diagnostics must not land in the
/// valid-slot namespace: with 4 installed slots, a `BAD_SHAPE(99)`
/// (stale mapping from a wider pass) and a saturated `BAD_SHAPE(MAX)`
/// (unrepresentable quotient) report separately, and a legitimate
/// `OK(2)` beside them stays `Ok`.
#[test]
fn outer_bad_shape_diagnostics_stay_out_of_slots() {
    let empty = BTreeSet::new();
    let anchor = anchor_expect(&empty);
    let bytes = [
        record(KIND_ANCHOR, 2, 0, 0, ANCHOR_OK, 7).to_vec(),
        record(KIND_ANCHOR, 99, 0, 0, ANCHOR_BAD_SHAPE, 7).to_vec(),
        record(KIND_ANCHOR, u32::MAX, 0, 0, ANCHOR_BAD_SHAPE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let run = parse(&bytes, &anchor).expect("outer diagnostics never fail the run");
    assert_eq!(run.anchors.get(&2), Some(&AnchorOutcome::Ok));
    assert!(
        !run.anchors.contains_key(&99),
        "BAD_SHAPE(99) must not appear as a slot outcome"
    );
    assert!(
        !run.anchors.contains_key(&u32::MAX),
        "saturated diagnostics must not appear as slot outcomes"
    );
    assert_eq!(run.outer_bad_shape, BTreeSet::from([99, u32::MAX]));
}

#[test]
fn conflicting_anchor_repeats_downgrade_the_slot() {
    let empty_scope = BTreeSet::new();
    let anchor = anchor_expect(&empty_scope);
    let bytes = [
        record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7).to_vec(),
        record(KIND_ANCHOR, 0, 0, 0, ANCHOR_FULL, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let run = parse(&bytes, &anchor).expect("anchor conflict is per-key, not run failure");
    assert_eq!(run.anchors.get(&0), Some(&AnchorOutcome::BadShape));
}

/// Independent little-endian decoders for the oracle and the
/// correspondence check. Deliberately NOT shared with the production
/// `u16_at`/`u32_at`/`u64_at` above (shift-OR instead of
/// `from_le_bytes`): a byte-order defect in one implementation cannot
/// hide inside agreement with the other, and the known-answer test
/// below pins both against literals.
fn oracle_u16_at(record: &[u8], at: usize) -> u16 {
    (record[at] as u16) | ((record[at + 1] as u16) << 8)
}

fn oracle_u32_at(record: &[u8], at: usize) -> u32 {
    (record[at] as u32)
        | ((record[at + 1] as u32) << 8)
        | ((record[at + 2] as u32) << 16)
        | ((record[at + 3] as u32) << 24)
}

fn oracle_u64_at(record: &[u8], at: usize) -> u64 {
    (record[at] as u64)
        | ((record[at + 1] as u64) << 8)
        | ((record[at + 2] as u64) << 16)
        | ((record[at + 3] as u64) << 24)
        | ((record[at + 4] as u64) << 32)
        | ((record[at + 5] as u64) << 40)
        | ((record[at + 6] as u64) << 48)
        | ((record[at + 7] as u64) << 56)
}

/// Both decoder implementations agree with known answers: byte order
/// is pinned against literals, so a byte-swap defect in either one
/// (the round-2 oracle finding) fails here instead of hiding inside
/// oracle agreement.
#[test]
fn decoders_match_known_answers() {
    let bytes: Vec<u8> = (1u8..=32).collect();
    assert_eq!(u16_at(&bytes, 0), 0x0201);
    assert_eq!(oracle_u16_at(&bytes, 0), 0x0201);
    assert_eq!(u32_at(&bytes, 0), 0x0403_0201);
    assert_eq!(oracle_u32_at(&bytes, 0), 0x0403_0201);
    assert_eq!(u64_at(&bytes, 0), 0x0807_0605_0403_0201);
    assert_eq!(oracle_u64_at(&bytes, 0), 0x0807_0605_0403_0201);
    // The finding's distinguisher: bytes 4/5 (05 06 here) land in the
    // 0x0000_0605_0000_0000 position, never swapped.
    assert_eq!(u64_at(&bytes, 0) & 0xFFFF_0000_0000, 0x0605_0000_0000);
    assert_eq!(
        oracle_u64_at(&bytes, 0) & 0xFFFF_0000_0000,
        0x0605_0000_0000
    );
    // Unaligned offsets too.
    assert_eq!(u32_at(&bytes, 5), 0x0908_0706);
    assert_eq!(oracle_u32_at(&bytes, 5), 0x0908_0706);
    assert_eq!(u64_at(&bytes, 8), 0x100F_0E0D_0C0B_0A09);
    assert_eq!(oracle_u64_at(&bytes, 8), 0x100F_0E0D_0C0B_0A09);
}

/// The two decoder implementations agree on random inputs at every
/// valid offset, so they cannot silently diverge.
#[test]
fn decoder_implementations_agree() {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..200 {
        let mut bytes = vec![0u8; 32];
        for slot in &mut bytes {
            *slot = (next() & 0xFF) as u8;
        }
        for at in 0..=30 {
            assert_eq!(u16_at(&bytes, at), oracle_u16_at(&bytes, at), "u16 at {at}");
        }
        for at in 0..=28 {
            assert_eq!(u32_at(&bytes, at), oracle_u32_at(&bytes, at), "u32 at {at}");
        }
        for at in 0..=24 {
            assert_eq!(u64_at(&bytes, at), oracle_u64_at(&bytes, at), "u64 at {at}");
        }
    }
}

/// Independent oracle: accept/reject re-derived from the contract,
/// never by calling [`parse`], and decoded with the independent
/// `oracle_*` readers above — never the production `u*_at` ones.
/// Every byte-flip and randomized mutation below must agree with it —
/// that turns "parse compares with itself" into "parse agrees with an
/// independent decision procedure". (Kept in sync with `parse` by
/// construction: any rule change must update both, and the agreement
/// tests fail otherwise.)
fn oracle_accepts(bytes: &[u8], expect: &Expect) -> bool {
    if expect.slots > ANCHOR_SLOTS {
        return false;
    }
    if expect.generation > u64::from(u32::MAX) {
        return false;
    }
    if !bytes.len().is_multiple_of(RECORD_LEN) || bytes.is_empty() {
        return false;
    }
    let records = bytes.len() / RECORD_LEN;
    // The tail must be a zero-payload END; any other END position dies
    // in the walk below.
    let tail = &bytes[(records - 1) * RECORD_LEN..records * RECORD_LEN];
    if tail[3] != KIND_END
        || oracle_u32_at(tail, 4) != 0
        || oracle_u64_at(tail, 8) != 0
        || oracle_u64_at(tail, 16) != 0
        || oracle_u32_at(tail, 24) != 0
    {
        return false;
    }
    let want_gen = expect.generation as u32;
    let mut last_tgid: Option<u32> = None;
    let mut only_tgid: Option<u32> = None;
    // In-range anchor outcomes collapse into `anchors`; out-of-range
    // BAD_SHAPE diagnostics report separately (mirrors `parse`).
    let mut raw_anchor: Vec<(u32, AnchorOutcome)> = Vec::new();
    for index in 0..records {
        let record = &bytes[index * RECORD_LEN..(index + 1) * RECORD_LEN];
        if oracle_u16_at(record, 0) != RECORD_MAGIC || record[2] != RECORD_VERSION {
            return false;
        }
        if oracle_u32_at(record, 28) != want_gen {
            return false;
        }
        let a = oracle_u32_at(record, 4);
        let start = oracle_u64_at(record, 8);
        let end = oracle_u64_at(record, 16);
        let verdict = oracle_u32_at(record, 24);
        match record[3] {
            KIND_END => {
                if index != records - 1 {
                    return false;
                }
            }
            KIND_VMA => {
                if !matches!(expect.run, RunKind::Target) {
                    return false;
                }
                if start >= end
                    || start & (page_granule() - 1) != 0
                    || end & (page_granule() - 1) != 0
                {
                    return false;
                }
                if start >= POINTER_GUARD || end >= POINTER_GUARD {
                    return false;
                }
                if verdict != VERDICT_NONE && verdict >= expect.slots {
                    return false;
                }
                if !expect.scope.contains(&a) {
                    return false;
                }
                match expect.mode {
                    RunMode::WholeSystem => {
                        if last_tgid.is_some_and(|last| a < last) {
                            return false;
                        }
                        last_tgid = Some(a);
                    }
                    RunMode::PerPid => match only_tgid {
                        None => only_tgid = Some(a),
                        Some(first) if first == a => {}
                        Some(_) => return false,
                    },
                }
            }
            KIND_ANCHOR => {
                if !matches!(expect.run, RunKind::Anchor) {
                    return false;
                }
                if start >= POINTER_GUARD || end >= POINTER_GUARD {
                    return false;
                }
                let outcome = match verdict {
                    ANCHOR_OK => {
                        (start == 0 && end == 0 && a < expect.slots).then_some(AnchorOutcome::Ok)
                    }
                    ANCHOR_DUP => (end == 0 && a < expect.slots && start < u64::from(expect.slots))
                        .then_some(AnchorOutcome::Dup(start as u32)),
                    ANCHOR_FULL => {
                        (start == 0 && end == 0 && a < expect.slots).then_some(AnchorOutcome::Full)
                    }
                    ANCHOR_BAD_SHAPE => (start == 0 && end == 0).then_some(AnchorOutcome::BadShape),
                    ANCHOR_CONFLICT => (start == 0 && end == 0 && a < expect.slots)
                        .then_some(AnchorOutcome::Conflict),
                    _ => None,
                };
                match outcome {
                    Some(mapped) => {
                        // Out-of-range shape diagnostics bypass the
                        // slot namespace exactly like `parse` routes.
                        if mapped != AnchorOutcome::BadShape || a < expect.slots {
                            raw_anchor.push((a, mapped));
                        }
                    }
                    None => return false,
                }
            }
            _ => return false,
        }
    }
    // Alias validation after all conflicts, mirroring `parse`.
    if matches!(expect.run, RunKind::Anchor) && oracle_collapsed_anchors(&raw_anchor).is_none() {
        return false;
    }
    true
}

/// Test-side alias collapse + resolution (shared by the oracle and
/// the correspondence check; independent of `resolve_anchor_root`):
/// collapse each slot's raw outcomes (mixed repeats downgrade), then
/// resolve every `Dup` to its installed root. `None` rejects the run:
/// self-reference, cycles, and missing/failed destinations.
fn oracle_collapsed_anchors(raw: &[(u32, AnchorOutcome)]) -> Option<BTreeMap<u32, AnchorOutcome>> {
    let mut per_slot: BTreeMap<u32, Vec<AnchorOutcome>> = BTreeMap::new();
    for (slot, outcome) in raw {
        per_slot.entry(*slot).or_default().push(*outcome);
    }
    let mut collapsed = BTreeMap::new();
    for (slot, outcomes) in &per_slot {
        let first = outcomes[0];
        if outcomes.iter().all(|one| *one == first) {
            collapsed.insert(*slot, first);
        } else {
            collapsed.insert(*slot, AnchorOutcome::BadShape);
        }
    }
    let slots: Vec<u32> = collapsed.keys().copied().collect();
    for slot in slots {
        if !matches!(collapsed[&slot], AnchorOutcome::Dup(_)) {
            continue;
        }
        let mut visited = Vec::new();
        let mut at = slot;
        let root = loop {
            if visited.contains(&at) || visited.len() > collapsed.len() {
                return None;
            }
            visited.push(at);
            match collapsed.get(&at) {
                Some(AnchorOutcome::Dup(next)) => {
                    if *next == at {
                        return None;
                    }
                    at = *next;
                }
                Some(AnchorOutcome::Ok) => break at,
                _ => return None,
            }
        };
        collapsed.insert(slot, AnchorOutcome::Dup(root));
    }
    Some(collapsed)
}

/// Correspondence check: an accepted `Run` must match the raw bytes it
/// was parsed from — every parsed entry traces to raw record(s) with
/// the correctly-mapped verdict, demotions trace to genuine raw
/// conflicts, and nothing is invented. Never calls [`parse`], and
/// decodes with the independent `oracle_*` readers (so a production
/// decoder defect shows up as parsed-vs-raw mismatch, not agreement).
fn assert_run_matches_bytes(bytes: &[u8], expect: &Expect, run: &Run) {
    let records = bytes.len() / RECORD_LEN;
    let mut raw_vma: Vec<(u32, u64, u64, TargetVerdict)> = Vec::new();
    let mut raw_anchor: Vec<(u32, AnchorOutcome)> = Vec::new();
    for index in 0..records {
        let record = &bytes[index * RECORD_LEN..(index + 1) * RECORD_LEN];
        let a = oracle_u32_at(record, 4);
        let start = oracle_u64_at(record, 8);
        let end = oracle_u64_at(record, 16);
        let verdict = oracle_u32_at(record, 24);
        match record[3] {
            KIND_VMA => {
                let mapped = if verdict == VERDICT_NONE {
                    TargetVerdict::Unmatched
                } else {
                    TargetVerdict::Slot(verdict)
                };
                raw_vma.push((a, start, end, mapped));
            }
            KIND_ANCHOR => {
                let mapped = match verdict {
                    ANCHOR_OK => AnchorOutcome::Ok,
                    ANCHOR_DUP => AnchorOutcome::Dup(start as u32),
                    ANCHOR_FULL => AnchorOutcome::Full,
                    ANCHOR_BAD_SHAPE => AnchorOutcome::BadShape,
                    _ => AnchorOutcome::Conflict,
                };
                raw_anchor.push((a, mapped));
            }
            _ => {}
        }
    }
    match expect.run {
        RunKind::Target => {
            assert!(
                run.anchors.is_empty(),
                "target runs carry no anchor outcomes"
            );
            assert!(
                run.outer_bad_shape.is_empty(),
                "target runs carry no anchor diagnostics"
            );
            // Every parsed entry traces to identical raw record(s), and
            // no raw record for a kept pid disagrees with it.
            for (pid, ranges) in &run.by_pid {
                assert!(
                    !run.demoted_pids.contains(pid),
                    "kept pid {pid} must not be demoted"
                );
                for (range, verdict) in ranges {
                    let mut sources = 0;
                    for (a, start, end, mapped) in &raw_vma {
                        if a == pid && (*start, *end) == *range {
                            assert_eq!(
                                mapped, verdict,
                                "parsed verdict for {pid}:{range:?} must match its raw records"
                            );
                            sources += 1;
                        }
                    }
                    assert!(sources > 0, "parsed {pid}:{range:?} invents no raw record");
                }
            }
            // Every demotion traces to a genuine raw conflict, and every
            // raw record is either reflected or its pid demoted.
            for pid in &run.demoted_pids {
                assert!(
                    !run.by_pid.contains_key(pid),
                    "demoted pid {pid} keeps no records"
                );
                let mut conflict = false;
                for i in 0..raw_vma.len() {
                    for j in 0..raw_vma.len() {
                        if raw_vma[i].0 == *pid
                            && raw_vma[j].0 == *pid
                            && (raw_vma[i].1, raw_vma[i].2) == (raw_vma[j].1, raw_vma[j].2)
                            && raw_vma[i].3 != raw_vma[j].3
                        {
                            conflict = true;
                        }
                    }
                }
                assert!(conflict, "demoted pid {pid} needs a genuine raw conflict");
            }
            for (a, start, end, mapped) in &raw_vma {
                if run.demoted_pids.contains(a) {
                    continue;
                }
                assert_eq!(
                    run.by_pid
                        .get(a)
                        .and_then(|ranges| ranges.get(&(*start, *end))),
                    Some(mapped),
                    "raw record {a}:({start}, {end}) must be reflected when kept"
                );
            }
        }
        RunKind::Anchor => {
            assert!(
                run.by_pid.is_empty(),
                "anchor runs carry no target verdicts"
            );
            assert!(run.demoted_pids.is_empty(), "anchor runs demote nothing");
            let mut in_range = Vec::new();
            let mut outer = BTreeSet::new();
            for (slot, outcome) in &raw_anchor {
                if *outcome == AnchorOutcome::BadShape && *slot >= expect.slots {
                    outer.insert(*slot);
                } else {
                    in_range.push((*slot, *outcome));
                }
            }
            let expected =
                oracle_collapsed_anchors(&in_range).expect("accepted runs collapse and resolve");
            assert_eq!(
                run.anchors, expected,
                "parsed anchors must equal collapsed+resolved raw outcomes"
            );
            assert_eq!(
                run.outer_bad_shape, outer,
                "parsed outer diagnostics must match out-of-range raw records"
            );
        }
    }
}

/// The design's byte-flip property, stated precisely. The literal "same
/// `Run` or `Invalid`" holds for the END-only stream: it carries no
/// payload byte whose flip stays valid, so this test pins all 32 × 255
/// flips exhaustively. Payload streams cannot satisfy the literal form
/// (an in-range verdict flip yields a *different* valid `Run`), so the
/// companion test below pins no-panic plus determinism there instead.
/// Both tests additionally pin oracle agreement plus parsed-bytes
/// correspondence on every flip.
#[test]
fn every_byte_flip_of_end_only_is_same_or_invalid() {
    let scope = BTreeSet::new();
    let expect = target_expect(&scope);
    let bytes = end(7).to_vec();
    let baseline = parse(&bytes, &expect).expect("END-only parses");
    let mut same = 0u32;
    let mut invalid = 0u32;
    for at in 0..bytes.len() {
        for value in 0..=255u8 {
            if value == bytes[at] {
                continue;
            }
            let mut flipped = bytes.clone();
            flipped[at] = value;
            match parse(&flipped, &expect) {
                Ok(run) => {
                    assert_eq!(
                        run, baseline,
                        "flip at {at} to {value:#x} must not change the run"
                    );
                    assert!(
                        oracle_accepts(&flipped, &expect),
                        "oracle must agree: flip at {at} to {value:#x} accepted"
                    );
                    assert_run_matches_bytes(&flipped, &expect, &run);
                    same += 1;
                }
                Err(_) => {
                    assert!(
                        !oracle_accepts(&flipped, &expect),
                        "oracle must agree: flip at {at} to {value:#x} rejected"
                    );
                    invalid += 1;
                }
            }
        }
    }
    assert_eq!(same + invalid, 32 * 255);
    assert!(invalid > 0, "flips must invalidate sometimes");
}

/// Payload-stream flips never panic and parse deterministically: any two
/// parses of the same flipped bytes agree. Every flip additionally pins
/// oracle agreement (rejection assertions for structural mutations via
/// the independent decision procedure) plus parsed-bytes correspondence
/// for accepted streams.
#[test]
fn every_byte_flip_of_payload_streams_is_panic_free_and_deterministic() {
    let scope: BTreeSet<u32> = [100, 200].into_iter().collect();
    let target = target_expect(&scope);
    let target_bytes = [
        record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7).to_vec(),
        record(KIND_VMA, 200, 0x5000, 0x6000, VERDICT_NONE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let empty_scope = BTreeSet::new();
    let anchor = anchor_expect(&empty_scope);
    let anchor_bytes = [
        record(KIND_ANCHOR, 0, 0, 0, ANCHOR_OK, 7).to_vec(),
        record(KIND_ANCHOR, 3, 0, 0, ANCHOR_BAD_SHAPE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    for (bytes, expect) in [(&target_bytes, &target), (&anchor_bytes, &anchor)] {
        for at in 0..bytes.len() {
            for value in 0..=255u8 {
                if value == bytes[at] {
                    continue;
                }
                let mut flipped = bytes.clone();
                flipped[at] = value;
                let first = parse(&flipped, expect);
                let second = parse(&flipped, expect);
                assert_eq!(
                    first, second,
                    "flip at {at} to {value:#x} parses deterministically"
                );
                assert_eq!(
                    first.is_ok(),
                    oracle_accepts(&flipped, expect),
                    "flip at {at} to {value:#x} must agree with the oracle"
                );
                if let Ok(run) = first {
                    assert_run_matches_bytes(&flipped, expect, &run);
                }
            }
        }
    }
}

/// Randomized mutations never panic, and every outcome agrees with
/// the oracle (accepted streams additionally match their raw bytes).
#[test]
fn randomized_mutations_never_panic() {
    // Small xorshift; deterministic seed, no RNG dependency.
    let mut state = 0x243F_6A88_85A3_0B09u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let scope: BTreeSet<u32> = [100].into_iter().collect();
    let expect = target_expect(&scope);
    let seed = [
        record(KIND_VMA, 100, 0x1000, 0x9000, 2, 7).to_vec(),
        record(KIND_VMA, 100, 0xA000, 0xB000, VERDICT_NONE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    for _ in 0..5_000 {
        let mut bytes = seed.clone();
        let flips = 1 + (next() % 5) as usize;
        for _ in 0..flips {
            let at = (next() % bytes.len() as u64) as usize;
            bytes[at] = (next() & 0xFF) as u8;
        }
        let parsed = parse(&bytes, &expect);
        assert_eq!(
            parsed.is_ok(),
            oracle_accepts(&bytes, &expect),
            "randomized mutation must agree with the oracle"
        );
        if let Ok(run) = parsed {
            assert_run_matches_bytes(&bytes, &expect, &run);
        }
    }
    // Truncated and overlong inputs too.
    for len in 0..seed.len() + 64 {
        let cut = &seed[..len.min(seed.len())];
        assert_eq!(
            parse(cut, &expect).is_ok(),
            oracle_accepts(cut, &expect),
            "truncation to {len} bytes must agree with the oracle"
        );
        let mut long = seed.clone();
        long.extend(std::iter::repeat_n(0xA5, len.saturating_sub(seed.len())));
        assert_eq!(
            parse(&long, &expect).is_ok(),
            oracle_accepts(&long, &expect),
            "extension to {} bytes must agree with the oracle",
            long.len()
        );
    }
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe()");
    // SAFETY: `pipe()` returned two new owned fds.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn write_all(fd: BorrowedFd<'_>, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: `write()` reads at most `bytes.len()` bytes from `bytes`.
        let wrote = unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        assert!(wrote > 0, "pipe write");
        bytes = &bytes[wrote as usize..];
    }
}

#[test]
fn reader_drains_chunks_to_eof() {
    let (read_end, write_end) = pipe();
    let payload = [
        record(KIND_VMA, 100, 0x1000, 0x2000, 3, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    write_all(write_end.as_fd(), &payload[..40]);
    write_all(write_end.as_fd(), &payload[40..]);
    drop(write_end);
    let out = read_run(
        read_end.as_fd(),
        Instant::now() + Duration::from_secs(60),
        1 << 20,
    )
    .expect("drain to EOF");
    assert_eq!(out, payload);
}

#[test]
fn reader_treats_eagain_as_retry_not_eof() {
    let (read_end, write_end) = pipe();
    // Nonblocking read end: empty reads fail `EAGAIN` until the writer
    // delivers, then EOF when the writer closes.
    let flags = unsafe { libc::fcntl(read_end.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "getfl");
    assert_eq!(
        unsafe {
            libc::fcntl(
                read_end.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0,
        "nonblock"
    );
    let payload = [
        record(KIND_VMA, 100, 0x1000, 0x2000, VERDICT_NONE, 7).to_vec(),
        end(7).to_vec(),
    ]
    .concat();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        write_all(write_end.as_fd(), &payload);
    });
    let out = read_run(
        read_end.as_fd(),
        Instant::now() + Duration::from_secs(10),
        1 << 20,
    )
    .expect("EAGAIN must retry until data, not return EOF early");
    writer.join().expect("writer thread");
    assert_eq!(out.len(), 2 * RECORD_LEN);
}

/// EOF arriving after the deadline must fail, not succeed: the
/// blocking read below sleeps past the deadline (uninterruptible) and
/// then delivers EOF with no data. The reader must reject the
/// overdue empty result instead of returning `Ok`.
#[test]
fn reader_eof_after_deadline_is_rejected() {
    let (read_end, write_end) = pipe();
    let deadline = Instant::now() + Duration::from_millis(50);
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(write_end);
    });
    assert_eq!(
        read_run(read_end.as_fd(), deadline, 1 << 20),
        Err(ReadError::Deadline),
        "EOF past the deadline must fail the run"
    );
    writer.join().expect("writer thread");
}

#[test]
fn reader_deadline_and_cap_fail_closed() {
    let (read_end, write_end) = pipe();
    let flags = unsafe { libc::fcntl(read_end.as_raw_fd(), libc::F_GETFL) };
    assert_eq!(
        unsafe {
            libc::fcntl(
                read_end.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0,
        "nonblock"
    );
    // No writer activity: EAGAIN spins until the (already past) deadline.
    let _held = write_end;
    assert_eq!(
        read_run(read_end.as_fd(), Instant::now(), 1 << 20),
        Err(ReadError::Deadline)
    );
    // A future deadline is reached through repeated retries, not just
    // observed already-expired: the spin below must terminate at the
    // deadline with no data delivered.
    let (read_end, write_end) = pipe();
    let flags = unsafe { libc::fcntl(read_end.as_raw_fd(), libc::F_GETFL) };
    assert_eq!(
        unsafe {
            libc::fcntl(
                read_end.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0,
        "nonblock"
    );
    let _held = write_end;
    let before = Instant::now();
    assert_eq!(
        read_run(
            read_end.as_fd(),
            before + Duration::from_millis(100),
            1 << 20
        ),
        Err(ReadError::Deadline)
    );
    assert!(
        before.elapsed() >= Duration::from_millis(100),
        "the retry spin must last until the deadline"
    );
    // A stream past the cap fails even with a live deadline.
    let (read_end, write_end) = pipe();
    let payload = [end(7).to_vec(), end(7).to_vec()].concat();
    write_all(write_end.as_fd(), &payload);
    drop(write_end);
    assert_eq!(
        read_run(
            read_end.as_fd(),
            Instant::now() + Duration::from_secs(60),
            RECORD_LEN
        ),
        Err(ReadError::TooLarge)
    );
}

/// Scripted reader for `drive_read_run`: yields each outcome in order,
/// filling the chunk on byte outcomes.
fn scripted_read(script: Vec<ScriptOutcome>) -> impl FnMut(&mut [u8]) -> ReadOutcome {
    let mut script = script.into_iter();
    move |buf: &mut [u8]| match script.next().expect("scripted read") {
        ScriptOutcome::Bytes(data) => {
            buf[..data.len()].copy_from_slice(&data);
            ReadOutcome::Bytes(data.len())
        }
        ScriptOutcome::Eof => ReadOutcome::Eof,
        ScriptOutcome::Again => ReadOutcome::Again,
        ScriptOutcome::Intr => ReadOutcome::Intr,
        ScriptOutcome::Errno(errno) => ReadOutcome::Errno(errno),
    }
}

#[derive(Debug, Clone)]
enum ScriptOutcome {
    Bytes(Vec<u8>),
    Eof,
    Again,
    Intr,
    Errno(i32),
}

fn drive_scripted(
    script: Vec<ScriptOutcome>,
    deadline: Instant,
    max_bytes: usize,
) -> (Result<Vec<u8>, ReadError>, u64) {
    let mut chunk = [0u8; READ_BUF_LEN];
    drive_read_run(&mut chunk, &mut scripted_read(script), deadline, max_bytes)
}

/// WU-13 P-C phase 2 reader contract: the loop continues on
/// EAGAIN×3 then EOF, counting exactly three resumptions.
#[test]
fn drive_continues_on_eagain_thrice_then_eof() {
    use ScriptOutcome::*;
    let (result, resumptions) = drive_scripted(
        vec![Again, Again, Again, Eof],
        Instant::now() + Duration::from_secs(60),
        1 << 20,
    );
    assert_eq!(result, Ok(Vec::new()));
    assert_eq!(resumptions, 3);
}

#[test]
fn drive_resumes_intr_without_counting_and_caps_bytes() {
    use ScriptOutcome::*;
    // EINTR resumes silently; bytes accumulate; the cap still bites.
    let (result, resumptions) = drive_scripted(
        vec![Intr, Bytes(vec![1, 2]), Intr, Eof],
        Instant::now() + Duration::from_secs(60),
        1 << 20,
    );
    assert_eq!(result, Ok(vec![1, 2]));
    assert_eq!(resumptions, 0);
    let (result, _) = drive_scripted(
        vec![Bytes(vec![1, 2, 3]), Eof],
        Instant::now() + Duration::from_secs(60),
        2,
    );
    assert_eq!(result, Err(ReadError::TooLarge));
    // Any other errno fails the run outright.
    let (result, resumptions) = drive_scripted(
        vec![Again, Errno(libc::EIO)],
        Instant::now() + Duration::from_secs(60),
        1 << 20,
    );
    assert_eq!(result, Err(ReadError::Errno(libc::EIO)));
    assert_eq!(resumptions, 1);
}

#[test]
fn drive_rejects_overdue_results() {
    use ScriptOutcome::*;
    // An already-past deadline fails before the first read.
    let (result, _) = drive_scripted(vec![Eof], Instant::now(), 1 << 20);
    assert_eq!(result, Err(ReadError::Deadline));
    // Data past the deadline fails too.
    let (result, _) = drive_scripted(vec![Bytes(vec![9]), Eof], Instant::now(), 1 << 20);
    assert_eq!(result, Err(ReadError::Deadline));
}

#[test]
fn counted_reader_counts_live_eagains() {
    use std::os::unix::io::AsRawFd as _;
    // Nonblocking read end: empty reads fail `EAGAIN` until the writer
    // delivers; the count is positive but scheduling-dependent.
    let (read_end, write_end) = pipe();
    let flags = unsafe { libc::fcntl(read_end.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "getfl");
    assert_eq!(
        unsafe {
            libc::fcntl(
                read_end.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0,
        "nonblock"
    );
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        write_all(write_end.as_fd(), b"xy");
    });
    let (result, resumptions) = read_run_counted(
        read_end.as_fd(),
        Instant::now() + Duration::from_secs(10),
        1 << 20,
    );
    writer.join().expect("writer thread");
    assert_eq!(result.expect("drain").as_slice(), b"xy");
    assert!(resumptions >= 1, "live EAGAINs counted");
}

#[test]
fn uapi_layouts_match_f6() {
    use std::mem::offset_of;
    assert_eq!(size_of::<IterLinkInfo>(), 16);
    assert_eq!(offset_of!(IterLinkInfo, tid), 0);
    assert_eq!(offset_of!(IterLinkInfo, pid), 4);
    assert_eq!(offset_of!(IterLinkInfo, pid_fd), 8);
    assert_eq!(BPF_LINK_CREATE, 28);
    assert_eq!(BPF_ITER_CREATE, 33);
    assert_eq!(BPF_MAP_CREATE, 0);
    assert_eq!(BPF_MAP_UPDATE_ELEM, 2);
    assert_eq!(BPF_MAP_DELETE_ELEM, 3);
    assert_eq!(BPF_OBJ_GET_INFO_BY_FD, 15);
    assert_eq!(BPF_MAP_TYPE_HASH, 1);
    assert_eq!(BPF_MAP_TYPE_ARRAY, 2);
    assert_eq!(BPF_TRACE_ITER, 28);
    assert_eq!(BPF_F_WRONLY, 16);
    assert_eq!(BPF_F_MMAPABLE, 1024);
    assert_eq!(size_of::<LinkCreateAttr>(), 32);
    assert_eq!(offset_of!(LinkCreateAttr, iter_info), 16);
    assert_eq!(offset_of!(LinkCreateAttr, iter_info_len), 24);
    assert_eq!(size_of::<IterCreateAttr>(), 8);
    assert_eq!(size_of::<MapElemAttr>(), 32);
    assert_eq!(offset_of!(MapElemAttr, key), 8);
    assert_eq!(offset_of!(MapElemAttr, value), 16);
    assert_eq!(offset_of!(MapElemAttr, flags), 24);
    assert_eq!(size_of::<ObjGetInfoAttr>(), 16);
    assert_eq!(offset_of!(ObjGetInfoAttr, bpf_fd), 0);
    assert_eq!(offset_of!(ObjGetInfoAttr, info_len), 4);
    assert_eq!(offset_of!(ObjGetInfoAttr, info), 8);
    assert_eq!(size_of::<MapInfoPrefix>(), 24);
    assert_eq!(offset_of!(MapInfoPrefix, key_size), 8);
    assert_eq!(offset_of!(MapInfoPrefix, value_size), 12);
    assert_eq!(offset_of!(MapInfoPrefix, max_entries), 16);
    assert_eq!(offset_of!(MapInfoPrefix, map_flags), 20);
    // The syscall number comes from libc, not a hardcoded copy.
    #[cfg(target_arch = "x86_64")]
    assert_eq!(libc::SYS_bpf as u32, 321);
    #[cfg(target_arch = "aarch64")]
    assert_eq!(libc::SYS_bpf as u32, 280);
}

/// The Rust ABI constants must equal the `#define`s in
/// `crates/ebpf/native/vma_identity.h`; the C compiler pins the struct
/// shapes with `_Static_assert`, this test pins the shared scalars.
#[test]
fn c_header_records_match() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let header = std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.h"))
        .expect("read vma_identity.h");
    let define = |name: &str| -> String {
        header
            .lines()
            .find_map(|line| {
                let rest = line.strip_prefix("#define")?.trim();
                let (key, value) = rest.split_once(char::is_whitespace)?;
                (key == name).then(|| value.trim().to_string())
            })
            .unwrap_or_else(|| panic!("{name} missing from vma_identity.h"))
    };
    let digits = |name: &str| {
        define(name)
            .trim_end_matches(['U', 'u', 'L', 'l'])
            .to_string()
    };
    let hex = |name: &str| {
        let value = digits(name);
        u64::from_str_radix(value.trim_start_matches("0x").trim_start_matches("0X"), 16)
            .unwrap_or_else(|_| panic!("{name}={value} is not hex"))
    };
    let dec = |name: &str| {
        let value = digits(name);
        value
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("{name}={value} is not a number"))
    };
    assert_eq!(hex("P11_IDENT_MAGIC"), u64::from(RECORD_MAGIC));
    assert_eq!(dec("P11_IDENT_VERSION"), u64::from(RECORD_VERSION));
    assert_eq!(dec("P11_IDENT_RECORD_LEN"), RECORD_LEN as u64);
    assert_eq!(dec("P11_IDENT_KIND_VMA"), u64::from(KIND_VMA));
    assert_eq!(dec("P11_IDENT_KIND_ANCHOR"), u64::from(KIND_ANCHOR));
    assert_eq!(dec("P11_IDENT_KIND_END"), u64::from(KIND_END));
    assert_eq!(hex("P11_IDENT_NONE"), u64::from(VERDICT_NONE));
    assert_eq!(dec("P11_IDENT_ANCHOR_OK"), u64::from(ANCHOR_OK));
    assert_eq!(dec("P11_IDENT_ANCHOR_DUP"), u64::from(ANCHOR_DUP));
    assert_eq!(dec("P11_IDENT_ANCHOR_FULL"), u64::from(ANCHOR_FULL));
    assert_eq!(
        dec("P11_IDENT_ANCHOR_BAD_SHAPE"),
        u64::from(ANCHOR_BAD_SHAPE)
    );
    assert_eq!(dec("P11_IDENT_ANCHOR_CONFLICT"), u64::from(ANCHOR_CONFLICT));
    assert_eq!(dec("P11_IDENT_ANCHOR_SLOTS"), u64::from(ANCHOR_SLOTS));
    // The header pins the x86-64 compile-time geometry the x86
    // identity object folds in; the aarch64 build derives stride/
    // page from the installed config instead (see vma_identity.h).
    assert_eq!(dec("P11_IDENT_ANCHOR_STRIDE"), 8192);
    assert_eq!(dec("P11_IDENT_PAGE"), 4096);
    // Header-internal shape on every host, and on x86-64 the Rust
    // geometry must agree with the header literals (a Rust/C stride
    // mismatch fails here; on aarch64 the header constants are the
    // unused x86 fallback, so only the internal shape is pinned).
    assert_eq!(dec("P11_IDENT_ANCHOR_STRIDE"), 2 * dec("P11_IDENT_PAGE"));
    #[cfg(target_arch = "x86_64")]
    {
        assert_eq!(dec("P11_IDENT_ANCHOR_STRIDE"), anchor_stride());
        assert_eq!(dec("P11_IDENT_PAGE"), page_granule());
    }
    assert_eq!(dec("P11_IDENT_SCOPE_WORDS"), SCOPE_WORDS as u64);
    assert_eq!(dec("P11_IDENT_F_WRONLY"), 16);
    assert_eq!(dec("P11_IDENT_F_MMAPABLE"), 1024);
}

/// Structural I6: `AnchorMaps` implements no leak trait — no
/// `Debug`, no `Display`, no `Serialize`, however derived, manual, or
/// renamed. Ambiguity-based negative assertions: if the handle
/// implemented the probed trait, both impls below would apply and this
/// function would fail to compile. (Liveness is proven by experiment:
/// adding any of these impls breaks the build; see the round-1 report.)
#[test]
fn anchor_maps_implements_no_leak_traits() {
    struct Probe;
    trait AmbiguousIfDebug<T> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfDebug<()> for T {}
    impl<T: ?Sized + std::fmt::Debug> AmbiguousIfDebug<Probe> for T {}
    <AnchorMaps as AmbiguousIfDebug<_>>::probe();

    trait AmbiguousIfDisplay<T> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfDisplay<()> for T {}
    impl<T: ?Sized + std::fmt::Display> AmbiguousIfDisplay<Probe> for T {}
    <AnchorMaps as AmbiguousIfDisplay<_>>::probe();

    trait AmbiguousIfSerialize<T> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
    impl<T: ?Sized + serde::Serialize> AmbiguousIfSerialize<Probe> for T {}
    <AnchorMaps as AmbiguousIfSerialize<_>>::probe();
}

/// Whether `text` mentions `word` as a whole C identifier — `addr`
/// matches `addr` and `*addr`, never `my_addr`.
fn mentions_word(text: &str, word: &str) -> bool {
    let mut rest = text;
    while let Some(found) = rest.find(word) {
        let boundary = |side: Option<char>| side.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let before = rest[..found].chars().next_back();
        let after = rest[found + word.len()..].chars().next();
        if boundary(before) && boundary(after) {
            return true;
        }
        rest = &rest[found + word.len()..];
    }
    false
}

/// Byte index of a plain or compound `=` assignment in `code` (`=`,
/// `+=`, `<<=` … count; `==`, `!=`, `<=`, `>=` never do), or `None`.
/// `<<=`/`>>=` assign (the `=` follows a second shift chevron);
/// `<=`/`>=` compare.
fn find_assignment(code: &str) -> Option<usize> {
    let bytes = code.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'=' {
            let prev = if index > 0 { bytes[index - 1] } else { b' ' };
            let prev_prev = if index > 1 { bytes[index - 2] } else { b' ' };
            let next = bytes.get(index + 1).copied().unwrap_or(b' ');
            if next == b'=' || prev == b'=' || prev == b'!' {
                // `==`, `!=`: never an assignment.
            } else if prev == b'<' || prev == b'>' {
                // `<<=` / `>>=` assign; `<=` / `>=` compare.
                if prev_prev == prev {
                    return Some(index);
                }
            } else {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

/// Remove `&ident` (address-of) tokens from `expr`, never binary
/// `&` (bitwise and) or `&&` (logical and):
/// `p11_map_lookup(&anchors, &addr)` passes stack pointers as keys,
/// not the inode address itself, so the result is not inode-derived
/// — while `~0ULL & addr` computes with the address and stays
/// tainted. A `&` is address-of only in unary position (expression
/// start, or after `(`, `,`, `=`, or another operator — never after
/// an operand: identifier, number, `)`, `]`, a second `&`, or a
/// postfix `++`/`--`), with an identifier after it (whitespace
/// allowed).
fn strip_address_of(expr: &str) -> String {
    let chars: Vec<char> = expr.chars().collect();
    let mut out = String::with_capacity(expr.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '&' && chars.get(index + 1) != Some(&'&') {
            let mut back = index;
            while back > 0 && chars[back - 1].is_whitespace() {
                back -= 1;
            }
            let prev = if back > 0 {
                Some(chars[back - 1])
            } else {
                None
            };
            // A trailing `++`/`--` is a postfix operand (`mask-- &
            // addr` computes with the address), never a unary slot.
            let postfix = prev.is_some_and(|c| {
                (c == '+' || c == '-')
                    && back
                        .checked_sub(2)
                        .and_then(|at| chars.get(at))
                        .is_some_and(|before| *before == c)
            });
            let unary = !postfix
                && prev.is_none_or(|c| {
                    !(c.is_alphanumeric() || c == '_' || c == ')' || c == ']' || c == '&')
                });
            let mut fwd = index + 1;
            while fwd < chars.len() && chars[fwd].is_whitespace() {
                fwd += 1;
            }
            let next_ident = chars
                .get(fwd)
                .is_some_and(|c| c.is_alphabetic() || *c == '_');
            if unary && next_ident {
                let mut end = fwd + 1;
                while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '_') {
                    end += 1;
                }
                index = end;
                out.push(' ');
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

fn expr_is_tainted(expr: &str, tainted: &BTreeSet<String>) -> bool {
    let value = strip_address_of(expr);
    tainted.iter().any(|var| mentions_word(&value, var))
}

/// Strip C block comments (`/*…*/`, multi-line aware), line comments
/// (`//…`), and string/char literal contents from `text`, blanking
/// them to spaces (newlines kept) so byte offsets and line numbers
/// survive. What remains is code shape. A single lexer pass keeps
/// comment markers inside strings (and vice versa) from confusing
/// each other. C block comments do not nest. A char literal keeps a
/// `0` placeholder operand (same length): without it `-'x' & addr`
/// would blank into a false unary-`&` shape and lose its taint.
/// Before all of that, translation phase 2 runs file-wide: a
/// backslash immediately before a newline is deleted (operands,
/// comments, and strings alike), so `mask-\<newline>-` reads as
/// the `mask--` operand the compiler sees. Spliced lines merge --
/// line numbers past a splice differ from the raw text, exactly as
/// they do for the compiler.
/// Translation phase 2, single-pass (sol-F2 fix-forward): a
/// backslash immediately before a newline (`\n` or `\r\n`) is
/// deleted with the newline, scanning strictly left to right.
/// Already-emitted chars are never rescanned, so a `\\`+CRLF+LF
/// sequence cannot cascade the way chained `replace` calls did
/// (which commented out a live statement — silence on
/// compiler-valid code). Byte-level: only ASCII is removed.
fn unsplice_phase2(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            if bytes.get(index + 1) == Some(&b'\n') {
                index += 2;
                continue;
            }
            if bytes.get(index + 1) == Some(&b'\r') && bytes.get(index + 2) == Some(&b'\n') {
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    out
}

fn strip_c_noise(text: &str) -> String {
    let spliced = unsplice_phase2(text.as_bytes());
    let bytes = spliced.as_slice();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied().unwrap_or(0);
        if byte == b'/' && next == b'/' {
            while index < bytes.len() && bytes[index] != b'\n' {
                out.push(b' ');
                index += 1;
            }
            continue;
        }
        if byte == b'/' && next == b'*' {
            out.push(b' ');
            out.push(b' ');
            index += 2;
            while index < bytes.len()
                && !(bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/'))
            {
                out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                index += 1;
            }
            if index < bytes.len() {
                out.push(b' ');
                out.push(b' ');
                index += 2;
            }
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            let quote = byte;
            // A char literal is an operand: keep a `0` placeholder
            // so neighbors still read operand-shaped after blanking.
            out.push(if quote == b'\'' { b'0' } else { b' ' });
            index += 1;
            while index < bytes.len() && bytes[index] != quote {
                if bytes[index] == b'\\' {
                    out.push(b' ');
                    index += 1;
                    if index < bytes.len() {
                        out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                        index += 1;
                    }
                    continue;
                }
                out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                index += 1;
            }
            if index < bytes.len() {
                out.push(b' ');
                index += 1;
            }
            continue;
        }
        out.push(byte);
        index += 1;
    }
    String::from_utf8(out).expect("blanking keeps UTF-8 boundaries")
}

/// Whether `name` is a plain C variable name (no operators, no member
/// access, no dereference).
fn is_plain_c_var(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Strip one fully-wrapping paren pair from `text` (`(x)` → `x`,
/// `((x))` → `(x)`), or return it unchanged. Only strips when the
/// open paren at index 0 matches the final close — `(a) + (b)`
/// stays put. Callers loop for nested pairs.
fn strip_wrapping_parens(text: &str) -> &str {
    let bytes = text.as_bytes();
    if bytes.first() != Some(&b'(') || bytes.last() != Some(&b')') {
        return text;
    }
    let mut depth = 0i32;
    for (offset, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return if offset == bytes.len() - 1 {
                        &text[1..bytes.len() - 1]
                    } else {
                        text
                    };
                }
            }
            _ => {}
        }
    }
    text
}

/// Audit one C function body: no `emit(...)` argument (checked at its
/// call site, against the taint set at that point) carries an
/// inode-derived value, and no `record.<field>` store takes one.
/// Taint sources (sticky, never cleared): `addr` (the inode pointer),
/// `old` (the slot cell's stored address), `f_inode` (the inode field
/// itself). Transfers (assignments across intermediates, `P11_READ`
/// as `dst = src`) and emit checks run in chunk-offset order over
/// `;`-separated statements, so same-line (`start = addr;
/// emit(...)`) and split-line (`start =` / `addr;`) layouts taint
/// before the check; plain `=` with a clean rhs clears non-source
/// variables, whose value was replaced, while compound `<op>=` keeps
/// taint when either side is tainted (it reads the old value).
/// Through-deref stores (`*p = …`, including paren-wrapped
/// `(*p)` / `*(...)` and unbraced-control-prefixed `if (...) *p`
/// spellings) of tainted values fail unless the statement is the
/// exact bookkeeping allowlist (`*slot_cell = addr`); `record.*`
/// stores (bare or paren-wrapped) feed `seq_write` and are
/// checked; `p.f`, `p->f`, `a[i]` stores stay map/struct writes
/// outside the envelope (with wrapper functions and
/// inter-procedural flows -- all pin-backstopped; see the test
/// docs).
fn audit_c_chunk(chunk: &str, path: &str) -> Result<(), String> {
    const SOURCES: [&str; 3] = ["addr", "old", "f_inode"];
    // The only through-deref store of a tainted value the audit
    // allows, exactly: `*slot_cell = addr` installs the slot's
    // observed address into the kernel map (never into a record).
    // Compared on trimmed statement text — reformatting the line
    // fails loudly.
    const DEREF_ALLOWLIST: [&str; 1] = ["*slot_cell = addr"];
    let clean = strip_c_noise(chunk);
    let bytes = clean.as_bytes();
    // Every `emit(` call's byte range and argument text, balanced
    // across wrapped lines. (The `emit` definition itself matches
    // too; its parameter list carries no tainted value.)
    let mut calls: Vec<(usize, usize, String)> = Vec::new();
    let mut at = 0;
    while let Some(found) = clean[at..].find("emit(") {
        let start = at + found;
        let mut depth = 0usize;
        let mut end = None;
        for (offset, byte) in bytes[start..].iter().enumerate() {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = end else {
            return Err(format!("{path}: unbalanced emit( in chunk"));
        };
        calls.push((start, close, clean[start..=close].to_string()));
        at = close + 1;
    }
    let in_call = |offset: usize| calls.iter().any(|(s, e, _)| offset > *s && offset < *e);
    // Statements at paren-depth-0 `;` (a `for (;;)` header never
    // splits), each with its chunk offset.
    let mut statements: Vec<(usize, &str)> = Vec::new();
    let mut depth = 0i32;
    let mut stmt_start = 0;
    for (offset, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b';' if depth == 0 => {
                statements.push((stmt_start, &clean[stmt_start..offset]));
                stmt_start = offset + 1;
            }
            _ => {}
        }
    }
    statements.push((stmt_start, &clean[stmt_start..]));
    enum Event {
        Read {
            offset: usize,
            dst: String,
            src: String,
        },
        Assign {
            offset: usize,
            lhs: String,
            rhs: String,
            stmt: String,
        },
        Emit {
            offset: usize,
            args: String,
        },
    }
    let offset_of = |event: &Event| match event {
        Event::Read { offset, .. } | Event::Assign { offset, .. } | Event::Emit { offset, .. } => {
            *offset
        }
    };
    let mut events: Vec<Event> = Vec::new();
    for (start, _, args) in &calls {
        events.push(Event::Emit {
            offset: *start,
            args: args.clone(),
        });
    }
    for (stmt_start, text) in &statements {
        let mut rest = *text;
        let mut rest_off = *stmt_start;
        while let Some(found) = rest.find("P11_READ(") {
            // Balance from the call's open paren; split dst/src at
            // the first top-level comma.
            let call_off = rest_off + found;
            let mut paren = 0i32;
            let mut comma = None;
            let mut close = None;
            for (offset, byte) in rest[found..].bytes().enumerate() {
                match byte {
                    b'(' => paren += 1,
                    b',' if paren == 1 && comma.is_none() => comma = Some(found + offset),
                    b')' => {
                        paren -= 1;
                        if paren == 0 {
                            close = Some(found + offset);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let (Some(comma), Some(close)) = (comma, close) else {
                return Err(format!("{path}: unbalanced P11_READ( in chunk"));
            };
            if !in_call(call_off) {
                events.push(Event::Read {
                    offset: call_off,
                    dst: rest[found + "P11_READ(".len()..comma].to_string(),
                    src: rest[comma + 1..close].to_string(),
                });
            }
            rest = &rest[close + 1..];
            rest_off += close + 1;
        }
        // Assignments, first `=` per fragment (chained `x = y = …`
        // fragments recurse so every target transfers).
        let mut frag = *text;
        let mut frag_off = *stmt_start;
        while let Some(eq) = find_assignment(frag) {
            let (lhs, rhs) = frag.split_at(eq);
            let rhs = &rhs[1..];
            let eq_off = frag_off + eq;
            if !in_call(eq_off) {
                events.push(Event::Assign {
                    offset: eq_off,
                    lhs: lhs.to_string(),
                    rhs: rhs.to_string(),
                    stmt: text.trim().to_string(),
                });
            }
            frag = rhs;
            frag_off = eq_off + 1;
        }
    }
    events.sort_by_key(offset_of);
    let mut tainted: BTreeSet<String> = SOURCES.iter().map(|name| name.to_string()).collect();
    for event in events {
        match event {
            Event::Emit { args, .. } => {
                for forbidden in ["addr", "inode"] {
                    if args.contains(forbidden) {
                        return Err(format!(
                            "{path}: emit(...) argument names {forbidden:?}: {args}"
                        ));
                    }
                }
                for var in &tainted {
                    if mentions_word(&args, var) {
                        return Err(format!(
                            "{path}: emit(...) argument carries tainted {var:?}: {args}"
                        ));
                    }
                }
            }
            Event::Read { dst, src, .. } => {
                let dst = dst.trim();
                if !is_plain_c_var(dst) {
                    continue;
                }
                if expr_is_tainted(&src, &tainted) {
                    tainted.insert(dst.to_string());
                } else if !SOURCES.contains(&dst) {
                    tainted.remove(dst);
                }
            }
            Event::Assign { lhs, rhs, stmt, .. } => {
                // The assignment target: text after the last
                // structural character (a statement can open with
                // `}`/`{` from control flow before its assignment,
                // e.g. `}\n *slot_cell = addr`), with fully-wrapping
                // paren pairs stripped — `(record.start)`,
                // `(*pp)`, and `(start)` audit exactly like the
                // bare spellings instead of vanishing into an
                // empty target. Never split on parens: that
                // erased every wrapped lhs before the sink
                // checks.
                // Split off control-flow/call prefixes: `{`, `}`, and
                // `,` always cut; `(` cuts only when it never closes
                // inside the lhs (`if (x = …`) — a balanced wrap
                // (`(record.start)`) stays for unwrapping below.
                let lhs_bytes = lhs.as_bytes();
                let mut cut = 0;
                let mut opens: Vec<usize> = Vec::new();
                for (index, byte) in lhs_bytes.iter().enumerate() {
                    match byte {
                        b'{' | b'}' | b',' => {
                            cut = index + 1;
                            opens.clear();
                        }
                        b'(' => opens.push(index),
                        b')' => {
                            opens.pop();
                        }
                        _ => {}
                    }
                }
                if let Some(unmatched) = opens.last() {
                    cut = cut.max(unmatched + 1);
                }
                // A balanced `(...)` group that opens away from the cut
                // after a condition/call suffix (`if (1)start`,
                // `if (ok) *pp`) is a control-flow prefix, not the
                // target: cut after its close, or the prefix either
                // glues onto the name or trips the `*`-skip below and
                // the store vanishes. Wraps (`(` AT the cut),
                // deref operands (`(` after `*`), and anything else
                // keep their existing handling.
                // Whether the loop below cut a control-flow prefix:
                // a store under unbraced `if` may never execute, so
                // it propagates taint but never kills it (breaker
                // micro-fix B3b). Braced kills cut at `{`/`}` above
                // and never set this flag.
                let mut prefix_cut = false;
                loop {
                    let rest = &lhs[cut..];
                    let stripped = rest.trim_start();
                    let Some(first) = stripped.as_bytes().first() else {
                        break;
                    };
                    if *first == b'(' {
                        break;
                    }
                    let base = cut + (rest.len() - stripped.len());
                    let Some(rel) = lhs[base..].find('(') else {
                        break;
                    };
                    let open = base + rel;
                    let suffix = lhs[..open].trim_end().chars().next_back();
                    let is_suffix = suffix
                        .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ']' || c == ')');
                    if !is_suffix {
                        break;
                    }
                    let mut depth = 1i32;
                    let mut close = None;
                    for (offset, byte) in lhs.as_bytes()[open + 1..].iter().enumerate() {
                        match byte {
                            b'(' => depth += 1,
                            b')' => {
                                depth -= 1;
                                if depth == 0 {
                                    close = Some(open + 1 + offset);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    let Some(close) = close else { break };
                    // A call-in-deref target (`*f() = addr`) ends at
                    // the close: only a control-flow prefix has a
                    // target after it, so cut only when non-whitespace
                    // follows (breaker micro-fix B1).
                    if lhs[close + 1..].trim_start().is_empty() {
                        break;
                    }
                    cut = close + 1;
                    prefix_cut = true;
                }
                let core = lhs[cut..].trim();
                let mut unwrapped = strip_wrapping_parens(core);
                loop {
                    let narrower = strip_wrapping_parens(unwrapped.trim());
                    if narrower.len() == unwrapped.trim().len() {
                        break;
                    }
                    unwrapped = narrower;
                }
                let deop = unwrapped
                    .trim_end_matches(['+', '-', '*', '/', '%', '&', '|', '^', '<', '>'])
                    .trim();
                let compound = deop != unwrapped.trim();
                // A compound operator sits outside the parens
                // (`(x) += …`): unwrap once more past it.
                let mut target = strip_wrapping_parens(deop);
                loop {
                    let narrower = strip_wrapping_parens(target.trim());
                    if narrower.len() == target.trim().len() {
                        break;
                    }
                    target = narrower;
                }
                let target = target.trim();
                if target.contains("record.") || target.contains("record->") {
                    if expr_is_tainted(&rhs, &tainted) {
                        return Err(format!(
                            "{path}: record field store of tainted value: {stmt}"
                        ));
                    }
                    continue;
                }
                if target.starts_with('*') {
                    let stmt_core = stmt.rsplit(['{', '}']).next().unwrap_or(&stmt).trim();
                    if expr_is_tainted(&rhs, &tainted) && !DEREF_ALLOWLIST.contains(&stmt_core) {
                        return Err(format!(
                            "{path}: through-deref store of tainted value: {stmt}"
                        ));
                    }
                    continue;
                }
                if target.contains(['*', '.', '[']) || target.contains("->") {
                    continue;
                }
                let Some(name) = target.split_whitespace().next_back() else {
                    continue;
                };
                if !is_plain_c_var(name) {
                    continue;
                }
                let rhs_tainted = expr_is_tainted(&rhs, &tainted);
                if compound {
                    if rhs_tainted || tainted.contains(name) {
                        tainted.insert(name.to_string());
                    } else if !SOURCES.contains(&name) {
                        tainted.remove(name);
                    }
                } else if rhs_tainted {
                    tainted.insert(name.to_string());
                } else if !SOURCES.contains(&name) && !prefix_cut {
                    tainted.remove(name);
                }
            }
        }
    }
    Ok(())
}

/// Audit one identity C source for record-leak shape, per function:
/// every `seq_write` call passes the ABI record struct, and no
/// `emit(...)` argument carries an inode-derived value — tracked by a
/// taint analysis over assignments ([`audit_c_chunk`]), so `start =
/// addr` before an `emit(..., start, ...)` fails even though the
/// argument text is clean. Returns the rejection reason instead of
/// panicking so mutation proofs can assert rejection. The analysis is
/// intra-procedural and alias-insensitive by design; the object digest
/// pin stays as the complementary tripwire for anything it cannot see.
fn audit_identity_c_source(source: &str, path: &str) -> Result<(), String> {
    // Comment/string-blind throughout: braces and `seq_write` tokens
    // inside comments or literals must shape neither the chunking
    // nor the checks.
    let clean = strip_c_noise(source);
    for (number, line) in clean.lines().enumerate() {
        if line.contains("seq_write(seq") && !line.contains("&record") {
            return Err(format!("{path}:{} seq_write must pass &record", number + 1));
        }
    }
    // Per-function chunks at top-level closing braces, so taint never
    // leaks across functions (C nests no functions; maps and structs
    // close with `};`).
    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in clean.lines() {
        current.push_str(line);
        current.push('\n');
        if line == "}" {
            chunks.push(std::mem::take(&mut current));
        }
    }
    chunks.push(current);
    for chunk in &chunks {
        audit_c_chunk(chunk, path)?;
    }
    Ok(())
}

/// The kernel never receives an inode address in a record struct
/// through an audited flow: the record fields are exactly the ABI
/// names, `seq_write` passes `&record`, and no `emit(...)` argument
/// smuggles an inode-derived value into an existing record field —
/// directly, renamed through an assignment (`start = addr`) the
/// argument text hides, laundered through a compound assignment,
/// laid out across a line break, computed with binary `&`, or
/// stored through a dereference. Producer mutations (an inode
/// address into `start`, into the DUP alias field, through a
/// pre-emit assignment, through an intermediate, through each
/// compound operator, same-line, split-line, binary-`&`, and
/// through-deref) must fail the audit — proven by mutating the
/// real sources in memory. Outside the envelope by design, and
/// backstopped by the object digest pin instead (any such source
/// change trips `identity_object_digest_pinned`): inter-procedural
/// flows (wrapper functions), `p->f`/`p.f`/`a[i]` and
/// pointer-declaration aliasing, `memcpy`-style block copies, and
/// `&(`-forms.
#[test]
fn kernel_records_carry_no_inode_addresses_in_audited_flows() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in [
        "crates/ebpf/native/vma_identity.h",
        "crates/ebpf/native/vma_identity.c",
    ] {
        let source = std::fs::read_to_string(root.join(path)).expect("read C source");
        audit_identity_c_source(&source, path).expect("real sources pass the audit");
    }
    // The record struct's fields are exactly the ABI names.
    let header =
        std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.h")).expect("header");
    let record = header
        .split_once("struct p11_vma_identity_record {")
        .expect("record struct")
        .1
        .split_once("};")
        .expect("record end")
        .0;
    assert!(
        !record.contains("inode"),
        "record struct must not mention inodes"
    );
    // Producer mutation 1: the inode address into `start`.
    let path = "crates/ebpf/native/vma_identity.c";
    let c = std::fs::read_to_string(root.join(path)).expect("read C source");
    let mutated = c.replacen(
        "emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        "emit(ctx, P11_IDENT_KIND_VMA, tgid_u, addr, end, verdict,",
        1,
    );
    assert_ne!(mutated, c, "mutation 1 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 1 (addr into start) must fail the audit"
    );
    // Producer mutation 2: the inode address into the DUP alias field.
    let mutated = c.replacen(
        "emit(ctx, P11_IDENT_KIND_ANCHOR, slot, found->slot, 0,",
        "emit(ctx, P11_IDENT_KIND_ANCHOR, slot, addr, 0,",
        1,
    );
    assert_ne!(mutated, c, "mutation 2 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 2 (addr into DUP field) must fail the audit"
    );
    // Producer mutation 3: rename the leak through an assignment —
    // `start = addr` immediately before the existing target emit.
    // The argument text stays clean (`start`), so a lexical audit
    // survives this; the data-flow audit must fail it.
    let mutated = c.replacen(
        "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        "    start = addr;\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        1,
    );
    assert_ne!(mutated, c, "mutation 3 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 3 (start = addr before emit) must fail the audit"
    );
    // Producer mutation 4: the same leak through an intermediate —
    // taint must propagate across assignments.
    let mutated = c.replacen(
            "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
            "    u64 smuggled = addr;\n    start = smuggled;\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
            1,
        );
    assert_ne!(mutated, c, "mutation 4 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 4 (addr through an intermediate) must fail the audit"
    );
    // Producer mutation 5: launder taint through a compound
    // assignment — `+=` reads the tainted old value, so a clean rhs
    // must NOT clear it.
    for op in ["+=", "-=", "|=", "&=", "<<="] {
        let mutated = c.replacen(
                "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
                &format!(
                    "    start = addr;\n    start {op} 0;\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,"
                ),
                1,
            );
        assert_ne!(mutated, c, "mutation 5 ({op}) must apply");
        assert!(
            audit_identity_c_source(&mutated, path).is_err(),
            "mutation 5 (launder through `{op}`) must fail the audit"
        );
    }
    // Producer mutation 6: same-line `start = addr; emit(...)` — the
    // emit check must see the assignment before it on its own line.
    let mutated = c.replacen(
        "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        "    start = addr; emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
        1,
    );
    assert_ne!(mutated, c, "mutation 6 must apply");
    assert!(
        audit_identity_c_source(&mutated, path).is_err(),
        "mutation 6 (same-line start = addr; emit) must fail the audit"
    );
    // Producer mutation 7: split-line assignment — both the
    // before-`=` split (`start` / `= addr;`) and the brief-exact
    // after-`=` split (`start =` / `addr;`) must taint across the
    // line break, not clear on an empty-looking rhs.
    for stmt in ["    start\n    = addr;", "    start =\n    addr;"] {
        let mutated = c.replacen(
            "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
            &format!("{stmt}\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,"),
            1,
        );
        assert_ne!(mutated, c, "mutation 7 ({stmt:?}) must apply");
        assert!(
            audit_identity_c_source(&mutated, path).is_err(),
            "mutation 7 (split-line assignment {stmt:?}) must fail the audit"
        );
    }
    // Producer mutation 8: binary `&` is not address-of —
    // `start = ~0ULL & addr` must taint, spaced or spaceless, and so
    // must `&` after a postfix operand (`mask-- & addr`, `p++ &
    // addr`) or a char-literal operand (`-'x' & addr`).
    for rhs in [
        "~0ULL & addr",
        "~0ULL&addr",
        "mask-- & addr",
        "p++ & addr",
        "-'x' & addr",
    ] {
        let mutated = c.replacen(
            "    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,",
            &format!(
                "    start = {rhs};\n    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict,"
            ),
            1,
        );
        assert_ne!(mutated, c, "mutation 8 ({rhs}) must apply");
        assert!(
            audit_identity_c_source(&mutated, path).is_err(),
            "mutation 8 (binary `&` in `{rhs}`) must fail the audit"
        );
    }
    // Producer mutation 9: a tainted through-deref store outside the
    // bookkeeping allowlist — `*pp = addr` must fail (the real
    // `*slot_cell = addr` line passes by exact-text allowlist, and a
    // reformatted twin fails loudly).
    for (from, to) in [
        ("    *slot_cell = addr;", "    *pp = addr;"),
        ("    *slot_cell = addr;", "    *slot_cell=addr;"),
    ] {
        let mutated = c.replacen(from, to, 1);
        assert_ne!(mutated, c, "mutation 9 ({to}) must apply");
        assert!(
            audit_identity_c_source(&mutated, path).is_err(),
            "mutation 9 (deref store `{to}`) must fail the audit"
        );
    }
    // Parenthesized assignment targets (fix round 4, item 08):
    // the record/deref checks run on the full lhs, so
    // paren-wrapped spellings fail exactly like the bare ones —
    // plus a plain `record.field` store, previously unproven.
    for stmt in [
        "(record.start) = addr;",
        "(*pp) = addr;",
        "*(&start) = addr;",
        "record.start = addr;",
    ] {
        assert!(
            audit_c_chunk(stmt, "chunk").is_err(),
            "record/deref store `{stmt}` must fail the audit"
        );
    }
    // `(start) = addr` must taint `start`, so a later emit of it
    // fails.
    assert!(
        audit_c_chunk(
            "    (start) = addr;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "a parenthesized store must propagate taint to the emit"
    );
    // Control-flow-prefixed stores (fix round 5): an unbraced `if`
    // prefix must not hide a tainted store from the emit check, nor
    // a through-deref store from the deref check -- the balanced
    // condition is not the target.
    for stmt in [
        "    if (1)start = addr;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
        "    if (*word_cell) start = addr;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
    ] {
        assert!(
            audit_c_chunk(stmt, "chunk").is_err(),
            "control-flow-prefixed store must propagate taint: {stmt:?}"
        );
    }
    for stmt in ["    if (ok) *pp = addr;\n", "    if (1) *pp = addr;\n"] {
        assert!(
            audit_c_chunk(stmt, "chunk").is_err(),
            "control-flow-prefixed deref store must fail: {stmt:?}"
        );
    }
    // Call-in-deref targets (breaker micro-fix B1): in `*f() =
    // addr` the trailing `(` is a call suffix, not a
    // control-flow prefix, so the through-deref store must fail
    // loudly. Both spellings are clang-18-valid C.
    for stmt in ["    *getp() = addr;\n", "    *target() = addr;\n"] {
        assert!(
            audit_c_chunk(stmt, "chunk").is_err(),
            "call-in-deref store must fail the audit: {stmt:?}"
        );
    }
    // Conditional kills under unbraced `if` (breaker micro-fix
    // B3b): `if (0) start = 0` may never execute, so the kill
    // must not clear taint before the emit -- while a braced
    // kill still clears (pre-existing flow-insensitivity,
    // unchanged).
    assert!(
        audit_c_chunk(
            "    start = addr;\n    if (0) start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "an unbraced-`if` kill must not clear taint"
    );
    audit_c_chunk(
        "    start = addr;\n    if (c) { start = 0; }\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
        "chunk",
    )
    .expect("a braced kill still clears taint");
    // No-regression control: a compound operator outside parens
    // (`(x) += ...`) still tracks taint on the unwrapped target.
    assert!(
        audit_c_chunk(
            "    start = addr;\n    (start) += 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "`(x) += ...` must keep taint on the unwrapped target"
    );
    // Line-spliced postfix (fix round 5): C translation phase 2
    // joins `mask-\<newline>-` into `mask--` before anything else,
    // so the audit must see the operand too -- `& addr` stays binary
    // and taints.
    assert!(
        audit_c_chunk(
            "    start = mask-\\\n- & addr;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "a line-spliced postfix operand must keep binary-`&` taint"
    );
    // A splice inside a line comment continues it (phase 2 precedes
    // comment stripping): the emit below is commented out, so the
    // chunk passes for a different reason than the live-emit case.
    audit_c_chunk(
        "    start = addr; // trailing \\\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
        "chunk",
    )
    .expect("a spliced line comment must swallow the emit");
    // Legitimate address-of uses stay untainted: `&addr` as a lookup
    // key never taints the result — while binary `&` does.
    audit_c_chunk(
        "    x = f(&addr);\n    emit(ctx, 1, 2, x, 0, 0, 0);\n",
        "chunk",
    )
    .expect("address-of must not taint");
    assert!(
        audit_c_chunk(
            "    x = y & addr;\n    emit(ctx, 1, 2, x, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "binary `&` must taint"
    );
}

/// sol-F2 (W3-2 fix-forward): translation phase 2 is single-pass —
/// on `// gap \\<CR><LF><LF>start = addr;` the first backslash is
/// kept (followed by `\`, not a newline) and the second splices the
/// CRLF, so the LF ends the comment and the assignment stays live.
/// The two-pass cascade re-scanned the first pass's output and
/// spliced the created `\`+LF adjacency, commenting out a live
/// tainted emit (silence). `clang -E` retains the live statement.
#[test]
fn c_phase_2_unfolds_single_pass() {
    assert_eq!(unsplice_phase2(b"a\\\n b"), b"a b", "backslash-LF splices");
    assert_eq!(
        unsplice_phase2(b"a\\\r\nb"),
        b"ab",
        "backslash-CRLF splices"
    );
    assert_eq!(
        unsplice_phase2(b"a\\\\\n b"),
        b"a\\ b",
        "the first of two backslashes is kept"
    );
    assert_eq!(
        unsplice_phase2(b"a\\\\\r\n\nb"),
        b"a\\\nb",
        "the F2 shape: no rescan of emitted chars"
    );
    assert!(
        audit_c_chunk(
            "// gap \\\\\r\n\nstart = addr;\nemit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "the spliced comment must end at the LF: the tainted emit stays live"
    );
    // Control: a lone backslash-newline still continues the comment.
    audit_c_chunk("// gap \\\nemit(ctx, 1, 2, start, 0, 0, 0);\n", "chunk")
        .expect("a plain spliced comment still swallows the emit");
}

/// L1 (W3-2 evaluated, NOT gated): the prefix cut already behaves
/// as specified on every valid-C spelling — a call/comma prefix
/// always executes, so its store still kills taint (the `,` cut
/// predates the paren loop), while `if`/`while`/`for`/`switch`
/// cuts suppress the kill, and declaration specifiers after a
/// keyword cut still normalize to their name. Gating the paren
/// loop on literal keywords was rejected: on valid C the gate is
/// a no-op (a non-keyword `word(` with a trailing bare target is
/// not valid C outside macros), and on macro-wrapped control flow
/// (`IF(c) y = 0`) it would restore the kill — silence on a store
/// that may not execute. The over-approximation is load-bearing.
/// This test pins the evaluated behavior against regressions.
#[test]
fn c_prefix_cut_keyword_and_comma_behavior() {
    // A call-comma prefix always executes: the kill applies, so the
    // chunk passes.
    audit_c_chunk(
        "    start = addr;\n    f(x), start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
        "chunk",
    )
    .expect("a call-comma prefix always executes: the kill applies");
    // Keyword cuts still suppress the kill (the store may not run).
    for keyword in ["if (c)", "while (c)", "for (;;)", "switch (c)"] {
        let chunk = format!(
            "    start = addr;\n    {keyword} start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n"
        );
        assert!(
            audit_c_chunk(&chunk, "chunk").is_err(),
            "{keyword} must keep taint (the store may not execute)"
        );
    }
    // Declaration specifiers after a keyword cut still normalize:
    // the kill targets `start`, and stays suppressed.
    assert!(
            audit_c_chunk(
                "    start = addr;\n    if (c) unsigned start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
                "chunk"
            )
            .is_err(),
            "a declaration after `if` still normalizes to its name"
        );
    // Macro-wrapped control flow stays loud: a keyword gate would
    // restore the kill here — silence on a conditional store.
    assert!(
        audit_c_chunk(
            "    start = addr;\n    IF(c) start = 0;\n    emit(ctx, 1, 2, start, 0, 0, 0);\n",
            "chunk"
        )
        .is_err(),
        "a macro-wrapped conditional store must keep taint"
    );
}

/// Blank Rust noise length-preservingly (every byte becomes a space
/// or stays, newlines kept): block comments `/*…*/` (nesting, as Rust
/// allows), line comments `//…`, and string/char literal contents
/// (normal, raw `r#*"…"*#`, and byte forms). The lexer is aware of
/// each form so markers inside one never open another (`/*` in a
/// string, `//` in a block comment, `"` in a comment); `'` opens a
/// char literal only for `'x'`/`'\…'` shapes, never for lifetimes
/// (`'a`, `'static`). What remains is code shape at identical byte
/// offsets. An unterminated block comment blanks through EOF — the
/// audited code compiles, so that only bites player-made mutations,
/// which then fail loudly (hidden methods break the exact sets).
fn blank_rust_noise(code: &str) -> String {
    let bytes = code.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    // Copy the byte verbatim (code shape); blank it (noise).
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied().unwrap_or(0);
        // Line comment: pass through to (and including) the newline
        // — its contents are never code, but it ends there.
        if byte == b'/' && next == b'/' {
            out.push(b' ');
            out.push(b' ');
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                out.push(b' ');
                index += 1;
            }
            continue;
        }
        // Block comment, nesting.
        if byte == b'/' && next == b'*' {
            let mut depth = 0i32;
            while index < bytes.len() {
                let pair = (bytes[index], bytes.get(index + 1).copied().unwrap_or(0));
                if pair == (b'/', b'*') {
                    depth += 1;
                    out.push(b' ');
                    out.push(b' ');
                    index += 2;
                } else if pair == (b'*', b'/') {
                    depth -= 1;
                    out.push(b' ');
                    out.push(b' ');
                    index += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                    index += 1;
                }
            }
            continue;
        }
        // Raw string `r"…"`, `r#"…"#`, … (optionally `br`-prefixed):
        // copy the opener, blank the contents, copy the closer.
        let raw_opener = |at: usize| -> Option<(usize, usize)> {
            let mut hashes = 0;
            let mut cursor = at;
            if bytes.get(cursor) == Some(&b'b') {
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'r') {
                return None;
            }
            cursor += 1;
            while bytes.get(cursor) == Some(&b'#') {
                hashes += 1;
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'"') {
                return None;
            }
            Some((cursor + 1, hashes))
        };
        if let Some((contents, hashes)) = raw_opener(index) {
            for byte in &bytes[index..contents] {
                out.push(*byte);
            }
            index = contents;
            // Blank to the closing quote plus the same hashes.
            loop {
                if index < bytes.len() && bytes[index] == b'"' {
                    let mut cursor = index + 1;
                    let mut seen = 0;
                    while seen < hashes && bytes.get(cursor) == Some(&b'#') {
                        seen += 1;
                        cursor += 1;
                    }
                    if seen == hashes {
                        out.push(b'"');
                        out.extend(std::iter::repeat_n(b'#', hashes));
                        index = cursor;
                        break;
                    }
                }
                if index >= bytes.len() {
                    break;
                }
                out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                index += 1;
            }
            continue;
        }
        // Normal or byte string: copy the quotes/prefix, blank the
        // contents (`\"` and `\\` escapes respected).
        if byte == b'"' || (byte == b'b' && next == b'"') {
            if byte == b'b' {
                out.push(b'b');
                index += 1;
            }
            out.push(b'"');
            index += 1;
            while index < bytes.len() && bytes[index] != b'"' {
                if bytes[index] == b'\\' {
                    out.push(b' ');
                    index += 1;
                    if index < bytes.len() {
                        out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                        index += 1;
                    }
                    continue;
                }
                // A newline ends a normal (non-raw) string in valid
                // code; blank it as newline regardless.
                out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                index += 1;
            }
            if index < bytes.len() {
                out.push(b'"');
                index += 1;
            }
            continue;
        }
        // Char literal vs lifetime: `'x'` / `'\…'` copy through (with
        // blanked contents); `'a` / `'static` are lifetimes — the
        // quote is code shape, pass it through untouched.
        if byte == b'\'' {
            let is_char =
                (next == b'\\') || bytes.get(index + 2).is_some_and(|third| *third == b'\'');
            if is_char {
                out.push(b'\'');
                index += 1;
                while index < bytes.len() && bytes[index] != b'\'' {
                    if bytes[index] == b'\\' {
                        out.push(b' ');
                        index += 1;
                        if index < bytes.len() {
                            out.push(b' ');
                            index += 1;
                        }
                        continue;
                    }
                    out.push(b' ');
                    index += 1;
                }
                if index < bytes.len() {
                    out.push(b'\'');
                    index += 1;
                }
            } else {
                out.push(byte);
                index += 1;
            }
            continue;
        }
        out.push(byte);
        index += 1;
    }
    String::from_utf8(out).expect("blanking keeps UTF-8 boundaries")
}

/// The Rust noise blanker is lexically sound: nested block
/// comments blank fully, markers inside strings/chars/comments never
/// open a comment, lifetimes never open a char literal, and every
/// output is byte-identical in length (offsets survive).
#[test]
fn rust_noise_blanker_is_lexically_sound() {
    for (input, expected) in [
        ("a /* x /* y */ z */ b", "a                   b"),
        ("let s = \"/* no */\";", "let s = \"        \";"),
        ("// /* \ncode();", "      \ncode();"),
        ("fn f(x: &'a str) {}", "fn f(x: &'a str) {}"),
        ("let c = '{';", "let c = ' ';"),
        ("r#\"a\"b\"#;", "r#\"   \"#;"),
        ("b\"byte\";", "b\"    \";"),
    ] {
        let blanked = blank_rust_noise(input);
        assert_eq!(blanked, expected, "blanker input {input:?}");
        assert_eq!(blanked.len(), input.len(), "length preserved");
    }
    // A brace hidden in a block comment cannot truncate matching;
    // one in code still counts.
    assert_eq!(blank_rust_noise("/* } */ {}").matches('{').count(), 1);
}

/// Strip `//` comments and `"..."` string literals (with `\"`
/// escapes) from one line: what remains is code shape (braces, item
/// keywords). Single-quote char literals are passed through — the
/// audited block holds none with braces.
fn strip_line_noise(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut in_string = false;
    while let Some(ch) = chars.next() {
        if in_string {
            if ch == '\\' {
                chars.next();
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'/') {
            break;
        }
        out.push(ch);
    }
    out
}

/// Parse one `impl AnchorMaps` method (logical) line: `Some((name,
/// public, same_line_gate))` for any visibility/modifier spelling
/// (`fn`, `pub fn`, `pub(crate) fn`, `pub (crate) fn`, `pub const
/// fn`, `const unsafe fn`, ...), `None` otherwise. The caller joins
/// newline-split signatures before calling, so a logical line may
/// span physical lines. Leading same-line attributes
/// (`#[inline] pub fn …`, including spaced `# [inline]` — comments
/// blank to spaces upstream) are scanned past to the item start,
/// and a same-line `#[cfg(test)]` gate is reported. Only lines that
/// START an item match — a method body cannot start with these
/// qualifiers, so `let f: fn(u32)` inside a body never matches —
/// and `fn` must be followed by a name plus `(` or `<`.
fn parse_impl_method(line: &str) -> Option<(String, bool, bool)> {
    let code = strip_line_noise(line);
    let mut rest = code.trim_start();
    let mut same_line_gate = false;
    loop {
        let probe = rest.trim_start();
        // An attribute opener: `#`, optional whitespace (a spaced
        // `# [attr]` compiles; comments blank to spaces upstream),
        // then `[`. Anything else starts the item.
        let bracketed = probe
            .strip_prefix('#')
            .map(|tail| tail.trim_start())
            .filter(|tail| tail.starts_with('['));
        let Some(bracketed) = bracketed else {
            rest = probe;
            break;
        };
        // Strip one balanced `[…]` span (string-aware, for
        // `#[doc = "…[…]…"]`).
        let bytes = bracketed.as_bytes();
        let mut depth = 0i32;
        let mut end = None;
        let mut in_string = false;
        let mut escaped = false;
        for (offset, byte) in bytes.iter().enumerate() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if *byte == b'\\' {
                    escaped = true;
                } else if *byte == b'"' {
                    in_string = false;
                }
                continue;
            }
            match byte {
                b'"' => in_string = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let end = end?;
        let flat: String = std::iter::once('#')
            .chain(bracketed[..=end].chars())
            .filter(|c| !c.is_whitespace())
            .collect();
        if flat == "#[cfg(test)]" {
            same_line_gate = true;
        }
        rest = &bracketed[end + 1..];
    }
    let trimmed = rest;
    if !(trimmed.starts_with("fn ")
        || trimmed.starts_with("pub")
        || trimmed.starts_with("const ")
        || trimmed.starts_with("unsafe ")
        || trimmed.starts_with("async "))
    {
        return None;
    }
    let (before, after) = trimmed.split_once("fn ")?;
    // `before` must be qualifiers only: strip one balanced `pub(…)`
    // span (whitespace-tolerant: `pub (crate)` compiles), then every
    // remaining token must be a plain qualifier.
    let mut qualifiers = before.to_string();
    let mut search = 0;
    let mut span = None;
    while let Some(rel) = qualifiers[search..].find("pub") {
        let at = search + rel;
        let bytes = qualifiers.as_bytes();
        let boundary =
            |side: Option<u8>| side.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
        let before_ok = boundary(at.checked_sub(1).and_then(|i| bytes.get(i).copied()));
        let after_pub = &qualifiers[at + 3..];
        let gap = after_pub.len() - after_pub.trim_start().len();
        if before_ok
            && boundary(after_pub.as_bytes().first().copied())
            && after_pub[gap..].starts_with('(')
        {
            span = Some((at, gap));
            break;
        }
        search = at + 3;
    }
    if let Some((start, gap)) = span {
        let tail = &qualifiers[start + 3 + gap..];
        let mut depth = 0;
        let mut end = None;
        for (offset, ch) in tail.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(offset + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        qualifiers.replace_range(start..start + 3 + gap + end?, " ");
    }
    if !qualifiers
        .split_whitespace()
        .all(|token| matches!(token, "pub" | "const" | "unsafe" | "async"))
    {
        return None;
    }
    let name: String = after
        .chars()
        .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    let rest = after[name.len()..].trim_start();
    if !(rest.starts_with('(') || rest.starts_with('<')) {
        return None;
    }
    Some((name, before.contains("pub"), same_line_gate))
}

/// Whether `word` occurs in `text` as a whole Rust identifier.
fn contains_rust_word(text: &str, word: &str) -> bool {
    let mut rest = text;
    while let Some(found) = rest.find(word) {
        let boundary = |side: Option<char>| side.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let before = rest[..found].chars().next_back();
        let after = rest[found + word.len()..].chars().next();
        if boundary(before) && boundary(after) {
            return true;
        }
        rest = &rest[found + word.len()..];
    }
    false
}

/// Strip one whole-word keyword from the front of `text`.
fn strip_rust_word<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let tail = text.strip_prefix(word)?;
    if tail
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return None;
    }
    Some(tail)
}

/// Read a Rust path (`ident`, `self::x::Y`, `::x::Y`) from the front
/// of `text`: the path plus the remainder, or `None`. Gaps around
/// `::` compile (`self :: Y`, comments blank to spaces upstream),
/// so segment joints skip whitespace -- but only across a real
/// `::`, never between bare tokens. A `r#`-quoted segment
/// (`r#AnchorMaps`) denotes its bare name.
fn read_rust_path(text: &str) -> Option<(String, &str)> {
    let mut rest = text.strip_prefix("::").map(str::trim_start).unwrap_or(text);
    let mut path = String::new();
    loop {
        // Raw identifier: `r#` (adjacent -- a gap is the ident `r`
        // followed by an attribute) plus the quoted name, which
        // denotes the bare ident.
        if rest.starts_with('r') && rest[1..].starts_with('#') {
            rest = &rest[1..];
            while rest.starts_with('#') {
                rest = &rest[1..];
            }
        }
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() || name.chars().next().is_some_and(|c| c.is_numeric()) {
            return None;
        }
        path.push_str(&name);
        rest = &rest[name.len()..];
        let joint = rest.trim_start();
        if let Some(tail) = joint.strip_prefix("::") {
            path.push_str("::");
            rest = tail.trim_start();
        } else {
            return Some((path, rest));
        }
    }
}

/// Skip one balanced `<…>` span (generic params) from the front of
/// `text`: the remainder, or `None` when unbalanced.
fn skip_rust_generics(text: &str) -> Option<&str> {
    let mut depth = 0i32;
    for (offset, byte) in text.bytes().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[offset + 1..]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Classify one `impl` header (the text after the `impl` keyword):
/// (counts-as-inherent-`AnchorMaps`, is-trait-impl-for-`AnchorMaps`).
/// Headers that defeat the strict parse fall back to a conservative
/// substring heuristic — never to silence.
fn classify_impl_header(rest: &str) -> (bool, bool) {
    let fallback = |rest: &str| {
        let head = rest.split('{').next().unwrap_or(rest);
        let head = &head[..head.len().min(300)];
        // Generic arguments are not the impl subject: `impl
        // Wrapper<AnchorMaps>` is an unrelated inherent block, so
        // blank balanced `<...>` spans before the substring
        // heuristic -- a name occurring only inside them reads as
        // neither. Unbalanced input keeps the loud heuristic.
        let mut spans = String::with_capacity(head.len());
        let mut depth = 0i32;
        let mut balanced = true;
        for ch in head.chars() {
            match ch {
                '<' => {
                    depth += 1;
                    spans.push(' ');
                }
                '>' if depth > 0 => {
                    depth -= 1;
                    spans.push(' ');
                }
                _ if depth > 0 => spans.push(' '),
                _ => spans.push(ch),
            }
        }
        if depth != 0 {
            balanced = false;
        }
        let head: &str = if balanced { &spans } else { head };
        if !contains_rust_word(head, "AnchorMaps") {
            return (false, false);
        }
        let before = head.split("AnchorMaps").next().unwrap_or("");
        // `for` ahead of the name reads as a trait impl; anything
        // else reads as an inherent block. Either fails the exact
        // counts loudly.
        let is_trait = contains_rust_word(before, "for");
        (!is_trait, is_trait)
    };
    let mut text = rest.trim_start();
    // Unstable `impl const Trait` (parsed defensively; stable code
    // has none).
    if let Some(tail) = strip_rust_word(text, "const") {
        text = tail.trim_start();
    }
    if text.starts_with('<') {
        let Some(tail) = skip_rust_generics(text) else {
            return fallback(rest);
        };
        text = tail.trim_start();
    }
    // Unstable negative impls (`impl !Send`).
    if let Some(tail) = text.strip_prefix('!') {
        text = tail.trim_start();
    }
    let Some((path, tail)) = read_rust_path(text) else {
        return fallback(rest);
    };
    let mut tail = tail.trim_start();
    // Generic trait arguments (`impl AsRef<OwnedFd> for AnchorMaps`):
    // skip one balanced `<…>` span after the trait path before
    // matching `for`, or the header misreads as inherent silence.
    if tail.starts_with('<') {
        let Some(after) = skip_rust_generics(tail) else {
            return fallback(rest);
        };
        tail = after.trim_start();
    }
    if let Some(tail) = strip_rust_word(tail, "for") {
        let tail = tail.trim_start();
        let Some((subject, _)) = read_rust_path(tail) else {
            return (false, true);
        };
        let last = subject.rsplit("::").next().unwrap_or(&subject);
        return (false, last == "AnchorMaps");
    }
    let last = path.rsplit("::").next().unwrap_or(&path);
    if last == "AnchorMaps" {
        return (true, false);
    }
    // A strict miss that still names whole-word `for` + `AnchorMaps`
    // defeated the shape above — fall back loudly, never to silence.
    fallback(rest)
}

/// Every `impl` block touching `AnchorMaps` in noise-blanked
/// production `code`: (byte offset of the `impl` keyword,
/// is-trait-impl). `unsafe`/`default` qualifiers ahead of `impl`
/// need no handling — the scan keys on the keyword itself.
fn anchor_impls(code: &str) -> Vec<(usize, bool)> {
    let bytes = code.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index + 4 <= bytes.len() {
        let Some(rel) = code[index..].find("impl") else {
            break;
        };
        let at = index + rel;
        let prev_ok = at == 0 || !(bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
        let next_ok = bytes
            .get(at + 4)
            .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_'));
        if prev_ok && next_ok {
            let (inherent, is_trait) = classify_impl_header(&code[at + 4..]);
            found.push((at, inherent, is_trait));
        }
        index = at + 4;
    }
    found
        .into_iter()
        .filter_map(|(at, inherent, is_trait)| {
            if inherent || is_trait {
                Some((at, is_trait))
            } else {
                None
            }
        })
        .collect()
}

/// Fail loudly when noise-blanked audit input carries non-ASCII
/// bytes: the scanners below are ASCII-shape based (`trim_start`,
/// `split_whitespace`, `is_ascii_whitespace`), while `rustc`
/// accepts non-ASCII inter-token gaps (U+200E, U+0085) and
/// non-ASCII idents those tests cannot see -- so any non-ASCII in
/// the audited regions rejects instead of risking silence. Real
/// production code blanks to pure ASCII (its non-ASCII lives in
/// comments and strings), so this only bites smuggled spellings.
fn require_ascii_audit_input(text: &str, what: &str) -> Result<(), String> {
    if text.is_ascii() {
        return Ok(());
    }
    let (offset, found) = text
        .char_indices()
        .find(|(_, ch)| !ch.is_ascii())
        .expect("a non-ASCII char exists");
    Err(format!(
        "{what} must be ASCII after blanking: found {found:?} (U+{:04X}) at byte {offset}",
        u32::from(found)
    ))
}

/// Scan production code for `impl` blocks touching `AnchorMaps`:
/// (inherent-block count, any-trait-impl). Matches trait impls on
/// `for` + optional path + `AnchorMaps` (`for self::AnchorMaps`,
/// `for crate::x::AnchorMaps`), and inherent blocks under any
/// qualifier/generic spelling. Exotic headers that defeat the
/// strict parse fall back to a conservative substring heuristic —
/// never to silence. Non-ASCII bytes fail loudly: the scanners are
/// ASCII-shape based, and `rustc` accepts non-ASCII inter-token
/// gaps (U+200E, U+0085) the ASCII tests cannot see.
fn scan_anchor_impls(code: &str) -> Result<(usize, bool), String> {
    require_ascii_audit_input(code, "impl scan input")?;
    let mut inherent = 0;
    let mut trait_impl = false;
    for (_, is_trait) in anchor_impls(code) {
        if is_trait {
            trait_impl = true;
        } else {
            inherent += 1;
        }
    }
    Ok((inherent, trait_impl))
}

/// Byte offset of the inherent `impl AnchorMaps` keyword in
/// noise-blanked production `code`, or `None`.
fn find_inherent_anchor_impl(code: &str) -> Option<usize> {
    anchor_impls(code)
        .into_iter()
        .find_map(|(at, is_trait)| (!is_trait).then_some(at))
}

/// Whether `name` is a Rust strict or reserved keyword (`if`,
/// `return`, ...): keywords can never name a macro, so `!` after one
/// is unary negation, never an invocation. A `r#`-quoted ident
/// still counts as an invocation (syntactically one); the caller
/// checks the `#`.
fn is_rust_keyword(name: &str) -> bool {
    matches!(
        name,
        "as" | "break"
            | "const"
            | "continue"
            | "crate"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "async"
            | "await"
            | "dyn"
            | "gen"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "macro"
            | "override"
            | "priv"
            | "typeof"
            | "unsized"
            | "virtual"
            | "yield"
            | "try"
    )
}

/// Forbid macros in the handle region: no `macro_rules` in
/// production code at all, and no macro invocations inside the
/// `impl AnchorMaps` block except the two allowlisted
/// `std::ptr::addr_of_mut!` call sites (pinned by count). An
/// invocation is `!` preceded (across whitespace) by an identifier
/// char and followed (across whitespace) by `(`, `[`, or `{` — a
/// spaced `mac ! ()` compiles, and comments blank to spaces
/// upstream, so adjacency is not required. `!=` never matches, and
/// neither does unary `!` after a strict keyword (`if !(...)`,
/// `return !(...)`): keywords can never name a macro. Non-ASCII
/// bytes fail loudly (the gap/ident scans are ASCII-shape based).
/// An external `#[macro_use]` definition needs no in-file search:
/// whatever defines the macro, invoking it in the region fails
/// this scan. Returns the rejection reason instead of panicking so
/// proofs can assert rejection.
fn check_handle_region_has_no_macros(code: &str) -> Result<(), String> {
    require_ascii_audit_input(code, "macro forbid input")?;
    if code.contains("macro_rules") {
        return Err("production code must not define macro_rules".to_string());
    }
    let offset =
        find_inherent_anchor_impl(code).ok_or_else(|| "no inherent impl AnchorMaps".to_string())?;
    let end = offset + impl_block_end(&code[offset..]);
    let region = &code[offset..end];
    let bytes = region.as_bytes();
    let mut allowlisted = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'!' {
            let mut back = index;
            while back > 0 && bytes[back - 1].is_ascii_whitespace() {
                back -= 1;
            }
            let prev = back
                .checked_sub(1)
                .and_then(|at| bytes.get(at).copied())
                .unwrap_or(b' ');
            let mut fwd = index + 1;
            while fwd < bytes.len() && bytes[fwd].is_ascii_whitespace() {
                fwd += 1;
            }
            let next = bytes.get(fwd).copied().unwrap_or(b' ');
            let prev_ident = prev.is_ascii_alphanumeric() || prev == b'_';
            let next_delim = next == b'(' || next == b'[' || next == b'{';
            if prev_ident && next_delim {
                let mut start = back;
                while start > 0
                    && (bytes[start - 1].is_ascii_alphanumeric()
                        || bytes[start - 1] == b'_'
                        || bytes[start - 1] == b':')
                {
                    start -= 1;
                }
                let name = &region[start..back];
                // A strict keyword ahead of `!` is unary negation
                // (`if !(...)`), never an invocation -- unless the
                // ident is `r#`-quoted, which still reads as one.
                let raw = start > 0 && bytes[start - 1] == b'#';
                if !raw && is_rust_keyword(name) {
                    index += 1;
                    continue;
                }
                if name == "std::ptr::addr_of_mut" {
                    allowlisted += 1;
                } else {
                    return Err(format!("macro invocation in the handle region: {name}!"));
                }
            }
        }
        index += 1;
    }
    if allowlisted != 2 {
        return Err(format!(
            "expected exactly 2 allowlisted addr_of_mut! sites, found {allowlisted}"
        ));
    }
    Ok(())
}

/// Enumerate the methods of an `impl AnchorMaps` block (the text
/// after `impl AnchorMaps`): (public, private, `#[cfg(test)]`-gated)
/// name sets. The block range comes from brace matching (immune to a
/// body brace dedented to column 0, which would truncate a
/// first-`}` scan and hide later methods); method lines parse with
/// [`parse_impl_method`], any visibility/modifier spelling. Shared by
/// the exact-API test and the bypass-mutation proofs below.
/// Byte offset just past the `impl` block's closing brace in
/// `block` (the text from the `impl` keyword): brace matching from
/// the first `{`, immune to a body brace dedented to column 0.
fn impl_block_end(block: &str) -> usize {
    let mut depth = 0i32;
    let mut started = false;
    let mut offset = 0;
    for line in block.split_inclusive('\n') {
        for ch in strip_line_noise(line).chars() {
            match ch {
                '{' => {
                    depth += 1;
                    started = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        offset += line.len();
        if started && depth == 0 {
            return offset;
        }
    }
    panic!("impl block end");
}

/// Whether a stripped, still-unparsed candidate could be an
/// incomplete method signature whose remainder follows on the next
/// line: optional complete attributes, `pub` (plus an optionally
/// still-open `(...)` group), qualifier words, then `fn` plus at
/// most a bare name (or a still-open `<...>` group). Anything else
/// never continues: bodies (`unsafe {`), associated items
/// (`const X: ...`, `type ...`), bare `#` lines (split attributes
/// stay out of scope), and complete trailing tokens.
fn signature_prefix_open(candidate: &str) -> bool {
    let mut text = candidate.trim_start();
    // Leading complete `# [...]` spans (string-aware, as in the
    // method parser); a trailing bare `#` never continues.
    loop {
        let probe = text.trim_start();
        let Some(bracketed) = probe
            .strip_prefix('#')
            .map(str::trim_start)
            .filter(|tail| tail.starts_with('['))
        else {
            text = probe;
            break;
        };
        let mut depth = 0i32;
        let mut end = None;
        let mut in_string = false;
        let mut escaped = false;
        for (offset, byte) in bracketed.bytes().enumerate() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
                continue;
            }
            match byte {
                b'"' => in_string = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = end else {
            return false;
        };
        text = bracketed[close + 1..].trim_start();
    }
    // An attribute-only line gates from above (the `previous`
    // path), it never continues a signature.
    if text.is_empty() || text.starts_with('#') {
        return false;
    }
    if let Some(tail) = strip_rust_word(text, "pub") {
        text = tail.trim_start();
        if text.starts_with('(') {
            let mut depth = 0i32;
            let mut closed = None;
            for (offset, ch) in text.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            closed = Some(offset);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            // A still-open visibility group continues on the next
            // line.
            let Some(close) = closed else {
                return true;
            };
            text = text[close + 1..].trim_start();
        }
    }
    // Qualifier words (order-insensitive here: complete lines
    // parse before this check ever runs).
    loop {
        let mut advanced = false;
        for word in ["const", "unsafe", "async"] {
            if let Some(tail) = strip_rust_word(text, word) {
                text = tail.trim_start();
                advanced = true;
                break;
            }
        }
        if !advanced {
            break;
        }
    }
    if text.is_empty() {
        // Bare qualifiers (`pub`, `pub const`) continue.
        return true;
    }
    let Some(tail) = strip_rust_word(text, "fn") else {
        return false;
    };
    let tail = tail.trim_start();
    let name: String = tail
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() || name.chars().next().is_some_and(|c| c.is_numeric()) {
        // `fn` alone continues; anything else non-name closes.
        return tail.is_empty();
    }
    let after = tail[name.len()..].trim_start();
    if after.is_empty() {
        return true;
    }
    // A still-open generic group continues; anything else closes.
    if after.starts_with('<') {
        let mut depth = 0i32;
        for ch in after.chars() {
            match ch {
                '<' => depth += 1,
                '>' => depth -= 1,
                _ => {}
            }
        }
        return depth > 0;
    }
    false
}

/// Enumerated `impl AnchorMaps` API: (public, private,
/// `#[cfg(test)]`-gated) name sets.
type AnchorApiSets = (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>);

fn anchor_maps_api(block: &str) -> Result<AnchorApiSets, String> {
    require_ascii_audit_input(block, "API enumeration input")?;
    let end = impl_block_end(block);
    let mut public = BTreeSet::new();
    let mut private = BTreeSet::new();
    let mut gated = BTreeSet::new();
    let mut previous = String::new();
    // A signature broken across lines (`pub` / `(crate) fn ...`,
    // `pub fn name` / `(...)`) still enumerates: an unparsed
    // candidate that is a strict signature prefix continues on the
    // next line. A pending prefix that derails -- or dangles at the
    // block end -- fails loudly instead of vanishing.
    let mut pending = String::new();
    for line in block[..end].lines() {
        // Strip each physical line BEFORE joining: a trailing `//`
        // comment ends at its own newline, never swallowing the
        // continuation line (re-stripping inside the method parser
        // is idempotent on valid code).
        let clean = strip_line_noise(line);
        let candidate = if pending.is_empty() {
            clean
        } else {
            format!("{pending}\n{clean}")
        };
        // The gate attribute sits immediately above its method — or
        // on the same line ahead of it. Whitespace-insensitive: a
        // spaced `# [cfg(test)]` line gates exactly like the tight
        // spelling.
        let prev_flat: String = previous.chars().filter(|c| !c.is_whitespace()).collect();
        let prev_gated = prev_flat == "#[cfg(test)]";
        if let Some((name, is_public, same_line_gate)) = parse_impl_method(&candidate) {
            if prev_gated || same_line_gate {
                gated.insert(name.clone());
            }
            if is_public {
                public.insert(name);
            } else {
                private.insert(name);
            }
            previous = candidate;
            pending.clear();
        } else if signature_prefix_open(&candidate) {
            pending = candidate;
        } else if pending.is_empty() {
            previous = candidate;
        } else {
            return Err(format!(
                "unclassifiable method-like text in the AnchorMaps impl: {candidate:?}"
            ));
        }
    }
    if !pending.is_empty() {
        return Err(format!(
            "dangling signature prefix at the end of the AnchorMaps impl: {pending:?}"
        ));
    }
    Ok((public, private, gated))
}

/// The API enumeration sees through visibility and modifier bypasses:
/// a `pub(crate) fn` fd accessor and a `pub const fn` reader, added to
/// a copy of the real sources in memory, must both show up in the
/// public set (where the exact-set assertion would then fail).
#[test]
fn anchor_api_enumeration_catches_bypass_signatures() {
    let code = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let api_of = |code: &str| {
        // Re-blank inside: bypass mutations land after any outer
        // blanking, so the enumeration must see through them here.
        let blanked = blank_rust_noise(code);
        let offset = find_inherent_anchor_impl(&blanked).expect("impl block");
        anchor_maps_api(&blanked[offset..])
    };
    for smuggled in [
        "    pub(crate) fn raw_hash_fd(&self) -> i32 { 0 }\n",
        "    pub const fn fd_accessor(&self) -> i32 { 0 }\n",
    ] {
        let mutated = code.replacen("    pub fn new(", &format!("{smuggled}    pub fn new("), 1);
        assert_ne!(mutated, code, "mutation must apply");
        let (public, _, _) = api_of(&mutated).expect("bypass api scans");
        let name = smuggled
            .split("fn ")
            .nth(1)
            .expect("fn name")
            .split('(')
            .next()
            .expect("name end");
        assert!(
            public.contains(name),
            "enumeration must catch the bypass signature {name}"
        );
    }
    // Block-comment-hidden method (astra N2a): a `/* } */` line ends
    // a naive brace scan early, hiding the live method after it.
    let hidden = code.replacen(
            "        Self::update(self.slots.as_fd(), &slot.to_ne_bytes(), &addr.to_ne_bytes())\n    }\n}",
            "        Self::update(self.slots.as_fd(), &slot.to_ne_bytes(), &addr.to_ne_bytes())\n    }\n    /* } */\n    pub fn smuggled_block(&self) -> i32 { 0 }\n}",
            1,
        );
    assert_ne!(hidden, code, "comment-hiding mutation must apply");
    let (public, _, _) = api_of(&hidden).expect("hidden api scans");
    assert!(
        public.contains("smuggled_block"),
        "enumeration must see through block comments"
    );
    // Same-line-attributed method (astra N3): the line starts with
    // `#`, not a qualifier.
    let attributed = code.replacen(
        "    pub fn new(",
        "    #[inline] pub fn smuggled_attr(&self) -> i32 { 0 }\n    pub fn new(",
        1,
    );
    assert_ne!(attributed, code, "attribute mutation must apply");
    let (public, _, _) = api_of(&attributed).expect("attributed api scans");
    assert!(
        public.contains("smuggled_attr"),
        "enumeration must parse fn after same-line attributes"
    );
    // Spaced attributes and visibility (fix round 4, item 05):
    // `# [inline]`, `# /*gap*/ [inline]`, and `pub (crate) fn`
    // all compile — each smuggled accessor must still enumerate.
    for (smuggled, name) in [
        (
            "    # [inline] pub fn smuggled_spaced_attr(&self) -> i32 { 0 }\n",
            "smuggled_spaced_attr",
        ),
        (
            "    # /*gap*/ [inline] pub fn smuggled_gap_attr(&self) -> i32 { 0 }\n",
            "smuggled_gap_attr",
        ),
        (
            "    pub (crate) fn smuggled_spaced_vis(&self) -> i32 { 0 }\n",
            "smuggled_spaced_vis",
        ),
    ] {
        let mutated = code.replacen("    pub fn new(", &format!("{smuggled}    pub fn new("), 1);
        assert_ne!(mutated, code, "spacing mutation {name} must apply");
        let (public, _, _) = api_of(&mutated).expect("spaced api scans");
        assert!(
            public.contains(name),
            "enumeration must catch the spaced spelling {name}"
        );
    }
    // Non-ASCII inter-token gaps (fix round 5): `rustc` accepts
    // U+200E and U+0085 where the ASCII spacing checks look
    // (`pub`/`(crate)`, `#`/`[`), so each smuggled spelling must
    // fail the audit loudly instead of vanishing. Fixtures are
    // byte-built (`char::from_u32`, never literal non-ASCII) and
    // byte-asserted.
    let lrm = char::from_u32(0x200E).expect("U+200E exists");
    let nel = char::from_u32(0x0085).expect("U+0085 exists");
    let unicode: [(String, &[u8]); 4] = [
        (
            format!("    pub{lrm}(crate) fn smuggled_unicode_vis(&self) -> i32 {{ 0 }}\n"),
            &[0xE2, 0x80, 0x8E],
        ),
        (
            format!("    #{lrm}[inline] pub fn smuggled_unicode_attr(&self) -> i32 {{ 0 }}\n"),
            &[0xE2, 0x80, 0x8E],
        ),
        (
            format!("    pub{nel}(crate) fn smuggled_unicode_nel(&self) -> i32 {{ 0 }}\n"),
            &[0xC2, 0x85],
        ),
        (
            format!("    #{nel}[inline] pub fn smuggled_unicode_attr_nel(&self) -> i32 {{ 0 }}\n"),
            &[0xC2, 0x85],
        ),
    ];
    for (smuggled, utf8) in unicode {
        assert!(
            smuggled.as_bytes().windows(utf8.len()).any(|w| w == utf8),
            "fixture must carry the {utf8:02X?} bytes"
        );
        let mutated = code.replacen("    pub fn new(", &format!("{smuggled}    pub fn new("), 1);
        assert_ne!(mutated, code, "unicode mutation must apply");
        assert!(
            api_of(&mutated).is_err(),
            "enumeration must fail loudly on non-ASCII gaps: {smuggled:?}"
        );
    }
    // Newline-split signatures (fix round 5): `rustc` accepts a
    // method signature broken across lines, so each smuggled
    // spelling must still enumerate.
    for (smuggled, name) in [
        (
            "    pub\n    (crate) fn smuggled_split_vis(&self) -> i32 { 0 }\n",
            "smuggled_split_vis",
        ),
        (
            "    pub fn smuggled_split_params\n    (&self) -> i32 { 0 }\n",
            "smuggled_split_params",
        ),
    ] {
        let mutated = code.replacen("    pub fn new(", &format!("{smuggled}    pub fn new("), 1);
        assert_ne!(mutated, code, "split mutation {name} must apply");
        let (public, _, _) = api_of(&mutated).expect("split api scans");
        assert!(
            public.contains(name),
            "enumeration must catch the split spelling {name}"
        );
    }
}

/// The impl-block predicates see through comments and paths: a
/// trait impl for `self::AnchorMaps` (sol F1/S5), a commented
/// `for` (astra N2b), and a commented inherent header (a second
/// inherent block must count) — each proven by appending the
/// bypass to a copy of the real production code in memory.
#[test]
fn anchor_impl_predicates_catch_comment_and_path_bypasses() {
    let production = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let code = blank_rust_noise(production);
    assert_eq!(
        scan_anchor_impls(&code).expect("real code scans"),
        (1, false),
        "real code: exactly one inherent block, no trait impl"
    );
    let slf = format!("{code}\nimpl std::fmt::Debug for self::AnchorMaps {{}}\n");
    assert!(
        scan_anchor_impls(&blank_rust_noise(&slf))
            .expect("path bypass scans")
            .1,
        "`for self::AnchorMaps` must read as a trait impl"
    );
    let commented = format!("{code}\nimpl Foo for /*x*/ AnchorMaps {{}}\n");
    assert!(
        scan_anchor_impls(&blank_rust_noise(&commented))
            .expect("commented bypass scans")
            .1,
        "commented `for` impl must read as a trait impl"
    );
    let second = format!("{code}\nimpl /*x*/ AnchorMaps {{}}\n");
    assert_eq!(
        scan_anchor_impls(&blank_rust_noise(&second))
            .expect("second inherent scans")
            .0,
        2,
        "commented inherent impl must count"
    );
    // Generic trait arguments on the trait path (fix round 4, item
    // 04): the trait name parses, then a balanced `<…>` span, then
    // `for AnchorMaps` — each must read as a trait impl, never
    // silence (the `AsRef<OwnedFd>` spelling is a working fd leak
    // via `as_ref`).
    for header in [
        "impl<T> Evil<T> for AnchorMaps {}",
        "impl Evil2<T> for AnchorMaps {}",
        "impl AsRef<OwnedFd> for AnchorMaps {}",
    ] {
        let mutated = format!("{code}\n{header}\n");
        assert!(
            scan_anchor_impls(&blank_rust_noise(&mutated))
                .expect("generic header scans")
                .1,
            "`{header}` must read as a trait impl"
        );
    }
    // Spaced qualified subject paths (fix round 5): gaps around
    // `::` compile (`for self :: AnchorMaps`, comment-separated --
    // blanked to spaces upstream -- and leading `:: AnchorMaps`),
    // so each must read as a trait impl, never silence.
    for header in [
        "impl Evil for self :: AnchorMaps {}",
        "impl AsRef<OwnedFd> for self /*gap*/ :: AnchorMaps {}",
        "impl Evil for :: AnchorMaps {}",
        "impl Evil for crate :: AnchorMaps {}",
    ] {
        let mutated = format!("{code}\n{header}\n");
        assert!(
            scan_anchor_impls(&blank_rust_noise(&mutated))
                .expect("spaced header scans")
                .1,
            "`{header}` must read as a trait impl"
        );
    }
    // Raw-identifier subjects (fix round 5): `r#AnchorMaps` denotes
    // the same type, so a trait impl for it must read as a trait
    // impl -- and a bare `impl r#AnchorMaps` as a second inherent
    // block, never silence.
    for header in [
        "impl AsRef<OwnedFd> for r#AnchorMaps {}",
        "impl std::fmt::Debug for r#AnchorMaps {}",
    ] {
        let mutated = format!("{code}\n{header}\n");
        assert!(
            scan_anchor_impls(&blank_rust_noise(&mutated))
                .expect("raw-ident header scans")
                .1,
            "`{header}` must read as a trait impl"
        );
    }
    let inherent = format!("{code}\nimpl r#AnchorMaps {{}}\n");
    assert_eq!(
        scan_anchor_impls(&blank_rust_noise(&inherent)).expect("inherent raw scans"),
        (2, false),
        "`impl r#AnchorMaps` must read as a second inherent block"
    );
    // Generic-nested names (fix round 5): `impl Wrapper<AnchorMaps>`
    // is an unrelated inherent block -- `AnchorMaps` occurs only
    // inside `<...>` -- so the scan must stay `(1, false)`.
    let wrapped = format!("{code}\nimpl Wrapper<AnchorMaps> {{}}\n");
    assert_eq!(
        scan_anchor_impls(&blank_rust_noise(&wrapped)).expect("wrapped header scans"),
        (1, false),
        "`impl Wrapper<AnchorMaps>` must not count as an AnchorMaps block"
    );
    // Non-ASCII in an impl header (fix round 5): a U+200E or
    // U+0085 gap between `for` and the subject must fail the
    // scan loudly. Byte-built (`char::from_u32`, never literal
    // non-ASCII) and byte-asserted.
    let lrm = char::from_u32(0x200E).expect("U+200E exists");
    let nel = char::from_u32(0x0085).expect("U+0085 exists");
    let non_ascii: [(String, &[u8]); 2] = [
        (
            format!("impl Evil for{lrm}AnchorMaps {{}}"),
            &[0xE2, 0x80, 0x8E],
        ),
        (format!("impl Evil for{nel}AnchorMaps {{}}"), &[0xC2, 0x85]),
    ];
    for (header, utf8) in non_ascii {
        assert!(
            header.as_bytes().windows(utf8.len()).any(|w| w == utf8),
            "fixture must carry the {utf8:02X?} bytes"
        );
        let mutated = format!("{code}\n{header}\n");
        assert!(
            scan_anchor_impls(&blank_rust_noise(&mutated)).is_err(),
            "scan must fail loudly on non-ASCII: {header:?}"
        );
    }
}

/// Macros cannot smuggle handle methods (astra N5, design decision
/// (i)): text enumeration is blind to macro-generated methods, so
/// macros are forbidden instead — no `macro_rules!` in production
/// code, and no invocations in the `impl AnchorMaps` region except
/// the two allowlisted `std::ptr::addr_of_mut!` call sites the map
/// syscalls need. (`rustc`-based enumeration was the alternative;
/// the forbid is proportionate: the handle region legitimately
/// contains no macros but those two call sites.)
#[test]
fn anchor_impl_region_forbids_macros() {
    let production = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let code = blank_rust_noise(production);
    // The blind spot this closes: a macro-generated read method is
    // invisible to text enumeration AND trips no other pin — the
    // enumeration still reports the pinned sets under the mutation.
    let mutated = code.replacen(
            "    pub fn new(",
            "    macro_rules! smuggled_method { () => { pub fn smuggled_macro(&self) -> i32 { 0 } } }\n    smuggled_method!();\n    pub fn new(",
            1,
        );
    assert_ne!(mutated, code, "macro mutation must apply");
    let blanked_mut = blank_rust_noise(&mutated);
    let offset = find_inherent_anchor_impl(&blanked_mut).expect("impl block");
    let (public, private, _) = anchor_maps_api(&blanked_mut[offset..]).expect("hole demo api");
    assert_eq!(
        public,
        BTreeSet::from([
            "new".to_string(),
            "remove".to_string(),
            "set_slot".to_string()
        ]),
        "hole demo: enumeration misses macro-generated methods"
    );
    assert_eq!(
        private,
        BTreeSet::from(["update".to_string(), "delete".to_string()]),
        "hole demo: private set also blind to macro methods"
    );
    assert_eq!(
        scan_anchor_impls(&blanked_mut).expect("hole demo scans"),
        (1, false),
        "hole demo: impl predicates miss macro methods"
    );
    // The close: real code passes the forbid, every macro mutation
    // fails it.
    check_handle_region_has_no_macros(&code).expect("real code passes the macro forbid");
    assert!(
        check_handle_region_has_no_macros(&blanked_mut).is_err(),
        "forbid must reject the macro-generated method"
    );
    // Invocation-only proof (the definition lives outside the
    // region — the invocation still fails).
    let invoked = code.replacen("    pub fn new(", "    smuggled!();\n    pub fn new(", 1);
    assert_ne!(invoked, code, "invocation mutation must apply");
    assert!(
        check_handle_region_has_no_macros(&blank_rust_noise(&invoked)).is_err(),
        "forbid must reject a bare macro invocation in the region"
    );
    // Definition-only proof (outside the region, still forbidden).
    let defined = format!("{code}\nmacro_rules! evil {{ () => {{}} }}\n");
    assert!(
        check_handle_region_has_no_macros(&blank_rust_noise(&defined)).is_err(),
        "forbid must reject macro_rules in production code"
    );
    // Spacing bypasses (fix round 4, item 07): `mac! ()`,
    // `mac ! ()`, and comment-separated equivalents all compile,
    // as does a spaced `include!` — every spelling must fail the
    // forbid (comments blank to spaces upstream, like whitespace).
    for invocation in [
        "    smuggled ! ();\n",
        "    smuggled! ();\n",
        "    mkacc! ();\n",
        "    mkacc ! ();\n",
        "    include! (\"extra_methods.rs\");\n",
        "    smuggled /*c*/ ! /*c*/ ();\n",
    ] {
        let mutated = code.replacen(
            "    pub fn new(",
            &format!("{invocation}    pub fn new("),
            1,
        );
        assert_ne!(mutated, code, "spacing mutation {invocation:?} must apply");
        assert!(
            check_handle_region_has_no_macros(&blank_rust_noise(&mutated)).is_err(),
            "forbid must reject the spaced invocation {invocation:?}"
        );
    }
    // Keyword-led unary `!` (fix round 5): `if !(...)` and `return
    // !(...)` are ordinary negation -- a strict keyword can never name
    // a macro, spaced or tight -- so each must pass the forbid.
    for stmt in [
        "    if !(ready) { return; }\n",
        "    if!(ready) { return; }\n",
        "    return !(ready);\n",
    ] {
        let mutated = code.replacen("    pub fn new(", &format!("{stmt}    pub fn new("), 1);
        assert_ne!(mutated, code, "unary mutation {stmt:?} must apply");
        check_handle_region_has_no_macros(&blank_rust_noise(&mutated))
            .expect("forbid must accept keyword-led unary `!`");
    }
    // Non-ASCII macro gaps and idents (fix round 5): `mm!` plus a
    // U+0085/U+200E gap, and a non-ASCII invocation (U+00E9
    // `!()`), all compile -- each must fail the forbid loudly.
    // Fixtures are byte-built (`char::from_u32`, never literal
    // non-ASCII) and byte-asserted.
    let lrm = char::from_u32(0x200E).expect("U+200E exists");
    let nel = char::from_u32(0x0085).expect("U+0085 exists");
    let eacute = char::from_u32(0xE9).expect("U+00E9 exists");
    let unicode: [(String, &[u8]); 3] = [
        (format!("    mm!{nel}();\n"), &[0xC2, 0x85]),
        (format!("    mm!{lrm}();\n"), &[0xE2, 0x80, 0x8E]),
        (format!("    {eacute}!();\n"), &[0xC3, 0xA9]),
    ];
    for (invocation, utf8) in unicode {
        assert!(
            invocation.as_bytes().windows(utf8.len()).any(|w| w == utf8),
            "fixture must carry the {utf8:02X?} bytes"
        );
        let mutated = code.replacen(
            "    pub fn new(",
            &format!("{invocation}    pub fn new("),
            1,
        );
        assert_ne!(mutated, code, "unicode mutation {invocation:?} must apply");
        assert!(
            check_handle_region_has_no_macros(&blank_rust_noise(&mutated)).is_err(),
            "forbid must fail loudly on non-ASCII: {invocation:?}"
        );
    }
}

/// Structural I6: the anchor handle exposes exactly its write-only
/// API — no read method under any name, no second impl block, no
/// trait impl anywhere in the file. Renamed reads (`get_slot`,
/// `lookup_raw`, `AsRawFd`, manual `Debug`) all fail here, where the
/// old exact-name grep passed. The interim teardown primitives
/// (`remove`/`set_slot` plus their `update`/`delete` helpers) must be
/// `#[cfg(test)]`-gated: unrestricted bookkeeping has no place in the
/// non-test API (production teardown is W3-2's kernel-side
/// slot/generation command). The literal `derive(Debug)` mutation
/// test is kept below as well.
#[test]
fn anchor_handle_exposes_exact_write_api() {
    // Production code only: this test's own needles live in `mod tests`.
    // Noise-blanked throughout, so comments and strings shape neither
    // the predicates nor the enumeration.
    let production = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let code = blank_rust_noise(production);
    // Exactly one inherent impl, and no trait impl for the handle
    // anywhere in production code (manual `Debug`/`Display`/`AsRawFd`/
    // `Deref` included; `anchor_maps_implements_no_leak_traits`
    // backs this structurally for the whole crate). The scan sees
    // through comments and paths (`impl /*x*/ AnchorMaps`,
    // `for self::AnchorMaps`).
    assert_eq!(
        scan_anchor_impls(&code).expect("real code scans"),
        (1, false),
        "exactly one inherent impl AnchorMaps block, no trait impl for it"
    );
    // The block's method names, exactly: any added method — read,
    // write, or otherwise — fails here.
    let offset = find_inherent_anchor_impl(&code).expect("impl block");
    let (public, private, gated) = anchor_maps_api(&code[offset..]).expect("real code api");
    assert_eq!(
        public,
        BTreeSet::from([
            "new".to_string(),
            "remove".to_string(),
            "set_slot".to_string()
        ]),
        "public AnchorMaps API must stay exactly the write-only set"
    );
    assert_eq!(
        private,
        BTreeSet::from(["update".to_string(), "delete".to_string()]),
        "private AnchorMaps helpers must stay exactly update/delete"
    );
    assert_eq!(
        gated,
        BTreeSet::from([
            "remove".to_string(),
            "set_slot".to_string(),
            "update".to_string(),
            "delete".to_string()
        ]),
        "interim teardown must be #[cfg(test)]-gated out of the non-test API"
    );
    // Kept: the literal `Debug`-derive mutation test (M4), on the
    // blanked handle region (a `derive` in a comment cannot trip it).
    let handle = blank_rust_noise(
        production
            .split_once("Write-only anchor handle")
            .expect("AnchorMaps block")
            .1
            .split_once("// aya loader")
            .expect("handle block end")
            .0,
    );
    for forbidden in ["derive(Debug)", "derive (Debug)"] {
        assert!(
            !handle.contains(forbidden),
            "AnchorMaps must not contain {forbidden:?}"
        );
    }
}

/// The pointer guard is exactly 2^56: a value pin so a
/// guard-coarsening mutation (2^57 admits contract-forbidden
/// addresses) fails structurally. Behavioral endpoints
/// (start/end at exactly 2^56, the mid-range case, the below-guard
/// accept) live in `pointer_guard_rejects_each_endpoint_at_2pow56`.
/// The page granule is queried from the running kernel; x86-64
/// Linux always has 4 KiB pages, so the exact pin is retained
/// there and the general shape (power of two, at least 4 KiB) is
/// pinned everywhere.
#[test]
fn pointer_guard_constant_is_exact() {
    assert_eq!(POINTER_GUARD, 1u64 << 56);
    assert!(page_granule() >= 4096 && page_granule().is_power_of_two());
    #[cfg(target_arch = "x86_64")]
    assert_eq!(page_granule(), 4096);
}

/// Selector encoding: a pidfd numbered 0 must be rejected, never
/// encoded. The kernel narrows the task iterator only on `pid_fd != 0`,
/// so encoding fd 0 with `iter_info_len = 16` silently selects a
/// whole-system walk. `None` stays the only whole-system encoding.
#[test]
fn pidfd_zero_selector_is_rejected_not_whole_system() {
    // Borrowed, never owned or closed: fd 0 here stands in for a
    // caller's pidfd that landed on descriptor 0 (stdin closed).
    let zero = unsafe { BorrowedFd::borrow_raw(0) };
    let err =
        encode_task_vma_selector(Some(zero)).expect_err("pidfd 0 must be rejected, never encoded");
    assert_eq!(
        err.raw_os_error(),
        Some(libc::EINVAL),
        "fd-0 rejection must be EINVAL raised before any syscall"
    );
    // A nonzero pidfd still selects the per-pid walk.
    let null = std::fs::File::open("/dev/null").expect("open /dev/null");
    assert_ne!(null.as_raw_fd(), 0, "test needs a nonzero fd");
    let (info, len) = encode_task_vma_selector(Some(null.as_fd())).expect("nonzero encodes");
    assert_eq!(info.pid_fd, null.as_raw_fd() as u32);
    assert_eq!(info.tid, 0);
    assert_eq!(info.pid, 0);
    assert_eq!(len, size_of::<IterLinkInfo>() as u32);
    // `None` is the only whole-system encoding.
    let (info, len) = encode_task_vma_selector(None).expect("None encodes");
    assert_eq!(info.pid_fd, 0);
    assert_eq!(len, 0);
}

/// Raw syscalls fail closed (not panic, not success) on invalid fds.
/// Unprivileged: `/dev/null` is never a BPF object.
#[test]
fn raw_syscalls_fail_closed_on_invalid_fds() {
    let null = std::fs::File::open("/dev/null").expect("open /dev/null");
    let link = link_create_task_vma(null.as_fd(), None);
    assert!(link.is_err(), "link create on /dev/null must fail");
    let link_pid = link_create_task_vma(null.as_fd(), Some(null.as_fd()));
    assert!(
        link_pid.is_err(),
        "per-pid link create on /dev/null must fail"
    );
    let iter = iter_create(null.as_fd());
    assert!(iter.is_err(), "iter create on /dev/null must fail");
    // The constructor rejects non-map fds outright now; the raw
    // update/delete paths below still fail closed at the syscall.
    assert!(
        AnchorMaps::new(
            null.as_fd().try_clone_to_owned().expect("clone"),
            null.as_fd().try_clone_to_owned().expect("clone"),
        )
        .is_err(),
        "AnchorMaps::new on /dev/null must fail"
    );
    assert!(
        AnchorMaps::update(null.as_fd(), &1u64.to_ne_bytes(), &[0u8; 16]).is_err(),
        "map update on /dev/null must fail"
    );
    assert!(
        AnchorMaps::delete(null.as_fd(), &1u64.to_ne_bytes()).is_err(),
        "map delete on /dev/null must fail"
    );
}

/// The `bpf()` observation seam moves on a real syscall: one
/// invalid-command probe (EINVAL before any privilege check, no
/// side effects) advances the counter. `>`, not `== before + 1`:
/// sibling tests may issue their own failing probes on other
/// threads; exactness is pinned by the single-test privileged
/// denial cell instead.
#[test]
fn bpf_call_counter_observes_real_syscalls() {
    let before = test_bpf_call_count();
    let error =
        bpf(u32::MAX, std::ptr::null_mut(), 0).expect_err("an invalid bpf() command must fail");
    assert_eq!(
        error.raw_os_error(),
        Some(libc::EINVAL),
        "the probe must fail closed with EINVAL"
    );
    assert!(
        test_bpf_call_count() > before,
        "the seam must observe the attempted syscall"
    );
}

/// `AnchorMaps::new` validates handles, not just ownership: a
/// read-mode fd and a write-mode non-map fd must both fail — the
/// first at the access-mode check, the second at `GET_INFO`.
#[test]
fn anchor_maps_reject_invalid_handles() {
    let null_ro = std::fs::File::open("/dev/null").expect("open /dev/null");
    // (`AnchorMaps` has no `Debug` by design, so `expect_err` is
    // unavailable: match explicitly instead.)
    let err = match AnchorMaps::new(
        null_ro.as_fd().try_clone_to_owned().expect("clone"),
        null_ro.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("read-mode fds must fail the WRONLY check"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    let null_wo = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .expect("open /dev/null O_WRONLY");
    assert_ne!(
        unsafe { libc::fcntl(null_wo.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE,
        libc::O_RDONLY,
        "test needs a write-mode fd"
    );
    assert!(
        AnchorMaps::new(
            null_wo.as_fd().try_clone_to_owned().expect("clone"),
            null_wo.as_fd().try_clone_to_owned().expect("clone"),
        )
        .is_err(),
        "a write-mode non-map fd must fail GET_INFO validation"
    );
}

/// Test-only raw map creation (`BPF_MAP_CREATE` prefix
/// `{type@0,key@4,value@8,max@12,flags@16}` per `linux/bpf.h`).
fn test_create_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct CreateAttr {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
        reserved: [u64; 8],
    }
    let mut attr = CreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags,
        reserved: [0; 8],
    };
    let fd = bpf(
        BPF_MAP_CREATE,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<CreateAttr>(),
    )?;
    // SAFETY: the syscall returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Privileged: the constructor accepts genuine `WRONLY` anchor maps
/// and rejects every wrong handle — swapped roles, a size-mismatched
/// map (the over-read shape: ARRAY 4/16 as `slots`), a readable map,
/// and a non-map fd. Run as root with `--ignored`.
#[test]
#[ignore = "privileged: creates real BPF maps for handle validation"]
fn anchor_maps_validate_real_handles() {
    // Genuine pair first: must construct.
    let hash = test_create_map(BPF_MAP_TYPE_HASH, 8, 16, ANCHOR_SLOTS, BPF_F_WRONLY)
        .expect("create WRONLY hash (run as root)");
    let slots = test_create_map(BPF_MAP_TYPE_ARRAY, 4, 8, ANCHOR_SLOTS, BPF_F_WRONLY)
        .expect("create WRONLY array (run as root)");
    let maps = AnchorMaps::new(
        hash.as_fd().try_clone_to_owned().expect("clone"),
        slots.as_fd().try_clone_to_owned().expect("clone"),
    )
    .expect("genuine WRONLY anchor maps construct");
    // Teardown primitives work on the real maps: slot bookkeeping
    // writes, and deleting an absent key fails ENOENT (already clear).
    maps.set_slot(0, 0x1234_5678)
        .expect("slot write on a real slots map");
    let err = maps
        .remove(0x1234_5678)
        .expect_err("absent key deletes fail");
    assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    // Swapped roles: the hash is no ARRAY and the slots no HASH.
    // (No `Debug` on `AnchorMaps`, so no `expect_err`: match instead.)
    let err = match AnchorMaps::new(
        slots.as_fd().try_clone_to_owned().expect("clone"),
        hash.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("swapped map roles must fail"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    // Size-mismatched map as `slots`: ARRAY key 4 value 16. Without
    // validation, `set_slot` would hand the kernel an 8-byte buffer
    // for a 16-byte value — a stack over-read into the map.
    let wide = test_create_map(BPF_MAP_TYPE_ARRAY, 4, 16, ANCHOR_SLOTS, BPF_F_WRONLY)
        .expect("create WRONLY wide array");
    let err = match AnchorMaps::new(
        hash.as_fd().try_clone_to_owned().expect("clone"),
        wide.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("a value-16 map as slots must fail"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    // Readable (non-WRONLY) maps: same shape, wrong access mode.
    let hash_rd =
        test_create_map(BPF_MAP_TYPE_HASH, 8, 16, ANCHOR_SLOTS, 0).expect("create readable hash");
    let err = match AnchorMaps::new(
        hash_rd.as_fd().try_clone_to_owned().expect("clone"),
        slots.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("a readable hash fd must fail the WRONLY check"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    // Wrong capacity.
    let short =
        test_create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 512, BPF_F_WRONLY).expect("create short array");
    let err = match AnchorMaps::new(
        hash.as_fd().try_clone_to_owned().expect("clone"),
        short.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("a short slots map must fail"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
}

#[test]
fn verifier_log_extraction_reports_kernel_log() {
    let denial = LoadError::Program(aya::programs::ProgramError::LoadError {
        io_error: io::Error::from_raw_os_error(libc::EACCES),
        verifier_log: aya_obj::VerifierLog::new("R1 invalid mem access\n".to_string()),
    });
    assert_eq!(
        verifier_log_of(&denial).as_deref(),
        Some("R1 invalid mem access\n"),
        "a verifier EACCES must retain its log, never pass as unprivileged"
    );
    let nested = LoadError::Ebpf(aya::EbpfError::ProgramError(
        aya::programs::ProgramError::LoadError {
            io_error: io::Error::from_raw_os_error(libc::EACCES),
            verifier_log: aya_obj::VerifierLog::new("back-edge\n".to_string()),
        },
    ));
    assert_eq!(verifier_log_of(&nested).as_deref(), Some("back-edge\n"));
    assert_eq!(verifier_log_of(&LoadError::MissingProgram("x")), None);
    assert_eq!(
        verifier_log_of(&LoadError::FdClone(io::Error::from_raw_os_error(
            libc::EMFILE
        ))),
        None
    );
}

/// The anchor run is per-pid on the observer: `config[0]` carries
/// the observer tgid the anchor program installs for (offset 28,
/// layout pinned against the C header by the compile-time asserts).
#[test]
fn identity_config_binds_observer_tgid() {
    let config = IdentityConfig {
        generation: 7,
        arena_base: 0x1000,
        arena_len: 8192,
        slots: 1,
        observer_tgid: 4242,
        target_tgid: 0,
        target_tid: 0,
    };
    assert_eq!(size_of::<IdentityConfig>(), 40);
    assert_eq!(std::mem::offset_of!(IdentityConfig, observer_tgid), 28);
    assert_eq!(config.observer_tgid, 4242);
}

/// The anchor program detects a mid-pass slot change — the anchor page
/// remapped during the walk, or an overflow-discarded `DUP` followed by
/// a replay carrying a new inode. A per-slot observed-generation marker
/// distinguishes a current-pass change (contested: `CONFLICT`, installs
/// nothing) from stale previous-pass bookkeeping (a legitimate
/// between-passes reinstall). Structural pin on the C source: the guard
/// must consult the observed map before installation. Behavioral
/// C-logic coverage lives in the host harness
/// (`anchor_host_harness_replay_and_arena_behavior`); live
/// overflow-replay coverage needs attach + arena control (W3-2).
#[test]
fn anchor_program_guards_mid_pass_slot_changes() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let c = std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.c"))
        .expect("read C source");
    for needle in [
        "anchor_observed",
        "observed_cell == gen + 1",
        "old != addr",
        "*observed_cell = gen + 1",
    ] {
        assert!(
            c.contains(needle),
            "anchor C must contain the mid-pass guard piece {needle:?}"
        );
    }
    let guard = c.find("observed_cell == gen").expect("guard");
    let install = c.find("p11_map_update(&anchors").expect("install");
    assert!(
        guard < install,
        "the mid-pass guard must precede installation"
    );
}

/// Arena configs are validated before iteration: oversized slot
/// counts, over-long arenas (the truncation shape), misaligned bases,
/// wrapping ranges, and empty arenas with live slots all fail loudly.
#[test]
fn validate_arena_config_rejects_nonsense() {
    let good = IdentityConfig {
        generation: 7,
        arena_base: 0x7f00_0000_0000,
        arena_len: 4 * anchor_stride(),
        slots: 4,
        observer_tgid: 4242,
        target_tgid: 0,
        target_tid: 0,
    };
    assert_eq!(validate_arena_config(&good), Ok(()));
    // Full capacity is fine.
    let full = IdentityConfig {
        slots: ANCHOR_SLOTS,
        arena_len: u64::from(ANCHOR_SLOTS) * anchor_stride(),
        ..good
    };
    assert_eq!(validate_arena_config(&full), Ok(()));
    // Zero slots with an empty arena is coherent (installs nothing).
    let idle = IdentityConfig {
        slots: 0,
        arena_len: 0,
        ..good
    };
    assert_eq!(validate_arena_config(&idle), Ok(()));
    let bad_slots = IdentityConfig {
        slots: ANCHOR_SLOTS + 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&bad_slots),
        Err(ArenaConfigError::TooManySlots)
    );
    let bad_len = IdentityConfig {
        arena_len: u64::from(ANCHOR_SLOTS) * anchor_stride() + 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&bad_len),
        Err(ArenaConfigError::ArenaTooLong)
    );
    // The finding's trigger shape: an arena big enough for the slot
    // quotient to exceed u32.
    let huge = IdentityConfig {
        arena_len: (u64::from(u32::MAX) + 2) * anchor_stride(),
        ..good
    };
    assert_eq!(
        validate_arena_config(&huge),
        Err(ArenaConfigError::ArenaTooLong)
    );
    let bad_base = IdentityConfig {
        arena_base: good.arena_base + 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&bad_base),
        Err(ArenaConfigError::BaseMisaligned)
    );
    let wrapped = IdentityConfig {
        arena_base: u64::MAX - 0x1000 + 1,
        arena_len: 0x2000,
        ..good
    };
    assert_eq!(
        validate_arena_config(&wrapped),
        Err(ArenaConfigError::RangeOverflow)
    );
    let empty = IdentityConfig {
        arena_len: 0,
        slots: 4,
        ..good
    };
    assert_eq!(
        validate_arena_config(&empty),
        Err(ArenaConfigError::EmptyArena)
    );
    // The round-2 finding's shape: a 1-byte arena cannot contain any
    // page VMA, yet the start-address filter alone would admit one.
    let sliver = IdentityConfig {
        arena_base: 0x1000,
        arena_len: 1,
        slots: 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&sliver),
        Err(ArenaConfigError::LenMisaligned)
    );
    // A single page cannot hold a stride-spaced slot either.
    let short = IdentityConfig {
        arena_len: page_granule(),
        slots: 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&short),
        Err(ArenaConfigError::ArenaTooShort)
    );
    // Three strides cannot hold four slots.
    let narrow = IdentityConfig {
        arena_len: 3 * anchor_stride(),
        slots: 4,
        ..good
    };
    assert_eq!(
        validate_arena_config(&narrow),
        Err(ArenaConfigError::ArenaTooShort)
    );
    // A larger-than-needed reservation: on aarch64 the derived-
    // geometry BPF side folds `arena_len / slots` into its stride,
    // so extra length would widen the stride and mis-attribute
    // slots (5 strides over 4 slots derives page 5120 on a 4 KiB
    // kernel; 8 strides over 4 derives a clean but wrong 2x stride)
    // and the exact-shape refusal applies. On x86-64 the BPF side
    // uses compile-time geometry, so roomy validates as at base.
    let roomy = IdentityConfig {
        arena_len: 5 * anchor_stride(),
        slots: 4,
        ..good
    };
    #[cfg(target_arch = "aarch64")]
    assert_eq!(
        validate_arena_config(&roomy),
        Err(ArenaConfigError::ArenaTooLongForSlots)
    );
    #[cfg(not(target_arch = "aarch64"))]
    assert_eq!(validate_arena_config(&roomy), Ok(()));
    let doubled = IdentityConfig {
        arena_len: 8 * anchor_stride(),
        slots: 4,
        ..good
    };
    #[cfg(target_arch = "aarch64")]
    assert_eq!(
        validate_arena_config(&doubled),
        Err(ArenaConfigError::ArenaTooLongForSlots)
    );
    #[cfg(not(target_arch = "aarch64"))]
    assert_eq!(validate_arena_config(&doubled), Ok(()));
    // The exact-fit shapes above stay valid, and the zero-slot idle
    // shape installs nothing on either geometry.
    assert_eq!(validate_arena_config(&idle), Ok(()));
}

/// Fork-safety pin: the probe child must use a page granule resolved
/// in the parent before `fork()`, never a first `page_granule()`
/// call (OnceLock + sysconf) inside the child. Structural: the
/// pre-fork local appears before the fork and no `page_granule()`
/// call remains after it inside `spawn_exec_mapping_child`.
#[test]
fn probe_child_uses_prefork_granule() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(root.join("src/attach/identity_iter/probe.rs"))
        .expect("read probe source");
    let start = source
        .find("pub fn spawn_exec_mapping_child")
        .expect("spawn fn present");
    let fork_at = source[start..].find("libc::fork()").expect("fork present") + start;
    let granule_at = source[start..fork_at]
        .find("let granule = page_granule()")
        .expect("granule resolved before fork in parent");
    assert!(granule_at < fork_at - start);
    let child_region = &source[fork_at..];
    let child_end = child_region
        .find("// SAFETY: parent:")
        .expect("parent resume present");
    assert!(
        !child_region[..child_end].contains("page_granule()"),
        "forked child must not call page_granule() (OnceLock/sysconf)"
    );
    // The child must actually USE the pre-fork local as its mapping
    // length: replacing it with a literal granule (4096) would leave
    // the checks above green while breaking 16 KiB/64 KiB kernels.
    let child = &child_region[..child_end];
    let mmap_at = child.find("libc::mmap(").expect("child mmap present");
    let mmap_args = &child[mmap_at..mmap_at + 400];
    assert!(
        mmap_args.contains("granule,") || mmap_args.contains("granule\n"),
        "child mmap must use the pre-fork granule local, got: {mmap_args:.200}"
    );
    assert!(
        !mmap_args.contains("4096"),
        "child mmap length must not be a literal granule"
    );
}

/// Page-granule calibration sites pin: the instance calibrate, the
/// prearm witness calibration, and the unbound-exe probe tail each
/// derive their one-page mapping length from the running kernel's
/// granule (`page_granule()` or the same sysconf rule), never a
/// literal 4096 mapping length. On a 4 KiB host a literal mutant is
/// observationally equivalent, so the sites are pinned at their
/// source seam in the default suite.
#[test]
fn calibration_sites_use_kernel_granule_not_literal() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let checks: [(&str, &str, &str); 3] = [
        (
            "src/attach/instance.rs",
            "let granule = crate::attach::identity_iter::page_granule();",
            "granule as usize",
        ),
        (
            "src/attach/prearm_witness.rs",
            "let granule = crate::attach::identity_iter::page_granule();",
            "granule as usize",
        ),
        (
            "src/discovery/unbound_exe.rs",
            "let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })",
            "page,",
        ),
    ];
    for (file, derivation, use_site) in checks {
        let source = std::fs::read_to_string(root.join(file)).expect("read calibration source");
        let at = source
            .find(derivation)
            .unwrap_or_else(|| panic!("{file} must derive its granule from the kernel"));
        let region = &source[at..(at + 1600).min(source.len())];
        assert!(
            region.contains(use_site),
            "{file} calibration mapping must use the derived granule"
        );
        // The length argument of the calibration mmap itself (the
        // first mmap at or after the derivation), parsed by
        // top-level commas: a literal or shadowed length fails even
        // though `granule` still appears elsewhere in the region.
        let mmap_at = region
            .find("libc::mmap(")
            .unwrap_or_else(|| panic!("{file} calibration mapping must call libc::mmap"));
        let args_at = mmap_at + "libc::mmap(".len();
        let mut depth = 1usize;
        let mut split_at = Vec::new();
        let mut end_at = None;
        for (offset, ch) in region[args_at..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end_at = Some(args_at + offset);
                        break;
                    }
                }
                ',' if depth == 1 => split_at.push(args_at + offset),
                _ => {}
            }
        }
        let end_at = end_at.unwrap_or_else(|| panic!("{file} calibration mmap must close"));
        let mut args = Vec::new();
        let mut prev = args_at;
        for at in split_at {
            args.push(region[prev..at].trim());
            prev = at + 1;
        }
        args.push(region[prev..end_at].trim());
        if args.last() == Some(&"") {
            args.pop();
        }
        assert_eq!(
            args.len(),
            6,
            "{file} calibration mmap must keep six arguments"
        );
        assert_eq!(
            args[1],
            use_site.trim_end_matches(','),
            "{file} calibration mmap length must be the derived granule expression"
        );
    }
}

/// The anchor program enforces full VMA containment in the arena, not
/// just the start address: a VMA starting inside the reservation but
/// extending past its end is a shape failure, never an install.
/// Structural pin (behavioral C-logic cases live in the host
/// harness; live containment coverage needs attach, W3-2).
#[test]
fn anchor_program_enforces_vma_containment() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let c = std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.c"))
        .expect("read C source");
    assert!(
        c.contains("end > base + len"),
        "anchor C must check VMA end containment against the arena"
    );
}

#[test]
fn scope_bitmap_helpers_set_and_test() {
    let mut bitmap = vec![0u64; SCOPE_WORDS];
    assert!(scope_set_bit(&mut bitmap, 1));
    assert!(scope_set_bit(&mut bitmap, 64));
    assert!(scope_set_bit(&mut bitmap, 4_194_303));
    assert!(!scope_set_bit(&mut bitmap, 4_194_304));
    assert!(scope_test_bit(&bitmap, 1));
    assert!(scope_test_bit(&bitmap, 64));
    assert!(scope_test_bit(&bitmap, 4_194_303));
    assert!(!scope_test_bit(&bitmap, 2));
    assert!(!scope_test_bit(&bitmap, 4_194_304));
    assert!(!scope_set_bit(&mut bitmap[..10], 4_194_303));
    assert!(!scope_test_bit(&bitmap[..10], 4_194_303));
}

// -- D2c BTF deny (RED-first) -------------------------------------------

/// Byte-constructed minimal BTF blob: types appended in id order
/// (1-based), strings NUL-terminated from offset 1 (offset 0 is the
/// anonymous empty name). Pure ASCII fixtures; no real kernel bytes.
struct BtfFixture {
    types: Vec<u8>,
    strings: Vec<u8>,
}

impl BtfFixture {
    fn new() -> Self {
        Self {
            types: Vec::new(),
            strings: vec![0],
        }
    }

    fn intern(&mut self, text: &str) -> u32 {
        let offset = self.strings.len() as u32;
        self.strings.extend_from_slice(text.as_bytes());
        self.strings.push(0);
        offset
    }

    fn header(&mut self, name_off: u32, kind: u32, vlen: u32, size_or_type: u32) {
        let info = (kind << 24) | (vlen & 0xFFFF);
        self.types.extend_from_slice(&name_off.to_le_bytes());
        self.types.extend_from_slice(&info.to_le_bytes());
        self.types.extend_from_slice(&size_or_type.to_le_bytes());
    }

    fn int(&mut self, name: &str) {
        let name_off = self.intern(name);
        self.header(name_off, 1, 0, 4);
        self.types.extend_from_slice(&0x0100_0020u32.to_le_bytes());
    }

    fn struct_with(&mut self, name: &str, members: &[(&str, u32, u32)]) {
        let name_off = self.intern(name);
        self.header(name_off, 4, members.len() as u32, 16);
        for (member, type_id, offset) in members {
            let member_off = self.intern(member);
            self.types.extend_from_slice(&member_off.to_le_bytes());
            self.types.extend_from_slice(&type_id.to_le_bytes());
            self.types.extend_from_slice(&offset.to_le_bytes());
        }
    }

    fn union_with(&mut self, name: &str, members: &[(&str, u32, u32)]) {
        let name_off = self.intern(name);
        self.header(name_off, 5, members.len() as u32, 8);
        for (member, type_id, offset) in members {
            let member_off = self.intern(member);
            self.types.extend_from_slice(&member_off.to_le_bytes());
            self.types.extend_from_slice(&type_id.to_le_bytes());
            self.types.extend_from_slice(&offset.to_le_bytes());
        }
    }

    fn func(&mut self, name: &str) {
        let name_off = self.intern(name);
        self.header(name_off, 12, 0, 1);
    }

    fn enum_with(&mut self, name: &str, values: &[(&str, u32)]) {
        let name_off = self.intern(name);
        self.header(name_off, 6, values.len() as u32, 4);
        for (value, number) in values {
            let value_off = self.intern(value);
            self.types.extend_from_slice(&value_off.to_le_bytes());
            self.types.extend_from_slice(&number.to_le_bytes());
        }
    }

    fn decl_tag(&mut self, name: &str, target: u32) {
        let name_off = self.intern(name);
        self.header(name_off, 17, 0, target);
        self.types.extend_from_slice(&0u32.to_le_bytes());
    }

    fn finish(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xE_B9Fu16.to_le_bytes());
        out.push(0x01);
        out.push(0x00);
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.types);
        out.extend_from_slice(&self.strings);
        out
    }
}

/// A vmlinux-shaped fixture: an INT (id 1), the task_vma seq struct
/// (id 2, with or without `mm`), and the pid_fd witnesses.
fn seq_info_fixture(with_mm: bool, with_func: bool, with_enum: bool) -> Vec<u8> {
    let mut fixture = BtfFixture::new();
    fixture.int("unsigned int");
    let mut members = vec![("task", 1, 0)];
    if with_mm {
        members.push(("mm", 1, 64));
    }
    fixture.struct_with(TASK_VMA_INFO_STRUCT, &members);
    if with_func {
        fixture.func(TASK_ITER_ATTACH_FUNC);
    }
    if with_enum {
        fixture.enum_with(TASK_ITER_TYPE_ENUM, &[("PID", 0)]);
    }
    fixture.finish()
}

#[test]
fn btf_kind_consts_match_aya() {
    assert_eq!(
        BTF_KIND_STRUCT,
        aya_obj::btf::BtfKind::Struct as u32,
        "struct kind pins uapi"
    );
    assert_eq!(
        BTF_KIND_UNION,
        aya_obj::btf::BtfKind::Union as u32,
        "union kind pins uapi"
    );
    assert_eq!(
        BTF_KIND_ENUM,
        aya_obj::btf::BtfKind::Enum as u32,
        "enum kind pins uapi"
    );
    assert_eq!(
        BTF_KIND_FUNC,
        aya_obj::btf::BtfKind::Func as u32,
        "func kind pins uapi"
    );
}

#[test]
fn btf_struct_member_matches_exactly() {
    let with = seq_info_fixture(true, true, false);
    assert!(
        btf_has_struct_member(&with, TASK_VMA_INFO_STRUCT, TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "the mm member must be found"
    );
    let without = seq_info_fixture(false, true, false);
    assert!(
        !btf_has_struct_member(&without, TASK_VMA_INFO_STRUCT, TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "a task-only struct must miss"
    );
    assert!(
        !btf_has_struct_member(&with, TASK_VMA_INFO_STRUCT, "task_struct")
            .expect("valid fixture scans"),
        "a wrong member must miss"
    );
    assert!(
        !btf_has_struct_member(&with, "bpf_iter_seq_task_info", TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "a wrong struct must miss"
    );
}

#[test]
fn btf_struct_member_rejects_wrong_kind() {
    let mut fixture = BtfFixture::new();
    fixture.int("unsigned int");
    fixture.union_with(TASK_VMA_INFO_STRUCT, &[("mm", 1, 0)]);
    let blob = fixture.finish();
    assert!(
        !btf_has_struct_member(&blob, TASK_VMA_INFO_STRUCT, TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "a union is not the struct: deny direction"
    );
}

#[test]
fn btf_walk_survives_decl_tag_records() {
    // A DECL_TAG between the INT and the struct: only the 4-byte
    // tail keeps the walk in sync (an 8-byte count desyncs here,
    // exactly as on real vmlinux at the first `bpf_fastcall` tag).
    let mut fixture = BtfFixture::new();
    fixture.int("unsigned int");
    fixture.decl_tag("bpf_fastcall", 1);
    fixture.struct_with(TASK_VMA_INFO_STRUCT, &[("task", 1, 0), ("mm", 1, 64)]);
    let blob = fixture.finish();
    assert!(
        btf_has_struct_member(&blob, TASK_VMA_INFO_STRUCT, TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "the struct past the tag must be found"
    );
}

#[test]
fn btf_named_type_finds_func_and_enum() {
    let blob = seq_info_fixture(true, true, true);
    assert!(
        btf_has_named_type(&blob, BTF_KIND_FUNC, TASK_ITER_ATTACH_FUNC)
            .expect("valid fixture scans"),
    );
    assert!(
        btf_has_named_type(&blob, BTF_KIND_ENUM, TASK_ITER_TYPE_ENUM).expect("valid fixture scans"),
    );
    assert!(
        !btf_has_named_type(&blob, BTF_KIND_FUNC, TASK_ITER_TYPE_ENUM)
            .expect("valid fixture scans"),
        "kind is part of the match"
    );
    let bare = seq_info_fixture(true, false, false);
    assert!(
        !btf_has_named_type(&bare, BTF_KIND_FUNC, TASK_ITER_ATTACH_FUNC)
            .expect("valid fixture scans"),
    );
}

#[test]
fn btf_scan_rejects_malformed_blobs() {
    let good = seq_info_fixture(true, true, false);
    let mut bad_magic = good.clone();
    bad_magic[0] = 0x00;
    assert!(matches!(
        btf_has_struct_member(&bad_magic, TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::BadMagic)
    ));
    assert!(matches!(
        btf_has_struct_member(&good[..10], TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::TooShort)
    ));
    let mut bad_version = good.clone();
    bad_version[2] = 0x09;
    assert!(matches!(
        btf_has_struct_member(&bad_version, TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::BadHeader)
    ));
    let truncated = &good[..good.len() - 8];
    assert!(matches!(
        btf_has_struct_member(truncated, TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::Truncated | BtfScanError::BadString(_))
    ));
    let mut bad_kind = good.clone();
    // The struct header info word sits 4 bytes into the type
    // section (after the INT's 16 bytes): force an unknown kind.
    let info_at = 24 + 16 + 4;
    bad_kind[info_at + 3] = 0x1F;
    assert!(matches!(
        btf_has_struct_member(&bad_kind, TASK_VMA_INFO_STRUCT, "mm"),
        Err(BtfScanError::UnknownKind(31))
    ));
}

#[test]
fn kernel_deny_labels_match_section_7() {
    assert_eq!(KernelDeny::FixMissing.label(), "kernel_fix_missing");
    assert_eq!(KernelDeny::NoTaskIterPidfd.label(), "no_task_iter_pidfd");
    assert_eq!(KernelDeny::NoBtf("gone".to_owned()).label(), "no_btf");
    let reason = KernelDeny::FixMissing.reason();
    assert!(
        reason.contains("kernel_fix_missing") && reason.contains("7ff94f276f8e"),
        "the fix text names the upstream commit, got {reason:?}"
    );
    assert!(
        !reason.contains("uname"),
        "the deny vocabulary never mentions uname, got {reason:?}"
    );
}

#[test]
fn kernel_deny_gate_matrix() {
    assert!(
        check_kernel_identity_btf(&seq_info_fixture(true, true, false)).is_ok(),
        "mm + attach func allows"
    );
    assert!(
        check_kernel_identity_btf(&seq_info_fixture(true, false, true)).is_ok(),
        "mm + task-type enum allows (pid_fd fallback witness)"
    );
    assert!(
        matches!(
            check_kernel_identity_btf(&seq_info_fixture(false, true, false)),
            Err(KernelDeny::FixMissing)
        ),
        "task-only struct denies even with the attach func"
    );
    assert!(
        matches!(
            check_kernel_identity_btf(&seq_info_fixture(true, false, false)),
            Err(KernelDeny::NoTaskIterPidfd)
        ),
        "mm without any pid_fd witness denies"
    );
    assert!(
        matches!(
            check_kernel_identity_btf(&[0u8; 64]),
            Err(KernelDeny::FixMissing)
        ),
        "an unscannable blob denies as fix-missing (fail closed)"
    );
}

#[test]
fn kernel_deny_never_consults_uname() {
    // Closure-wide: the deny path lives in the loader/probe
    // children, not the facade.
    let source = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    // Split spellings: the token list itself must not contain the
    // tokens it forbids.
    let tokens = [
        concat!("libc::", "uname"),
        concat!("uts", "name"),
        concat!("Uts", "Name"),
        concat!("gethost", "name"),
        concat!("/proc/", "version"),
    ];
    for token in tokens {
        assert!(
            !source.contains(token),
            "the deny path must never consult {token:?}"
        );
    }
}

#[test]
fn kernel_deny_host_btf_is_eligible() {
    match std::fs::read(VMLINUX_BTF_PATH) {
        Ok(bytes) => assert!(
            check_kernel_identity_btf(&bytes).is_ok(),
            "gate hosts (6.1.8+/6.2+) carry the mm fix; deny paths are pinned by fixtures and guest cells"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                matches!(read_vmlinux_btf(), Err(KernelDeny::NoBtf(_))),
                "missing BTF denies as no_btf"
            );
        }
        Err(error) => panic!("host BTF unreadable: {error}"),
    }
}

// -- D2c EPERM on WRONLY fds (RED-first) ----------------------------------

/// Borrow a loaded identity map's fd. Panics loudly on a missing map
/// or an unexpected variant: the object contract pins both.
#[cfg(test)]
fn loaded_map_fd<'a>(ebpf: &'a aya::Ebpf, name: &str) -> BorrowedFd<'a> {
    let map = ebpf
        .map(name)
        .unwrap_or_else(|| panic!("{name} map missing from the loaded object"));
    let data = match map {
        aya::maps::Map::HashMap(data) | aya::maps::Map::Array(data) => data,
        _ => panic!("{name} map has an unexpected variant"),
    };
    data.fd().as_fd()
}

/// Raw `BPF_MAP_LOOKUP_ELEM` through `fd`. Test-only: production code
/// must never read the anchor maps (I6).
#[cfg(test)]
fn raw_map_lookup(fd: BorrowedFd<'_>, key: &[u8], value: &mut [u8]) -> io::Result<()> {
    let mut attr = MapElemAttr {
        map_fd: fd.as_raw_fd() as u32,
        reserved: 0,
        key: key.as_ptr().addr() as u64,
        value: value.as_mut_ptr().addr() as u64,
        flags: 0,
    };
    bpf(
        BPF_MAP_LOOKUP_ELEM,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<MapElemAttr>(),
    )?;
    Ok(())
}

/// Raw `BPF_MAP_GET_NEXT_KEY` through `fd`: `None` asks for the first
/// key. Test-only (I6).
#[cfg(test)]
fn raw_map_next_key(fd: BorrowedFd<'_>, key: Option<&[u8]>, next: &mut [u8]) -> io::Result<()> {
    let mut attr = MapElemAttr {
        map_fd: fd.as_raw_fd() as u32,
        reserved: 0,
        key: key.map_or(0, |key| key.as_ptr().addr() as u64),
        value: next.as_mut_ptr().addr() as u64,
        flags: 0,
    };
    bpf(
        BPF_MAP_GET_NEXT_KEY,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<MapElemAttr>(),
    )?;
    Ok(())
}

/// Raw `BPF_MAP_LOOKUP_AND_DELETE_ELEM` through `fd`. Test-only (I6).
/// On a WRONLY fd the permission check fires before any map-type
/// dispatch, so nothing is ever deleted here.
#[cfg(test)]
fn raw_map_lookup_and_delete(fd: BorrowedFd<'_>, key: &[u8], value: &mut [u8]) -> io::Result<()> {
    let mut attr = MapElemAttr {
        map_fd: fd.as_raw_fd() as u32,
        reserved: 0,
        key: key.as_ptr().addr() as u64,
        value: value.as_mut_ptr().addr() as u64,
        flags: 0,
    };
    bpf(
        BPF_MAP_LOOKUP_AND_DELETE_ELEM,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<MapElemAttr>(),
    )?;
    Ok(())
}

/// Raw single-element `BPF_MAP_LOOKUP_BATCH` through `fd`, starting
/// from the beginning. Returns the filled count. Test-only (I6).
#[cfg(test)]
fn raw_map_lookup_batch(fd: BorrowedFd<'_>, keys: &mut [u8], values: &mut [u8]) -> io::Result<u32> {
    let mut out_batch = [0u8; 8];
    let mut attr = MapBatchAttr {
        in_batch: 0,
        out_batch: out_batch.as_mut_ptr().addr() as u64,
        keys: keys.as_mut_ptr().addr() as u64,
        values: values.as_mut_ptr().addr() as u64,
        count: 1,
        map_fd: fd.as_raw_fd() as u32,
        elem_flags: 0,
        flags: 0,
    };
    bpf(
        BPF_MAP_LOOKUP_BATCH,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<MapBatchAttr>(),
    )?;
    Ok(attr.count)
}

#[cfg(test)]
fn assert_eperm(result: io::Result<()>, operation: &str, map: &str) {
    match result {
        Ok(()) => panic!("{operation} on WRONLY map {map} unexpectedly succeeded"),
        Err(error) => assert_eq!(
            error.raw_os_error(),
            Some(libc::EPERM),
            "{operation} on WRONLY map {map} must fail EPERM"
        ),
    }
}

/// D2c/I6: every syscall read through the loaded object's WRONLY
/// anchor-map fds fails with `EPERM` (F3): lookup, get-next-key,
/// lookup-and-delete, and batch lookup, on all three WRONLY maps
/// (`anchors`, `anchor_slots`, `anchor_observed`). The readable
/// `config` map is the non-vacuity control: the same syscalls there
/// succeed, proving the test issues well-formed calls. Run as root
/// with `--ignored`: the strict load fails loudly without privileges
/// and the test never passes vacuously.
#[test]
#[ignore = "privileged: WRONLY anchor fds refuse all syscall reads with EPERM"]
fn wronly_anchor_fds_refuse_reads_with_eperm() {
    let btf = aya::Btf::from_sys_fs().expect("EPERM gate requires readable host BTF");
    let loaded = load_identity_object_strict(&btf).expect("EPERM gate requires the strict load");
    // (name, key bytes, value bytes) per WRONLY map, from the object
    // contract (`identity_object_has_two_iter_programs_and_five_maps`).
    for (name, key_len, value_len) in [
        ("anchors", 8usize, 16usize),
        ("anchor_slots", 4, 8),
        ("anchor_observed", 4, 8),
    ] {
        let fd = loaded_map_fd(&loaded.ebpf, name);
        let key = vec![0u8; key_len];
        let mut value = vec![0u8; value_len];
        assert_eperm(raw_map_lookup(fd, &key, &mut value), "lookup", name);
        let mut next = vec![0u8; key_len];
        assert_eperm(raw_map_next_key(fd, None, &mut next), "get_next_key", name);
        assert_eperm(
            raw_map_lookup_and_delete(fd, &key, &mut value),
            "lookup_and_delete",
            name,
        );
        let mut batch_keys = vec![0u8; key_len];
        let mut batch_values = vec![0u8; value_len];
        match raw_map_lookup_batch(fd, &mut batch_keys, &mut batch_values) {
            Ok(count) => panic!("batch lookup on WRONLY map {name} filled {count}"),
            Err(error) => assert_eq!(
                error.raw_os_error(),
                Some(libc::EPERM),
                "batch lookup on WRONLY map {name} must fail EPERM"
            ),
        }
    }
    // Non-vacuity control: the readable `config` ARRAY (key 4, value
    // 32, one entry) answers the same calls.
    let config = loaded_map_fd(&loaded.ebpf, "config");
    let key = [0u8; 4];
    let mut value = [0u8; 32];
    raw_map_lookup(config, &key, &mut value).expect("readable-map lookup succeeds");
    let mut next = [0xFFu8; 4];
    raw_map_next_key(config, None, &mut next).expect("readable-map next-key succeeds");
    assert_eq!(next, [0, 0, 0, 0], "the first (only) config key is 0");
    let mut batch_keys = [0u8; 4];
    let mut batch_values = [0u8; 32];
    let filled = raw_map_lookup_batch(config, &mut batch_keys, &mut batch_values)
        .expect("readable-map batch lookup succeeds");
    assert_eq!(filled, 1, "the one config entry is returned");
}

// -- D2c arena + functional probe (RED-first) ------------------------------

#[cfg(test)]
fn probe_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("probe tempdir");
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("chmod 0700");
    dir
}

/// Own-VMA shapes overlapping `[base, base + len)`: `(start, end,
/// perms, path)` per line, in maps order.
#[cfg(test)]
fn own_reservation_shape(base: u64, len: u64) -> Vec<(u64, u64, String, String)> {
    let maps = std::fs::read_to_string("/proc/self/maps").expect("read own maps");
    let mut shape = Vec::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().unwrap_or("");
        let perms = fields.next().unwrap_or("").to_owned();
        let (start, end) = range.split_once('-').unwrap_or(("0", "0"));
        let start = u64::from_str_radix(start, 16).unwrap_or(0);
        let end = u64::from_str_radix(end, 16).unwrap_or(0);
        if start < base + len && end > base {
            let path = fields.nth(3).unwrap_or("").to_owned();
            shape.push((start, end, perms, path));
        }
    }
    shape
}

#[test]
fn anchor_arena_maps_and_releases_slots() {
    let dir = probe_tempdir();
    let file = dir.path().join("anchor-a");
    let content: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&file, &content).expect("write anchor file");
    let arena = AnchorArena::reserve(4).expect("reserve 4 slots");
    assert_eq!(arena.base() & (page_granule() - 1), 0, "page-aligned base");
    assert_eq!(arena.len(), 4 * anchor_stride());
    assert_eq!(arena.slot_page(1), Some(arena.base() + anchor_stride()));
    assert_eq!(arena.slot_page(4), None);
    let opened = std::fs::File::open(&file).expect("open anchor file");
    arena.map_slot(1, opened.as_fd()).expect("map slot 1");
    // The mapped bytes are readable at the slot page.
    let slot = arena.slot_page(1).expect("slot 1 page");
    let bytes = unsafe { std::slice::from_raw_parts(slot as *const u8, content.len()) };
    assert_eq!(bytes, content.as_slice(), "the slot page shows the file");
    // The no-merge shape: the slot page stands exactly alone. Its
    // guard neighbours may merge OUTWARD with adjacent compatible
    // VMAs (parallel tests mmap constantly, and the kernel is free
    // to coalesce at the reservation edges), but neither the prot
    // nor the file backing lets anything merge ACROSS the slot page:
    // the lines beside it always end/start exactly at its bounds.
    let shape = own_reservation_shape(arena.base(), arena.len());
    let slot_line = shape
        .iter()
        .find(|(start, end, _, _)| *start == slot && *end == slot + page_granule())
        .unwrap_or_else(|| panic!("the slot page stands alone, got {shape:?}"));
    assert_eq!(slot_line.2, "r--p");
    assert_eq!(slot_line.3, file.to_string_lossy());
    let slot_at = shape
        .iter()
        .position(|line| line.0 == slot)
        .expect("slot line position");
    if slot_at > 0 {
        assert_eq!(shape[slot_at - 1].1, slot, "the guard ends at the slot");
        assert_eq!(shape[slot_at - 1].2, "---p");
    }
    if slot_at + 1 < shape.len() {
        assert_eq!(
            shape[slot_at + 1].0,
            slot + page_granule(),
            "the guard starts after the slot"
        );
        assert_eq!(shape[slot_at + 1].2, "---p");
    }
    // The arena's config validates for a 2-slot pass on x86-64
    // (roomy reservation, base behavior). On aarch64 the exact-shape
    // refusal applies to this 4-stride/2-slot config, and the
    // exact-fit 4-slot config validates instead.
    let config = arena.config(7, 2, 1234);
    assert_eq!(config.generation, 7);
    assert_eq!(config.arena_base, arena.base());
    assert_eq!(config.slots, 2);
    assert_eq!(config.observer_tgid, 1234);
    #[cfg(target_arch = "aarch64")]
    assert_eq!(
        validate_arena_config(&config),
        Err(ArenaConfigError::ArenaTooLongForSlots)
    );
    #[cfg(target_arch = "aarch64")]
    validate_arena_config(&arena.config(7, 4, 1234)).expect("exact-fit arena config validates");
    #[cfg(not(target_arch = "aarch64"))]
    validate_arena_config(&config).expect("arena config validates");
    arena.release_slot(1).expect("release slot 1");
    // Release rejoins the reservation: every overlapping line is an
    // anonymous guard again, and together they cover the whole
    // range. Outward merges are fine (see above); what matters is
    // that no file page remains and no hole opens.
    let merged = own_reservation_shape(arena.base(), arena.len());
    assert!(
        !merged.is_empty(),
        "the reservation is still mapped, got {merged:?}"
    );
    let mut covered = arena.base();
    for (start, end, perms, _) in &merged {
        assert_eq!(perms, "---p", "release restores guards, got {merged:?}");
        assert!(*start <= covered, "release leaves no hole, got {merged:?}");
        covered = covered.max(*end);
    }
    assert!(
        covered >= arena.base() + arena.len(),
        "release covers the reservation, got {merged:?}"
    );
}

#[test]
fn anchor_arena_rejects_bad_shapes() {
    assert!(AnchorArena::reserve(0).is_err(), "zero slots rejects");
    assert!(
        AnchorArena::reserve(ANCHOR_SLOTS + 1).is_err(),
        "over-cap rejects"
    );
    let full = AnchorArena::reserve(ANCHOR_SLOTS).expect("full reserve");
    assert!(full.slot_page(ANCHOR_SLOTS - 1).is_some());
    assert_eq!(full.slot_page(ANCHOR_SLOTS), None);
    let arena = AnchorArena::reserve(2).expect("reserve 2");
    let dir = probe_tempdir();
    let file = dir.path().join("f");
    std::fs::write(&file, [7u8; 64]).expect("write");
    let opened = std::fs::File::open(&file).expect("open");
    assert!(
        arena.map_slot(2, opened.as_fd()).is_err(),
        "slot == slots rejects"
    );
    assert!(
        arena.release_slot(2).is_err(),
        "release past the end rejects"
    );
    assert_eq!(arena.slot_page(2), None);
}

/// The child's reported addresses must be the starts of its three
/// `r-xp` probe-file ranges (validates the address-report channel the
/// privileged probe joins on). Unprivileged.
#[test]
fn probe_child_maps_probe_files_executable() {
    let dir = probe_tempdir();
    let fixture = write_probe_fixture(dir.path()).expect("fixture");
    let paths = [&fixture.hardlink, &fixture.b, &fixture.copy];
    let mut child =
        spawn_exec_mapping_child(&paths.map(std::path::PathBuf::from)).expect("spawn child");
    assert_eq!(child.addrs().len(), 3, "one address per mapping");
    let mut seen = std::collections::BTreeSet::new();
    for addr in child.addrs() {
        assert_eq!(addr & (page_granule() - 1), 0, "page-aligned mapping");
        assert!(seen.insert(addr), "distinct mappings");
    }
    let maps =
        std::fs::read_to_string(format!("/proc/{}/maps", child.pid())).expect("read child maps");
    for (path, addr) in paths.iter().zip(child.addrs().iter()) {
        let mut hits = 0;
        for line in maps.lines() {
            let mut fields = line.split_whitespace();
            let range = fields.next().unwrap_or("");
            let perms = fields.next().unwrap_or("");
            let tail: Vec<&str> = fields.collect();
            if tail.last() == Some(&path.to_string_lossy().as_ref()) && perms.contains('x') {
                let (start, _) = range.split_once('-').expect("maps range");
                let start = u64::from_str_radix(start, 16).expect("maps start");
                assert_eq!(&start, addr, "reported address starts the VMA");
                hits += 1;
            }
        }
        assert_eq!(hits, 1, "exactly one exec VMA for {}", path.display());
    }
    child.reap();
}

/// A precreated `probe-a` symlink is never followed: the fixture
/// write fails and the link target keeps its bytes. Unprivileged.
#[test]
fn write_probe_fixture_rejects_symlink_fixtures() {
    let dir = probe_tempdir();
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"victim bytes").expect("write victim");
    std::os::unix::fs::symlink(&victim, dir.path().join("probe-a")).expect("plant link");
    assert!(
        write_probe_fixture(dir.path()).is_err(),
        "symlinked fixture must fail"
    );
    assert_eq!(
        std::fs::read(&victim).expect("read victim"),
        b"victim bytes",
        "the fixture write followed a precreated symlink"
    );
    assert!(
        std::fs::symlink_metadata(dir.path().join("probe-a"))
            .expect("stat link")
            .is_symlink(),
        "the planted link was replaced"
    );
}

/// A precreated regular `probe-b` is never truncated: exclusive
/// creation fails and the existing bytes survive. Unprivileged.
#[test]
fn write_probe_fixture_rejects_precreated_files() {
    let dir = probe_tempdir();
    let squatter = dir.path().join("probe-b");
    std::fs::write(&squatter, b"squatter bytes").expect("write squatter");
    assert!(
        write_probe_fixture(dir.path()).is_err(),
        "precreated fixture must fail"
    );
    assert_eq!(
        std::fs::read(&squatter).expect("read squatter"),
        b"squatter bytes",
        "the fixture write truncated a precreated file"
    );
}

/// A symlinked fixture directory is never descended into: the write
/// fails without touching the link target. Unprivileged.
#[test]
fn write_probe_fixture_rejects_symlinked_dir() {
    let dir = probe_tempdir();
    let target = dir.path().join("real");
    std::fs::create_dir(&target).expect("create target");
    let link = dir.path().join("linked");
    std::os::unix::fs::symlink(&target, &link).expect("plant dir link");
    assert!(
        write_probe_fixture(&link).is_err(),
        "symlinked dir must fail"
    );
    assert!(
        std::fs::read_dir(&target)
            .expect("read target")
            .next()
            .is_none(),
        "the fixture write descended into a symlinked dir"
    );
}

/// The strict-load FD cost pins the object surface: one fd per `.maps`
/// definition plus one per `iter/task_vma` program, plus the two
/// cloned program fds [`StrictIdentity`] retains, plus the one shared
/// BTF fd aya retains through program data. Any map/program added to
/// `vma_identity.c` must update the reservation first.
#[test]
fn strict_load_fd_cost_matches_object() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.c"))
        .expect("read vma_identity.c");
    let maps = source.matches("SEC(\".maps\")").count();
    let programs = source.matches("SEC(\"iter/task_vma\")").count();
    // The shared BTF fd is verifiable without privileges: the embedded
    // object carries non-empty BTF, and aya loads it into the kernel
    // and retains the fd in every program's data (one distinct fd via
    // `Arc`), failing `iter` loads when that BTF load fails — so a
    // successful strict load holds it.
    let object = aya_obj::Object::parse(IDENTITY_OBJECT).expect("parse identity object");
    let has_btf = object
        .btf
        .as_ref()
        .is_some_and(|btf| !btf.to_bytes().is_empty());
    assert!(
        has_btf,
        "identity object carries BTF, so strict load retains the shared BTF fd"
    );
    assert_eq!(
        STRICT_LOAD_RETAINED_FDS,
        maps + programs + 2 + 1,
        "strict load retains one fd per map/program plus 2 clones plus the shared BTF fd: {maps} maps, {programs} programs"
    );
    // The probe transients are the 2 anchor files, the observer pidfd,
    // and one attach link plus its iterator (runs are sequential). The
    // fork pipe's read end closes before the first iterator runs, so it
    // is not part of the peak.
    assert_eq!(
        FUNCTIONAL_PROBE_TRANSIENT_FDS, 5,
        "probe peak is 2 anchor files + pidfd + link + iter; the fork pipe closes first"
    );
    assert_eq!(
        SESSION_SETUP_PEAK_FDS,
        STRICT_LOAD_RETAINED_FDS + FUNCTIONAL_PROBE_TRANSIENT_FDS + 1,
        "setup peak is the probe load plus probe transients plus the fork/BTF spare"
    );
    assert_eq!(
        SESSION_SETUP_PEAK_FDS, 16,
        "the setup peak stays 16 (10 + 5 + 1), conservative for the traced path"
    );
}

/// The nested probe must not hold the observer pidfd and the child
/// pidfd at once (6 transient fds vs the pinned 5): the observer
/// pidfd closes before the child pidfd opens. A source-order pin —
/// the peak has no other unprivileged observable; the privileged
/// nested probe cell runs the reordered lines live.
#[test]
fn nested_probe_closes_the_observer_pidfd_before_the_child_pidfd() {
    let production = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let body = production
        .split_once("pub fn run_functional_probe(")
        .expect("probe fn exists")
        .1;
    let close = body.find("drop(pidfd)").expect("observer pidfd closes");
    let open = body
        .find("open_pidfd(child.pid())")
        .expect("child pidfd opens");
    assert!(
        close < open,
        "the observer pidfd must close before the child pidfd opens"
    );
}

/// §6.5 on the host: a hard link to an anchored file reads back its
/// slot, a byte-identical copy reads NONE, and a stale generation
/// reads NONE everywhere (the `gen`-check probe). Run as root with
/// `--ignored`.
#[test]
#[ignore = "privileged: functional probe proves hardlink-match vs copy-NONE"]
fn functional_probe_proves_hardlink_match_and_copy_none() {
    ensure_kernel_identity_btf().expect("the probe needs an eligible kernel");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let mut loaded = load_identity_object_strict(&btf).expect("strict load");
    let dir = probe_tempdir();
    let report = run_functional_probe(dir.path(), &mut loaded, 1).expect("probe runs");
    assert_eq!(
        report.anchor_outcomes,
        vec![(0, AnchorOutcome::Ok), (1, AnchorOutcome::Ok)],
        "both slots install exactly once"
    );
    assert_eq!(report.hardlink_verdict, TargetVerdict::Slot(0));
    assert_eq!(report.second_verdict, TargetVerdict::Slot(1));
    assert_eq!(report.copy_verdict, TargetVerdict::Unmatched);
    // Numbering-aware like `probe_succeeded`: the nested run proves
    // the single emitter is the child by pidfd construction, while
    // its initial-namespace tgid is unknowable to compare by number.
    if crate::pidns::numbering().agrees() {
        assert_eq!(
            report.pids_seen,
            vec![report.child_pid],
            "only the child emits"
        );
    } else {
        assert_eq!(report.pids_seen.len(), 1, "only the child emits");
    }
    assert_eq!(
        report.child_unmatched_count + 2,
        report.child_record_count,
        "only the two anchored ranges match; every inherited VMA is NONE"
    );
    assert!(report.demoted_pids.is_empty(), "no conflicting duplicates");
    assert!(report.stale_unmatched, "the stale generation reads NONE");
    eprintln!(
        "W3-2 functional probe: child {} emitted {} records ({} NONE), \
             hardlink=slot0 second=slot1 copy=NONE stale=all-NONE",
        report.child_pid, report.child_record_count, report.child_unmatched_count,
    );
}

/// The functional probe under a nested PID namespace: BPF numbers
/// tasks in the initial namespace while the observer numbers them
/// in its own, so the probe must translate (kind observers run
/// nested). Forks, enters a fresh pid/mount namespace pair with a
/// fresh /proc (the `unshare -pf --mount-proc` shape, without the
/// binary), re-execs this binary to run the inner probe there, and
/// asserts the inner positive ran (exit 0 plus `1 passed`, never a
/// zero-match pass). Run as root with `--ignored`.
#[test]
#[ignore = "privileged: functional probe passes in a nested pid namespace"]
fn functional_probe_passes_in_nested_pid_namespace() {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    let exe = std::env::current_exe().expect("own test binary");
    let args = [
        CString::new(exe.as_os_str().as_bytes()).expect("exe has no nul"),
        CString::new("--exact").unwrap(),
        CString::new(
            "attach::identity_iter::tests::functional_probe_proves_hardlink_match_and_copy_none",
        )
        .unwrap(),
        CString::new("--ignored").unwrap(),
        CString::new("--test-threads=1").unwrap(),
        CString::new("--nocapture").unwrap(),
    ];
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|arg| arg.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut pipe = [0 as libc::c_int; 2];
    // SAFETY: out-param pipe pair; the parent closes the write end
    // after forking and reads the read end to EOF.
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0, "pipe works");
    // SAFETY: the child only calls async-signal-safe libc, then
    // re-execs or exits with a distinct status; all CStrings were
    // built before forking. The parent waits below.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork for the nested probe runner");
    if pid == 0 {
        nested_probe_child(pipe[1], &argv);
    }
    // SAFETY: our own pipe write end; closing first lets EOF arrive
    // when the re-exec'd grandchild exits.
    assert_eq!(unsafe { libc::close(pipe[1]) }, 0, "close our write end");
    // SAFETY: our own pipe read end, owned from here to EOF.
    let mut reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let mut output = Vec::new();
    reader.read_to_end(&mut output).expect("read inner output");
    let mut status: libc::c_int = 0;
    // SAFETY: waiting for our own forked child.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "reap the nested probe runner");
    let text = String::from_utf8_lossy(&output);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "inner probe passed nested (runner status {status}): {text}"
    );
    assert!(
        text.contains("test result: ok. 1 passed; 0 failed"),
        "the inner positive ran (not a zero-match pass): {text}"
    );
}

/// Child side of the nested probe runner: enter a fresh PID
/// namespace, fork the grandchild into it, and exit with the
/// grandchild's status (70 for a setup failure). Async-signal-safe
/// only: no allocation, no locks, `_exit` on every path. Call only
/// in the post-fork child.
fn nested_probe_child(write_fd: libc::c_int, argv: &[*const libc::c_char]) -> ! {
    unsafe {
        if libc::unshare(libc::CLONE_NEWPID) != 0 {
            libc::_exit(70);
        }
        let pid = libc::fork();
        if pid < 0 {
            libc::_exit(70);
        }
        if pid == 0 {
            // Grandchild: fresh mount namespace, private mounts, a
            // /proc bound to the new PID namespace, then re-exec.
            if libc::unshare(libc::CLONE_NEWNS) != 0 {
                libc::_exit(70);
            }
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                libc::_exit(70);
            }
            if libc::mount(
                c"proc".as_ptr(),
                c"/proc".as_ptr(),
                c"proc".as_ptr(),
                0,
                std::ptr::null(),
            ) != 0
            {
                libc::_exit(70);
            }
            if libc::dup2(write_fd, libc::STDOUT_FILENO) < 0
                || libc::dup2(write_fd, libc::STDERR_FILENO) < 0
            {
                libc::_exit(70);
            }
            libc::execv(argv[0], argv.as_ptr());
            libc::_exit(70);
        }
        // Close our copy of the write end so the parent sees EOF
        // when the grandchild exits.
        libc::close(write_fd);
        let mut status: libc::c_int = 0;
        if libc::waitpid(pid, &mut status, 0) != pid {
            libc::_exit(70);
        }
        if libc::WIFEXITED(status) {
            libc::_exit(libc::WEXITSTATUS(status));
        }
        libc::_exit(70);
    }
}

// -- D2c cost substrate (RED-first) ----------------------------------------

#[test]
fn pause_children_spawn_alive_and_reap() {
    let mut children = spawn_pause_children(4).expect("spawn 4");
    assert_eq!(children.len(), 4);
    for child in &children {
        assert!(child.addrs().is_empty(), "pause children report nothing");
        // SAFETY: signal-0 existence probe on our own live child.
        let alive = unsafe { libc::kill(child.pid() as libc::pid_t, 0) };
        assert_eq!(alive, 0, "child {} is alive", child.pid());
    }
    for child in &mut children {
        child.reap();
    }
    for child in &children {
        // SAFETY: the reaped pid is gone (a reused pid here would
        // need a fork in the microseconds since `waitpid`).
        let gone = unsafe { libc::kill(child.pid() as libc::pid_t, 0) };
        assert_ne!(gone, 0, "child {} is reaped", child.pid());
    }
}

/// A mapping child must die with its spawner: without the
/// parent-death arm it parks in `pause()` forever after reporting
/// once its spawner is gone. A helper thread plays the spawner;
/// only the arm can kill the forgotten child.
#[test]
fn exec_mapping_child_dies_with_spawning_thread() {
    // The mapped fixture stays alive until the test ends.
    let (recorded, _dir) = std::thread::spawn(|| {
        let dir = probe_tempdir();
        let fixture = write_probe_fixture(dir.path()).expect("fixture");
        let paths = [&fixture.hardlink, &fixture.b, &fixture.copy];
        let child = spawn_exec_mapping_child(&paths.map(std::path::PathBuf::from))
            .expect("the mapping child spawns");
        let pid = child.pid();
        let start =
            crate::process::process_start_time(pid).expect("the mapping child has a start time");
        let recorded = vec![(pid, start)];
        std::mem::forget(child);
        (recorded, dir)
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the mapping child {recorded:?} outlived its spawner"
    );
}

/// Pause children must die with their spawner: without the
/// parent-death arm they park in `pause()` forever once their
/// spawner is gone. A helper thread plays the spawner; only the
/// arm can kill the forgotten children.
#[test]
fn pause_children_die_with_spawning_thread() {
    let recorded = std::thread::spawn(|| {
        let children = spawn_pause_children(2).expect("spawn 2");
        let mut recorded = Vec::with_capacity(children.len());
        for child in &children {
            let start = crate::process::process_start_time(child.pid())
                .expect("the pause child has a start time");
            recorded.push((child.pid(), start));
        }
        std::mem::forget(children);
        recorded
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the pause children {recorded:?} outlived their spawner"
    );
}

/// Small-scale whole-system shape (privileged): 32 pause children, 3
/// whole-system runs; every child emits, nothing demotes, every
/// verdict is NONE (no anchors installed). Timing is campaign
/// evidence (4096, scripted), not an assert here — except a generous
/// pathology bound. Run as root with `--ignored`.
#[test]
#[ignore = "privileged: small-scale whole-system run shape"]
fn whole_system_run_covers_all_children() {
    ensure_kernel_identity_btf().expect("the shape cell needs an eligible kernel");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let mut loaded = load_identity_object_strict(&btf).expect("strict load");
    let mut children = spawn_pause_children(32).expect("spawn 32");
    let pids: Vec<u32> = children.iter().map(MappedChild::pid).collect();
    let observer = std::process::id();
    let arena = AnchorArena::reserve(1).expect("arena");
    let config = arena.config(9, 0, observer);
    validate_arena_config(&config).expect("empty-slot config validates");
    write_identity_config(&mut loaded.ebpf, &config).expect("write config");
    write_scope_bitmap(&mut loaded.ebpf, &pids).expect("write scope");
    let scope: BTreeSet<u32> = pids.iter().copied().collect();
    for round in 0..3 {
        let start = Instant::now();
        let bytes = attach_and_read_run(
            loaded.target_fd.as_fd(),
            None,
            Instant::now() + Duration::from_secs(30),
            8 * 1024 * 1024,
        )
        .unwrap_or_else(|error| panic!("round {round} runs: {error}"));
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(30),
            "round {round} took {elapsed:?}"
        );
        let run = parse(
            &bytes,
            &Expect {
                generation: 9,
                slots: 0,
                scope: &scope,
                enforce_scope: true,
                mode: RunMode::WholeSystem,
                run: RunKind::Target,
            },
        )
        .unwrap_or_else(|error| panic!("round {round} parses: {error:?}"));
        assert_eq!(run.by_pid.len(), 32, "round {round}: every child emits");
        assert!(run.demoted_pids.is_empty(), "round {round}: no demotions");
        for (pid, ranges) in &run.by_pid {
            assert!(!ranges.is_empty(), "round {round}: child {pid} has records");
            assert!(
                ranges.values().all(|v| *v == TargetVerdict::Unmatched),
                "round {round}: no anchors installed, all NONE"
            );
        }
        eprintln!(
            "W3-2 shape cell round {round}: {} records in {elapsed:?}",
            run.by_pid.values().map(BTreeMap::len).sum::<usize>()
        );
    }
    for child in &mut children {
        child.reap();
    }
}

/// A TID-scoped anchor run over a live nonleader installs nothing:
/// the anchor program's leader gate holds even when the iterator
/// visits the thread directly. Run as root with `--ignored`.
#[test]
#[ignore = "privileged: nonleader anchor run installs nothing live"]
fn privileged_identity_nonleader_anchor_installs_nothing() {
    ensure_kernel_identity_btf().expect("the cell needs an eligible kernel");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let mut loaded = load_identity_object_strict(&btf).expect("strict load");
    let arena = AnchorArena::reserve(1).expect("reserve 1 slot");
    let exe = std::fs::File::open("/proc/self/exe").expect("open self exe");
    arena.map_slot(0, exe.as_fd()).expect("map slot 0");
    let observer = std::process::id();
    let generation = 3;
    let config = arena.config(generation, 1, observer);
    validate_arena_config(&config).expect("arena config validates");
    write_identity_config(&mut loaded.ebpf, &config).expect("config writes");
    // A live nonleader parked on a channel: its tid is reported from
    // inside the thread, so the TID selector names a running thread.
    let (ready, parked) = std::sync::mpsc::channel::<u32>();
    let worker = std::thread::spawn(move || {
        // SAFETY: gettid takes no arguments.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        ready.send(tid).expect("tid reports");
        std::thread::park();
    });
    let tid = parked.recv().expect("worker reports its tid");
    assert_ne!(tid, observer, "the worker is a nonleader");
    assert_ne!(tid, 0);
    let link = link_create_task_vma_tid(loaded.anchor_fd.as_fd(), observer, tid)
        .expect("TID link creates");
    let iter = iter_create(link.as_fd()).expect("iterator creates");
    let bytes = read_run(
        iter.as_fd(),
        Instant::now() + Duration::from_secs(5),
        64 * 1024,
    )
    .expect("anchor run reads");
    drop(iter);
    drop(link);
    worker.thread().unpark();
    worker.join().expect("worker joins");
    let run = parse(
        &bytes,
        &Expect {
            generation,
            slots: 1,
            scope: &BTreeSet::from([observer]),
            enforce_scope: true,
            mode: RunMode::PerPid,
            run: RunKind::Anchor,
        },
    )
    .expect("anchor run parses");
    assert!(
        run.anchors.is_empty(),
        "a nonleader anchor run installs nothing: {:?}",
        run.anchors
    );
    assert_eq!(
        bytes.len(),
        32,
        "exactly the END record crosses the iterator"
    );
}

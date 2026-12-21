// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
// split-from: src/attach/identity_iter.rs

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

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Layer-1 exhaustive interleaving model of the loader-gate v2 protocol.
//!
//! One slot; each shared access is one atomic step; every interleaving is
//! explored with a visited set. The step function mirrors section 2.4 of
//! the v2 design entry point by entry point (`hit`, `retire`,
//! standalone `ack`, userspace store), and it uses the shared
//! `ebpf-common` codec, so the model and the product share the encoding.
//! The retire code is fixed to `END`: codes 2..=4 behave identically in
//! every transition (stored, never branched on), so one stands for all.
//!
//! Three healthy configurations run with and without the A1 quiescence
//! guard (userspace acknowledges `g` only when no `hit(g)` is in flight,
//! and no `hit(g)` starts after its acknowledgement). Every schedule
//! must keep the word monotonic (I2), reclaim only acknowledged
//! generations (I5), never re-admit at or below the floor (I6), keep
//! exact counts (I7/I8) and never exhaust the bounded retries (I10);
//! strict schedules must also refuse nothing. Four mutants prove the
//! checks have teeth. A separate existence test proves A1 is
//! load-bearing: without it a healthy-protocol hit can be refused.
//! A fifth mutant (userspace clears its acknowledgement cell) proves
//! the U-ack-readback check: every terminal state reads back the last
//! store.

use std::collections::{BTreeSet, HashSet};

use p11scope_ebpf_common::loader_gate::{LoaderGateCode, loader_gate_decode, loader_gate_encode};

/// The modelled slot and the BPF retry bound.
const SLOT: i64 = 13;
const TRIES: u8 = 4;
/// Verdicts: resolved slot, acknowledgement-pending, counted refusal.
const PENDING: i64 = -2;
const REFUSED: i64 = -1;

/// One actor's program: a gate entry point plus its generation, or the
/// userspace acknowledgement store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Kind {
    Hit,
    Retire,
    Ack,
    User,
}

/// What a hit compare-and-swap admits through: a fresh admission (T1)
/// or a fused reclaim plus admission (T4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum HitWhat {
    Admit,
    Fuse,
}

/// One actor's program counter. Snapshots held across steps (`x`, `exp`)
/// ride in the counter, exactly like the registers of section 2.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Pc {
    HitLoad(u8),
    HitAckLoad(u8, u64),
    HitCas(u8, u64, u64, HitWhat),
    HitCnt(u8, HitWhat),
    RetireCnt,
    AckLoad(u8),
    AckAckLoad(u8, u64),
    AckCas(u8, u64),
    AckCnt(u8),
}

/// The shared state: the row word, the userspace acknowledgement, the
/// counting cells, the gauge, and the userspace knowledge flags
/// (`ret(g)` retired, `acked(g)` stored, `hitok(g)` admitted).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Shared {
    word: u64,
    ack: u64,
    admitted: u64,
    retired: u64,
    reclaims: u64,
    retained: i64,
    refusals: u64,
    undecided: u64,
    flags: u16,
}

impl Shared {
    fn zero() -> Self {
        Self {
            word: 0,
            ack: 0,
            admitted: 0,
            retired: 0,
            reclaims: 0,
            retained: 0,
            refusals: 0,
            undecided: 0,
            flags: 0,
        }
    }
}

const FLAG_GEN_MAX: u32 = 3;

fn flag_bit(kind: u32, generation: u32) -> u16 {
    1 << (kind * 4 + generation)
}

fn flag_has(flags: u16, kind: u32, generation: u32) -> bool {
    generation <= FLAG_GEN_MAX && (flags & flag_bit(kind, generation)) != 0
}

fn flag_set(flags: &mut u16, kind: u32, generation: u32) {
    *flags |= flag_bit(kind, generation);
}

const FLAG_RET: u32 = 0;
const FLAG_ACKED: u32 = 1;
const FLAG_HITOK: u32 = 2;

/// Raw word fields, validity unchecked: the transition checks below run
/// on every word change, including corrupt ones.
fn raw_gen(word: u64) -> u32 {
    (word >> 32) as u32
}

fn raw_code(word: u64) -> u32 {
    (word & 0xffff_ffff) as u32
}

fn raw_retired(word: u64) -> bool {
    matches!(raw_code(word), 2..=4)
}

fn raw_live(word: u64) -> i64 {
    i64::from(matches!(raw_code(word), 1..=4))
}

/// Protocol faults injected to prove the checks have teeth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mutant {
    Healthy,
    /// The compare-and-swap compares the code only, not the generation.
    GenBlind,
    /// T3/T4 skip the acknowledgement check.
    NoAckCheck,
    /// An own-generation retired row is treated as reusable.
    ReadmitSameGen,
    /// The compare-and-swap re-reads its expected value just before.
    ReloadExpected,
    /// Userspace clears its acknowledgement cell instead of storing.
    AckCleared,
}

/// Invariant violations, named after the design's invariants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Violation {
    Mono,
    ReclaimBeforeAck,
    Readmit,
    Gauge,
    Undecided,
    AdmitCount,
    RefusalInHealthy,
    HitResult,
    HitRefused,
    AckReadback,
}

/// One hit step in the load phase: classify the snapshot, or refuse.
fn hit_load(generation: u32, tries: u8, mut sh: Shared, mutant: Mutant) -> StepOut {
    if tries >= TRIES {
        sh.refusals += 1;
        sh.undecided += 1;
        return (None, sh, Some(REFUSED));
    }
    let word = sh.word;
    let Ok((seen, code)) = loader_gate_decode(word) else {
        sh.refusals += 1;
        return (None, sh, Some(REFUSED));
    };
    if seen == generation {
        // H1 resolve, H3 own generation retired (pending), burned refuses.
        if code == LoaderGateCode::Armed {
            return (None, sh, Some(SLOT));
        }
        if code.is_retired() {
            if mutant == Mutant::ReadmitSameGen {
                let want = loader_gate_encode(generation, LoaderGateCode::Armed);
                return (Some(Pc::HitCas(tries, word, want, HitWhat::Fuse)), sh, None);
            }
            return (None, sh, Some(PENDING));
        }
        sh.refusals += 1;
        return (None, sh, Some(REFUSED));
    }
    // H4 stale token.
    if seen > generation {
        sh.refusals += 1;
        return (None, sh, Some(REFUSED));
    }
    // T1 admission on an empty predecessor.
    if code.is_empty() {
        let want = loader_gate_encode(generation, LoaderGateCode::Armed);
        return (
            Some(Pc::HitCas(tries, word, want, HitWhat::Admit)),
            sh,
            None,
        );
    }
    // H5 foreign live predecessor.
    if code == LoaderGateCode::Armed {
        sh.refusals += 1;
        return (None, sh, Some(REFUSED));
    }
    // Retired predecessor: check the acknowledgement next.
    (Some(Pc::HitAckLoad(tries, word)), sh, None)
}

/// One hit step in the acknowledgement-load phase (T4 precondition).
fn hit_ack_load(generation: u32, tries: u8, snapshot: u64, sh: Shared, mutant: Mutant) -> StepOut {
    let acknowledged = sh.ack == u64::from(raw_gen(snapshot)) || mutant == Mutant::NoAckCheck;
    if !acknowledged {
        // H6 predecessor not acknowledged: pending.
        return (None, sh, Some(PENDING));
    }
    let want = loader_gate_encode(generation, LoaderGateCode::Armed);
    (
        Some(Pc::HitCas(tries, snapshot, want, HitWhat::Fuse)),
        sh,
        None,
    )
}

/// One hit step in the compare-and-swap phase (T1 or T4).
fn hit_cas(
    generation: u32,
    tries: u8,
    mut expected: u64,
    new: u64,
    what: HitWhat,
    mut sh: Shared,
    mutant: Mutant,
) -> StepOut {
    if mutant == Mutant::ReloadExpected
        && raw_gen(sh.word) < generation
        && raw_code(sh.word) != LoaderGateCode::Armed.raw()
    {
        expected = sh.word;
    }
    let won = if mutant == Mutant::GenBlind {
        raw_code(sh.word) == raw_code(expected)
    } else {
        sh.word == expected
    };
    if won {
        sh.word = new;
        (Some(Pc::HitCnt(0, what)), sh, None)
    } else {
        (Some(Pc::HitLoad(tries + 1)), sh, None)
    }
}

/// One hit step in the counting phase: the winner counts exactly once.
fn hit_count(generation: u32, step: u8, what: HitWhat, mut sh: Shared) -> StepOut {
    if step == 0 {
        sh.admitted += 1;
        return (Some(Pc::HitCnt(1, what)), sh, None);
    }
    if what == HitWhat::Admit {
        sh.retained += 1;
    } else {
        sh.reclaims += 1;
    }
    flag_set(&mut sh.flags, FLAG_HITOK, generation);
    (None, sh, Some(SLOT))
}

/// One standalone-acknowledgement step in the load phase (K1-K4).
fn ack_load(generation: u32, tries: u8, mut sh: Shared) -> StepOut {
    if tries >= TRIES {
        sh.refusals += 1;
        sh.undecided += 1;
        return (None, sh, Some(REFUSED));
    }
    let word = sh.word;
    let Ok((seen, code)) = loader_gate_decode(word) else {
        sh.refusals += 1;
        return (None, sh, Some(REFUSED));
    };
    // K1 row moved past g: already reclaimed, uncounted.
    if seen > generation {
        return (None, sh, Some(0));
    }
    // K2 future generation.
    if seen < generation {
        sh.refusals += 1;
        return (None, sh, Some(REFUSED));
    }
    // K3 a peer reclaimed g: uncounted.
    if code == LoaderGateCode::Burned {
        return (None, sh, Some(0));
    }
    // K4 wrong state.
    if code == LoaderGateCode::Armed {
        sh.refusals += 1;
        return (None, sh, Some(REFUSED));
    }
    debug_assert!(code.is_retired());
    (Some(Pc::AckAckLoad(tries, word)), sh, None)
}

/// One atomic step: (next counter, next shared state, verdict). A
/// verdict ends the actor; anything else keeps it runnable.
type StepOut = (Option<Pc>, Shared, Option<i64>);

fn step(kind: Kind, arg: u32, pc: Option<Pc>, mut sh: Shared, mutant: Mutant) -> StepOut {
    match kind {
        Kind::Hit => {
            let generation = arg;
            match pc {
                None | Some(Pc::HitLoad(_)) => {
                    let tries = match pc {
                        Some(Pc::HitLoad(tries)) => tries,
                        _ => 0,
                    };
                    hit_load(generation, tries, sh, mutant)
                }
                Some(Pc::HitAckLoad(tries, snapshot)) => {
                    hit_ack_load(generation, tries, snapshot, sh, mutant)
                }
                Some(Pc::HitCas(tries, expected, new, what)) => {
                    hit_cas(generation, tries, expected, new, what, sh, mutant)
                }
                Some(Pc::HitCnt(count, what)) => hit_count(generation, count, what, sh),
                _ => unreachable!("hit program counter desynchronised"),
            }
        }
        Kind::Retire => {
            // T2: one compare-and-swap built from the cookie, no read.
            let generation = arg;
            match pc {
                None => {
                    let armed = loader_gate_encode(generation, LoaderGateCode::Armed);
                    if sh.word == armed {
                        sh.word = loader_gate_encode(generation, LoaderGateCode::RetiredEnd);
                        (Some(Pc::RetireCnt), sh, None)
                    } else {
                        sh.refusals += 1;
                        (None, sh, Some(REFUSED))
                    }
                }
                Some(Pc::RetireCnt) => {
                    sh.retired += 1;
                    flag_set(&mut sh.flags, FLAG_RET, generation);
                    (None, sh, Some(0))
                }
                _ => unreachable!("retire program counter desynchronised"),
            }
        }
        Kind::Ack => {
            let generation = arg;
            match pc {
                None | Some(Pc::AckLoad(_)) => {
                    let tries = match pc {
                        Some(Pc::AckLoad(tries)) => tries,
                        _ => 0,
                    };
                    ack_load(generation, tries, sh)
                }
                Some(Pc::AckAckLoad(tries, snapshot)) => {
                    // K5 pending, uncounted.
                    if sh.ack != u64::from(generation) && mutant != Mutant::NoAckCheck {
                        return (None, sh, Some(PENDING));
                    }
                    (Some(Pc::AckCas(tries, snapshot)), sh, None)
                }
                Some(Pc::AckCas(tries, snapshot)) => {
                    // T3 standalone reclaim.
                    if sh.word == snapshot {
                        sh.word = loader_gate_encode(generation, LoaderGateCode::Burned);
                        (Some(Pc::AckCnt(0)), sh, None)
                    } else {
                        (Some(Pc::AckLoad(tries + 1)), sh, None)
                    }
                }
                Some(Pc::AckCnt(0)) => {
                    sh.reclaims += 1;
                    (Some(Pc::AckCnt(1)), sh, None)
                }
                Some(Pc::AckCnt(_)) => {
                    sh.retained -= 1;
                    (None, sh, Some(0))
                }
                _ => unreachable!("ack program counter desynchronised"),
            }
        }
        Kind::User => {
            // T5 userspace acknowledgement store: one atomic word store.
            // The AckCleared mutant sets the flag but clears the cell.
            sh.ack = if mutant == Mutant::AckCleared {
                0
            } else {
                u64::from(arg)
            };
            flag_set(&mut sh.flags, FLAG_ACKED, arg);
            (None, sh, Some(0))
        }
    }
}

/// One explorer state: shared cells, per-actor counters, completion,
/// and the verdict each finished actor took.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct State {
    shared: Shared,
    pcs: Vec<Option<Pc>>,
    done: Vec<bool>,
    results: Vec<Option<i64>>,
}

/// Whether an unfinished actor may take its next step: started actors
/// are always runnable; fresh actors wait for their userspace
/// precondition (U1, U2, and the A1 quiescence guard in strict mode).
fn enabled(
    index: usize,
    actors: &[(Kind, u32)],
    pcs: &[Option<Pc>],
    done: &[bool],
    sh: &Shared,
    strict: bool,
) -> bool {
    if pcs[index].is_some() {
        return true;
    }
    let (kind, generation) = actors[index];
    match kind {
        Kind::Hit => {
            // U2: the successor token is issued only after the
            // acknowledgement store for its predecessor.
            if generation > 1 && !flag_has(sh.flags, FLAG_ACKED, generation - 1) {
                return false;
            }
            // A1: no new hit starts after its own acknowledgement.
            if strict && flag_has(sh.flags, FLAG_ACKED, generation) {
                return false;
            }
            true
        }
        Kind::Retire => flag_has(sh.flags, FLAG_HITOK, generation),
        Kind::Ack => flag_has(sh.flags, FLAG_RET, generation),
        Kind::User => {
            // U1: userspace stores only after the producer end report.
            if !flag_has(sh.flags, FLAG_RET, generation) {
                return false;
            }
            // A1: producers quiet covers hits still executing in BPF.
            if strict {
                for (other, (other_kind, other_gen)) in actors.iter().enumerate() {
                    if *other_kind == Kind::Hit
                        && *other_gen == generation
                        && pcs[other].is_some()
                        && !done[other]
                    {
                        return false;
                    }
                }
            }
            true
        }
    }
}

/// The outcome of one exhaustive exploration: the visited-state and
/// terminal-state counts, every invariant violation found, and whether
/// any terminal state held a pending hit, a pending acknowledgement,
/// or a counted refusal.
struct Outcome {
    states: usize,
    finals: usize,
    violations: Vec<Violation>,
    saw_hit_pending: bool,
    saw_ack_pending: bool,
    saw_refusal: bool,
}

fn explore(actors: &[(Kind, u32)], strict: bool, mutant: Mutant) -> Outcome {
    let count = actors.len();
    let start = State {
        shared: Shared::zero(),
        pcs: vec![None; count],
        done: vec![false; count],
        results: vec![None; count],
    };
    let mut seen = HashSet::new();
    seen.insert(start.clone());
    let mut stack = vec![start];
    let mut finals = 0usize;
    let mut violations = Vec::new();
    let mut saw_hit_pending = false;
    let mut saw_ack_pending = false;
    let mut saw_refusal = false;
    while let Some(state) = stack.pop() {
        let mut moved = false;
        for index in 0..count {
            if state.done[index]
                || !enabled(
                    index,
                    actors,
                    &state.pcs,
                    &state.done,
                    &state.shared,
                    strict,
                )
            {
                continue;
            }
            moved = true;
            let word_before = state.shared.word;
            let (next_pc, next_shared, verdict) = step(
                actors[index].0,
                actors[index].1,
                state.pcs[index],
                state.shared,
                mutant,
            );
            // Transition-level invariants on every word change.
            if next_shared.word != word_before {
                // I2 monotonic word.
                if next_shared.word <= word_before {
                    violations.push(Violation::Mono);
                }
                // I5 acknowledged reuse only, against the pre-step flags.
                if raw_retired(word_before)
                    && raw_gen(next_shared.word) >= raw_gen(word_before)
                    && !raw_retired(next_shared.word)
                    && !flag_has(state.shared.flags, FLAG_ACKED, raw_gen(word_before))
                {
                    violations.push(Violation::ReclaimBeforeAck);
                }
                // I6 no re-admission at or below the floor.
                if raw_code(next_shared.word) == LoaderGateCode::Armed.raw()
                    && raw_gen(next_shared.word) <= raw_gen(word_before)
                {
                    violations.push(Violation::Readmit);
                }
            }
            let mut next = state.clone();
            next.shared = next_shared;
            next.pcs[index] = next_pc;
            if let Some(verdict) = verdict {
                next.done[index] = true;
                next.results[index] = Some(verdict);
            }
            if seen.insert(next.clone()) {
                stack.push(next);
            }
        }
        if !moved {
            finals += 1;
            let sh = &state.shared;
            // I8 quiescent consistency and I7 exact counts.
            let live = raw_live(sh.word);
            if sh.admitted as i64 - sh.reclaims as i64 != live || sh.retained != live {
                violations.push(Violation::Gauge);
            }
            // I10 bounded retries.
            if sh.undecided != 0 {
                violations.push(Violation::Undecided);
            }
            let admitted_generations = (1..=FLAG_GEN_MAX)
                .filter(|generation| flag_has(sh.flags, FLAG_HITOK, *generation))
                .count() as u64;
            if sh.admitted != admitted_generations {
                violations.push(Violation::AdmitCount);
            }
            if strict && sh.refusals != 0 {
                violations.push(Violation::RefusalInHealthy);
            }
            // U-ack-readback: the acknowledgement cell reads back the
            // last store. Userspace is the only writer and stores in
            // generation order, so every terminal state holds exactly
            // the maximum acknowledged generation (0 if none stored).
            let max_acked = (1..=FLAG_GEN_MAX)
                .filter(|generation| flag_has(sh.flags, FLAG_ACKED, *generation))
                .max()
                .unwrap_or(0);
            if sh.ack != u64::from(max_acked) {
                violations.push(Violation::AckReadback);
            }
            for (index, (kind, _)) in actors.iter().enumerate() {
                if !state.done[index] {
                    continue;
                }
                if *kind == Kind::Hit {
                    match state.results[index] {
                        Some(SLOT) | Some(PENDING) | Some(REFUSED) => {}
                        _ => violations.push(Violation::HitResult),
                    }
                    if strict && state.results[index] == Some(REFUSED) {
                        violations.push(Violation::HitRefused);
                    }
                    if state.results[index] == Some(PENDING) {
                        saw_hit_pending = true;
                    }
                }
                if *kind == Kind::Ack && state.results[index] == Some(PENDING) {
                    saw_ack_pending = true;
                }
            }
            if sh.refusals != 0 {
                saw_refusal = true;
            }
        }
    }
    Outcome {
        states: seen.len(),
        finals,
        violations,
        saw_hit_pending,
        saw_ack_pending,
        saw_refusal,
    }
}

/// The three healthy configurations: two generations with a standalone
/// acknowledgement, three generations, and a double acknowledgement
/// with three successor hits.
fn configs() -> [(&'static str, Vec<(Kind, u32)>); 3] {
    [
        (
            "two-gen",
            vec![
                (Kind::Hit, 1),
                (Kind::Hit, 1),
                (Kind::Retire, 1),
                (Kind::User, 1),
                (Kind::Ack, 1),
                (Kind::Hit, 2),
                (Kind::Hit, 2),
                (Kind::Retire, 2),
            ],
        ),
        (
            "three-gen",
            vec![
                (Kind::Hit, 1),
                (Kind::Retire, 1),
                (Kind::User, 1),
                (Kind::Ack, 1),
                (Kind::Hit, 2),
                (Kind::Hit, 2),
                (Kind::Retire, 2),
                (Kind::User, 2),
                (Kind::Ack, 2),
                (Kind::Hit, 3),
            ],
        ),
        (
            "acks",
            vec![
                (Kind::Hit, 1),
                (Kind::Retire, 1),
                (Kind::User, 1),
                (Kind::Ack, 1),
                (Kind::Ack, 1),
                (Kind::Hit, 2),
                (Kind::Hit, 2),
                (Kind::Hit, 2),
            ],
        ),
    ]
}

/// The healthy protocol keeps every invariant on every schedule, with
/// and without the A1 quiescence guard. The pinned state and terminal
/// counts prove the exploration ran to exhaustion: any search bug that
/// prunes or duplicates states moves them.
#[test]
fn healthy_protocol_has_no_violations() {
    let expected: &[(&str, bool, usize, usize)] = &[
        ("two-gen", true, 3373, 30),
        ("two-gen", false, 7273, 30),
        ("three-gen", true, 3123, 20),
        ("three-gen", false, 7523, 20),
        ("acks", true, 34287, 4),
        ("acks", false, 34287, 4),
    ];
    for (name, actors) in configs() {
        for strict in [true, false] {
            let outcome = explore(&actors, strict, Mutant::Healthy);
            let pinned = expected
                .iter()
                .find(|(pinned_name, pinned_strict, _, _)| {
                    *pinned_name == name && *pinned_strict == strict
                })
                .expect("every configuration is pinned");
            assert_eq!(
                outcome.states, pinned.2,
                "{name} strict={strict}: visited states"
            );
            assert_eq!(outcome.finals, pinned.3, "{name} strict={strict}: finals");
            assert!(
                outcome.violations.is_empty(),
                "{name} strict={strict}: violations: {:?}",
                &outcome.violations[..outcome.violations.len().min(4)]
            );
        }
    }
}

/// With the A1 quiescence guard no healthy schedule refuses anything,
/// and both pending paths are genuinely exercised (the no-refusal
/// claim is not vacuous): hits pending on a concurrent retire, and
/// standalone acknowledgements racing the userspace store.
#[test]
fn strict_quiescence_never_refuses_and_pending_is_exercised() {
    // (hit pending, ack pending) per configuration.
    let expected: &[(&str, bool, bool)] = &[
        ("two-gen", true, true),
        ("three-gen", true, true),
        ("acks", false, true),
    ];
    for (name, actors) in configs() {
        let outcome = explore(&actors, true, Mutant::Healthy);
        assert!(
            !outcome.saw_refusal,
            "{name}: strict schedules must refuse nothing"
        );
        let pinned = expected
            .iter()
            .find(|(pinned_name, _, _)| *pinned_name == name)
            .expect("every configuration is pinned");
        assert_eq!(
            outcome.saw_hit_pending, pinned.1,
            "{name}: strict hit-pending reachability"
        );
        assert_eq!(
            outcome.saw_ack_pending, pinned.2,
            "{name}: strict ack-pending reachability"
        );
    }
}

/// Without the A1 quiescence guard a healthy-protocol hit can come out
/// as a counted stale refusal: a hit for `g` still executing while
/// userspace acknowledges `g` and a successor admits re-reads a word
/// past its generation. The guard is load-bearing, not decorative.
/// The `acks` shape has a single generation-1 hit, which always wins
/// its admission uncontended, so it exhibits no refusal with or
/// without the guard; it still exercises the acknowledgement race.
#[test]
fn without_quiescence_a_healthy_hit_can_be_refused() {
    // (hit pending, ack pending, refusal) per configuration.
    let expected: &[(&str, bool, bool, bool)] = &[
        ("two-gen", true, true, true),
        ("three-gen", true, true, true),
        ("acks", false, true, false),
    ];
    for (name, actors) in configs() {
        let outcome = explore(&actors, false, Mutant::Healthy);
        let pinned = expected
            .iter()
            .find(|(pinned_name, _, _, _)| *pinned_name == name)
            .expect("every configuration is pinned");
        assert_eq!(
            outcome.saw_hit_pending, pinned.1,
            "{name}: non-strict hit-pending reachability"
        );
        assert_eq!(
            outcome.saw_ack_pending, pinned.2,
            "{name}: non-strict ack-pending reachability"
        );
        assert_eq!(
            outcome.saw_refusal, pinned.3,
            "{name}: non-strict refusal reachability"
        );
        assert!(
            outcome.violations.is_empty(),
            "{name}: the refusal is counted, never a corruption: {:?}",
            &outcome.violations[..outcome.violations.len().min(4)]
        );
    }
}

/// Each mutant violates exactly its expected invariant set, with the
/// pinned occurrence counts: the checks above have teeth.
#[test]
fn mutants_all_violate() {
    let actors = configs()
        .into_iter()
        .find(|(name, _)| *name == "three-gen")
        .expect("three-gen configuration")
        .1;
    let expected: &[(Mutant, usize, usize, &[Violation])] = &[
        (
            Mutant::GenBlind,
            9283,
            1013,
            &[
                Violation::AdmitCount,
                Violation::Mono,
                Violation::Readmit,
                Violation::ReclaimBeforeAck,
            ],
        ),
        (Mutant::NoAckCheck, 6455, 96, &[Violation::ReclaimBeforeAck]),
        (
            Mutant::ReadmitSameGen,
            11843,
            1372,
            &[
                Violation::AdmitCount,
                Violation::Mono,
                Violation::Readmit,
                Violation::ReclaimBeforeAck,
            ],
        ),
        (Mutant::ReloadExpected, 9656, 20, &[Violation::Gauge]),
        (Mutant::AckCleared, 36, 1, &[Violation::AckReadback]),
    ];
    for (mutant, states, violations, kinds) in expected {
        let outcome = explore(&actors, false, *mutant);
        assert_eq!(outcome.states, *states, "{mutant:?}: visited states");
        assert_eq!(
            outcome.violations.len(),
            *violations,
            "{mutant:?}: violation occurrences"
        );
        let observed: BTreeSet<Violation> = outcome.violations.iter().copied().collect();
        let pinned: BTreeSet<Violation> = kinds.iter().copied().collect();
        assert_eq!(observed, pinned, "{mutant:?}: violation kinds");
    }
}

/// The model reads validity through the shared codec: every word the
/// sweep builds decodes exactly when the encoding allows it, and every
/// decoded word re-encodes to itself.
#[test]
fn model_codec_matches_shared_codec() {
    for generation in [0, 1, 2, 3, 0xffff_ffff] {
        for code in 0..=8u32 {
            let word = (u64::from(generation) << 32) | u64::from(code);
            let valid = code <= 5 && ((generation == 0) == (code == 0));
            assert_eq!(
                loader_gate_decode(word).is_ok(),
                valid,
                "word {word:#018x} validity"
            );
            if let Ok((decoded_gen, decoded_code)) = loader_gate_decode(word) {
                assert_eq!(decoded_gen, generation);
                assert_eq!(decoded_code.raw(), code);
                assert_eq!(loader_gate_encode(decoded_gen, decoded_code), word);
            }
        }
    }
}

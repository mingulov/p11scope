//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential cases D3–D5: deadline gates and clock samples.
//!
//! D3 and D5 record the transcribed sample counts and assert the
//! ported side's counts against them with the one documented delta
//! (CALLERS.md §9.1): the canonical units-first order samples less
//! than the in-tree time-first `poll`/`spend` once spent. Verdicts and
//! end state must match exactly everywhere.

use std::time::Instant;

use scopekit_credit::Credit;

use super::harness::*;
use super::vectors::{self, Rng};

// --- D3: InfoRetryBudget -------------------------------------------------------
/// Input: `d={deadline} ops={P|C|V|W|Tt,...}` (`P` = poll, `C` =
/// charge-after-successful-poll, `V` = visit, `W` = window_open, `Tt`
/// = set now; now starts at 0). Outcome: `v={bits} r={remaining}
/// s={spent} n={samples}`.
fn d3_transcribed(input: &str) -> (String, u64) {
    let (deadline, ops) = d3_parse(input);
    let mut budget = RetryT::new(deadline, 0);
    let mut verdicts = Vec::new();
    let mut polls_while_spent = 0u64;
    // In-tree `charge()` decrements unconditionally (debug-panics on
    // underflow, wraps in release); every in-tree caller precedes it
    // with a successful `poll`. The runner scripts that discipline: a
    // `C` charges only right after a successful `P`, and records
    // whether it charged. A `C` anywhere else is uncalled in-tree.
    let mut armed = false;
    for op in ops.split(',') {
        if op == "P" {
            if budget.remaining == 0 {
                polls_while_spent += 1;
            }
            let admitted = budget.poll();
            armed = admitted;
            verdicts.push(admitted);
        } else if op == "C" {
            if armed {
                budget.charge();
            }
            verdicts.push(armed);
            armed = false;
        } else if op == "V" {
            verdicts.push(budget.visit());
            armed = false;
        } else if op == "W" {
            verdicts.push(budget.window_open());
            armed = false;
        } else {
            budget.now = op.strip_prefix('T').unwrap().parse().unwrap();
            verdicts.push(true);
            armed = false;
        }
    }
    let outcome = format!(
        "v={} r={} s={} n={}",
        vectors::bits(&verdicts),
        budget.remaining,
        budget.spent(),
        budget.samples
    );
    (outcome, polls_while_spent)
}

fn d3_ported(input: &str) -> (String, u64) {
    let (deadline, ops) = d3_parse(input);
    let base = Instant::now();
    let floor = vectors::time_floor(deadline, ops);
    let clock = vectors::SharedClock::new(vectors::shifted(base, floor, 0));
    let mut budget =
        Credit::units_on(64, clock.clone()).with_deadline(vectors::shifted(base, floor, deadline));
    let mut verdicts = Vec::new();
    // Same call discipline as the transcribed side: `C` spends only
    // right after a successful gate.
    let mut armed = false;
    for op in ops.split(',') {
        if op == "P" {
            let admitted = budget.available();
            armed = admitted;
            verdicts.push(admitted);
        } else if op == "C" {
            if armed {
                budget.spend_after(1, scopekit_credit::PostDebitSite::InfoRetryCharge);
            }
            verdicts.push(armed);
            armed = false;
        } else if op == "V" {
            verdicts.push(budget.try_unit().is_ok());
            armed = false;
        } else if op == "W" {
            verdicts.push(budget.within_deadline());
            armed = false;
        } else {
            let t: i64 = op.strip_prefix('T').unwrap().parse().unwrap();
            clock.set(vectors::shifted(base, floor, t));
            verdicts.push(true);
            armed = false;
        }
    }
    let outcome = format!(
        "v={} r={} s={} n={}",
        vectors::bits(&verdicts),
        budget.remaining(),
        budget.spent(),
        clock.samples()
    );
    (outcome, clock.samples())
}

fn d3_parse(input: &str) -> (i64, &str) {
    let rest = input.strip_prefix("d=").unwrap();
    let (deadline, ops) = rest.split_once(" ops=").unwrap();
    (deadline.parse().unwrap(), ops)
}

/// Split `v=.. r=.. s=.. n=..` into (verdicts+state, samples).
fn d3_split(outcome: &str) -> (&str, u64) {
    let (head, samples) = outcome.rsplit_once(" n=").unwrap();
    (head, samples.parse().unwrap())
}

fn d3_inputs() -> Vec<String> {
    let mut inputs = vec![
        "d=10 ops=P".into(),
        "d=10 ops=V".into(),
        "d=10 ops=W".into(),
        "d=10 ops=P,C".into(),
        "d=0 ops=P".into(),
        "d=0 ops=V".into(),
        "d=-3 ops=P,V,W".into(),
        "d=10 ops=T10,P".into(),
        "d=10 ops=T9,P".into(),
        "d=10 ops=T11,V".into(),
        "d=10 ops=P,C,T11,P,C".into(),
        // Spending the whole 64-visit allowance through visits, then
        // polling past it: the verdicts stay false while the sample
        // counts diverge (§9.1).
        format!("d=100 ops={}", ["V"; 66].join(",")),
        format!("d=100 ops={},P,P", ["V"; 64].join(",")),
        format!("d=100 ops={},W", ["V"; 64].join(",")),
    ];
    let mut rng = Rng::new(0xD3);
    for _ in 0..20 {
        let mut ops: Vec<String> = Vec::new();
        for _ in 0..2 + rng.below(10) {
            match rng.below(5) {
                0 => ops.push("P".to_string()),
                1 => {
                    // charge() is only valid after its gate.
                    ops.push("P".to_string());
                    ops.push("C".to_string());
                }
                2 => ops.push("V".to_string()),
                3 => ops.push("W".to_string()),
                _ => ops.push(format!("T{}", rng.below(30) as i64 - 5)),
            }
        }
        inputs.push(format!(
            "d={} ops={}",
            rng.below(30) as i64 - 5,
            ops.join(",")
        ));
    }
    inputs
}

#[test]
fn d3_retry_budget() {
    let inputs = d3_inputs();
    if vectors::recording() {
        let rows: Vec<(String, String)> = inputs
            .iter()
            .map(|input| {
                let (outcome, _) = d3_transcribed(input);
                (input.clone(), outcome)
            })
            .collect();
        vectors::store("retry", &rows);
        return;
    }
    let rows = vectors::load("retry");
    assert_eq!(rows.len(), inputs.len(), "retry: stale corpus (re-record)");
    for (index, ((input, recorded), built)) in rows.iter().zip(inputs.iter()).enumerate() {
        assert_eq!(input, built, "retry: corpus input {index} drifted");
        let (live, polls_while_spent) = d3_transcribed(input);
        assert_eq!(
            live, *recorded,
            "retry: transcription drift on vector {index} ({input})"
        );
        let (ported, ported_samples) = d3_ported(input);
        let (recorded_head, recorded_samples) = d3_split(recorded);
        let (ported_head, _) = d3_split(&ported);
        assert_eq!(
            ported_head, recorded_head,
            "retry: PARITY FAILURE on vector {index} ({input})"
        );
        // Sample counts: identical except one per `P` issued while
        // spent, where the in-tree time-first poll samples and the
        // canonical units-first gate does not (CALLERS.md §9.1).
        assert!(
            ported_samples <= recorded_samples
                && recorded_samples - ported_samples == polls_while_spent,
            "retry: sample drift on vector {index} ({input}): recorded {recorded_samples}, ported {ported_samples}, polls-while-spent {polls_while_spent}"
        );
    }
    // Live generated stream (verdicts + state must match; the sample
    // rule above is pinned by the corpus).
    let mut rng = Rng::new(0xD103);
    for round in 0..200 {
        let mut ops: Vec<String> = Vec::new();
        for _ in 0..2 + rng.below(10) {
            match rng.below(5) {
                0 => ops.push("P".to_string()),
                1 => {
                    ops.push("P".to_string());
                    ops.push("C".to_string());
                }
                2 => ops.push("V".to_string()),
                3 => ops.push("W".to_string()),
                _ => ops.push(format!("T{}", rng.below(30) as i64 - 5)),
            }
        }
        let input = format!("d={} ops={}", rng.below(30) as i64 - 5, ops.join(","));
        let (expected, _) = d3_transcribed(&input);
        let (ported, _) = d3_ported(&input);
        let (expected_head, _) = d3_split(&expected);
        let (ported_head, _) = d3_split(&ported);
        assert_eq!(
            ported_head, expected_head,
            "retry: live PARITY FAILURE on generated input {round} ({input})"
        );
    }
}

// --- D4: ScrubBudget gate ------------------------------------------------------
/// Input: `d={deadline} ops={G|Tt,...}` (`G` = one gated native call,
/// `Tt` = set now; 257 ops starting allowance).
/// Outcome: `v={bits} r={ops left} n={samples}`.
fn d4_run(input: &str, ported: bool) -> String {
    let rest = input.strip_prefix("d=").unwrap();
    let (deadline, ops) = rest.split_once(" ops=").unwrap();
    let deadline: i64 = deadline.parse().unwrap();
    let mut verdicts = Vec::new();
    let (left, samples) = if ported {
        let base = Instant::now();
        let floor = vectors::time_floor(deadline, ops);
        let clock = vectors::SharedClock::new(vectors::shifted(base, floor, 0));
        let mut budget = Credit::units_on(257, clock.clone())
            .with_deadline(vectors::shifted(base, floor, deadline));
        for op in ops.split(',') {
            if op == "G" {
                verdicts.push(budget.try_unit().is_ok());
            } else {
                let t: i64 = op.strip_prefix('T').unwrap().parse().unwrap();
                clock.set(vectors::shifted(base, floor, t));
            }
        }
        (budget.remaining() as u64, clock.samples())
    } else {
        let mut budget = ScrubT::per_poll(deadline, 0);
        for op in ops.split(',') {
            if op == "G" {
                verdicts.push(budget.gate());
            } else {
                budget.now = op.strip_prefix('T').unwrap().parse().unwrap();
            }
        }
        (budget.ops, budget.samples)
    };
    format!("v={} r={left} n={samples}", vectors::bits(&verdicts))
}

fn d4_inputs() -> Vec<String> {
    let mut inputs = vec![
        "d=10 ops=G".into(),
        "d=0 ops=G".into(),
        "d=-2 ops=G".into(),
        "d=10 ops=T10,G".into(),
        "d=10 ops=T9,G".into(),
        format!("d=100 ops={}", ["G"; 257].join(",")),
        format!("d=100 ops={},G", ["G"; 257].join(",")),
        format!("d=100 ops={},T200,G", ["G"; 100].join(",")),
    ];
    let mut rng = Rng::new(0xD4);
    for _ in 0..16 {
        let mut ops: Vec<String> = Vec::new();
        for _ in 0..1 + rng.below(300) {
            if rng.below(8) == 0 {
                ops.push(format!("T{}", rng.below(150) as i64 - 10));
            } else {
                ops.push("G".to_string());
            }
        }
        inputs.push(format!(
            "d={} ops={}",
            rng.below(150) as i64 - 10,
            ops.join(",")
        ));
    }
    inputs
}

#[test]
fn d4_scrub_gate() {
    let inputs = d4_inputs();
    vectors::check("scrub", &inputs, &|input| d4_run(input, false), &|input| {
        d4_run(input, true)
    });
    let mut rng = Rng::new(0xD104);
    let live: Vec<String> = (0..150)
        .map(|_| {
            let mut ops: Vec<String> = Vec::new();
            for _ in 0..1 + rng.below(300) {
                if rng.below(8) == 0 {
                    ops.push(format!("T{}", rng.below(150) as i64 - 10));
                } else {
                    ops.push("G".to_string());
                }
            }
            format!("d={} ops={}", rng.below(150) as i64 - 10, ops.join(","))
        })
        .collect();
    vectors::check_live("scrub", &live, &|input| d4_run(input, false), &|input| {
        d4_run(input, true)
    });
}

// --- D5: LeaderExitReadBudget ----------------------------------------------------
/// Input: `r={remaining} d={deadline} ops={Sn|Tt,...}`.
/// Outcome: `v={bits} r={remaining} n={samples}`. The sample rule is
/// the §9.1 delta: the in-tree time-first `spend` samples every call,
/// the canonical `try_units` skips the sample when `n > remaining`.
fn d5_transcribed(input: &str) -> (String, u64) {
    let (remaining, deadline, ops) = d5_parse(input);
    let mut budget = LeaderT::new(remaining, deadline, 0);
    let mut verdicts = Vec::new();
    let mut oversized = 0u64;
    for op in ops.split(',') {
        if let Some(t) = op.strip_prefix('T') {
            budget.now = t.parse().unwrap();
        } else {
            let n: u32 = op.strip_prefix('S').unwrap().parse().unwrap();
            if n > budget.remaining {
                oversized += 1;
            }
            verdicts.push(budget.spend(n));
        }
    }
    let outcome = format!(
        "v={} r={} n={}",
        vectors::bits(&verdicts),
        budget.remaining,
        budget.samples
    );
    (outcome, oversized)
}

fn d5_ported(input: &str) -> (String, u64) {
    let (remaining, deadline, ops) = d5_parse(input);
    let base = Instant::now();
    let floor = vectors::time_floor(deadline, ops);
    let clock = vectors::SharedClock::new(vectors::shifted(base, floor, 0));
    let mut budget = Credit::units_on(remaining, clock.clone())
        .with_deadline(vectors::shifted(base, floor, deadline));
    let mut verdicts = Vec::new();
    for op in ops.split(',') {
        if let Some(t) = op.strip_prefix('T') {
            let t: i64 = t.parse().unwrap();
            clock.set(vectors::shifted(base, floor, t));
        } else {
            let n: u32 = op.strip_prefix('S').unwrap().parse().unwrap();
            verdicts.push(budget.try_units(n).is_ok());
        }
    }
    let outcome = format!(
        "v={} r={} n={}",
        vectors::bits(&verdicts),
        budget.remaining(),
        clock.samples()
    );
    (outcome, clock.samples())
}

fn d5_parse(input: &str) -> (u32, i64, &str) {
    let fields: Vec<&str> = input.split(' ').collect();
    let remaining: u32 = fields[0].strip_prefix("r=").unwrap().parse().unwrap();
    let deadline: i64 = fields[1].strip_prefix("d=").unwrap().parse().unwrap();
    (remaining, deadline, fields[2].strip_prefix("ops=").unwrap())
}

fn d5_inputs() -> Vec<String> {
    let mut inputs = vec![
        "r=128 d=2 ops=S1".into(),
        "r=128 d=2 ops=S128".into(),
        "r=128 d=2 ops=S129".into(),
        "r=128 d=2 ops=S0".into(),
        "r=0 d=2 ops=S0".into(),
        "r=0 d=2 ops=S1".into(),
        "r=1024 d=20 ops=S1024".into(),
        "r=1024 d=20 ops=S1025".into(),
        "r=512 d=10000 ops=S512,S1".into(),
        "r=128 d=0 ops=S1".into(),
        "r=128 d=-1 ops=S1".into(),
        "r=128 d=2 ops=T2,S1".into(),
        "r=128 d=2 ops=T1,S1".into(),
        "r=5 d=100 ops=S3,S3,S0".into(),
    ];
    let mut rng = Rng::new(0xD5);
    for _ in 0..20 {
        let ops: Vec<String> = (0..1 + rng.below(8))
            .map(|_| {
                if rng.below(5) == 0 {
                    format!("T{}", rng.below(30) as i64 - 5)
                } else {
                    format!("S{}", rng.amount(1100))
                }
            })
            .collect();
        inputs.push(format!(
            "r={} d={} ops={}",
            rng.amount(1100),
            rng.below(30) as i64 - 5,
            ops.join(",")
        ));
    }
    // T-free generated vectors: real `Instant::now()` cannot execute time
    // travel, so these carry the oracle-backed coverage.
    let mut rng = Rng::new(0xD505);
    for _ in 0..16 {
        let ops: Vec<String> = (0..1 + rng.below(8))
            .map(|_| format!("S{}", rng.amount(1100)))
            .collect();
        inputs.push(format!(
            "r={} d={} ops={}",
            rng.amount(1100),
            rng.below(30) as i64 - 5,
            ops.join(",")
        ));
    }
    inputs
}

fn d5_split(outcome: &str) -> (&str, u64) {
    let (head, samples) = outcome.rsplit_once(" n=").unwrap();
    (head, samples.parse().unwrap())
}

#[test]
fn d5_leader_exit_spend() {
    let inputs = d5_inputs();
    if vectors::recording() {
        let rows: Vec<(String, String)> = inputs
            .iter()
            .map(|input| {
                let (outcome, _) = d5_transcribed(input);
                (input.clone(), outcome)
            })
            .collect();
        vectors::store("leader", &rows);
        return;
    }
    let rows = vectors::load("leader");
    assert_eq!(rows.len(), inputs.len(), "leader: stale corpus (re-record)");
    for (index, ((input, recorded), built)) in rows.iter().zip(inputs.iter()).enumerate() {
        assert_eq!(input, built, "leader: corpus input {index} drifted");
        let (live, oversized) = d5_transcribed(input);
        assert_eq!(
            live, *recorded,
            "leader: transcription drift on vector {index} ({input})"
        );
        let (ported, ported_samples) = d5_ported(input);
        let (recorded_head, recorded_samples) = d5_split(recorded);
        let (ported_head, _) = d5_split(&ported);
        assert_eq!(
            ported_head, recorded_head,
            "leader: PARITY FAILURE on vector {index} ({input})"
        );
        // One skipped sample per oversized spend (§9.1): the in-tree
        // time-first check samples before comparing units, the
        // canonical order compares first.
        assert!(
            ported_samples <= recorded_samples && recorded_samples - ported_samples == oversized,
            "leader: sample drift on vector {index} ({input}): recorded {recorded_samples}, ported {ported_samples}, oversized {oversized}"
        );
    }
    let mut rng = Rng::new(0xD105);
    for round in 0..200 {
        let ops: Vec<String> = (0..1 + rng.below(8))
            .map(|_| {
                if rng.below(5) == 0 {
                    format!("T{}", rng.below(30) as i64 - 5)
                } else {
                    format!("S{}", rng.amount(1100))
                }
            })
            .collect();
        let input = format!(
            "r={} d={} ops={}",
            rng.amount(1100),
            rng.below(30) as i64 - 5,
            ops.join(",")
        );
        let (expected, _) = d5_transcribed(&input);
        let (ported, _) = d5_ported(&input);
        let (expected_head, _) = d5_split(&expected);
        let (ported_head, _) = d5_split(&ported);
        assert_eq!(
            ported_head, expected_head,
            "leader: live PARITY FAILURE on generated input {round} ({input})"
        );
    }
}

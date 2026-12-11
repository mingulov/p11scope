//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D5): real leader-exit spend. Applied to a scratch copy of base 85a4fb307 only;
//! never to product source. See oracle/README.md.
//! Time-travel (`T`) vectors are skipped: real `Instant::now()` cannot
//! execute them. The T-free subset pins past/now/future deadlines.

use super::LeaderExitReadBudget;
use crate::oracle_common::{deadline_for, emit, fields, load, bits};
use std::time::{Duration, Instant};

#[test]
fn oracle_leader() {
    // Constructor constants the corpus assumes.
    let commit = LeaderExitReadBudget::for_commit();
    assert_eq!(commit.remaining, 128);
    let gap = commit.deadline.saturating_duration_since(Instant::now());
    assert!(
        gap >= Duration::from_millis(1) && gap <= Duration::from_millis(5),
        "for_commit deadline ≈ +2ms, got {gap:?}"
    );
    let proof = LeaderExitReadBudget::for_final_exit_proof();
    assert_eq!(proof.remaining, 1024);
    let gap = proof.deadline.saturating_duration_since(Instant::now());
    assert!(
        gap >= Duration::from_millis(15) && gap <= Duration::from_millis(25),
        "for_final_exit_proof deadline ≈ +20ms, got {gap:?}"
    );
    for (input, _) in load("leader") {
        let f = fields(&input);
        if f["ops"].split(',').any(|op| op.starts_with('T')) {
            emit("leader", &input, "SKIP".to_string());
            continue;
        }
        let remaining: u32 = f["r"].parse().unwrap();
        let deadline_ms: i64 = f["d"].parse().unwrap();
        let base = Instant::now();
        let mut budget = LeaderExitReadBudget::new(remaining, deadline_for(base, deadline_ms));
        let mut verdicts = Vec::new();
        for op in f["ops"].split(',') {
            let n: u32 = op.strip_prefix('S').unwrap().parse().unwrap();
            verdicts.push(budget.spend(n));
        }
        // No sample count: real `Instant::now()` reads are unobservable
        // from outside. The merge keeps the transcribed `n` (check-order
        // property, pinned by the oversized-spend rule).
        emit(
            "leader",
            &input,
            format!("v={} r={}", bits(&verdicts), budget.remaining),
        );
    }
}

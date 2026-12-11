//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D10): real joint budget. Applied to a scratch copy of base 85a4fb307 only;
//! never to product source. See oracle/README.md.
//! Time-travel (`T`) vectors are skipped: real `Instant::now()` cannot
//! execute them. The T-free subset pins past/now/future deadlines.

use super::JointWorkBudget;
use crate::oracle_common::{bits, deadline_for, emit, fields, load};
use std::time::Instant;

#[test]
fn oracle_joint() {
    for (input, _) in load("joint") {
        let f = fields(&input);
        if f["ops"].split(',').any(|op| op.starts_with('T')) {
            emit("joint", &input, "SKIP".to_string());
            continue;
        }
        let remaining: usize = f["r"].parse().unwrap();
        let deadline_ms: i64 = f["d"].parse().unwrap();
        let base = Instant::now();
        let mut budget = JointWorkBudget {
            remaining_actions: remaining,
            deadline: deadline_for(base, deadline_ms),
        };
        let mut verdicts = Vec::new();
        for op in f["ops"].split(',') {
            if op == "A" {
                verdicts.push(budget.available());
            } else {
                let n: usize = op.strip_prefix('S').unwrap().parse().unwrap();
                budget.spend(n);
            }
        }
        // No sample count: real `Instant::now()` reads are unobservable
        // from outside. The merge keeps the transcribed `s`.
        emit(
            "joint",
            &input,
            format!("a={} r={}", bits(&verdicts), budget.remaining_actions),
        );
    }
}

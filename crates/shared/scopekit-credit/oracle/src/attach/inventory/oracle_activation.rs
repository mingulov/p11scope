//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D4): real scrub gate. Applied to a scratch copy of base 656260c35 only;
//! never to product source. See oracle/README.md.

use super::{ScrubBudget, INFO_SCRUB_OPS_PER_POLL};
use crate::oracle_common::{bits, emit, fields, load};
use std::time::{Duration, Instant};

#[test]
fn oracle_scrub() {
    assert_eq!(
        INFO_SCRUB_OPS_PER_POLL, 257,
        "op allowance the corpus assumes"
    );
    for (input, _) in load("scrub") {
        let f = fields(&input);
        let deadline_ms: i64 = f["d"].parse().unwrap();
        let base = Instant::now();
        let mut floor = 0i64.min(deadline_ms);
        for op in f["ops"].split(',') {
            if let Some(t) = op.strip_prefix('T') {
                floor = floor.min(t.parse().unwrap());
            }
        }
        let now = std::cell::Cell::new(base);
        let samples = std::cell::Cell::new(0u64);
        let at = |ms: i64| base + Duration::from_millis((ms - floor) as u64);
        now.set(at(0));
        let mut budget = ScrubBudget::per_poll(at(deadline_ms), || {
            samples.set(samples.get() + 1);
            now.get()
        });
        let mut verdicts = Vec::new();
        for op in f["ops"].split(',') {
            if op == "G" {
                // The exact call-site gate (activation.rs:738): refuse
                // without allowance or past the deadline, else spend one.
                if budget.ops_remaining == 0 || budget.expired() {
                    verdicts.push(false);
                } else {
                    budget.ops_remaining -= 1;
                    verdicts.push(true);
                }
            } else {
                let t: i64 = op.strip_prefix('T').unwrap().parse().unwrap();
                now.set(at(t));
            }
        }
        emit(
            "scrub",
            &input,
            format!(
                "v={} r={} n={}",
                bits(&verdicts),
                budget.ops_remaining,
                samples.get()
            ),
        );
    }
}

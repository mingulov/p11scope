//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D3): real retry budget. Applied to a scratch copy of base 656260c35 only;
//! never to product source. See oracle/README.md.

use super::{InfoRetryBudget, INFO_RETURN_RETRY_PER_EXTEND};
use crate::oracle_common::{bits, emit, fields, load};
use std::time::{Duration, Instant};

#[test]
fn oracle_retry() {
    assert_eq!(
        INFO_RETURN_RETRY_PER_EXTEND, 64,
        "visit-allowance constant the corpus assumes"
    );
    for (input, _) in load("retry") {
        let f = fields(&input);
        let deadline_ms: i64 = f["d"].parse().unwrap();
        let base = Instant::now();
        // Scripted clock shared with the budget: every read below is one
        // sample, exactly as the in-tree `now` indirection counts them.
        // The floor scans every T read so the shift preserves order even
        // for negative and backward reads (a partial floor would wrap).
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
        let mut clock = || {
            samples.set(samples.get() + 1);
            now.get()
        };
        let mut budget = InfoRetryBudget::new(at(deadline_ms), &mut clock);
        let mut verdicts = Vec::new();
        let mut armed = false;
        for op in f["ops"].split(',') {
            if op == "P" {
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
                let t: i64 = op.strip_prefix('T').unwrap().parse().unwrap();
                now.set(at(t));
                verdicts.push(true);
                armed = false;
            }
        }
        emit(
            "retry",
            &input,
            format!(
                "v={} r={} s={} n={}",
                bits(&verdicts),
                budget.remaining,
                budget.spent(),
                samples.get()
            ),
        );
    }
}

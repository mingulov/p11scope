//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D22): real drain-tick exhaustion. Applied to a scratch copy of base 656260c35 only;
//! never to product source. See oracle/README.md.
//! Elapsed time is controlled by backdating `start`; the oracle runs
//! three times and the merge requires byte-identical outputs, so a
//! timing flake (only possible within ~1ms below a wall) would surface
//! as instability rather than a silent golden.

use super::ReadyBudget;
use super::super::account_display::{DRAIN_TICK_MAX_RECORDS, DRAIN_TICK_WALL};
use crate::oracle_common::{emit, fields, load};
use std::time::Duration;

#[test]
fn oracle_ready() {
    assert_eq!(DRAIN_TICK_MAX_RECORDS, 16384, "record cap the corpus assumes");
    assert_eq!(
        DRAIN_TICK_WALL,
        Duration::from_millis(50),
        "wall bound the corpus assumes"
    );
    let tick = ReadyBudget::tick();
    assert_eq!(tick.max_records, DRAIN_TICK_MAX_RECORDS);
    assert_eq!(tick.wall, DRAIN_TICK_WALL);
    for (input, _) in load("ready") {
        let f = fields(&input);
        let max: usize = f["max"].parse().unwrap();
        let wall: u64 = f["wall"].parse().unwrap();
        let taken: usize = f["taken"].parse().unwrap();
        let elapsed: u64 = f["elapsed"].parse().unwrap();
        let budget = ReadyBudget {
            max_records: max,
            wall: Duration::from_millis(wall),
            start: std::time::Instant::now() - Duration::from_millis(elapsed),
        };
        let exhausted = budget.exhausted(taken);
        emit("ready", &input, format!("exh={}", u8::from(exhausted)));
    }
}

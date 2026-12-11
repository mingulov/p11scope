//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D7 holder pool, D8 fold stride). Applied to a scratch copy of base 656260c35 only;
//! never to product source. See oracle/README.md.

use super::{FoldStride, HolderScanBudget, FOLD_PLAN_STRIDE};
use crate::discovery::native_binding::{HOLDER_SCAN_UNITS_PER_VISIT, RESIGHT_VISITS_PER_PASS};
use crate::oracle_common::{bits, emit, fields, load};

#[test]
fn oracle_holder() {
    assert_eq!(FOLD_PLAN_STRIDE, 64, "stride the corpus assumes");
    assert_eq!(
        RESIGHT_VISITS_PER_PASS as u64 * HOLDER_SCAN_UNITS_PER_VISIT, 65536,
        "pool limit the corpus assumes"
    );
    for (input, _) in load("holder") {
        let f = fields(&input);
        let mut pool = HolderScanBudget::new();
        let mut verdicts = Vec::new();
        for op in f["ops"].split(',') {
            let n: u64 = op[1..].parse().unwrap();
            verdicts.push(match &op[..1] {
                "C" => pool.try_charge(n as usize),
                "F" => pool.try_charge_front(n as usize),
                _ => {
                    pool.set_reservation(n as usize);
                    true
                }
            });
        }
        emit(
            "holder",
            &input,
            format!(
                "v={} spent={} def={} rh={} over={}",
                bits(&verdicts),
                pool.spent_for_test(),
                pool.deferrals(),
                pool.reserved_holds(),
                pool.over_limit_attempted()
            ),
        );
    }
}

#[test]
fn oracle_stride() {
    for (input, _) in load("stride") {
        let rest = input.strip_prefix("ops=").unwrap();
        let (ops, stop) = match rest.split_once(" stop=") {
            Some((ops, stop)) => (ops, stop),
            None => (rest, ""),
        };
        let script: Vec<bool> = stop.chars().map(|c| c == '1').collect();
        let mut stride = FoldStride::new();
        let mut verdicts = Vec::new();
        let polls = std::cell::Cell::new(0u64);
        let mut at = 0usize;
        for op in ops.split(',') {
            let n: u64 = op[1..].parse().unwrap();
            if op.starts_with('B') {
                verdicts.push(stride.spend_within(n));
            } else {
                for _ in 0..n {
                    let bit = script.get(at).copied().unwrap_or(false);
                    at += 1;
                    verdicts.push(stride.unit(&|| {
                        polls.set(polls.get() + 1);
                        bit
                    }));
                }
            }
        }
        emit(
            "stride",
            &input,
            format!(
                "v={} used={} polls={}",
                bits(&verdicts),
                stride.used,
                polls.get()
            ),
        );
    }
}

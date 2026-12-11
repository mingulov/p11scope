//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D6): real recovery budget. Applied to a scratch copy of base 656260c35 only;
//! never to product source. See oracle/README.md.

use super::RecoveryWorkBudget;
use crate::oracle_common::{bits, emit, fields, load};

#[test]
fn oracle_recovery() {
    for (input, _) in load("recovery") {
        let f = fields(&input);
        let mut budget = RecoveryWorkBudget::new();
        let mut verdicts = Vec::new();
        for op in f["ops"].split(',') {
            let verdict = if op == "V" {
                budget.visit()
            } else if op == "Q" {
                budget.query()
            } else if let Some(n) = op.strip_prefix('S') {
                budget.spend(n.parse().unwrap())
            } else {
                let n: usize = op.strip_prefix('L').unwrap().parse().unwrap();
                budget.limit_visits(n);
                true
            };
            verdicts.push(verdict);
        }
        emit(
            "recovery",
            &input,
            format!(
                "v={} vis={} q={} lim={} r={}",
                bits(&verdicts),
                budget.visited,
                budget.queries,
                budget.limit,
                budget.remaining()
            ),
        );
    }
}

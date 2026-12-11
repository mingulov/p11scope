//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D20): real parse-node cap. Applied to a scratch copy of base 85a4fb307 only;
//! never to product source. See oracle/README.md.

use super::{InputLimits, ParseBudget};
use crate::oracle_common::{bits, emit, fields, load};

#[test]
fn oracle_parse() {
    for (input, _) in load("parse") {
        let f = fields(&input);
        let limit: usize = f["limit"].parse().unwrap();
        let calls: usize = f["nodes"].parse().unwrap();
        let mut budget = ParseBudget {
            limits: InputLimits {
                nodes: limit,
                ..Default::default()
            },
            nodes: 0,
        };
        let mut verdicts = Vec::new();
        for _ in 0..calls {
            // node() is generic over the serde error type; String's
            // display error stands in (only the verdict matters).
            verdicts.push(budget.node::<serde_json::Error>().is_ok());
        }
        emit(
            "parse",
            &input,
            format!("v={} n={}", bits(&verdicts), budget.nodes),
        );
    }
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D9): real cert_unit. Applied to a scratch copy of base 656260c35 only;
//! never to product source. See oracle/README.md.

use super::cert_unit;
use crate::oracle_common::{bits, emit, load};

#[test]
fn oracle_cert() {
    for (input, _) in load("cert") {
        let rest = input.strip_prefix("steps=").unwrap();
        let (steps, stop) = match rest.split_once(" stop=") {
            Some((steps, stop)) => (steps, stop),
            None => (rest, ""),
        };
        let steps: u64 = steps.parse().unwrap();
        let script: Vec<bool> = stop.chars().map(|c| c == '1').collect();
        let mut units = 0u64;
        let mut verdicts = Vec::new();
        let polls = std::cell::Cell::new(0u64);
        for (at, _) in (0..steps).enumerate() {
            let bit = script.get(at).copied().unwrap_or(false);
            verdicts.push(cert_unit(&mut units, &|| {
                polls.set(polls.get() + 1);
                bit
            }));
        }
        emit(
            "cert",
            &input,
            format!(
                "v={} used={units} polls={}",
                bits(&verdicts),
                polls.get()
            ),
        );
    }
}

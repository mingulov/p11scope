//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle for the scopekit-credit beside-crate lane. Applied to a
//! scratch copy of base 656260c35 only; never to product source.
//! Executes the REAL in-tree functions on the lane's corpus inputs and
//! prints `ORACLE|<case>|<input>|<outcome>` lines for the merge script.
//! Each `oracle_*` test reads `oracle_inputs/<case>.txt` (copies of the
//! committed corpus files) via the compile-time manifest dir.

use std::collections::HashMap;

/// (input, recorded-outcome) pairs of one corpus file.
pub fn load(case: &str) -> Vec<(String, String)> {
    let path = format!(
        "{}/oracle_inputs/{case}.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("corpus inputs present");
    text.lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .map(|line| {
            let (input, outcome) = line.split_once(" => ").expect("vector line");
            (input.to_string(), outcome.to_string())
        })
        .collect()
}

/// Print one oracle outcome line.
pub fn emit(case: &str, input: &str, outcome: String) {
    println!("ORACLE|{case}|{input}|{outcome}");
}

/// Parse `k=v` space-separated fields into a map.
pub fn fields(input: &str) -> HashMap<String, String> {
    input
        .split(' ')
        .map(|kv| {
            let (k, v) = kv.split_once('=').expect("k=v field");
            (k.to_string(), v.to_string())
        })
        .collect()
}

pub fn bits(verdicts: &[bool]) -> String {
    verdicts
        .iter()
        .map(|v| if *v { '1' } else { '0' })
        .collect()
}

/// Map T-free relative milliseconds onto real instants: past (d < 0 and
/// T sets are absent) goes an hour back, the zero boundary is captured
/// once (later reads are monotonic, so `>=` holds deterministically),
/// and future deadlines go an hour out.
pub fn deadline_for(base: std::time::Instant, ms: i64) -> std::time::Instant {
    use std::time::Duration;
    if ms < 0 {
        base - Duration::from_secs(3600)
    } else if ms == 0 {
        base
    } else {
        base + Duration::from_secs(3600)
    }
}

#[test]
fn oracle_leaf() {
    use crate::semantics_objects::journal::LeafBudget;
    for (input, _) in load("leaf") {
        let f = fields(&input);
        let budget: usize = f["b"].parse().unwrap();
        let mut leaf = LeafBudget::new(budget);
        let mut verdicts = Vec::new();
        for op in f["ops"].split(',') {
            if op == "U" {
                verdicts.push(leaf.try_charge());
            } else {
                let n: usize = op.strip_prefix('N').unwrap().parse().unwrap();
                verdicts.push(leaf.try_charge_n(n));
            }
        }
        emit(
            "leaf",
            &input,
            format!(
                "v={} r={} s={}",
                bits(&verdicts),
                leaf.remaining(),
                leaf.spent()
            ),
        );
    }
}

#[test]
fn oracle_unpaced() {
    use p11scope_manifest::identity::{ProbeBudget, UnboundedProbeBudget};
    for (input, _) in load("unpaced") {
        let f = fields(&input);
        let mut budget = UnboundedProbeBudget;
        let mut verdicts = Vec::new();
        for op in f["ops"].split(',') {
            if op == "E" {
                verdicts.push(budget.probe_expired());
            } else {
                verdicts.push(budget.probe_spend());
            }
        }
        emit("unpaced", &input, format!("v={}", bits(&verdicts)));
    }
}

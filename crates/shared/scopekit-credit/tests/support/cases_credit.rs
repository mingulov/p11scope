//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential cases D1, D2, D6, D7, D10–D12: allowance mechanics.
//!
//! Input encoding per case is documented on its builder. Outcomes are
//! `v=` verdict bits plus end state plus clock samples where the
//! transcription counts them.

use std::time::Instant;

use scopekit_credit::Credit;

use super::harness::*;
use super::vectors::{self, Rng};

// --- D1: LeafBudget -----------------------------------------------------------

/// Input: `b={budget} ops={U|Nn,...}` (`U` = charge, `Nn` = charge n).
/// Outcome: `v={bits} r={remaining} s={spent}`.
fn d1_run(input: &str, ported: bool) -> String {
    let rest = input.strip_prefix("b=").unwrap();
    let (budget, ops) = rest.split_once(" ops=").unwrap();
    let budget: usize = budget.parse().unwrap();
    let mut verdicts = Vec::new();
    let (remaining, spent) = if ported {
        let mut credit = Credit::units(budget as u32);
        for op in ops.split(',') {
            if op == "U" {
                verdicts.push(credit.try_unit().is_ok());
            } else {
                let n: u32 = op.strip_prefix('N').unwrap().parse().unwrap();
                verdicts.push(credit.try_units(n).is_ok());
            }
        }
        (credit.remaining() as usize, credit.spent() as usize)
    } else {
        let mut leaf = LeafT::new(budget);
        for op in ops.split(',') {
            if op == "U" {
                verdicts.push(leaf.try_charge());
            } else {
                let n: usize = op.strip_prefix('N').unwrap().parse().unwrap();
                verdicts.push(leaf.try_charge_n(n));
            }
        }
        (leaf.remaining(), leaf.spent())
    };
    format!("v={} r={remaining} s={spent}", vectors::bits(&verdicts))
}

fn d1_inputs() -> Vec<String> {
    let mut inputs = vec![
        "b=0 ops=U".into(),
        "b=0 ops=N0".into(),
        "b=0 ops=N1".into(),
        "b=1 ops=U".into(),
        "b=1 ops=U,U".into(),
        "b=1 ops=N1".into(),
        "b=1 ops=N2".into(),
        "b=2 ops=N2,U".into(),
        "b=2 ops=U,N2".into(),
        "b=3 ops=U,U,U,U".into(),
        "b=3 ops=N2,N2".into(),
        "b=7 ops=N2,N2,N2,N2".into(),
        "b=64 ops=N64".into(),
        "b=64 ops=N55,N55".into(),
        "b=64 ops=N2,N2".into(),
        "b=65 ops=N64,U,U".into(),
        "b=128 ops=N128".into(),
        "b=128 ops=N129".into(),
    ];
    let mut rng = Rng::new(0xD1);
    for _ in 0..16 {
        let budget = rng.amount(200);
        let ops: Vec<String> = (0..1 + rng.below(8))
            .map(|_| {
                if rng.below(2) == 0 {
                    "U".to_string()
                } else {
                    format!("N{}", rng.amount(70))
                }
            })
            .collect();
        inputs.push(format!("b={budget} ops={}", ops.join(",")));
    }
    inputs
}

#[test]
fn d1_leaf_budget() {
    let inputs = d1_inputs();
    vectors::check("leaf", &inputs, &|input| d1_run(input, false), &|input| {
        d1_run(input, true)
    });
    let mut rng = Rng::new(0xD101);
    let live: Vec<String> = (0..200)
        .map(|_| {
            let budget = rng.amount(100_000);
            let ops: Vec<String> = (0..1 + rng.below(12))
                .map(|_| {
                    if rng.below(2) == 0 {
                        "U".to_string()
                    } else {
                        format!("N{}", rng.amount(budget + 2))
                    }
                })
                .collect();
            format!("b={budget} ops={}", ops.join(","))
        })
        .collect();
    vectors::check_live("leaf", &live, &|input| d1_run(input, false), &|input| {
        d1_run(input, true)
    });
}

// --- D2: recovery slice credit --------------------------------------------------
/// Input: `cap={cap} budget={budget} pays={n}`.
/// Outcome: `v={bits} l={left} b={budget} s={spent}`.
fn d2_run(input: &str, ported: bool) -> String {
    let parts: Vec<(&str, usize)> = input
        .split(' ')
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap();
            (k, v.parse().unwrap())
        })
        .collect();
    let (cap, budget, pays) = (parts[0].1, parts[1].1, parts[2].1);
    let mut verdicts = Vec::new();
    let (left, budget_end, spent) = if ported {
        let mut credit = Credit::units(cap.min(budget) as u32);
        for _ in 0..pays {
            verdicts.push(credit.try_unit().is_ok());
        }
        let spent = credit.spent() as usize;
        (
            credit.remaining() as usize,
            budget.saturating_sub(spent),
            spent,
        )
    } else {
        let mut slice = SliceT::slice(cap, budget);
        for _ in 0..pays {
            verdicts.push(slice.pay());
        }
        (slice.left(), slice.budget, slice.spent())
    };
    format!(
        "v={} l={left} b={budget_end} s={spent}",
        vectors::bits(&verdicts)
    )
}

fn d2_inputs() -> Vec<String> {
    let mut inputs = vec![
        // The existing `credit_never_pays_past_its_slice_or_budget` vectors.
        "cap=64 budget=3 pays=5".into(),
        "cap=2 budget=100 pays=4".into(),
        "cap=0 budget=0 pays=1".into(),
        "cap=0 budget=5 pays=2".into(),
        "cap=5 budget=0 pays=2".into(),
        "cap=1 budget=1 pays=3".into(),
        "cap=64 budget=64 pays=65".into(),
        "cap=65 budget=64 pays=65".into(),
        "cap=64 budget=65 pays=65".into(),
        "cap=128 budget=128 pays=0".into(),
    ];
    let mut rng = Rng::new(0xD2);
    for _ in 0..16 {
        inputs.push(format!(
            "cap={} budget={} pays={}",
            rng.amount(200),
            rng.amount(200),
            rng.below(150)
        ));
    }
    inputs
}

#[test]
fn d2_recovery_slice() {
    let inputs = d2_inputs();
    vectors::check("slice", &inputs, &|input| d2_run(input, false), &|input| {
        d2_run(input, true)
    });
    let mut rng = Rng::new(0xD102);
    let live: Vec<String> = (0..200)
        .map(|_| {
            format!(
                "cap={} budget={} pays={}",
                rng.amount(5000),
                rng.amount(5000),
                rng.below(300)
            )
        })
        .collect();
    vectors::check_live("slice", &live, &|input| d2_run(input, false), &|input| {
        d2_run(input, true)
    });
}

// --- D6: RecoveryWorkBudget ------------------------------------------------------
/// The switch-over adapter this differential proves: the lowerable-cap
/// policy stays (it is Recovery's policy, not a counter), the two
/// counters become credits.
struct RecoveryP {
    units: Credit,
    queries: Credit,
    limit: u32,
}

impl RecoveryP {
    fn new() -> Self {
        Self {
            units: Credit::units(128),
            queries: Credit::units(4),
            limit: 128,
        }
    }

    fn remaining(&self) -> usize {
        (self.limit as u64).saturating_sub(self.units.spent()) as usize
    }

    fn visit(&mut self) -> bool {
        self.spend(1)
    }

    fn spend(&mut self, count: usize) -> bool {
        // The lowerable-cap policy gate (verbatim shape): only counts
        // that fit under the current cap reach the credit, so the
        // `u32` cast below is exact and the debit cannot fail.
        let admitted = self
            .units
            .spent()
            .checked_add(count as u64)
            .is_some_and(|next| next <= self.limit as u64);
        if !admitted {
            return false;
        }
        self.units.try_units(count as u32).is_ok()
    }

    fn limit_visits(&mut self, limit: usize) {
        self.limit = limit.min(128) as u32;
    }

    fn query(&mut self) -> bool {
        self.queries.try_unit().is_ok()
    }
}

/// Input: `ops={V|Sn|Ln|Q,...}` from a fresh budget.
/// Outcome: `v={bits} vis={} q={} lim={} r={remaining}`.
fn d6_run(input: &str, ported: bool) -> String {
    let ops = input.strip_prefix("ops=").unwrap();
    let mut verdicts = Vec::new();
    let (visited, queries, limit, remaining) = if ported {
        let mut budget = RecoveryP::new();
        for op in ops.split(',') {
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
        (
            budget.units.spent() as usize,
            budget.queries.spent() as usize,
            budget.limit as usize,
            budget.remaining(),
        )
    } else {
        let mut budget = RecoveryT::new();
        for op in ops.split(',') {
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
        (
            budget.visited,
            budget.queries,
            budget.limit,
            budget.remaining(),
        )
    };
    format!(
        "v={} vis={visited} q={queries} lim={limit} r={remaining}",
        vectors::bits(&verdicts)
    )
}

fn d6_inputs() -> Vec<String> {
    let mut inputs = vec![
        "ops=V".into(),
        "ops=Q,Q,Q,Q,Q".into(),
        "ops=S128".into(),
        "ops=S129".into(),
        "ops=S0".into(),
        // spend(0) past a lowered limit: in-tree refuses (§9.4).
        "ops=S10,L5,S0".into(),
        "ops=S10,L5,V".into(),
        // The 16-slice protocol: lower to visited+16, work, restore.
        "ops=L16,V,V,S14,L128".into(),
        "ops=S100,L116,S16,S1".into(),
        "ops=L0,V,Q".into(),
        "ops=L1,V,V".into(),
        "ops=L127,S127,S1".into(),
        "ops=L200,S128,S1".into(),
        "ops=L999999999999,S128".into(),
        "ops=S2,S2,S3".into(),
        "ops=S64,S64,S1".into(),
    ];
    let mut rng = Rng::new(0xD6);
    for _ in 0..20 {
        let ops: Vec<String> = (0..2 + rng.below(8))
            .map(|_| match rng.below(4) {
                0 => "V".to_string(),
                1 => format!("S{}", rng.amount(140)),
                2 => format!("L{}", rng.amount(150)),
                _ => "Q".to_string(),
            })
            .collect();
        inputs.push(format!("ops={}", ops.join(",")));
    }
    inputs
}

#[test]
fn d6_recovery_budget() {
    let inputs = d6_inputs();
    vectors::check(
        "recovery",
        &inputs,
        &|input| d6_run(input, false),
        &|input| d6_run(input, true),
    );
    let mut rng = Rng::new(0xD106);
    let live: Vec<String> = (0..300)
        .map(|_| {
            let ops: Vec<String> = (0..2 + rng.below(10))
                .map(|_| match rng.below(4) {
                    0 => "V".to_string(),
                    1 => format!("S{}", rng.amount(140)),
                    2 => format!("L{}", rng.amount(150)),
                    _ => "Q".to_string(),
                })
                .collect();
            format!("ops={}", ops.join(","))
        })
        .collect();
    vectors::check_live("recovery", &live, &|input| d6_run(input, false), &|input| {
        d6_run(input, true)
    });
}

// --- D7: HolderScanBudget ------------------------------------------------------
/// The switch-over adapter: the reservation/deferral policy stays, the
/// pool counter becomes a credit. Call sites move from `&` to `&mut`.
struct HolderP {
    pool: Credit,
    reserved: u64,
    deferrals: u64,
    reserved_holds: u64,
    over_limit_attempted: u64,
}

impl HolderP {
    const LIMIT: u64 = 1024 * 64;

    fn new() -> Self {
        Self {
            pool: Credit::units(Self::LIMIT as u32),
            reserved: 0,
            deferrals: 0,
            reserved_holds: 0,
            over_limit_attempted: 0,
        }
    }

    fn set_reservation(&mut self, units: u64) {
        self.reserved = units;
    }

    fn try_charge(&mut self, units: u64) -> bool {
        self.charge_against(units, Self::LIMIT.saturating_sub(self.reserved))
    }

    fn try_charge_front(&mut self, units: u64) -> bool {
        self.charge_against(units, Self::LIMIT)
    }

    fn charge_against(&mut self, units: u64, cap: u64) -> bool {
        let next = self.pool.spent().saturating_add(units);
        if next > cap {
            if next > Self::LIMIT {
                self.deferrals = self.deferrals.saturating_add(1);
                self.over_limit_attempted = self.over_limit_attempted.max(next);
            } else {
                self.reserved_holds = self.reserved_holds.saturating_add(1);
            }
            return false;
        }
        // Admitted: `units` fits under the cap, hence under the pool,
        // so the cast is exact and the debit cannot fail.
        self.pool.try_units(units as u32).is_ok()
    }
}

/// Input: `ops={Cn|Fn|Rn,...}` from a fresh pool.
/// Outcome: `v={bits} spent={} def={} rh={} over={}`.
fn d7_run(input: &str, ported: bool) -> String {
    let ops = input.strip_prefix("ops=").unwrap();
    let mut verdicts = Vec::new();
    let (spent, deferrals, holds, over) = if ported {
        let mut pool = HolderP::new();
        for op in ops.split(',') {
            let n: u64 = op[1..].parse().unwrap();
            verdicts.push(match &op[..1] {
                "C" => pool.try_charge(n),
                "F" => pool.try_charge_front(n),
                _ => {
                    pool.set_reservation(n);
                    true
                }
            });
        }
        (
            pool.pool.spent(),
            pool.deferrals,
            pool.reserved_holds,
            pool.over_limit_attempted,
        )
    } else {
        let mut pool = HolderT::new();
        for op in ops.split(',') {
            let n: u64 = op[1..].parse().unwrap();
            verdicts.push(match &op[..1] {
                "C" => pool.try_charge(n),
                "F" => pool.try_charge_front(n),
                _ => {
                    pool.set_reservation(n);
                    true
                }
            });
        }
        (
            pool.spent,
            pool.deferrals,
            pool.reserved_holds,
            pool.over_limit_attempted,
        )
    };
    format!(
        "v={} spent={spent} def={deferrals} rh={holds} over={over}",
        vectors::bits(&verdicts)
    )
}

fn d7_inputs() -> Vec<String> {
    let mut inputs = vec![
        "ops=C65536".into(),
        "ops=C65536,C1".into(),
        "ops=C65537".into(),
        "ops=C0".into(),
        "ops=C1000".into(),
        "ops=C1100,C64436".into(),
        "ops=C64436,C1100".into(),
        "ops=C60000,C6000".into(),
        "ops=C1000,C60000".into(),
        "ops=R1000,C64536".into(),
        "ops=R1000,C64537".into(),
        "ops=R1000,F64537".into(),
        "ops=R65536,C1".into(),
        "ops=R65536,F1".into(),
        "ops=R70000,C1".into(),
        "ops=C18446744073709551615".into(),
        "ops=C4294967296".into(),
    ];
    let mut rng = Rng::new(0xD7);
    for _ in 0..20 {
        let ops: Vec<String> = (0..1 + rng.below(6))
            .map(|_| match rng.below(5) {
                0..=2 => format!("C{}", rng.amount(70_000)),
                3 => format!("F{}", rng.amount(70_000)),
                _ => format!("R{}", rng.amount(70_000)),
            })
            .collect();
        inputs.push(format!("ops={}", ops.join(",")));
    }
    inputs
}

#[test]
fn d7_holder_pool() {
    let inputs = d7_inputs();
    vectors::check("holder", &inputs, &|input| d7_run(input, false), &|input| {
        d7_run(input, true)
    });
    let mut rng = Rng::new(0xD107);
    let live: Vec<String> = (0..300)
        .map(|_| {
            let ops: Vec<String> = (0..1 + rng.below(8))
                .map(|_| match rng.below(5) {
                    0..=2 => format!("C{}", rng.amount(70_000)),
                    3 => format!("F{}", rng.amount(70_000)),
                    _ => format!("R{}", rng.amount(70_000)),
                })
                .collect();
            format!("ops={}", ops.join(","))
        })
        .collect();
    vectors::check_live("holder", &live, &|input| d7_run(input, false), &|input| {
        d7_run(input, true)
    });
}

// --- D10: JointWorkBudget ------------------------------------------------------
/// Input: `r={remaining} d={deadline} ops={A|Sn|Tt,...}` (`A` =
/// available, `Sn` = spend n, `Tt` = set now to t; now starts at 0).
/// Outcome: `a={available bits} r={remaining} s={samples}`.
fn d10_run(input: &str, ported: bool) -> String {
    let fields: Vec<&str> = input.split(' ').collect();
    let remaining: usize = fields[0].strip_prefix("r=").unwrap().parse().unwrap();
    let deadline: i64 = fields[1].strip_prefix("d=").unwrap().parse().unwrap();
    let ops = fields[2].strip_prefix("ops=").unwrap();
    let mut verdicts = Vec::new();
    let (end, samples) = if ported {
        let base = Instant::now();
        let floor = vectors::time_floor(deadline, ops);
        let clock = vectors::SharedClock::new(vectors::shifted(base, floor, 0));
        let mut budget = Credit::units_on(remaining as u32, clock.clone())
            .with_deadline(vectors::shifted(base, floor, deadline));
        // `remaining as u32` is exact on the corpus (joint allowances
        // are ≤ 8192).
        for op in ops.split(',') {
            if op == "A" {
                verdicts.push(budget.available());
            } else if let Some(t) = op.strip_prefix('T') {
                let t: i64 = t.parse().unwrap();
                clock.set(vectors::shifted(base, floor, t));
            } else {
                let n: usize = op.strip_prefix('S').unwrap().parse().unwrap();
                let n = u32::try_from(n).unwrap_or(u32::MAX);
                budget.spend_after(n, scopekit_credit::PostDebitSite::JointMachine);
            }
        }
        (budget.remaining() as usize, clock.samples())
    } else {
        let mut budget = JointT::new(remaining, deadline, 0);
        for op in ops.split(',') {
            if op == "A" {
                verdicts.push(budget.available());
            } else if let Some(t) = op.strip_prefix('T') {
                budget.now = t.parse().unwrap();
            } else {
                let n: usize = op.strip_prefix('S').unwrap().parse().unwrap();
                budget.spend(n);
            }
        }
        (budget.remaining, budget.samples)
    };
    format!("a={} r={end} s={samples}", vectors::bits(&verdicts))
}

fn d10_inputs() -> Vec<String> {
    let mut inputs = vec![
        "r=0 d=10 ops=A".into(),
        "r=1 d=10 ops=A,S1,A".into(),
        "r=2 d=10 ops=A,S1,A,S1,A".into(),
        "r=1024 d=10 ops=A,S1024,A".into(),
        "r=1024 d=10 ops=A,S1025,A".into(),
        "r=1024 d=0 ops=A".into(),
        "r=1024 d=-5 ops=A".into(),
        "r=1024 d=10 ops=T10,A".into(),
        "r=1024 d=10 ops=T9,A".into(),
        "r=1024 d=10 ops=T11,A".into(),
        // The no-progress pattern: compare, force one spend.
        "r=3 d=100 ops=A,S0,A,S1,S1,S1,A".into(),
        // The pump reservation: keep one action back.
        "r=8192 d=120 ops=A,S8191,A,S1,A".into(),
        // A spend past u32::MAX saturates both sides from any real allowance.
        "r=1024 d=100 ops=S18446744073709551615,A".into(),
    ];
    let mut rng = Rng::new(0xD10);
    for _ in 0..20 {
        let ops: Vec<String> = (0..2 + rng.below(8))
            .map(|_| match rng.below(4) {
                0 => "A".to_string(),
                1 => format!("S{}", rng.amount(9000)),
                2 => format!("T{}", rng.below(150) as i64 - 10),
                _ => "A".to_string(),
            })
            .collect();
        inputs.push(format!(
            "r={} d={} ops={}",
            rng.amount(9000),
            rng.below(150) as i64 - 10,
            ops.join(",")
        ));
    }
    // T-free generated vectors: real `Instant::now()` cannot execute time
    // travel, so these carry the oracle-backed coverage.
    let mut rng = Rng::new(0xD100);
    for _ in 0..16 {
        let ops: Vec<String> = (0..2 + rng.below(8))
            .map(|_| {
                if rng.below(2) == 0 {
                    "A".to_string()
                } else {
                    format!("S{}", rng.amount(9000))
                }
            })
            .collect();
        inputs.push(format!(
            "r={} d={} ops={}",
            rng.amount(9000),
            rng.below(150) as i64 - 10,
            ops.join(",")
        ));
    }
    inputs
}

#[test]
fn d10_joint_budget() {
    let inputs = d10_inputs();
    vectors::check("joint", &inputs, &|input| d10_run(input, false), &|input| {
        d10_run(input, true)
    });
    let mut rng = Rng::new(0xD110);
    let live: Vec<String> = (0..300)
        .map(|_| {
            let ops: Vec<String> = (0..2 + rng.below(10))
                .map(|_| match rng.below(4) {
                    0 => "A".to_string(),
                    1 => format!("S{}", rng.amount(9000)),
                    2 => format!("T{}", rng.below(150) as i64 - 10),
                    _ => "A".to_string(),
                })
                .collect();
            format!(
                "r={} d={} ops={}",
                rng.amount(9000),
                rng.below(150) as i64 - 10,
                ops.join(",")
            )
        })
        .collect();
    vectors::check_live("joint", &live, &|input| d10_run(input, false), &|input| {
        d10_run(input, true)
    });
}

// --- D11: retained/seal/cadence pre-debit loops ----------------------------------
/// Input: `r={remaining} d={deadline} adv={advance} rounds={n}`.
/// Outcome: `ran={} s={samples} r={end}`.
fn d11_run(input: &str, ported: bool) -> String {
    let get = |key: &str| -> i64 {
        input
            .split(' ')
            .find(|kv| kv.starts_with(key))
            .and_then(|kv| kv.split_once('='))
            .map(|(_, v)| v.parse().unwrap())
            .unwrap()
    };
    let (remaining, deadline, advance, rounds) =
        (get("r="), get("d="), get("adv="), get("rounds="));
    let (ran, samples, end) = if ported {
        let base = Instant::now();
        let clock = vectors::SharedClock::new(base);
        let mut credit = Credit::units_on(remaining as u32, clock.clone())
            .with_deadline(vectors::clock_at(base, deadline));
        let mut ran = 0;
        for _ in 0..rounds {
            clock.advance(std::time::Duration::from_millis(advance as u64));
            if credit.try_unit().is_err() {
                break;
            }
            ran += 1;
        }
        (ran, clock.samples(), credit.remaining() as usize)
    } else {
        let mut left = remaining as usize;
        let mut now = 0i64;
        let mut samples = 0u64;
        let ran = retained_loop_t(
            &mut left,
            deadline,
            &mut now,
            advance,
            rounds as usize,
            &mut samples,
        );
        (ran, samples, left)
    };
    format!("ran={ran} s={samples} r={end}")
}

fn d11_inputs() -> Vec<String> {
    let mut inputs = Vec::new();
    for remaining in [0, 1, 2, 5, 1024] {
        for deadline in [-1, 0, 1, 5, 10, 100] {
            for advance in [0, 1, 5] {
                inputs.push(format!(
                    "r={remaining} d={deadline} adv={advance} rounds=12"
                ));
            }
        }
    }
    inputs.push("r=1024 d=100 adv=0 rounds=1025".into());
    inputs.push("r=3 d=100 adv=0 rounds=0".into());
    let mut rng = Rng::new(0xD11);
    for _ in 0..12 {
        inputs.push(format!(
            "r={} d={} adv={} rounds={}",
            rng.amount(1100),
            rng.below(120) as i64 - 5,
            rng.below(6),
            rng.below(20)
        ));
    }
    inputs
}

#[test]
fn d11_predebit_loops() {
    let inputs = d11_inputs();
    vectors::check(
        "retained",
        &inputs,
        &|input| d11_run(input, false),
        &|input| d11_run(input, true),
    );
    let mut rng = Rng::new(0xD111);
    let live: Vec<String> = (0..200)
        .map(|_| {
            format!(
                "r={} d={} adv={} rounds={}",
                rng.amount(1100),
                rng.below(120) as i64 - 5,
                rng.below(6),
                rng.below(20)
            )
        })
        .collect();
    vectors::check_live(
        "retained",
        &live,
        &|input| d11_run(input, false),
        &|input| d11_run(input, true),
    );
}

// --- D12: cgroup charge ------------------------------------------------------------
/// Input: `limit={} used0={} amounts={a,b,...}`.
/// Outcome: `v={bits} used={}`.
fn d12_run(input: &str, ported: bool) -> String {
    let get = |key: &str| -> &str {
        input
            .split(' ')
            .find(|kv| kv.starts_with(key))
            .and_then(|kv| kv.split_once('='))
            .map(|(_, v)| v)
            .unwrap()
    };
    let limit: usize = get("limit=").parse().unwrap();
    let used0: usize = get("used0=").parse().unwrap();
    let amounts: Vec<usize> = get("amounts=")
        .split(',')
        .map(|n| n.parse().unwrap())
        .collect();
    let mut verdicts = Vec::new();
    let used = if ported {
        // Pre-existing usage seeds the credit up front (the owner
        // constructs fresh at zero; the corpus probes the arithmetic
        // correspondence from any start). Past the cap the seed fills
        // the credit, leaving zero remaining, exactly like
        // `limit.saturating_sub(used) == 0`.
        let mut credit = Credit::units(limit as u32);
        credit
            .try_units(used0.min(limit) as u32)
            .expect("the seed fits the fresh credit");
        for amount in &amounts {
            verdicts.push(
                credit
                    .try_units(u32::try_from(*amount).unwrap_or(u32::MAX))
                    .is_ok(),
            );
        }
        // `used` tracks in-tree `used` (count-up from `used0`), which
        // past the cap differs from `spent`: recompute from the verdicts.
        let mut used = used0;
        for (amount, admitted) in amounts.iter().zip(verdicts.iter()) {
            if *admitted {
                used += amount;
            }
        }
        used
    } else {
        let mut used = used0;
        for amount in &amounts {
            verdicts.push(cgroup_charge_t(&mut used, *amount, limit));
        }
        used
    };
    format!("v={} used={used}", vectors::bits(&verdicts))
}

fn d12_inputs() -> Vec<String> {
    let mut inputs = vec![
        "limit=0 used0=0 amounts=0".into(),
        "limit=0 used0=0 amounts=1".into(),
        "limit=1 used0=0 amounts=1,1".into(),
        "limit=1 used0=1 amounts=0".into(),
        "limit=1 used0=1 amounts=1".into(),
        "limit=1 used0=2 amounts=0".into(),
        "limit=1 used0=2 amounts=1".into(),
        "limit=64 used0=0 amounts=64".into(),
        "limit=64 used0=0 amounts=65".into(),
        "limit=64 used0=63 amounts=1,1".into(),
        "limit=1048576 used0=0 amounts=1048576,1".into(),
        "limit=1048576 used0=1048576 amounts=0".into(),
    ];
    let mut rng = Rng::new(0xD12);
    for _ in 0..16 {
        let limit = rng.amount(1200);
        let used0 = rng.amount(limit + 3);
        let amounts: Vec<String> = (0..1 + rng.below(5))
            .map(|_| rng.amount(limit + 3).to_string())
            .collect();
        inputs.push(format!(
            "limit={limit} used0={used0} amounts={}",
            amounts.join(",")
        ));
    }
    inputs
}

#[test]
fn d12_cgroup_charge() {
    let inputs = d12_inputs();
    vectors::check(
        "cgroup",
        &inputs,
        &|input| d12_run(input, false),
        &|input| d12_run(input, true),
    );
    let mut rng = Rng::new(0xD112);
    let live: Vec<String> = (0..300)
        .map(|_| {
            let limit = rng.amount(1200);
            let used0 = rng.amount(limit + 3);
            let amounts: Vec<String> = (0..1 + rng.below(6))
                .map(|_| rng.amount(limit + 3).to_string())
                .collect();
            format!("limit={limit} used0={used0} amounts={}", amounts.join(","))
        })
        .collect();
    vectors::check_live("cgroup", &live, &|input| d12_run(input, false), &|input| {
        d12_run(input, true)
    });
}

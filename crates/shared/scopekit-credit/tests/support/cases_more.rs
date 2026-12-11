//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential cases D13–D15, D17, D20, D22, D29: slices, shadows,
//! folds, unpaced credit, parse caps, drain ticks, bare-work patterns.

use scopekit_credit::Credit;

use super::harness::*;
use super::vectors::{self, Rng};

// --- D13: cadence accept debit ---------------------------------------------------
/// Input: `budget={} costs={c1,c2,...}` (no deadline: enforced upstream).
/// Outcome: `v={bits} b={end}`.
fn d13_run(input: &str, ported: bool) -> String {
    let get = |key: &str| -> &str {
        input
            .split(' ')
            .find(|kv| kv.starts_with(key))
            .and_then(|kv| kv.split_once('='))
            .map(|(_, v)| v)
            .unwrap()
    };
    let budget: usize = get("budget=").parse().unwrap();
    let costs: Vec<usize> = get("costs=")
        .split(',')
        .map(|n| n.parse().unwrap())
        .collect();
    let mut verdicts = Vec::new();
    let end = if ported {
        let mut credit = Credit::units(budget as u32);
        for cost in &costs {
            verdicts.push(credit.try_units(*cost as u32).is_ok());
        }
        credit.remaining() as usize
    } else {
        let mut left = budget;
        for cost in &costs {
            verdicts.push(accept_debit_t(&mut left, *cost));
        }
        left
    };
    format!("v={} b={end}", vectors::bits(&verdicts))
}

fn d13_inputs() -> Vec<String> {
    let mut inputs = vec![
        "budget=0 costs=0".into(),
        "budget=0 costs=1".into(),
        "budget=1 costs=1,1".into(),
        "budget=512 costs=512".into(),
        "budget=512 costs=513".into(),
        "budget=512 costs=64,64,64,64,64,64,64,64,1".into(),
        "budget=1000 costs=512,512".into(),
    ];
    let mut rng = Rng::new(0xD13);
    for _ in 0..16 {
        let budget = rng.amount(1100);
        let costs: Vec<String> = (0..1 + rng.below(6))
            .map(|_| rng.amount(600).to_string())
            .collect();
        inputs.push(format!("budget={budget} costs={}", costs.join(",")));
    }
    inputs
}

#[test]
fn d13_accept_debit() {
    let inputs = d13_inputs();
    vectors::check(
        "cadence",
        &inputs,
        &|input| d13_run(input, false),
        &|input| d13_run(input, true),
    );
    let mut rng = Rng::new(0xD113);
    let live: Vec<String> = (0..200)
        .map(|_| {
            let budget = rng.amount(1100);
            let costs: Vec<String> = (0..1 + rng.below(6))
                .map(|_| rng.amount(600).to_string())
                .collect();
            format!("budget={budget} costs={}", costs.join(","))
        })
        .collect();
    vectors::check_live("cadence", &live, &|input| d13_run(input, false), &|input| {
        d13_run(input, true)
    });
}

// --- D14: ScanPassOwner Detailed counter core --------------------------------------
/// The switch-over adapter: the latch and ceiling policy stay, the
/// counter becomes a credit. Corpus ceilings fit `u32` (the largest
/// in-tree ceiling is 16 Mi, CALLERS.md §9.2).
struct ScanP {
    work: Credit,
    ceiling: u64,
    stopped: bool,
}

impl ScanP {
    fn new(work_ceiling: u64) -> Self {
        Self {
            work: Credit::units(work_ceiling as u32),
            ceiling: work_ceiling,
            stopped: false,
        }
    }

    fn charge(&mut self, units: u64) -> bool {
        if self.stopped {
            return false;
        }
        if self.ceiling == 0 {
            self.stopped = true;
            return false;
        }
        let Some(next) = self.work.spent().checked_add(units) else {
            self.stopped = true;
            return false;
        };
        if next > self.ceiling {
            self.stopped = true;
            return false;
        }
        // Admitted: `units` fits under the ceiling, hence in `u32`.
        self.work.try_units(units as u32).is_ok()
    }
}

/// Input: `ceil={} charges={c1,c2,...}`.
/// Outcome: `v={bits} w={work_units} s={0|1 stopped}`.
fn d14_run(input: &str, ported: bool) -> String {
    let get = |key: &str| -> &str {
        input
            .split(' ')
            .find(|kv| kv.starts_with(key))
            .and_then(|kv| kv.split_once('='))
            .map(|(_, v)| v)
            .unwrap()
    };
    let ceiling: u64 = get("ceil=").parse().unwrap();
    let charges: Vec<u64> = get("charges=")
        .split(',')
        .map(|n| n.parse().unwrap())
        .collect();
    let mut verdicts = Vec::new();
    let (work, stopped) = if ported {
        let mut owner = ScanP::new(ceiling);
        for charge in &charges {
            verdicts.push(owner.charge(*charge));
        }
        (owner.work.spent(), owner.stopped)
    } else {
        let mut owner = ScanT::new(ceiling);
        for charge in &charges {
            verdicts.push(owner.charge(*charge));
        }
        (owner.work_units, owner.stopped)
    };
    format!(
        "v={} w={work} s={}",
        vectors::bits(&verdicts),
        u8::from(stopped)
    )
}

fn d14_inputs() -> Vec<String> {
    let mut inputs = vec![
        "ceil=0 charges=0".into(),
        "ceil=0 charges=1".into(),
        "ceil=1 charges=1,1".into(),
        "ceil=64 charges=64".into(),
        "ceil=64 charges=65".into(),
        "ceil=64 charges=63,1,1".into(),
        "ceil=128 charges=64,64,1".into(),
        "ceil=16777216 charges=16777216".into(),
        "ceil=16777216 charges=16777217".into(),
        "ceil=64 charges=18446744073709551615".into(),
        "ceil=4294967295 charges=4294967295".into(),
        "ceil=4294967295 charges=4294967296".into(),
    ];
    let mut rng = Rng::new(0xD14);
    for _ in 0..16 {
        let ceiling = rng.amount(20_000);
        let charges: Vec<String> = (0..1 + rng.below(5))
            .map(|_| rng.amount(ceiling + 5).to_string())
            .collect();
        inputs.push(format!("ceil={ceiling} charges={}", charges.join(",")));
    }
    inputs
}

#[test]
fn d14_scan_counter() {
    let inputs = d14_inputs();
    vectors::check(
        "scanpass",
        &inputs,
        &|input| d14_run(input, false),
        &|input| d14_run(input, true),
    );
    let mut rng = Rng::new(0xD114);
    let live: Vec<String> = (0..200)
        .map(|_| {
            let ceiling = rng.amount(20_000);
            let charges: Vec<String> = (0..1 + rng.below(5))
                .map(|_| rng.amount(ceiling + 5).to_string())
                .collect();
            format!("ceil={ceiling} charges={}", charges.join(","))
        })
        .collect();
    vectors::check_live(
        "scanpass",
        &live,
        &|input| d14_run(input, false),
        &|input| d14_run(input, true),
    );
}

// --- D15: fold_step control skeleton ------------------------------------------------
/// The credit-driven fold skeleton: the same control flow as
/// `FoldStepT`, with the local `remaining` replaced by a credit.
struct FoldStepP {
    queue: std::collections::VecDeque<(u32, u32)>,
    cursor: Option<(FoldPhase, u32, u32)>,
    visits: u64,
}

impl FoldStepP {
    fn new(callers: Vec<(u32, u32)>) -> Self {
        Self {
            queue: callers.into(),
            cursor: None,
            visits: 0,
        }
    }

    fn fold_step(&mut self, credit: &mut Credit) -> bool {
        loop {
            if credit.remaining() == 0 {
                break;
            }
            if self.cursor.is_none() {
                let Some((tokens, mechanisms)) = self.queue.pop_front() else {
                    return false;
                };
                self.cursor = Some((FoldPhase::Tokens, tokens, mechanisms));
            }
            let quota = credit.remaining();
            let Some((phase, tokens, mechanisms)) = &mut self.cursor else {
                return !self.queue.is_empty();
            };
            let left = match phase {
                FoldPhase::Tokens => tokens,
                FoldPhase::Mechanisms => mechanisms,
            };
            let took = (*left).min(quota);
            *left -= took;
            self.visits += took as u64;
            credit.try_units(took.max(1)).expect("took fits the quota");
            match self.cursor {
                Some((FoldPhase::Tokens, _, _)) if took < quota => {
                    let (_, tokens, mechanisms) = self.cursor.take().unwrap();
                    self.cursor = Some((FoldPhase::Mechanisms, tokens, mechanisms));
                }
                Some((FoldPhase::Mechanisms, _, _)) if took < quota => {
                    self.cursor = None;
                }
                _ => {}
            }
        }
        self.cursor.is_some() || !self.queue.is_empty()
    }
}

/// Input: `bound={} passes={n} callers={t1,m1;t2,m2;...}` (per-caller
/// token/mechanism row counts; empty means no callers). Each pass runs
/// one step with a fresh `bound` credit.
/// Outcome: `more={0|1} visits={total} splits={d0,d1,...}` (per-pass
/// visit deltas).
fn d15_run(input: &str, ported: bool) -> String {
    let get = |key: &str| -> &str {
        input
            .split(' ')
            .find(|kv| kv.starts_with(key))
            .and_then(|kv| kv.split_once('='))
            .map(|(_, v)| v)
            .unwrap()
    };
    let bound: usize = get("bound=").parse().unwrap();
    let passes: usize = get("passes=").parse().unwrap();
    let callers: Vec<(usize, usize)> = if get("callers=").is_empty() {
        Vec::new()
    } else {
        get("callers=")
            .split(';')
            .map(|pair| {
                let (t, m) = pair.split_once(',').unwrap();
                (t.parse().unwrap(), m.parse().unwrap())
            })
            .collect()
    };
    let (more, visits, splits) = if ported {
        let callers32: Vec<(u32, u32)> = callers
            .iter()
            .map(|(t, m)| (*t as u32, *m as u32))
            .collect();
        let mut fold = FoldStepP::new(callers32);
        let mut splits = Vec::new();
        let mut more = false;
        for _ in 0..passes {
            let before = fold.visits;
            let mut credit = Credit::units(bound as u32);
            more = fold.fold_step(&mut credit);
            splits.push(fold.visits - before);
            if !more {
                break;
            }
        }
        (more, fold.visits, splits)
    } else {
        let mut fold = FoldStepT::new(callers);
        let mut splits = Vec::new();
        let mut more = false;
        for _ in 0..passes {
            let before = fold.visits;
            more = fold.fold_step(bound);
            splits.push(fold.visits - before);
            if !more {
                break;
            }
        }
        (more, fold.visits, splits)
    };
    let splits = splits
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!("more={} visits={visits} splits={splits}", u8::from(more))
}

fn d15_inputs() -> Vec<String> {
    let mut inputs = vec![
        "bound=0 passes=1 callers=".into(),
        "bound=64 passes=1 callers=".into(),
        "bound=64 passes=2 callers=64,64".into(),
        "bound=64 passes=3 callers=65,65".into(),
        "bound=64 passes=2 callers=63,63".into(),
        "bound=64 passes=3 callers=100,0".into(),
        "bound=64 passes=3 callers=0,100".into(),
        "bound=64 passes=2 callers=0,0".into(),
        "bound=64 passes=5 callers=0,0;0,0;0,0".into(),
        "bound=1 passes=3 callers=1,1".into(),
        "bound=2 passes=4 callers=1,1;1,1".into(),
        "bound=64 passes=10 callers=500,500".into(),
        "bound=128 passes=4 callers=200,200;50,0".into(),
    ];
    let mut rng = Rng::new(0xD15);
    for _ in 0..16 {
        let callers: Vec<String> = (0..rng.below(4))
            .map(|_| format!("{},{}", rng.amount(140), rng.amount(140)))
            .collect();
        inputs.push(format!(
            "bound={} passes={} callers={}",
            rng.amount(140),
            1 + rng.below(6),
            callers.join(";")
        ));
    }
    inputs
}

#[test]
fn d15_fold_skeleton() {
    let inputs = d15_inputs();
    vectors::check("fold", &inputs, &|input| d15_run(input, false), &|input| {
        d15_run(input, true)
    });
    let mut rng = Rng::new(0xD115);
    let live: Vec<String> = (0..250)
        .map(|_| {
            let callers: Vec<String> = (0..rng.below(4))
                .map(|_| format!("{},{}", rng.amount(140), rng.amount(140)))
                .collect();
            format!(
                "bound={} passes={} callers={}",
                rng.amount(140),
                1 + rng.below(6),
                callers.join(";")
            )
        })
        .collect();
    vectors::check_live("fold", &live, &|input| d15_run(input, false), &|input| {
        d15_run(input, true)
    });
}

// --- D17: UnboundedProbeBudget ----------------------------------------------------------
/// Input: `ops={E|S,...}` (`E` = expired?, `S` = spend).
/// Outcome: `v={bits}`. Neither side counts: the in-tree budget has no
/// counter and the ported credit has none either; the contract under
/// test is verdicts only (never expires, always spends).
fn d17_run(input: &str, ported: bool) -> String {
    let ops = input.strip_prefix("ops=").unwrap();
    let mut verdicts = Vec::new();
    if ported {
        let mut credit = Credit::unpaced(scopekit_credit::UnpacedReason::BudgetlessProbe);
        for op in ops.split(',') {
            if op == "E" {
                verdicts.push(!credit.within_deadline());
            } else {
                verdicts.push(credit.try_unit().is_ok());
            }
        }
    } else {
        let mut budget = UnboundedT;
        for op in ops.split(',') {
            if op == "E" {
                verdicts.push(budget.expired());
            } else {
                verdicts.push(budget.spend());
            }
        }
    }
    format!("v={}", vectors::bits(&verdicts))
}

#[test]
fn d17_unpaced() {
    let inputs = vec![
        "ops=E".to_string(),
        "ops=S".to_string(),
        "ops=E,S,E,S".to_string(),
        format!("ops={}", ["S"; 100].join(",")),
        format!("ops=E,{}", ["S"; 1000].join(",")),
    ];
    vectors::check(
        "unpaced",
        &inputs,
        &|input| d17_run(input, false),
        &|input| d17_run(input, true),
    );
}

// --- D20: ParseBudget::node ---------------------------------------------------------------
/// Input: `limit={} nodes={n}`.
/// Outcome: `v={bits} n={nodes}`.
fn d20_run(input: &str, ported: bool) -> String {
    let get = |key: &str| -> usize {
        input
            .split(' ')
            .find(|kv| kv.starts_with(key))
            .and_then(|kv| kv.split_once('='))
            .map(|(_, v)| v.parse().unwrap())
            .unwrap()
    };
    let (limit, calls) = (get("limit="), get("nodes="));
    let mut verdicts = Vec::new();
    let nodes = if ported {
        let mut credit = Credit::units(limit as u32);
        for _ in 0..calls {
            verdicts.push(credit.try_unit().is_ok());
        }
        credit.spent() as usize
    } else {
        let mut budget = ParseT::new(limit);
        for _ in 0..calls {
            verdicts.push(budget.node());
        }
        budget.nodes
    };
    format!("v={} n={nodes}", vectors::bits(&verdicts))
}

fn d20_inputs() -> Vec<String> {
    let mut inputs = vec![
        "limit=0 nodes=0".into(),
        "limit=0 nodes=1".into(),
        "limit=1 nodes=1".into(),
        "limit=1 nodes=2".into(),
        "limit=100 nodes=100".into(),
        "limit=100 nodes=101".into(),
    ];
    let mut rng = Rng::new(0xD20);
    for _ in 0..10 {
        inputs.push(format!(
            "limit={} nodes={}",
            rng.amount(150),
            rng.amount(160)
        ));
    }
    inputs
}

#[test]
fn d20_parse_nodes() {
    let inputs = d20_inputs();
    vectors::check("parse", &inputs, &|input| d20_run(input, false), &|input| {
        d20_run(input, true)
    });
    let mut rng = Rng::new(0xD120);
    let live: Vec<String> = (0..100)
        .map(|_| format!("limit={} nodes={}", rng.amount(500), rng.amount(520)))
        .collect();
    vectors::check_live("parse", &live, &|input| d20_run(input, false), &|input| {
        d20_run(input, true)
    });
}

// --- D22: ReadyBudget::exhausted ------------------------------------------------------------
/// Input: `max={} wall={} taken={} elapsed={}`.
/// Outcome: `exh={0|1}`.
fn d22_run(input: &str, ported: bool) -> String {
    let get = |key: &str| -> &str {
        input
            .split(' ')
            .find(|kv| kv.starts_with(key))
            .and_then(|kv| kv.split_once('='))
            .map(|(_, v)| v)
            .unwrap()
    };
    let max: u64 = get("max=").parse().unwrap();
    let wall: u64 = get("wall=").parse().unwrap();
    let taken: u64 = get("taken=").parse().unwrap();
    let elapsed: u64 = get("elapsed=").parse().unwrap();
    let exhausted = if ported {
        let base = std::time::Instant::now();
        let clock = vectors::SharedClock::new(base);
        let mut credit = Credit::units_on(max as u32, clock.clone())
            .with_deadline(base + std::time::Duration::from_millis(wall));
        // The site spends per quantum; `spent()` replaces `taken`.
        let taken32 = u32::try_from(taken).unwrap_or(u32::MAX);
        credit.spend_after(taken32, scopekit_credit::PostDebitSite::ReadyTick);
        clock.advance(std::time::Duration::from_millis(elapsed));
        !credit.available()
    } else {
        // `u64` to `usize` is exact on the x86-64 this crate supports.
        let budget = ReadyT {
            max_records: max as usize,
            wall_ms: wall as i64,
        };
        budget.exhausted(taken as usize, elapsed as i64)
    };
    format!("exh={}", u8::from(exhausted))
}

fn d22_inputs() -> Vec<String> {
    let mut inputs = Vec::new();
    for taken in [0, 1, 16383, 16384, 16385] {
        for elapsed in [0, 1, 49, 50, 51] {
            inputs.push(format!("max=16384 wall=50 taken={taken} elapsed={elapsed}"));
        }
    }
    inputs.push("max=16384 wall=50 taken=18446744073709551615 elapsed=0".into());
    inputs.push("max=0 wall=50 taken=0 elapsed=0".into());
    inputs.push("max=1 wall=0 taken=0 elapsed=0".into());
    inputs.push("max=1 wall=1 taken=1 elapsed=0".into());
    let mut rng = Rng::new(0xD22);
    for _ in 0..12 {
        inputs.push(format!(
            "max={} wall={} taken={} elapsed={}",
            rng.amount(20_000),
            rng.amount(100),
            rng.amount(20_100),
            rng.amount(110)
        ));
    }
    inputs
}

#[test]
fn d22_ready_tick() {
    let inputs = d22_inputs();
    vectors::check("ready", &inputs, &|input| d22_run(input, false), &|input| {
        d22_run(input, true)
    });
    let mut rng = Rng::new(0xD122);
    let live: Vec<String> = (0..200)
        .map(|_| {
            format!(
                "max={} wall={} taken={} elapsed={}",
                rng.amount(20_000),
                rng.amount(100),
                rng.amount(20_100),
                rng.amount(110)
            )
        })
        .collect();
    vectors::check_live("ready", &live, &|input| d22_run(input, false), &|input| {
        d22_run(input, true)
    });
}

// --- D29: bare-work patterns ----------------------------------------------------------------
/// Input: `ops={Rn|Qn,m|An,m;...}` (ops `;`-separated; `Rn` = reclaim n, `Qn,m` = quantum
/// of n by stride m, `An,m` = admit n under quantum m).
/// Outcome: `o={comma results}` (`Y` = yielded, else steps/min/bit).
fn d29_run(input: &str, ported: bool) -> String {
    let ops = input.strip_prefix("ops=").unwrap();
    let mut out = Vec::new();
    for op in ops.split(';') {
        let (kind, args) = op.split_at(1);
        let nums: Vec<usize> = args.split(',').map(|n| n.parse().unwrap()).collect();
        if ported {
            match kind {
                "R" => {
                    let mut credit = Credit::units(nums[0] as u32);
                    if credit.remaining() == 0 {
                        out.push("Y".to_string());
                    } else {
                        let mut steps = 0;
                        while credit.try_unit().is_ok() {
                            steps += 1;
                        }
                        out.push(steps.to_string());
                    }
                }
                "Q" => {
                    let credit = Credit::units(nums[0] as u32);
                    out.push(credit.remaining().min(nums[1] as u32).to_string());
                }
                _ => {
                    let credit = Credit::units(nums[0] as u32);
                    out.push(u8::from(credit.remaining() as usize <= nums[1]).to_string());
                }
            }
        } else {
            match kind {
                "R" => match reclaim_t(nums[0]) {
                    None => out.push("Y".to_string()),
                    Some(steps) => out.push(steps.to_string()),
                },
                "Q" => out.push(quantum_t(nums[0], nums[1]).to_string()),
                _ => out.push(u8::from(quantum_admit_t(nums[0], nums[1])).to_string()),
            }
        }
    }
    format!("o={}", out.join(","))
}

fn d29_inputs() -> Vec<String> {
    let mut inputs = vec![
        "ops=R0".into(),
        "ops=R1".into(),
        "ops=R64".into(),
        "ops=Q0,64".into(),
        "ops=Q1,64".into(),
        "ops=Q63,64".into(),
        "ops=Q64,64".into(),
        "ops=Q65,64".into(),
        "ops=Q1024,256".into(),
        "ops=A256,256".into(),
        "ops=A257,256".into(),
        "ops=A255,256".into(),
        "ops=R64;Q1024,64;A1024,256".into(),
    ];
    let mut rng = Rng::new(0xD29);
    for _ in 0..16 {
        let ops: Vec<String> = (0..1 + rng.below(5))
            .map(|_| match rng.below(3) {
                0 => format!("R{}", rng.amount(1100)),
                1 => format!(
                    "Q{},{}",
                    rng.amount(1100),
                    [16, 64, 256][rng.below(3) as usize]
                ),
                _ => format!(
                    "A{},{}",
                    rng.amount(1100),
                    [16, 256, 1024][rng.below(3) as usize]
                ),
            })
            .collect();
        inputs.push(format!("ops={}", ops.join(";")));
    }
    inputs
}

#[test]
fn d29_bare_work() {
    let inputs = d29_inputs();
    vectors::check("work", &inputs, &|input| d29_run(input, false), &|input| {
        d29_run(input, true)
    });
    let mut rng = Rng::new(0xD129);
    let live: Vec<String> = (0..200)
        .map(|_| {
            let ops: Vec<String> = (0..1 + rng.below(5))
                .map(|_| match rng.below(3) {
                    0 => format!("R{}", rng.amount(1100)),
                    1 => format!(
                        "Q{},{}",
                        rng.amount(1100),
                        [16, 64, 256][rng.below(3) as usize]
                    ),
                    _ => format!(
                        "A{},{}",
                        rng.amount(1100),
                        [16, 256, 1024][rng.below(3) as usize]
                    ),
                })
                .collect();
            format!("ops={}", ops.join(";"))
        })
        .collect();
    vectors::check_live("work", &live, &|input| d29_run(input, false), &|input| {
        d29_run(input, true)
    });
}

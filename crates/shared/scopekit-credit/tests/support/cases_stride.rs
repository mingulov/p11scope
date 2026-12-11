//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential cases D8, D9, D16, D26: stride counting.

use scopekit_credit::{Credit, STRIDE, Stride};

use super::harness::*;
use super::vectors::{self, Rng};

// --- D8: FoldStride ------------------------------------------------------------
/// Input: `ops={Bn|Un,...}` (`Bn` = spend_within n, `Un` = n unit steps
/// against a latched stop script `stop={0|1,...}`, one bit per step;
/// missing bits read `0`).
/// Outcome: `v={bits} used={} polls={stop consultations}`.
fn d8_run(input: &str, ported: bool) -> String {
    let ops = input.strip_prefix("ops=").unwrap();
    let (ops, stop) = match ops.split_once(" stop=") {
        Some((ops, stop)) => (ops, stop),
        None => (ops, ""),
    };
    let script: Vec<bool> = stop.chars().map(|c| c == '1').collect();
    let mut verdicts = Vec::new();
    let (used, polls) = if ported {
        let mut stride = Stride::new();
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
        (stride.used(), polls.get())
    } else {
        let mut stride = FoldT::new();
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
        (stride.used, polls.get())
    };
    format!("v={} used={used} polls={polls}", vectors::bits(&verdicts))
}

fn d8_inputs() -> Vec<String> {
    let mut inputs = vec![
        "ops=B0".into(),
        "ops=B1".into(),
        "ops=B1,B1".into(),
        "ops=B2,B2,B2".into(),
        "ops=U1".into(),
        "ops=U63".into(),
        "ops=U64".into(),
        "ops=U65".into(),
        "ops=U128".into(),
        "ops=U129".into(),
        "ops=U64 stop=1".into(),
        "ops=U128 stop=01".into(),
        "ops=U128 stop=10".into(),
        "ops=U192 stop=001".into(),
        "ops=B10,U70 stop=0".into(),
        "ops=U70,B100 stop=1".into(),
    ];
    let mut rng = Rng::new(0xD8);
    for _ in 0..20 {
        let mut ops: Vec<String> = Vec::new();
        let mut steps = 0u64;
        for _ in 0..1 + rng.below(5) {
            if rng.below(2) == 0 {
                ops.push(format!("B{}", rng.amount(150)));
            } else {
                let n = 1 + rng.below(140);
                steps += n;
                ops.push(format!("U{n}"));
            }
        }
        let mut script = String::new();
        for _ in 0..steps {
            script.push(if rng.below(4) == 0 { '1' } else { '0' });
        }
        inputs.push(format!("ops={} stop={script}", ops.join(",")));
    }
    inputs
}

#[test]
fn d8_fold_stride() {
    assert_eq!(STRIDE, 64, "the stride is the one 64");
    let inputs = d8_inputs();
    vectors::check("stride", &inputs, &|input| d8_run(input, false), &|input| {
        d8_run(input, true)
    });
    let mut rng = Rng::new(0xD108);
    let live: Vec<String> = (0..200)
        .map(|_| {
            let mut ops: Vec<String> = Vec::new();
            let mut steps = 0u64;
            for _ in 0..1 + rng.below(6) {
                if rng.below(2) == 0 {
                    ops.push(format!("B{}", rng.amount(300)));
                } else {
                    let n = 1 + rng.below(200);
                    steps += n;
                    ops.push(format!("U{n}"));
                }
            }
            let mut script = String::new();
            for _ in 0..steps {
                script.push(if rng.below(4) == 0 { '1' } else { '0' });
            }
            format!("ops={} stop={script}", ops.join(","))
        })
        .collect();
    vectors::check_live("stride", &live, &|input| d8_run(input, false), &|input| {
        d8_run(input, true)
    });
}

// --- D9: cert_unit ---------------------------------------------------------------
/// `cert_unit` is `FoldT::unit` with an external counter; the ported
/// side is the same `Stride::unit`. Input: `steps={n} stop={bits}`.
/// Outcome: `v={bits} used={} polls={}`.
fn d9_run(input: &str, ported: bool) -> String {
    let rest = input.strip_prefix("steps=").unwrap();
    let (steps, stop) = match rest.split_once(" stop=") {
        Some((steps, stop)) => (steps, stop),
        None => (rest, ""),
    };
    let steps: u64 = steps.parse().unwrap();
    let script: Vec<bool> = stop.chars().map(|c| c == '1').collect();
    let mut verdicts = Vec::new();
    let polls = std::cell::Cell::new(0u64);
    let used = if ported {
        let mut stride = Stride::new();
        for (at, _) in (0..steps).enumerate() {
            let bit = script.get(at).copied().unwrap_or(false);
            verdicts.push(stride.unit(&|| {
                polls.set(polls.get() + 1);
                bit
            }));
        }
        stride.used()
    } else {
        let mut units = 0u64;
        for (at, _) in (0..steps).enumerate() {
            let bit = script.get(at).copied().unwrap_or(false);
            verdicts.push(cert_unit_t(&mut units, &|| {
                polls.set(polls.get() + 1);
                bit
            }));
        }
        units
    };
    format!(
        "v={} used={used} polls={}",
        vectors::bits(&verdicts),
        polls.get()
    )
}

fn d9_inputs() -> Vec<String> {
    let mut inputs = vec![
        "steps=0".into(),
        "steps=1".into(),
        "steps=63".into(),
        "steps=64".into(),
        "steps=65".into(),
        "steps=64 stop=1".into(),
        "steps=128 stop=01".into(),
        "steps=200 stop=0000000001".into(),
    ];
    let mut rng = Rng::new(0xD9);
    for _ in 0..12 {
        let steps = rng.below(260);
        let mut script = String::new();
        for _ in 0..steps {
            script.push(if rng.below(4) == 0 { '1' } else { '0' });
        }
        inputs.push(format!("steps={steps} stop={script}"));
    }
    inputs
}

#[test]
fn d9_cert_unit() {
    let inputs = d9_inputs();
    vectors::check("cert", &inputs, &|input| d9_run(input, false), &|input| {
        d9_run(input, true)
    });
    let mut rng = Rng::new(0xD109);
    let live: Vec<String> = (0..150)
        .map(|_| {
            let steps = rng.below(400);
            let mut script = String::new();
            for _ in 0..steps {
                script.push(if rng.below(4) == 0 { '1' } else { '0' });
            }
            format!("steps={steps} stop={script}")
        })
        .collect();
    vectors::check_live("cert", &live, &|input| d9_run(input, false), &|input| {
        d9_run(input, true)
    });
}

// --- D16: find_line 64-row admit ---------------------------------------------------
/// Input: `budget={} rows={}`.
/// Outcome: `done={0|1} rows={examined} adm={admitted} left={}`.
fn d16_run(input: &str, ported: bool) -> String {
    let get = |key: &str| -> u64 {
        input
            .split(' ')
            .find(|kv| kv.starts_with(key))
            .and_then(|kv| kv.split_once('='))
            .map(|(_, v)| v.parse().unwrap())
            .unwrap()
    };
    let (budget, total) = (get("budget="), get("rows="));
    let (done, examined, admitted, left) = if ported {
        // The stop closure is `Fn`, like the in-tree one: shared state
        // crosses it through cells, as in-tree stop sources do.
        let credit = std::cell::RefCell::new(Credit::units(budget as u32));
        let admitted = std::cell::Cell::new(0u64);
        let debit = || match credit.borrow_mut().try_unit() {
            Ok(()) => {
                admitted.set(admitted.get() + 1);
                true
            }
            Err(_) => false,
        };
        let outcome = (|| {
            let mut stride = Stride::new();
            let mut examined = 0u64;
            // The open buys two units; each chunk read buys one.
            for _ in 0..2 {
                if !debit() {
                    return (false, examined);
                }
            }
            let mut rows_left = total;
            while rows_left > 0 {
                if !debit() {
                    return (false, examined);
                }
                for _ in 0..rows_left.min(FIND_CHUNK_ROWS) {
                    examined += 1;
                    rows_left -= 1;
                    if stride.unit(&|| !debit()) {
                        return (false, examined);
                    }
                }
            }
            // The final empty read: still paid, still refusable.
            (debit(), examined)
        })();
        (
            outcome.0,
            outcome.1,
            admitted.get(),
            credit.borrow().remaining() as u64,
        )
    } else {
        let mut left = budget as usize;
        let (done, examined, admitted) = rows_admit_t(&mut left, total);
        (done, examined, admitted, left as u64)
    };
    format!(
        "done={} rows={examined} adm={admitted} left={left}",
        u8::from(done)
    )
}

fn d16_inputs() -> Vec<String> {
    // Shared budget: 2 (open) + reads + row gates. A 64-row file needs
    // 2 + 1 + 1 + 1 = 5 units to complete.
    let mut inputs = vec![
        "budget=0 rows=0".into(),
        "budget=1 rows=0".into(),
        "budget=2 rows=0".into(),
        "budget=3 rows=0".into(),
        "budget=2 rows=1".into(),
        "budget=3 rows=1".into(),
        "budget=4 rows=1".into(),
        "budget=4 rows=64".into(),
        "budget=5 rows=64".into(),
        "budget=5 rows=65".into(),
        "budget=6 rows=128".into(),
        "budget=7 rows=256".into(),
        "budget=8 rows=256".into(),
        "budget=8 rows=257".into(),
        "budget=9 rows=257".into(),
        "budget=10 rows=1000".into(),
    ];
    let mut rng = Rng::new(0xD16);
    for _ in 0..16 {
        inputs.push(format!(
            "budget={} rows={}",
            rng.amount(25),
            rng.amount(700)
        ));
    }
    inputs
}

#[test]
fn d16_rows_admit() {
    let inputs = d16_inputs();
    vectors::check(
        "rows64",
        &inputs,
        &|input| d16_run(input, false),
        &|input| d16_run(input, true),
    );
    let mut rng = Rng::new(0xD116);
    let live: Vec<String> = (0..200)
        .map(|_| format!("budget={} rows={}", rng.amount(30), rng.amount(1500)))
        .collect();
    vectors::check_live("rows64", &live, &|input| d16_run(input, false), &|input| {
        d16_run(input, true)
    });
}

// --- D26: member-stop intake -------------------------------------------------------
/// Input: `pending={} d={deadline} adv={advance}` (now starts at 0).
/// Outcome: `staged={} n={samples}`.
fn d26_run(input: &str, ported: bool) -> String {
    let get = |key: &str| -> i64 {
        input
            .split(' ')
            .find(|kv| kv.starts_with(key))
            .and_then(|kv| kv.split_once('='))
            .map(|(_, v)| v.parse().unwrap())
            .unwrap()
    };
    let (pending, deadline, advance) = (get("pending="), get("d="), get("adv="));
    let (staged, samples) = if ported {
        let base = std::time::Instant::now();
        let clock = vectors::SharedClock::new(base);
        // The pass credit (units never bind here: the intake cap is
        // the take, the window is the deadline).
        let credit = Credit::units_on(10_000, clock.clone())
            .with_deadline(vectors::clock_at(base, deadline));
        let mut staged = 0;
        for _ in 0..(pending as usize).min(STRIDE as usize) {
            clock.advance(std::time::Duration::from_millis(advance as u64));
            if !credit.within_deadline() {
                break;
            }
            staged += 1;
        }
        (staged, clock.samples())
    } else {
        let mut now = 0i64;
        let mut samples = 0u64;
        let pending_usize = pending as usize;
        let mut staged = 0;
        for _ in 0..pending_usize.min(64) {
            now += advance;
            samples += 1;
            if now >= deadline {
                break;
            }
            staged += 1;
        }
        // Cross-check the shared transcription while here.
        let mut now2 = 0i64;
        let check = intake_t(pending as usize, deadline, &mut now2, advance);
        assert_eq!(check, staged);
        (staged, samples)
    };
    format!("staged={staged} n={samples}")
}

fn d26_inputs() -> Vec<String> {
    let mut inputs = vec![
        "pending=0 d=100 adv=1".into(),
        "pending=1 d=100 adv=1".into(),
        "pending=63 d=100 adv=1".into(),
        "pending=64 d=100 adv=1".into(),
        "pending=65 d=100 adv=1".into(),
        "pending=200 d=100 adv=1".into(),
        "pending=200 d=100 adv=0".into(),
        "pending=200 d=1 adv=1".into(),
        "pending=200 d=0 adv=1".into(),
        "pending=200 d=-5 adv=1".into(),
        "pending=200 d=10 adv=5".into(),
    ];
    let mut rng = Rng::new(0xD26);
    for _ in 0..12 {
        inputs.push(format!(
            "pending={} d={} adv={}",
            rng.amount(300),
            rng.below(120) as i64 - 10,
            rng.below(6)
        ));
    }
    inputs
}

#[test]
fn d26_intake() {
    let inputs = d26_inputs();
    vectors::check(
        "intake",
        &inputs,
        &|input| d26_run(input, false),
        &|input| d26_run(input, true),
    );
    let mut rng = Rng::new(0xD126);
    let live: Vec<String> = (0..150)
        .map(|_| {
            format!(
                "pending={} d={} adv={}",
                rng.amount(300),
                rng.below(120) as i64 - 10,
                rng.below(6)
            )
        })
        .collect();
    vectors::check_live("intake", &live, &|input| d26_run(input, false), &|input| {
        d26_run(input, true)
    });
}

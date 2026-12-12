//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Public-API property tests: deterministic pseudo-random vectors
//! checked against a model. Fixed seeds keep every run reproducible;
//! the crate stays dependency-free (no property-test crate exists in
//! the workspace to reuse).

use std::collections::{BTreeMap, HashMap};

use scopekit_credit::{
    Credit, Cursor, DebtSite, Metered, PostDebitSite, Step, UnpacedReason, Walk,
};

/// Fixed-seed xorshift: deterministic pseudo-random vectors.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

#[test]
fn scan_visits_exactly_the_paid_prefix() {
    // Property: over random table sizes and allowances, a scan visits
    // exactly min(size, allowance) entries, spends exactly that many
    // units, and completes iff the table fits the allowance.
    for seed in [11u64, 99991] {
        let mut rng = Rng(seed);
        for _ in 0..300 {
            let size = rng.below(151) as usize;
            let allowance = rng.below(151) as u32;
            let paid = size.min(allowance as usize);

            let table = Metered::new((0..size as u32).map(|k| (k, k)).collect::<BTreeMap<_, _>>());
            let mut credit = Credit::units(allowance);
            let mut visits = 0usize;
            let walk = table.scan(&mut credit, |_| {
                visits += 1;
                Step::Continue
            });
            assert_eq!(visits, paid, "seed {seed}: btree visits");
            assert_eq!(credit.spent(), paid as u64, "seed {seed}: btree spent");
            assert_eq!(
                walk,
                if size as u64 <= u64::from(allowance) {
                    Walk::Completed
                } else {
                    Walk::Yielded
                },
                "seed {seed}: btree outcome"
            );

            let table = Metered::new((0..size as u32).map(|k| (k, k)).collect::<HashMap<_, _>>());
            let mut credit = Credit::units(allowance);
            let mut visits = 0usize;
            let walk = table.scan(&mut credit, |_| {
                visits += 1;
                Step::Continue
            });
            assert_eq!(visits, paid, "seed {seed}: hash visits");
            assert_eq!(credit.spent(), paid as u64, "seed {seed}: hash spent");
            assert_eq!(
                walk,
                if size as u64 <= u64::from(allowance) {
                    Walk::Completed
                } else {
                    Walk::Yielded
                },
                "seed {seed}: hash outcome"
            );

            let table = Metered::new((0..size as u32).collect::<Vec<_>>());
            let mut credit = Credit::units(allowance);
            let mut visits = 0usize;
            let walk = table.scan(&mut credit, |_| {
                visits += 1;
                Step::Continue
            });
            assert_eq!(visits, paid, "seed {seed}: vec visits");
            assert_eq!(credit.spent(), paid as u64, "seed {seed}: vec spent");
            assert_eq!(
                walk,
                if size as u64 <= u64::from(allowance) {
                    Walk::Completed
                } else {
                    Walk::Yielded
                },
                "seed {seed}: vec outcome"
            );
        }
    }
}

#[test]
fn walk_finishes_exactly_once_over_random_passes() {
    // Property: over random table sizes and per-pass allowances, a
    // resumable walk visits every key exactly once and spends exactly
    // one unit per entry in total.
    for seed in [17u64, 77777] {
        let mut rng = Rng(seed);
        for _ in 0..200 {
            let size = rng.below(151) as u32;
            let allowance = (rng.below(150) + 1) as u32;
            let table = Metered::new((0..size).map(|k| (k, k)).collect::<BTreeMap<_, _>>());
            let mut from = Cursor::new();
            let mut seen = vec![false; size as usize];
            let mut total_spent = 0u64;
            let mut passes = 0u32;
            loop {
                passes += 1;
                assert!(passes < 1000, "seed {seed}: every pass makes progress");
                let mut credit = Credit::units(allowance);
                let walk = table.walk(&mut from, &mut credit, |key, _| {
                    assert!(!seen[*key as usize], "seed {seed}: key {key} visited twice");
                    seen[*key as usize] = true;
                    Step::Continue
                });
                total_spent += credit.spent();
                if walk == Walk::Completed {
                    break;
                }
                assert_eq!(walk, Walk::Yielded, "seed {seed}: only yield resumes");
            }
            assert!(seen.iter().all(|v| *v), "seed {seed}: every key visited");
            assert_eq!(
                total_spent,
                u64::from(size),
                "seed {seed}: one unit per entry"
            );
        }
    }
}

#[test]
fn unbounded_credits_never_refuse_random_spends() {
    // Property: over random spend sizes (including huge ones),
    // unbounded credits always admit and only count.
    let reasons = [
        UnpacedReason::Startup,
        UnpacedReason::Doctor,
        UnpacedReason::Inspect,
        UnpacedReason::Test,
        UnpacedReason::BudgetlessProbe,
    ];
    let debts = [
        DebtSite::EngineRetirementDefault,
        DebtSite::TakeRefreshDefault,
        DebtSite::JointMachineDefault,
        DebtSite::RetiredIdScan,
        DebtSite::MemberStopIntake,
        DebtSite::MemberStopHolds,
    ];
    let mut rng = Rng(23);
    for _ in 0..200 {
        let n = rng.next() as u32;
        let mut credit = Credit::unpaced(reasons[rng.below(5) as usize]);
        credit.spend_after(n, PostDebitSite::JointMachine);
        credit.spend_after(rng.next() as u32, PostDebitSite::ReadyTick);
        assert!(credit.available());
        assert!(credit.try_unit().is_ok());
        assert!(credit.try_units(n).is_ok());
        assert!(credit.io().is_ok());
        assert_eq!(credit.remaining(), u32::MAX);

        let mut credit = Credit::debt(debts[rng.below(6) as usize]);
        credit.spend_after(n, PostDebitSite::JointMachine);
        assert!(credit.available());
        assert!(credit.try_unit().is_ok());
        assert!(credit.try_units(u32::MAX).is_ok());
        assert_eq!(credit.remaining(), u32::MAX);
    }
}

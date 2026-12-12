//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The work credit: an allowance debited before slow work.
//!
//! The canonical order is units first, then the deadline: a spent credit
//! refuses without sampling the clock. Every in-tree gate but two reads
//! in this order (`visit`, `ScrubBudget`, the retained loop, the cadence
//! `*budget == 0 || now >= deadline`, `JointWorkBudget::available`); the
//! two exceptions (`LeaderExitReadBudget::spend` and
//! `InfoRetryBudget::poll`, time first) reach the same verdicts and
//! differ only in instrumented-clock sample counts.
//! See `CALLERS.md` for the per-site map.
//!
//! Boundedness is structural, not a large number: [`Credit::unpaced`]
//! and [`Credit::debt`] construct credits with no unit counter at all,
//! so no amount of spending can exhaust them.

use std::time::Instant;

use crate::clock::{Clock, Monotonic};
use crate::sites::{DebtSite, PostDebitSite, UnpacedReason};

/// A credit refused: no units left, or the deadline passed.
///
/// Policy layers keep their own stop reasons (`ChargeOutcome`,
/// `CgroupIncomplete`, `GraphStep`); this is only the refusal itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exhausted;

impl std::fmt::Display for Exhausted {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("work credit exhausted")
    }
}

impl std::error::Error for Exhausted {}

/// One debited unit of I/O credit. It has no public constructor and is
/// neither `Clone` nor `Copy`: each shared-crate call that reaches the
/// kernel consumes one, so I/O without a charge does not compile.
///
/// The borrow ties the permit to the credit it came from: while a permit
/// lives, the credit cannot debit anything else.
#[must_use = "a permit is spent on the I/O call it pays for"]
#[derive(Debug)]
pub struct IoPermit<'c> {
    _credit: std::marker::PhantomData<&'c ()>,
}

/// What a credit debits against: either a finite allowance or an
/// unbounded row with its provenance. There is no finite value that
/// means "infinite": the unbounded variants carry no counter, so they
/// cannot underflow, saturate, or refuse on units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    Units(u32),
    Unpaced(UnpacedReason),
    Debt(DebtSite),
}

/// One slice of bounded work: a number of units, sometimes with a
/// deadline. Not `Clone`, so an allowance cannot be duplicated by
/// accident; the one deliberate copy is [`Credit::snapshot`], which
/// exists for the confirm protocol's preview-then-replay shadow.
pub struct Credit<C: Clock = Monotonic> {
    bound: Bound,
    spent: u64,
    deadline: Option<Instant>,
    clock: C,
}

impl<C: Clock> std::fmt::Debug for Credit<C> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Credit")
            .field("bound", &self.bound)
            .field("spent", &self.spent)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl Credit<Monotonic> {
    /// An allowance of `n` units and no deadline. Each site keeps its
    /// own number; no number changes at switch-over.
    pub fn units(n: u32) -> Self {
        Self {
            bound: Bound::Units(n),
            spent: 0,
            deadline: None,
            clock: Monotonic,
        }
    }

    /// An allowance for one-shot paths carrying `reason`: it has no unit
    /// counter and no deadline, so it never refuses, however much is
    /// spent through it. Every production use is a row in the checked-in
    /// unpaced table (file, function, reason).
    pub fn unpaced(reason: UnpacedReason) -> Self {
        Self {
            bound: Bound::Unpaced(reason),
            spent: 0,
            deadline: None,
            clock: Monotonic,
        }
    }

    /// An allowance for the main-loop site `site`, which has no charge
    /// today and needs new resumable logic to get one: it has no unit
    /// counter and no deadline, so it never refuses, however much is
    /// spent through it. The site gets a row in
    /// `architecture/pacing-debt.toml` instead of a silent conversion.
    /// The table may only shrink.
    pub fn debt(site: DebtSite) -> Self {
        Self {
            bound: Bound::Debt(site),
            spent: 0,
            deadline: None,
            clock: Monotonic,
        }
    }
}

impl<C: Clock> Credit<C> {
    /// An allowance of `n` units on `clock`, for injected-clock call
    /// sites (the scrub and retry budgets, the retained loop clock, the
    /// cadence service clock).
    pub fn units_on(n: u32, clock: C) -> Self {
        Self {
            bound: Bound::Units(n),
            spent: 0,
            deadline: None,
            clock,
        }
    }

    /// Charge one unit before its work. Returns [`Exhausted`] WITHOUT
    /// charging when no units remain or the deadline passed: the caller
    /// must yield without performing the work. Unbounded credits have no
    /// units to run out of and always admit.
    #[inline]
    pub fn try_unit(&mut self) -> Result<(), Exhausted> {
        if let Bound::Units(remaining) = self.bound
            && remaining == 0
        {
            return Err(Exhausted);
        }
        if !self.within_deadline() {
            return Err(Exhausted);
        }
        self.debit(1);
        Ok(())
    }

    /// Charge `n` units at once before a bounded atomic region (a
    /// non-retiring head's walks, a commit link, a head observation).
    /// Returns [`Exhausted`] WITHOUT charging anything when fewer than
    /// `n` remain or the deadline passed: the caller must yield without
    /// starting the region (retry with a fresh credit). Overcharges when
    /// the region uses fewer than `n` (`reads <= spent` still holds).
    /// Unbounded credits always admit.
    #[inline]
    pub fn try_units(&mut self, n: u32) -> Result<(), Exhausted> {
        if let Bound::Units(remaining) = self.bound
            && n > remaining
        {
            return Err(Exhausted);
        }
        if !self.within_deadline() {
            return Err(Exhausted);
        }
        self.debit(n);
        Ok(())
    }

    /// Debit `n` units after the checks passed. Unbounded credits have no
    /// counter to move; every credit counts the debit in `spent`.
    fn debit(&mut self, n: u32) {
        if let Bound::Units(remaining) = &mut self.bound {
            *remaining -= n;
        }
        self.spent = self.spent.saturating_add(u64::from(n));
    }

    /// Pre-debit one unit for one I/O call. The returned permit pays for
    /// exactly the call it is passed to.
    #[inline]
    pub fn io(&mut self) -> Result<IoPermit<'_>, Exhausted> {
        self.try_unit()?;
        Ok(IoPermit {
            _credit: std::marker::PhantomData,
        })
    }

    /// Whether a unit of work may start: units remain (or the credit is
    /// unbounded) and the deadline (if any) has not passed. For the
    /// listed post-debit sites, which check first and spend after.
    #[inline]
    pub fn available(&self) -> bool {
        !matches!(self.bound, Bound::Units(0)) && self.within_deadline()
    }

    /// Whether the deadline (if any) has not passed, regardless of the
    /// remaining units. For pre-work checks where the allowance covers
    /// visits and the window alone gates native work.
    #[inline]
    pub fn within_deadline(&self) -> bool {
        self.deadline.is_none_or(|at| self.clock.now() < at)
    }

    /// Spend `n` units after the work at the listed post-debit `site`
    /// (the joint machine, the linked-discovery pump). Never refuses:
    /// past zero a bounded credit saturates, like the in-tree post-debit
    /// spend; an unbounded credit only counts. The site list may only
    /// shrink; moving a site to pre-debit is a behaviour-delta row, not
    /// a silent clean-up.
    ///
    /// The site names the checked-in row this spend belongs to. One
    /// budget has many spender call sites over its life, so no single
    /// row is stored; the token is enforced at the call site.
    #[inline]
    pub fn spend_after(&mut self, n: u32, site: PostDebitSite) {
        let _ = site;
        if let Bound::Units(remaining) = &mut self.bound {
            *remaining = remaining.saturating_sub(n);
        }
        self.spent = self.spent.saturating_add(u64::from(n));
    }

    /// Units debited through this credit, pre- and post-debit alike.
    /// For pre-debit-only bounded credits this is `initial - remaining`,
    /// so the in-tree `spent <= budget` bounds hold unchanged.
    #[inline]
    pub fn spent(&self) -> u64 {
        self.spent
    }

    /// Units still chargeable, or `u32::MAX` for an unbounded credit
    /// (a readout sentinel: the credit itself has no counter to exhaust).
    /// Quanta size themselves from this (`remaining().min(STRIDE)`), and
    /// pass-down callers compare it before and after to detect progress.
    #[inline]
    pub fn remaining(&self) -> u32 {
        match self.bound {
            Bound::Units(remaining) => remaining,
            Bound::Unpaced(_) | Bound::Debt(_) => u32::MAX,
        }
    }

    /// The deadline, if any, for pass-down callers that check the window
    /// themselves (the linked-discovery pump, the take-refresh sweep).
    #[inline]
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
}

impl<C: Clock> Credit<C> {
    /// Attach a deadline: no unit starts at or past `at`. The clock is
    /// read as often as the site reads it today (once per gate), no more.
    /// Only bounded credits take deadlines; an unbounded credit with a
    /// deadline could refuse, which contradicts its contract, so that
    /// combination is a programming error (caught in debug builds).
    pub fn with_deadline(mut self, at: Instant) -> Self {
        debug_assert!(
            matches!(self.bound, Bound::Units(_)),
            "deadlines on unbounded credits contradict the never-refuses contract"
        );
        self.deadline = Some(at);
        self
    }

    /// An explicit preview copy: the same bound, spent count, deadline
    /// and clock reading. This is the ONLY way to duplicate an
    /// allowance, and it exists for one protocol: the confirm path's
    /// shadow budget, which spends exactly as the real budget would and
    /// publishes nothing (the replay decides). Anything else that wants
    /// a second credit needs a fresh allowance from its own site.
    pub fn snapshot(&self) -> Self
    where
        C: Clone,
    {
        Self {
            bound: self.bound,
            spent: self.spent,
            deadline: self.deadline,
            clock: self.clock.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use std::time::Duration;

    #[test]
    fn try_unit_debits_before_the_work_and_refuses_past_zero() {
        let mut credit = Credit::units(2);
        assert_eq!(credit.remaining(), 2);
        assert_eq!(credit.spent(), 0);
        assert!(credit.available());
        assert_eq!(credit.try_unit(), Ok(()));
        assert_eq!(credit.try_unit(), Ok(()));
        assert_eq!((credit.remaining(), credit.spent()), (0, 2));
        assert!(!credit.available());
        assert_eq!(credit.try_unit(), Err(Exhausted));
        assert_eq!(
            (credit.remaining(), credit.spent()),
            (0, 2),
            "a refusal charges nothing"
        );
    }

    #[test]
    fn try_units_is_all_or_nothing() {
        let mut credit = Credit::units(3);
        assert_eq!(credit.try_units(2), Ok(()));
        assert_eq!((credit.remaining(), credit.spent()), (1, 2));
        assert_eq!(credit.try_units(2), Err(Exhausted));
        assert_eq!(
            (credit.remaining(), credit.spent()),
            (1, 2),
            "a short region charges nothing, so the retry starts whole"
        );
        assert_eq!(credit.try_units(1), Ok(()));
        assert_eq!(credit.try_units(0), Ok(()), "an empty region admits");
        assert_eq!((credit.remaining(), credit.spent()), (0, 3));
    }

    #[test]
    fn deadline_refuses_at_or_past_itself() {
        let start = Instant::now();
        let end = start + Duration::from_secs(1);
        let mut credit = Credit::units_on(4, ManualClock::new(start)).with_deadline(end);
        assert!(credit.available());
        assert!(credit.within_deadline());
        assert_eq!(credit.try_unit(), Ok(()));
        credit.clock.set(end);
        assert!(!credit.within_deadline(), "at the deadline is past it");
        assert!(!credit.available());
        assert_eq!(credit.try_unit(), Err(Exhausted));
        assert_eq!(credit.try_units(1), Err(Exhausted));
        assert_eq!(
            (credit.remaining(), credit.spent()),
            (3, 1),
            "an expired gate charges nothing"
        );
        assert_eq!(
            credit.deadline(),
            Some(end),
            "pass-down callers read the same deadline back"
        );
    }

    #[test]
    fn spent_unit_never_samples_the_clock() {
        use std::cell::Cell;
        struct Counting {
            reads: Cell<u64>,
            at: Instant,
        }
        impl Clock for Counting {
            fn now(&self) -> Instant {
                self.reads.set(self.reads.get() + 1);
                self.at
            }
        }
        let clock = Counting {
            reads: Cell::new(0),
            at: Instant::now(),
        };
        let mut credit =
            Credit::units_on(1, clock).with_deadline(Instant::now() + Duration::from_secs(60));
        assert_eq!(credit.try_unit(), Ok(()));
        assert_eq!(credit.clock.reads.get(), 1);
        assert_eq!(credit.try_unit(), Err(Exhausted));
        assert_eq!(
            credit.clock.reads.get(),
            1,
            "units first: a spent credit refuses without sampling"
        );
        assert!(!credit.available());
        assert_eq!(
            credit.clock.reads.get(),
            1,
            "available() skips the sample too once spent"
        );
    }

    #[test]
    fn io_mints_one_permit_per_unit() {
        let mut credit = Credit::units(1);
        let permit = credit.io();
        assert!(permit.is_ok(), "one unit mints one permit");
        assert_eq!((credit.remaining(), credit.spent()), (0, 1));
        assert!(credit.io().is_err(), "no unit left mints nothing");
        assert_eq!(size_of::<IoPermit<'_>>(), 0, "a permit is zero-sized (H4)");
    }

    #[test]
    fn spend_after_saturates_and_never_refuses() {
        let mut credit = Credit::units(3);
        credit.spend_after(2, PostDebitSite::JointMachine);
        assert_eq!((credit.remaining(), credit.spent()), (1, 2));
        credit.spend_after(5, PostDebitSite::JointMachine);
        assert_eq!(
            (credit.remaining(), credit.spent()),
            (0, 7),
            "past zero it saturates; spent still counts every debit"
        );
        assert!(!credit.available());
    }

    #[test]
    fn unpaced_and_debt_never_refuse_no_matter_how_much_is_spent() {
        // Unbounded credits carry no counter: spending u32::MAX units
        // (the old finite simulation's entire range) changes nothing
        // about the next debit.
        let mut free = Credit::unpaced(UnpacedReason::BudgetlessProbe);
        assert!(free.available() && free.within_deadline());
        free.spend_after(u32::MAX, PostDebitSite::JointMachine);
        assert_eq!(free.spent(), u64::from(u32::MAX));
        assert_eq!(
            free.remaining(),
            u32::MAX,
            "the readout stays at the sentinel: there is no counter"
        );
        assert!(free.available(), "still available past u32::MAX spent");
        assert_eq!(
            free.try_unit(),
            Ok(()),
            "a debit after u32::MAX spent still succeeds"
        );
        assert_eq!(
            free.try_units(u32::MAX),
            Ok(()),
            "a full-range region still admits"
        );
        assert!(
            free.io().is_ok(),
            "a permit after u32::MAX spent still mints"
        );

        let mut owed = Credit::debt(DebtSite::RetiredIdScan);
        owed.spend_after(u32::MAX, PostDebitSite::JointMachine);
        assert!(owed.available());
        assert_eq!(owed.try_unit(), Ok(()));
        assert_eq!(owed.remaining(), u32::MAX);

        // Every listed row constructs: the token names the row, and no
        // row refuses.
        for reason in [
            UnpacedReason::Startup,
            UnpacedReason::Doctor,
            UnpacedReason::Inspect,
            UnpacedReason::Test,
            UnpacedReason::BudgetlessProbe,
        ] {
            let mut credit = Credit::unpaced(reason);
            assert_eq!(credit.try_unit(), Ok(()));
        }
        for site in [
            DebtSite::EngineRetirementDefault,
            DebtSite::TakeRefreshDefault,
            DebtSite::JointMachineDefault,
            DebtSite::RetiredIdScan,
            DebtSite::MemberStopIntake,
            DebtSite::MemberStopHolds,
        ] {
            let mut credit = Credit::debt(site);
            assert_eq!(credit.try_unit(), Ok(()));
        }
        for site in [
            PostDebitSite::JointMachine,
            PostDebitSite::LinkedDiscoveryPump,
            PostDebitSite::ReadyTick,
            PostDebitSite::InfoRetryCharge,
        ] {
            let mut credit = Credit::units(1);
            credit.spend_after(1, site);
            assert_eq!(credit.remaining(), 0);
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "never-refuses contract")]
    fn deadline_on_an_unbounded_credit_panics_in_debug() {
        let _ = Credit::debt(DebtSite::RetiredIdScan).with_deadline(Instant::now());
    }

    #[test]
    fn snapshot_copies_state_and_diverges_after() {
        let at = Instant::now() + Duration::from_secs(1);
        let mut credit = Credit::units(4).with_deadline(at);
        assert_eq!(credit.try_units(1), Ok(()));
        let mut shadow = credit.snapshot();
        assert_eq!((shadow.remaining(), shadow.spent()), (3, 1));
        assert_eq!(shadow.deadline(), Some(at));
        assert_eq!(shadow.try_units(3), Ok(()));
        assert_eq!(shadow.try_unit(), Err(Exhausted));
        assert_eq!(
            (credit.remaining(), credit.spent()),
            (3, 1),
            "the shadow spends its own copy; the replay decides"
        );
        let owed = Credit::debt(DebtSite::RetiredIdScan);
        let twin = owed.snapshot();
        assert_eq!(twin.remaining(), u32::MAX);
        assert!(twin.available(), "snapshots keep unboundedness");
    }

    #[test]
    fn exhausted_reports_as_an_error() {
        let error: Box<dyn std::error::Error> = Box::new(Exhausted);
        assert_eq!(error.to_string(), "work credit exhausted");
        assert_eq!(Exhausted, Exhausted);
    }

    #[test]
    fn permit_is_consumed_by_value() {
        fn fake_io(_permit: IoPermit<'_>) -> &'static str {
            "called"
        }
        let mut credit = Credit::units(1);
        let permit = credit.io().expect("one unit mints one permit");
        assert_eq!(fake_io(permit), "called");
        assert!(credit.io().is_err(), "the unit is spent");
    }

    /// Fixed-seed xorshift: deterministic pseudo-random vectors without
    /// a new dependency (no property-test crate in the workspace).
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
    fn credit_matches_its_model_on_random_sequences() {
        // Property: every verdict, remaining count and spent count
        // equals the model's on randomized operation sequences, with
        // and without a deadline. Fixed seeds keep the vectors
        // reproducible; the scripted clock moves only when the test
        // advances it, so deadline twins never race the wall clock.
        for seed in [7u64, 12345, 0x9E3779B97F4A7C15] {
            let mut rng = Rng(seed);
            for _ in 0..500 {
                let start = Instant::now();
                let initial = rng.below(21) as u32;
                let deadline = start + Duration::from_millis(10 + rng.below(100));
                let mut credit = if rng.below(2) == 0 {
                    Credit::units_on(initial, ManualClock::new(start)).with_deadline(deadline)
                } else {
                    Credit::units_on(initial, ManualClock::new(start))
                };
                let has_deadline = credit.deadline().is_some();
                let mut remaining = initial;
                let mut spent = 0u64;
                for _ in 0..40 {
                    if has_deadline && rng.below(4) == 0 {
                        let at = credit.clock.now() + Duration::from_millis(rng.below(60));
                        credit.clock.set(at);
                    }
                    let expired = has_deadline && credit.clock.now() >= deadline;
                    assert_eq!(credit.within_deadline(), !expired);
                    assert_eq!(credit.available(), remaining > 0 && !expired);
                    match rng.below(5) {
                        0 | 2 => {
                            // try_unit and io() share the pre-debit gate.
                            let admitted = if rng.below(2) == 0 {
                                credit.try_unit().is_ok()
                            } else {
                                credit.io().is_ok()
                            };
                            if remaining > 0 && !expired {
                                assert!(admitted, "seed {seed}: paid units admit");
                                remaining -= 1;
                                spent += 1;
                            } else {
                                assert!(!admitted, "seed {seed}: spent or expired refuses");
                            }
                        }
                        1 => {
                            let n = rng.below(9) as u32;
                            let admitted = credit.try_units(n).is_ok();
                            if n <= remaining && !expired {
                                assert!(admitted, "seed {seed}: fitting regions admit");
                                remaining -= n;
                                spent += u64::from(n);
                            } else {
                                assert!(!admitted, "seed {seed}: short regions refuse whole");
                            }
                        }
                        3 => {
                            let n = rng.below(9) as u32;
                            credit.spend_after(n, PostDebitSite::JointMachine);
                            remaining = remaining.saturating_sub(n);
                            spent = spent.saturating_add(u64::from(n));
                        }
                        _ => {}
                    }
                    assert_eq!(credit.remaining(), remaining, "seed {seed}");
                    assert_eq!(credit.spent(), spent, "seed {seed}");
                }
            }
        }
    }

    #[test]
    fn debug_names_the_bound_without_a_clock_bound() {
        let text = format!("{:?}", Credit::units(7));
        assert!(text.contains("Units(7)"), "bounded: {text}");
        assert!(text.contains("spent: 0"), "spent: {text}");
        let text = format!("{:?}", Credit::debt(DebtSite::EngineRetirementDefault));
        assert!(text.contains("Debt("), "provenance shows: {text}");
        assert!(
            text.contains("EngineRetirementDefault"),
            "row shows: {text}"
        );
    }
}

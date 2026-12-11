//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The work credit: an allowance debited before slow work.
//!
//! The canonical order is units first, then the deadline: a spent credit
//! refuses without sampling the clock. Every in-tree gate but one reads
//! in this order (`visit`, `ScrubBudget`, the retained loop, the cadence
//! `*budget == 0 || now >= deadline`, `JointWorkBudget::available`); the
//! one exception (`LeaderExitReadBudget::spend`, time first) reaches the
//! same verdicts and differs only in instrumented-clock sample counts.
//! See `CALLERS.md` for the per-site map.

use std::time::Instant;

use crate::clock::{Clock, Monotonic};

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

/// One slice of bounded work: a number of units, sometimes with a
/// deadline. Not `Clone`, so an allowance cannot be duplicated by
/// accident; the one deliberate copy is [`Credit::snapshot`], which
/// exists for the confirm protocol's preview-then-replay shadow.
pub struct Credit<C: Clock = Monotonic> {
    remaining: u32,
    spent: u64,
    deadline: Option<Instant>,
    clock: C,
}

impl<C: Clock> std::fmt::Debug for Credit<C> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Credit")
            .field("remaining", &self.remaining)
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
            remaining: n,
            spent: 0,
            deadline: None,
            clock: Monotonic,
        }
    }

    /// An allowance for one-shot paths (startup, `doctor`, `inspect`,
    /// tests): it never refuses. Every production use is a row in the
    /// checked-in unpaced table (file, function, reason).
    pub fn unpaced() -> Self {
        Self::unlimited()
    }

    /// An allowance for a main-loop site that has no charge today and
    /// needs new resumable logic to get one: it never refuses, and the
    /// site gets a row in `architecture/pacing-debt.toml` instead of a
    /// silent conversion. The table may only shrink.
    pub fn debt() -> Self {
        Self::unlimited()
    }

    fn unlimited() -> Self {
        Self {
            remaining: u32::MAX,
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
            remaining: n,
            spent: 0,
            deadline: None,
            clock,
        }
    }

    /// Charge one unit before its work. Returns [`Exhausted`] WITHOUT
    /// charging when no units remain or the deadline passed: the caller
    /// must yield without performing the work.
    #[inline]
    pub fn try_unit(&mut self) -> Result<(), Exhausted> {
        if self.remaining == 0 {
            return Err(Exhausted);
        }
        if !self.within_deadline() {
            return Err(Exhausted);
        }
        self.remaining -= 1;
        self.spent = self.spent.saturating_add(1);
        Ok(())
    }

    /// Charge `n` units at once before a bounded atomic region (a
    /// non-retiring head's walks, a commit link, a head observation).
    /// Returns [`Exhausted`] WITHOUT charging anything when fewer than
    /// `n` remain or the deadline passed: the caller must yield without
    /// starting the region (retry with a fresh credit). Overcharges when
    /// the region uses fewer than `n` (`reads <= spent` still holds).
    #[inline]
    pub fn try_units(&mut self, n: u32) -> Result<(), Exhausted> {
        if n > self.remaining {
            return Err(Exhausted);
        }
        if !self.within_deadline() {
            return Err(Exhausted);
        }
        self.remaining -= n;
        self.spent = self.spent.saturating_add(u64::from(n));
        Ok(())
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

    /// Whether a unit of work may start: units remain and the deadline
    /// (if any) has not passed. For the listed post-debit sites, which
    /// check first and spend after.
    #[inline]
    pub fn available(&self) -> bool {
        self.remaining != 0 && self.within_deadline()
    }

    /// Whether the deadline (if any) has not passed, regardless of the
    /// remaining units. For pre-work checks where the allowance covers
    /// visits and the window alone gates native work.
    #[inline]
    pub fn within_deadline(&self) -> bool {
        self.deadline.is_none_or(|at| self.clock.now() < at)
    }

    /// Spend `n` units after the work, for the listed post-debit sites
    /// (the joint machine, the linked-discovery pump). Never refuses:
    /// past zero it saturates, like the in-tree post-debit spend. The
    /// site list may only shrink; moving a site to pre-debit is a
    /// behaviour-delta row, not a silent clean-up.
    #[inline]
    pub fn spend_after(&mut self, n: u32) {
        self.remaining = self.remaining.saturating_sub(n);
        self.spent = self.spent.saturating_add(u64::from(n));
    }

    /// Units debited through this credit, pre- and post-debit alike.
    /// For pre-debit-only credits this is `initial - remaining`, so the
    /// in-tree `spent <= budget` bounds hold unchanged.
    #[inline]
    pub fn spent(&self) -> u64 {
        self.spent
    }

    /// Units still chargeable. Quanta size themselves from this
    /// (`remaining.min(STRIDE)`), and pass-down callers compare it
    /// before and after to detect progress.
    #[inline]
    pub fn remaining(&self) -> u32 {
        self.remaining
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
    pub fn with_deadline(mut self, at: Instant) -> Self {
        self.deadline = Some(at);
        self
    }

    /// An explicit preview copy: the same remaining units, spent count,
    /// deadline and clock reading. This is the ONLY way to duplicate an
    /// allowance, and it exists for one protocol: the confirm path's
    /// shadow budget, which spends exactly as the real budget would and
    /// publishes nothing (the replay decides). Anything else that wants
    /// a second credit needs a fresh allowance from its own site.
    pub fn snapshot(&self) -> Self
    where
        C: Clone,
    {
        Self {
            remaining: self.remaining,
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
        credit.spend_after(2);
        assert_eq!((credit.remaining(), credit.spent()), (1, 2));
        credit.spend_after(5);
        assert_eq!(
            (credit.remaining(), credit.spent()),
            (0, 7),
            "past zero it saturates; spent still counts every debit"
        );
        assert!(!credit.available());
    }

    #[test]
    fn unpaced_and_debt_never_refuse() {
        let mut free = Credit::unpaced();
        assert!(free.available() && free.within_deadline());
        assert_eq!(free.try_units(u32::MAX - 1), Ok(()));
        assert_eq!(free.io().map(|_| ()), Ok(()));
        assert_eq!(free.remaining(), 0);
        // u32::MAX units spent: only a never-refusing credit gets here.
        assert_eq!(free.spent(), u64::from(u32::MAX));

        let mut owed = Credit::debt();
        assert!(owed.available());
        owed.spend_after(u32::MAX);
        assert_eq!(owed.remaining(), 0);
        assert_eq!(owed.spent(), u64::from(u32::MAX));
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
    }

    #[test]
    fn exhausted_reports_as_an_error() {
        let error: Box<dyn std::error::Error> = Box::new(Exhausted);
        assert_eq!(error.to_string(), "work credit exhausted");
        assert_eq!(Exhausted, Exhausted);
    }
}

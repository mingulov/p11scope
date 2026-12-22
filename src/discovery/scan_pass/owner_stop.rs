//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan_pass.rs
//!
//! Scan pass owner: deadline, work and stop reasons.

use super::*;

impl ScanPassOwner {
    pub(crate) fn set_deadline(&mut self, deadline_ns: Option<u64>) {
        #[cfg(test)]
        if deadline_ns.is_some() {
            self.last_installed_deadline = deadline_ns;
        }
        self.deadline_ns = deadline_ns;
        if matches!(self.policy, DiscoveryPolicy::DetailedLegacy)
            && deadline_ns.is_none()
            && matches!(
                self.scan_stop_reason,
                Some(SCAN_DEADLINE_REASON | SCAN_CLOCK_REASON)
            )
        {
            self.scan_stop_reason = None;
            self.scan_stop_reported = false;
        }
    }

    pub(crate) fn has_deadline(&self) -> bool {
        self.deadline_ns.is_some() || self.active_window.is_some() || self.collection_work.is_some()
    }

    /// Ends one pass (controller ruling 11:38): the Detailed work
    /// ceiling is a renewing budget, never a capture-lifetime sticky
    /// stop. When the pass tripped the work ceiling on a nonzero
    /// allowance, count the exhaustion, reset the spent units and
    /// clear the latch; the next pass retries with a fresh allowance.
    /// The Detailed I/O allowance renews silently every pass (L1-5:
    /// no capture-lifetime terminal I/O stop): bytes reset and a
    /// tripped nonzero I/O latch heals, with no interval row of its
    /// own because every I/O trip already surfaces via member rows.
    /// Returns the cleared work stop when it was never reported, so
    /// the driver files it against its own pass instead of losing
    /// it. Returns `None` for a clean pass (work spend accumulates
    /// across clean passes, so the lifetime anti-DoS bound holds
    /// until the first trip), an already reported stop, an active
    /// window (windows own their renewal), any other stop
    /// (deadlines clear at their own batch end), or a zero cap
    /// (re-trips instantly, so its stop stays put).
    pub(crate) fn end_pass(&mut self) -> Option<&'static str> {
        if self.active_window.is_some() {
            return None;
        }
        if !matches!(self.policy, DiscoveryPolicy::DetailedLegacy) {
            return None;
        }
        self.pass_io_bytes = 0;
        self.pass_start_work = self.work_units;
        if self.scan_stop_reason == Some(IO_CEILING_REASON) && self.io_allowance() > 0 {
            self.scan_stop_reason = None;
            self.scan_stop_reported = false;
        }
        if self.scan_stop_reason != Some(WORK_CEILING_REASON) {
            return None;
        }
        if self.work_ceiling == 0 {
            return None;
        }
        self.interval_exhaustions = self.interval_exhaustions.saturating_add(1);
        self.work_units = 0;
        self.pass_start_work = 0;
        let unreported = !self.scan_stop_reported;
        self.scan_stop_reason = None;
        self.scan_stop_reported = false;
        unreported.then_some(WORK_CEILING_REASON)
    }

    /// The pass allowance is used up, and the next pass gets a new one: a scan
    /// that stopped here can be run again whole.
    pub(crate) fn waits_for_next_pass(&self) -> bool {
        matches!(self.policy, DiscoveryPolicy::DetailedLegacy)
            && self.scan_stop_reason.is_some_and(|reason| {
                matches!(reason, WORK_CEILING_REASON | IO_CEILING_REASON)
                    && self.allowance_allows_progress(reason)
            })
    }

    /// Whether this pass has spent `twelfths` of what it had when it began. The
    /// phases of one tick share the allowance: when an early phase takes all
    /// of it, the later ones never run and the early one is repeated forever.
    pub(crate) fn spent_twelfths(&self, twelfths: u64) -> bool {
        let spent = |used: u64, had: u64| used.saturating_mul(12) >= had.saturating_mul(twelfths);
        matches!(self.policy, DiscoveryPolicy::DetailedLegacy)
            && (spent(
                self.work_units.saturating_sub(self.pass_start_work),
                self.work_ceiling.saturating_sub(self.pass_start_work),
            ) || spent(self.pass_io_bytes, self.io_allowance()))
    }

    /// Whether the tripped dimension could admit anything next pass.
    /// A zero allowance re-trips instantly, so its stop stays put;
    /// a tripped nonzero work allowance renews at `end_pass`.
    pub(super) fn allowance_allows_progress(&self, reason: &'static str) -> bool {
        match reason {
            WORK_CEILING_REASON => self.work_allowance() > 0,
            IO_CEILING_REASON => self.io_allowance() > 0,
            _ => true,
        }
    }

    pub(super) fn work_allowance(&self) -> u64 {
        match self.policy {
            DiscoveryPolicy::Inventory(_) => self
                .active_window
                .as_ref()
                .map_or(u64::MAX, |window| window.limits.work_units),
            DiscoveryPolicy::DetailedLegacy => self.work_ceiling,
        }
    }

    /// The pass work allowance for own-spend scheduling: a member whose
    /// own turn spent this much while tripping a budget stop is the hog
    /// that actually spent the window, not an inherited-shortage victim.
    /// No new constant: the existing per-pass bound is the threshold, so
    /// uniform members (about 1/250 of the window) never accrue on spend
    /// alone.
    pub(crate) fn work_allowance_for_scheduling(&self) -> u64 {
        self.work_allowance()
    }

    pub(super) fn io_allowance(&self) -> u64 {
        match self.policy {
            DiscoveryPolicy::Inventory(_) => self
                .active_window
                .as_ref()
                .map_or(u64::MAX, |window| window.limits.io_bytes),
            DiscoveryPolicy::DetailedLegacy => self.limits.total_bytes,
        }
    }

    pub(crate) fn set_scan_stop(&mut self, reason: &'static str) {
        if self.scan_stop_reason.is_some() {
            return;
        }
        self.scan_stop_reason = Some(reason);
        if let Some(window) = self.active_window.as_mut() {
            window.stop_reason = Some(reason);
            self.window_exhaustions = self.window_exhaustions.saturating_add(1);
        }
    }

    pub(crate) fn stopped_reason(&self) -> Option<&'static str> {
        self.scan_stop_reason
    }

    pub(crate) fn scan_stopped(&self) -> bool {
        self.scan_stop_reason.is_some()
    }

    pub(crate) fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        let reason = self.scan_stop_reason?;
        if self.scan_stop_reported {
            None
        } else {
            self.scan_stop_reported = true;
            Some(reason)
        }
    }

    pub(crate) fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str> {
        self.collection_checkpoint(0);
        if let Some(reason) = self.scan_stop_reason {
            return Some(reason);
        }
        let window_deadline = self.active_window.as_ref().map(|window| window.deadline_ns);
        let deadline = match (window_deadline, self.deadline_ns) {
            (Some(window), Some(transaction)) => window.min(transaction),
            (Some(window), None) => window,
            (None, Some(transaction)) => transaction,
            (None, None) => return None,
        };
        let reason = match now {
            Some(now) if now < deadline => return None,
            Some(_) => SCAN_DEADLINE_REASON,
            None => SCAN_CLOCK_REASON,
        };
        self.set_scan_stop(reason);
        Some(reason)
    }

    pub(crate) fn check_deadline_now(&mut self) -> Option<&'static str> {
        if self.deadline_ns.is_some()
            || self.active_window.is_some()
            || self.collection_work.is_some()
        {
            self.check_deadline(crate::attach::monotonic_ns())
        } else {
            None
        }
    }

    /// Charges work, naming a terminal stop when the allowance
    /// itself can never admit.
    pub(crate) fn charge_work(&mut self, units: u64) -> ChargeOutcome {
        if self.scan_stop_reason.is_some() {
            let reason = self.scan_stop_reason.unwrap_or(WORK_CEILING_REASON);
            return ChargeOutcome::Stopped {
                reason,
                terminal: self.latched_stop_is_terminal(reason),
            };
        }
        if !self.collection_checkpoint(units) {
            return ChargeOutcome::Stopped {
                reason: COLLECTION_STOP_REASON,
                terminal: true,
            };
        }
        if let DiscoveryPolicy::Inventory(_) = self.policy {
            if self.active_scan.is_none() {
                return ChargeOutcome::Stopped {
                    reason: WORK_CEILING_REASON,
                    terminal: false,
                };
            }
            let Some(window) = self.active_window.as_mut() else {
                return ChargeOutcome::Stopped {
                    reason: WORK_CEILING_REASON,
                    terminal: false,
                };
            };
            let Some(next) = window.work_units.checked_add(units) else {
                self.set_scan_stop(WORK_CEILING_REASON);
                return ChargeOutcome::Stopped {
                    reason: WORK_CEILING_REASON,
                    terminal: false,
                };
            };
            if next > window.limits.work_units {
                self.set_scan_stop(WORK_CEILING_REASON);
                return ChargeOutcome::Stopped {
                    reason: WORK_CEILING_REASON,
                    terminal: false,
                };
            }
            window.work_units = next;
            self.work_units = self.work_units.saturating_add(units);
            return ChargeOutcome::Admitted;
        }
        if self.work_ceiling == 0 {
            self.set_scan_stop(WORK_CEILING_REASON);
            return ChargeOutcome::Stopped {
                reason: WORK_CEILING_REASON,
                terminal: true,
            };
        }
        let Some(next) = self.work_units.checked_add(units) else {
            self.set_scan_stop(WORK_CEILING_REASON);
            return ChargeOutcome::Stopped {
                reason: WORK_CEILING_REASON,
                terminal: false,
            };
        };
        if next > self.work_ceiling {
            self.set_scan_stop(WORK_CEILING_REASON);
            return ChargeOutcome::Stopped {
                reason: WORK_CEILING_REASON,
                terminal: false,
            };
        }
        self.work_units = next;
        ChargeOutcome::Admitted
    }

    /// Whether an already-latched stop is terminal (kept at
    /// `end_pass`, never heals).
    pub(super) fn latched_stop_is_terminal(&self, reason: &'static str) -> bool {
        reason == COLLECTION_STOP_REASON || !self.allowance_allows_progress(reason)
    }

    /// Legacy boolean charge (delegated by the budget).
    pub(crate) fn charge(&mut self, units: u64) -> bool {
        matches!(self.charge_work(units), ChargeOutcome::Admitted)
    }

    /// Legacy fallible spend (delegated by the budget).
    pub(crate) fn spend(&mut self, units: u64) -> Result<(), &'static str> {
        if self.charge(units) {
            Ok(())
        } else {
            Err(self.scan_stop_reason.unwrap_or(WORK_CEILING_REASON))
        }
    }
}

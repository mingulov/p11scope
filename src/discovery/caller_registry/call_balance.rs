//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! THE balance of the calls: what was taken from the event rings against what
//! the report tells. Every way a call can get lost between the ring and its
//! row ends here, so no such way needs an account of its own.

use super::*;
use crate::events::CallsTaken;

owned_state! {
    #[derive(Default)]
    pub(crate) struct CallBalance {
        /// The calls taken from each ring of the run.
        rings: Vec<CallsTaken>,
        /// Calls without a row that a gap tells with their number.
        in_gaps: u64,
        /// Calls a known rule refuses, such as the one that asks a provider
        /// for its functions: no key operation, and nothing is missing.
        refused_by_rule: HashMap<NativeDomainId, u64>,
    }
}

impl CallerRegistry {
    /// The report answers for the calls of this ring from now on.
    pub(crate) fn count_calls_of_ring(&mut self, taken: CallsTaken) {
        let rings = &mut self.call_balance.rings;
        if !rings.iter().any(|ring| ring.same_ring(&taken)) {
            rings.push(taken);
        }
    }

    pub(crate) fn note_calls_told_in_gaps(&mut self, calls: u64) {
        let told = &mut self.call_balance.in_gaps;
        *told = told.saturating_add(calls);
    }

    pub(crate) fn note_call_refused_by_rule(&mut self, domain: NativeDomainId) {
        *self.call_balance.refused_by_rule.entry(domain).or_default() += 1;
    }

    pub(crate) fn calls_refused_by_rule(&self, domain: NativeDomainId) -> u64 {
        let refused = self.call_balance.refused_by_rule.get(&domain);
        refused.copied().unwrap_or(0)
    }

    /// Calls taken from the rings minus calls told. During the run it holds
    /// the calls that are on their way. Below zero a call is told twice,
    /// which is a fault of ours.
    pub(crate) fn calls_untold(&self) -> i128 {
        let balance = &self.call_balance;
        if balance.rings.is_empty() {
            return 0;
        }
        let taken = balance.rings.iter().map(|ring| i128::from(ring.get()));
        let refused = balance.refused_by_rule.values().copied().map(i128::from);
        taken.sum::<i128>()
            - i128::from(self.calls_counted_in_all())
            - i128::from(balance.in_gaps)
            - refused.sum::<i128>()
    }

    /// Tell the difference as one gap. Nothing is known of these calls but
    /// their number.
    pub(super) fn tell_untold_calls(&mut self) {
        let Ok(calls @ 1..) = u64::try_from(self.calls_untold()) else {
            return;
        };
        self.note_calls_told_in_gaps(calls);
        let gap = RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: CALLS_WITHOUT_ROW_SUBJECT.into(),
            reason: format!(
                "{calls} calls were read but could not be told when the recording ended"
            ),
            budget: None,
            units: None,
        };
        self.push_gap_as(gap, true, false);
    }

    /// The end of a ring was not reached, so nobody knows a number.
    pub(crate) fn note_ring_end_not_reached(&mut self) {
        self.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: CALLS_WITHOUT_ROW_SUBJECT.into(),
            reason: "more calls may be missing: the last records could not be read".into(),
            budget: None,
            units: None,
        });
    }
}

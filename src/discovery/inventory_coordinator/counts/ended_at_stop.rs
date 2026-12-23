//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whose the last calls of a process are that ended near the end of a capture.

use super::*;

/// What the kernel's records say about the last calls of an ended process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LastCalls {
    /// Nothing is waiting, or the records are not read far enough yet.
    Wait,
    /// The calls are the process's own.
    Own,
    /// They are not proven to be, for this reason.
    Withheld(DiagnosticReason),
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The rule: calls that came after the last added reading belong to the
    /// row of an ended process when the kernel's records, read past the
    /// reading that brought the calls, hold no exec of that process since the
    /// last added reading and none of them were lost.
    ///
    /// `None` when the rule does not apply: before the stop a pass records
    /// the end of a process, and a process that still runs needs no record.
    pub(super) fn last_calls(&self, key: PairKey, recovery: &PairRecovery) -> Option<LastCalls> {
        if !self.stop.is_stopped()
            || recovery.ordinary_checkpoint == 0
            || recovery.blocked
            || Self::retirement_armed(recovery)
        {
            return None;
        }
        let record = self
            .adapter
            .record(recovery.caller)
            .filter(|record| !record.retired)?;
        let source = self.adapter.source();
        let (_, pin) = self.adapter.live_pin(record.pid)?;
        if self.adapter.live_id(record.pid) != Some(recovery.caller) || source.still_the_same(pin) {
            return None;
        }
        let another_has_the_pid = record.start_time.is_some()
            && source
                .start_time(record.pid)
                .is_some_and(|start| Some(start) != record.start_time);
        if !source.gone(record.pid) && !another_has_the_pid {
            return None;
        }
        let Some(PairTarget::Bound {
            staged, staged_ns, ..
        }) = self.pairs.pair_targets.get(&key)
        else {
            return Some(LastCalls::Wait);
        };
        let Some(held) = self
            .pairs
            .pair_counts
            .get(&key)
            .filter(|held| held.count > *staged)
        else {
            return Some(LastCalls::Wait);
        };
        let domain = key.image.domain();
        Some(if self.exec_evidence_lost(domain) {
            LastCalls::Withheld(DiagnosticReason::CaptureLoss)
        } else if !self.leader_exit.clocks_comparable()
            || !self.binder.execs_covered_since(domain, *staged_ns)
        {
            LastCalls::Withheld(DiagnosticReason::BindingUnproven)
        } else {
            match self
                .programs
                .exec_between(record.pid, *staged_ns, held.last_ns)
            {
                None => LastCalls::Wait,
                Some(false) => LastCalls::Own,
                Some(true) => LastCalls::Withheld(DiagnosticReason::IdentityChanged),
            }
        })
    }

    /// Whether the last calls of an ended process wait for the kernel's
    /// records: the end of a capture reads them once more then.
    pub(crate) fn last_calls_wait(&self) -> bool {
        self.recovery.recoveries.iter().any(|(key, recovery)| {
            let staged = match self.pairs.pair_targets.get(key) {
                Some(PairTarget::Bound { staged, .. }) => *staged,
                _ => return false,
            };
            self.pairs
                .pair_counts
                .get(key)
                .is_some_and(|held| held.count > staged)
                && self.last_calls(*key, recovery) == Some(LastCalls::Wait)
        })
    }
}

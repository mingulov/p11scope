//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Session-private physical pair facts. These facts cannot spare an Engine
//! replacement without an exact request-bound preservation receipt.

use super::{ProbeSide, RegisteredLink, RetainedStaticTarget, StaticEndpoint};
use crate::discovery::identity::{PinnedObjects, RetainedInventoryTarget};
use crate::events::DiscoveryDomain;
use crate::plan::Slot;
use p11scope_ebpf_common::{
    DISCOVERY_EXEC_SAME_TASK_CANDIDATE, DISCOVERY_EXEC_TASK_REPLACED, DISCOVERY_EXEC_UNKNOWN,
    DISCOVERY_KIND_EXEC, DISCOVERY_KIND_LEADER_EXIT, DISCOVERY_KIND_LEADER_EXIT_MAPPINGS,
    DiscoveryRecord,
};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

pub(crate) use self::clocks::*;
pub(crate) use self::lifecycle::*;
pub(super) use self::pair_book::*;
pub(crate) use self::preservation::*;

mod clocks;
mod lifecycle;
mod pair_book;
mod preservation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PidContinuityRefusal {
    Domain,
    Time,
    Loss,
    Fault,
    Serial,
    Registration,
    Target,
    Terminal,
    Unavailable,
}

#[derive(Default)]
pub(super) struct OwnerHealth {
    last: Option<[u64; 4]>,
    last_loss: Option<u64>,
    terminal_poison: bool,
}
impl OwnerHealth {
    pub(super) fn terminal(&self) -> bool {
        self.terminal_poison
    }
    pub(super) fn check(
        &mut self,
        owner: Result<p11scope_ebpf_common::ThreadOwnerControl, PidContinuityRefusal>,
        loss: Result<u64, PidContinuityRefusal>,
        expected_limit: u64,
        tap: &PidLifecycleTap,
    ) -> Result<u64, PidContinuityRefusal> {
        let checked = (|| {
            if self.terminal_poison {
                return Err(PidContinuityRefusal::Terminal);
            }
            let owner = owner?;
            if owner.poison != 0 {
                self.terminal_poison = true;
                return Err(PidContinuityRefusal::Terminal);
            }
            if expected_limit == 0
                || expected_limit == u64::MAX
                || owner.limit != expected_limit
                || owner.outstanding > owner.limit
            {
                return Err(PidContinuityRefusal::Unavailable);
            }
            let counters = [
                owner.admission_failures,
                owner.reclamation_failures,
                owner.abandoned_start,
                owner.abandoned_discovery,
            ];
            if counters.contains(&u64::MAX)
                || self.last.is_some_and(|previous| {
                    counters.iter().zip(previous).any(|(now, old)| *now < old)
                })
            {
                return Err(PidContinuityRefusal::Fault);
            }
            let loss = loss?;
            if loss == u64::MAX || self.last_loss.is_some_and(|previous| loss < previous) {
                return Err(PidContinuityRefusal::Loss);
            }
            if self.last.is_some_and(|previous| previous != counters)
                || self.last_loss.is_some_and(|previous| loss > previous)
            {
                tap.observe_failure();
            }
            self.last = Some(counters);
            self.last_loss = Some(loss);
            Ok(loss)
        })();
        if checked.is_err() {
            tap.observe_failure();
        }
        checked
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RegistrationId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AttachBaseline {
    pub(super) loss: u64,
    pub(super) fault: u64,
}

#[derive(Debug, Clone)]
pub(super) struct AttachRound {
    pub(super) slots: Vec<u32>,
    pub(super) started_ns: Option<u64>,
    pub(super) last_call_ns: Option<u64>,
}

/// The timestamp comes from immediately before the real native attach call,
/// including failed wide calls that subsequently bisect into kept leaves.
pub(super) struct NativeAttempt<T, E> {
    pub(super) started_ns: Option<u64>,
    pub(super) result: Result<T, E>,
}

impl<T, E> NativeAttempt<T, E> {
    pub(super) fn run(
        clock: impl FnOnce() -> Option<u64>,
        attach: impl FnOnce() -> Result<T, E>,
    ) -> Self {
        let started_ns = clock();
        Self {
            started_ns,
            result: attach(),
        }
    }

    pub(super) fn not_attempted(error: E) -> Self {
        Self {
            started_ns: None,
            result: Err(error),
        }
    }
}

#[derive(Default)]
pub(super) struct RoundClock {
    first: Option<u64>,
    last: Option<u64>,
    invalid: bool,
}

impl RoundClock {
    pub(super) fn observe_call(&mut self, started: Option<u64>) {
        let Some(started) = started.filter(|value| *value != 0) else {
            self.invalid = true;
            return;
        };
        if self.last.is_some_and(|previous| started < previous) {
            self.invalid = true;
        }
        self.first.get_or_insert(started);
        self.last = Some(started);
    }

    pub(super) fn finish(self, slots: Vec<u32>) -> AttachRound {
        AttachRound {
            slots,
            started_ns: self.first.filter(|_| !self.invalid),
            last_call_ns: self.last.filter(|_| !self.invalid),
        }
    }
}

#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
pub(crate) mod engine_fixture;

#[cfg(test)]
mod b3_health_tests;

#[cfg(test)]
mod gap_tests {
    use super::*;
    #[test]
    fn pid_continuity_physical_gap_boundaries_are_cumulative() {
        let (_dir, pins, target) = tests::fixture();
        let retained = BTreeMap::from([(0, target)]);
        let mut book = PairBook::default();
        let sides = BTreeSet::from([(0, ProbeSide::Return), (0, ProbeSide::Entry)]);
        for (start, complete) in [(10, 30), (100, 150)] {
            book.begin_gap(&BTreeSet::from([0]), Some(start), &retained);
            assert!(
                book.gap_summary().open,
                "first necessary detach must persist before reattachment"
            );
            let links = tests::pair(&mut book);
            book.seal(
                &[AttachRound {
                    slots: vec![0],
                    started_ns: Some(start + 1),
                    last_call_ns: Some(start + 2),
                }],
                Some(AttachBaseline { loss: 0, fault: 0 }),
                Some(0),
                &links,
                &sides,
                &retained,
                || Some(complete),
            );
            assert!(
                book.stamp_for(&retained[&0].slot, &pins, &links, &sides, &retained)
                    .is_some()
            );
            assert!(!book.gap_summary().open);
        }
        assert_eq!(book.gap_summary().episodes, 2);
        assert_eq!(
            book.gap_summary().max_gap_ns,
            Some(50),
            "healthy time between separate episodes must never count as dark time"
        );
        book.begin_gap(&BTreeSet::from([0]), None, &retained);
        assert!(book.gap_summary().unknown);
    }
}

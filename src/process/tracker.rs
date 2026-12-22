//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs

use super::*;

#[cfg(test)]
pub(crate) const MAX_TRACKED: usize = 16_384;
/// Producer history bound: one registry slot per lifetime identity ticket,
/// tracking the ticket budget exactly (ADR identity-design Decision 4).
pub(crate) const PRODUCER_HISTORY_LIMIT: usize =
    p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT as usize;
#[cfg(test)]
pub(super) const RESERVED_FDS: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrackingEvidence {
    pub fallbacks: u64,
    pub failures: u64,
    pub evictions: u64,
}

// SYSPLAN residual F-44: the pid-keyed acquisition ladder (`identify` /
// `poll_exited` / `Mode` / `Record`) is legacy test support, not a
// production path — `history_tests.rs` pins that production trackers never
// touch it, and wiring production through its `Untracked` fallback would
// resurrect the F-16 fallback the revalidation retired. It is `cfg(test)`
// so the shipped binary contains none of it; the `retire` dead end (zero
// callers anywhere) is deleted outright. Live pidfd use survives intact in
// `PidPin`, the production pin path below.
#[cfg(test)]
pub struct Identified {
    pub key: ProcessKey,
    pub retired: Option<ProcessKey>,
}

#[cfg(test)]
pub(super) enum Mode {
    PidFd(OwnedFd),
    ProcStat,
    Untracked,
}

#[cfg(test)]
pub(super) struct Record {
    pub(super) key: ProcessKey,
    pub(super) start_time: Option<u64>,
    pub(super) last_seen: u64,
    pub(super) mode: Mode,
}

pub struct Tracker {
    pub(super) history: crate::history::Registry,
    // Optional control provenance; producer event admission never calls it.
    #[cfg(test)]
    pub(super) _control_adapter: Option<Box<dyn crate::history::TaskMembership>>,
    #[cfg(test)]
    pub(super) records: BTreeMap<u32, Record>,
    #[cfg(test)]
    pub(super) pidfd_limit: usize,
    #[cfg(test)]
    pub(super) process_limit: usize,
    #[cfg(test)]
    pub(super) sequence: u64,
    pub(super) evidence: TrackingEvidence,
}

impl Tracker {
    #[cfg(test)]
    pub fn new() -> Self {
        let limit = raise_nofile().unwrap_or(RESERVED_FDS);
        Self::with_limits(
            limit.saturating_sub(RESERVED_FDS).min(MAX_TRACKED),
            MAX_TRACKED,
        )
    }

    #[cfg(test)]
    pub fn with_limits(pidfd_limit: usize, process_limit: usize) -> Self {
        Self {
            history: crate::history::Registry::disabled(),
            _control_adapter: None,
            records: BTreeMap::new(),
            pidfd_limit: pidfd_limit.min(process_limit),
            process_limit,
            sequence: 0,
            evidence: TrackingEvidence::default(),
        }
    }

    /// One private consumer context owns one retained EVENTS map. Its domain
    /// is supplied by that context; it grants historical semantics only.
    pub(crate) fn for_producer(domain: crate::events::EventsDomain, limit: usize) -> Self {
        // Every return/entry link pair burns fds against RLIMIT_NOFILE, and
        // the capture path never ran through Tracker::new, so raise here:
        // a 1024 soft limit dies near slot 256 otherwise.
        let _ = raise_nofile();
        Self {
            history: crate::history::Registry::new(domain, limit),
            #[cfg(test)]
            _control_adapter: None,
            #[cfg(test)]
            records: BTreeMap::new(),
            #[cfg(test)]
            pidfd_limit: 0,
            #[cfg(test)]
            process_limit: 0,
            #[cfg(test)]
            sequence: 0,
            evidence: TrackingEvidence::default(),
        }
    }
    /// Existing proof harness constructor: optional control adapter is retained
    /// separately, with no event-driven candidate lookup or liveness sampling.
    #[cfg(test)]
    pub(crate) fn with_membership(
        domain: u64,
        limit: usize,
        _fd_limit: usize,
        adapter: Box<dyn crate::history::TaskMembership>,
    ) -> Self {
        let mut tracker =
            Self::for_producer(crate::events::EventsDomain::test_standin(domain), limit);
        tracker._control_adapter = Some(adapter);
        tracker
    }
    #[cfg(test)]
    pub(crate) fn producer_domain(&self) -> u64 {
        self.history.domain()
    }
    pub(crate) fn admit_history(
        &mut self,
        domain: u64,
        pid: u32,
        image: p11scope_ebpf_common::ImageIdentity,
        event_ts_ns: u64,
    ) -> (Option<ProcessKey>, Vec<ProcessKey>, bool) {
        self.history.admit(domain, pid, image, event_ts_ns)
    }
    /// Stashes the live session-pseudonym counter on the task, which is
    /// never freed (see [`crate::history::Registry::save_pseudonym_counter`]).
    pub(crate) fn save_pseudonym_counter(&mut self, key: ProcessKey, counter: u64) {
        self.history.save_pseudonym_counter(key, counter);
    }
    /// The stashed counter for `key`'s task, if any was ever stashed.
    pub(crate) fn sticky_pseudonym_counter(&self, key: ProcessKey) -> Option<u64> {
        self.history.sticky_pseudonym_counter(key)
    }
    /// Free slots in the tracker's pending-exit queue (transfer cap).
    pub(crate) fn exit_tap_space(&self) -> usize {
        self.history.exit_tap_space()
    }
    /// Queues engine-tapped exits stamped with the EVENTS producer
    /// position read at transfer time.
    pub(crate) fn note_exit_taps(
        &mut self,
        taps: impl IntoIterator<Item = crate::history::ExitTap>,
        tap_producer: usize,
    ) {
        self.history.note_exit_taps(taps, tap_producer);
    }
    /// Process keys whose exits are due at these EVENTS ring
    /// positions; at most `budget` exits examined, the rest carried.
    /// `final_drain` drops unmatched exits counted on first look (end
    /// of run: no later record can admit a match); otherwise they retry.
    pub(crate) fn retire_exits_due(
        &mut self,
        consumer_now: usize,
        producer_now: usize,
        budget: usize,
        final_drain: bool,
    ) -> std::collections::BTreeSet<ProcessKey> {
        self.history
            .retire_exits_due(consumer_now, producer_now, budget, final_drain)
    }
    /// `(tie_skipped, unmatched, reopened, late)` exit gap counters,
    /// for the A0 sampler.
    pub(crate) fn exit_gap_counts(&self) -> (u64, u64, u64, u64) {
        self.history.exit_gap_counts()
    }
    /// `(tie_skipped, unmatched, reopened, late)` exit gap counters.
    #[cfg(test)]
    pub(crate) fn exit_counters_for_test(&self) -> (u64, u64, u64, u64) {
        self.exit_gap_counts()
    }
    /// Pending (transferred, not yet retired) exit taps, for the A0 sampler.
    pub(crate) fn pending_exit_taps(&self) -> usize {
        self.history.pending_exit_taps()
    }
    /// Late-event re-arms not yet converted to synthetic exits.
    pub(crate) fn pending_exit_marks(&self) -> usize {
        self.history.pending_exit_marks()
    }
    /// Pending (transferred, not yet retired) exit taps.
    #[cfg(test)]
    pub(crate) fn pending_exit_taps_for_test(&self) -> usize {
        self.pending_exit_taps()
    }
    pub(crate) fn history_call(&mut self, key: ProcessKey) {
        self.history.mark_call(key);
    }
    /// A CALL of `pid` the history registry refused: that pid's exit
    /// call tally reads unknown.
    pub(crate) fn note_unadmitted_call(&mut self, pid: u32) {
        self.history.note_unadmitted_call(pid);
    }
    /// Exit call tallies emitted since the last take (see
    /// [`crate::history::ExitCallTally`]).
    pub(crate) fn take_exit_call_tallies(&mut self) -> Vec<crate::history::ExitCallTally> {
        self.history.take_exit_call_tallies()
    }
    pub(crate) fn history_root(&mut self, key: ProcessKey, affiliation: u64) {
        self.history.mark_root(key, affiliation);
    }
    pub(crate) fn check_root_event(&self, domain: u64, affiliation: u64) -> anyhow::Result<()> {
        self.history.check_root(domain, affiliation)
    }
    pub(crate) fn complete_root(
        &mut self,
        tail: &crate::events::ConsumedOriginalRootTail,
    ) -> anyhow::Result<Vec<ProcessKey>> {
        self.history.complete_root(tail)
    }
    pub(crate) fn history_birth(&mut self, parent: ProcessKey, child: ProcessKey) -> bool {
        self.history.birth(parent, child)
    }
    #[cfg(test)]
    pub(crate) fn confirm_history_retirement(&mut self, key: ProcessKey) -> Option<ProcessKey> {
        self.history.confirm_retirement(key)
    }

    #[cfg(test)]
    pub fn identify(&mut self, pid: u32) -> Identified {
        self.sequence = self.sequence.wrapping_add(1);
        if let Some(record) = self.records.get_mut(&pid) {
            let alive = match &record.mode {
                Mode::PidFd(fd) => !pidfd_ready(fd).unwrap_or(false),
                Mode::ProcStat => process_start_time(pid).ok() == record.start_time,
                Mode::Untracked => true,
            };
            if alive {
                record.last_seen = self.sequence;
                return Identified {
                    key: record.key,
                    retired: None,
                };
            }
        }

        let mut retired = self.records.remove(&pid).map(|record| record.key);
        if self.records.len() >= self.process_limit
            && let Some(evicted) = self.least_recent_pid()
        {
            let key = self.records.remove(&evicted).unwrap().key;
            retired = retired.or(Some(key));
            self.evidence.evictions = self.evidence.evictions.saturating_add(1);
        }

        self.make_pidfd_room();
        let start_time = process_start_time(pid).ok();
        let mode = if self.pidfd_count() < self.pidfd_limit {
            match pidfd_open(pid) {
                Ok(fd) => Mode::PidFd(fd),
                Err(_) if start_time.is_some() => {
                    self.evidence.fallbacks = self.evidence.fallbacks.saturating_add(1);
                    Mode::ProcStat
                }
                Err(_) => {
                    self.evidence.failures = self.evidence.failures.saturating_add(1);
                    Mode::Untracked
                }
            }
        } else if start_time.is_some() {
            self.evidence.fallbacks = self.evidence.fallbacks.saturating_add(1);
            Mode::ProcStat
        } else {
            self.evidence.failures = self.evidence.failures.saturating_add(1);
            Mode::Untracked
        };
        let generation = start_time.unwrap_or((1u64 << 63) | self.sequence);
        let key = ProcessKey {
            pid,
            generation,
            domain: 0,
            exec_id: 0,
        };
        self.records.insert(
            pid,
            Record {
                key,
                start_time,
                last_seen: self.sequence,
                mode,
            },
        );
        Identified { key, retired }
    }

    #[cfg(test)]
    pub fn poll_exited(&mut self) -> Vec<ProcessKey> {
        let dead: Vec<u32> = self
            .records
            .iter()
            .filter_map(|(pid, record)| {
                let dead = match &record.mode {
                    Mode::PidFd(fd) => pidfd_ready(fd).unwrap_or(false),
                    Mode::ProcStat => process_start_time(*pid).ok() != record.start_time,
                    Mode::Untracked => false,
                };
                dead.then_some(*pid)
            })
            .collect();
        dead.into_iter()
            .filter_map(|pid| self.records.remove(&pid).map(|r| r.key))
            .collect()
    }

    pub fn evidence(&self) -> TrackingEvidence {
        self.evidence
    }

    /// A0 lens (R9): admitted task cookies ever, via the registry.
    pub(crate) fn memory_tasks_row(&self) -> crate::memory_counters::CounterRow {
        self.history.memory_tasks_row()
    }

    #[cfg(test)]
    pub(super) fn make_pidfd_room(&mut self) {
        if self.pidfd_count() < self.pidfd_limit || self.pidfd_limit == 0 {
            return;
        }
        let candidate = self
            .records
            .iter()
            .filter(|(_, record)| matches!(record.mode, Mode::PidFd(_)))
            .min_by_key(|(_, record)| record.last_seen)
            .map(|(pid, _)| *pid);
        if let Some(pid) = candidate {
            let record = self.records.get_mut(&pid).unwrap();
            if record.start_time.is_some() {
                record.mode = Mode::ProcStat;
                self.evidence.fallbacks = self.evidence.fallbacks.saturating_add(1);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn pidfd_count(&self) -> usize {
        self.records
            .values()
            .filter(|record| matches!(record.mode, Mode::PidFd(_)))
            .count()
    }

    #[cfg(test)]
    pub(super) fn least_recent_pid(&self) -> Option<u32> {
        self.records
            .iter()
            .min_by_key(|(_, record)| record.last_seen)
            .map(|(pid, _)| *pid)
    }
}

#[cfg(test)]
impl Default for Tracker {
    fn default() -> Self {
        Self::new()
    }
}

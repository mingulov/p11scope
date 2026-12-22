//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/coverage.rs

use super::*;

/// (pid, module) pairs the stash holds before it overflows.
pub(super) const PREADMISSION_STASH_LIMIT: usize = 4096;

/// The (pid, module) pairs of every unbound CALLER_USE row, bounded. A
/// `None` module is a row whose endpoint resolved to no module: every
/// module of that pid. Past the bound the whole scope reads
/// `use_before_admission` (sticky).
#[derive(Debug)]
pub(in crate::discovery::engine::inventory_coordinator) struct PreadmissionStash {
    pub(in crate::discovery::engine::inventory_coordinator) entries:
        BTreeMap<u32, PreadmissionEntry>,
    pub(in crate::discovery::engine::inventory_coordinator) len: usize,
    pub(in crate::discovery::engine::inventory_coordinator) limit: usize,
    overflowed: bool,
    /// (pid, module) pairs dropped because their process exited or the
    /// pid now names another process (R-C51-5).
    pub(in crate::discovery::engine::inventory_coordinator) pruned: u64,
    /// (pid, module) notes refused once the stash overflowed.
    pub(in crate::discovery::engine::inventory_coordinator) refused: u64,
}

/// The unbound rows of one pid: the process's start time when the first
/// row was stashed (`None`: unreadable then — kept until the pid is gone,
/// failing safe), and module -> whether lifecycle loss left the row
/// unbound.
#[derive(Debug, Default)]
pub(in crate::discovery::engine::inventory_coordinator) struct PreadmissionEntry {
    pub(in crate::discovery::engine::inventory_coordinator) start_time: Option<u64>,
    pub(in crate::discovery::engine::inventory_coordinator) modules:
        BTreeMap<Option<ModuleKey>, bool>,
}

/// The stash's counters (R-C51-5), published under
/// `observation.native_witnesses.preadmission`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PreadmissionCounters {
    pub held: usize,
    pub limit: usize,
    pub pruned: u64,
    pub refused: u64,
}

impl PreadmissionStash {
    pub(in crate::discovery::engine::inventory_coordinator) fn new(limit: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            len: 0,
            limit,
            overflowed: false,
            pruned: 0,
            refused: 0,
        }
    }

    /// The entry can no longer matter (R-C51-5): its process is gone (a
    /// dead pid is never admitted again), or the pid now names a process
    /// with another start time. Each fork or exec writes rows under its
    /// own image key, so a later holder's use leaves rows of its own.
    pub(in crate::discovery::engine::inventory_coordinator) fn stale<S: ProcessSource>(
        entry: &PreadmissionEntry,
        pid: u32,
        source: &S,
    ) -> bool {
        source.gone(pid)
            || matches!(
                (entry.start_time, source.start_time(pid)),
                (Some(stashed), Some(now)) if stashed != now
            )
    }

    fn prune_pid<S: ProcessSource>(&mut self, pid: u32, source: &S) {
        if self
            .entries
            .get(&pid)
            .is_some_and(|entry| Self::stale(entry, pid, source))
        {
            let entry = self.entries.remove(&pid).expect("checked above");
            self.len -= entry.modules.len();
            self.pruned += entry.modules.len() as u64;
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn prune<S: ProcessSource>(
        &mut self,
        source: &S,
    ) {
        let pids: Vec<u32> = self.entries.keys().copied().collect();
        for pid in pids {
            self.prune_pid(pid, source);
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn counters(
        &self,
    ) -> PreadmissionCounters {
        PreadmissionCounters {
            held: self.len,
            limit: self.limit,
            pruned: self.pruned,
            refused: self.refused,
        }
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The pre-admission stash's counters (R-C51-5), `None` without a
    /// native capture.
    pub(crate) fn preadmission_counters(&self) -> Option<PreadmissionCounters> {
        self.coverage
            .capture
            .as_ref()
            .map(|capture| capture.preadmission.counters())
    }

    /// Whether R-C51-1 downgrades `caller`'s edge on `key`: `Some(loss)`.
    /// An entry stashed under another process's start time does not apply
    /// (R-C51-5); liveness is not consulted here — a caller that exits
    /// right after its maps were read still owes its downgrade.
    pub(super) fn preadmission_holds(
        &self,
        caller: CallerId,
        pid: u32,
        key: &ModuleKey,
    ) -> Option<bool> {
        let stash = &self.coverage.capture.as_ref()?.preadmission;
        if stash.overflowed {
            return Some(false);
        }
        let entry = stash.entries.get(&pid)?;
        let caller_start = self
            .adapter
            .record(caller)
            .and_then(|record| record.start_time);
        if matches!(
            (entry.start_time, caller_start),
            (Some(stashed), Some(own)) if stashed != own
        ) {
            return None;
        }
        entry
            .modules
            .get(&None)
            .or_else(|| entry.modules.get(&Some(key.clone())))
            .copied()
    }

    /// R-C51-1 (fail-safe): an unbound CALLER_USE row of `pid` — refused
    /// as `before_admission` or unmatched for any other reason — is the
    /// pair's only row ever (BPF inserts it `NOEXIST` and never deletes
    /// it), so a later use of that module by `pid` leaves no row and no
    /// watch of it can be a fact. Every caller record of `pid` (live or
    /// retired: a reused pid also downgrades, failing safe) reads
    /// `use_before_admission` on those modules, and so does any caller
    /// admitted with `pid` later (`stage_capture_coverage`) unless both
    /// start times are known and differ. Entries of exited or reused pids
    /// are pruned (R-C51-5) before the stash may overflow. Past the
    /// stash bound every caller of the scope reads it, with a gap. A row
    /// left unbound by lifecycle loss downgrades the same way but reads
    /// `loss` (R-C51-3): the loss, not an early use, is what it shows.
    /// A `NoLiveCaller`/`CallerExited` row provably inside a holder's
    /// lifetime (its `first_seen_ns` is at or before `row_ns`, and a
    /// retired holder's `last_seen_ns` is strictly after it) reads
    /// `caller_exited_before_match`: the caller exited before the row
    /// could be matched, not before admission. A retained row that an
    /// exec record voids still reads `use_before_admission` even when
    /// its admission provably predates the row: only exit-miss rows get
    /// the post-admission wording, and `use_before_admission` is the
    /// general fail-safe label for every other unbound row (exec-voids
    /// are never relabeled as exits).
    pub(in crate::discovery::engine::inventory_coordinator) fn note_preadmission(
        &mut self,
        pid: u32,
        modules: &[Option<ModuleKey>],
        unbound: UnboundReason,
        row_ns: u64,
    ) {
        let loss = unbound == UnboundReason::LifecycleLoss;
        let Some(capture) = self.coverage.capture.as_mut() else {
            return;
        };
        let stash = &mut capture.preadmission;
        if stash.overflowed {
            stash.refused += modules.len() as u64;
            return;
        }
        let source = self.adapter.source();
        // An entry of an earlier holder of this pid no longer applies.
        stash.prune_pid(pid, source);
        let mut fresh: Vec<Option<ModuleKey>> = Vec::new();
        for module in modules {
            let held = stash.entries.get(&pid).is_some_and(|entry| {
                entry.modules.contains_key(module) || entry.modules.contains_key(&None)
            });
            if held {
                continue;
            }
            if stash.len >= stash.limit {
                stash.prune(source);
            }
            if stash.len >= stash.limit {
                stash.overflowed = true;
                stash.refused += 1;
                self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: "native pre-admission rows past their bound".into(),
                    reason: format!(
                        "more than {} (pid, module) pairs of unbound CALLER_USE rows: a caller's \
                         use before its admission can no longer be told apart, so every watch \
                         of this capture reads unknown use_before_admission",
                        stash.limit
                    ),
                    budget: None,
                    units: None,
                });
                let callers: Vec<CallerId> =
                    self.adapter.records().map(|record| record.id).collect();
                for caller in callers {
                    self.registry.note_use_before_admission(caller, None);
                }
                return;
            }
            let entry = stash
                .entries
                .entry(pid)
                .or_insert_with(|| PreadmissionEntry {
                    start_time: source.start_time(pid),
                    modules: BTreeMap::new(),
                });
            entry.modules.insert(module.clone(), loss);
            stash.len += 1;
            fresh.push(module.clone());
        }
        if fresh.is_empty() {
            return;
        }
        let callers: Vec<CallerId> = self
            .adapter
            .records()
            .filter(|record| record.pid == pid)
            .map(|record| record.id)
            .collect();
        let exit_unbound = matches!(
            unbound,
            UnboundReason::NoLiveCaller | UnboundReason::CallerExited
        );
        for caller in callers {
            // A live-miss row inside this holder's lifetime is a
            // post-admission exit, never a use before admission: the
            // admission is at or before the row, and a retired holder's
            // observed exit is strictly after it.
            let post_admission_exit = exit_unbound
                && self.adapter.record(caller).is_some_and(|record| {
                    record.first_seen_ns <= row_ns
                        && (!record.retired || row_ns < record.last_seen_ns)
                });
            for module in &fresh {
                if post_admission_exit {
                    self.registry
                        .note_caller_exited_before_match(caller, module.clone());
                } else {
                    self.downgrade(caller, module.clone(), loss);
                }
            }
        }
    }
}

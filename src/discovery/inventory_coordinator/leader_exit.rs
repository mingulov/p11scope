//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pending leader exits are uncertainty, never an inferred live worker.

use super::*;
use crate::discovery::caller_registry::SharedCallerPin;
use crate::process::leader_exit::{LeaderExitObservation, LeaderExitReadBudget};
use crate::semantics_edge::resources::{OWNED_ALLOCATION_PADDING, ResourceLease};

#[path = "leader_exit/holder_scan.rs"]
mod holder_scan;

pub(in crate::discovery::engine::inventory_coordinator) use self::holder_scan::*;

/// Whether BPF `hook_ts_ns` (kernel ktime, never time-namespace
/// offset) and the observer's admission stamps (`CLOCK_MONOTONIC`,
/// offset under a time namespace) share a clock (F7). The observer
/// can run under a time namespace in practice: the privileged
/// operator can launch it via `unshare --time`, and a container can
/// opt into one — in both cases a nonzero offset breaks direct
/// comparison, and a positive offset would suppress genuine exits.
/// The exact condition is a zero monotonic offset in this process's
/// ACTIVE time namespace, whatever namespace that is (comparing
/// against PID 1 would miss a container-wide offset and fails under
/// restricted `/proc` views). `/proc/self/timens_offsets` exposes
/// `time_ns_for_children` (see `proc_timens_show_offsets` in
/// kernel/time/namespace.c), while the observer's clock uses its
/// active namespace; when `/proc/self/ns/time` and
/// `/proc/self/ns/time_for_children` differ, the offsets do not
/// describe the active namespace and the clocks are incomparable
/// (man time_namespaces). Anything unreadable or unparseable is an
/// unknown offset, never comparable: the stale-exit guard then stays
/// off and exits record unfiltered, so genuine exits are never
/// silently suppressed. Fully absent files are the exception: a kernel
/// without time namespaces (`CONFIG_TIME_NS=n`) exposes none of them,
/// so every clock shares the init origin and compares.
pub(super) fn exit_clocks_comparable() -> bool {
    crate::attach::clock_origins_comparable()
}

#[cfg(test)]
pub(super) fn exit_clocks_comparable_with(
    active: crate::attach::TimeNsRead<&std::path::PathBuf>,
    children: crate::attach::TimeNsRead<&std::path::PathBuf>,
    offsets: crate::attach::TimeNsRead<&str>,
) -> bool {
    crate::attach::clock_origins_comparable_with(active, children, offsets)
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Files the named exhaustion aggregate when this staging spent
    /// past the holder-scan pool: the owed rows, held decisions and
    /// unstamped exits retry on a later batch. Per-staging attempted
    /// totals vary, so the filing aggregates lane-wide (one row with
    /// the deferred-scan count and the largest attempted total)
    /// instead of one gap row per total. Rows held only by their
    /// pid's queued hooks file the separate unbudgeted waiting gap
    /// instead: a queue-only hold is waiting evidence, never a failed
    /// charge.
    pub(super) fn record_holder_pool_exhaustion(&mut self) {
        if self.holder_pool.deferrals() > 0 {
            self.registry.record_aggregated_exhaustion(
                self.holder_pool.deferrals(),
                self.holder_pool.over_limit_attempted(),
                HolderScanBudget::limit(),
            );
        }
        if self.holder_pool.reserved_holds() > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "holder scans held for the front's reservation".into(),
                reason: "a per-PID holder scan waited on capacity reserved for the held \
                     front's decide-time revalidation; the owed rows and held decisions \
                     retry on a later batch"
                    .into(),
                budget: None,
                units: None,
            });
        }
        if self.holder_pool.queued_holds() > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "exit resolution waiting on queued hooks".into(),
                reason: "a per-PID holder scan held for its pid's queued leader-exit hooks; \
                     the owed rows and held decisions retry after the queued hooks drain"
                    .into(),
                budget: None,
                units: None,
            });
        }
    }

    pub(super) fn defer_leader_exit(
        &mut self,
        caller: CallerId,
        pid: u32,
        hook_ns: u64,
        domain: NativeDomainId,
    ) {
        if self.leader_link_loss_noted.contains(&caller) || self.adapter.leader_exit_pending(caller)
        {
            return;
        }
        // This bit lives in the already charged caller. Failed row storage
        // cannot accidentally restore semantic authority.
        self.adapter.mark_leader_exit_pending(caller, true);
        let Some(pin) = self.adapter.share_caller_pin(caller) else {
            return;
        };
        let bytes = std::mem::size_of::<PendingLeaderExit<Source::Pin>>()
            + std::mem::size_of::<CallerId>()
            + 2 * OWNED_ALLOCATION_PADDING;
        let Ok(storage) = self.registry.reserve_semantic_storage(bytes) else {
            self.registry.record_gap(RegistryGap {
                caller: Some(caller), module: None, pid: Some(pid),
                subject: "leader exit adjudication refused".into(),
                reason: "pending-exit storage unavailable; original caller custody stays unresolved and semantic inputs refuse".into(),
                budget: None,
                units: None,
            });
            return;
        };
        self.pending_leader_exits.insert(
            caller,
            PendingLeaderExit {
                pid,
                hook_ns,
                domain,
                pin,
                _storage: storage,
            },
        );
    }

    pub(super) fn retry_pending_leader_exits(&mut self) {
        self.retry_pending_leader_exits_with(&mut LeaderExitReadBudget::for_commit());
    }

    fn retry_pending_leader_exits_with(&mut self, work: &mut LeaderExitReadBudget) {
        if self.stopped || self.pending_leader_exits.is_empty() {
            return;
        }
        // Fair bounded scheduling, without collecting the caller population
        // or walking the whole task set. One caller is tried once per commit.
        const CALLERS: usize = 8;
        let mut selected = [None; CALLERS];
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let start = self.leader_exit_cursor.map_or(Unbounded, Excluded);
        let end = self.leader_exit_cursor.map_or(Unbounded, Included);
        let keys = self.pending_leader_exits.range((start, Unbounded)).chain(
            self.pending_leader_exits
                .range((Unbounded, end))
                .filter(|_| self.leader_exit_cursor.is_some()),
        );
        for (slot, (caller, _)) in selected.iter_mut().zip(keys) {
            *slot = Some(*caller);
        }
        for caller in selected.into_iter().flatten() {
            if !work.spend(1) {
                break;
            }
            self.leader_exit_cursor = Some(caller);
            let Some(pending) = self.pending_leader_exits.remove(&caller) else {
                continue;
            };
            if self.adapter.live_id(pending.pid) != Some(caller)
                || self.adapter.record(caller).is_none_or(|record| {
                    record.retired
                        || (self.exit_clocks_comparable && pending.hook_ns < record.admitted_ns)
                })
            {
                self.adapter.mark_leader_exit_pending(caller, false);
                continue;
            }
            match self
                .adapter
                .source()
                .leader_exit_observation(&pending.pin, work)
            {
                LeaderExitObservation::GroupExited => {
                    // The ordinary adapter retirement remains authoritative;
                    // no inferred survivor gap or tombstone is manufactured.
                    self.adapter.mark_leader_exit_pending(caller, false);
                }
                LeaderExitObservation::LiveNonleader => {
                    self.record_live_nonleader_loss(caller, pending.pid);
                }
                LeaderExitObservation::Unresolved => {
                    self.pending_leader_exits.insert(caller, pending);
                }
            }
        }
    }

    fn record_live_nonleader_loss(&mut self, caller: CallerId, pid: u32) {
        self.adapter.mark_leader_exit_pending(caller, false);
        if self.leader_link_loss_noted.insert(caller) {
            self.registry.record_gap(RegistryGap {
                caller: Some(caller), module: None, pid: Some(pid),
                subject: "leader task link loss".into(),
                reason: "the leader task exited while a same-generation nonleader was proven live and not exiting; original custody is retained with no tombstone, and a later EXEC may renew recovery".into(),
                budget: None,
                units: None,
            });
            if self.semantic_bindings.get(caller).is_some() {
                self.tail_uncertain.insert(caller);
            }
        }
    }

    pub(super) fn adjudicate_stopped_leader_exit(
        &mut self,
        caller: CallerId,
        pid: u32,
        hook_ns: u64,
        domain: NativeDomainId,
        work: &mut LeaderExitReadBudget,
    ) {
        if self.leader_link_loss_noted.contains(&caller) || self.adapter.leader_exit_pending(caller)
        {
            return;
        }
        self.adapter.mark_leader_exit_pending(caller, true);
        let observation = if work.spend(1) {
            self.adapter
                .share_caller_pin(caller)
                .map_or(LeaderExitObservation::Unresolved, |pin| {
                    self.adapter.source().leader_exit_observation(&pin, work)
                })
        } else {
            LeaderExitObservation::Unresolved
        };
        match observation {
            LeaderExitObservation::GroupExited => self.adapter.mark_leader_exit_pending(caller, false),
            LeaderExitObservation::LiveNonleader => self.record_live_nonleader_loss(caller, pid),
            LeaderExitObservation::Unresolved => self.registry.record_gap(RegistryGap {
                caller: Some(caller), module: None, pid: Some(pid),
                subject: "leader exit status unresolved at stop".into(),
                reason: format!("final hook={hook_ns} domain={domain:?} had no live-worker or group-exit proof within the shared final-batch allowance; semantic inputs retain custody refusal"),
                budget: None,
                units: None,
            }),
        }
        // No reservation, retry row or new retained pin survives this
        // final disposition. The caller bit keeps unproved inputs fenced.
    }

    pub(super) fn resolve_leader_exit_for_exec(&mut self, caller: CallerId) {
        if self.adapter.leader_exit_pending(caller) && self.semantic_bindings.get(caller).is_some()
        {
            self.tail_uncertain.insert(caller);
        }
        self.pending_leader_exits.remove(&caller);
        self.adapter.mark_leader_exit_pending(caller, false);
    }

    pub(super) fn stop_pending_leader_exits(&mut self) {
        let count = self.pending_leader_exits.len();
        // Retain the allocation-free fence through final H0 disposition.
        // Stop releases retry rows, not the caller's original custody.
        if let Some((caller, pending)) = self.pending_leader_exits.first_key_value() {
            self.registry.record_gap(RegistryGap {
                caller: Some(*caller), module: None, pid: Some(pending.pid),
                subject: "leader exit status unresolved at stop".into(),
                reason: format!("{count} pending leader exit(s) remain unknown; first hook={} domain={:?}; semantic inputs retain custody refusal", pending.hook_ns, pending.domain),
                budget: None,
                units: None,
            });
        }
        self.pending_leader_exits.clear();
    }

    /// The exit clocks went incomparable (a detection clock failed): BPF
    /// hook stamps and admission stamps may not share a clock. Updates
    /// both the coordinator's guard and the binder's retained-identity
    /// gate immediately, so a revalidation or exec-coverage decision that
    /// runs before the next staged batch still sees the current value.
    /// Takes the two fields (not `&mut self`) because the call sites hold
    /// disjoint borrows of the engine or attach set.
    pub(super) fn note_exit_clocks_incomparable(flag: &mut bool, binder: &mut NativeBinder) {
        *flag = false;
        binder.set_exit_clocks_comparable(false);
    }

    /// Stamps the kernel leader exit `hook_ts_ns` on every proven
    /// incarnation of `pid` whose leader was proven alive at or before
    /// it, keeping the earliest: that incarnation's own leader exit is
    /// the first leader exit of the tgid after its proven-alive instant
    /// (no other process can hold the tgid before it), so a later hook
    /// (a reused pid's) never replaces it. A missing own exit is ring
    /// loss, which vetoes the retained decision. System scope only: a
    /// cgroup filter can drop the own exit without any loss count.
    /// Without comparable clocks nothing is stamped. The scan
    /// pre-charges the pid's whole proven list against the staging's
    /// holder pool and defers the hook past it — never a partial
    /// stamp, so a deferred hook gates its pid's resolutions until
    /// the drain stamps it.
    fn note_leader_exit_witness(&mut self, pid: u32, hook_ts_ns: u64) {
        if !self.exit_clocks_comparable || !matches!(self.engine.scope, Scope::System) {
            return;
        }
        if self.deferred_hooks.hook_state(pid) == ExitHookState::Blinded {
            // Hooks for a blinded pid change nothing: its rows
            // already fail closed under the named loss gap.
            return;
        }
        if !self.holder_pool.try_charge(self.adapter.proven_count(pid)) {
            self.push_deferred_hook(pid, hook_ts_ns);
            return;
        }
        self.stamp_leader_exit_hook(pid, hook_ts_ns);
    }

    pub(super) fn note_leader_exits(&mut self, batch: &DiscoveryBatch) {
        if !crate::pidns::numbering().agrees() {
            return;
        }
        self.drain_deferred_hooks();
        // All records drained after stop share one finite allowance.
        // Unproved final records are disposed, never queued for retry.
        let mut final_work = crate::process::leader_exit::LeaderExitReadBudget::for_commit();
        for record in &batch.records {
            // 6.14 Option A: kind 7 is a leader exit plus the mapping
            // summary (inventory objects never emit it; defensive).
            if !matches!(
                record.kind,
                DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            ) {
                continue;
            }
            let pid = (record.pid_tgid >> 32) as u32;
            self.note_leader_exit_witness(pid, record.hook_ts_ns);
            let Some(caller) = self.adapter.live_id(pid) else {
                continue;
            };
            // A hook that predates the live incarnation's admission
            // detection is the old image's delayed record (or a reused
            // pid's): PID equality alone cannot select the live
            // caller. The boundary is the actual detection time, never
            // the pass-start clock. Under an unknown clock offset the
            // guard stays off and the exit records: never silently
            // suppress a genuine exit.
            if !self.exit_clocks_comparable {
                if !self.exit_clock_gap_noted {
                    self.exit_clock_gap_noted = true;
                    self.registry.record_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: Some(pid),
                        subject: "leader-exit clocks unvalidated".into(),
                        reason: "the observer's time-namespace offset is unknown, so BPF hook \
                             timestamps and admission stamps may not share a clock; the \
                             stale-exit guard is disabled and exits record unfiltered"
                            .into(),
                        budget: None,
                        units: None,
                    });
                }
            } else if self
                .adapter
                .record(caller)
                .is_some_and(|incarnation| record.hook_ts_ns < incarnation.admitted_ns)
            {
                continue;
            }
            if self.stopped {
                self.adjudicate_stopped_leader_exit(
                    caller,
                    pid,
                    record.hook_ts_ns,
                    batch.domain,
                    &mut final_work,
                );
            } else {
                self.defer_leader_exit(caller, pid, record.hook_ts_ns, batch.domain);
            }
        }
    }

    /// The stamping scan itself, after [`Self::note_leader_exit_witness`]
    /// charged it: earliest-hook-wins per holder. Hook order is
    /// irrelevant (a minimum over arrived hooks), so a fresh hook may
    /// stamp while older hooks for its pid still queue.
    fn stamp_leader_exit_hook(&mut self, pid: u32, hook_ts_ns: u64) {
        for (id, alive_ns) in self.adapter.leader_proven(pid) {
            if alive_ns <= hook_ts_ns {
                let exit_ns = self.leader_exit_witness.entry(id).or_insert(hook_ts_ns);
                *exit_ns = (*exit_ns).min(hook_ts_ns);
            }
        }
    }

    /// Queues a hook the holder pool could not stamp, filing the
    /// named loss gap when the queue overflows into a blinded pid or
    /// the capture-wide latch.
    fn push_deferred_hook(&mut self, pid: u32, hook_ts_ns: u64) {
        match self.deferred_hooks.push_deferred(pid, hook_ts_ns) {
            DeferredPush::Queued | DeferredPush::AlreadyBlind => {}
            DeferredPush::BlindTransition => {
                self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: Some(pid),
                    subject: "deferred leader-exit hook dropped".into(),
                    reason: "a leader-exit hook arrived while 1,024 hooks were already \
                         deferred past the holder pool; the pid's exit evidence is \
                         incomplete, so its rows keep their live-miss gaps"
                        .into(),
                    budget: Some(BudgetRefusal {
                        resource: "deferred_exit_hooks",
                        limit: MAX_DEFERRED_EXIT_HOOKS,
                        requested: MAX_DEFERRED_EXIT_HOOKS + 1,
                    }),
                    units: None,
                });
            }
            DeferredPush::LatchTransition => {
                self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: "exit evidence loss latched".into(),
                    reason: "deferred leader-exit hooks overflowed past 4,096 blinded pids; \
                         exit evidence is incomplete capture-wide, so exit rows keep \
                         their live-miss gaps"
                        .into(),
                    budget: Some(BudgetRefusal {
                        resource: "exit_blinded_pids",
                        limit: DEFAULT_MAX_CALLERS,
                        requested: DEFAULT_MAX_CALLERS + 1,
                    }),
                    units: None,
                });
            }
        }
    }

    /// `LEADER_EXIT` records (H6 slice 2): a leader exit whose generation
    /// pin still holds is link loss, not death — record it once, keep the
    /// original custody, and make no permanent dead tombstone. A later EXEC
    /// still renews recovery, in the same or a later batch. Whole-group
    /// death (a dead pin or no live caller) is reconcile's business, never
    /// this record's. Under a mismatched PID numbering the record cannot
    /// select a caller — the kernel tgid is looked up as an
    /// observer-/proc pid — so every exit is dropped silently: no gap, no
    /// fence.
    /// Deferred hooks stamp first on the fresh pool, in arrival
    /// order; the first hook past the pool stops the drain with the
    /// queue intact for the next staging. Every visit charges: one
    /// unit for the queue/index work plus the scan, so blind drops
    /// and zero-holder scans (whose holders folded) still pay for
    /// their visits. Hooks for a pid blinded after they queued are
    /// dropped past a charged visit: their stamps could never
    /// complete a resolution. Both lifecycle and witness stagings
    /// drain (witness-only terminal refreshes would otherwise strand
    /// queued hooks with no lifecycle staging left to stamp them;
    /// witness stagings drain only once stopped (see the witness arm).
    pub(super) fn drain_deferred_hooks(&mut self) {
        // Kernel tgids cannot select observer pids under a mismatched
        // numbering: nothing stamps and the queue stays intact, like
        // the fresh-record path's silent drop.
        if !crate::pidns::numbering().agrees() {
            return;
        }
        while let Some((pid, hook)) = self.deferred_hooks.peek_for_drain() {
            if self.deferred_hooks.hook_state(pid) == ExitHookState::Blinded {
                if !self.holder_pool.try_charge(1) {
                    break;
                }
                self.deferred_hooks.pop_drained();
                continue;
            }
            if !self
                .holder_pool
                .try_charge(self.adapter.proven_count(pid).saturating_add(1))
            {
                break;
            }
            self.deferred_hooks.pop_drained();
            self.stamp_leader_exit_hook(pid, hook);
        }
    }
}

pub(super) struct PendingLeaderExit<Pin> {
    pid: u32,
    hook_ns: u64,
    domain: NativeDomainId,
    pin: SharedCallerPin<Pin>,
    _storage: ResourceLease,
}

#[cfg(test)]
#[path = "leader_exit/tests.rs"]
mod tests;

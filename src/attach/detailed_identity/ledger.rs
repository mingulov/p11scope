//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/detailed_identity.rs

use super::*;

pub(super) struct Authority {
    pub(super) events: EventsDomain,
    pub(super) discovery: DiscoveryDomain,
    pub(super) coverage: TraceCoverage,
    pub(super) numbering_agrees: bool,
    pub(super) ledger: Mutex<ProofLedger>,
    pub(super) cgroup_clock: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    pub(super) clock: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    pub(super) clock_calls: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
pub(super) struct ProofLedger {
    pub(super) entries: usize,
    pub(super) path_bytes: usize,
    pub(super) next_seed: u64,
    pub(super) exhausted: bool,
    pub(super) loss_epoch: u64,
    pub(super) last_loss: Option<u64>,
    pub(super) health: Option<(u64, u64)>,
    pub(super) horizon: Option<u64>,
    pub(super) pending: BTreeMap<SeedId, PendingSlot>,
    pub(super) pids: BTreeMap<u32, SeedId>,
    pub(super) cgroup_views: BTreeMap<ProcessViewId, (SeedId, ViewAdmission)>,
    pub(super) accepted: BTreeMap<SeedId, AcceptedSlot>,
    pub(super) accepted_keys: BTreeMap<ProcessKey, SeedId>,
}

pub(super) struct AcceptedSlot {
    pub(super) pid: u32,
    pub(super) view: ProcessViewId,
    pub(super) admission: ViewAdmission,
    pub(super) key: ProcessKey,
    pub(super) requested_after: Option<u64>,
    pub(super) interest_serial: u64,
}

pub(super) struct PendingSlot {
    pub(super) pid: u32,
    pub(super) timing: PendingTiming,
    pub(super) epoch: u64,
    pub(super) witness: Option<Witness>,
    pub(super) armed: Option<u64>,
    pub(super) problem: Option<TraceProofUnknown>,
}

pub(super) enum PendingTiming {
    PidSystem {
        sample_start: u64,
        eligible_after: u64,
    },
    Cgroup {
        registered_ns: u64,
        deadline: u64,
        view: ProcessViewId,
        state: CgroupState,
    },
}

impl PendingTiming {
    pub(super) fn start(&self) -> u64 {
        match self {
            Self::PidSystem { sample_start, .. } => *sample_start,
            Self::Cgroup { registered_ns, .. } => *registered_ns,
        }
    }
}

pub(super) struct SampleInterval {
    pub(super) start: u64,
    pub(super) completed: u64,
}

pub(crate) struct TraceSeed {
    pub(super) identity: ExeIdentity,
    pub(super) view: ProcessViewId,
    pub(super) admission: ViewAdmission,
    pub(super) sample_completed: u64,
    // Field drop order frees the sole path before returning its byte charge.
    pub(super) entry: EntryReservation,
}

impl TraceSeed {
    pub(crate) fn id(&self) -> SeedId {
        self.entry.id
    }
    pub(crate) fn view_id(&self) -> ProcessViewId {
        self.view
    }
}

pub(crate) enum TraceCandidateBody {
    PidSystem(TraceSeed),
    Cgroup(CgroupCandidate),
    Accepted(CgroupInterest),
}

impl TraceCandidateBody {
    pub(crate) fn id(&self) -> SeedId {
        match self {
            Self::PidSystem(seed) => seed.id(),
            Self::Cgroup(candidate) => candidate.id(),
            Self::Accepted(interest) => interest.id,
        }
    }
    pub(crate) fn view_id(&self) -> ProcessViewId {
        match self {
            Self::PidSystem(seed) => seed.view_id(),
            Self::Cgroup(candidate) => candidate.view,
            Self::Accepted(interest) => interest.view,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ProofTap {
    pub(super) proof: ProofSession,
}

impl ProofTap {
    pub(crate) fn matches_events(&self, domain: &EventsDomain) -> bool {
        self.proof.authority.events.same_allocation(domain)
    }
    pub(crate) fn matches_discovery(&self, domain: &DiscoveryDomain) -> bool {
        self.proof.authority.discovery.same_allocation(domain)
    }
    pub(crate) fn read_started(&self) -> Option<u64> {
        if self.proof.is_cgroup() {
            self.proof.cgroup_now()
        } else {
            self.proof.now()
        }
    }
    pub(crate) fn observe_call(&self, event: &Event) {
        if event.event_type == p11scope_ebpf_common::event_type::CALL {
            self.proof.call(
                (event.pid_tgid >> 32) as u32,
                event.ts_ns,
                event.image.task_cookie,
                event.image.exec_id,
                if self.proof.is_cgroup() {
                    self.proof.cgroup_now()
                } else {
                    self.proof.now()
                },
            );
        }
    }
    pub(crate) fn observe_discovery(&self, record: &DiscoveryRecord) {
        match record.kind {
            p11scope_ebpf_common::DISCOVERY_KIND_EXEC => {
                self.proof
                    .lifecycle((record.pid_tgid >> 32) as u32, record.hook_ts_ns, true)
            }
            p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT
            | p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT_MAPPINGS => {
                self.proof
                    .lifecycle((record.pid_tgid >> 32) as u32, record.hook_ts_ns, false)
            }
            _ => {}
        }
    }
    pub(crate) fn observe_failure(&self) {
        if let Ok(mut ledger) = self.proof.ledger() {
            ledger.advance_epoch();
        }
    }
    pub(crate) fn observe_empty(&self, started: Option<u64>, complete: bool) {
        self.proof.empty(started, complete);
    }
}

impl ProofLedger {
    /// One scalar update, never a scan of pending entries at a cursor lock.
    pub(super) fn advance_epoch(&mut self) {
        self.health = None;
        match self.loss_epoch.checked_add(1) {
            Some(epoch) if epoch != u64::MAX => self.loss_epoch = epoch,
            _ => self.exhausted = true,
        }
    }
    /// Record a completed counter observation independently of work allowance.
    pub(super) fn observe_loss(
        &mut self,
        loss: Result<u64, TraceProofUnknown>,
    ) -> Result<u64, TraceProofUnknown> {
        if self.exhausted {
            return Err(TraceProofUnknown::LifecycleLoss);
        }
        let loss = match loss {
            Ok(loss) if loss != u64::MAX => loss,
            Ok(_) => {
                self.exhausted = true;
                self.health = None;
                return Err(TraceProofUnknown::LifecycleLoss);
            }
            Err(reason) => {
                self.advance_epoch();
                return Err(reason);
            }
        };
        if let Some(prior) = self.last_loss
            && loss != prior
        {
            self.advance_epoch();
            self.last_loss = Some(loss);
            if self.exhausted || loss < prior {
                return Err(TraceProofUnknown::LifecycleLoss);
            }
        }
        self.last_loss = Some(loss);
        Ok(self.loss_epoch)
    }
    pub(super) fn slot_problem(&self, slot: &PendingSlot) -> Option<TraceProofUnknown> {
        if self.exhausted || slot.epoch != self.loss_epoch {
            Some(TraceProofUnknown::LifecycleLoss)
        } else {
            slot.problem
        }
    }
    pub(super) fn remove(&mut self, id: SeedId) {
        if let Some(slot) = self.pending.remove(&id) {
            if self.pids.get(&slot.pid) == Some(&id) {
                self.pids.remove(&slot.pid);
            }
            if let PendingTiming::Cgroup { view, .. } = slot.timing
                && self
                    .cgroup_views
                    .get(&view)
                    .is_some_and(|(seed, _)| *seed == id)
            {
                self.cgroup_views.remove(&view);
            }
        }
        if let Some(slot) = self.accepted.remove(&id) {
            if self.accepted_keys.get(&slot.key) == Some(&id) {
                self.accepted_keys.remove(&slot.key);
            }
            if self.pids.get(&slot.pid) == Some(&id) {
                self.pids.remove(&slot.pid);
            }
            if self
                .cgroup_views
                .get(&slot.view)
                .is_some_and(|(seed, admission)| {
                    *seed == id && admission.same_allocation(&slot.admission)
                })
            {
                self.cgroup_views.remove(&slot.view);
            }
        }
    }
}

impl Drop for TraceSeed {
    fn drop(&mut self) {
        // Only fixed metadata is stored in the ledger. Unlock before entry drop.
        let mut ledger = self
            .entry
            .authority
            .ledger
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        ledger.remove(self.id());
    }
}

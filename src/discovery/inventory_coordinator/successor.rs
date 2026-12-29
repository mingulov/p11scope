//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;
use crate::process::Life;

owned_state! {
    /// Exec handoffs held until they can commit.
    pub(crate) struct ExecSuccessors<Pin> {
        /// Held exec handoffs (H6 slice 2): at most one per ended caller, keyed
        /// by it — no new unbounded table, one entry per retired caller
        /// reservation at most. Unscoped handoffs commit immediately; scoped
        /// ones wait for a fresh collection transaction.
        pending_successors: BTreeMap<CallerId, PendingExecSuccessor<Pin>>,
    }
}

impl<Pin> ExecSuccessors<Pin> {
    pub(crate) fn new() -> Self {
        Self {
            pending_successors: BTreeMap::new(),
        }
    }

    /// The handoffs still held, by the caller that ended.
    pub(crate) fn held(&self) -> &BTreeMap<CallerId, PendingExecSuccessor<Pin>> {
        &self.pending_successors
    }

    pub(crate) fn take(&mut self, ended: CallerId) -> Option<PendingExecSuccessor<Pin>> {
        self.pending_successors.remove(&ended)
    }

    pub(crate) fn hold(&mut self, ended: CallerId, handoff: PendingExecSuccessor<Pin>) {
        self.pending_successors.insert(ended, handoff);
    }

    /// The run stopped: let every held handoff go, and say how many.
    pub(crate) fn release_all(&mut self) -> usize {
        let held = self.pending_successors.len();
        self.pending_successors.clear();
        held
    }
}

/// Why a held handoff cannot commit now.
pub(super) enum HandoffRefusal {
    /// Whether its process still runs cannot be told: ask again later.
    Untold(String),
    Refused(AdmitFailure),
}

/// One held exec handoff (H6 slice 2): the ended incarnation's identity
/// and revision, its original held custody, and the native transition
/// evidence. Minted only by the coordinator's ended-incarnation path
/// (`apply_exec_transition` via `mint_pending_successor`); committed by
/// `commit_pending_successor` (or the scoped collection commit) or released
/// on refusal/stop. Holds no borrowed cgroup permit across async work:
/// scope proof is borrowed fresh at commit. Move-only: private fields, no
/// public scalar constructor, `Clone`, `Default`, serialization, or
/// authority booleans.
pub(super) struct PendingExecSuccessor<Pin> {
    old: CallerId,
    old_incarnation: u32,
    pub(super) pid: u32,
    pub(super) custody: crate::discovery::caller_registry::SharedCallerPin<Pin>,
    /// The exact H0 Arc, when the ended incarnation had accepted Detailed
    /// custody. It moves with the physical handoff and grants nothing alone.
    pub(super) semantic: Option<semantics::SemanticHandoffCustody>,
    /// Current generation/image reads at mint: commit refuses when they
    /// moved (a newer image or generation arrived before commit).
    pub(super) mint_start: Option<u64>,
    pub(super) mint_exe: Option<ExeIdentity>,
    transition: ExecTransition,
    /// When it was minted, after the start of the program it is for.
    minted_ns: u64,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Release held exec handoffs whose original process has ended (H6
    /// slice 2): a dead pin can never commit, so the handoff drops now instead
    /// of holding its FD for a re-entry that cannot come. Live-but-absent
    /// handoffs stay held: the member may re-enter. So do those of which it
    /// cannot be told, until it can or the run stops.
    pub(super) fn release_dead_handoffs(&mut self) {
        self.semantic_bindings.release_dead_successors();
        let dead: Vec<CallerId> = self
            .successor
            .pending_successors
            .iter()
            .filter(|(_, pending)| {
                matches!(self.adapter.source().life(&pending.custody), Life::Ended(_))
            })
            .map(|(old, _)| *old)
            .collect();
        for old in dead {
            if let Some(pending) = self.successor.pending_successors.remove(&old) {
                self.note_start_has_own_row(pending.pid, pending.minted_ns);
                self.registry.record_gap(RegistryGap {
                    caller: Some(old),
                    module: None,
                    pid: Some(pending.pid),
                    subject: "held exec handoff released".into(),
                    reason: "the original process ended while the handoff was held; \
                         no successor commits and the pin is released"
                        .into(),
                    budget: None,
                    units: None,
                });
            }
        }
    }

    /// A physical success only transfers the original H0 Arc. A new
    /// semantic binding still requires this destination's accepted owner
    /// scan, provider receipt, and current scope guard.
    pub(super) fn publish_semantic_successor(
        &mut self,
        destination: CallerId,
        custody: Option<semantics::SemanticHandoffCustody>,
    ) {
        let Some(custody) = custody else {
            return;
        };
        let Some(record) = self.adapter.record(destination) else {
            self.semantic_admission_refused(destination, "no_live_caller");
            return;
        };
        let (pid, incarnation, generation) = (
            record.pid,
            record.incarnation,
            crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            },
        );
        let pending_exact = self
            .successor
            .pending_successors
            .values()
            .filter(|pending| {
                pending
                    .semantic
                    .as_ref()
                    .is_some_and(|semantic| semantic.is_exact())
            })
            .count();
        if let Some(reason) = self.semantic_bindings.publish_successor(
            custody,
            destination,
            pid,
            incarnation,
            generation,
            pending_exact,
        ) {
            self.semantic_admission_refused(destination, &reason.to_string());
        }
    }

    /// Mint one held exec handoff for a proven transition (H6 slice 2).
    /// Called by `apply_exec_transition` (row-proven) and `apply_exec_hook`
    /// (unheld predecessor). The original held pin moves into the handoff
    /// first, then the old incarnation retires; at most one handoff per
    /// ended caller. `None` when one is already held or custody is gone
    /// (both defensive: live callers hold neither state).
    pub(super) fn mint_pending_successor(
        &mut self,
        transition: ExecTransition,
        now_ns: u64,
    ) -> Option<()> {
        let caller = transition.caller();
        if self.successor.pending_successors.contains_key(&caller) {
            // Each row below names the new program.
            self.note_start_has_own_row(transition.pid(), now_ns);
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(transition.pid()),
                subject: "duplicate exec handoff refused".into(),
                reason: "an exec handoff is already held for this caller; \
                     at most one successor commits per ended caller"
                    .into(),
                budget: None,
                units: None,
            });
            return None;
        }
        let old = self.adapter.record(caller)?;
        let old_incarnation = old.incarnation;
        let old_generation = crate::inspect_system::MemberGeneration {
            start_time: old.start_time,
            exe: old.exe.clone(),
        };
        if !old.retired
            && old.pid == transition.pid()
            && self.adapter.share_caller_pin(caller).is_some()
        {
            self.resolve_leader_exit_for_exec(caller);
        }
        let pending_exact = self
            .successor
            .pending_successors
            .values()
            .filter(|pending| {
                pending
                    .semantic
                    .as_ref()
                    .is_some_and(|semantic| semantic.is_exact())
            })
            .count();
        let semantic = self.semantic_bindings.take_handoff(
            caller,
            old_incarnation,
            &old_generation,
            pending_exact,
        );
        let Some((pid, pin)) = self.adapter.retire_for_exec_handoff(caller, now_ns) else {
            self.note_start_has_own_row(transition.pid(), now_ns);
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(transition.pid()),
                subject: "exec handoff without custody refused".into(),
                reason: "the live incarnation holds no pin to hand over; \
                     the successor is never reopened by scalar PID"
                    .into(),
                budget: None,
                units: None,
            });
            return None;
        };
        self.successor.pending_successors.insert(
            caller,
            PendingExecSuccessor {
                old: caller,
                old_incarnation,
                pid,
                custody: pin,
                semantic,
                mint_start: self.adapter.source().start_time(pid),
                mint_exe: self.adapter.source().exe_identity(pid),
                transition,
                minted_ns: now_ns,
            },
        );
        Some(())
    }

    /// Commit one held exec handoff: the fresh admission transaction (H6
    /// slice 2). Unscoped commits run here; the scoped collection commit
    /// verifies through `verify_pending_successor` under its own permit.
    /// The handoff is consumed either way; every refusal is an honest
    /// event, never silent.
    pub(super) fn commit_pending_successor(
        &mut self,
        old: CallerId,
        authority: ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Vec<CallerEvent> {
        let Some(pending) = self.successor.pending_successors.remove(&old) else {
            return Vec::new();
        };
        let pid = pending.pid;
        match self.verify_pending_successor(&pending) {
            Ok(Some(new)) => {
                // An already-admitted same-incarnation candidate stands on
                // its own admission; the handoff links to it by retirement
                // order (same pid, next incarnation) without minting again.
                self.publish_semantic_successor(new, pending.semantic);
                Vec::new()
            }
            Ok(None) => {
                let semantic = pending.semantic;
                let events = match self.adapter.admit_retained_successor(
                    pid,
                    pending.custody,
                    authority,
                    now_ns,
                    detected,
                ) {
                    Ok(new) => {
                        self.publish_semantic_successor(new, semantic);
                        vec![CallerEvent::ExecRetired { old, new }]
                    }
                    Err(failure) => vec![CallerEvent::AdmitFailed {
                        pid,
                        reason: format!("post-exec re-admission failed: {}", failure.reason),
                        budget: failure.budget,
                    }],
                };
                // A failed detection clock falls back explicitly before
                // subsequent exit attribution (F7a): exits record
                // unfiltered with their gap, never against a silent
                // pass-start stamp.
                if self.adapter.take_detection_clock_failed() {
                    self.leader_exit.clocks_diverged(&mut self.binder);
                }
                events
            }
            // Only outside a scope transaction does this consume: no later
            // pass commits there, and the next one looks at the process anew.
            Err(HandoffRefusal::Untold(why)) => vec![CallerEvent::AdmitFailed {
                pid,
                reason: format!(
                    "the exec successor is not set up: the original process cannot be checked: {why}"
                ),
                budget: None,
            }],
            Err(HandoffRefusal::Refused(failure)) => vec![CallerEvent::AdmitFailed {
                pid,
                reason: failure.reason,
                budget: failure.budget,
            }],
        }
    }

    /// Verify one held handoff against current truth (H6 slice 2): the
    /// ended incarnation is unchanged since mint, original custody still
    /// holds the same process, and no newer image or generation arrived
    /// before commit. Returns the adoptable live candidate when one
    /// already holds this pid's current incarnation — pid equality alone
    /// never selects it.
    pub(super) fn verify_pending_successor(
        &self,
        pending: &PendingExecSuccessor<Source::Pin>,
    ) -> Result<Option<CallerId>, HandoffRefusal> {
        let failed = |reason: &str| {
            HandoffRefusal::Refused(AdmitFailure {
                reason: reason.into(),
                budget: None,
            })
        };
        // The held evidence names this handoff's ended incarnation (the
        // binder's domain-carrying proof; never rendered, only matched).
        if pending.transition.caller() != pending.old || pending.transition.pid() != pending.pid {
            return Err(failed(
                "stale exec handoff: the held transition names another incarnation",
            ));
        }
        let unchanged = self.adapter.record(pending.old).is_some_and(|record| {
            record.retired
                && record.pid == pending.pid
                && record.incarnation == pending.old_incarnation
        });
        if !unchanged {
            return Err(failed(
                "stale exec handoff: the ended incarnation changed since the handoff was minted",
            ));
        }
        match self.adapter.source().life(&pending.custody) {
            Life::Runs => {}
            Life::Ended(_) => {
                return Err(failed(
                    "original process custody lost: the process exited or the pid was reused",
                ));
            }
            Life::Unknown(why) => return Err(HandoffRefusal::Untold(why)),
        }
        if self.adapter.source().start_time(pending.pid) != pending.mint_start
            || self.adapter.source().exe_identity(pending.pid) != pending.mint_exe
        {
            return Err(failed(
                "stale exec handoff: a newer image or generation arrived before commit; \
                 the stale candidate is rejected and the renewed request services separately",
            ));
        }
        if let Some(live) = self.adapter.live_id(pending.pid) {
            let adoptable = self.adapter.record(live).is_some_and(|record| {
                !record.retired
                    && record.start_time == pending.mint_start
                    && record.exe == pending.mint_exe
            });
            if !adoptable {
                return Err(failed(
                    "the pid's live caller is not this handoff's current incarnation; \
                     pid equality alone never adopts it",
                ));
            }
            return Ok(Some(live));
        }
        Ok(None)
    }
}

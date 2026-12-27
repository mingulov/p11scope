//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics.rs

use super::earlier_run::began_ns;
use super::*;

impl State {
    pub(super) fn apply_init(&mut self, process: ProcessKey, ev: &Event, meta: &SlotMeta) {
        if ev.rv != CkRv::OK.0 || ev.session == SESSION_NONE {
            return;
        }
        for (operation, _) in operation_bits(meta.semantics.operations) {
            let key = (process, meta.session(ev.session), operation);
            match mechanism_capture(ev) {
                MechanismCapture::Value(mechanism) => {
                    if self.active_ops.contains_key(&key) || self.admit(1) {
                        self.active_ops.insert(
                            key,
                            Binding {
                                mechanism,
                                fork_safe: meta.fork_safe,
                                unregistered: ev.capture & capture::MECHANISM_UNREGISTERED != 0,
                                standard_layout: meta.standard_layout,
                            },
                        );
                    }
                }
                MechanismCapture::Null => {
                    if self.active_ops.remove(&key).is_some() {
                        self.release_keys(1);
                    }
                    if meta.semantics.semantic_flags & semantic_flags::NULL_MECHANISM_CANCEL == 0 {
                        self.evidence.semantic_capture_failures =
                            self.evidence.semantic_capture_failures.saturating_add(1);
                    }
                }
                MechanismCapture::Unreadable | MechanismCapture::Absent => {
                    if self.active_ops.remove(&key).is_some() {
                        self.release_keys(1);
                    }
                }
            }
        }
    }

    pub(super) fn apply_operations(&mut self, process: ProcessKey, ev: &Event, meta: &SlotMeta) {
        // One entry per attributed mechanism id; the flags OR-merge
        // across bindings (bindings for one id always agree in
        // production — membership is fixed per capture — so a set bit
        // anywhere wins, exactly like the sticky row flag). The
        // publication authority merges the same way: the value was
        // read by the binding Inits, so any confirmed Init publishes
        // it and only an all-standard-layout set is registry-gated.
        let mut mechanisms: BTreeMap<u64, (bool, bool, bool)> = BTreeMap::new();
        for (operation, _) in operation_bits(meta.semantics.operations) {
            match self
                .active_ops
                .get(&(process, meta.session(ev.session), operation))
            {
                Some(binding) => {
                    let flags = mechanisms
                        .entry(binding.mechanism)
                        .or_insert((false, false, false));
                    flags.0 |= binding.unregistered;
                    flags.1 |= binding.standard_layout;
                    flags.2 |= !binding.standard_layout;
                }
                None => self.orphan_ops += 1,
            }
        }
        for (mechanism, (unregistered, from_standard_layout, from_confirmed)) in mechanisms {
            if !mechanism_publishable(!from_confirmed, mechanism) {
                self.evidence.unregistered_standard_layout_mechanisms = self
                    .evidence
                    .unregistered_standard_layout_mechanisms
                    .saturating_add(1);
                continue;
            }
            // The per-id table cap precedes the shared budget here too: a
            // new id past 256 sheds entirely (no cgroup cell either —
            // unlike a budget refusal, which still records cgroup
            // attribution) with its own named count.
            if !self.mechanisms.contains_key(&mechanism) && self.mechanisms.len() >= MAX_MECHANISMS
            {
                self.evidence.mechanism_id_overflow =
                    self.evidence.mechanism_id_overflow.saturating_add(1);
                continue;
            }
            // E19: same fused admission-before-insertion as
            // `record_requested_mechanism`: one probe plus one entry. A
            // refused mechanism cell still records cgroup attribution,
            // exactly as before.
            let is_new = !self.mechanisms.contains_key(&mechanism);
            if is_new && !self.admit(1) {
                self.record_cgroup_mechanism(
                    ev.cgroup_id,
                    mechanism,
                    ev.rv,
                    unregistered,
                    from_standard_layout,
                    from_confirmed,
                );
                // No module cell here, unlike the cgroup cell: the
                // breakdown renders inside its row, so a cell without a
                // row could never reach output.
                continue;
            }
            let stat = self.mechanisms.entry(mechanism).or_default();
            stat.unregistered |= unregistered;
            stat.attributed_standard_layout |= from_standard_layout;
            stat.attributed_confirmed |= from_confirmed;
            record_call(stat, ev);
            self.record_cgroup_mechanism(
                ev.cgroup_id,
                mechanism,
                ev.rv,
                unregistered,
                from_standard_layout,
                from_confirmed,
            );
            self.record_module_mechanism(
                mechanism,
                meta.module,
                ev.rv,
                unregistered,
                from_standard_layout,
                from_confirmed,
            );
        }

        let retain = match meta.semantics.transition {
            transition::CONTINUE => ev.rv == CkRv::OK.0,
            transition::UPDATE_WITH_OUTPUT => {
                ev.rv == CkRv::OK.0 || ev.rv == CkRv::BUFFER_TOO_SMALL.0
            }
            transition::FINISH_WITH_OUTPUT => {
                ev.rv == CkRv::BUFFER_TOO_SMALL.0
                    || (ev.rv == CkRv::OK.0
                        && ev.capture & capture::OUTPUT_MASK == capture::OUTPUT_NULL)
            }
            transition::FINISH_ALWAYS => false,
            transition::RETAIN_ALWAYS => true,
            transition::FINISH_ON_SUCCESS => ev.rv != CkRv::OK.0,
            _ => true,
        };
        if !retain {
            for (operation, _) in operation_bits(meta.semantics.operations) {
                if self
                    .active_ops
                    .remove(&(process, meta.session(ev.session), operation))
                    .is_some()
                {
                    self.release_keys(1);
                }
            }
        }
    }

    pub(super) fn reconcile_conclusive(
        &mut self,
        process: ProcessKey,
        ev: &Event,
        meta: &SlotMeta,
    ) -> bool {
        if ev.rv == CkRv::OPERATION_NOT_INITIALIZED.0 {
            let mut changed = false;
            for (operation, _) in operation_bits(meta.semantics.operations) {
                if self
                    .active_ops
                    .remove(&(process, meta.session(ev.session), operation))
                    .is_some()
                {
                    self.release_keys(1);
                    changed = true;
                }
            }
            if matches!(
                meta.semantics.lifecycle,
                lifecycle::FIND_OPERATION | lifecycle::FIND_FINAL
            ) && self
                .find_active
                .remove(&(process, meta.session(ev.session)))
            {
                self.release_keys(1);
                changed = true;
            }
            self.evidence.state_reconciliations = self
                .evidence
                .state_reconciliations
                .saturating_add(u64::from(changed));
            return true;
        }
        if matches!(ev.rv, 0x0000_00b0 | 0x0000_00b3) {
            let changed = self.retire_session(process, meta.session(ev.session));
            self.evidence.state_reconciliations = self
                .evidence
                .state_reconciliations
                .saturating_add(u64::from(changed));
            return true;
        }
        if ev.rv == CkRv::CRYPTOKI_NOT_INITIALIZED.0 {
            // One library says it was never initialized or is already
            // finalized. That is news about the module that answered, not
            // about any other module sharing the process — and an ambiguous
            // slot, whose module is `MODULE_UNRESOLVED`, gets to destroy
            // nothing rather than everything.
            let changed = self.retire_scope(process, Some(meta.module)) > 0;
            self.evidence.state_reconciliations = self
                .evidence
                .state_reconciliations
                .saturating_add(u64::from(changed));
            return true;
        }
        false
    }

    /// Returns whether this call opened a session (moved the
    /// process's pseudonym counter), for the history-task stash.
    pub(super) fn apply_lifecycle(
        &mut self,
        process: ProcessKey,
        ev: &Event,
        meta: &SlotMeta,
    ) -> bool {
        let session = meta.session(ev.session);
        match meta.semantics.lifecycle {
            lifecycle::OPEN_SESSION if ev.rv == CkRv::OK.0 && ev.session != SESSION_NONE => {
                if self.retire_session(process, session) {
                    self.evidence.state_reconciliations =
                        self.evidence.state_reconciliations.saturating_add(1);
                }
                // A re-opened handle is a new session: drop any retired
                // tombstone, so a later duplicate close cannot match stale
                // state. Not a reconciliation — the old one already
                // counted closed at retire.
                self.retired_sessions.remove(&(process, session));
                let async_session = ev.capture & capture::ASYNC_SESSION != 0;
                self.sessions.opened = self.sessions.opened.saturating_add(1);
                self.sessions.async_opened = self
                    .sessions
                    .async_opened
                    .saturating_add(u64::from(async_session));
                let counter_new = !self.next_pseudonym.contains_key(&process);
                if self.admit(1 + usize::from(counter_new)) {
                    let counter = self.next_pseudonym.entry(process).or_default();
                    *counter += 1;
                    self.open.insert(
                        (process, session),
                        SessionInfo {
                            pseudonym: *counter,
                            slot: ev.slot_id,
                            opened: crate::library_run::Opened {
                                began: began_ns(ev),
                                returned: ev.ts_ns,
                            },
                            fork_safe: meta.fork_safe,
                        },
                    );
                    self.update_peak();
                    true
                } else {
                    false
                }
            }
            lifecycle::CLOSE_SESSION if ev.rv == CkRv::OK.0 => {
                if !self.retire_session(process, session)
                    && self.retired_sessions.remove(&(process, session)).is_none()
                {
                    // Neither open nor exit-retired: genuinely unmatched.
                    // A retired tombstone matches silently instead — its
                    // close was already counted at retire, and recounting
                    // either side would double-count one session.
                    self.unmatched_closes += 1;
                }
                false
            }
            lifecycle::CLOSE_ALL_SESSIONS if ev.rv == CkRv::OK.0 => {
                // Only this module's sessions on that PKCS#11 slot id: another
                // module in the same process numbers its slots independently.
                let owned = scoped(process, Some(meta.module));
                let reach = self.run_of(process, meta.module).reach(began_ns(ev));
                let sessions: Vec<SessionRef> = self
                    .open
                    .iter()
                    .filter(|((owner, open), info)| {
                        owned(owner, open) && info.slot == ev.slot_id && info.opened.began < reach
                    })
                    .map(|((_, open), _)| *open)
                    .collect();
                for session in sessions {
                    self.retire_session(process, session);
                }
                false
            }
            lifecycle::FINALIZE if ev.rv == CkRv::OK.0 => {
                // C_Finalize ends this module's Cryptoki. Another module in the
                // same process keeps its own sessions and operations.
                self.note_run(process, meta.module, |run| run.ended(ev.ts_ns));
                self.retire_scope(process, Some(meta.module));
                false
            }
            lifecycle::CRYPTOKI_INITIALIZE if ev.rv == CkRv::OK.0 => {
                self.note_run(process, meta.module, |run| {
                    run.started(began_ns(ev), ev.ts_ns);
                });
                false
            }
            lifecycle::LOGIN => {
                self.apply_auth(process, ev, meta);
                false
            }
            lifecycle::LOGOUT => {
                self.apply_auth(process, ev, meta);
                false
            }
            lifecycle::FIND_INIT if ev.rv == CkRv::OK.0 => {
                let key = (process, session);
                if self.find_active.contains(&key) || self.admit(1) {
                    self.find_active.insert(key);
                }
                false
            }
            lifecycle::FIND_FINAL if ev.rv == CkRv::OK.0 => {
                if self.find_active.remove(&(process, session)) {
                    self.release_keys(1);
                }
                false
            }
            lifecycle::SESSION_CANCEL => {
                self.apply_session_cancel(process, ev, session);
                false
            }
            lifecycle::SET_OPERATION_STATE if ev.rv == CkRv::OK.0 => {
                self.clear_operations(process, session, u16::MAX);
                self.evidence.operation_state_imports =
                    self.evidence.operation_state_imports.saturating_add(1);
                false
            }
            _ => false,
        }
    }

    pub(super) fn apply_auth(&mut self, process: ProcessKey, ev: &Event, meta: &SlotMeta) {
        // A context-specific login authenticates one operation context,
        // never the slot: exempt by lifecycle so both the `C_Login` and
        // the standard v3.0 `C_LoginUser` spellings preserve the slot.
        let context_specific = meta.semantics.lifecycle == lifecycle::LOGIN
            && ev.user_type == 2
            && ev.rv == CkRv::OK.0;
        if context_specific {
            return;
        }
        if ev.rv != CkRv::OK.0 && ev.rv != CkRv::PIN_LOCKED.0 {
            return;
        }
        let Some(slot) = self
            .open
            .get(&(process, meta.session(ev.session)))
            .map(|info| info.slot)
        else {
            return;
        };
        // The login applies to this module's sessions on that PKCS#11 slot;
        // another module's identically numbered slot is a different token.
        let owned = scoped(process, Some(meta.module));
        let sessions: Vec<SessionRef> = self
            .open
            .iter()
            .filter(|((owner, open), info)| owned(owner, open) && info.slot == slot)
            .map(|((_, open), _)| *open)
            .collect();
        let mut changed = false;
        for session in sessions {
            changed |= self.clear_session_state(process, session);
        }
        self.evidence.auth_state_ambiguities = self
            .evidence
            .auth_state_ambiguities
            .saturating_add(u64::from(changed));
    }

    pub(super) fn apply_session_cancel(
        &mut self,
        process: ProcessKey,
        ev: &Event,
        session: SessionRef,
    ) {
        if ev.flags & !KNOWN_CANCEL_FLAGS != 0 {
            self.evidence.session_cancel_unknown_flags =
                self.evidence.session_cancel_unknown_flags.saturating_add(1);
        }
        let selected = (ev.flags & KNOWN_CANCEL_FLAGS).count_ones();
        if ev.rv == CkRv::OPERATION_CANCEL_FAILED.0 && selected > 1 {
            self.clear_selected(process, session, ev.flags);
            self.evidence.session_cancel_ambiguities =
                self.evidence.session_cancel_ambiguities.saturating_add(1);
        } else if ev.rv == CkRv::OK.0 {
            self.clear_selected(process, session, ev.flags);
        }
    }

    pub(super) fn clear_selected(&mut self, process: ProcessKey, session: SessionRef, flags: u64) {
        self.clear_operations(process, session, cancel_operation_mask(flags));
        if flags & CKF_FIND_OBJECTS != 0 && self.find_active.remove(&(process, session)) {
            self.release_keys(1);
        }
        self.pending.retain(|(owner, handle, _), pending| {
            !(*owner == process
                && *handle == session
                && (pending.meta.semantics.operations & cancel_operation_mask(flags) != 0
                    || direct_cancel_flag(pending.meta.semantics.direct) & flags != 0
                    || (pending.meta.semantics.lifecycle == lifecycle::FIND_INIT
                        && flags & CKF_FIND_OBJECTS != 0)))
        });
        self.detached.retain(|_, detached| {
            // A tombstoned key outlives one owner's cancel: withdrawing one
            // claim cannot disprove the other, and dropping the record would
            // let a later join adopt whatever is re-minted under the key.
            if detached.collided {
                return true;
            }
            let selected_owner = detached.owner == Some((process, session));
            !(selected_owner
                && (detached.pending.meta.semantics.operations & cancel_operation_mask(flags) != 0
                    || direct_cancel_flag(detached.pending.meta.semantics.direct) & flags != 0
                    || (detached.pending.meta.semantics.lifecycle == lifecycle::FIND_INIT
                        && flags & CKF_FIND_OBJECTS != 0)))
        });
    }
}

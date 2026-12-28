//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/state.rs

use super::*;
use crate::library_run::Refusal;

impl ModelState {
    pub(super) fn apply_begin(&mut self, token: CallToken) {
        let call = &self.pending[&token];
        let state = &self.domains[&call.domain];
        let qualified = state.bootstrap.is_some_and(|b| call.begin >= b);
        let mut snapshot = Snapshot {
            qualified,
            generation: state.generation,
            ..EMPTY_SNAPSHOT
        };
        if qualified {
            snapshot.session = call
                .session_handle()
                .and_then(|h| state.live_sessions.get(&h).copied());
            for (index, input) in call.inputs.iter().enumerate() {
                snapshot.inputs[index] = match input {
                    HandleInput::Absent => OriginState::Absent,
                    HandleInput::Unreadable => OriginState::Unproven(ObjectGap::UnprovenInput),
                    HandleInput::Value(h) => match snapshot.session {
                        Some(s) => match state.bindings.get(&(s, *h)) {
                            Some(Binding::View(id)) => OriginState::Settled(*id),
                            Some(Binding::Tombstone) => {
                                OriginState::Unproven(ObjectGap::DependencyBroken)
                            }
                            None => OriginState::Deferred,
                        },
                        None => OriginState::Deferred,
                    },
                };
            }
        }
        let call = self.pending.get_mut(&token).expect("pending call");
        call.snapshot = snapshot;
        call.begin_applied = true;
    }

    pub(super) fn apply_end(
        &mut self,
        token: CallToken,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        let call = {
            let call = self.pending.get_mut(&token).expect("pending call");
            call.end_applied = true;
            call.clone()
        };
        let completion = call.completion.clone().expect("applied completion");
        let outcome = return_class(call.function, completion.rv, completion.malformed);
        let rv = CkRv(completion.rv);

        if self.belongs_to_earlier_run(&call) {
            // Another thread's call was open while the library ended or
            // started. Its answer, also "not initialized", says nothing about
            // the objects of this run.
            if call.outcome() == Some(Outcome::Ok) {
                let run = &mut self.domains.get_mut(&call.domain).expect("domain").run;
                if call.is_finalize() {
                    run.late_end_returned();
                } else if call.kind == CallKind::Lifecycle(lifecycle::CRYPTOKI_INITIALIZE) {
                    run.late_start_returned();
                }
            }
            return;
        }
        // The module was finalized by a call this capture never saw. Like
        // the removal escalations below, this only retires, ends or
        // contradicts, so it applies even to an unqualified end.
        if call.told_not_initialized() {
            let state = &self.domains[&call.domain];
            if state.stopped
                || state
                    .run
                    .an_end_runs(&self.open_at_end_of(&call, lifecycle::FINALIZE))
                || state
                    .run
                    .a_start_runs(&self.open_at_end_of(&call, lifecycle::CRYPTOKI_INITIALIZE))
            {
                // The `C_Finalize` was seen, or the library stood still until a
                // start that is still open: this is the answer to expect.
                return;
            }
            self.contradict(
                call.domain,
                ObjectGap::UnseenFinalize,
                None,
                effects,
                ledger,
            );
            return;
        }
        self.note_running(&call, &completion, outcome);
        // P4 Initialize era rule. Qualification here
        // is journal/seal qualification — a matched BEGIN/END pair with
        // owned cuts settled through a consistent prefix — not model
        // bootstrap qualification, which by construction cannot precede
        // a first mint (P4-M1). The arm therefore runs outside the
        // qualified gate below, like the escalation above. No generic
        // removal escalation follows: a failed Initialize leaves
        // provider state unchanged (symmetric to failed Finalize), so
        // errors must not retire scope.
        if call.kind == CallKind::Lifecycle(lifecycle::CRYPTOKI_INITIALIZE) {
            self.apply_initialize_era(&call, &completion, outcome, effects, ledger);
            return;
        }
        let scope = self.call_scope(&call);

        // A proof void after this call's begin replay rejects its snapshot,
        // even when a newer bootstrap is in force.
        if !call.snapshot.qualified
            || call.snapshot.generation != self.domains[&call.domain].generation
        {
            self.gap_effect(effects, ObjectGap::BootstrapUnproven);
        } else if !self.apply_qualified_end(token, &call, &completion, outcome, effects, ledger) {
            return;
        }

        // Removal/corruption returns reach beyond the call itself.
        if completion.malformed
            || call.kind == CallKind::Lifecycle(lifecycle::FINALIZE)
            || self.domains[&call.domain].ended.is_some()
        {
            return;
        }
        if rv == CkRv::DEVICE_REMOVED || rv == CkRv::TOKEN_NOT_PRESENT || rv == CkRv::DEVICE_ERROR {
            self.end_scope_sessions(call.domain, scope, ObjectGap::DeviceLoss, effects);
        } else if rv == CkRv::GENERAL_ERROR {
            self.retire_scope(call.domain, scope, ObjectGap::AmbiguousOutcome, effects);
        }
        // Device-loss escalation above may dispose sessions; flush their
        // queued releases so no dead charge denies later admissions.
        self.flush_deferred_releases(ledger);
    }

    /// Whether the call says nothing about the present run of the library
    /// ([`LibraryRun`](crate::library_run::LibraryRun)). A `C_Initialize` is
    /// judged by its return, and so is a `C_Finalize` that may have ended it.
    pub(super) fn belongs_to_earlier_run(&self, call: &PendingCall) -> bool {
        let run = &self.domains[&call.domain].run;
        let told = call.told_not_initialized();
        if call.kind == CallKind::Lifecycle(lifecycle::CRYPTOKI_INITIALIZE) {
            call.outcome() == Some(Outcome::Ok) && run.start_is_late(call.begin)
        } else if call.is_finalize() && !told {
            run.end_is_late(call.begin)
        } else {
            run.is_over_for(call.begin, told.then_some(Refusal::Library), None)
        }
    }

    /// Where the calls of this kind began that succeed but have not returned when
    /// this call ends: the library may be ended or started already. The replay
    /// waits for open calls, so their outcome is known here.
    fn open_at_end_of(&self, call: &PendingCall, kind: u8) -> Vec<u64> {
        let Some(at) = call.end_cut() else {
            return Vec::new();
        };
        let calls = self.domain_calls(call.domain);
        let calls = calls.iter().map(|token| &self.pending[token]);
        let open = calls.filter(|other| {
            other.kind == CallKind::Lifecycle(kind)
                && other.begin < at
                && other.end_cut().is_some_and(|end| end > at)
                && other.outcome() == Some(Outcome::Ok)
        });
        open.map(|other| other.begin).collect()
    }

    /// An answer that only a running library gives, whether or not the call is
    /// proven. A `C_Initialize` from before the `C_Finalize` may have been told
    /// "already initialized" before it too; its OK can only come after it.
    fn note_running(&mut self, call: &PendingCall, completion: &Completion, outcome: Outcome) {
        let state = self.domains.get_mut(&call.domain).expect("domain");
        let already = !completion.malformed
            && CkRv(completion.rv) == CkRv::CRYPTOKI_ALREADY_INITIALIZED
            && !state.run.is_over_for(call.begin, None, None);
        if already || outcome.success_like() || outcome == Outcome::Pending {
            state.stopped = false;
        }
    }

    /// P4 Initialize era rule (merged P4-M1…M6).
    /// Exactly one qualified `CKR_OK` mints one never-reused
    /// initialization era; everything else mints nothing. The entry
    /// session word is never read as a session (P4-M2, ARG_NONE), so
    /// no session is resolved and no input ever joins here.
    ///
    /// Initialization state is separate from journal/bootstrap
    /// qualification: a birth bootstrap (installed before the first
    /// call of an ordinary attested seal) is not evidence a previous
    /// Initialize succeeded. The first mint requires the call's own
    /// qualified begin snapshot under independent original custody
    /// (P4-M1/M3); success itself is never journal authority (P4-M3–M5).
    /// A genuine second success on the live era contradicts; a voided
    /// domain (generation != 0) mints nothing and needs a new sealed
    /// era domain. No new gap or effect vocabulary: the mint is proven
    /// by follow-on qualification, contradiction reuses
    /// `UnseenFinalize` (H9 v2 discipline).
    pub(super) fn apply_initialize_era(
        &mut self,
        call: &PendingCall,
        completion: &Completion,
        outcome: Outcome,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        // P4-M4, carved out before everything: ALREADY_INITIALIZED
        // confirms initialized state consistent with the live era — a
        // benign no-op (no mint, no end, no void, no contradiction),
        // whatever the domain state.
        if !completion.malformed && CkRv(completion.rv) == CkRv::CRYPTOKI_ALREADY_INITIALIZED {
            return;
        }
        // P4-M4: every other non-OK return — errors, PENDING
        // (Initialize is synchronous), malformed completions (which
        // classify Ambiguous) — mints nothing and disturbs nothing.
        if outcome != Outcome::Ok {
            return;
        }
        let domain = call.domain;
        let state = &self.domains[&domain];
        // Ended domains never resurrect (producer contract): no mint,
        // no clear, no re-bootstrap. Unreachable through begin/settle
        // (begins on ended domains are refused; end_domain releases
        // in-flight tickets to StaleToken), but the guard documents
        // the M3 terminal-era invariant.
        if state.ended.is_some() {
            return;
        }
        self.note_start(call, completion.cut, effects, ledger);
        let state = &self.domains[&domain];
        if state.generation != 0 {
            // Proof voided after activity (loss, ambiguity or
            // contradiction): M4 mints nothing on loss or ambiguity.
            // Checked before the live-era arm so a voided mint never
            // re-contradicts. Recovery needs a new sealed era domain
            // (P4-M5).
            return;
        }
        if state.initialized {
            // P4-M5: a non-malformed OK while the era is live
            // contradicts, qualified or not — a conforming provider
            // answers ALREADY there, so OK evidences an unseen
            // Finalize or a nonconforming provider (a pre-bootstrap
            // straddler OK voids on unproven evidence, fail-closed),
            // and joins published since the unseen boundary cannot be
            // located (a clean end_domain would leave them Valid).
            self.contradict(domain, ObjectGap::UnseenFinalize, None, effects, ledger);
            return;
        }
        if !call.snapshot.qualified || call.snapshot.generation != state.generation {
            // Unqualified success mints nothing: success itself is not
            // journal authority (P4-M3–M5). The first era needs the
            // call's own qualified begin under independent original
            // custody (birth bootstrap, consistent prefix).
            return;
        }
        // P4-M3 mint: held, never initialized, never voided
        // (generation 0), not ended, with a qualified begin. The era
        // anchor is the Initialize return cut: later begins qualify,
        // while pre-split snapshots (begin below the anchor) can never
        // publish across it.
        let cut = completion.cut;
        if state.fence_floor.is_some_and(|floor| cut <= floor) {
            // Uncertainty at or above the boundary: M4 mints nothing.
            return;
        }
        // A call that is still open keeps its end, which changes nothing
        // ([`Self::belongs_to_earlier_run`]): the reader waits for the end of
        // every call it was told of.
        let state = self.domains.get_mut(&domain).expect("domain");
        state.bootstrap = Some(cut);
        state.initialized = true;
    }

    /// The library was started, whatever that proves. When it ran before and a
    /// `C_Finalize` is still open, that one has ended the run before: a running
    /// library is not started. Its own return changes nothing any more.
    fn note_start(
        &mut self,
        call: &PendingCall,
        cut: u64,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        let run = &self.domains[&call.domain].run;
        let ended = run.runs() && run.an_end_runs(&self.open_at_end_of(call, lifecycle::FINALIZE));
        if ended {
            self.end_run(call.domain, cut, effects, ledger);
        }
        let state = self.domains.get_mut(&call.domain).expect("domain");
        if ended {
            state.run.restarted(cut);
        } else {
            // Only a call that begins after the return is proven to be of
            // this run, so the model does not use the beginning.
            state.run.started(cut, cut);
        }
    }

    /// Joins and actions of a qualified end. Returns false when the call
    /// was a null-mechanism cancel (no further escalation applies).
    pub(super) fn apply_qualified_end(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        completion: &Completion,
        outcome: Outcome,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> bool {
        // Init null-mechanism cancellation precedes object association.
        if outcome == Outcome::Ok
            && is_null_cancel_init(call.function)
            && let Some(reason) =
                null_mechanism_gap(call.entry_mechanism, completion.return_mechanism)
        {
            if reason == ObjectGap::NullMechanismCancel {
                self.gap(reason);
            } else {
                self.unresolved(effects, token, reason);
            }
            return false;
        }
        self.apply_action(token, call, outcome, effects, ledger);
        true
    }

    /// The slot scope a call may have acted on: its entry session's scope,
    /// its own slot argument for session-less calls, otherwise unknown.
    pub(super) fn call_scope(&self, call: &PendingCall) -> SlotScope {
        let session = call.snapshot.session.or_else(|| {
            call.session_handle()
                .and_then(|h| self.domains[&call.domain].live_sessions.get(&h).copied())
        });
        match (session, call.session) {
            (Some(s), _) => self.session_scope(Some(s)),
            (None, HandleInput::Absent) => call.scope,
            (None, _) => SlotScope::Unknown,
        }
    }

    pub(super) fn apply_action(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        outcome: Outcome,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        let (interference, metadata_interference) = self.interference(token);

        let session = match self.resolve_session(token, call, outcome, effects) {
            SessionRes::Live(s) => Some(s),
            SessionRes::NoSession => None,
            SessionRes::Unknown(scope) => {
                // The acting session is unknown: a boundary that may have
                // taken effect widens over every compatible view.
                if outcome.may_affect() {
                    self.widen_unknown_session(call, scope, effects);
                }
                // 6.07b F3: an Unknown-session PENDING origin mints the
                // effect with no frozen inputs (no record is stored:
                // no incarnation key exists). Permanently unknown.
                if outcome == Outcome::Pending && matches!(call.kind, CallKind::Object(_)) {
                    self.mint_deferred(token, call, None, interference, effects, ledger);
                }
                return;
            }
        };

        if outcome == Outcome::SessionInvalid
            && let Some(s) = session
            && call.kind != CallKind::Lifecycle(lifecycle::CLOSE_SESSION)
        {
            self.close_session(s, Some(ObjectGap::SessionContradiction), None, effects);
            self.flush_deferred_releases(ledger);
            return;
        }

        // 6.07b: a PENDING object END freezes its origin BEFORE the
        // action arm runs (destroy-PENDING retires its target below;
        // joins evaluate pre-mutation, like the Ok path).
        if outcome == Outcome::Pending && matches!(call.kind, CallKind::Object(_)) {
            // F3: only a snapshot-proven Live session freezes inputs —
            // a FirstObserved incarnation never qualifies (a session
            // bound after entry never joins retroactively).
            let live = session.filter(|s| {
                call.snapshot.session == Some(*s)
                    && self
                        .sessions
                        .get(s)
                        .is_some_and(|record| record.state == SessionState::Live)
            });
            self.mint_deferred(token, call, live, interference, effects, ledger);
        }

        match call.kind {
            CallKind::Object(action) => {
                if let Some(family) = creation_family(action) {
                    self.apply_creation(
                        token,
                        call,
                        family,
                        outcome,
                        session,
                        interference,
                        effects,
                    );
                } else {
                    match action {
                        ObjectAction::Destroy => {
                            self.apply_destroy(token, call, outcome, session, interference, effects)
                        }
                        ObjectAction::Find => {
                            self.apply_find(token, call, outcome, session, interference, effects)
                        }
                        ObjectAction::GetAttributes => self.apply_access(
                            token,
                            call,
                            outcome,
                            session,
                            interference,
                            Some(metadata_interference),
                            effects,
                        ),
                        ObjectAction::SetAttributes => self.apply_set_attributes(
                            token,
                            call,
                            outcome,
                            session,
                            interference,
                            effects,
                        ),
                        _ => self.apply_access(
                            token,
                            call,
                            outcome,
                            session,
                            interference,
                            None,
                            effects,
                        ),
                    }
                }
            }
            CallKind::Lifecycle(action) => match action {
                lifecycle::OPEN_SESSION => self.apply_open(token, call, outcome, effects),
                lifecycle::CLOSE_SESSION => {
                    self.apply_close(token, call, outcome, session, interference, effects)
                }
                lifecycle::CLOSE_ALL_SESSIONS => {
                    self.apply_close_all(token, call, outcome, effects)
                }
                lifecycle::LOGOUT => self.apply_logout(call, outcome, session, effects),
                lifecycle::FINALIZE => self.apply_finalize(call, outcome, effects, ledger),
                lifecycle::SESSION_CANCEL => self.apply_cancel(outcome, session),
                _ => {}
            },
            // Neutral terminals apply no object effect: ordering, overlap
            // and loss participation only. Session resolution above still
            // runs, so an invalid acting session stays conservative.
            CallKind::Neutral => {}
        }
        // Close, close-all, creation-overflow, open-reuse and session-cancel
        // arms above may dispose sessions; flush their queued releases
        // before returning.
        self.flush_deferred_releases(ledger);
    }

    /// Boundary effects of a call whose acting session is not known.
    pub(super) fn widen_unknown_session(
        &mut self,
        call: &PendingCall,
        scope: SlotScope,
        effects: &mut ObjectEffects,
    ) {
        match call.kind {
            CallKind::Object(ObjectAction::Destroy) => self.retire_aliases(
                call.domain,
                None,
                scope,
                None,
                ObjectGap::DestroyAlias,
                effects,
            ),
            CallKind::Object(ObjectAction::SetAttributes) => {
                for id in self.live_views(call.domain) {
                    if self
                        .session_scope(Some(self.objects[&id].session))
                        .compatible(scope)
                    {
                        self.invalidate_metadata(id, ObjectGap::MetadataUncertain, effects);
                    }
                }
            }
            CallKind::Lifecycle(lifecycle::CLOSE_SESSION) => self.close_other_views(
                call.domain,
                None,
                scope,
                false,
                ObjectGap::CloseUncertain,
                effects,
            ),
            CallKind::Lifecycle(lifecycle::LOGOUT) => {
                self.retire_scope(call.domain, scope, ObjectGap::LogoutUncertain, effects)
            }
            _ => {}
        }
    }
}

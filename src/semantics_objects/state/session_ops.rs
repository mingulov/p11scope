//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/state.rs

use super::*;

impl ModelState {
    // -----------------------------------------------------------------------
    // lifecycle
    // -----------------------------------------------------------------------

    pub(super) fn apply_open(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        outcome: Outcome,
        effects: &mut ObjectEffects,
    ) {
        if outcome != Outcome::Ok {
            if outcome.may_affect() {
                self.unresolved(effects, token, ObjectGap::AmbiguousOutcome);
            }
            return;
        }
        let completion = call.completion.as_ref().expect("completion");
        let HandleInput::Value(handle) = completion.session_out else {
            self.unresolved(effects, token, ObjectGap::OutputUnreadable);
            return;
        };
        if let Some(old) = self.domains[&call.domain]
            .live_sessions
            .get(&handle)
            .copied()
        {
            self.close_session(old, Some(ObjectGap::HandleReuse), None, effects);
        }
        match self.alloc_session(call.domain, handle, SessionOrigin::Opened, call.scope) {
            Ok(session) => effects.push(ObjectEffect::SessionOpened {
                call: token,
                session,
            }),
            Err(reason) => self.unresolved(effects, token, reason),
        }
    }

    /// End `s` and apply the close-scope rule to compatible views. Only a
    /// definite close (`uncertain == None`, with its call) proves destruction.
    pub(super) fn close_session(
        &mut self,
        s: SessionIncarnation,
        uncertain: Option<ObjectGap>,
        call: Option<CallToken>,
        effects: &mut ObjectEffects,
    ) {
        let Some(record) = self.sessions.get(&s) else {
            return;
        };
        if record.state != SessionState::Live {
            return;
        }
        let (domain, scope) = (record.domain, record.scope);
        self.end_own_views(s, uncertain, call, effects);
        let end = match uncertain {
            None => SessionEnd::Closed,
            Some(reason) => SessionEnd::Uncertain(reason),
        };
        self.end_session(s, end, effects);
        self.close_other_views(
            domain,
            Some(s),
            scope,
            uncertain.is_none(),
            ObjectGap::CloseUncertain,
            effects,
        );
    }

    /// The closing session's own views: creator plus established
    /// token=false proves session-object destruction; otherwise access ends
    /// (or continuity is uncertain for an uncertain close).
    pub(super) fn end_own_views(
        &mut self,
        s: SessionIncarnation,
        uncertain: Option<ObjectGap>,
        call: Option<CallToken>,
        effects: &mut ObjectEffects,
    ) {
        let domain = self.sessions[&s].domain;
        for (_, binding) in self.session_bindings(domain, s) {
            let Binding::View(id) = binding else {
                continue;
            };
            let view = &self.objects[&id];
            match (uncertain, call) {
                (None, Some(call)) if view.creator == Some(s) && view.token_false() => {
                    self.destroy_view(call, id, effects);
                }
                (None, _) => {
                    self.end_view(id, Lifetime::AccessEnded(ObjectGap::SessionClosed), effects)
                }
                (Some(reason), _) => self.end_view(id, Lifetime::Retired(reason), effects),
            }
        }
    }

    /// Other sessions' possibly affected views: retire uncertain unless this
    /// definite close leaves them exempt (established token=true, or created
    /// in their own session).
    pub(super) fn close_other_views(
        &mut self,
        domain: ObjectDomain,
        closed: Option<SessionIncarnation>,
        scope: SlotScope,
        definite: bool,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
    ) {
        for id in self.live_views(domain) {
            let view = &self.objects[&id];
            if Some(view.session) == closed {
                continue;
            }
            if !self.session_scope(Some(view.session)).compatible(scope) {
                continue;
            }
            let exempt = definite && (view.token_true() || view.creator == Some(view.session));
            if !exempt {
                self.end_view(id, Lifetime::Retired(reason), effects);
            }
        }
    }

    pub(super) fn apply_close(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        outcome: Outcome,
        session: Option<SessionIncarnation>,
        interference: Option<ObjectGap>,
        effects: &mut ObjectEffects,
    ) {
        let uncertain = match outcome {
            Outcome::Failed | Outcome::InvalidHandle => return,
            Outcome::Ok | Outcome::Partial => interference,
            Outcome::SessionInvalid => Some(ObjectGap::SessionContradiction),
            Outcome::Pending | Outcome::Ambiguous => Some(ObjectGap::AmbiguousOutcome),
        };
        match session {
            Some(s) => self.close_session(s, uncertain, Some(token), effects),
            None => {
                // An unknown session may have closed: its scope is unknown.
                if outcome.may_affect() {
                    self.widen_unknown_session(call, SlotScope::Unknown, effects);
                }
            }
        }
    }

    pub(super) fn apply_close_all(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        outcome: Outcome,
        effects: &mut ObjectEffects,
    ) {
        if !outcome.may_affect() {
            return;
        }
        let definite = outcome == Outcome::Ok;
        let live: Vec<SessionIncarnation> = self.domains[&call.domain]
            .live_sessions
            .values()
            .copied()
            .collect();
        for s in live {
            let scope = self.sessions[&s].scope;
            let exact =
                matches!((scope, call.scope), (SlotScope::Known(a), SlotScope::Known(b)) if a == b);
            if definite && exact {
                self.end_own_views(s, None, Some(token), effects);
                self.end_session(s, SessionEnd::Closed, effects);
            } else if scope.compatible(call.scope) {
                for (_, binding) in self.session_bindings(call.domain, s) {
                    if let Binding::View(id) = binding {
                        self.end_view(id, Lifetime::Retired(ObjectGap::CloseAllUncertain), effects);
                    }
                }
                self.end_session(
                    s,
                    SessionEnd::Uncertain(ObjectGap::CloseAllUncertain),
                    effects,
                );
            }
        }
    }

    pub(super) fn apply_logout(
        &mut self,
        call: &PendingCall,
        outcome: Outcome,
        session: Option<SessionIncarnation>,
        effects: &mut ObjectEffects,
    ) {
        if !outcome.may_affect() {
            return;
        }
        let scope = self.session_scope(session);
        self.retire_scope(call.domain, scope, ObjectGap::LogoutUncertain, effects);
    }

    /// `C_SessionCancel` OK ends the acting session's selected
    /// deferred custody, mirroring S1's `clear_selected` pending and
    /// detached retains. The model sees no flags word through sealed
    /// facts, so every OK cancel selects all known operations: a full
    /// cancel agrees exactly, while partial-mask precision and the
    /// failed-cancel flag count await the flags channel. Only OK
    /// clears — anything else, like S1, clears nothing. Silent like
    /// every other deferred disposal; charges release at the trailing
    /// flush.
    pub(super) fn apply_cancel(&mut self, outcome: Outcome, session: Option<SessionIncarnation>) {
        if outcome != Outcome::Ok {
            return;
        }
        let Some(s) = session else {
            return;
        };
        self.dispose_cancelled_deferred(s);
    }

    pub(super) fn apply_finalize(
        &mut self,
        call: &PendingCall,
        outcome: Outcome,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        if !outcome.may_affect() {
            return;
        }
        let reason = ObjectGap::Finalize;
        if outcome != Outcome::Ok {
            // Nobody knows whether the library still runs.
            let lifetime = Lifetime::Retired(ObjectGap::AmbiguousOutcome);
            self.end_views_and_sessions(call.domain, lifetime, reason, effects);
            self.end_domain(call.domain, reason, effects, ledger);
            return;
        }
        // The program may start the library again. The record of its calls has
        // no gap here, so it goes on: only the sessions and objects end, and
        // their handle numbers mean something else afterwards.
        self.end_views_and_sessions(call.domain, Lifetime::AccessEnded(reason), reason, effects);
        // Another thread's call that is not finished yet looked its handles
        // up before this end: it proves nothing about what comes after.
        for other in self.domain_calls(call.domain) {
            let other = self.pending.get_mut(&other).expect("pending call");
            if other.begin_applied && !other.end_applied {
                other.snapshot = EMPTY_SNAPSHOT;
            }
        }
        let cut = call.end_cut().expect("a finished call");
        let state = self.domains.get_mut(&call.domain).expect("domain");
        state.bootstrap = Some(cut);
        state.initialized = false;
        state.finalized = Some(cut);
        state.stopped = true;
        self.flush_deferred_releases(ledger);
    }
}

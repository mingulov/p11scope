//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_edge.rs

use super::*;

impl EdgeSemantics {
    /// Pure retire-scope peek for one staged head during disposal:
    /// returns how the head would retire WITHOUT mutating (no counter
    /// increments, no map changes). `NoOp` means zero-leaf observe
    /// (caller pops for 1, no pre-charge); `Pending` means budgeted
    /// admission + eviction (caller uses
    /// [`Self::start_pending_admission`]); `Bounded` means bounded
    /// observe (caller reserve-checks HEAD_WORST and runs atomically);
    /// `All` means whole-scope retire (caller uses
    /// [`Self::start_budgeted_invalidation`] with Cancelled);
    /// `Subset(scope)` means subset retire (caller uses
    /// [`Self::start_budgeted_retire`]). Shares the pure
    /// gate/descriptor/lifecycle condition helpers with
    /// [`Self::observe_inner`] so the two cannot drift (only the
    /// downgrade-cause counting differs, which the peek correctly
    /// omits). LOGIN/LOGOUT share the synchronous auth scope predicate
    /// ([`Self::auth_retires_slot`]) and resolve their slot from the
    /// live open map (like sync); the caller pre-charges that one
    /// lookup before calling (see the feed's charge-then-classify
    /// helper). Exempt and slot-less logins observe Bounded.
    pub(crate) fn would_retire_scope(&self, call: &SemanticCall) -> RetirePeek {
        if !call.attributable || !call.authorized || !call.unambiguous || call.count_only {
            return RetirePeek::NoOp;
        }
        let descriptor =
            crate::kinds::descriptor(&call.function).unwrap_or(SlotSemantics::COUNT_ONLY);
        if descriptor == SlotSemantics::COUNT_ONLY {
            return RetirePeek::NoOp;
        }
        if call.rv == CkRv::OPERATION_NOT_INITIALIZED.0 {
            return RetirePeek::Bounded;
        }
        if call.rv == CkRv::SESSION_CLOSED.0 || call.rv == CkRv::SESSION_HANDLE_INVALID.0 {
            return RetirePeek::Subset(EdgeRetireScope::Session {
                session: call.session,
                end_unknown: false,
                post: SessionPost::Reconcile,
            });
        }
        if call.rv == CkRv::CRYPTOKI_NOT_INITIALIZED.0 {
            return RetirePeek::All {
                count_reconciliations: true,
            };
        }
        if matches!(
            descriptor.lifecycle,
            x if x == lifecycle::ASYNC_COMPLETE
                || x == lifecycle::ASYNC_GET_ID
                || x == lifecycle::ASYNC_JOIN
        ) {
            return RetirePeek::Bounded;
        }
        if call.rv == CkRv::PENDING.0 {
            return RetirePeek::Pending;
        }
        match descriptor.lifecycle {
            x if x == lifecycle::OPEN_SESSION => {
                if call.rv == CkRv::OK.0 && call.session != SESSION_NONE {
                    RetirePeek::Subset(EdgeRetireScope::Session {
                        session: call.session,
                        end_unknown: true,
                        post: SessionPost::Open { slot: call.slot_id },
                    })
                } else {
                    RetirePeek::Bounded
                }
            }
            x if x == lifecycle::CLOSE_SESSION => {
                if call.rv == CkRv::OK.0 {
                    RetirePeek::Subset(EdgeRetireScope::Session {
                        session: call.session,
                        end_unknown: false,
                        post: SessionPost::Close,
                    })
                } else {
                    RetirePeek::Bounded
                }
            }
            x if x == lifecycle::CLOSE_ALL_SESSIONS => {
                if call.rv == CkRv::OK.0 {
                    RetirePeek::Subset(EdgeRetireScope::Slot {
                        slot: call.slot_id,
                        close_all: true,
                    })
                } else {
                    RetirePeek::Bounded
                }
            }
            x if x == lifecycle::FINALIZE => {
                if call.rv == CkRv::OK.0 {
                    RetirePeek::All {
                        count_reconciliations: false,
                    }
                } else {
                    RetirePeek::Bounded
                }
            }
            x if x == lifecycle::LOGIN || x == lifecycle::LOGOUT => {
                if !Self::auth_retires_slot(call) {
                    return RetirePeek::Bounded;
                }
                #[cfg(test)]
                self.bump_edge_read_for_test();
                match self.open.get(&call.session).copied() {
                    Some(slot) => RetirePeek::Subset(EdgeRetireScope::Slot {
                        slot,
                        close_all: false,
                    }),
                    None => RetirePeek::Bounded,
                }
            }
            x if x == lifecycle::SESSION_CANCEL => {
                let selected = (call.flags & crate::semantics::KNOWN_CANCEL_FLAGS).count_ones();
                if call.rv == CkRv::OK.0
                    || (call.rv == CkRv::OPERATION_CANCEL_FAILED.0 && selected > 1)
                {
                    RetirePeek::Subset(EdgeRetireScope::Selected {
                        session: call.session,
                        flags: call.flags,
                        ambiguous: call.rv == CkRv::OPERATION_CANCEL_FAILED.0 && selected > 1,
                    })
                } else {
                    RetirePeek::Bounded
                }
            }
            x if x == lifecycle::SET_OPERATION_STATE => {
                if call.rv == CkRv::OK.0 {
                    RetirePeek::Subset(EdgeRetireScope::SessionMachines {
                        session: call.session,
                        end_unknown: false,
                    })
                } else {
                    RetirePeek::Bounded
                }
            }
            _ => RetirePeek::Bounded,
        }
    }

    /// Start a resumable budgeted subset retire for one staged head's
    /// scope (see [`Self::would_retire_scope`]). The caller drives
    /// [`Self::poll_retire_step`] with the shared [`LeafBudget`]
    /// until it completes, then finishes the head (pop/count, no
    /// second retire: the synchronous observe's retire arms must NOT
    /// run for this head since the cursor already applied them; the
    /// caller skips observe for retiring heads and only preserves via
    /// the cursor's emitted terminals).
    pub(crate) fn start_budgeted_retire(
        &self,
        scope: EdgeRetireScope,
        origin: &EffectOrigin,
    ) -> EdgeRetireCursor {
        let _ = self.last_seen_ns;
        EdgeRetireCursor {
            scope,
            origin: origin.clone(),
            phase: EdgeRetirePhase::Active,
            active_done_upto: None,
            pending_done_upto: None,
            detached_done_upto: None,
            open_done_upto: None,
            slot_unproven_pass: false,
            changed: false,
            session_had_open: None,
            open_insert_pending: None,
            selected_counted: false,
            pending_active: None,
            pending_pending: None,
            pending_detached: None,
            pending_open: None,
        }
    }

    /// Drive one budgeted subset-retire step through the shared
    /// pre-debit gate. Returns whether the retire completed. On
    /// exhaustion yields WITHOUT advancing past the refused leaf (no
    /// read past the credit). Matching machines emit `Ended` through
    /// `sink` (the disposal tees them into its preserved key-use,
    /// queuing association releases for the same budget). Preserves
    /// terminal reasons and effect order (map order per phase).
    pub(crate) fn poll_retire_step<S: OperationSink>(
        &mut self,
        cursor: &mut EdgeRetireCursor,
        sink: &mut S,
        budget: &mut LeafBudget,
    ) -> bool {
        if let EdgeRetireScope::Selected { flags, .. } = &cursor.scope
            && !cursor.selected_counted
        {
            cursor.selected_counted = true;
            if flags & !crate::semantics::KNOWN_CANCEL_FLAGS != 0 {
                self.evidence.session_cancel_unknown_flags =
                    self.evidence.session_cancel_unknown_flags.saturating_add(1);
            }
        }
        loop {
            match cursor.phase {
                EdgeRetirePhase::Active => {
                    if cursor.pending_active.is_none() {
                        if !budget.try_charge() {
                            return false;
                        }
                        let Some(next) = self.retire_next_active(cursor) else {
                            if matches!(cursor.scope, EdgeRetireScope::SessionMachines { .. }) {
                                self.evidence.operation_state_imports =
                                    self.evidence.operation_state_imports.saturating_add(1);
                                cursor.phase = EdgeRetirePhase::Done;
                                continue;
                            }
                            if matches!(
                                cursor.scope,
                                EdgeRetireScope::Slot {
                                    close_all: true,
                                    ..
                                }
                            ) && !cursor.slot_unproven_pass
                            {
                                cursor.slot_unproven_pass = true;
                                cursor.active_done_upto = None;
                                continue;
                            }
                            cursor.phase = EdgeRetirePhase::Pending;
                            continue;
                        };
                        cursor.pending_active = Some(ActiveVisit {
                            next,
                            decision: None,
                        });
                    }
                    let next = cursor.pending_active.expect("visit retained").next;
                    let decision = match cursor.pending_active.expect("visit retained").decision {
                        Some(decision) => decision,
                        None => {
                            // Slot decisions read the open map
                            // (charged); all others are pure.
                            if matches!(cursor.scope, EdgeRetireScope::Slot { .. })
                                && !budget.try_charge()
                            {
                                return false;
                            }
                            let (session, bit) = next;
                            let decision = self.retire_active_decision(cursor, session, bit);
                            cursor
                                .pending_active
                                .as_mut()
                                .expect("visit retained")
                                .decision = Some(decision);
                            decision
                        }
                    };
                    let (session, bit) = next;
                    match decision {
                        RetireActiveDecision::Skip => {
                            cursor.active_done_upto = Some(next);
                            cursor.pending_active = None;
                            if budget.remaining() == 0 {
                                return false;
                            }
                        }
                        RetireActiveDecision::End(end) => {
                            if !budget.try_charge_n(2) {
                                return false;
                            }
                            cursor.active_done_upto = Some(next);
                            cursor.pending_active = None;
                            cursor.changed = true;
                            #[cfg(test)]
                            {
                                self.bump_edge_read_for_test();
                                self.bump_edge_read_for_test();
                            }
                            let machine = self
                                .active
                                .remove(&next)
                                .expect("retire scan retained its machine");
                            self.release_resource_charge(resources::ACTIVE_MACHINE_CHARGE);
                            match end {
                                EndState::Completed => {
                                    self.completed = self.completed.saturating_add(1);
                                }
                                EndState::Cancelled => {
                                    self.cancelled = self.cancelled.saturating_add(1);
                                }
                                EndState::Failed => {
                                    self.failed = self.failed.saturating_add(1);
                                }
                                EndState::Unknown => {
                                    self.unknown = self.unknown.saturating_add(1);
                                }
                            }
                            if S::WANTS_EFFECTS {
                                sink.emit(OperationEffect::Ended {
                                    id: OperationId(machine.generation),
                                    category: Self::category_name(bit),
                                    outcome: end.outcome(),
                                    origin: cursor.origin.clone(),
                                    length: None,
                                    corroboration: None,
                                });
                            }
                            let _ = session;
                            if budget.remaining() == 0 {
                                return false;
                            }
                        }
                    }
                }
                EdgeRetirePhase::Pending => {
                    if cursor.pending_pending.is_none() {
                        if matches!(cursor.scope, EdgeRetireScope::SessionMachines { .. }) {
                            cursor.phase = EdgeRetirePhase::Detached;
                            continue;
                        }
                        if !budget.try_charge() {
                            return false;
                        }
                        let Some(next) = self.retire_next_pending(cursor) else {
                            cursor.phase = EdgeRetirePhase::Detached;
                            continue;
                        };
                        // Session decisions are pure (always doomed);
                        // Slot/Selected decisions read below.
                        let doomed = if matches!(cursor.scope, EdgeRetireScope::Session { .. }) {
                            Some(true)
                        } else {
                            None
                        };
                        cursor.pending_pending = Some((next, doomed));
                    }
                    let (next, doomed) = cursor.pending_pending.expect("visit retained");
                    let doomed = match doomed {
                        Some(doomed) => doomed,
                        None => {
                            if !budget.try_charge() {
                                return false;
                            }
                            let doomed = self.retire_pending_doomed(cursor, &next);
                            cursor.pending_pending = Some((next, Some(doomed)));
                            doomed
                        }
                    };
                    if doomed {
                        if !budget.try_charge() {
                            return false;
                        }
                        #[cfg(test)]
                        self.bump_edge_read_for_test();
                        self.pending.remove(&next);
                        cursor.changed = true;
                    }
                    cursor.pending_done_upto = Some(next);
                    cursor.pending_pending = None;
                    if budget.remaining() == 0 {
                        return false;
                    }
                }
                EdgeRetirePhase::Detached => {
                    if self.detached.is_empty()
                        || matches!(cursor.scope, EdgeRetireScope::SessionMachines { .. })
                    {
                        if matches!(
                            cursor.scope,
                            EdgeRetireScope::Slot {
                                close_all: false,
                                ..
                            }
                        ) {
                            if cursor.changed {
                                self.evidence.auth_state_ambiguities =
                                    self.evidence.auth_state_ambiguities.saturating_add(1);
                            }
                            cursor.phase = EdgeRetirePhase::Done;
                        } else {
                            cursor.phase = EdgeRetirePhase::Open;
                        }
                        continue;
                    }
                    if cursor.pending_detached.is_none() {
                        if !budget.try_charge() {
                            return false;
                        }
                        let Some(next) = self.retire_next_detached(cursor) else {
                            if matches!(
                                cursor.scope,
                                EdgeRetireScope::Slot {
                                    close_all: false,
                                    ..
                                }
                            ) {
                                if cursor.changed {
                                    self.evidence.auth_state_ambiguities =
                                        self.evidence.auth_state_ambiguities.saturating_add(1);
                                }
                                cursor.phase = EdgeRetirePhase::Done;
                            } else {
                                cursor.phase = EdgeRetirePhase::Open;
                            }
                            continue;
                        };
                        cursor.pending_detached = Some(DetachedVisit {
                            next,
                            stage: DetachedVisitStage::NeedValue,
                        });
                    }
                    let visit = cursor.pending_detached.expect("visit retained");
                    match visit.stage {
                        DetachedVisitStage::NeedValue => {
                            if !budget.try_charge() {
                                return false;
                            }
                            #[cfg(test)]
                            self.bump_edge_read_for_test();
                            let id = self
                                .detached
                                .get(&visit.next)
                                .expect("retire scan retained");
                            let owner = id.owner;
                            let function = id.call.function.clone();
                            match Self::detached_preliminary_action(&cursor.scope, owner, &function)
                            {
                                DetachedPreliminaryAction::Done(action) => {
                                    cursor.pending_detached = Some(DetachedVisit {
                                        next: visit.next,
                                        stage: DetachedVisitStage::Ready { action },
                                    });
                                }
                                DetachedPreliminaryAction::NeedOpen { owner } => {
                                    cursor.pending_detached = Some(DetachedVisit {
                                        next: visit.next,
                                        stage: DetachedVisitStage::NeedOpen { owner },
                                    });
                                }
                            }
                        }
                        DetachedVisitStage::NeedOpen { owner } => {
                            if !budget.try_charge() {
                                return false;
                            }
                            #[cfg(test)]
                            self.bump_edge_read_for_test();
                            let open = self.open.get(&owner).copied();
                            let action = Self::detached_slot_action(&cursor.scope, open);
                            cursor.pending_detached = Some(DetachedVisit {
                                next: visit.next,
                                stage: DetachedVisitStage::Ready { action },
                            });
                        }
                        DetachedVisitStage::Ready { action } => {
                            match action {
                                RetireDetachedAction::Float => {
                                    if !budget.try_charge() {
                                        return false;
                                    }
                                    #[cfg(test)]
                                    self.bump_edge_read_for_test();
                                    if let Some(id) = self.detached.get_mut(&visit.next) {
                                        id.owner = None;
                                        cursor.changed = true;
                                    }
                                }
                                RetireDetachedAction::Drop => {
                                    if !budget.try_charge() {
                                        return false;
                                    }
                                    #[cfg(test)]
                                    self.bump_edge_read_for_test();
                                    self.detached.remove(&visit.next);
                                    cursor.changed = true;
                                }
                                RetireDetachedAction::Keep => {}
                            }
                            cursor.detached_done_upto = Some(visit.next);
                            cursor.pending_detached = None;
                            if budget.remaining() == 0 {
                                return false;
                            }
                        }
                    }
                }
                EdgeRetirePhase::Open => match cursor.scope.clone() {
                    EdgeRetireScope::Session { session, post, .. } => {
                        if cursor.open_insert_pending.is_none() && cursor.session_had_open.is_none()
                        {
                            if !budget.try_charge() {
                                return false;
                            }
                            #[cfg(test)]
                            self.bump_edge_read_for_test();
                            let had = self.open.remove(&session).is_some();
                            if had {
                                self.release_resource_charge(resources::OPEN_BINDING_CHARGE);
                                cursor.changed = true;
                            }
                            cursor.session_had_open = Some(had);
                            if let SessionPost::Open { slot } = post {
                                cursor.open_insert_pending = Some((session, slot));
                            }
                        }
                        if let Some((ins_session, ins_slot)) = cursor.open_insert_pending {
                            if !budget.try_charge() {
                                return false;
                            }
                            #[cfg(test)]
                            self.bump_edge_read_for_test();
                            // One entry lookup (charged above) covers
                            // the occupancy check and the insert; the
                            // length pre-read is free metadata. Each arm
                            // retains exactly like
                            // `retain_resource_charge` (split + absorb
                            // through disjoint field borrows, since the
                            // entry holds the map).
                            let full = self.open.len() >= MAX_EDGE_SESSIONS;
                            use std::collections::btree_map::Entry;
                            match self.open.entry(ins_session) {
                                Entry::Occupied(mut slot) => {
                                    if let Some(prepared) = self.resource_transition.as_mut() {
                                        let lease = prepared
                                            .reservation
                                            .split(resources::OPEN_BINDING_CHARGE);
                                        self.resource_owner
                                            .as_mut()
                                            .expect("admitted owner")
                                            .absorb(lease);
                                    }
                                    slot.insert(ins_slot);
                                }
                                Entry::Vacant(slot) => {
                                    if full {
                                        self.dropped = self.dropped.saturating_add(1);
                                    } else {
                                        if let Some(prepared) = self.resource_transition.as_mut() {
                                            let lease = prepared
                                                .reservation
                                                .split(resources::OPEN_BINDING_CHARGE);
                                            self.resource_owner
                                                .as_mut()
                                                .expect("admitted owner")
                                                .absorb(lease);
                                        }
                                        slot.insert(ins_slot);
                                    }
                                }
                            }
                            cursor.open_insert_pending = None;
                        }
                        match post {
                            SessionPost::Close => {
                                if cursor.session_had_open == Some(false) {
                                    self.evidence.unmatched_closes =
                                        self.evidence.unmatched_closes.saturating_add(1);
                                }
                            }
                            SessionPost::Reconcile => {
                                if cursor.changed {
                                    self.evidence.state_reconciliations =
                                        self.evidence.state_reconciliations.saturating_add(1);
                                }
                            }
                            SessionPost::Open { .. } => {
                                if cursor.changed {
                                    self.evidence.state_reconciliations =
                                        self.evidence.state_reconciliations.saturating_add(1);
                                }
                            }
                        }
                        cursor.phase = EdgeRetirePhase::Done;
                    }
                    EdgeRetireScope::SessionMachines { .. } => {
                        cursor.phase = EdgeRetirePhase::Done;
                    }
                    EdgeRetireScope::Selected { ambiguous, .. } => {
                        if ambiguous {
                            self.evidence.session_cancel_ambiguities =
                                self.evidence.session_cancel_ambiguities.saturating_add(1);
                        }
                        cursor.phase = EdgeRetirePhase::Done;
                    }
                    EdgeRetireScope::Slot { slot, close_all } => {
                        if !close_all {
                            cursor.phase = EdgeRetirePhase::Done;
                            continue;
                        }
                        if cursor.pending_open.is_none() {
                            if !budget.try_charge() {
                                return false;
                            }
                            let Some(next) = self.retire_next_open(cursor) else {
                                cursor.phase = EdgeRetirePhase::Done;
                                continue;
                            };
                            cursor.pending_open = Some(next);
                        }
                        let (session, owner) = cursor.pending_open.expect("visit retained");
                        if owner == slot {
                            if !budget.try_charge() {
                                return false;
                            }
                            #[cfg(test)]
                            self.bump_edge_read_for_test();
                            self.open.remove(&session);
                            self.release_resource_charge(resources::OPEN_BINDING_CHARGE);
                            cursor.changed = true;
                        }
                        cursor.open_done_upto = Some(session);
                        cursor.pending_open = None;
                        if budget.remaining() == 0 {
                            return false;
                        }
                    }
                },
                EdgeRetirePhase::Done => {
                    return true;
                }
            }
        }
    }

    /// Next active key for the retire scan: session ranges seek
    /// directly (only the session's keys are visited); slot scopes
    /// scan all with a per-session predicate.
    pub(super) fn retire_next_active(&self, cursor: &EdgeRetireCursor) -> Option<(u64, u16)> {
        #[cfg(test)]
        self.bump_edge_read_for_test();
        use std::ops::Bound::{Excluded, Included, Unbounded};
        match &cursor.scope {
            EdgeRetireScope::Session { session, .. }
            | EdgeRetireScope::SessionMachines { session, .. } => match cursor.active_done_upto {
                None => self
                    .active
                    .range((*session, 0)..=(*session, u16::MAX))
                    .next()
                    .map(|(key, _)| *key),
                Some(done) => self
                    .active
                    .range((Excluded(done), Included((*session, u16::MAX))))
                    .next()
                    .map(|(key, _)| *key),
            },
            EdgeRetireScope::Selected { session, .. } => match cursor.active_done_upto {
                None => self
                    .active
                    .range((*session, 0)..=(*session, u16::MAX))
                    .next()
                    .map(|(key, _)| *key),
                Some(done) => self
                    .active
                    .range((Excluded(done), Included((*session, u16::MAX))))
                    .next()
                    .map(|(key, _)| *key),
            },
            EdgeRetireScope::Slot { .. } => match cursor.active_done_upto {
                None => self.active.keys().next().copied(),
                Some(done) => self
                    .active
                    .range((Excluded(done), Unbounded))
                    .next()
                    .map(|(key, _)| *key),
            },
        }
    }

    /// Whether the scanned active machine ends (and how) or is
    /// skipped (still visited, 1 leaf).
    pub(super) fn retire_active_decision(
        &self,
        cursor: &EdgeRetireCursor,
        session: u64,
        bit: u16,
    ) -> RetireActiveDecision {
        match &cursor.scope {
            EdgeRetireScope::Session { end_unknown, .. }
            | EdgeRetireScope::SessionMachines { end_unknown, .. } => {
                RetireActiveDecision::End(if *end_unknown {
                    EndState::Unknown
                } else {
                    EndState::Cancelled
                })
            }
            EdgeRetireScope::Slot { slot, close_all } => {
                #[cfg(test)]
                self.bump_edge_read_for_test();
                if *close_all && cursor.slot_unproven_pass {
                    match self.open.get(&session) {
                        None => RetireActiveDecision::End(EndState::Unknown),
                        Some(_) => RetireActiveDecision::Skip,
                    }
                } else {
                    match self.open.get(&session) {
                        Some(owner) if owner == slot => {
                            RetireActiveDecision::End(EndState::Cancelled)
                        }
                        _ => RetireActiveDecision::Skip,
                    }
                }
            }
            EdgeRetireScope::Selected { flags, .. } => {
                let mask = cancel_operation_mask(*flags);
                if mask & bit != 0 {
                    RetireActiveDecision::End(EndState::Cancelled)
                } else {
                    RetireActiveDecision::Skip
                }
            }
        }
    }

    /// Next pending key for the retire scan.
    pub(super) fn retire_next_pending(&self, cursor: &EdgeRetireCursor) -> Option<(u64, u32)> {
        #[cfg(test)]
        self.bump_edge_read_for_test();
        use std::ops::Bound::{Excluded, Included, Unbounded};
        match &cursor.scope {
            EdgeRetireScope::Session { session, .. }
            | EdgeRetireScope::Selected { session, .. } => match cursor.pending_done_upto {
                None => self
                    .pending
                    .range((*session, 0)..=(*session, u32::MAX))
                    .next()
                    .map(|(key, _)| *key),
                Some(done) => self
                    .pending
                    .range((Excluded(done), Included((*session, u32::MAX))))
                    .next()
                    .map(|(key, _)| *key),
            },
            EdgeRetireScope::SessionMachines { .. } => None,
            EdgeRetireScope::Slot { .. } => match cursor.pending_done_upto {
                None => self.pending.keys().next().copied(),
                Some(done) => self
                    .pending
                    .range((Excluded(done), Unbounded))
                    .next()
                    .map(|(key, _)| *key),
            },
        }
    }

    /// Whether the scanned pending call drops.
    pub(super) fn retire_pending_doomed(
        &self,
        cursor: &EdgeRetireCursor,
        next: &(u64, u32),
    ) -> bool {
        match &cursor.scope {
            EdgeRetireScope::Session { .. } => true,
            EdgeRetireScope::SessionMachines { .. } => false,
            EdgeRetireScope::Slot { slot, close_all } => {
                #[cfg(test)]
                self.bump_edge_read_for_test();
                match self.open.get(&next.0) {
                    Some(owner) => owner == slot,
                    None => *close_all,
                }
            }
            EdgeRetireScope::Selected {
                session: _, flags, ..
            } => {
                #[cfg(test)]
                self.bump_edge_read_for_test();
                let pending = self.pending.get(next).expect("retire scan retained");
                let descriptor = crate::kinds::descriptor(&pending.call.function)
                    .unwrap_or(SlotSemantics::COUNT_ONLY);
                let mask = cancel_operation_mask(*flags);
                !(descriptor.operations & mask == 0
                    && direct_cancel_flag(descriptor.direct) & flags == 0)
            }
        }
    }

    /// Next detached key for the retire scan (detached keys are not
    /// owner-ordered, so session scopes scan all).
    pub(super) fn retire_next_detached(
        &self,
        cursor: &EdgeRetireCursor,
    ) -> Option<(u64, u32, crate::semantics_objects::AsyncValue)> {
        #[cfg(test)]
        self.bump_edge_read_for_test();
        use std::ops::Bound::{Excluded, Unbounded};
        match &cursor.scope {
            EdgeRetireScope::SessionMachines { .. } => None,
            _ => match &cursor.detached_done_upto {
                None => self.detached.keys().next().copied(),
                Some(done) => self
                    .detached
                    .range((Excluded(*done), Unbounded))
                    .next()
                    .map(|(key, _)| *key),
            },
        }
    }

    /// Preliminary detached action from a retained value read (no
    /// map access): `Done` resolves immediately; `NeedOpen` needs the
    /// owner's open row (Slot scope with an owned id only). Mirrors
    /// the synchronous float/drop/keep exactly.
    pub(super) fn detached_preliminary_action(
        scope: &EdgeRetireScope,
        owner: Option<u64>,
        function: &str,
    ) -> DetachedPreliminaryAction {
        match scope {
            EdgeRetireScope::Session { session, .. } => {
                if owner == Some(*session) {
                    DetachedPreliminaryAction::Done(RetireDetachedAction::Float)
                } else {
                    DetachedPreliminaryAction::Done(RetireDetachedAction::Keep)
                }
            }
            EdgeRetireScope::SessionMachines { .. } => {
                DetachedPreliminaryAction::Done(RetireDetachedAction::Keep)
            }
            EdgeRetireScope::Slot { .. } => match owner {
                Some(owner) => DetachedPreliminaryAction::NeedOpen { owner },
                None => DetachedPreliminaryAction::Done(RetireDetachedAction::Keep),
            },
            EdgeRetireScope::Selected { session, flags, .. } => {
                if owner != Some(*session) {
                    return DetachedPreliminaryAction::Done(RetireDetachedAction::Keep);
                }
                let descriptor =
                    crate::kinds::descriptor(function).unwrap_or(SlotSemantics::COUNT_ONLY);
                let mask = cancel_operation_mask(*flags);
                if descriptor.operations & mask == 0
                    && direct_cancel_flag(descriptor.direct) & flags == 0
                {
                    DetachedPreliminaryAction::Done(RetireDetachedAction::Keep)
                } else {
                    DetachedPreliminaryAction::Done(RetireDetachedAction::Drop)
                }
            }
        }
    }

    /// Slot detached action from a retained open read (Slot scope
    /// only): float owned (or close-all orphaned) ids, keep the rest.
    /// Mirrors the synchronous arm exactly.
    pub(super) fn detached_slot_action(
        scope: &EdgeRetireScope,
        open: Option<u64>,
    ) -> RetireDetachedAction {
        let EdgeRetireScope::Slot { slot, close_all } = scope else {
            debug_assert!(false, "only Slot scopes read the owner's open");
            return RetireDetachedAction::Keep;
        };
        match open {
            Some(candidate) if candidate == *slot => RetireDetachedAction::Float,
            Some(_) => RetireDetachedAction::Keep,
            None if *close_all => RetireDetachedAction::Float,
            None => RetireDetachedAction::Keep,
        }
    }

    /// Next open key for slot-scope scans.
    /// Next open entry for the retire scan: session + slot in one
    /// charged lookup (the caller compares the retained slot, never
    /// re-reading).
    pub(super) fn retire_next_open(&self, cursor: &EdgeRetireCursor) -> Option<(u64, u64)> {
        #[cfg(test)]
        self.bump_edge_read_for_test();
        use std::ops::Bound::{Excluded, Unbounded};
        match cursor.open_done_upto {
            None => self.open.iter().next().map(|(key, slot)| (*key, *slot)),
            Some(done) => self
                .open
                .range((Excluded(done), Unbounded))
                .next()
                .map(|(key, slot)| (*key, *slot)),
        }
    }
}

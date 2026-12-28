//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::cursors::{
    ActiveVisit, DetachedPreliminaryAction, DetachedVisit, DetachedVisitStage, EdgeRetireCursor,
    EdgeRetirePhase, EdgeRetireScope, RetireActiveDecision, RetireDetachedAction, SessionPost,
};
use super::{EdgeSemantics, EndState, MAX_EDGE_SESSIONS, OpenSession, OperationSink, resources};
use crate::semantics::{cancel_operation_mask, direct_cancel_flag};
use crate::semantics_objects::journal::LeafBudget;
use p11scope_ebpf_common::SlotSemantics;

impl EdgeSemantics {
    /// Whether there is room for one more session beside `others`.
    pub(super) fn session_fits(others: usize) -> bool {
        others < MAX_EDGE_SESSIONS
    }

    /// Drive one budgeted subset-retire step through the shared
    /// pre-debit gate. Returns whether the retire completed. On
    /// exhaustion yields WITHOUT advancing past the refused leaf (no
    /// read past the credit). Matching machines emit `Ended` through
    /// `sink` (the disposal tees them into its preserved key-use,
    /// queuing association releases for the same budget). Preserves
    /// terminal reasons and effect order (map order per phase).
    pub(super) fn poll_retire_step<S: OperationSink>(
        &mut self,
        cursor: &mut EdgeRetireCursor,
        sink: &mut S,
        budget: &mut LeafBudget,
    ) -> bool {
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
                            // These decisions read the open map
                            // (charged); all others are pure.
                            if cursor.scope.reads_open() && !budget.try_charge() {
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
                            let category = Self::category_name(bit);
                            self.report_ended(machine, category, end, &cursor.origin, None, sink);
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
                        // the others read below.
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
                            if let SessionPost::Open { opened } = post {
                                cursor.open_insert_pending = Some((session, opened));
                            }
                        }
                        if let Some((ins_session, opened)) = cursor.open_insert_pending {
                            if !budget.try_charge() {
                                return false;
                            }
                            #[cfg(test)]
                            self.bump_edge_read_for_test();
                            if !Self::session_fits(self.open.len()) {
                                self.dropped = self.dropped.saturating_add(1);
                            } else {
                                self.retain_resource_charge(resources::OPEN_BINDING_CHARGE);
                                self.open.insert(ins_session, opened);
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
                    EdgeRetireScope::Slot {
                        close_all: false, ..
                    } => {
                        cursor.phase = EdgeRetirePhase::Done;
                    }
                    EdgeRetireScope::Slot { .. } | EdgeRetireScope::EarlierRun { .. } => {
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
                        let (session, open) = cursor.pending_open.expect("visit retained");
                        if cursor.scope.covers(&open) {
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
            EdgeRetireScope::Slot { .. } | EdgeRetireScope::EarlierRun { .. } => {
                match cursor.active_done_upto {
                    None => self.active.keys().next().copied(),
                    Some(done) => self
                        .active
                        .range((Excluded(done), Unbounded))
                        .next()
                        .map(|(key, _)| *key),
                }
            }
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
            EdgeRetireScope::Slot { .. } | EdgeRetireScope::EarlierRun { .. } => {
                #[cfg(test)]
                self.bump_edge_read_for_test();
                let open = self.open.get(&session);
                if cursor.slot_unproven_pass {
                    match open {
                        None => RetireActiveDecision::End(EndState::Unknown),
                        Some(_) => RetireActiveDecision::Skip,
                    }
                } else if open.is_some_and(|open| cursor.scope.covers(open)) {
                    RetireActiveDecision::End(EndState::Cancelled)
                } else {
                    RetireActiveDecision::Skip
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
            EdgeRetireScope::Slot { .. } | EdgeRetireScope::EarlierRun { .. } => {
                match cursor.pending_done_upto {
                    None => self.pending.keys().next().copied(),
                    Some(done) => self
                        .pending
                        .range((Excluded(done), Unbounded))
                        .next()
                        .map(|(key, _)| *key),
                }
            }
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
            scope @ (EdgeRetireScope::Slot { .. } | EdgeRetireScope::EarlierRun { .. }) => {
                #[cfg(test)]
                self.bump_edge_read_for_test();
                match self.open.get(&next.0) {
                    Some(open) => scope.covers(open),
                    None => matches!(
                        scope,
                        EdgeRetireScope::Slot {
                            close_all: true,
                            ..
                        }
                    ),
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
    /// owner's open row (Slot scope with an owned id only).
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
            EdgeRetireScope::Slot { .. } | EdgeRetireScope::EarlierRun { .. } => match owner {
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

    /// Detached action from a retained open read, for scopes that are found
    /// by the open sessions: float owned (or close-all orphaned) ids, drop
    /// those of an ended run, keep the rest.
    pub(super) fn detached_slot_action(
        scope: &EdgeRetireScope,
        open: Option<OpenSession>,
    ) -> RetireDetachedAction {
        debug_assert!(scope.reads_open(), "other scopes do not read the open row");
        let covered = open.is_some_and(|open| scope.covers(&open));
        match scope {
            EdgeRetireScope::EarlierRun { .. } if covered => RetireDetachedAction::Drop,
            EdgeRetireScope::Slot { close_all, .. }
                if covered || (*close_all && open.is_none()) =>
            {
                RetireDetachedAction::Float
            }
            _ => RetireDetachedAction::Keep,
        }
    }

    /// Next open entry for the retire scan: session + row in one
    /// charged lookup (the caller compares the retained row, never
    /// re-reading).
    pub(super) fn retire_next_open(&self, cursor: &EdgeRetireCursor) -> Option<(u64, OpenSession)> {
        #[cfg(test)]
        self.bump_edge_read_for_test();
        use std::ops::Bound::{Excluded, Unbounded};
        match cursor.open_done_upto {
            None => self.open.iter().next().map(|(key, open)| (*key, *open)),
            Some(done) => self
                .open
                .range((Excluded(done), Unbounded))
                .next()
                .map(|(key, open)| (*key, *open)),
        }
    }
}

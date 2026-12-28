//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::cursors::{EdgeInvalidationCursor, EdgeInvalidationPhase};
use super::work::{EndOfAll, WorkCursor};
use super::{EdgeSemantics, EffectOrigin, EndState, NoSink, OperationSink, resources};
use crate::semantics_objects::journal::LeafBudget;
use p11scope_ebpf_common::SESSION_NONE;

impl EdgeSemantics {
    /// Capture-loss boundary / retirement / eviction (C2): every live
    /// machine ends unknown with explicit accounting — never silently
    /// completed, never silently dropped — and outstanding custody
    /// dies with the boundary (F3): pending calls, detached async ids,
    /// and session-slot bindings. A pending Init must not recreate
    /// definite state after loss, a detached completion must not
    /// replay, and bindings lose their proof (a missed close would
    /// leave them stale) — post-loss lifecycle re-proves via observed
    /// opens, exactly like mid-life attach. Historical claims
    /// (mechanism rows, counters) stand: loss invalidates "right
    /// now", not the observed past.
    pub(crate) fn invalidate(&mut self) {
        self.invalidate_with_effects(&mut NoSink);
    }

    /// [`Self::invalidate`] with typed terminals for every live
    /// machine. Loss carries no source call, so terminals name the
    /// loss origin explicitly.
    pub(crate) fn invalidate_with_effects<S: OperationSink>(&mut self, sink: &mut S) {
        let cursor = self.start_loss::<S>();
        self.run_to_end(cursor, sink);
    }

    /// Start the same for a caller that goes in steps
    /// ([`Self::poll_work`]).
    pub(crate) fn start_loss<S: OperationSink>(&mut self) -> WorkCursor {
        let origin = if S::WANTS_EFFECTS {
            EffectOrigin {
                function: "loss".into(),
                session: SESSION_NONE,
                ts_ns: self.last_seen_ns,
            }
        } else {
            EffectOrigin::placeholder()
        };
        self.run.lose_track();
        WorkCursor::loss(origin)
    }

    /// Drive one budgeted invalidation step through the shared
    /// pre-debit gate: two leaves per active machine (visit +
    /// terminal, atomically via `try_charge_n(2)` so the pair never
    /// splits), one per pending/detached drop or open unbind. Returns
    /// whether the invalidation completed. On exhaustion yields
    /// WITHOUT popping (no read past the credit). Emitted terminals
    /// feed `sink` (the disposal tees them into its preserved
    /// key-use, queuing association releases for the same budget).
    /// Preserves terminal reasons and effect order.
    pub(super) fn poll_invalidation_step<S: OperationSink>(
        &mut self,
        cursor: &mut EdgeInvalidationCursor,
        sink: &mut S,
        budget: &mut LeafBudget,
    ) -> bool {
        let end = match cursor.why {
            EndOfAll::Lost => EndState::Unknown,
            EndOfAll::Finalized | EndOfAll::NotInitialized => EndState::Cancelled,
        };
        loop {
            match cursor.phase {
                EdgeInvalidationPhase::Active => {
                    if self.active.is_empty() {
                        cursor.phase = EdgeInvalidationPhase::Pending;
                        continue;
                    }
                    if !budget.try_charge_n(2) {
                        return false;
                    }
                    let Some(((_, bit), machine)) = self.active.pop_first() else {
                        cursor.phase = EdgeInvalidationPhase::Pending;
                        continue;
                    };
                    #[cfg(test)]
                    {
                        self.bump_edge_read_for_test();
                        self.bump_edge_read_for_test();
                    }
                    cursor.changed = true;
                    let category = Self::category_name(bit);
                    self.report_ended(machine, category, end, &cursor.origin, None, sink);
                    if budget.remaining() == 0 {
                        return false;
                    }
                }
                EdgeInvalidationPhase::Pending => {
                    if self.pending.is_empty() {
                        cursor.phase = EdgeInvalidationPhase::Detached;
                        continue;
                    }
                    if !budget.try_charge() {
                        return false;
                    }
                    let _ = self.pending.pop_first();
                    #[cfg(test)]
                    self.bump_edge_read_for_test();
                    cursor.changed = true;
                    if budget.remaining() == 0 {
                        return false;
                    }
                }
                EdgeInvalidationPhase::Detached => {
                    if self.detached.is_empty() {
                        cursor.phase = EdgeInvalidationPhase::Open;
                        continue;
                    }
                    if !budget.try_charge() {
                        return false;
                    }
                    let _ = self.detached.pop_first();
                    #[cfg(test)]
                    self.bump_edge_read_for_test();
                    cursor.changed = true;
                    if budget.remaining() == 0 {
                        return false;
                    }
                }
                EdgeInvalidationPhase::Open => {
                    if self.open.is_empty() {
                        if cursor.why == EndOfAll::NotInitialized && cursor.changed {
                            self.evidence.state_reconciliations =
                                self.evidence.state_reconciliations.saturating_add(1);
                        }
                        cursor.phase = EdgeInvalidationPhase::Done;
                        continue;
                    }
                    if !budget.try_charge() {
                        return false;
                    }
                    let _ = self.open.pop_first();
                    #[cfg(test)]
                    self.bump_edge_read_for_test();
                    cursor.changed = true;
                    self.release_resource_charge(resources::OPEN_BINDING_CHARGE);
                    if budget.remaining() == 0 {
                        return false;
                    }
                }
                EdgeInvalidationPhase::Done => {
                    return true;
                }
            }
        }
    }
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_edge.rs

use super::*;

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
        let origin = if S::WANTS_EFFECTS {
            EffectOrigin {
                function: "loss".into(),
                session: SESSION_NONE,
                ts_ns: self.last_seen_ns,
            }
        } else {
            EffectOrigin::placeholder()
        };
        self.end_session_machines_all(EndState::Unknown, &origin, sink);
        self.clear_async_payloads();
        let open_charge = self.open.len() * resources::OPEN_BINDING_CHARGE;
        self.open.clear();
        self.release_resource_charge(open_charge);
    }

    /// Start a resumable budgeted invalidation (disposal finalization
    /// and staged All-scope retiring calls): drains active machines
    /// two leaves per machine (visit + terminal), then
    /// pending/detached drops and open unbinds, with the same terminal
    /// reasons, effect order (active-map order), counters and resource
    /// releases as the synchronous arms. `end_unknown` names the
    /// terminal (true=Unknown for loss/invalidate, false=Cancelled for
    /// finalize/retire); `origin` names the terminals (`None` for the
    /// loss origin of finalization, `Some` for a retiring head's call
    /// origin like sync `retire_all`); `count_reconciliations` mirrors
    /// sync (true only for CRYPTOKI_NOT_INITIALIZED reconcile). The
    /// caller drives [`Self::poll_invalidation_step`] with the shared
    /// [`LeafBudget`] until it completes.
    pub(crate) fn start_budgeted_invalidation(
        &self,
        end_unknown: bool,
        origin: Option<&EffectOrigin>,
        count_reconciliations: bool,
    ) -> EdgeInvalidationCursor {
        let end = if end_unknown {
            EndState::Unknown
        } else {
            EndState::Cancelled
        };
        EdgeInvalidationCursor {
            phase: EdgeInvalidationPhase::Active,
            origin: match origin {
                Some(origin) => origin.clone(),
                None => EffectOrigin {
                    function: "loss".into(),
                    session: SESSION_NONE,
                    ts_ns: self.last_seen_ns,
                },
            },
            end,
            count_reconciliations,
            changed: false,
        }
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
    pub(crate) fn poll_invalidation_step<S: OperationSink>(
        &mut self,
        cursor: &mut EdgeInvalidationCursor,
        sink: &mut S,
        budget: &mut LeafBudget,
    ) -> bool {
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
                    self.release_resource_charge(resources::ACTIVE_MACHINE_CHARGE);
                    match cursor.end {
                        EndState::Completed => {
                            self.completed = self.completed.saturating_add(1);
                        }
                        EndState::Cancelled => {
                            self.cancelled = self.cancelled.saturating_add(1);
                        }
                        EndState::Failed => self.failed = self.failed.saturating_add(1),
                        EndState::Unknown => {
                            self.unknown = self.unknown.saturating_add(1);
                        }
                    }
                    if S::WANTS_EFFECTS {
                        sink.emit(OperationEffect::Ended {
                            id: OperationId(machine.generation),
                            category: Self::category_name(bit),
                            outcome: cursor.end.outcome(),
                            origin: cursor.origin.clone(),
                            length: None,
                            corroboration: None,
                        });
                    }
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
                        if cursor.count_reconciliations && cursor.changed {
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

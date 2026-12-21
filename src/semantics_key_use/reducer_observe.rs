//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;

impl KeyUseReducer {
    pub(super) fn observe_effect_from_stage(
        &mut self,
        instance: RegistryInstanceId,
        effect: &OperationEffect,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        mut fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        source: Option<&crate::semantics_objects::journal::StagedResourceOrigin>,
    ) {
        // Ledger contact flushes pended shared releases first (N1c,
        // C4-style): tickets closed while the shared ledger was
        // absent return now instead of leaking.
        if let Some(ledger) = shared.as_deref_mut() {
            self.flush_pending_shared_releases(ledger);
        }
        match effect {
            OperationEffect::Started {
                id,
                category,
                mechanism,
                key_receipt,
                origin,
                internal,
            } => {
                let key = (instance, *id);
                if self.open.contains_key(&key) || self.refused.contains_key(&key) {
                    // Exact duplicate delivery: the retained custody
                    // stands untouched — a duplicate never overwrites,
                    // and totals never shrink, so no slot is freed.
                    self.evidence.duplicate_starts =
                        self.evidence.duplicate_starts.saturating_add(1);
                    return;
                }
                let receipts =
                    Self::bound_slice(category, key_receipt.as_slice(), &mut self.evidence);
                let (slots, len) = Self::resolve(instance, category, receipts);
                let resolved = &slots[..len];
                if !self.admits(resolved) {
                    self.refuse(key, instance, category, origin.ts_ns, *mechanism, *internal);
                    return;
                }
                // One shared reservation owner (N1c): the prospective
                // association mints its ticket before its buckets
                // land, so a refusal reserves nothing. The shared
                // ledger mints when present, else the scene's
                // fallback; a full census refuses exactly like a
                // full aggregate table.
                let ticket_shared = shared.is_some();
                let target = shared.as_deref_mut().or(fallback.as_deref_mut());
                let Some(ledger) = target else {
                    debug_assert!(false, "keyassoc mint needs a ledger");
                    self.refuse(key, instance, category, origin.ts_ns, *mechanism, *internal);
                    return;
                };
                let assoc_bytes = size_of::<OpenKeyUse>() as u64
                    + (resolved.len() * size_of::<OpenAssoc>()) as u64;
                let ticket = match ledger.mint_keyassoc_from_stage(
                    assoc_bytes,
                    if ticket_shared { source } else { None },
                ) {
                    Ok(ticket) => ticket,
                    Err(_) => {
                        self.refuse(key, instance, category, origin.ts_ns, *mechanism, *internal);
                        return;
                    }
                };
                self.open_buckets(resolved);
                let associations: Vec<OpenAssoc> = resolved
                    .iter()
                    .zip(receipts.iter())
                    .map(|(slot, receipt)| {
                        let established = receipt.label.map(crate::keymeta::established_kind);
                        // The combined label governs when present (the
                        // base behavior, including legacy CKK_EC plus
                        // curve shapes); the raw type only fills in
                        // when no label exists.
                        let established_type = established.or_else(|| {
                            receipt
                                .key_type
                                .and_then(crate::keymeta::established_type_kind)
                        });
                        OpenAssoc {
                            bucket: slot.bucket,
                            key: receipt.key,
                            lost: false,
                            primary: slot.primary,
                            established,
                            established_type,
                            key_type: receipt.key_type,
                        }
                    })
                    .collect();
                if receipts.is_empty() {
                    // A receipt-less open is live unknown-key S1:
                    // active now, outcome at close.
                    let slot = unknown_index(category, unknown_reason_for(category, *internal));
                    self.unknown_activate(slot);
                }
                // Touched proved buckets forward-fill their parks
                // and freeze any key-type evidence their receipt
                // carried.
                for assoc in associations.iter() {
                    if let AssocBucket::Proved(bucket) = assoc.bucket {
                        self.forward_fill(bucket, assoc.established);
                        if assoc.key_type.is_some() {
                            self.type_established.insert(bucket);
                        }
                    }
                }
                self.open.insert(
                    key,
                    OpenKeyUse {
                        instance,
                        category,
                        mechanism: *mechanism,
                        started_ts_ns: origin.ts_ns,
                        associations,
                        bound: !receipts.is_empty(),
                        internal: *internal,
                        ticket,
                        ticket_shared,
                    },
                );
            }
            OperationEffect::Ended {
                id,
                category: _,
                outcome,
                origin: _,
                length,
                corroboration,
            } => {
                let key = (instance, *id);
                if let Some(open) = self.open.remove(&key) {
                    let (ticket, ticket_shared) = (open.ticket, open.ticket_shared);
                    // Successful consumption attributes family and
                    // size to the closing buckets (failed/cancelled
                    // terminals prove nothing).
                    if *outcome == OperationOutcome::Completed {
                        self.attribute_completion(&open, *length, *corroboration);
                    } else {
                        // Unproved terminals leave no blank entries
                        // behind (older inference, if any, stands).
                        for assoc in &open.associations {
                            if let AssocBucket::Proved(bucket) = assoc.bucket
                                && self.inferred.get(&bucket) == Some(&RowInference::default())
                            {
                                self.inferred.remove(&bucket);
                            }
                        }
                    }
                    self.close_open(open, *outcome);
                    // The ticket returns to its minting ledger; a
                    // shared ticket closed without shared contact
                    // pends for the next one (flushed above), never
                    // leaks.
                    if ticket_shared {
                        match shared {
                            Some(ledger) => ledger.release_keyassoc(ticket),
                            None => self.pending_shared_releases.push(ticket),
                        }
                    } else if let Some(ledger) = fallback {
                        ledger.release_keyassoc(ticket);
                    } else {
                        debug_assert!(false, "fallback ticket needs its ledger");
                    }
                    return;
                }
                if let Some(refused) = self.refused.remove(&key) {
                    // A refused start's terminal: S1 owns the
                    // outcome; the key side preserves it in the
                    // fixed unknown summary — never a positive row.
                    let slot = unknown_index(
                        refused.category,
                        unknown_reason_for(refused.category, refused.internal),
                    );
                    self.unknown[slot].active = self.unknown[slot].active.saturating_sub(1);
                    self.unknown_add(slot, *outcome, refused.mechanism);
                    self.evidence.refused_terminals =
                        self.evidence.refused_terminals.saturating_add(1);
                    return;
                }
                // An end without a start: no fabricated start — the
                // outcome lands in the fixed unknown summary, which
                // needs no positive row and never refuses.
                self.evidence.orphan_ends = self.evidence.orphan_ends.saturating_add(1);
                self.unknown_add(unknown_index("unknown", "unbound"), *outcome, None);
            }
            OperationEffect::DirectCompleted {
                category,
                mechanism,
                key_receipts,
                length,
                fresh_view,
                internal,
                ..
            } => {
                let receipts =
                    Self::bound_slice(category, key_receipts.as_slice(), &mut self.evidence);
                let (slots, len) = Self::resolve(instance, category, receipts);
                let resolved = &slots[..len];
                if !self.admits(resolved) {
                    // A refused direct's terminal outcome (directs
                    // complete atomically) preserves into the fixed
                    // unknown summary — never a positive row.
                    let slot = unknown_index(category, unknown_reason_for(category, *internal));
                    self.unknown_add(slot, OperationOutcome::Completed, *mechanism);
                    self.evidence.rows_refused = self.evidence.rows_refused.saturating_add(1);
                    self.evidence.partial = true;
                    self.evidence.refused_terminals =
                        self.evidence.refused_terminals.saturating_add(1);
                    return;
                }
                if receipts.is_empty() {
                    self.evidence.unknown_key_rows =
                        self.evidence.unknown_key_rows.saturating_add(1);
                    let slot = unknown_index(category, unknown_reason_for(category, *internal));
                    self.unknown_add(slot, OperationOutcome::Completed, *mechanism);
                    return;
                }
                let mut saw_primary = false;
                for slot in resolved {
                    saw_primary = saw_primary || slot.primary;
                    match slot.bucket {
                        AssocBucket::Proved(bucket) => {
                            let counters = self.aggregates.entry(bucket).or_default();
                            counters.started = counters.started.saturating_add(1);
                            counters.add(OperationOutcome::Completed);
                        }
                        AssocBucket::Unknown(index) => {
                            // The terminal partitions once, by the
                            // primary role only.
                            if slot.primary {
                                self.unknown_add(index, OperationOutcome::Completed, *mechanism);
                            }
                        }
                    }
                }
                if !saw_primary {
                    // Secondary-only direct: the proved secondary
                    // associations stand above while the missing
                    // primary's terminal partitions unknown.
                    let slot = unknown_index(category, unknown_reason_for(category, *internal));
                    self.unknown_add(slot, OperationOutcome::Completed, *mechanism);
                }
                // Atomic completion attributes family and size per
                // proved association (role-split for wrap/unwrap),
                // parks wrapped material about rowless views, and
                // forward-fills parks onto touched buckets.
                self.attribute_direct(
                    category,
                    *mechanism,
                    receipts,
                    resolved,
                    *length,
                    *fresh_view,
                );
            }
        }
    }

    /// Observe one `Ended` effect during budgeted disposal, queuing
    /// its fallback association release for the shared leaf budget
    /// instead of walking the reservation index synchronously. Only
    /// fallback tickets occur here (disposal mints with `shared`
    /// `None`, so `ticket_shared` is always false); a shared ticket
    /// would pend for a shared contact the disposal never provides,
    /// failing the preserved-absorb empty assertion and catching the
    /// misuse. Preserves terminal reasons, effect order (caller
    /// drains the queue FIFO) and close semantics exactly like
    /// [`Self::observe_effect_from_stage`]'s `Ended` arm.
    pub(super) fn observe_ended_queued_for_disposal(
        &mut self,
        instance: RegistryInstanceId,
        id: &OperationId,
        outcome: &OperationOutcome,
        length: &Option<crate::keymeta::LengthOutcome>,
        corroboration: &Option<u64>,
        assoc_queue: &mut VecDeque<u64>,
    ) {
        let key = (instance, *id);
        if let Some(open) = self.open.remove(&key) {
            let (ticket, ticket_shared) = (open.ticket, open.ticket_shared);
            if *outcome == OperationOutcome::Completed {
                self.attribute_completion(&open, *length, *corroboration);
            } else {
                for assoc in &open.associations {
                    if let AssocBucket::Proved(bucket) = assoc.bucket
                        && self.inferred.get(&bucket) == Some(&RowInference::default())
                    {
                        self.inferred.remove(&bucket);
                    }
                }
            }
            self.close_open(open, *outcome);
            if ticket_shared {
                debug_assert!(
                    false,
                    "disposal mints fallback-only; a shared ticket cannot queue"
                );
                self.pending_shared_releases.push(ticket);
            } else {
                assoc_queue.push_back(ticket);
            }
            return;
        }
        if let Some(refused) = self.refused.remove(&key) {
            let slot = unknown_index(
                refused.category,
                unknown_reason_for(refused.category, refused.internal),
            );
            self.unknown[slot].active = self.unknown[slot].active.saturating_sub(1);
            self.unknown_add(slot, *outcome, refused.mechanism);
            self.evidence.refused_terminals = self.evidence.refused_terminals.saturating_add(1);
            return;
        }
        self.evidence.orphan_ends = self.evidence.orphan_ends.saturating_add(1);
        self.unknown_add(unknown_index("unknown", "unbound"), *outcome, None);
    }

    /// Admit one captured `Started` effect for the budgeted drain,
    /// mirroring [`Self::observe_effect_from_stage`]'s Started arm
    /// through the mint point: exact duplicates and
    /// budget-exceeded resolutions refuse synchronously (no mint);
    /// an admittable open starts its budgeted mint cursor
    /// (pure-check refusals, including a missing ledger, refuse
    /// synchronously too). Returns the retained drain on the mint
    /// path, `None` when the effect already resolved. The mint
    /// always targets the fallback ledger (disposal mints
    /// fallback-only, like the synchronous disposal path).
    #[allow(clippy::too_many_arguments)] // Exact Started identity: instance/id/category/mechanism/receipt/time/nesting plus the mint ledger.
    pub(super) fn drain_started_pre(
        &mut self,
        instance: RegistryInstanceId,
        id: OperationId,
        category: &'static str,
        mechanism: Option<u64>,
        key_receipt: Option<KeyReceipt>,
        started_ts_ns: u64,
        internal: bool,
        fallback: Option<&crate::semantics_objects::journal::StagingLedger>,
    ) -> Option<PendingStartDrain> {
        let key = (instance, id);
        if self.open.contains_key(&key) || self.refused.contains_key(&key) {
            // Exact duplicate delivery: the retained custody
            // stands untouched — a duplicate never overwrites,
            // and totals never shrink, so no slot is freed.
            self.evidence.duplicate_starts = self.evidence.duplicate_starts.saturating_add(1);
            return None;
        }
        let receipts = Self::bound_slice(category, key_receipt.as_slice(), &mut self.evidence);
        let (slots, len) = Self::resolve(instance, category, receipts);
        let resolved = &slots[..len];
        if !self.admits(resolved) {
            self.refuse(key, instance, category, started_ts_ns, mechanism, internal);
            return None;
        }
        let assoc_bytes =
            size_of::<OpenKeyUse>() as u64 + (resolved.len() * size_of::<OpenAssoc>()) as u64;
        let Some(ledger) = fallback else {
            debug_assert!(false, "keyassoc mint needs a ledger");
            self.refuse(key, instance, category, started_ts_ns, mechanism, internal);
            return None;
        };
        let mint = match ledger.start_keyassoc_mint(assoc_bytes) {
            Ok(mint) => mint,
            Err(_) => {
                self.refuse(key, instance, category, started_ts_ns, mechanism, internal);
                return None;
            }
        };
        Some(PendingStartDrain {
            key,
            instance,
            category,
            mechanism,
            started_ts_ns,
            internal,
            slots,
            slots_len: len,
            receipts: receipts.to_vec(),
            mint,
        })
    }

    /// Finish one drained `Started` effect after its mint commits,
    /// mirroring the synchronous Started arm's post-mint block exactly
    /// (fallback-only ticket).
    pub(super) fn drain_started_post(&mut self, start: PendingStartDrain, ticket: u64) {
        let resolved = &start.slots[..start.slots_len];
        self.open_buckets(resolved);
        let associations: Vec<OpenAssoc> = resolved
            .iter()
            .zip(start.receipts.iter())
            .map(|(slot, receipt)| {
                let established = receipt.label.map(crate::keymeta::established_kind);
                // The combined label governs when present (the
                // base behavior, including legacy CKK_EC plus
                // curve shapes); the raw type only fills in
                // when no label exists.
                let established_type = established.or_else(|| {
                    receipt
                        .key_type
                        .and_then(crate::keymeta::established_type_kind)
                });
                OpenAssoc {
                    bucket: slot.bucket,
                    key: receipt.key,
                    lost: false,
                    primary: slot.primary,
                    established,
                    established_type,
                    key_type: receipt.key_type,
                }
            })
            .collect();
        if start.receipts.is_empty() {
            // A receipt-less open is live unknown-key S1:
            // active now, outcome at close.
            let slot = unknown_index(
                start.category,
                unknown_reason_for(start.category, start.internal),
            );
            self.unknown_activate(slot);
        }
        // Touched proved buckets forward-fill their parks
        // and freeze any key-type evidence their receipt
        // carried.
        for assoc in associations.iter() {
            if let AssocBucket::Proved(bucket) = assoc.bucket {
                self.forward_fill(bucket, assoc.established);
                if assoc.key_type.is_some() {
                    self.type_established.insert(bucket);
                }
            }
        }
        self.open.insert(
            start.key,
            OpenKeyUse {
                instance: start.instance,
                category: start.category,
                mechanism: start.mechanism,
                started_ts_ns: start.started_ts_ns,
                associations,
                bound: !start.receipts.is_empty(),
                internal: start.internal,
                ticket,
                ticket_shared: false,
            },
        );
    }
}

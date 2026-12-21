//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;

impl KeyUseReducer {
    /// Attribute one successful Init-based completion (§4.3/§9):
    /// the terminal length evidence (when admitted) and the
    /// Init-bound mechanism join the open's proved associations; a
    /// terminal disagreeing with the retained corroboration records
    /// the named residual, never a conflict.
    pub(super) fn attribute_completion(
        &mut self,
        open: &OpenKeyUse,
        length: Option<crate::keymeta::LengthOutcome>,
        corroboration: Option<u64>,
    ) {
        use crate::keymeta::{LengthOutcome, evidence_tag_for_category};
        // Residuals attach to rows: unattributed completions partition
        // unknown (existing) and feed no mismatch counter, so the gap
        // never escapes a v7 section (mismatches imply admitted
        // lengths, which always leave non-blank rows behind). A lost
        // join feeds neither inference nor the mismatch denominator:
        // the terminal's key proof was invalidated (§§5.4, 9).
        let attributed = open
            .associations
            .iter()
            .any(|assoc| matches!(assoc.bucket, AssocBucket::Proved(_)) && !assoc.lost);
        // Off-mode counts nothing (§9 stale/replayed rule): without
        // admitted lengths a terminal pair is not evidence.
        if self.key_sizes
            && attributed
            && let (Some(LengthOutcome::Value(terminal)), Some(expected)) = (length, corroboration)
            && terminal != expected
        {
            self.evidence.corroboration_mismatches =
                self.evidence.corroboration_mismatches.saturating_add(1);
        }
        let tag = evidence_tag_for_category(open.category);
        let input = match (self.key_sizes, length) {
            (false, _) => self.off_input(),
            (true, None) => SizeInput::NoEvidence,
            (true, Some(LengthOutcome::Unavailable)) => SizeInput::Unavailable,
            (true, Some(LengthOutcome::Value(value))) => SizeInput::Value(value),
        };
        for assoc in &open.associations {
            if assoc.lost {
                continue;
            }
            let AssocBucket::Proved(bucket) = assoc.bucket else {
                continue;
            };
            if let Some(mechanism) = open.mechanism {
                self.inferred
                    .entry(bucket)
                    .or_default()
                    .family
                    .accumulate_family(assoc.established_type, mechanism);
            } else {
                self.inferred
                    .entry(bucket)
                    .or_default()
                    .family
                    .accumulate_no_mechanism();
            }
            self.inferred
                .entry(bucket)
                .or_default()
                .size
                .accumulate_size(
                    assoc.established,
                    assoc.established_type,
                    open.mechanism,
                    tag,
                    input,
                );
        }
    }

    /// Attribute one atomic direct completion (§4.3/§9) with the
    /// wrap/unwrap role split: the mechanism types the operation
    /// (wrapping/unwrapping/base/encapsulation) key only, while
    /// AES-KW lengths size the wrapped key (or park on the fresh
    /// unwrap view). Unclassifiable roles attribute nothing, never
    /// guess. Touched proved buckets forward-fill their parks.
    pub(super) fn attribute_direct(
        &mut self,
        category: &str,
        mechanism: Option<u64>,
        receipts: &[KeyReceipt],
        resolved: &[ResolvedAssoc],
        length: Option<crate::keymeta::LengthOutcome>,
        fresh_view: Option<u64>,
    ) {
        use crate::keymeta::{
            EvidenceTag, LengthOutcome, REASON_OPERATION_KEY_ONLY, SizeOutcome, classify_size,
            evidence_tag_for_category, is_aes_kw_family,
        };
        let tag = evidence_tag_for_category(category);
        // Which key this call's length evidence is about (determinable
        // without the value: AES-KW-family wrap/unwrap lengths concern
        // the wrapped key or fresh view; every other classified shape
        // concerns the operation key).
        let wrapped_about = matches!(mechanism, Some(id) if is_aes_kw_family(id))
            && matches!(
                tag,
                Some(EvidenceTag::WrapOutput) | Some(EvidenceTag::UnwrapInput)
            );
        for (slot, receipt) in resolved.iter().zip(receipts.iter()) {
            let established = receipt.label.map(crate::keymeta::established_kind);
            // The combined label governs when present (the base
            // behavior, including legacy CKK_EC plus curve shapes);
            // the raw type only fills in when no label exists.
            let established_type = established.or_else(|| {
                receipt
                    .key_type
                    .and_then(crate::keymeta::established_type_kind)
            });
            match slot.bucket {
                AssocBucket::Proved(bucket) => {
                    self.forward_fill(bucket, established);
                    // Freeze any key-type evidence this receipt
                    // carried (the text split's evidence).
                    if receipt.key_type.is_some() {
                        self.type_established.insert(bucket);
                    }
                    // Family by role: the mechanism types the
                    // operation key; the wrapped key gains nothing
                    // from it; unclassifiable roles stay blank.
                    match receipt.role {
                        KeyRole::WrappedKey => {
                            if mechanism.is_some() {
                                let state = &mut self.inferred.entry(bucket).or_default().family;
                                // The wrap mechanism is family
                                // evidence (of its operation-key
                                // limit), so it counts.
                                state.completions = state.completions.saturating_add(1);
                                // The counted wrap replaces the weak absent
                                // reason, like the unlisted arm above.
                                if state.accepts_evidence_reason() {
                                    state.reason = Some(REASON_OPERATION_KEY_ONLY);
                                }
                            } else {
                                self.inferred
                                    .entry(bucket)
                                    .or_default()
                                    .family
                                    .accumulate_no_mechanism();
                            }
                        }
                        KeyRole::WrappingKey
                        | KeyRole::UnwrappingKey
                        | KeyRole::BaseKey
                        | KeyRole::EncapsulationKey
                        | KeyRole::DecapsulationKey => {
                            if let Some(mechanism) = mechanism {
                                self.inferred
                                    .entry(bucket)
                                    .or_default()
                                    .family
                                    .accumulate_family(established_type, mechanism);
                            } else {
                                self.inferred
                                    .entry(bucket)
                                    .or_default()
                                    .family
                                    .accumulate_no_mechanism();
                            }
                        }
                        KeyRole::OperationKey | KeyRole::Other => {}
                    }
                    // Size by role: wrapped material (or its padding
                    // ambiguity) is about the wrapped key; every
                    // other classified shape is about the operation
                    // key; anything else is absent evidence for this
                    // key. The accumulator re-resolves the selected
                    // input so transitions stay uniform.
                    let about_this_key = match receipt.role {
                        KeyRole::WrappedKey => wrapped_about,
                        KeyRole::WrappingKey | KeyRole::UnwrappingKey => {
                            tag.is_some() && !wrapped_about
                        }
                        KeyRole::BaseKey
                        | KeyRole::EncapsulationKey
                        | KeyRole::DecapsulationKey => tag.is_some(),
                        KeyRole::OperationKey | KeyRole::Other => false,
                    };
                    let input = if about_this_key {
                        self.size_input_for(length)
                    } else if !self.key_sizes {
                        self.off_input()
                    } else {
                        SizeInput::NoEvidence
                    };
                    self.inferred
                        .entry(bucket)
                        .or_default()
                        .size
                        .accumulate_size(established, established_type, mechanism, tag, input);
                }
                AssocBucket::Unknown(_) => {
                    // An unusable wrapped association still names its
                    // view: park admitted AES-KW material about it —
                    // the same admission decision as the direct path,
                    // so no route publishes a refused size.
                    if category == "wrap"
                        && receipt.role == KeyRole::WrappedKey
                        && mechanism == Some(crate::keymeta::AES_KW_ID)
                        && let Some(LengthOutcome::Value(value)) = length
                        && let SizeOutcome::Inferred(detail) =
                            classify_size(mechanism, EvidenceTag::WrapOutput, value)
                    {
                        self.park_wrapped(
                            receipt.key.as_u64(),
                            ParkedSize {
                                detail,
                                tag: EvidenceTag::WrapOutput,
                            },
                        );
                    }
                }
            }
        }
        // U1: admitted AES-KW unwrap material about the fresh view
        // parks on the view (exact-one seal proof, valued admitted
        // lengths only — refused lengths park nothing and consume no
        // slot).
        if category == "unwrap"
            && mechanism == Some(crate::keymeta::AES_KW_ID)
            && let Some(LengthOutcome::Value(value)) = length
            && let Some(view) = fresh_view
            && let SizeOutcome::Inferred(detail) =
                classify_size(mechanism, EvidenceTag::UnwrapInput, value)
        {
            self.park_wrapped(
                view,
                ParkedSize {
                    detail,
                    tag: EvidenceTag::UnwrapInput,
                },
            );
        }
    }

    /// Resolve one completion's size input from the flag and trailer.
    pub(super) fn size_input_for(
        &self,
        length: Option<crate::keymeta::LengthOutcome>,
    ) -> SizeInput {
        use crate::keymeta::LengthOutcome;
        match (self.key_sizes, length) {
            (false, _) => self.off_input(),
            (true, None) => SizeInput::NoEvidence,
            (true, Some(LengthOutcome::Unavailable)) => SizeInput::Unavailable,
            (true, Some(LengthOutcome::Value(value))) => SizeInput::Value(value),
        }
    }

    /// Park wrapped-material evidence about a rowless view (§5.4 U1):
    /// first park wins, the map stays within the aggregate bound,
    /// and overflow counts instead of silently dropping. Off-mode
    /// drops parks on arrival (§9 stale/replayed rule — the flag
    /// never flips mid-run, so gating the store covers every park
    /// site); a refused park is inference-side, never row loss (no
    /// partial — the count publishes as the named gap).
    pub(super) fn park_wrapped(&mut self, view: u64, parked: ParkedSize) {
        if !self.key_sizes {
            return;
        }
        if self.parked.contains_key(&view) {
            return;
        }
        if self.parked.len() >= self.capacity {
            self.evidence.parked_refused = self.evidence.parked_refused.saturating_add(1);
            return;
        }
        self.parked.insert(view, parked);
    }

    /// Forward-fill a parked fact onto a touched proved bucket: the
    /// view's first sealed row carries it through the ordinary size
    /// transitions (same rules, same conflicts — never a
    /// `metadata_at_use` rewrite).
    pub(super) fn forward_fill(
        &mut self,
        bucket: AggKey,
        established: Option<crate::keymeta::EstablishedKind>,
    ) {
        let Some(parked) = self.parked.remove(&bucket.object) else {
            return;
        };
        let state = self.inferred.entry(bucket).or_default();
        // The parked completion carried admitted length evidence, so
        // it counts; the detail then competes through the shared
        // path (wrapped shapes imply no mechanism qualifier and no
        // family, so the type gate is vacuous) — except onto
        // `unsupported`, which pins against parks (only terminal
        // classified evidence replaces a detail-less unsupported).
        state.size.completions = state.size.completions.saturating_add(1);
        if state.size.status != InferredStatus::Unsupported {
            state
                .size
                .accumulate_detail(established, None, None, parked.tag, parked.detail);
        }
    }

    /// Whether every new proved bucket in one resolution fits the
    /// retained budget. Existing buckets update without new slots;
    /// unknown summaries are fixed and always admit.
    pub(super) fn admits(&self, resolved: &[ResolvedAssoc]) -> bool {
        let mut fresh = 0usize;
        for (i, slot) in resolved.iter().enumerate() {
            let AssocBucket::Proved(bucket) = slot.bucket else {
                continue;
            };
            let seen = resolved[..i]
                .iter()
                .any(|earlier| earlier.bucket == AssocBucket::Proved(bucket));
            if !seen && !self.aggregates.contains_key(&bucket) {
                fresh = fresh.saturating_add(1);
            }
        }
        self.aggregates.len().saturating_add(fresh) <= self.capacity
    }

    /// Open one admitted start's buckets: proved buckets start and
    /// go active; unknown associations go active (their terminal
    /// partitions once, at close).
    pub(super) fn open_buckets(&mut self, resolved: &[ResolvedAssoc]) {
        for slot in resolved {
            match slot.bucket {
                AssocBucket::Proved(bucket) => {
                    let counters = self.aggregates.entry(bucket).or_default();
                    counters.started = counters.started.saturating_add(1);
                    counters.active = counters.active.saturating_add(1);
                    // Reserve the inference entry with its bucket, so
                    // terminals mutate in place and allocate nothing.
                    self.inferred.entry(bucket).or_default();
                }
                AssocBucket::Unknown(index) => {
                    self.unknown_activate(index);
                }
            }
        }
    }

    /// Close one open's buckets at its terminal: live proved buckets
    /// take the outcome, retired ones close `key_join_lost`, and the
    /// terminal partitions once to the unknown summary unless a live
    /// proved primary already counted it. Allocation-free: reserved
    /// buckets and fixed summaries only.
    pub(super) fn close_open(&mut self, open: OpenKeyUse, outcome: OperationOutcome) {
        if !open.bound {
            self.evidence.unknown_key_rows = self.evidence.unknown_key_rows.saturating_add(1);
            let slot = unknown_index(
                open.category,
                unknown_reason_for(open.category, open.internal),
            );
            self.unknown[slot].active = self.unknown[slot].active.saturating_sub(1);
            self.unknown_add(slot, outcome, open.mechanism);
            return;
        }
        let mut saw_primary = false;
        for assoc in open.associations {
            saw_primary = saw_primary || assoc.primary;
            match assoc.bucket {
                AssocBucket::Proved(bucket) => {
                    if assoc.lost {
                        // Closed at invalidation time (active to
                        // `key_join_lost`); the terminal only routes
                        // once below, never double-closes.
                    } else {
                        let counters = self
                            .aggregates
                            .get_mut(&bucket)
                            .expect("admission reserved every proved bucket");
                        counters.active = counters.active.saturating_sub(1);
                        counters.add(outcome);
                    }
                }
                AssocBucket::Unknown(index) => {
                    self.unknown[index].active = self.unknown[index].active.saturating_sub(1);
                    if assoc.primary && !assoc.lost {
                        self.unknown_add(index, outcome, open.mechanism);
                    }
                }
            }
            if assoc.primary && assoc.lost {
                // A retired primary's S1 terminal routes once to the
                // unknown-key summary; its proved bucket already
                // closed `key_join_lost` above.
                self.unknown_add(
                    unknown_index(open.category, "key_join_lost"),
                    outcome,
                    open.mechanism,
                );
            }
        }
        if !saw_primary {
            // A secondary-only operation has no primary: its proved
            // secondary associations stand above while the missing
            // primary's terminal partitions unknown (never a
            // promotion of the secondary).
            let slot = unknown_index(
                open.category,
                unknown_reason_for(open.category, open.internal),
            );
            self.unknown_add(slot, outcome, open.mechanism);
        }
    }

    /// Count one refused start: no bucket, S1 untouched, PARTIAL
    /// cover. The refused open stays tracked (bounded by live
    /// machines) so its terminal lands counted; its live S1 shows in
    /// the fixed unknown summary.
    pub(super) fn refuse(
        &mut self,
        key: (RegistryInstanceId, OperationId),
        instance: RegistryInstanceId,
        category: &'static str,
        started_ts_ns: u64,
        mechanism: Option<u64>,
        internal: bool,
    ) {
        self.refused.insert(
            key,
            RefusedOpen {
                instance,
                category,
                started_ts_ns,
                mechanism,
                internal,
            },
        );
        let slot = unknown_index(category, unknown_reason_for(category, internal));
        self.unknown_activate(slot);
        self.evidence.rows_refused = self.evidence.rows_refused.saturating_add(1);
        self.evidence.partial = true;
    }

    /// Bind receipts for one category: binding categories keep them,
    /// generation/digest/reference-only/KEM categories drop them
    /// with evidence (their key side is `not_applicable` or
    /// `role_unavailable`, never a fabricated association).
    /// Borrows the effect's slice (S1 emits at most two receipts per
    /// effect), so even refused terminals allocate nothing.
    pub(super) fn bound_slice<'a>(
        category: &str,
        receipts: &'a [KeyReceipt],
        evidence: &mut KeyUseEvidence,
    ) -> &'a [KeyReceipt] {
        if !binds_keys(category) {
            evidence.dropped_receipts = evidence
                .dropped_receipts
                .saturating_add(receipts.len() as u64);
            return &[];
        }
        if receipts.len() > 2 {
            // Unreachable: S1 emits at most two receipts per effect
            // (asserted at emission) — counted loudly if it ever does.
            debug_assert!(false, "at most two receipts per effect");
            evidence.dropped_receipts = evidence
                .dropped_receipts
                .saturating_add(receipts.len().saturating_sub(2) as u64);
            return &receipts[..2];
        }
        receipts
    }

    /// Resolve one operation's bound receipts to their buckets:
    /// usable receipts to proved aggregate keys, unusable ones to
    /// fixed unknown summaries. The primary (first non-secondary
    /// receipt — `wrapped_object` is secondary, H9 §82) carries the
    /// terminal's partition; a secondary-only operation has no
    /// primary, so its terminal partitions unknown while its proved
    /// secondary associations stand. Stack-held (at most two
    /// receipts per effect), so even refused terminals allocate
    /// nothing.
    pub(super) fn resolve(
        instance: RegistryInstanceId,
        category: &'static str,
        receipts: &[KeyReceipt],
    ) -> ([ResolvedAssoc; 2], usize) {
        debug_assert!(receipts.len() <= 2, "bound_slice truncates first");
        let primary = receipts
            .iter()
            .position(|receipt| receipt.role != KeyRole::WrappedKey);
        let mut slots = [ResolvedAssoc::NONE; 2];
        let mut len = 0usize;
        for (index, receipt) in receipts.iter().enumerate().take(slots.len()) {
            let bucket = match row_label(receipt) {
                Some(label) => AssocBucket::Proved(AggKey {
                    instance,
                    object: receipt.key.as_u64(),
                    category,
                    role: role_label(receipt.role),
                    metadata: label,
                }),
                None => AssocBucket::Unknown(unknown_index(category, metadata_reason(receipt))),
            };
            slots[len] = ResolvedAssoc {
                bucket,
                primary: Some(index) == primary,
            };
            len += 1;
        }
        (slots, len)
    }
}

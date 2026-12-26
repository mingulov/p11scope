//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/settle.rs

use super::*;

impl JournalAdapter {
    /// Validate the original suffix once, in bounded work, before any fallback
    /// effect or S1 replay. The same frame/cursor then commits only one exact
    /// completed H8 owner after each actual H9 disposition. No callback,
    /// exported disposal token, copied fact queue or whole-suffix retry scan.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::semantics_objects::journal) fn deliver_completed_fallback(
        &mut self,
        input: joint_audit::AuditedDomainInput<'_>,
        batch: &mut joint_audit::FailureBatchDelivery<'_>,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        registry: &mut crate::discovery::caller_registry::CallerRegistry,
        model: &ObjectSemantics,
        remaining: &mut usize,
    ) -> Result<crate::semantics_key_use::FailureBatchProgress, joint_driver::RawQuantumRefusal>
    {
        use crate::semantics_key_use::{FailureBatchProgress, SealFailureDisposition};
        use joint_driver::RawQuantumRefusal;
        batch.audited().validate_input(self, &input)?;
        let (audit, bootstrap, frontier) = input.into_parts();
        let proof = bootstrap.proof();
        let key = proof.key;
        let H3DispositionEvidence::Clean {
            staged_max,
            pending_floor,
        } = &audit.h3
        else {
            return Err(RawQuantumRefusal::DispositionMismatch);
        };
        // The caller routes fenced voids here despite the floor
        // (admission failures are per process and the rows carry no
        // key identity, so above-floor staged calls may reduce
        // before the pending call; per-head H8 consumption keeps the
        // pending census exact); anything else still needs clean H3.
        // `staged_max` binds the preflight below.
        if pending_floor.is_some() && batch.audited().fence().is_none() {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        if !std::ptr::eq(bootstrap, target.bootstrap())
            || key.caller != target.caller().0
            || self
                .domains
                .key_states()
                .get(&key)
                .is_none_or(|state| state.era != proof.era)
            || self
                .session
                .producers()
                .is_none_or(|own| own.native_domain().journal_tag() != key.domain_tag)
            || batch.audited().disposition() != SealFailureDisposition::Fallback
        {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        // D1/r4: only a Stopped take runs the stop-loss
        // disposal/release arms below (B3). AuthorityExhausted and
        // CoverageFailed latch mid-run, so they keep the pre-r3
        // completed-only verification: a non-stop refusal still
        // refuses, disposing nothing.
        let stop_loss = batch.audited().failure().take_failed
            == Some(crate::attach::BirthObservationRefusal::Stopped);
        if let Some(total) = batch.cursor.suffix {
            if registry.joint_staged_count(target) != total.checked_sub(batch.cursor.consumed) {
                return Err(RawQuantumRefusal::DispositionMismatch);
            }
        } else {
            loop {
                if *remaining == 0 {
                    return Ok(FailureBatchProgress::Yielded);
                }
                let next = match batch.cursor.after {
                    None => self.staged.open().first_key_value(),
                    Some(native) => self
                        .staged
                        .open()
                        .range((
                            std::ops::Bound::Excluded(native),
                            std::ops::Bound::Unbounded,
                        ))
                        .next(),
                };
                *remaining -= 1;
                let Some((native, entry)) = next else {
                    let expected = registry
                        .joint_staged_count(target)
                        .ok_or(RawQuantumRefusal::Admission)?;
                    if batch.cursor.verified > expected {
                        // Double-accounted a staged head: custody-grade
                        // invariant, still a refusal.
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    }
                    let in_journal = expected
                        - registry
                            .joint_staged_without_beginning(target)
                            .ok_or(RawQuantumRefusal::Admission)?;
                    if !stop_loss && batch.cursor.verified != in_journal {
                        // Running path: every staged head verifies, or
                        // the delivery refuses as before. A call without
                        // its beginning has nothing here to verify.
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    }
                    // At stop the difference (native-less staged heads
                    // the walk never saw) disposes counted at head
                    // consumption below instead of refusing (S0b).
                    batch.cursor.suffix = Some(expected);
                    break;
                };
                // Owned copy: stop-loss disposal below mutates the
                // open table, which ends the shared iteration borrow.
                let native_key = *native;
                if !stop_loss {
                    if self
                        .completed_fallback_original(
                            entry,
                            audit,
                            key,
                            frontier,
                            *staged_max,
                            target,
                            registry,
                        )?
                        .is_some()
                    {
                        batch.cursor.verified = batch
                            .cursor
                            .verified
                            .checked_add(1)
                            .ok_or(RawQuantumRefusal::Capacity)?;
                    }
                } else {
                    // r4 stop split: classify only (B4). Recording into
                    // the cursor is delivery-local; every journal
                    // mutation waits for the apply phase after the
                    // suffix is set, so a later refusal changes nothing.
                    let identity = identity_of_begin(&entry.begin);
                    match self.classify_stop_original(
                        entry,
                        audit,
                        key,
                        frontier,
                        *staged_max,
                        target,
                        registry,
                    )? {
                        StopOriginalOutcome::Complete(_) => {
                            batch.cursor.verified = batch
                                .cursor
                                .verified
                                .checked_add(1)
                                .ok_or(RawQuantumRefusal::Capacity)?;
                        }
                        StopOriginalOutcome::Loss {
                            admissions,
                            ambiguous,
                        } => {
                            for admission in admissions {
                                // Staged heads carry no native without
                                // an END (and skipped-owner heads need
                                // their identity even if the entry
                                // vanishes), so head consumption reads
                                // them back from here.
                                let old = batch.cursor.stop_loss.insert(
                                    admission,
                                    StopLossHead {
                                        native: native_key,
                                        identity,
                                        ambiguous,
                                    },
                                );
                                debug_assert!(
                                    old.is_none(),
                                    "one recorded head per staged admission"
                                );
                                batch.cursor.verified = batch
                                    .cursor
                                    .verified
                                    .checked_add(1)
                                    .ok_or(RawQuantumRefusal::Capacity)?;
                            }
                        }
                        StopOriginalOutcome::Stale => {
                            batch.cursor.stop_loss_plan.push(PlannedStopRelease {
                                native: native_key,
                                identity,
                                kind: PlannedStopReleaseKind::Stale,
                            });
                        }
                        StopOriginalOutcome::UnclaimedAttributed => {
                            batch.cursor.stop_loss_plan.push(PlannedStopRelease {
                                native: native_key,
                                identity,
                                kind: PlannedStopReleaseKind::Attributed,
                            });
                        }
                        StopOriginalOutcome::UnclaimedImage => {
                            batch.cursor.stop_loss_plan.push(PlannedStopRelease {
                                native: native_key,
                                identity,
                                kind: PlannedStopReleaseKind::Unattributed,
                            });
                        }
                        StopOriginalOutcome::Outside | StopOriginalOutcome::Skip => {}
                    }
                }
                batch.cursor.after = Some(native_key);
            }
        }
        // B4 apply phase: validation passed (the suffix is set), so run
        // the planned releases. `mem::take` runs them once across
        // slices. Counting happens only when `take_open` succeeds, so a
        // sibling delivery that applied first keeps every count
        // exactly-once.
        if stop_loss {
            let plan = std::mem::take(&mut batch.cursor.stop_loss_plan);
            for release in plan {
                match release.kind {
                    PlannedStopReleaseKind::Stale => {
                        if let Some(entry) = self.staged.take_open(release.native) {
                            let identity = identity_of_begin(&entry.begin);
                            self.staged.retained_member_dec(
                                identity,
                                RetainedMember::Open(release.native),
                            );
                            self.ledger.release_h8open(entry.begin_ordinal);
                            self.drain_my_claims(&identity, key);
                        } else {
                            // An ambiguous sibling consumed the shared
                            // open first: my stale claim still releases.
                            self.drain_my_claims(&release.identity, key);
                        }
                    }
                    PlannedStopReleaseKind::Attributed => {
                        if let Some(entry) = self.staged.take_open(release.native) {
                            self.staged.retained_member_dec(
                                identity_of_begin(&entry.begin),
                                RetainedMember::Open(release.native),
                            );
                            self.ledger.release_h8open(entry.begin_ordinal);
                            batch.note_head_disposed();
                            registry.note_history_disposed(target);
                        }
                    }
                    PlannedStopReleaseKind::Unattributed => {
                        if let Some(entry) = self.staged.take_open(release.native) {
                            self.staged.retained_member_dec(
                                identity_of_begin(&entry.begin),
                                RetainedMember::Open(release.native),
                            );
                            self.ledger.release_h8open(entry.begin_ordinal);
                            batch.note_unattributed_stop_loss();
                        }
                    }
                }
            }
        }
        let before = registry
            .joint_staged_count(target)
            .ok_or(RawQuantumRefusal::Admission)?;
        let head = registry.joint_staged_head_original(target);
        // (native, admission, mode, identity): what the shared tail's
        // pop consumed. Exact heads assert their single claim's
        // admission; tolerant heads (ambiguous or native-less
        // difference) drain whatever remains.
        let original: Option<(
            Option<JournalNativeKey>,
            u64,
            HeadConsumeMode,
            Option<CallIdentity>,
        )> = match head {
            Some((admission, Some(native))) => {
                let recorded = if stop_loss {
                    batch.cursor.stop_loss_take(admission)
                } else {
                    None
                };
                if let Some(recorded) = recorded {
                    batch.cursor.stop_loss_dispose = true;
                    Some((
                        Some(recorded.native),
                        admission,
                        if recorded.ambiguous {
                            HeadConsumeMode::Tolerant
                        } else {
                            HeadConsumeMode::Exact
                        },
                        Some(recorded.identity),
                    ))
                } else if !stop_loss {
                    // Running path: the walk verified this head
                    // complete, so re-verify exactly or refuse.
                    let entry = self
                        .staged
                        .open()
                        .get(&native)
                        .ok_or(RawQuantumRefusal::DispositionMismatch)?;
                    if self.completed_fallback_original(
                        entry,
                        audit,
                        key,
                        frontier,
                        *staged_max,
                        target,
                        registry,
                    )? != Some(admission)
                    {
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    }
                    batch.cursor.stop_loss_dispose = false;
                    Some((Some(native), admission, HeadConsumeMode::Exact, None))
                } else {
                    // Unmapped stop head: re-classify the current entry.
                    match self.staged.open().get(&native) {
                        None => {
                            // Its open vanished before the walk (dropped
                            // pre-seal): dispose the counted difference.
                            batch.cursor.stop_loss_dispose = true;
                            Some((None, admission, HeadConsumeMode::Tolerant, None))
                        }
                        Some(entry) => {
                            let identity = identity_of_begin(&entry.begin);
                            match self.classify_stop_original(
                                entry,
                                audit,
                                key,
                                frontier,
                                *staged_max,
                                target,
                                registry,
                            )? {
                                StopOriginalOutcome::Complete(found) if found == admission => {
                                    batch.cursor.stop_loss_dispose = false;
                                    Some((
                                        Some(native),
                                        admission,
                                        HeadConsumeMode::Exact,
                                        Some(identity),
                                    ))
                                }
                                StopOriginalOutcome::Loss { .. } => {
                                    batch.cursor.stop_loss_dispose = true;
                                    Some((
                                        Some(native),
                                        admission,
                                        HeadConsumeMode::Tolerant,
                                        Some(identity),
                                    ))
                                }
                                _ => return Err(RawQuantumRefusal::DispositionMismatch),
                            }
                        }
                    }
                }
            }
            // The walk counted this call: the journal holds nothing of it.
            Some((admission, None)) if !stop_loss => {
                batch.cursor.stop_loss_dispose = false;
                Some((None, admission, HeadConsumeMode::Tolerant, None))
            }
            Some((admission, None)) => {
                if let Some(recorded) = batch.cursor.stop_loss_take(admission) {
                    batch.cursor.stop_loss_dispose = true;
                    Some((
                        Some(recorded.native),
                        admission,
                        if recorded.ambiguous {
                            HeadConsumeMode::Tolerant
                        } else {
                            HeadConsumeMode::Exact
                        },
                        Some(recorded.identity),
                    ))
                } else {
                    // Native-less difference head: dispose counted.
                    batch.cursor.stop_loss_dispose = true;
                    Some((None, admission, HeadConsumeMode::Tolerant, None))
                }
            }
            None if before == 0 => {
                batch.cursor.stop_loss_dispose = false;
                None
            }
            // Unreachable: before > 0 means the staged queue is
            // non-empty, so a head exists.
            None => return Err(RawQuantumRefusal::DispositionMismatch),
        };
        let outcome =
            registry.deliver_joint_failure(target.id(), batch, model, &mut self.ledger, remaining);
        let after = registry
            .joint_staged_count(target)
            .ok_or(RawQuantumRefusal::Admission)?;
        if after != before {
            assert_eq!(
                before.checked_sub(1),
                Some(after),
                "one bounded original disposition"
            );
            let (native, admission, mode, identity) =
                original.expect("preflight exact consumed head");
            match native {
                Some(native) => {
                    if let Some(entry) = self.staged.take_open(native) {
                        let found = identity_of_begin(&entry.begin);
                        self.staged
                            .retained_member_dec(found, RetainedMember::Open(native));
                        self.ledger.release_h8open(entry.begin_ordinal);
                        let drained = self.drain_my_claims(&found, key);
                        if mode == HeadConsumeMode::Exact {
                            assert_eq!(drained, vec![admission], "exact original claim");
                        }
                    } else if mode == HeadConsumeMode::Exact {
                        // Exact entries are stable across slices (no
                        // other delivery can take their native), so a
                        // vanishing one is a custody-grade invariant.
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    } else {
                        self.drain_my_claims(
                            &identity.expect("tolerant heads store identity"),
                            key,
                        );
                    }
                }
                None => {
                    // Native-less difference head: nothing retained.
                }
            }
            batch.cursor.consumed += 1;
        }
        Ok(outcome)
    }

    /// Whether one staged open entry converts under a sealing key: its
    /// image's, unconverted, and attributed here.
    pub(in crate::semantics_objects::journal) fn converts_here(
        &self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        entry: &OpenEntry,
    ) -> bool {
        entry.image == (key.cookie, key.exec)
            && entry.converted_ticket.is_none()
            && self.attribute_call(key, &shape_of_entry(entry), live) == CallAttribution::Mine
    }

    /// Whether one staged refused begin converts under a sealing key.
    pub(in crate::semantics_objects::journal) fn refused_converts_here(
        &self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        refused: &RefusedBegin,
    ) -> bool {
        refused.image == (key.cookie, key.exec)
            && self.attribute_call(key, &refused.shape(), live) == CallAttribution::Mine
    }

    /// The single per-call disposal rule for one staged unbounded
    /// abandonment (seal partition, batch and sliced preservation, scoped
    /// wipe). The function must be effect-free
    /// ([`abandonment_disposes_per_call`]) AND no return evidence already
    /// observed for this exact invocation may carry negative authority:
    /// the corroborating ordinary CALL, the converted claim and every
    /// still-queued admitted claim for its identity must each leave no
    /// lifecycle effect ([`super::super::state::return_leaves_no_lifecycle_effect`]).
    /// A read that already reported an invalid session or handle, or
    /// `CKR_CRYPTOKI_NOT_INITIALIZED`, proved something its disposal would
    /// erase, so it keeps the whole-key doom (fail closed). A genuinely
    /// missing return disposes.
    pub(in crate::semantics_objects::journal) fn abandonment_disposes_here(
        &self,
        entry: &OpenEntry,
    ) -> bool {
        if !abandonment_disposes_per_call(entry.function) {
            return false;
        }
        !entry.negative_return
            && self.queued_returns_neutral(&identity_of_begin(&entry.begin), entry.function)
    }

    /// Whether a birth cut covers all retained staged history for one
    /// key: every convertible-or-converted begin and refused cut sits
    /// strictly above it. A sibling key's staging belongs to its own
    /// birth, and other images are irrelevant to this one.
    #[cfg(test)] // Synchronous oracle for the paid seal scan's differential tests.
    pub(in crate::semantics_objects::journal) fn birth_covers_staged(
        &self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        image: (u64, u64),
        birth_cut: u64,
    ) -> bool {
        // Production-dead (tests only): insurance bumps if a
        // caller ever arrives.
        #[cfg(test)]
        self.note_births_visits(self.staged.open().len());
        #[cfg(test)]
        self.note_births_visits(self.staged.refused().len());
        self.staged.open().values().all(|entry| {
            entry.image != image
                || entry.begin_ordinal > birth_cut
                || !(self.converts_here(key, live, entry) || entry.converted_for == Some(key))
        }) && self.staged.refused().iter().all(|refused| {
            refused.image != image
                || refused.cut > birth_cut
                || !self.refused_converts_here(key, live, refused)
        })
    }
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

/// One queued reseed image with its resume cursor: the Births tail
/// processes it in bounded slices (journal bootstrap-cut clears
/// first, then router re-arms), and a partly processed item returns
/// to the queue's front carrying its cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReseedWork {
    pub(crate) image: p11scope_ebpf_common::ImageIdentity,
    pub(crate) cursor: ReseedCursor,
}

impl ReseedWork {
    pub(crate) fn fresh(image: p11scope_ebpf_common::ImageIdentity) -> Self {
        Self {
            image,
            cursor: ReseedCursor::Fresh,
        }
    }
}

/// Where one reseed work item resumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReseedCursor {
    /// Not opened yet.
    Fresh,
    /// Clearing journal bootstrap cuts at key positions
    /// `[next, end)`; `end` is the image's key extent at open.
    Clear { next: usize, end: usize },
    /// Re-arming router retries from the router's cursor.
    Rearm(crate::discovery::instances::RearmCursor),
    /// Every slice done.
    Done,
}

impl CallerRegistry {
    pub(crate) fn joint_registration_plan(
        &mut self,
    ) -> Result<JointRegistrationPlan<'_>, JointReceiptInstallRefusal> {
        // Origin grants live beside their staged row: the origin
        // set (batch-bounded) replaces the whole-map sweep. The
        // predicate is unchanged; only the iteration domain
        // narrows to keys that can satisfy its first conjunct.
        #[cfg(test)]
        self.note_registry_visits(self.grants.origin_grant_keys.len());
        if self.grants.origin_grant_keys.iter().any(|key| {
            let Some(grant) = self.grants.joint_grants.get(key) else {
                debug_assert!(false, "the origin set tracks installed grants only");
                return false;
            };
            grant.origin.is_some()
                && !grant.registration.is_some_and(|at| {
                    matches!(self.intake.staged().get(at), Some(Mutation::NoteInstance(input))
                        if input.key == *key)
                })
        }) {
            return Err(JointReceiptInstallRefusal::SubjectMismatch);
        }
        #[cfg(test)]
        self.note_registry_visits(self.intake.staged().len());
        let count = self
            .intake
            .staged()
            .iter()
            .filter(|mutation| {
                matches!(
                    mutation,
                    Mutation::NoteInstance(_) | Mutation::ObserveInstanceSemantic(_)
                )
            })
            .count();
        let bytes = count
            .checked_mul(std::mem::size_of::<JointRegistrationSlot>())
            .and_then(|bytes| {
                bytes.checked_add(if count == 0 {
                    0
                } else {
                    OWNED_ALLOCATION_PADDING
                })
            })
            .and_then(|bytes| bytes.checked_add(std::mem::size_of::<JointRegistrationPlan<'_>>()))
            .ok_or(JointReceiptInstallRefusal::Capacity)
            .inspect_err(|_| self.latch_birth_capacity("plan_bytes"))?;
        let storage = self
            .reserve_semantic_storage(bytes)
            .map_err(|_| JointReceiptInstallRefusal::Storage)?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(count)
            .map_err(|_| JointReceiptInstallRefusal::Capacity)
            .inspect_err(|_| self.latch_birth_capacity("plan_reserve"))?;
        assert!(
            rows.capacity() <= count,
            "actual original index capacity was prepaid"
        );
        #[cfg(test)]
        self.note_registry_visits(self.intake.staged().len());
        for (at, mutation) in self.intake.staged().iter().enumerate() {
            let (key, registration, first_call) = match mutation {
                Mutation::NoteInstance(input) => (&input.key, Some(at), None),
                Mutation::ObserveInstanceSemantic(input) => (&input.key, None, Some(at)),
                _ => continue,
            };
            rows.push(JointRegistrationSlot {
                hash: self.grants.joint_grants.hasher().hash_one(key),
                row: at,
                registration,
                first_call,
                fits: false,
                mintable: false,
            });
        }
        rows.sort_unstable_by_key(|row| (row.hash, row.row));
        let mut written = 0;
        for at in 0..rows.len() {
            if written != 0 && rows[written - 1].hash == rows[at].hash {
                // Hashes only locate actual rows. An ambiguous collision is
                // conservative S1, never equality or capacity authority.
                if self.joint_staged_key(rows[written - 1].row)
                    != self.joint_staged_key(rows[at].row)
                {
                    return Err(JointReceiptInstallRefusal::SubjectMismatch);
                }
                let registration = rows[at].registration;
                let first_call = rows[at].first_call;
                let previous = &mut rows[written - 1];
                previous.registration = previous.registration.or(registration);
                previous.first_call = previous.first_call.or(first_call);
            } else {
                rows.swap(written, at);
                written += 1;
            }
        }
        rows.truncate(written);
        // Drain-mintable rows take slots first: drain-refused churn
        // (unbound or unproven rows the drain will refuse) must not
        // wall a genuine birth behind it. Count-neutral: the same
        // rows are counted in the same number of slots, only the
        // slot priority changes (registration order within each
        // class, as before). Rows the drain will refuse keep
        // fits=false exactly when oversubscribed, as before.
        // Mintability is judged once per row against drained state
        // plus the mappings staged ahead of it (the drain applies
        // those first), never inside the sort comparator.
        for row in &mut rows {
            row.mintable = row
                .registration
                .is_some_and(|at| self.staged_row_could_mint(at));
        }
        rows.sort_by_key(|row| (!row.mintable, row.registration.unwrap_or(usize::MAX)));
        let mut occupied = self.instance_state.records.len();
        for row in &mut rows {
            if row.registration.is_some()
                && !self
                    .instance_state
                    .by_key
                    .contains_key(self.joint_staged_key(row.row))
            {
                row.fits = occupied < self.instance_state.limit.min(MAX_REGISTRY_INSTANCES);
                // Earlier queued S1 registrations consume slots too. Counting
                // a later-refused physical row is conservative, never a grant.
                occupied = occupied
                    .checked_add(1)
                    .ok_or(JointReceiptInstallRefusal::Capacity)
                    .inspect_err(|_| self.latch_birth_capacity("plan_occupied"))?;
            }
        }
        rows.sort_unstable_by_key(|row| row.hash);
        Ok(JointRegistrationPlan {
            rows,
            staged_len: self.intake.staged().len(),
            records: self.instance_state.records.len(),
            limit: self.instance_state.limit,
            registry: self,
            _storage: storage,
        })
    }

    /// The production caller keeps one actual staging index for this batch.
    /// Standalone witness tests build that same index over their original rows.
    #[cfg(test)]
    pub(crate) fn reserve_admitted_joint_receipt(
        &mut self,
        input: &AdmittedInstanceCall,
    ) -> Result<JointReceiptReservation<'_>, JointReceiptInstallRefusal> {
        let mut plan = self.joint_registration_plan()?;
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        let position = plan.position(input, &window)?;
        let JointRegistrationPlan {
            rows,
            registry,
            _storage,
            ..
        } = plan;
        drop(rows);
        drop(_storage);
        registry.reserve_joint_receipt_at(input, position)
    }

    /// Whether a later birth's grant may still select Joint for an
    /// already-registered key: the record is an observed,
    /// non-exhausted, bound instance with no blocking negative that
    /// never returned a call, and its feed is untouched never-Joint.
    /// A sighting's coverage registers the instance S1Only when that
    /// pass holds none of its calls (no birth candidate); the birth
    /// that arrives with its first call must still select Joint, or
    /// the key stays S1Only for the run.
    pub(super) fn joint_upgrade_eligible(&self, key: &InstanceKey) -> bool {
        self.joint_upgrade_block(key).is_none()
    }

    /// Why [`Self::joint_upgrade_eligible`] refuses (`None`: eligible),
    /// as the gap reason naming the actual blocker: only calls that
    /// predate the birth are `joint_birth_after_calls`.
    pub(super) fn joint_upgrade_block(&self, key: &InstanceKey) -> Option<String> {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return Some("joint_birth_unregistered".into());
        };
        let Some(record) = self.instance_state.records.get(&id) else {
            return Some("joint_birth_unregistered".into());
        };
        if record.state != InstanceLifecycle::Observed {
            let cause = record
                .reason
                .map_or(record.state.label(), InstanceReason::label);
            return Some(format!("joint_birth_{cause}"));
        }
        if self.retired.contains(record.caller) {
            return Some("joint_birth_caller_retired".into());
        }
        let Some(semantics) = self.instance_state.semantics.get(&id) else {
            return Some("joint_birth_unregistered".into());
        };
        if semantics.authority_exhausted {
            return Some(format!(
                "joint_birth_{}",
                InstanceReason::AuthorityExhausted.label()
            ));
        }
        // Untouched: the instance never returned a call, so no call
        // predates the birth and no S1Only original was disposed
        // against its journal key.
        if semantics.api_returns.is_some()
            || semantics.historical_only_returns != 0
            || semantics.last_reduced.is_some()
        {
            return Some("joint_birth_after_calls".into());
        }
        for negative in self.negatives_matching(
            key.domain,
            key.image.task_cookie,
            key.image.exec_id,
            Some(key.router.get()),
            Some(semantics.module),
        ) {
            let cause = if negative.authority_exhausted {
                Some(InstanceReason::AuthorityExhausted)
            } else {
                negative.retirement
            };
            if let Some(cause) = cause {
                return Some(format!("joint_birth_{}", cause.label()));
            }
        }
        semantics.feed.upgrade_block().map(Into::into)
    }

    /// Whether a later birth's grant may reseed Joint for an
    /// already-registered key whose feed ended a segment: the record is
    /// an observed, non-exhausted, bound instance with no blocking
    /// negative, and its feed is a degraded S1Only feed holding its old
    /// receipt with drained staging and no watchdog trip. Unlike
    /// upgrade, reseed allows calls before the birth: the closed
    /// segment's loss stays counted, and the fresh receipt (same
    /// incarnation, strictly newer cut, at/above the recorded fence)
    /// starts a new Joint segment. Twin: [`Self::joint_doomed_awaiting`]
    /// shares these key-level gates; change both together.
    pub(super) fn joint_reseed_eligible(&self, key: &InstanceKey) -> bool {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return false;
        };
        let Some(record) = self.instance_state.records.get(&id) else {
            return false;
        };
        if record.state != InstanceLifecycle::Observed {
            return false;
        }
        if self.retired.contains(record.caller) {
            return false;
        }
        let Some(semantics) = self.instance_state.semantics.get(&id) else {
            return false;
        };
        if semantics.authority_exhausted {
            return false;
        }
        for negative in self.negatives_matching(
            key.domain,
            key.image.task_cookie,
            key.image.exec_id,
            Some(key.router.get()),
            Some(semantics.module),
        ) {
            if negative.authority_exhausted || negative.retirement.is_some() {
                return false;
            }
        }
        semantics.feed.reseed_eligible()
    }

    /// Whether this key's feed awaits a mint although its staging never
    /// drained: the same key-level gates as [`Self::joint_reseed_eligible`]
    /// (Observed, unretired, unexhausted, negatives clear) with the
    /// feed's doomed-awaiting arm instead of drained staging. Seals
    /// never cover a receiptless feed, so a fallback-doomed feed's
    /// backlog cannot drain by sealing; without this arm the reserve
    /// bypass, the drain reseed and the reseed-acceptance probe all
    /// strand it once the fence backlog refills (the joint wedge).
    /// The reseed that follows disposes the backlog first, counted
    /// under the segment's reason.
    pub(super) fn joint_doomed_awaiting(&self, key: &InstanceKey) -> bool {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return false;
        };
        let Some(record) = self.instance_state.records.get(&id) else {
            return false;
        };
        if record.state != InstanceLifecycle::Observed {
            return false;
        }
        if self.retired.contains(record.caller) {
            return false;
        }
        let Some(semantics) = self.instance_state.semantics.get(&id) else {
            return false;
        };
        if semantics.authority_exhausted {
            return false;
        }
        for negative in self.negatives_matching(
            key.domain,
            key.image.task_cookie,
            key.image.exec_id,
            Some(key.router.get()),
            Some(semantics.module),
        ) {
            if negative.authority_exhausted || negative.retirement.is_some() {
                return false;
            }
        }
        semantics.feed.reseed_doomed_awaiting()
    }

    /// Whether this pass's pending grant for the admitted key would
    /// reseed its voided feed: the same gates, in the same order, as
    /// the reseed arm of the birth application (linked journal,
    /// reseed eligibility, session health, then the feed's own
    /// acceptance of the receipt).
    pub(super) fn joint_reseed_will_accept(
        &self,
        input: &AdmittedInstanceCall,
        feed: &crate::semantics_key_use::JointStaging,
    ) -> bool {
        self.grants
            .joint_grants
            .get(&input.key)
            .is_some_and(|grant| {
                self.journal_linked()
                    && (self.joint_reseed_eligible(&input.key)
                        || self.joint_doomed_awaiting(&input.key))
                    && self.reseed_session_healthy()
                    && feed.reselect_refusal(&grant.receipt).is_none()
            })
    }

    /// Whether a reseed may arm now: the session published a full
    /// health window of clean passes since its last stuck-session
    /// abandon. Reseeds only — first-time arms never wait (F6
    /// re-scope, round 4): the gate bars re-entry into unauditable
    /// sessions, never new tracking.
    pub(super) fn reseed_session_healthy(&self) -> bool {
        self.disposal.session_healthy()
    }

    pub(super) fn reserve_joint_receipt_at(
        &mut self,
        input: &AdmittedInstanceCall,
        registration: usize,
    ) -> Result<JointReceiptReservation<'_>, JointReceiptInstallRefusal> {
        let original = input
            .collected_origin()
            .filter(|origin| origin.position() == input.h0_ordinal())
            .ok_or(JointReceiptInstallRefusal::SubjectMismatch)?;
        if self.instance_state.by_key.contains_key(&input.key)
            && !self.joint_upgrade_eligible(&input.key)
            && !self.joint_reseed_eligible(&input.key)
            && !self.joint_doomed_awaiting(&input.key)
        {
            return Err(JointReceiptInstallRefusal::AlreadySelected);
        }
        if self.grants.joint_grants.contains_key(&input.key) {
            return Err(JointReceiptInstallRefusal::AlreadyReserved);
        }
        // One `Capacity` arm per condition (same disjunction as
        // before, split only to name the firing arm for the
        // diagnostic latch; every arm returns the same error).
        if self.instance_state.negative_exhausted {
            self.latch_birth_capacity("reserve_negatives");
            return Err(JointReceiptInstallRefusal::Capacity);
        }
        if self.instance_state.identity_exhausted {
            self.latch_birth_capacity("reserve_identity");
            return Err(JointReceiptInstallRefusal::Capacity);
        }
        // A registered untouched or voided row already holds its record slot.
        if self.instance_state.records.len() >= self.instance_state.limit
            && !self.joint_upgrade_eligible(&input.key)
            && !self.joint_reseed_eligible(&input.key)
        {
            self.latch_birth_capacity("reserve_records");
            return Err(JointReceiptInstallRefusal::Capacity);
        }
        if self.grants.joint_grants.len() >= self.instance_state.limit.min(MAX_REGISTRY_INSTANCES) {
            self.latch_birth_capacity("reserve_grants");
            return Err(JointReceiptInstallRefusal::Capacity);
        }
        let reserve = self.semantic_storage_reserver();
        let key_bytes = match copied_key_bytes(&input.key) {
            Some(bytes) => bytes,
            None => {
                self.latch_birth_capacity("grant_key_bytes");
                return Err(JointReceiptInstallRefusal::Capacity);
            }
        };
        let key_storage = match reserve_joint_grant_storage(
            &mut self.grants.joint_grants,
            &mut self.grants.joint_grant_allocation,
            &mut self.grants.joint_grant_storage,
            &reserve,
            key_bytes,
        ) {
            Ok(storage) => storage,
            Err(refusal @ JointReceiptInstallRefusal::Capacity) => {
                self.latch_birth_capacity("grant_growth");
                return Err(refusal);
            }
            Err(refusal) => return Err(refusal),
        };
        Ok(JointReceiptReservation {
            key: Some(input.key.clone()),
            registry: self,
            original,
            caller: input.caller,
            registration,
            _key_storage: Some(key_storage),
        })
    }

    /// Re-read each staged original once before registration can consume any
    /// grant. A later same-key admission cannot select Joint for an earlier
    /// registration, even if a preparation caller chose the wrong sibling.
    pub(in crate::discovery::caller_registry) fn validate_joint_grants_staged(&mut self) {
        if self.grants.joint_grants.is_empty() {
            // The origin set tracks installed grants only: with no
            // grants it must be empty too. A stale entry here is a
            // sync leak that would regrow the per-pass walks with
            // history, so fail loud instead of returning quiet.
            debug_assert!(
                self.grants.origin_grant_keys.is_empty(),
                "no grants implies no origin keys"
            );
            return;
        }
        // A new epoch ages every stale application mark at once
        // (no clear-all walk): only marks written below count.
        self.grants.validate_epoch = self.grants.validate_epoch.saturating_add(1);
        let epoch = self.grants.validate_epoch;
        // A filtered grant for an already-registered key drops its
        // exempted original silently (neither S1Only-disposed nor
        // Joint-consumed). Name it, like any refused late birth.
        let mut dropped_registered: Vec<InstanceKey> = Vec::new();
        // Drops stay sticky within the pass (a later staged row
        // never resurrects a poisoned grant): collect them during
        // the staged walk (which borrows `staged`) and remove with
        // index sync afterwards.
        let mut staged_drops: Vec<InstanceKey> = Vec::new();
        #[cfg(test)]
        self.note_registry_visits(self.intake.staged().len());
        for (at, mutation) in self.intake.staged().iter().enumerate() {
            let (key, caller, original) = match mutation {
                Mutation::NoteInstance(input) => (&input.key, input.caller, None),
                Mutation::ObserveInstanceSemantic(input) => {
                    (&input.key, input.caller, Some(input.collected_origin()))
                }
                _ => continue,
            };
            let Some(grant) = self.grants.joint_grants.get_mut(key) else {
                continue;
            };
            if grant.origin.is_none() {
                continue;
            } // Existing cfg(test) algorithms only.
            let valid = match original {
                None => match grant.registration {
                    Some(registration) if registration == at => {
                        grant.application = Some(JointGrantApplication {
                            registration,
                            caller,
                            original: None,
                        });
                        grant.application_epoch = epoch;
                        true
                    }
                    Some(registration)
                        if registration < at
                            && grant.application_epoch == epoch
                            && grant.application.is_some() =>
                    {
                        true
                    }
                    _ => false,
                },
                Some(original) => {
                    if grant.application_epoch != epoch {
                        false
                    } else {
                        match grant.application.as_mut() {
                            Some(application) if application.original.is_none() => {
                                application.original = original;
                                original == grant.origin
                                    && application.caller == caller
                                    && matches!(mutation, Mutation::ObserveInstanceSemantic(input)
                                        if grant.receipt.proof().matches_admitted(input))
                            }
                            Some(_) => true,
                            None => false,
                        }
                    }
                }
            };
            if !valid {
                if self.instance_state.by_key.contains_key(key) {
                    dropped_registered.push(key.clone());
                }
                staged_drops.push(key.clone());
            }
        }
        for key in staged_drops {
            if self.grants.joint_grants.remove(&key).is_some() {
                self.index_grant_remove(Self::image_router_triple(&key));
                self.grants.origin_grant_keys.remove(&key);
            }
        }
        // Origin grants live beside their staged row: the origin
        // set (batch-bounded) replaces the whole-map sweep. Every
        // surviving origin must have validated above, this epoch.
        #[cfg(test)]
        self.note_registry_visits(self.grants.origin_grant_keys.len());
        let mut unvalidated: Vec<InstanceKey> = Vec::new();
        for key in self.grants.origin_grant_keys.clone() {
            let Some(grant) = self.grants.joint_grants.get(&key) else {
                debug_assert!(false, "the origin set tracks installed grants only");
                continue;
            };
            let keep = grant.application_epoch == epoch
                && grant.application.as_ref().is_some_and(|application| {
                    Some(application.registration) == grant.registration
                        && application.original == grant.origin
                });
            if !keep {
                if self.instance_state.by_key.contains_key(&key) {
                    dropped_registered.push(key.clone());
                }
                unvalidated.push(key);
            }
        }
        for key in unvalidated {
            if self.grants.joint_grants.remove(&key).is_some() {
                self.index_grant_remove(Self::image_router_triple(&key));
                self.grants.origin_grant_keys.remove(&key);
            }
        }
        for key in dropped_registered {
            if let Some(id) = self.instance_state.by_key.get(&key).copied()
                && let Some(record) = self.instance_state.records.get(&id)
            {
                self.record_gap(crate::discovery::caller_registry::RegistryGap {
                    caller: Some(record.caller),
                    module: Some(record.module),
                    pid: None,
                    subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                    reason: "joint_birth_original_mismatch".into(),
                    budget: None,
                    units: None,
                });
            }
        }
    }

    /// Legacy reducer algorithms install their existing scripted receipt.
    /// Production installation requires the original lexical witness port.
    #[cfg(test)]
    pub(crate) fn install_joint_receipt(
        &mut self,
        key: InstanceKey,
        receipt: crate::semantics_objects::journal::BootstrapReceipt,
    ) -> bool {
        if self.grants.joint_grants.len() >= self.instance_state.limit
            || self.grants.joint_grants.contains_key(&key)
        {
            return false;
        }
        let reserve = self.semantic_storage_reserver();
        let Some(bytes) = moved_key_bytes(&key) else {
            return false;
        };
        let Ok(storage) = reserve_joint_grant_storage(
            &mut self.grants.joint_grants,
            &mut self.grants.joint_grant_allocation,
            &mut self.grants.joint_grant_storage,
            &reserve,
            bytes,
        ) else {
            return false;
        };
        self.grants.joint_grants.insert(
            key.clone(),
            PendingJointGrant {
                receipt,
                origin: None,
                registration: None,
                application: None,
                application_epoch: 0,
                _key_storage: storage,
            },
        );
        self.index_grant_insert(Self::image_router_triple(&key));
        true
    }

    /// Test-only stale-grant pose: mark an installed joint grant
    /// with a scripted origin at a registration row, so the
    /// registration plan reads it as a grant from an older window
    /// whose staged row moved on (plan-level `SubjectMismatch`).
    /// jut_retry poses the same state inside the module; this
    /// exposes it to cross-module twins.
    #[cfg(test)]
    pub(crate) fn pose_joint_grant_stale_origin_for_test(
        &mut self,
        key: &InstanceKey,
        registration: usize,
    ) -> bool {
        let Some(grant) = self.grants.joint_grants.get_mut(key) else {
            return false;
        };
        grant.origin = Some(CollectedCallOrigin::scripted(999));
        grant.registration = Some(registration);
        self.grants.origin_grant_keys.insert(key.clone());
        true
    }

    #[cfg(test)]
    pub(crate) fn pending_joint_receipts_for_test(
        &self,
    ) -> Vec<(
        CollectedCallOrigin,
        crate::semantics_objects::journal::JournalDomainProof,
    )> {
        self.grants
            .joint_grants
            .values()
            .filter_map(|grant| Some((grant.origin?, grant.receipt.proof())))
            .collect()
    }

    /// Joint-mode feeds (the effects-tee guard reads this).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn joint_feeds(&self) -> usize {
        self.joint_feed.open_feeds()
    }

    /// Take queued reseed images for fresh births, clearing the queue
    /// (tests only: the Births tail pops bounded work items instead).
    #[cfg(test)]
    pub(crate) fn drain_joint_reseed_queue(&mut self) -> Vec<p11scope_ebpf_common::ImageIdentity> {
        for work in &self.grants.joint_reseed_queue {
            debug_assert!(
                self.grants
                    .joint_reseed_queued
                    .contains_key(&(work.image.task_cookie, work.image.exec_id)),
                "every queued reseed image is membership-mirrored"
            );
        }
        let drained = std::mem::take(&mut self.grants.joint_reseed_queue);
        self.grants.joint_reseed_queued.clear();
        drained.into_iter().map(|work| work.image).collect()
    }

    /// Push one reseed image as a fresh work item, mirroring its
    /// membership key. The queue keeps pop order (duplicates stay
    /// queued as their own items); the mirror counts them, so
    /// duplicate checks probe instead of scanning the queue.
    pub(super) fn push_joint_reseed(&mut self, image: p11scope_ebpf_common::ImageIdentity) {
        *self
            .grants
            .joint_reseed_queued
            .entry((image.task_cookie, image.exec_id))
            .or_default() += 1;
        self.grants
            .joint_reseed_queue
            .push_back(ReseedWork::fresh(image));
    }

    /// Whether the image already waits in the reseed queue (queued or
    /// partly processed): one probe, never a queue scan.
    pub(super) fn joint_reseed_pending(&self, image: &p11scope_ebpf_common::ImageIdentity) -> bool {
        self.grants
            .joint_reseed_queued
            .contains_key(&(image.task_cookie, image.exec_id))
    }

    /// Reseed work items waiting (queued or partly processed).
    pub(crate) fn joint_reseed_waiting(&self) -> usize {
        self.grants.joint_reseed_queue.len()
    }

    /// Pop the next reseed work item for the Births tail. The item
    /// stays membership-mirrored until [`Self::finish_joint_reseed`]
    /// (a partly processed image goes back through
    /// [`Self::requeue_joint_reseed_front`]).
    pub(crate) fn pop_joint_reseed(&mut self) -> Option<ReseedWork> {
        self.grants.joint_reseed_queue.pop_front()
    }

    /// Put a partly processed reseed item back at the front with its
    /// cursor: the next Births pass resumes it first.
    pub(crate) fn requeue_joint_reseed_front(&mut self, work: ReseedWork) {
        self.grants.joint_reseed_queue.push_front(work);
    }

    /// Retire one finished reseed item from the membership mirror.
    pub(crate) fn finish_joint_reseed(&mut self, image: p11scope_ebpf_common::ImageIdentity) {
        let key = (image.task_cookie, image.exec_id);
        if let Some(count) = self.grants.joint_reseed_queued.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                self.grants.joint_reseed_queued.remove(&key);
            }
        }
    }

    /// Queue reseed images for live Joint feeds. The machine calls
    /// this once per voided collect (stream voids never deliver a
    /// seal failure, so the delivery path cannot queue for them): a
    /// stream void ends all Joint history, so their next seals end
    /// their segments and the Births phase re-arms them for one more
    /// birth. Audit voids queue through delivery as well, and
    /// duplicates are skipped. A scoped void over-queues healthy
    /// feeds harmlessly: re-arm is idempotent and a Joint feed
    /// ignores a later birth. Bounded by the queue cap; the scan
    /// itself is bounded by the registry limit. Returns how many
    /// images were queued.
    pub(crate) fn queue_reseed_for_joint_feeds(&mut self) -> usize {
        use crate::semantics_key_use::FeedMode;
        self.queue_reseed_where(|record| record.feed.mode() == FeedMode::Joint)
    }

    /// Queue reseed images for feeds waiting on a rebirth: an ended
    /// segment with drained staging and no watchdog trip, or a
    /// fallback-doomed feed awaiting a mint whose staging never
    /// drained (seals never cover a receiptless feed). The machine
    /// calls this every Births phase before draining: a birth refused
    /// on transient pressure retries instead of stranding the feed
    /// until the next void. Duplicates are skipped; offers stay
    /// rate-limited (one birth per image per quantum at most).
    /// Bounded by the queue cap. Each pass pops at most
    /// [`RESEED_DRAIN_PER_PASS`] queued feeds and re-verifies the
    /// arms at the pop: stale entries (retired feeds, applied
    /// births, closed arms) drop, survivors re-queue to the back
    /// (fair round-robin — still-awaiting feeds re-offer every
    /// pass until a birth applies, exactly like the old scan).
    /// Returns how many images were queued.
    ///
    /// [`RESEED_DRAIN_PER_PASS`]: super::RESEED_DRAIN_PER_PASS
    pub(crate) fn queue_reseed_for_awaiting_feeds(&mut self) -> usize {
        let mut queued = 0usize;
        // Snapshot the intake: re-queued survivors go to the back
        // and wait for the next pass — otherwise one awaiting feed
        // would burn the whole 64-entry budget re-popping itself.
        let intake = self
            .grants
            .reseed_queue
            .len()
            .min(super::RESEED_DRAIN_PER_PASS);
        for _ in 0..intake {
            let Some(id) = self.grants.reseed_queue.pop_front() else {
                break;
            };
            #[cfg(test)]
            self.note_registry_visits(1);
            self.grants.reseed_queued.remove(&id);
            // Pop-verify: the arms may have closed since kindling
            // (a birth applied, the watchdog tripped, the cooldown
            // armed, the feed retired). Stale entries drop here.
            let awaiting = self
                .instance_state
                .semantics
                .get(&id)
                .is_some_and(|record| {
                    record.feed.reseed_eligible() || record.feed.reseed_doomed_awaiting()
                });
            if !awaiting {
                continue;
            }
            let Some(record) = self.instance_state.records.get(&id) else {
                continue;
            };
            let image = record.key.image;
            // Survivors re-queue below: re-insert first so every
            // exit below keeps the feed queued.
            if self.grants.reseed_queued.insert(id) {
                self.grants.reseed_queue.push_back(id);
            }
            if self.joint_reseed_pending(&image) {
                continue;
            }
            if self.grants.joint_reseed_queue.len() >= crate::discovery::instances::MAX_PENDING {
                break;
            }
            self.push_joint_reseed(image);
            queued += 1;
        }
        // Test-only differential (never a debug-wide scan on the
        // Births path): the full-registry oracle below runs only
        // under cfg(test), like the find_by_image differential.
        #[cfg(test)]
        {
            debug_assert!(
                self.reseed_coverage_holds(),
                "every arms-open feed is reseed-queued (missed hook?)"
            );
        }
        queued
    }

    /// Note one stuck pass on reseeded feeds (the commit lane re-armed
    /// with their staged calls unsettled): a feed whose streak
    /// degrades drops to S1 with a cooldown and one counted
    /// `joint_reentry_stuck_degraded` gap, so one reseed can never
    /// wedge the lane by itself. Pristine feeds never take part.
    /// The machine calls this from its re-arm path with the stuck
    /// session's feed ids and the re-arm clock.
    pub(crate) fn note_reseeded_stuck_passes(&mut self, ids: &[RegistryInstanceId], now_ns: u64) {
        for id in ids {
            let Some(record) = self.instance_state.records.get(id) else {
                continue;
            };
            let caller = record.caller;
            let Some(semantics) = self.instance_state.semantics.get_mut(id) else {
                continue;
            };
            let module = semantics.module;
            // A stuck pass may bump the streak (no tick leg), arm the
            // cooldown and bar (tick legs), and close the segment
            // (reseed arms): sync the queues however the note lands.
            let degraded = semantics.feed.note_reseeded_stuck_pass(now_ns);
            self.note_feed_changed(*id);
            if !degraded {
                continue;
            }
            self.joint_feed.feed_closed();
            self.record_gap(crate::discovery::caller_registry::RegistryGap {
                caller: Some(caller),
                module: Some(module),
                pid: None,
                subject: crate::inventory_present::JOINT_REENTRY_SUBJECT.into(),
                reason: "joint_reentry_stuck_degraded".into(),
                budget: None,
                units: None,
            });
        }
    }
}

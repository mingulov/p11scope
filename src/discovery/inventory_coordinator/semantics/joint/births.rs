//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics/joint.rs

use super::*;

/// Completion counters plus the transiently refused births the
/// machine may re-offer; the registry retains every actual grant.
/// A birth with no re-offer (or an exhausted one) remains S1 at its
/// original registration, though an instance registered untouched by
/// its sighting may still select Joint on its first call's birth.
pub(crate) struct PreparedBirthDisposition {
    pub(crate) installed: usize,
    pub(crate) reoffers: Vec<BirthReoffer>,
    /// Births of this batch still wait for their check: the next pass
    /// decides them, before any of their calls is staged.
    pub(crate) unfinished: bool,
    /// This pass's window accounting, filled by every Ok exit
    /// (the compiler enforces it: no exit compiles without
    /// stating its accounting). The wrapper observes `Some`
    /// exactly once at its single accounting point; `None` is
    /// not a pass (the already-decided repeat only — pinned).
    pub(crate) pass: Option<BirthsPassAccounting>,
}

/// Every (image, file) key holding a birth receipt in this
/// batch whose birth is not already a healthy duplicate,
/// deduplicated: the re-offer set for a batch-wide transient
/// refusal. A receipt whose every matched admission entry names
/// a key already holding an installed non-S1Only feed is the
/// same duplicate offer the per-key path would leave final
/// (`AlreadySelected`): re-offering it would evict a healthy
/// feed that never failed, so it is skipped. Receipts with no
/// matching entry, unheld keys, and S1Only-held keys still
/// re-offer, exactly as before — and so does a mixed receipt,
/// whose fresh partitions keep their birth.
/// One batch entry's re-offer lookup key: the journal binding
/// (domain, image cookie/exec, router) that receipts match.
pub(super) type EntryBindingKey = (
    crate::attach::capture::NativeDomainId,
    u64,
    u64,
    crate::discovery::instances::InstanceId,
);

/// Index one batch's admission entries by journal binding (D3):
/// one pass here, then one probe per receipt instance in
/// [`birth_reoffer_keys`] — never a receipts × entries nest.
/// Buckets hold every input (duplicate bindings keep each entry:
/// the old scan evaluated each, so the index must not collapse
/// them); refused/missing inputs stay out, exactly as the scan
/// skipped them.
pub(super) fn index_batch_entries(
    batch: &PreparedSemanticBatch,
) -> std::collections::HashMap<
    EntryBindingKey,
    Vec<&crate::discovery::caller_registry::instance_input::AdmittedInstanceCall>,
> {
    let mut by_binding = std::collections::HashMap::new();
    for entry in &batch.entries {
        let Some(Ok(input)) = entry.input.as_ref() else {
            continue;
        };
        let (domain, image, router, _) = input.journal_binding();
        by_binding
            .entry((domain, image.task_cookie, image.exec_id, router))
            .or_insert_with(Vec::new)
            .push(input);
    }
    by_binding
}

/// Why calls have no key details when the check of a birth never finished.
const BIRTH_NOT_CHECKED: &str =
    "the check of the process was cut short too often; its later calls have no key details either";

/// One provider instance of one process image.
type InstanceOf = (u64, u64, crate::discovery::instances::InstanceId);

fn instance_of(entry: &PreparedAdmission) -> Option<InstanceOf> {
    let Some(Ok(input)) = &entry.input else {
        return None;
    };
    let (_, image, router, _) = input.journal_binding();
    Some((image.task_cookie, image.exec_id, router))
}

/// The calls of each instance in the batch.
fn calls_per_instance(batch: &PreparedSemanticBatch) -> BTreeMap<InstanceOf, usize> {
    let mut calls = BTreeMap::new();
    for instance in batch.entries.iter().filter_map(instance_of) {
        *calls.entry(instance).or_insert(0) += 1;
    }
    calls
}

/// What a refusal of the whole batch costs: the calls at the provider
/// instances whose birth it held, and how many processes made them. A
/// process whose key history is already followed loses nothing by it.
fn batch_extent(registry: &CallerRegistry, batch: &PreparedSemanticBatch) -> String {
    let held: BTreeSet<InstanceOf> = batch
        .current
        .iter()
        .filter(|receipt| receipt.birth_quantum().is_some())
        .flat_map(|receipt| {
            let image = receipt.image();
            receipt
                .instances()
                .iter()
                .map(move |router| (image.task_cookie, image.exec_id, *router))
        })
        .collect();
    let mut processes = BTreeSet::new();
    let mut calls = 0usize;
    for entry in &batch.entries {
        if let Some(instance) = instance_of(entry)
            && held.contains(&instance)
            && let Some(Ok(input)) = &entry.input
            && !registry.held_feed_is_healthy_duplicate(input)
        {
            calls += 1;
            processes.insert((instance.0, instance.1));
        }
    }
    format!("{calls} calls of {} processes", processes.len())
}

pub(super) fn deferred_disposition(
    registry: &mut CallerRegistry,
    batch: &PreparedSemanticBatch,
    deferred_reason: String,
    original_reason: String,
) -> Vec<BirthReoffer> {
    // Batch-wide deferrals are always capacity-born (resource room,
    // association capacity, or a transient registration refusal at
    // the three call sites): never a mint trigger.
    let reoffers: Vec<BirthReoffer> = birth_reoffer_keys(registry, batch)
        .into_iter()
        .map(|(image, file)| BirthReoffer {
            caller: None,
            image,
            file,
            reason: original_reason.clone(),
            transient_pressure: true,
        })
        .collect();
    if reoffers.is_empty() {
        // Every birth-bearing receipt duplicates an installed
        // feed: nothing was delayed, so no delay is disclosed.
        return reoffers;
    }
    let extent = batch_extent(registry, batch);
    disclose_s1_birth_deferred(registry, None, None, format!("{deferred_reason}: {extent}"));
    reoffers
}

/// OD33/R-50 wedge guard: latch the lane's journal linkage from its
/// drain producers, and bar the whole birth path when unlinked. A
/// Joint feed fed only bare CALL rows (no journal BEGIN/END) wedges
/// awaiting seals that never come, so an unlinked lane installs no
/// grant, reads no marker word, and makes no per-birth gap — it
/// records the one lane disclosure and reports zero installs, and the
/// batch stages S1 directly. Linked lanes run the birth path (`None`).
pub(super) fn refuse_unlinked_joint_births(
    registry: &mut CallerRegistry,
    producers: &SessionDrainProducers,
) -> Option<PreparedBirthDisposition> {
    registry.note_journal_linked(producers.journal_linked());
    if producers.journal_linked() {
        return None;
    }
    registry.disclose_joint_journal_unavailable_once();
    // The Births phase calls this only after the domain check, so
    // the producers' domain is the batch's (an unlinked lane has
    // no outage to track: zero installs, zero refused).
    Some(PreparedBirthDisposition {
        installed: 0,
        reoffers: Vec::new(),
        unfinished: false,
        pass: Some(BirthsPassAccounting {
            domain: producers.native_domain(),
            installed: 0,
            refused: 0,
            causes: Vec::new(),
        }),
    })
}

/// Which unposeable prepare gate a test forces (see
/// `force_prepare_refusal_for_test`): each arm refuses with its
/// production variant and funnel note.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ForcePrepareRefusal {
    Duplicate,
    CapacityCount,
    CapacityBytes,
}

#[cfg_attr(not(test), allow(dead_code))] // Staged ports; no Joint lane uses them yet.
impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Test-only arm for the prepare gates whose triggers no fixture
    /// can pose (a duplicated association needs two receipts sharing
    /// one instance; the capacity gates need a `usize`-scale instance
    /// sum): the armed gate refuses with its production variant and
    /// funnel note, so the twin pins everything downstream of the
    /// trigger. One-shot, cleared when read.
    #[cfg(test)]
    pub(crate) fn force_prepare_refusal_for_test(&mut self, site: ForcePrepareRefusal) {
        self.joint_births.test_force_prepare_refusal = Some(site);
    }

    /// Take the one-shot forced arm for one gate. Takes only the
    /// flag slot (not `&mut self`) so gates can read it while the
    /// staged batch stays borrowed.
    #[cfg(test)]
    fn take_forced_prepare_refusal(
        slot: &mut Option<ForcePrepareRefusal>,
        site: ForcePrepareRefusal,
    ) -> bool {
        if *slot == Some(site) {
            *slot = None;
            true
        } else {
            false
        }
    }

    /// Join the paid actual claim result to the original New exactly once.
    /// Native I/O borrows only disjoint registry/binding/adapter fields; no
    /// callback owns or replaces the coordinator. Storage failure precedes
    /// New consumption, while native/deadline refusal is final disclosed S1.
    pub(crate) fn prepare_joint_births(
        &mut self,
        ingested: &IngestedRaw,
        producers: &SessionDrainProducers,
        births: &mut RetainedJointBirths,
        mut consume: impl FnMut(
            &mut crate::semantic_capture::BirthOffer,
            Option<crate::semantic_capture::CommittedAbsenceBirth>,
            &AdmittedInstanceCall,
            &SemanticCallerBinding,
            &JournalDomainProof,
            &JournalAdapter,
        ) -> Result<
            crate::semantic_capture::RetainedBirthWitness,
            crate::attach::BirthObservationRefusal,
        >,
    ) -> Result<PreparedBirthDisposition, RawQuantumRefusal> {
        let adapter = self.joint_capture.adapter();
        if let Err(refusal) = ingested.validate_owner(adapter, producers) {
            if let Some(PendingSemanticBatch::Prepared(batch)) = self
                .semantic_finalizer
                .as_mut()
                .and_then(|state| state.pending_semantic.as_mut())
            {
                note_prepare_birth_drop(
                    batch,
                    &mut self.joint_births.joint_birth_funnel.prepare_owner,
                );
            }
            return Err(refusal);
        }
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            return Err(RawQuantumRefusal::Admission);
        };
        if batch.domain != producers.native_domain() {
            note_prepare_birth_drop(
                batch,
                &mut self.joint_births.joint_birth_funnel.prepare_owner,
            );
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if batch.births_decided {
            // Not a pass: the wrapper observes nothing for a
            // repeat (the loss-window and staged gaps stay exactly
            // as the deciding pass left them).
            return Ok(PreparedBirthDisposition {
                installed: 0,
                reoffers: Vec::new(),
                unfinished: false,
                pass: None,
            });
        }
        if batch.claim_cursor != batch.entries.len() || batch.stage_cursor != 0 {
            note_prepare_birth_drop(
                batch,
                &mut self.joint_births.joint_birth_funnel.prepare_cursor,
            );
            return Err(RawQuantumRefusal::Admission);
        }
        let mut preamble_failed = false;
        for entry in &batch.entries {
            // An admission retained as plain S1 is not claimed as
            // Joint evidence: it stages no birth and names no original.
            if let Some(Ok(input)) = &entry.input
                && !input.plain_s1()
                && (entry.claim.is_none()
                    || entry.token != input.h0_ordinal()
                    || (!ingested.matches_admission(input)
                        && !ingested.matches_retained_admission(input, adapter)))
            {
                preamble_failed = true;
                break;
            }
        }
        if preamble_failed {
            note_prepare_birth_drop(
                batch,
                &mut self.joint_births.joint_birth_funnel.prepare_entry,
            );
            return Err(RawQuantumRefusal::Admission);
        }
        // OD33/R-50 wedge guard, after the admission preamble (whose
        // refusals stand unchanged) and before any birth work: an
        // unlinked lane decides zero births here, like the empty and
        // capacity paths below.
        if let Some(disposition) = refuse_unlinked_joint_births(&mut self.registry, producers) {
            if let Some(PendingSemanticBatch::Prepared(batch)) = self
                .semantic_finalizer
                .as_mut()
                .and_then(|state| state.pending_semantic.as_mut())
            {
                let drops = crate::semantic_capture::count_birth_receipts(batch.current_receipts());
                self.joint_births.joint_birth_funnel.unlinked = self
                    .joint_births
                    .joint_birth_funnel
                    .unlinked
                    .saturating_add(drops);
                batch.births_decided = true;
            }
            // Unlinked drops count exactly in the funnel beside the
            // once-per-lane disclosure; the wrapper observes the
            // zeroed accounting the guard filled (an unlinked lane
            // has no outage to track: the window only flushes, and
            // accumulating would restate the pinned one-disclosure
            // contract).
            return Ok(disposition);
        }
        let sum = batch
            .current
            .iter()
            .filter(|receipt| receipt.birth_quantum().is_some())
            .try_fold(0usize, |count, receipt| {
                count.checked_add(receipt.instances().len())
            });
        let overflowed = sum.is_none();
        #[cfg(test)]
        let overflowed = overflowed
            || Self::take_forced_prepare_refusal(
                &mut self.joint_births.test_force_prepare_refusal,
                ForcePrepareRefusal::CapacityCount,
            );
        let count = match sum {
            Some(count) if !overflowed => count,
            _ => {
                note_prepare_birth_drop(
                    batch,
                    &mut self.joint_births.joint_birth_funnel.prepare_capacity_count,
                );
                return Err(RawQuantumRefusal::Capacity);
            }
        };
        if count == 0 {
            batch.births_decided = true;
            let domain = batch.domain;
            // A birthless pass still observes (flush-only): the
            // wrapper runs the sweep and the window flush.
            return Ok(PreparedBirthDisposition {
                installed: 0,
                reoffers: Vec::new(),
                unfinished: false,
                pass: Some(BirthsPassAccounting {
                    domain,
                    installed: 0,
                    refused: 0,
                    causes: Vec::new(),
                }),
            });
        }
        let sized = allocation_bytes::<BirthAssociation>(count);
        let sizing_failed = sized.is_none();
        #[cfg(test)]
        let sizing_failed = sizing_failed
            || Self::take_forced_prepare_refusal(
                &mut self.joint_births.test_force_prepare_refusal,
                ForcePrepareRefusal::CapacityBytes,
            );
        let reserve = self.registry.semantic_storage_reserver();
        let bytes = match sized {
            Some(bytes) if !sizing_failed => bytes,
            _ => {
                note_prepare_birth_drop(
                    batch,
                    &mut self.joint_births.joint_birth_funnel.prepare_capacity_bytes,
                );
                return Err(RawQuantumRefusal::Capacity);
            }
        };
        let Ok(_association_storage) = reserve.reserve(bytes) else {
            batch.births_decided = true;
            return Ok(Self::defer_batch_outcome(
                &mut self.registry,
                batch,
                count,
                "joint_birth_deferred_resource_capacity".into(),
                "semantic_resource_capacity".into(),
            ));
        };
        let mut association = Vec::<BirthAssociation>::new();
        if association.try_reserve_exact(count).is_err() {
            batch.births_decided = true;
            return Ok(Self::defer_batch_outcome(
                &mut self.registry,
                batch,
                count,
                "joint_birth_deferred_association_capacity".into(),
                "joint_birth_association_capacity".into(),
            ));
        }
        assert!(
            association.capacity() <= count,
            "original association index was precharged"
        );
        for (current, receipt) in batch.current.iter().enumerate() {
            let Some(quantum) = receipt.birth_quantum() else {
                continue;
            };
            let image = receipt.image();
            for router in receipt.instances() {
                association.push(BirthAssociation {
                    image_router: ((image.task_cookie, image.exec_id), router.get()),
                    quantum,
                    current,
                    entry: None,
                    matched_sibling: false,
                    refusal: None,
                    deferred: None,
                });
            }
        }
        // One increasing admission walk. The first entry for an exact
        // origin remains authoritative, even if its later claim refused.
        let inputs = batch.entries.iter().enumerate().filter_map(|(at, entry)| {
            let input = entry.input.as_ref()?.as_ref().ok()?;
            if input.plain_s1() {
                return None;
            }
            let (_, image, router, _) = input.journal_binding();
            let origin = input.collected_origin()?.quantum();
            Some((
                at,
                ((image.task_cookie, image.exec_id), router.get()),
                origin,
            ))
        });
        let duplicated = associate_birth_origins(&mut association, inputs).is_err();
        #[cfg(test)]
        let duplicated = duplicated
            || Self::take_forced_prepare_refusal(
                &mut self.joint_births.test_force_prepare_refusal,
                ForcePrepareRefusal::Duplicate,
            );
        if duplicated {
            note_prepare_birth_drop(
                batch,
                &mut self.joint_births.joint_birth_funnel.prepare_duplicate,
            );
            return Err(RawQuantumRefusal::Admission);
        }
        // Descending original positions allow moving each Current once with
        // swap_remove; earlier indices remain valid without another table.
        association.sort_unstable_by_key(|link| {
            (
                std::cmp::Reverse(link.current),
                link.entry.unwrap_or(usize::MAX),
            )
        });
        let mut registrations = match self.registry.joint_registration_plan() {
            Ok(registrations) => registrations,
            Err(refusal) => {
                batch.births_decided = true;
                let refusal = BirthRefusal::Registration(refusal);
                if refusal.transient() {
                    return Ok(Self::defer_batch_outcome(
                        &mut self.registry,
                        batch,
                        count,
                        refusal.deferred_reason(),
                        refusal.reason(),
                    ));
                }
                let reason = refusal.reason();
                let extent = batch_extent(&self.registry, batch);
                disclose_s1_birth_refusal(
                    &mut self.registry,
                    None,
                    None,
                    format!("{reason}: {extent}"),
                );
                let domain = batch.domain;
                return Ok(PreparedBirthDisposition {
                    installed: 0,
                    reoffers: Vec::new(),
                    unfinished: false,
                    pass: Some(BirthsPassAccounting {
                        domain,
                        installed: 0,
                        refused: count,
                        causes: vec![reason],
                    }),
                });
            }
        };
        batch.births_decided = true;
        let mut installed = 0;
        let mut cursor = 0;
        // Births this pass could not decide: checks that were cut short, and
        // those it had no time left for.
        let mut cut = Vec::new();
        let mut unread = Vec::new();
        let mut pass_over = false;
        while cursor < association.len() {
            // A refusal may not stage a gap while the registration plan
            // retains its original positions: the next sibling still
            // needs that same unchanged index.
            let first = cursor;
            let current = association[cursor].current;
            let entry = association[cursor].entry;
            while cursor < association.len() && association[cursor].current == current {
                cursor += 1;
            }
            if pass_over {
                unread.push(batch.current.swap_remove(current));
                continue;
            }
            let Some(entry) = entry else {
                let receipt = &batch.current[current];
                association[first].refusal = Some((
                    self.semantic_bindings
                        .find_by_image(batch.domain, receipt.image())
                        .map(|binding| binding.caller()),
                    BirthRefusal::NoAdmission,
                ));
                // A stale sibling cannot re-offer a file beneath a
                // uniquely matched receipt. The matched candidate owns
                // its normal retry/refusal policy; this row stays S1.
                if may_reoffer_unmatched_receipt(&association[first..cursor]) {
                    association[first].deferred = retry_without_admission_deferral(
                        receipt.birth_retry(),
                        receipt.image(),
                        receipt.endpoint().file_slot,
                    );
                }
                continue;
            };
            let Some(Ok(input)) = batch.entries[entry].input.as_ref() else {
                unreachable!("original index was checked");
            };
            let caller = Some(input.journal_binding().3);
            let proof = match batch.entries[entry].claim {
                Some(Ok(proof)) => proof,
                // The FIRST actual same-key original governs this batch's
                // feed selection. A later Ok cannot replace a refused claim.
                claim => {
                    association[first].refusal =
                        Some((caller, BirthRefusal::Claim(claim.and_then(Result::err))));
                    continue;
                }
            };
            // The binding's first call is the dead predecessor's (it ran
            // before this batch's quarantine-end proof): its proof must
            // not bind the successor's birth, and the registry admits a
            // grant only for the key's first staged call. Defer: the
            // calls stay S1 under the named delay, and the re-offer
            // evicts and re-mints the observation, so the next batch
            // binds a fresh key whose birth installs cleanly.
            if batch.entries[entry].defers_birth(adapter) {
                let receipt = &batch.current[current];
                association[first].refusal = Some((caller, BirthRefusal::PredecessorFirst));
                // Stuck proof, not pressure: may mint past a dead key.
                association[first].deferred = Some(DeferredBirth {
                    image: receipt.image(),
                    file: receipt.endpoint().file_slot,
                    transient_pressure: false,
                });
                continue;
            }
            let Some(binding) = self.semantic_bindings.get(input.journal_binding().3) else {
                association[first].refusal = Some((caller, BirthRefusal::Unbound));
                continue;
            };
            let receipt = &batch.current[current];
            if !receipt.matches_birth_admission(input, binding, &proof) {
                association[first].refusal = Some((caller, BirthRefusal::AdmissionMismatch));
                continue;
            }
            // Captured while the receipt sits at `current`: the
            // re-offer key if a capacity arm below refuses.
            let reoffer_key = (receipt.image(), receipt.endpoint().file_slot);
            let birth_key = (
                reoffer_key.0.task_cookie,
                reoffer_key.0.exec_id,
                reoffer_key.1,
            );
            // A second offer for a process whose key history is already
            // followed: nothing is installed, evicted or lost, so there is
            // nothing to tell. Decided before any per-key allocation; all
            // other keys keep the witness-first order below.
            if registrations.peek_healthy_duplicate(input, &batch.registrations) {
                continue;
            }
            // Its checks ran out of time too often: no further one, and no
            // new observation either.
            if self.birth_reoffer.gave_up_on(birth_key) {
                association[first].refusal = Some((
                    caller,
                    BirthRefusal::Native(crate::attach::BirthObservationRefusal::TakeDeadline),
                ));
                continue;
            }
            // The deterministic early gates (B3, round 13) are read
            // before any fallible reservation: a birth they refuse is
            // final whatever the resource room, so a full witness table
            // must never turn it into a deferred resource refusal (and
            // a re-offer) or charge witness capacity for it. No feed
            // mutation happens between here and the gates below, so
            // the verdicts cannot go stale.
            let segment_doomed = registrations.joint_reselect_segment_doomed(input, &proof);
            let stuck_barred = registrations.joint_reselect_stuck_barred(input, &proof);
            let unhealthy = registrations.joint_reselect_unhealthy(input);
            let early_refused = unhealthy || segment_doomed || stuck_barred;
            let reserved = if early_refused {
                None
            } else {
                let Ok(slot) = births.reserve_for_current(
                    &reserve,
                    receipt,
                    &mut self.joint_births.joint_birth_funnel.resource,
                ) else {
                    association[first].refusal = Some((caller, BirthRefusal::Resource));
                    association[first].deferred = Some(DeferredBirth {
                        image: reoffer_key.0,
                        file: reoffer_key.1,
                        transient_pressure: true,
                    });
                    continue;
                };
                Some(slot)
            };
            let reservation = if early_refused {
                None
            } else {
                Some(match registrations.reserve(input, &batch.registrations) {
                    Ok(reservation) => reservation,
                    Err(refusal) => {
                        // AlreadySelected on an S1Only feed means the
                        // registration drained before this first birth:
                        // the same transient skew as a capacity wall,
                        // recoverable by the same bounded re-offer. An
                        // AlreadySelected Joint feed is a healthy
                        // duplicate offer and stays final.
                        let selected_s1only = refusal
                        == crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal::AlreadySelected
                        && registrations.admitted_feed_is_s1only(input);
                        let refusal = BirthRefusal::Registration(refusal);
                        // Deferred only on transient pressure (capacity,
                        // storage, or the same transient skew): never a
                        // mint trigger.
                        if refusal.transient() || selected_s1only {
                            association[first].deferred = Some(DeferredBirth {
                                image: reoffer_key.0,
                                file: reoffer_key.1,
                                transient_pressure: true,
                            });
                        }
                        association[first].refusal = Some((caller, refusal));
                        continue;
                    }
                })
            };
            let receipt = batch.current.swap_remove(current);
            let candidate = match receipt.into_birth_candidate() {
                Ok(candidate) => candidate,
                Err(receipt) => {
                    batch.current.push(receipt);
                    association[first].refusal = Some((caller, BirthRefusal::Candidate));
                    continue;
                }
            };
            // Early gates before native consume, in the arm's own
            // precedence (health, then segment doom, then the stuck
            // bar): each refuses here — final, never deferred —
            // instead of installing a grant and retaining a witness
            // only for the arm to refuse it. Live, installed-then-
            // refused reseeds filled the 4,096 witness slots and
            // stopped the lane on provider storage; the probes keep
            // the table for births that can arm. A queued rebirth
            // retries from the next fresh proof (refinds re-offer;
            // voids lift the bar, as does a served cooldown in a
            // healthy session; clean passes open the window). The
            // cooldown tick runs after this pass's births, so the pass
            // that serves it still refuses StuckBarred and the reseed
            // re-offers on the next pass (one pass of delay).
            // Worst case a probe misses and the arm refuses as before.
            if unhealthy {
                drop(reservation);
                drop(reserved);
                association[first].refusal = Some((caller, BirthRefusal::SessionUnhealthy));
                continue;
            }
            // Last gate before native consume: a same-proof birth for
            // a fallback-closed proof-destroyed feed would install a
            // grant and retain a witness only for the drain to
            // refuse it as segment-unresumable, so it refuses here
            // instead — final, never deferred (no fresh instance
            // escapes its own proof's doom). Worst case the probe
            // misses and the drain refuses as before.
            if segment_doomed {
                drop(reservation);
                drop(reserved);
                // The adapter's successor decision names the wait: a
                // backoff after an unproductive successor, or the plain
                // doom (no successor may mint for this proof yet).
                let refusal = if adapter.successor_backoff_for(&proof).is_some() {
                    BirthRefusal::SuccessorBackoff
                } else {
                    BirthRefusal::SegmentUnresumable
                };
                association[first].refusal = Some((caller, refusal));
                continue;
            }
            if stuck_barred {
                drop(reservation);
                drop(reserved);
                association[first].refusal = Some((caller, BirthRefusal::StuckBarred));
                continue;
            }
            // Every early gate refused above, so both reservations exist.
            let (Some(mut slot), Some(reservation)) = (reserved, reservation) else {
                unreachable!("only an early-refused birth skips its reservations");
            };
            let absence = slot.take_absence();
            let mut offer = crate::semantic_capture::BirthOffer::new(candidate);
            let witness = match consume(&mut offer, absence, input, binding, &proof, adapter) {
                Ok(witness) => witness,
                Err(reason) => {
                    drop(reservation);
                    // Out of time says nothing about the process. Its birth
                    // stays in this batch, on its own observation: a new one
                    // would need another scan, and its calls would lose their
                    // provider until then.
                    if reason == crate::attach::BirthObservationRefusal::TakeDeadline
                        && let Some(candidate) = offer.candidate.take()
                        && offer
                            .absence
                            .take()
                            .is_none_or(|absence| slot.retain_absence(absence).is_ok())
                    {
                        if !offer.read {
                            pass_over = true;
                            unread.push(candidate.into_receipt());
                            continue;
                        }
                        if self.birth_reoffer.birth_check_was_cut(birth_key) {
                            cut.push(candidate.into_receipt());
                            continue;
                        }
                    }
                    association[first].refusal = Some((caller, BirthRefusal::Native(reason)));
                    continue;
                }
            };
            if !witness.matches_original(input, binding, &proof) || !slot.accepts(&witness) {
                drop(reservation);
                drop(slot);
                association[first].refusal = Some((caller, BirthRefusal::OriginalMismatch));
                continue;
            }
            if let Err((reservation, refusal)) = reservation.install(input, &witness) {
                drop(reservation);
                association[first].refusal = Some((caller, BirthRefusal::Install(refusal)));
                continue;
            }
            slot.retain(witness);
            // An install clears the key's decline streak: pressure
            // cleared for this key, so a later episode gets a fresh
            // bounded grace instead of inheriting this one's.
            self.birth_reoffer.installed(birth_key);
            installed += 1;
        }
        drop(registrations);
        // The normal tail states its pass accounting beside every
        // batch-wide Ok exit above; the wrapper observes once.
        let refused_causes: Vec<String> = association
            .iter()
            .filter_map(|link| link.refusal.map(|(_, refusal)| refusal.reason()))
            .collect();
        let pass = BirthsPassAccounting {
            domain: batch.domain,
            installed,
            refused: refused_causes.len(),
            causes: refused_causes,
        };
        let mut reoffers = Vec::new();
        let mut calls = None;
        for link in &association {
            if let Some((caller, refusal)) = link.refusal {
                // The observer gave up, so it says what that cost.
                if matches!(
                    refusal,
                    BirthRefusal::Native(crate::attach::BirthObservationRefusal::TakeDeadline)
                ) && let Some(caller) = caller
                {
                    let lost = link
                        .entry
                        .and_then(|entry| instance_of(&batch.entries[entry]))
                        .and_then(|instance| {
                            calls
                                .get_or_insert_with(|| calls_per_instance(batch))
                                .get(&instance)
                                .copied()
                        })
                        .unwrap_or(0);
                    self.registry.note_calls_without_details(
                        caller,
                        None,
                        lost as u64,
                        BIRTH_NOT_CHECKED,
                    );
                }
                let pid = caller
                    .and_then(|caller| self.adapter.record(caller))
                    .map(|record| record.pid);
                match &link.deferred {
                    Some(deferred) => {
                        disclose_s1_birth_deferred(
                            &mut self.registry,
                            caller,
                            pid,
                            refusal.deferred_reason(),
                        );
                        reoffers.push(BirthReoffer {
                            caller,
                            image: deferred.image,
                            file: deferred.file,
                            reason: refusal.reason(),
                            transient_pressure: deferred.transient_pressure,
                        });
                    }
                    _ => {
                        disclose_s1_birth_refusal(
                            &mut self.registry,
                            caller,
                            pid,
                            refusal.reason(),
                        );
                    }
                }
            }
        }
        births.order_for_native_reads();
        let unfinished = !cut.is_empty() || !unread.is_empty();
        if unfinished {
            // Only the births still owed keep their offer. The last one is
            // decided first: those not looked at yet come before the checks
            // that were cut short, so a slow process holds up only itself.
            for receipt in &mut batch.current {
                receipt.end_birth_offer();
            }
            batch.current.append(&mut cut);
            batch.current.extend(unread.into_iter().rev());
            batch.births_decided = false;
        }
        // A pass that decided nothing is none for the loss window.
        let pass = (!unfinished || pass.installed != 0 || pass.refused != 0).then_some(pass);
        self.joint_births.joint_births_installed = self
            .joint_births
            .joint_births_installed
            .saturating_add(installed as u64);
        Ok(PreparedBirthDisposition {
            installed,
            reoffers,
            unfinished,
            pass,
        })
    }

    /// D2 structural exit: the ONLY production caller path from
    /// Phase::Births into birth preparation, and the single
    /// per-pass accounting point. Every Ok exit of
    /// `prepare_joint_births` states its pass accounting in the
    /// disposition (the struct field makes a silent exit
    /// uncompilable), and this wrapper observes it exactly once
    /// here — no other `observe_births_pass_outcome` call exists.
    /// A repeat on an already-decided batch is not a pass (its
    /// accounting is `None`: nothing observed). Err is terminal
    /// for the batch (fail closed) EXCEPT a batch that is not
    /// this lane's: owner refusals (`is_owner_refusal` — the
    /// `validate_owner` set) re-raise untouched (never marked,
    /// never charged) so the machine retains Births as before;
    /// every other refusal is accounted once as a typed, counted
    /// loss row with the refusal reason, the batch is marked
    /// decided, and the machine continues with the next pass —
    /// never latched, never retried.
    pub(crate) fn decide_joint_births(
        &mut self,
        ingested: &IngestedRaw,
        producers: &SessionDrainProducers,
        births: &mut RetainedJointBirths,
        consume: impl FnMut(
            &mut crate::semantic_capture::BirthOffer,
            Option<crate::semantic_capture::CommittedAbsenceBirth>,
            &AdmittedInstanceCall,
            &SemanticCallerBinding,
            &JournalDomainProof,
            &JournalAdapter,
        ) -> Result<
            crate::semantic_capture::RetainedBirthWitness,
            crate::attach::BirthObservationRefusal,
        >,
    ) -> Result<PreparedBirthDisposition, RawQuantumRefusal> {
        let disposition = match self.prepare_joint_births(ingested, producers, births, consume) {
            Ok(disposition) => disposition,
            // Not this lane's batch: retain untouched, exactly as
            // before (no decided mark, no loss row — only
            // preparation's pre-existing funnel note stands).
            // The owner set is exhaustive by construction (a new
            // refusal variant fails to compile until classified).
            Err(refusal) if refusal.is_owner_refusal() => return Err(refusal),
            Err(refusal) => {
                let reason = format!("joint_birth_terminal_{}", refusal.code());
                // The affected births at receipt granularity: the
                // instance-granularity count may itself be the
                // overflow, but birth-bearing receipts are always
                // countable. No pending batch means no prepared
                // births (affected zero, nothing to mark decided).
                let (domain, affected, extent) = match self
                    .semantic_finalizer
                    .as_mut()
                    .and_then(|state| state.pending_semantic.as_mut())
                {
                    Some(PendingSemanticBatch::Prepared(batch)) => {
                        let affected = batch
                            .current
                            .iter()
                            .filter(|receipt| receipt.birth_quantum().is_some())
                            .count();
                        batch.births_decided = true;
                        (batch.domain, affected, batch_extent(&self.registry, batch))
                    }
                    _ => (producers.native_domain(), 0, "no batch was held".into()),
                };
                disclose_s1_birth_refusal(
                    &mut self.registry,
                    None,
                    None,
                    format!("{reason}: {extent}"),
                );
                PreparedBirthDisposition {
                    installed: 0,
                    reoffers: Vec::new(),
                    unfinished: false,
                    pass: Some(BirthsPassAccounting {
                        domain,
                        installed: 0,
                        refused: affected,
                        causes: vec![reason],
                    }),
                }
            }
        };
        // The single accounting point: every pass — Ok exits and
        // terminal refusals alike — observes here, exactly once.
        // Repeats carry no accounting and observe nothing.
        if let Some(pass) = &disposition.pass {
            Self::observe_births_pass_outcome(
                &mut self.registry,
                &mut self.joint_capture,
                &self.semantic_bindings,
                &mut self.joint_loss_window,
                pass.domain,
                pass.installed,
                pass.refused,
                &pass.causes,
            );
        }
        Ok(disposition)
    }
}

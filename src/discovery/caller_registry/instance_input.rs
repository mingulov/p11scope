//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Sealed H2 consumer inputs. H3 must consume runtime proofs here; these
//! reference builders never exist in a production build.
#![cfg_attr(not(test), allow(dead_code))]

use super::{
    BudgetRefusal, CallerId, CallerRegistry, MappingState, ModuleId, ModuleKey, Mutation,
    RegistryGap,
};
use crate::attach::capture::NativeDomainId;
use crate::discovery::engine::inventory_coordinator::semantics::{
    SemanticCallerBinding, module_key_names_object,
};
use crate::discovery::instances::{InstanceId, Route};
use crate::inventory_semantics::{AttestedSubset, LaneCoverage, LaneNegative};
use crate::semantic_capture::{Endpoint, InvalidationScope, RoutedCall};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use crate::semantics_edge::{EdgeSemantics, EffectOrigin, NoSink, SemanticCall};
use crate::semantics_key_use::{FeedMode, JointStaging, KeyUseTee, StagingRefusal};
use crate::semantics_objects::journal::joint_driver::{CollectedCallOrigin, JointResourceOrigin};
use p11scope_ebpf_common::object_wire::ValidatedObjectCall;
use p11scope_ebpf_common::{Event, ImageIdentity, SlotSemantics};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};

pub(crate) const MAX_REGISTRY_INSTANCES: usize = 4096;
pub(crate) const MAX_INSTANCE_NEGATIVE_SCOPES: usize = 4096;

impl CallerRegistry {
    /// A module LABEL from this original's frozen physical context. This
    /// grants no provider authority: the lane must validate the SAME Current
    /// and the ordinary promotion consumer must accept its owner/scope proof.
    /// A later mapping, an ambiguous alias or a superseded physical context
    /// cannot label an earlier New.
    pub(crate) fn joint_current_provider_module<'a>(
        &'a self,
        current: &crate::semantic_capture::CurrentPartitionReceipt,
        binding: &SemanticCallerBinding,
        subset: &AttestedSubset,
    ) -> Option<&'a ModuleKey> {
        let phase = self.joint_publication.as_ref()?;
        let end = phase.physical_prefix_end?;
        if current.birth_quantum() != Some(phase.identity)
            || phase.base_revision != self.facts_revision
            || phase.frontier.is_some()
            || phase.applied.is_some()
            || phase.targets_bound
            || end > self.staged.len()
            || current.domain() != binding.domain()
            || current.image() != binding.image()
            || !std::sync::Arc::ptr_eq(current.original_pin(), &binding.pin())
            || !binding.scope_current()
            || !self.callers.contains(&binding.caller())
            || self.retired.contains(binding.caller())
        {
            return None;
        }
        let object = current.endpoint().object;
        let names_object = |key: &ModuleKey| module_key_names_object(subset.pins(), object, key);
        let mut selected: Option<&ModuleKey> = None;
        // Positive catalog rows remain subject to ALL original prefix
        // negatives below; no first-positive/first-alias selection.
        for edge in self.edges_of(binding.caller()) {
            let module = self.modules.get(&edge.module)?;
            if edge.mapping != MappingState::Mapped || !names_object(&module.key) {
                continue;
            }
            if edge.double_loaded
                || module.lifecycle == super::ModuleLifecycle::Unloaded
                || !subset.proves_provider_module(object, &module.key)
                || selected.is_some_and(|old| old != &module.key)
            {
                return None;
            }
            selected = Some(&module.key);
        }
        for row in &self.staged[..end] {
            match row {
                Mutation::NoteMapping {
                    caller, pid, info, ..
                } if *caller == binding.caller() => {
                    if !names_object(&info.key) {
                        // Unidentified rows cannot disambiguate a retained
                        // physical provider; unrelated physical files can.
                        if matches!(info.key, ModuleKey::Unidentified { .. }) {
                            return None;
                        }
                        continue;
                    }
                    if *pid != current.original_pin().pid()
                        || info.double_loaded
                        || !subset.proves_provider_module(object, &info.key)
                        || selected.is_some_and(|old| old != &info.key)
                    {
                        return None;
                    }
                    selected = Some(&info.key);
                }
                Mutation::RetireCaller { caller, .. }
                | Mutation::NoteMemberUnscanned { caller }
                    if *caller == binding.caller() =>
                {
                    return None;
                }
                Mutation::NoteModuleAbsent { caller, module, .. }
                    if *caller == binding.caller()
                        && self
                            .modules
                            .get(module)
                            .is_none_or(|module| names_object(&module.key)) =>
                {
                    return None;
                }
                _ => {}
            }
        }
        selected
    }
}

/// The map and its allocation probe use this exact value, including the
/// lease which owns the copied key's text. Removing a row refunds that key;
/// the separately retained bucket allocation remains charged.
pub(super) struct PendingJointGrant {
    receipt: crate::semantics_objects::journal::BootstrapReceipt,
    origin: Option<CollectedCallOrigin>,
    registration: Option<usize>,
    application: Option<JointGrantApplication>,
    _key_storage: ResourceLease,
}
/// Exact original associations re-read from the actual staged publication.
struct JointGrantApplication {
    registration: usize,
    caller: CallerId,
    original: Option<CollectedCallOrigin>,
}

/// Only the actual registration staging boundary constructs this window.
/// It is ordering metadata, never admission or birth authority.
pub(crate) struct JointRegistrationStart(usize);
pub(crate) struct JointRegistrationWindow {
    start: usize,
    end: usize,
}

#[cfg(test)]
impl JointRegistrationWindow {
    /// Tests-only empty window for cursor/guard twins that never
    /// consult registrations (peek, stage, claim cursors).
    pub(crate) fn scripted_empty() -> Self {
        Self { start: 0, end: 0 }
    }
}

struct JointRegistrationSlot {
    hash: u64,
    row: usize,
    registration: Option<usize>,
    first_call: Option<usize>,
    fits: bool,
    mintable: bool,
}

/// One paid temporary index of the registry's ORIGINAL staging rows. The
/// exclusive borrow keeps that allocation alive across lexical reservations;
/// no key text, calls or registration facts are copied into this index.
pub(crate) struct JointRegistrationPlan<'a> {
    rows: Vec<JointRegistrationSlot>,
    registry: &'a mut CallerRegistry,
    staged_len: usize,
    records: usize,
    limit: usize,
    _storage: ResourceLease,
}

impl JointRegistrationPlan<'_> {
    /// Validated staging position plus its fits bit: subject, window,
    /// key, caller and original guards only. Read-only; the duplicate
    /// verdict and the fits gate below decide on this position.
    fn validated_position(
        &self,
        input: &AdmittedInstanceCall,
        window: &JointRegistrationWindow,
    ) -> Result<(usize, bool), JointReceiptInstallRefusal> {
        if self.staged_len != self.registry.staged.len()
            || self.records != self.registry.instance_state.records.len()
            || self.limit != self.registry.instance_state.limit
            || window.start > window.end
            || window.end > self.staged_len
        {
            return Err(JointReceiptInstallRefusal::SubjectMismatch);
        }
        let hash = self.registry.joint_grants.hasher().hash_one(&input.key);
        let at = self
            .rows
            .binary_search_by_key(&hash, |row| row.hash)
            .map_err(|_| JointReceiptInstallRefusal::SubjectMismatch)?;
        let row = &self.rows[at];
        let position = row
            .registration
            .filter(|at| *at >= window.start && *at < window.end)
            .ok_or(JointReceiptInstallRefusal::SubjectMismatch)?;
        let Some(Mutation::NoteInstance(registration)) = self.registry.staged.get(position) else {
            return Err(JointReceiptInstallRefusal::SubjectMismatch);
        };
        if registration.key != input.key || registration.caller != input.caller {
            return Err(JointReceiptInstallRefusal::SubjectMismatch);
        }
        if let Some(at) = row.first_call {
            let Mutation::ObserveInstanceSemantic(first) = &self.registry.staged[at] else {
                unreachable!("the index borrows the original immutable staging rows");
            };
            if first.collected_origin() != input.collected_origin() || first.caller != input.caller
            {
                return Err(JointReceiptInstallRefusal::SubjectMismatch);
            }
        }
        Ok((position, row.fits))
    }

    /// Whether this validated input names a healthy duplicate: the key
    /// already holds an installed non-S1Only feed and can no longer
    /// upgrade. Call only after `validated_position` succeeds.
    fn is_healthy_duplicate(&self, input: &AdmittedInstanceCall) -> bool {
        self.registry.held_feed_is_healthy_duplicate(input)
    }

    /// Read-only healthy-duplicate probe for the coordinator: true only
    /// when the full validated guards pass and the key is a healthy
    /// duplicate that `position` would name AlreadySelected. No latch,
    /// no storage, no state change — the per-key path calls this before
    /// any witness allocation so a duplicate never re-offers.
    pub(crate) fn peek_healthy_duplicate(
        &self,
        input: &AdmittedInstanceCall,
        window: &JointRegistrationWindow,
    ) -> bool {
        self.validated_position(input, window).is_ok() && self.is_healthy_duplicate(input)
    }

    fn position(
        &mut self,
        input: &AdmittedInstanceCall,
        window: &JointRegistrationWindow,
    ) -> Result<usize, JointReceiptInstallRefusal> {
        let (position, fits) = self.validated_position(input, window)?;
        // A birth offer for a key already holding an installed
        // non-S1Only feed is a healthy duplicate: name it
        // AlreadySelected exactly, never as capacity — the
        // coordinator leaves it final, with no deferral, no
        // re-offer and no eviction of the healthy feed.
        if self.is_healthy_duplicate(input) {
            return Err(JointReceiptInstallRefusal::AlreadySelected);
        }
        // An untouched registered row holds its slot already: its
        // first call's birth selects Joint in place instead of
        // minting, so the fits gate admits it without new capacity.
        // Any other row that fits nowhere and can no longer
        // upgrade refuses Capacity here: an unheld row past the
        // table limit is genuine capacity pressure, while an
        // S1Only-held drained row that can neither upgrade nor reseed
        // could never consume the grant its late birth would reserve —
        // its birth defers for a bounded re-offer instead.
        if !fits
            && !self.registry.joint_upgrade_eligible(&input.key)
            && !self.registry.joint_reseed_eligible(&input.key)
        {
            // Latch genuine capacity walls only: a held row refuses
            // for drain state (it needs no slot), so it must not
            // occupy the first-arm diagnostic slot and mask a later
            // real capacity arm.
            if !self.registry.instance_state.by_key.contains_key(&input.key) {
                self.registry.latch_birth_capacity("fits");
            }
            return Err(JointReceiptInstallRefusal::Capacity);
        }
        Ok(position)
    }

    pub(crate) fn reserve(
        &mut self,
        input: &AdmittedInstanceCall,
        window: &JointRegistrationWindow,
    ) -> Result<JointReceiptReservation<'_>, JointReceiptInstallRefusal> {
        let registration = self.position(input, window)?;
        self.registry.reserve_joint_receipt_at(input, registration)
    }

    /// The plan holds the registry's exclusive borrow: route
    /// the caller's feed probe through it while a plan is live.
    pub(crate) fn admitted_feed_is_s1only(&self, input: &AdmittedInstanceCall) -> bool {
        self.registry.admitted_feed_is_s1only(input)
    }

    /// Route the drain-doom probe through the live plan (same
    /// borrow rule as above).
    pub(crate) fn joint_reselect_segment_doomed(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.registry
            .joint_reselect_segment_doomed(input, new_proof)
    }

    /// Route the stuck-bar probe through the live plan (same borrow
    /// rule as above).
    pub(crate) fn joint_reselect_stuck_barred(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.registry.joint_reselect_stuck_barred(input, new_proof)
    }

    /// Route the unhealthy-window probe through the live plan (same
    /// borrow rule as above).
    pub(crate) fn joint_reselect_unhealthy(&self, input: &AdmittedInstanceCall) -> bool {
        self.registry.joint_reselect_unhealthy(input)
    }
}

impl crate::discovery::caller_registry::CallerRegistry {
    /// Record the first birth-registration `Capacity` arm plus the
    /// table sizes then. Diagnostics only: set once, never read by
    /// any admission, grant or seal decision.
    fn latch_birth_capacity(&mut self, arm: &'static str) {
        if self.instance_state.first_birth_capacity.is_none() {
            self.instance_state.first_birth_capacity = Some(BirthCapacityLatch {
                arm,
                records: self.instance_state.records.len(),
                grants: self.joint_grants.len(),
                negatives: self.instance_state.negatives.len(),
            });
        }
    }

    /// First birth-registration `Capacity` arm and table sizes
    /// (diagnostics).
    pub(crate) fn first_birth_capacity(&self) -> Option<BirthCapacityLatch> {
        self.instance_state.first_birth_capacity
    }
}

type JointGrantEntry = (InstanceKey, PendingJointGrant);

/// Diagnostic-only latch: which birth-registration `Capacity`
/// arm fired first, and the table sizes at that instant. Counts
/// only — no keys, callers or modules. Disclosed beside the stop
/// line while stage timings are requested, never a contract.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BirthCapacityLatch {
    pub(crate) arm: &'static str,
    pub(crate) records: usize,
    pub(crate) grants: usize,
    pub(crate) negatives: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointReceiptInstallRefusal {
    SubjectMismatch,
    ReceiptMismatch,
    AlreadySelected,
    AlreadyReserved,
    Capacity,
    Storage,
}

/// A lexical borrow of the actual registry, after all table/key storage was
/// reserved and before the original New can move into native observation.
/// It cannot be installed into another registry or another H0 position.
pub(crate) struct JointReceiptReservation<'a> {
    key: Option<InstanceKey>,
    registry: &'a mut CallerRegistry,
    original: CollectedCallOrigin,
    caller: CallerId,
    registration: usize,
    _key_storage: Option<ResourceLease>,
}

impl JointReceiptReservation<'_> {
    #[allow(clippy::result_large_err)] // Refusal preserves the original paid lexical reservation.
    pub(crate) fn install(
        mut self,
        input: &AdmittedInstanceCall,
        witness: &crate::semantic_capture::RetainedBirthWitness,
    ) -> Result<(), (Self, JointReceiptInstallRefusal)> {
        if input.collected_origin() != Some(self.original)
            || input.caller != self.caller
            || self.key.as_ref() != Some(&input.key)
        {
            return Err((self, JointReceiptInstallRefusal::SubjectMismatch));
        }
        if !witness.matches_admitted(input) {
            return Err((self, JointReceiptInstallRefusal::ReceiptMismatch));
        }
        // The exclusive borrow prevents registration/removal while native I/O
        // runs, but keep these actual state checks at the final mutation too.
        // An untouched registered key still accepts its first call's
        // grant (the drain selects Joint in place), and a voided key
        // accepts a fresh grant (the drain reseeds Joint in place);
        // every other re-install refuses.
        if self.registry.instance_state.by_key.contains_key(&input.key)
            && !self.registry.joint_upgrade_eligible(&input.key)
            && !self.registry.joint_reseed_eligible(&input.key)
        {
            return Err((self, JointReceiptInstallRefusal::AlreadySelected));
        }
        if self.registry.joint_grants.contains_key(&input.key) {
            return Err((self, JointReceiptInstallRefusal::AlreadyReserved));
        }
        let key = self.key.take().expect("one original reserved key");
        let grant = PendingJointGrant {
            receipt: *witness.receipt(),
            origin: Some(self.original),
            registration: Some(self.registration),
            application: None,
            _key_storage: self
                ._key_storage
                .take()
                .expect("key storage reserved before New"),
        };
        assert!(self.registry.joint_grants.insert(key, grant).is_none());
        Ok(())
    }
}

/// Requested allocation of the private grant table on the pinned Rust1.99.1
/// x86-64 implementation. Std selects hashbrown0.17.1; its raw.rs keeps a
/// four-bucket minimum for this actual JointGrantEntry (>3 bytes), a 7/8 load
/// bound above eight buckets and the SSE2 16-byte control group. Its larger
/// initial buckets for tiny payloads do not apply to this receipt/lease entry.
/// The actual std HashMap probe below checks these requests. This is not a
/// portable std collection contract; the resource module pins the host/ABI.
///
/// Keep this allocation geometry until that table allocation is dropped:
/// HashMap::capacity() can fall after removals without freeing any buckets.
/// This layout computes storage only; it installs no grant or receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct JointGrantTableAllocation {
    buckets: usize,
    capacity: usize,
    requested_bytes: usize,
}

impl JointGrantTableAllocation {
    pub(super) fn for_entries(entries: usize) -> Option<Self> {
        if entries == 0 {
            return Some(Self {
                buckets: 0,
                capacity: 0,
                requested_bytes: 0,
            });
        }
        let buckets = if entries < 4 {
            4
        } else if entries < 8 {
            8
        } else {
            (entries.checked_mul(8)? / 7).checked_next_power_of_two()?
        };
        type Entry = JointGrantEntry;
        let control_align = std::mem::align_of::<Entry>().max(16);
        let control_offset = std::mem::size_of::<Entry>()
            .checked_mul(buckets)?
            .checked_add(control_align - 1)?
            & !(control_align - 1);
        let requested_bytes = control_offset.checked_add(buckets)?.checked_add(16)?;
        if requested_bytes > (isize::MAX as usize).checked_sub(control_align - 1)? {
            return None;
        }
        let capacity = if buckets < 8 {
            buckets - 1
        } else {
            (buckets / 8).checked_mul(7)?
        };
        Some(Self {
            buckets,
            capacity,
            requested_bytes,
        })
    }

    /// A possible growth retains the old allocation while allocating at least
    /// the next size class. Tombstones can force this below the instance cap.
    fn next_growth(self, required: usize) -> Option<Self> {
        Self::for_entries(required.max(self.capacity.checked_add(1)?))
    }

    fn charge_bytes(self) -> Option<usize> {
        self.requested_bytes.checked_add(if self.buckets == 0 {
            0
        } else {
            crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING
        })
    }

    /// Full simultaneous old/new-table storage and retained copied key text.
    /// String::clone requests the source length, not its spare capacity; every
    /// nonempty clone and each table allocation keeps its own padding charge.
    fn resize_peak_charge(self, next: Self, copied_keys: usize, text_len: usize) -> Option<usize> {
        if next.buckets < self.buckets || copied_keys > next.capacity {
            return None;
        }
        let one_text = if text_len == 0 {
            0
        } else {
            text_len.checked_add(crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING)?
        };
        self.charge_bytes()?
            .checked_add(next.charge_bytes()?)?
            .checked_add(copied_keys.checked_mul(one_text)?)
    }
}

fn copied_key_bytes(key: &InstanceKey) -> Option<usize> {
    let len = match &key.module {
        ModuleKey::Physical { sha256, .. } => sha256.as_ref().map_or(0, String::len),
        ModuleKey::Unidentified { path } => path.len(),
    };
    len.checked_add(if len == 0 {
        0
    } else {
        OWNED_ALLOCATION_PADDING
    })
}

#[cfg(test)]
fn moved_key_bytes(key: &InstanceKey) -> Option<usize> {
    let capacity = match &key.module {
        ModuleKey::Physical { sha256, .. } => sha256.as_ref().map_or(0, String::capacity),
        ModuleKey::Unidentified { path } => path.capacity(),
    };
    capacity.checked_add(if capacity == 0 {
        0
    } else {
        OWNED_ALLOCATION_PADDING
    })
}

/// Grant-specific storage preparation, shared with the real tombstone probe.
/// Preserve original bucket geometry, even when removal lowered capacity().
fn reserve_joint_grant_storage(
    table: &mut HashMap<InstanceKey, PendingJointGrant>,
    retained: &mut JointGrantTableAllocation,
    table_storage: &mut Option<ResourceLease>,
    reserve: &SemanticResourceReserver,
    key_bytes: usize,
) -> Result<ResourceLease, JointReceiptInstallRefusal> {
    let key_storage = reserve
        .reserve(key_bytes)
        .map_err(|_| JointReceiptInstallRefusal::Storage)?;
    if table.len() == table.capacity() {
        let next = retained
            .next_growth(
                table
                    .len()
                    .checked_add(1)
                    .ok_or(JointReceiptInstallRefusal::Capacity)?,
            )
            .ok_or(JointReceiptInstallRefusal::Capacity)?;
        let next_storage = reserve
            .reserve(
                next.charge_bytes()
                    .ok_or(JointReceiptInstallRefusal::Capacity)?,
            )
            .map_err(|_| JointReceiptInstallRefusal::Storage)?;
        // Old + new allocations and every heterogeneous key's own lease are
        // simultaneously paid before std can grow or rehash the real table.
        table
            .try_reserve(1)
            .map_err(|_| JointReceiptInstallRefusal::Capacity)?;
        if table.capacity() > retained.capacity {
            let actual = JointGrantTableAllocation::for_entries(table.capacity())
                .expect("actual grant capacity is within the precharged bounded size class");
            assert!(
                actual.buckets <= next.buckets,
                "actual grant table exceeded precharged size class"
            );
            *retained = actual;
            *table_storage = Some(next_storage);
        }
        // An in-place tombstone cleanup keeps the original geometry/lease.
    }
    Ok(key_storage)
}

#[cfg(test)]
impl CallerRegistry {
    /// Only the first-allocation prerequisite, not a receipt reservation or a
    /// grant installer. The actual borrowed New stays with the caller.
    pub(crate) fn joint_grant_initial_allocation_for_test(
        &self,
        input: &AdmittedInstanceCall,
    ) -> Option<(usize, usize)> {
        if !self.joint_grants.is_empty() || self.joint_grants.capacity() != 0 {
            return None;
        }
        let text_len = match &input.key.module {
            ModuleKey::Physical { sha256, .. } => sha256.as_ref().map_or(0, String::len),
            ModuleKey::Unidentified { path } => path.len(),
        };
        let empty = JointGrantTableAllocation::for_entries(0)?;
        let first = empty.next_growth(1)?;
        let visible_payload = std::mem::size_of::<JointGrantEntry>()
            .checked_mul(first.capacity)?
            .checked_add(text_len)?;
        Some((
            visible_payload,
            empty.resize_peak_charge(first, 1, text_len)?,
        ))
    }
}

/// Allocation characterization only: the copied receipt came from the real
/// collected-birth fixture. These local keys never enter a registry or grant
/// permission; varying their routers exercises the actual grant table type.
#[cfg(test)]
pub(crate) fn joint_grant_allocation_probe_for_test(
    receipt: crate::semantics_objects::journal::BootstrapReceipt,
) {
    use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
    use crate::test_alloc::{armed_requested_snapshot, requested_peak_during};

    let mut path = String::with_capacity(113);
    path.push_str("/held/provider.so");
    let mut digest = String::with_capacity(129);
    digest.push_str(&"a".repeat(64));
    for module in [
        ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 0,
            ino: 1,
            sha256: None,
        },
        ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 0,
            ino: 1,
            sha256: Some(String::with_capacity(31)),
        },
        ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 0,
            ino: 1,
            sha256: Some(digest),
        },
        ModuleKey::Unidentified { path },
    ] {
        let copied_text = match &module {
            ModuleKey::Physical { sha256, .. } => sha256.as_ref().map_or(0, String::len),
            ModuleKey::Unidentified { path } => path.len(),
        };
        let source = InstanceKey {
            domain: NativeDomainId::mint(),
            image: ImageIdentity {
                task_cookie: 71,
                exec_id: 0,
            },
            router: InstanceId::from_raw(0),
            module,
        };
        // Lookup text is baseline storage, not a copied retained table key.
        let mut query = source.clone();
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let mut table = HashMap::<InstanceKey, PendingJointGrant>::new();
        let (_, peak) = requested_peak_during(|| {
            let mut retained = JointGrantTableAllocation::for_entries(0).unwrap();
            let mut transitions = 0;
            for ordinal in 1..=MAX_REGISTRY_INSTANCES {
                let old = retained;
                let mut key = source.clone();
                key.router = InstanceId::from_raw(ordinal as u64);
                let storage = pool.reserve(copied_key_bytes(&key).unwrap()).unwrap();
                assert!(
                    table
                        .insert(
                            key,
                            PendingJointGrant {
                                receipt,
                                origin: None,
                                registration: None,
                                application: None,
                                _key_storage: storage
                            }
                        )
                        .is_none()
                );
                let measured = armed_requested_snapshot();
                let now = JointGrantTableAllocation::for_entries(table.capacity()).unwrap();
                assert_eq!(
                    measured.live_bytes,
                    now.requested_bytes + ordinal * copied_text,
                    "actual table/control storage and original copied text at len={ordinal}"
                );
                assert_eq!(
                    measured.live_blocks,
                    1 + usize::from(copied_text != 0) * ordinal
                );
                if now.capacity != old.capacity {
                    transitions += 1;
                    assert_eq!(old.next_growth(ordinal), Some(now));
                    assert_eq!(
                        measured.peak_bytes,
                        old.requested_bytes + now.requested_bytes + ordinal * copied_text,
                        "the old and new real table allocations coexist during resize"
                    );
                    let envelope = old.resize_peak_charge(now, ordinal, copied_text).unwrap();
                    let padding = (usize::from(old.capacity != 0)
                        + 1
                        + usize::from(copied_text != 0) * ordinal)
                        * OWNED_ALLOCATION_PADDING;
                    assert_eq!(envelope, measured.peak_bytes + padding);
                }
                assert!(!measured.incomplete);
                assert_eq!(measured.failed_requests, 0);
                retained = now;
            }
            assert_eq!(
                transitions, 12,
                "4 through 8192 buckets, every actual resize"
            );
            assert_eq!((retained.buckets, retained.capacity), (8192, 7168));
            let retained_charge = retained.charge_bytes().unwrap();
            for ordinal in 1..=MAX_REGISTRY_INSTANCES {
                query.router = InstanceId::from_raw(ordinal as u64);
                assert_eq!(
                    table.remove(&query).map(|grant| grant.receipt),
                    Some(receipt)
                );
                let measured = armed_requested_snapshot();
                assert_eq!(
                    measured.live_bytes,
                    retained.requested_bytes + (MAX_REGISTRY_INSTANCES - ordinal) * copied_text,
                    "removing a grant frees its copied text, not the retained bucket allocation"
                );
                assert_eq!(retained.charge_bytes(), Some(retained_charge));
            }
            assert_eq!(table.len(), 0);
            assert!(table.capacity() > 0);
            assert_eq!(
                armed_requested_snapshot().live_bytes,
                retained.requested_bytes
            );
            drop(table);
            assert_eq!(armed_requested_snapshot().live_bytes, 0);
        });
        assert!(!peak.incomplete);
        assert_eq!(
            (peak.live_bytes, peak.live_blocks, peak.failed_requests),
            (0, 0, 0)
        );
        eprintln!(
            "joint grant allocation: entry={} copied_text={} peak={} overlap={}",
            std::mem::size_of::<JointGrantEntry>(),
            copied_text,
            peak.peak_bytes,
            peak.realloc_overlap_bytes
        );
    }
}

#[cfg(test)]
pub(crate) fn joint_grant_post_removal_growth_probe_for_test(
    receipt: crate::semantics_objects::journal::BootstrapReceipt,
) {
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::test_alloc::{armed_requested_snapshot, requested_peak_during};
    use std::hash::BuildHasher as _;

    let pool = SemanticResourcePool::default();
    let reserve = pool.reserver();
    let baseline = pool.snapshot().charged_bytes;
    let mut table = HashMap::<InstanceKey, PendingJointGrant>::new();
    let source = InstanceKey {
        domain: NativeDomainId::mint(),
        image: ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        router: InstanceId::from_raw(0),
        module: ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 0,
            ino: 1,
            sha256: None,
        },
    };
    // Pigeonhole bound, not a probabilistic fixture: 897 keys guarantee 29
    // with one low-five-bit start. At 32 buckets they occupy a long cluster.
    let mut bins: [Vec<InstanceKey>; 32] = std::array::from_fn(|_| Vec::new());
    for ordinal in 1..=32 * 28 + 1 {
        let mut key = source.clone();
        key.router = InstanceId::from_raw(ordinal as u64);
        let bucket = (table.hasher().hash_one(&key) & 31) as usize;
        bins[bucket].push(key);
        if bins[bucket].len() == 29 {
            break;
        }
    }
    let cluster = bins
        .into_iter()
        .find(|bin| bin.len() == 29)
        .expect("finite collision bound");
    let mixed = [String::new(), "a".repeat(64), "/held/provider.so".into()]
        .into_iter()
        .enumerate()
        .map(|(at, text)| {
            let mut key = source.clone();
            key.router = InstanceId::from_raw(10_000 + at as u64);
            key.module = if at == 2 {
                ModuleKey::Unidentified { path: text }
            } else {
                ModuleKey::Physical {
                    dev_major: 1,
                    dev_minor: 0,
                    ino: 1,
                    sha256: Some(text),
                }
            };
            key
        })
        .collect::<Vec<_>>();
    let mut retained = JointGrantTableAllocation::for_entries(0).unwrap();
    let mut table_storage = None;
    let (_, measured) = requested_peak_during(|| {
        for key in &cluster[..28] {
            let storage = reserve_joint_grant_storage(
                &mut table,
                &mut retained,
                &mut table_storage,
                &reserve,
                0,
            )
            .unwrap();
            assert!(
                table
                    .insert(
                        key.clone(),
                        PendingJointGrant {
                            receipt,
                            origin: None,
                            registration: None,
                            application: None,
                            _key_storage: storage
                        }
                    )
                    .is_none()
            );
        }
        assert_eq!(
            (retained.buckets, table.len(), table.capacity()),
            (32, 28, 28)
        );
        assert_eq!(
            table.remove(&cluster[14]).map(|grant| grant.receipt),
            Some(receipt)
        );
        assert_eq!(
            (retained.buckets, table.len(), table.capacity()),
            (32, 27, 27),
            "actual deletion leaves a tombstone without freeing buckets"
        );
        assert_eq!(
            armed_requested_snapshot().live_bytes,
            retained.requested_bytes
        );
        assert_eq!(
            pool.snapshot().charged_bytes,
            baseline + retained.charge_bytes().unwrap()
        );
        let old = retained;
        let next = old.next_growth(28).unwrap();
        assert_eq!(next.buckets, 64);
        let snapshot = pool.snapshot();
        let hold = reserve
            .reserve(
                snapshot.limit_bytes - snapshot.charged_bytes - (next.charge_bytes().unwrap() - 1),
            )
            .unwrap();
        assert!(matches!(
            reserve_joint_grant_storage(&mut table, &mut retained, &mut table_storage, &reserve, 0),
            Err(JointReceiptInstallRefusal::Storage)
        ));
        assert_eq!(
            (retained, table.len(), table.capacity()),
            (old, 27, 27),
            "tight-pool refusal precedes the real rehash/growth"
        );
        assert_eq!(armed_requested_snapshot().live_bytes, old.requested_bytes);
        drop(hold);
        let storage =
            reserve_joint_grant_storage(&mut table, &mut retained, &mut table_storage, &reserve, 0)
                .unwrap();
        assert_eq!((retained.buckets, table.capacity()), (64, 56));
        assert_eq!(
            armed_requested_snapshot().peak_bytes,
            old.requested_bytes + retained.requested_bytes,
            "the post-removal transition really allocates old plus new tables"
        );
        assert!(
            table
                .insert(
                    cluster[28].clone(),
                    PendingJointGrant {
                        receipt,
                        origin: None,
                        registration: None,
                        application: None,
                        _key_storage: storage
                    }
                )
                .is_none()
        );
        let mut text_charge = 0;
        for key in &mixed {
            let bytes = copied_key_bytes(key).unwrap();
            let storage = reserve_joint_grant_storage(
                &mut table,
                &mut retained,
                &mut table_storage,
                &reserve,
                bytes,
            )
            .unwrap();
            text_charge += bytes;
            assert!(
                table
                    .insert(
                        key.clone(),
                        PendingJointGrant {
                            receipt,
                            origin: None,
                            registration: None,
                            application: None,
                            _key_storage: storage
                        }
                    )
                    .is_none()
            );
            assert_eq!(
                pool.snapshot().charged_bytes,
                baseline + retained.charge_bytes().unwrap() + text_charge,
                "heterogeneous key text is summed, not multiplied by the newest length"
            );
        }
        for key in cluster.iter().chain(mixed.iter()) {
            table.remove(key);
        }
        assert!(table.is_empty());
        assert_eq!(
            armed_requested_snapshot().live_bytes,
            retained.requested_bytes
        );
        assert_eq!(
            pool.snapshot().charged_bytes,
            baseline + retained.charge_bytes().unwrap()
        );
        drop(table);
        drop(table_storage);
        assert_eq!(armed_requested_snapshot().live_bytes, 0);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    });
    assert!(!measured.incomplete);
    assert_eq!(measured.failed_requests, 0);
}

#[cfg(test)]
mod joint_grant_storage_tests {
    use super::*;

    /// A payload-only charge misses empty buckets and the control group; an
    /// unchecked multiplication can otherwise turn an oversized request small.
    #[test]
    fn joint_grant_checked_geometry_rejects_overflow() {
        for (entries, buckets, capacity) in [
            (0, 0, 0),
            (1, 4, 3),
            (3, 4, 3),
            (4, 8, 7),
            (7, 8, 7),
            (8, 16, 14),
            (14, 16, 14),
            (15, 32, 28),
            (3584, 4096, 3584),
            (3585, 8192, 7168),
            (4096, 8192, 7168),
        ] {
            let layout = JointGrantTableAllocation::for_entries(entries).unwrap();
            assert_eq!((layout.buckets, layout.capacity), (buckets, capacity));
        }
        assert!(JointGrantTableAllocation::for_entries(usize::MAX).is_none());
        assert!(JointGrantTableAllocation::for_entries(usize::MAX / 8 + 1).is_none());
        let empty = JointGrantTableAllocation::for_entries(0).unwrap();
        let first = JointGrantTableAllocation::for_entries(1).unwrap();
        assert_eq!((empty.requested_bytes, empty.charge_bytes()), (0, Some(0)));
        assert!(empty.resize_peak_charge(first, usize::MAX, 2).is_none());
        assert!(empty.resize_peak_charge(first, 1, usize::MAX).is_none());
        let maximum = JointGrantTableAllocation::for_entries(MAX_REGISTRY_INSTANCES).unwrap();
        assert_eq!(maximum.next_growth(4096).unwrap().capacity, 14336);
        assert!(maximum.next_growth(usize::MAX).is_none());
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct InstanceKey {
    domain: NativeDomainId,
    image: ImageIdentity,
    router: InstanceId,
    module: ModuleKey,
}

impl Hash for InstanceKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.domain.hash(state);
        self.image.task_cookie.hash(state);
        self.image.exec_id.hash(state);
        self.router.hash(state);
        self.module.hash(state);
    }
}

#[cfg(test)]
impl InstanceKey {
    /// Tests-only reference key (N1): production keys come only
    /// from admission.
    pub(crate) fn scripted(
        domain: NativeDomainId,
        image: ImageIdentity,
        router: InstanceId,
        module: ModuleKey,
    ) -> Self {
        Self {
            domain,
            image,
            router,
            module,
        }
    }
}

#[cfg(test)]
impl AdmittedInstance {
    /// Tests-only reference registration (N1): a current,
    /// boundary-free registration for feed-selection tests.
    pub(crate) fn scripted(key: InstanceKey, caller: CallerId) -> Self {
        Self {
            key,
            caller,
            observed_ns: 0,
            boundary: None,
        }
    }
}

#[cfg(test)]
impl AdmittedInstanceCall {
    #[cfg(test)]
    pub(crate) fn instance_key_for_test(&self) -> InstanceKey {
        self.key.clone()
    }

    /// Tests-only reference call (N1): a current-continuity call at
    /// `ordinal` carrying `facts`, for guarded-path tests.
    pub(crate) fn scripted(
        key: InstanceKey,
        caller: CallerId,
        ordinal: u64,
        facts: SemanticCall,
    ) -> Self {
        let position = SemanticPosition {
            domain: key.domain,
            ordinal,
        };
        Self {
            key,
            caller,
            position,
            facts,
            permission: ReductionPermission::CurrentContinuity,
            journal_invocation: None,
            object: None,
            joint_resource: None,
            collected_origin: None,
            plain_s1: None,
        }
    }

    /// Tests-only inconsistency: move the admission's H0 ordinal away
    /// from its collected-origin position, so predicates requiring the
    /// two to agree can be exercised.
    pub(crate) fn misalign_h0_ordinal_for_test(&mut self) {
        self.position.ordinal = self.position.ordinal.saturating_add(1);
    }
}

impl fmt::Debug for InstanceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstanceKey(<private>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RegistryInstanceId(u32);

/// Read-only target from an actual registered Joint feed. Only registry
/// iteration constructs it; copied numeric IDs cannot install a receipt.
#[derive(Clone, Copy)]
pub(crate) struct JointFeedTarget {
    id: RegistryInstanceId,
    caller: CallerId,
    bootstrap: crate::semantics_objects::journal::BootstrapReceipt,
}
impl JointFeedTarget {
    pub(crate) fn id(&self) -> RegistryInstanceId {
        self.id
    }
    pub(crate) fn caller(&self) -> CallerId {
        self.caller
    }
    pub(crate) fn bootstrap(&self) -> &crate::semantics_objects::journal::BootstrapReceipt {
        &self.bootstrap
    }
}

impl RegistryInstanceId {
    /// The raw registry instance number (H9 key-row attribution).
    pub(crate) const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub(crate) fn label(self) -> String {
        format!("i{}", self.0)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SemanticPosition {
    domain: NativeDomainId,
    ordinal: u64,
}

impl fmt::Debug for SemanticPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SemanticPosition(<private>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum InstanceReason {
    NoCalls,
    InstanceUnproven,
    ProviderInstanceUnproven,
    CallerUnbound,
    Unauthorized,
    AmbiguousDescriptor,
    CountOnly,
    SemanticLoss,
    BeforeSemanticBoundary,
    OutOfOrderReturn,
    InstanceRetired,
    ImageRetired,
    TaskRetired,
    CaptureStopped,
    InstanceCapacity,
    SemanticStateCapacity,
    AuthorityExhausted,
    NegativeStateCapacity,
    SemanticResourceCapacity,
}

impl InstanceReason {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::NoCalls => "no_calls",
            Self::InstanceUnproven => "instance_unproven",
            Self::ProviderInstanceUnproven => "provider_instance_unproven",
            Self::CallerUnbound => "caller_unbound",
            Self::Unauthorized => "unauthorized",
            Self::AmbiguousDescriptor => "ambiguous_descriptor",
            Self::CountOnly => "count_only",
            Self::SemanticLoss => "semantic_loss",
            Self::BeforeSemanticBoundary => "before_semantic_boundary",
            Self::OutOfOrderReturn => "out_of_order_return",
            Self::InstanceRetired => "instance_retired",
            Self::ImageRetired => "image_retired",
            Self::TaskRetired => "task_retired",
            Self::CaptureStopped => "capture_stopped",
            Self::InstanceCapacity => "instance_capacity",
            Self::SemanticStateCapacity => "semantic_state_capacity",
            Self::AuthorityExhausted => "authority_exhausted",
            Self::NegativeStateCapacity => "negative_state_capacity",
            Self::SemanticResourceCapacity => "semantic_resource_capacity",
        }
    }
}

#[derive(Debug)]
pub(crate) struct AdmittedInstance {
    key: InstanceKey,
    caller: CallerId,
    observed_ns: u64,
    boundary: Option<SemanticPosition>,
}

#[derive(Debug, Clone, Copy)]
enum ReductionPermission {
    CurrentContinuity,
    HistoricalOnly(InstanceReason),
}

/// Original physical API invocation, retained privately before S1 drops
/// the raw thread and duration. It carries no continuity authority.
#[derive(Clone, Copy)]
struct JournalInvocationIdentity {
    pid_tgid: u64,
    entry_ns: u64,
    return_ns: u64,
    slot: u32,
}

impl JournalInvocationIdentity {
    fn from_event(event: &p11scope_ebpf_common::Event) -> Option<Self> {
        // The producer saturates its duration subtraction. Zero duration
        // cannot distinguish an actual zero interval from saturation.
        if event.duration_ns == 0 || event.pid_tgid as u32 == 0 || event.pid_tgid >> 32 == 0 {
            return None;
        }
        Some(Self {
            pid_tgid: event.pid_tgid,
            entry_ns: event.ts_ns.checked_sub(event.duration_ns)?,
            return_ns: event.ts_ns,
            slot: event.slot,
        })
    }
}

/// Clone: the H8 finalizer retains the namespace's first admitted call
/// as the seal grant's association proof (D9); the staged registry
/// mutation consumes the original. Same quantum, same genuine
/// admission; the seal only reads its binding.
#[derive(Clone)]
pub(crate) struct AdmittedInstanceCall {
    key: InstanceKey,
    caller: CallerId,
    position: SemanticPosition,
    facts: SemanticCall,
    permission: ReductionPermission,
    journal_invocation: Option<JournalInvocationIdentity>,
    /// Slice D: the private validated object tail, bound to the attested
    /// slot descriptor at admission and dropped on mismatch. H9 consumes
    /// it; no public object projection exists here.
    object: Option<ValidatedObjectCall>,
    /// Opaque bookkeeping carried from the same original END. It is never
    /// consulted to decide admission, coverage or semantic attribution.
    joint_resource: Option<JointResourceOrigin>,
    collected_origin: Option<crate::semantics_objects::journal::joint_driver::CollectedCallOrigin>,
    /// Why this admission could not be certified against its retained
    /// journal original and reduces as plain S1 (its observed return is
    /// kept) with a counted gap, never stopping the lane.
    plain_s1: Option<PlainS1Cause>,
}

/// Why the claim step routed one observed admission to plain S1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlainS1Cause {
    /// A void recorded wiping the exact H8 original before the claim.
    Voided,
    /// The exact H8 original is gone with no recorded void wipe (an
    /// image taint removed it, or the journal stopped).
    Unretained,
    /// The invocation is still retained, or the admission cannot name a
    /// consistent original (a replay, a duplicate, a tainted row or a
    /// foreign origin).
    Unclaimable,
    /// The call's own claim sits on a dead predecessor of its binding
    /// while a later incarnation is live: it executed before the
    /// binding's quarantine-end proof, so the successor never owns it.
    Predecessor,
    /// The call is the predecessor's, but the strict sole-claim
    /// retirement refused (its dead claim was pruned, or never singled
    /// it out): the exact original was released instead, so no
    /// successor seal waits on it.
    PredecessorOrphan,
}

impl PlainS1Cause {
    /// Stable gap reason for one call retained as plain S1.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Voided => "joint_void_stashed_claim_history_loss",
            Self::Unretained => "joint_unretained_claim_history_loss",
            Self::Unclaimable => "joint_unclaimable_claim_history_loss",
            Self::Predecessor => "joint_predecessor_claim_history_loss",
            Self::PredecessorOrphan => "joint_predecessor_orphan_claim_history_loss",
        }
    }
}

impl fmt::Debug for AdmittedInstanceCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Presence only: raw tail words never render.
        f.debug_struct("AdmittedInstanceCall")
            .field("key", &self.key)
            .field("caller", &self.caller)
            .field("position", &self.position)
            .field("facts", &self.facts)
            .field("permission", &self.permission)
            .field("object", &self.object.is_some())
            .finish()
    }
}

impl AdmittedInstanceCall {
    /// Borrow the provider identity already proved by this exact admission.
    pub(crate) fn provider_module(&self) -> &ModuleKey {
        &self.key.module
    }

    /// Nested allocations owned by the original admission, beyond its inline
    /// Vec entry. Shared pins/origins add no copied allocation here.
    pub(crate) fn owned_storage_bytes(&self) -> Option<usize> {
        let module = match &self.key.module {
            ModuleKey::Physical { sha256, .. } => sha256.as_ref().map_or(0, String::capacity),
            ModuleKey::Unidentified { path } => path.capacity(),
        };
        [module, self.facts.function.capacity()]
            .into_iter()
            .try_fold(0usize, |bytes, capacity| {
                bytes.checked_add(capacity)?.checked_add(if capacity == 0 {
                    0
                } else {
                    crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING
                })
            })
    }

    /// Journal domain binding (H8): the admitted call's exact native
    /// domain, image, router and caller for sealed incarnation minting.
    /// Only the journal child reads this; the values feed private model
    /// keys and never render.
    pub(crate) fn journal_binding(
        &self,
    ) -> (
        crate::attach::capture::NativeDomainId,
        p11scope_ebpf_common::ImageIdentity,
        crate::discovery::instances::InstanceId,
        crate::discovery::caller_registry::CallerId,
    ) {
        (
            self.key.domain,
            self.key.image,
            self.key.router,
            self.caller,
        )
    }

    /// H9 joint staging: the S1 payload this admission proved, for
    /// ordered replay after the seal settles its call. Only the H9
    /// feed child reads this; the payload is never modified.
    pub(crate) fn s1_facts(&self) -> &SemanticCall {
        &self.facts
    }

    /// H9 joint staging: the H0 ordinal positioning this admission,
    /// for replay-order and fallback-coverage checks. Only the H9
    /// feed child reads this.
    pub(crate) fn h0_ordinal(&self) -> u64 {
        self.position.ordinal
    }

    pub(crate) fn collected_origin(
        &self,
    ) -> Option<crate::semantics_objects::journal::joint_driver::CollectedCallOrigin> {
        self.collected_origin
    }

    pub(crate) fn joint_resource_origin(&self) -> Option<&JointResourceOrigin> {
        self.joint_resource.as_ref()
    }

    /// Whether this admission reduces as plain S1 because its retained
    /// H8 original could not be certified at the claim step.
    pub(crate) fn plain_s1(&self) -> bool {
        self.plain_s1.is_some()
    }

    /// Why this admission reduces as plain S1, when it does.
    pub(crate) fn plain_s1_cause(&self) -> Option<PlainS1Cause> {
        self.plain_s1
    }

    /// Route this uncertifiable admission to plain S1. Set by the claim
    /// step, or by the staging step for a predecessor-claimed original
    /// (whose own claim the adapter accounts first); no other path may
    /// clear a Joint evidence claim.
    pub(crate) fn retain_as_plain_s1(&mut self, cause: PlainS1Cause) {
        debug_assert!(
            self.plain_s1.is_none(),
            "one admission is retained as plain S1 once"
        );
        self.plain_s1 = Some(cause);
    }

    /// Journal per-call authority (H8): this admitted call's
    /// attribution shape for staged-BEGIN matching. `None` when the
    /// call cannot name its instance (unattributable) or names no
    /// catalog function: such admissions bind the key but authorize no
    /// staged call. Only the journal child reads this.
    pub(crate) fn journal_call_fingerprint(
        &self,
    ) -> Option<crate::semantics_objects::journal::CallFingerprint> {
        use crate::semantics_objects::journal::CallFingerprint;
        if !self.facts.attributable {
            return None;
        }
        let function = crate::kinds::function_id(&self.facts.function)?;
        let invocation = self.journal_invocation?;
        Some(CallFingerprint {
            image: (self.key.image.task_cookie, self.key.image.exec_id),
            function,
            pid_tgid: invocation.pid_tgid,
            entry_ns: invocation.entry_ns,
            slot: invocation.slot,
            session: self.facts.session,
            mechanism: self.facts.mechanism,
            capture: self.facts.capture,
            slot_id: self.facts.slot_id,
            flags: self.facts.flags,
            user_type: self.facts.user_type,
        })
    }
    pub(crate) fn journal_return_ns(&self) -> Option<u64> {
        self.journal_invocation
            .map(|invocation| invocation.return_ns)
    }
}

enum InstanceScope {
    Domain(NativeDomainId),
    Image(NativeDomainId, ImageIdentity),
    Module(NativeDomainId, ImageIdentity, ModuleKey),
    Exact(InstanceKey),
}

impl fmt::Debug for InstanceScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstanceScope(<private>)")
    }
}
impl InstanceScope {
    fn domain(&self) -> NativeDomainId {
        match self {
            Self::Domain(d) | Self::Image(d, _) | Self::Module(d, _, _) => *d,
            Self::Exact(k) => k.domain,
        }
    }
}

#[derive(Debug)]
pub(crate) struct InstanceSemanticLoss {
    scope: InstanceScope,
    position: Option<SemanticPosition>,
    reason: InstanceReason,
}

enum RetirementScope {
    Domain(NativeDomainId),
    Image(NativeDomainId, ImageIdentity),
    Exact(InstanceKey),
    Task(NativeDomainId, u64),
}

impl fmt::Debug for RetirementScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RetirementScope(<private>)")
    }
}
impl RetirementScope {
    fn domain(&self) -> NativeDomainId {
        match self {
            Self::Domain(d) | Self::Image(d, _) | Self::Task(d, _) => *d,
            Self::Exact(k) => k.domain,
        }
    }
}

#[derive(Debug)]
pub(crate) struct InstanceRetirement {
    scope: RetirementScope,
    position: SemanticPosition,
    reason: InstanceReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstanceLifecycle {
    Observed,
    Uncertain,
    Retired,
}

impl InstanceLifecycle {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Uncertain => "uncertain",
            Self::Retired => "retired",
        }
    }
}

#[derive(Debug)]
pub(crate) struct InstanceRecord {
    pub(crate) id: RegistryInstanceId,
    key: InstanceKey,
    pub(crate) caller: CallerId,
    pub(crate) module: ModuleId,
    pub(crate) state: InstanceLifecycle,
    pub(crate) reason: Option<InstanceReason>,
    pub(crate) first_seen_ns: u64,
    pub(crate) last_seen_ns: u64,
}

#[derive(Debug)]
pub(crate) struct InstanceSemanticRecord {
    pub(crate) id: RegistryInstanceId,
    pub(crate) caller: CallerId,
    pub(crate) module: ModuleId,
    pub(crate) api_returns: Option<u64>,
    pub(crate) saturated: bool,
    pub(crate) historical_only_returns: u64,
    boundary: Option<u64>,
    last_reduced: Option<u64>,
    pub(crate) reasons: BTreeSet<InstanceReason>,
    pub(crate) lossy: bool,
    pub(crate) semantics: Option<EdgeSemantics>,
    authority_exhausted: bool,
    /// The instance's H9 feed, selected at registration from an
    /// installed Joint receipt (S1Only without one). An untouched
    /// never-Joint feed (no call yet) may still select Joint once on a
    /// later birth's valid grant; every other feed keeps its mode.
    pub(crate) feed: JointStaging,
}

/// One instance row plus its semantic row, removed for the departed
/// fold (see [`CallerRegistry::take_instance_for_fold`]).
pub(crate) struct TakenInstance {
    pub(crate) record: InstanceRecord,
    pub(crate) semantic: Option<InstanceSemanticRecord>,
    pub(crate) settled_live: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum NegativeKind {
    Domain,
    Task,
    Image,
    Module,
    Exact,
}

#[derive(Clone, Copy)]
struct NegativeRecord {
    domain: NativeDomainId,
    cookie: u64,
    exec: u64,
    router: u64,
    module: ModuleId,
    barrier: u64,
    reasons: u32,
    kind: NegativeKind,
    retirement: Option<InstanceReason>,
    authority_exhausted: bool,
}

impl fmt::Debug for NegativeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NegativeRecord")
            .field("scope", &"<private>")
            .field("reason_count", &self.reasons.count_ones())
            .field(
                "permanent",
                &(self.retirement.is_some() || self.authority_exhausted),
            )
            .finish_non_exhaustive()
    }
}
impl NegativeRecord {
    fn domain(domain: NativeDomainId) -> Self {
        Self {
            domain,
            cookie: 0,
            exec: 0,
            router: 0,
            module: ModuleId(0),
            barrier: 0,
            reasons: 0,
            kind: NegativeKind::Domain,
            retirement: None,
            authority_exhausted: false,
        }
    }
    fn same_scope(&self, other: &Self) -> bool {
        self.domain == other.domain
            && self.kind == other.kind
            && self.cookie == other.cookie
            && self.exec == other.exec
            && self.router == other.router
            && self.module == other.module
    }
    fn matches(&self, key: &InstanceKey, module: ModuleId) -> bool {
        self.matches_router_opt(key.domain, key.image, Some(key.router), module)
    }
    /// Negative scope match with an optional router: held keys match
    /// exactly, router included; a fresh key (None) shares
    /// domain/image/module scope with a globally-fresh router
    /// (router ids are never reused), so no Exact negative can name
    /// it. Single scope definition for the registration drain
    /// (Some) and the fresh-registration simulation (None).
    fn matches_router_opt(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        router: Option<InstanceId>,
        module: ModuleId,
    ) -> bool {
        self.domain == domain
            && match self.kind {
                NegativeKind::Domain => true,
                NegativeKind::Task => self.cookie == image.task_cookie,
                NegativeKind::Image => {
                    self.cookie == image.task_cookie && self.exec == image.exec_id
                }
                NegativeKind::Module => {
                    self.cookie == image.task_cookie
                        && self.exec == image.exec_id
                        && self.module == module
                }
                NegativeKind::Exact => {
                    self.cookie == image.task_cookie
                        && self.exec == image.exec_id
                        && self.module == module
                        && router.is_some_and(|r| self.router == r.get())
                }
            }
    }
}

impl InstanceReason {
    const ALL: &'static [Self] = &[
        Self::NoCalls,
        Self::InstanceUnproven,
        Self::ProviderInstanceUnproven,
        Self::CallerUnbound,
        Self::Unauthorized,
        Self::AmbiguousDescriptor,
        Self::CountOnly,
        Self::SemanticLoss,
        Self::BeforeSemanticBoundary,
        Self::OutOfOrderReturn,
        Self::InstanceRetired,
        Self::ImageRetired,
        Self::TaskRetired,
        Self::CaptureStopped,
        Self::InstanceCapacity,
        Self::SemanticStateCapacity,
        Self::AuthorityExhausted,
        Self::NegativeStateCapacity,
        Self::SemanticResourceCapacity,
    ];
    fn bit(self) -> u32 {
        1u32 << (self as u32)
    }
}
const _: () = assert!((InstanceReason::SemanticResourceCapacity as u32) < 32);

const _: () = assert!(std::mem::size_of::<NegativeRecord>() <= 64);
const _: () = assert!(!std::mem::needs_drop::<NegativeRecord>());

/// Candidate key form for the shared registration refusal
/// lattice: an actually staged key (negatives match exactly,
/// router included), or a hypothetical fresh key for a
/// domain/image scope whose router is globally fresh, so no Exact
/// negative can name it.
#[derive(Clone, Copy)]
pub(super) enum RegistrationKey<'a> {
    Held(&'a InstanceKey),
    Fresh {
        domain: NativeDomainId,
        image: ImageIdentity,
    },
}

/// A by-key-hit summary for the shared registration refusal
/// lattice: the held row's identity, caller, lifecycle and
/// retirement reason.
#[derive(Clone, Copy)]
pub(super) struct HeldRegistration {
    id: RegistryInstanceId,
    caller: CallerId,
    lifecycle: InstanceLifecycle,
    reason: Option<InstanceReason>,
}

/// One arm of the shared registration refusal lattice, with the
/// exact values its gap reports. Order below is drain order: the
/// lattice returns the first firing arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RegistrationRefusal {
    /// Unidentified module or zero task cookie.
    ProviderInstanceUnproven { module: Option<ModuleId> },
    /// Retired caller or unresolvable/unbound module edge.
    CallerUnbound { module: Option<ModuleId> },
    /// Boundary names a foreign domain.
    InstanceUnproven { module: Option<ModuleId> },
    /// Global negative-state exhaustion.
    NegativeStateCapacity { module: ModuleId },
    /// Global identity exhaustion already latched.
    IdentityExhausted { module: ModuleId },
    /// A retained permanent negative matches (last match wins).
    PermanentNegative {
        module: ModuleId,
        reason: InstanceReason,
    },
    /// A held row's caller differs.
    HeldCallerMismatch { module: ModuleId },
    /// A held row already retired.
    HeldRetired {
        module: ModuleId,
        reason: InstanceReason,
    },
    /// The record table is full.
    InstanceCapacity {
        module: ModuleId,
        limit: usize,
        requested: usize,
    },
    /// Minting would overflow the id space; the drain latches
    /// global identity exhaustion and invalidates all rows.
    NextIdOverflow { module: ModuleId },
}

/// Outcome of the shared registration refusal lattice: accept a
/// new key, update a held key, or refuse. The accumulated
/// boundary/reasons ride the accepting outcomes into the drain.
pub(super) enum RegistrationOutcome {
    Accept {
        module: ModuleId,
        boundary: Option<u64>,
        reasons: u32,
        next: u32,
    },
    Update {
        id: RegistryInstanceId,
        module: ModuleId,
        boundary: Option<u64>,
        reasons: u32,
    },
    Refuse(RegistrationRefusal),
}

/// Bounded capture-owned H9 evidence folded from departed feeds: the
/// finite unattributed counters and the final authority latches of
/// every feed the departed-caller fold removed. The live-feed census
/// (`joint_feeds`, the `stagings` array) drops the folded feed, but
/// its counts and its ended-segment authority survive here, so
/// proved rows keep their status and named loss counts are never
/// erased by a retirement. Fixed size: seven counters, three flags.
#[derive(Debug, Default)]
pub(crate) struct FoldedJointEvidence {
    pre_attach_direct: u64,
    history_disposed: u64,
    degraded_loss_direct: u64,
    watchdog_unsealed: u64,
    unsealable_direct: u64,
    fallback_replayed: u64,
    degraded_fallback_direct: u64,
    lost: bool,
    fallback: bool,
    joint_history: bool,
}

impl FoldedJointEvidence {
    /// Fold one departing feed's finite counters and final authority.
    /// Called after any retirement-time disposal, so counts disposed
    /// as part of the retirement are carried too.
    fn fold_feed(&mut self, feed: &crate::semantics_key_use::JointStaging) {
        use crate::semantics_key_use::FeedMode;
        self.pre_attach_direct = self
            .pre_attach_direct
            .saturating_add(feed.pre_attach_direct());
        self.history_disposed = self
            .history_disposed
            .saturating_add(feed.history_disposed());
        self.degraded_loss_direct = self
            .degraded_loss_direct
            .saturating_add(feed.degraded_loss_direct());
        self.watchdog_unsealed = self
            .watchdog_unsealed
            .saturating_add(feed.watchdog_unsealed());
        self.unsealable_direct = self
            .unsealable_direct
            .saturating_add(feed.unsealable_direct());
        self.fallback_replayed = self
            .fallback_replayed
            .saturating_add(feed.fallback_replayed());
        self.degraded_fallback_direct = self
            .degraded_fallback_direct
            .saturating_add(feed.degraded_fallback_direct());
        self.lost = self.lost
            || feed.degraded_loss()
            || feed.watchdog_tripped()
            || feed.history_disposed_since_resume() > 0;
        self.fallback = self.fallback || feed.fell_back();
        self.joint_history = self.joint_history || feed.mode() == FeedMode::Joint;
    }

    /// The folded counters as named unattributed rows, in the frozen
    /// publication order, with the same reason mapping as the live
    /// feed projection. Zero reasons are omitted by the caller.
    pub(crate) fn rows(&self) -> [(&'static str, u64); 5] {
        [
            ("started_before_attach", self.pre_attach_direct),
            (
                "record_lost",
                self.history_disposed
                    .saturating_add(self.degraded_loss_direct),
            ),
            ("watchdog_no_progress", self.watchdog_unsealed),
            ("unmodelled_call_shape", self.unsealable_direct),
            (
                "proof_refused_fallback",
                self.fallback_replayed
                    .saturating_add(self.degraded_fallback_direct),
            ),
        ]
    }

    /// Whether any folded feed ended in real loss.
    pub(crate) fn lost(&self) -> bool {
        self.lost
    }

    /// Whether any folded feed ended in proof-only refusal.
    pub(crate) fn fell_back(&self) -> bool {
        self.fallback
    }

    /// Whether any folded feed was Joint: per-key tracking started
    /// and delivered there, so surviving rows are history, never a
    /// bootstrap that never started.
    pub(crate) fn joint_history(&self) -> bool {
        self.joint_history
    }
}

pub(super) struct InstanceState {
    records: BTreeMap<RegistryInstanceId, InstanceRecord>,
    semantics: BTreeMap<RegistryInstanceId, InstanceSemanticRecord>,
    by_key: HashMap<InstanceKey, RegistryInstanceId>,
    /// Keymeta Task 7 (spec §17.5, INV-2): live instance members
    /// per (caller, module) pair, maintained with `records` on
    /// every insert and remove. Attribution probes this map
    /// directly — one lookup per record — instead of scanning the
    /// registry per batch. Each instance sits in exactly one set.
    pairs: BTreeMap<(CallerId, ModuleId), BTreeSet<RegistryInstanceId>>,
    next_id: u32,
    limit: usize,
    occupied: usize,
    refused: u64,
    semantic_refused: u64,
    negatives: Vec<NegativeRecord>,
    negative_limit: usize,
    negative_refused: u64,
    negative_exhausted: bool,
    identity_exhausted: bool,
    /// Whether a journal producer is linked for this lane, latched from
    /// the lane's drain producers on the Joint birth path. Only a linked
    /// lane installs key-operation (Joint) feeds. OD33/R-50: production
    /// v0.5.0 is never linked; test fixtures model the linked 0.6.0 world
    /// unless a test latches unlinked.
    journal_linked: bool,
    /// Whether the lane already disclosed its unlinked journal: the
    /// `joint_journal_unavailable` gap records once per lane, however
    /// many births arrive.
    journal_unavailable_disclosed: bool,
    /// Grants routed to S1Only by the unlinked backstop: stray installs
    /// that reached registration despite the Births guard. Exact even
    /// though the disclosure stays one gap.
    joint_backstop_routed: u64,
    /// Per-caller calls refused before application for an unproven or
    /// unbound instance: the fourth q2 conservation term (R-59). Gap
    /// rows cannot serve this count — one refused-instance row mixes
    /// per-call pushes with registration pushes — so refused calls
    /// count here, exactly once each, at the pre-`api_returns`
    /// returns of `apply_instance_call`. Read only by the
    /// conservation check; no report output carries it.
    instance_calls_refused: BTreeMap<CallerId, u64>,
    /// The same refused-call count for folded departed callers: the
    /// fold moves each row here and drops the per-caller entry, so
    /// the conservation sum stays exact without one entry per folded
    /// caller. Added wherever `instance_calls_refused` is summed.
    folded_instance_calls_refused: u64,
    /// The departed feeds' H9 counters and final authority, folded
    /// by `take_instance_for_fold` and read wherever the live
    /// `stagings` array feeds the key projection, so a retirement
    /// never hides proved rows or erases named loss counts.
    folded_joint: FoldedJointEvidence,
    /// Callers with at least one refused instance registration: a
    /// registration refused for cause (identity, capacity, ...)
    /// leaves no instance, so without this mark the terminal
    /// never-admitted count would mislabel the caller as a timing
    /// miss. Set at every registration-refusal return of
    /// `apply_instance` and at the staged-registration conversion
    /// refusal; read only by the terminal refused-admission count.
    /// Bounded by the caller population: marks name admitted
    /// callers only, one entry each.
    registration_refused_callers: BTreeSet<CallerId>,
    /// First birth-registration `Capacity` arm plus the table sizes
    /// then (diagnostics only; set once, never authority).
    first_birth_capacity: Option<BirthCapacityLatch>,
}

impl Default for InstanceState {
    fn default() -> Self {
        Self {
            records: BTreeMap::new(),
            semantics: BTreeMap::new(),
            by_key: HashMap::new(),
            pairs: BTreeMap::new(),
            next_id: 0,
            limit: MAX_REGISTRY_INSTANCES,
            occupied: 0,
            refused: 0,
            semantic_refused: 0,
            negatives: Vec::new(),
            negative_limit: MAX_INSTANCE_NEGATIVE_SCOPES,
            negative_refused: 0,
            negative_exhausted: false,
            identity_exhausted: false,
            // OD33/R-50: production v0.5.0 links the object-journal
            // producer into no BPF flavor, so production lanes start
            // unlinked. Test fixtures start linked (the 0.6.0 world the
            // Joint suites exercise); the Births guard re-latches from
            // the lane's producers every quantum, and tests latch
            // unlinked explicitly.
            journal_linked: cfg!(test),
            journal_unavailable_disclosed: false,
            joint_backstop_routed: 0,
            instance_calls_refused: BTreeMap::new(),
            folded_instance_calls_refused: 0,
            folded_joint: FoldedJointEvidence::default(),
            registration_refused_callers: BTreeSet::new(),
            first_birth_capacity: None,
        }
    }
}

/// Resumable cursor for stranded staged disposal across retained
/// feeds: visits each feed once plus each staged head and link walk
/// within a shared leaf budget. The registry holds it while the
/// machine defers collection and gap disclosure until disposal
/// completes. Feeds are walked live by identity order (no snapshot
/// scan); `done_upto` bounds the next visit exclusively.
pub(super) struct StagedDisposalCursor {
    done_upto: Option<RegistryInstanceId>,
    current: Option<(
        RegistryInstanceId,
        crate::semantics_key_use::FeedDisposalCursor,
    )>,
}

/// Gap subject for an instance fold deferred while a staged disposal
/// drains: the fold would mutate the association fallback under the
/// disposal's budgeted cursors and drop its preserved reducer.
pub(crate) const FOLD_DEFERRED_DISPOSAL_SUBJECT: &str = "fold deferred: staged disposal in flight";

/// Gap reason for a disposal-deferred fold: constant, so every
/// deferral of one instance folds into its row's repeats.
pub(crate) const FOLD_DEFERRED_DISPOSAL_REASON: &str = "the retired instance and its staged feeds remain in inventory while a void disposal drains; the fold retries after the disposal";

/// Gap subject for a staged disposal that lost its instance
/// mid-disposal: the record was removed while its feed's cursor (with
/// its preserved reducer) was in flight.
pub(crate) const STAGED_DISPOSAL_INSTANCE_LOST_SUBJECT: &str =
    "staged disposal instance retired mid-disposal";

/// Gap reason for a mid-disposal instance loss: constant, so every
/// loss folds into repeats. The cursor's already-disposed preserved
/// unknown-key rows vanish with it; the remaining staged heads (if
/// any) disposed synchronously at removal.
pub(crate) const STAGED_DISPOSAL_INSTANCE_LOST_REASON: &str = "the instance under disposal was removed before its staged calls disposed; its preserved unknown-key rows are lost";

/// Gap subject for a staged disposal abandoned for exit: the exit
/// hold's bounded drain could not finish it, so the remainder is
/// dropped with a counted gap instead of deferring folds forever.
pub(crate) const STAGED_DISPOSAL_ABANDONED_SUBJECT: &str = "staged disposal abandoned for exit";

/// Gap reason for an exit-abandoned disposal: constant, so every
/// abandon folds into repeats. The undisposed calls' completions
/// are lost; the void's own history loss discloses beside it.
pub(crate) const STAGED_DISPOSAL_ABANDONED_REASON: &str = "the exit hold stopped a void disposal before it disposed every staged call; the remaining calls' preserved completions are lost";

impl CallerRegistry {
    /// Census at immutable publication, never on the semantic ingress path.
    /// The byte pool and these counts cover both legacy and instance reducers.
    pub(crate) fn semantic_resource_occupancy(&self) -> crate::semantics_edge::S1Occupancy {
        let mut total = crate::semantics_edge::S1Occupancy::default();
        for reducer in self
            .edges
            .values()
            .filter_map(|edge| edge.semantics.as_ref())
            .chain(
                self.instance_state
                    .semantics
                    .values()
                    .filter_map(|edge| edge.semantics.as_ref()),
            )
        {
            let usage = reducer.resource_usage();
            total.open_bindings += usage.open_bindings;
            total.active_machines += usage.active_machines;
            total.pending_calls += usage.pending_calls;
            total.detached_calls += usage.detached_calls;
            total.mechanisms += usage.mechanisms;
            total.operation_categories += usage.operation_categories;
            total.provenance_functions += usage.provenance_functions;
            total.provenance_function_bytes += usage.provenance_function_bytes;
            total.provenance_function_capacity_bytes += usage.provenance_function_capacity_bytes;
            total.provenance_returns += usage.provenance_returns;
            total.async_function_bytes += usage.async_function_bytes;
            total.async_function_capacity_bytes += usage.async_function_capacity_bytes;
            total.origin_vectors += usage.origin_vectors;
            total.origin_elements += usage.origin_elements;
            total.origin_capacity_elements += usage.origin_capacity_elements;
        }
        total
    }

    pub(crate) fn instances(&self) -> impl Iterator<Item = &InstanceRecord> {
        self.instance_state.records.values()
    }

    /// Keymeta Task 7 instance attribution (spec §17.5): the proved
    /// instance id for one (caller, module) pair — `Some` exactly
    /// when one live instance for the pair exists. One map probe,
    /// never a registry scan; duplicates and absences attach
    /// nothing, never synthesized.
    pub(crate) fn instance_pair_unique(
        &self,
        caller: CallerId,
        module: ModuleId,
    ) -> Option<RegistryInstanceId> {
        match self.instance_state.pairs.get(&(caller, module)) {
            Some(members) if members.len() == 1 => members.first().copied(),
            _ => None,
        }
    }

    /// B17 leg-2 inventory projection: every registered instance for one
    /// ledger identity's `(domain, image)` as `(router id, instance,
    /// module)` rows. Records are append-only, so the match is exact for
    /// the snapshot; the projection groups rows by their recorded module.
    pub(crate) fn reload_disclosure_instances(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> Vec<(u64, RegistryInstanceId, ModuleId)> {
        self.instance_state
            .records
            .values()
            .filter(|record| record.key.domain == domain && record.key.image == image)
            .map(|record| (record.key.router.get(), record.id, record.module))
            .collect()
    }
    pub(crate) fn instance_semantic_edges(&self) -> impl Iterator<Item = &InstanceSemanticRecord> {
        self.instance_state.semantics.values()
    }
    pub(crate) fn instance_limit(&self) -> usize {
        self.instance_state.limit
    }
    pub(crate) fn instance_refused(&self) -> u64 {
        self.instance_state.refused
    }
    /// Mark one refused instance registration: the caller keeps no
    /// instance from it, so the terminal counts must not call the
    /// caller a timing miss.
    pub(crate) fn note_registration_refused(&mut self, caller: CallerId) {
        self.instance_state
            .registration_refused_callers
            .insert(caller);
    }
    /// Whether any instance registration for this caller refused.
    pub(crate) fn registration_refused(&self, caller: CallerId) -> bool {
        self.instance_state
            .registration_refused_callers
            .contains(&caller)
    }

    /// Take one caller's refused-registration mark for the departed
    /// fold, reporting whether it was set. The fold carries the mark
    /// into the terminal refused-admission count, so the terminal
    /// stays exact without one mark per folded caller.
    pub(crate) fn take_registration_refused(&mut self, caller: CallerId) -> bool {
        self.instance_state
            .registration_refused_callers
            .remove(&caller)
    }
    pub(crate) fn instance_semantic_occupied(&self) -> usize {
        self.instance_state.occupied
    }
    pub(crate) fn instance_semantic_refused(&self) -> u64 {
        self.instance_state.semantic_refused
    }
    pub(crate) fn instance_negative_limit(&self) -> usize {
        self.instance_state.negative_limit
    }
    pub(crate) fn instance_negative_occupied(&self) -> usize {
        self.instance_state.negatives.len()
    }
    pub(crate) fn instance_negative_refused(&self) -> u64 {
        self.instance_state.negative_refused
    }
    pub(crate) fn instance_negative_exhausted(&self) -> bool {
        self.instance_state.negative_exhausted
    }
    pub(crate) fn instance_semantic_unknown_edges(&self) -> usize {
        let live = self
            .instance_state
            .semantics
            .values()
            .filter(|s| {
                s.semantics
                    .as_ref()
                    .is_none_or(|r| r.label() != crate::semantics_edge::SEMANTIC_OBSERVED)
            })
            .count();
        self.modules
            .values()
            .filter_map(|module| module.departed_use.as_ref())
            .map(|departed| departed.instance_semantic_unknown_edges as usize)
            .fold(live, usize::saturating_add)
    }

    pub(crate) fn note_instance(&mut self, input: AdmittedInstance) {
        self.staged.push(Mutation::NoteInstance(input));
    }

    pub(crate) fn begin_joint_registrations(&self) -> JointRegistrationStart {
        JointRegistrationStart(self.staged.len())
    }

    pub(crate) fn end_joint_registrations(
        &self,
        start: JointRegistrationStart,
    ) -> JointRegistrationWindow {
        assert!(start.0 <= self.staged.len());
        JointRegistrationWindow {
            start: start.0,
            end: self.staged.len(),
        }
    }

    fn joint_staged_key(&self, at: usize) -> &InstanceKey {
        match &self.staged[at] {
            Mutation::NoteInstance(input) => &input.key,
            Mutation::ObserveInstanceSemantic(input) => &input.key,
            Mutation::InstanceSemanticLoss(_)
            | Mutation::RetireInstance(_)
            | Mutation::NoteMapping { .. }
            | Mutation::ObserveEntries { .. }
            | Mutation::SetInFlight { .. }
            | Mutation::ObserveSemantic { .. }
            | Mutation::NoteSemanticLoss { .. }
            | Mutation::NoteRefreshLoss { .. }
            | Mutation::NoteCountedLoss
            | Mutation::NoteCountedPidExit
            | Mutation::NoteWitness { .. }
            | Mutation::NoteBoundWitness { .. }
            | Mutation::NoteUnboundWitness { .. }
            | Mutation::NoteUnresolvedWitness
            | Mutation::NoteUseBeforeAdmission { .. }
            | Mutation::NoteWitnessCensus { .. }
            | Mutation::NoteCoverage { .. }
            | Mutation::NoteCountedUse { .. }
            | Mutation::NotePendingCount { .. }
            | Mutation::NotePairsUncounted { .. }
            | Mutation::NoteHealthRegression { .. }
            | Mutation::EndWatches { .. }
            | Mutation::RetireCaller { .. }
            | Mutation::NoteModuleAbsent { .. }
            | Mutation::NoteMemberUnscanned { .. }
            | Mutation::RecordGap { .. }
            | Mutation::RecordNote { .. }
            | Mutation::ClassifyGap { .. }
            | Mutation::RecordKeyedGap { .. }
            | Mutation::RecordAggregatedUnrouted { .. }
            | Mutation::RecordAggregatedExhaustion { .. }
            | Mutation::DiscloseSettledAggregates
            | Mutation::RecordAggregatedShed { .. } => {
                unreachable!("only original registration/call rows enter this index")
            }
        }
    }

    /// Whether a staged registration row could mint at the drain:
    /// identified module, proven image, live caller with an edge,
    /// in-domain boundary, and no blocking negative. Mirrors the
    /// drain's refusal checks in [`Self::apply_instance`] against
    /// the state the drain will have applied by the row's turn:
    /// a `NoteMapping` staged BEFORE the row creates its module
    /// and edge at the drain, so it counts here too — in the
    /// first quantum the genuine caller's module and edge exist
    /// only as such a staged mapping, and reading drained state
    /// alone sorts the genuine row with the unbound churn.
    /// Ordering-only, never authority (the drain re-checks
    /// everything at apply time, and the fits count is unchanged
    /// — misclassification only costs a row its priority, never
    /// correctness). Keys already held need no mirror: the fits
    /// loop skips by_key hits itself.
    fn staged_row_could_mint(&self, at: usize) -> bool {
        let Mutation::NoteInstance(input) = &self.staged[at] else {
            return false;
        };
        if matches!(input.key.module, ModuleKey::Unidentified { .. })
            || input.key.image.task_cookie == 0
        {
            return false;
        }
        if self.retired.contains(input.caller) {
            return false;
        }
        let module = self.modules_by_key.get(&input.key.module).copied();
        // Mappings staged before this row apply before it at the
        // drain: any caller creates the module, this caller
        // creates the edge. Scans the staged prefix only when the
        // drained state lacks the piece; allocates nothing.
        let staged_mapping = |caller: Option<CallerId>| {
            self.staged[..at].iter().any(|mutation| {
                matches!(mutation, Mutation::NoteMapping { caller: noted, info, .. }
                    if info.key == input.key.module
                        && caller.is_none_or(|caller| *noted == caller))
            })
        };
        if module.is_none() && !staged_mapping(None) {
            return false;
        }
        let live_edge =
            module.is_some_and(|module| self.edges.contains_key(&(input.caller, module)));
        if !live_edge && !staged_mapping(Some(input.caller)) {
            return false;
        }
        if input.boundary.is_some_and(|p| p.domain != input.key.domain) {
            return false;
        }
        // Retained negatives split by what they name: Domain,
        // Task and Image match without the module id, so they
        // block a staged-only row exactly as at the drain; only
        // Module and Exact name a drained module id, which a
        // module the drain has not created yet cannot have (ids
        // are never reused).
        for negative in &self.instance_state.negatives {
            let blocked = match module {
                Some(module) => negative.matches(&input.key, module),
                None => {
                    matches!(
                        negative.kind,
                        NegativeKind::Domain | NegativeKind::Task | NegativeKind::Image
                    ) && negative.matches(&input.key, ModuleId(0))
                }
            };
            if blocked && (negative.authority_exhausted || negative.retirement.is_some()) {
                return false;
            }
        }
        true
    }

    pub(crate) fn joint_registration_plan(
        &mut self,
    ) -> Result<JointRegistrationPlan<'_>, JointReceiptInstallRefusal> {
        if self.joint_grants.iter().any(|(key, grant)| {
            grant.origin.is_some()
                && !grant.registration.is_some_and(|at| {
                    matches!(self.staged.get(at), Some(Mutation::NoteInstance(input))
                        if input.key == *key)
                })
        }) {
            return Err(JointReceiptInstallRefusal::SubjectMismatch);
        }
        let count = self
            .staged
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
        for (at, mutation) in self.staged.iter().enumerate() {
            let (key, registration, first_call) = match mutation {
                Mutation::NoteInstance(input) => (&input.key, Some(at), None),
                Mutation::ObserveInstanceSemantic(input) => (&input.key, None, Some(at)),
                _ => continue,
            };
            rows.push(JointRegistrationSlot {
                hash: self.joint_grants.hasher().hash_one(key),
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
            staged_len: self.staged.len(),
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
    fn joint_upgrade_eligible(&self, key: &InstanceKey) -> bool {
        self.joint_upgrade_block(key).is_none()
    }

    /// Why [`Self::joint_upgrade_eligible`] refuses (`None`: eligible),
    /// as the gap reason naming the actual blocker: only calls that
    /// predate the birth are `joint_birth_after_calls`.
    fn joint_upgrade_block(&self, key: &InstanceKey) -> Option<String> {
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
        for negative in &self.instance_state.negatives {
            if !negative.matches(key, semantics.module) {
                continue;
            }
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
    /// starts a new Joint segment.
    fn joint_reseed_eligible(&self, key: &InstanceKey) -> bool {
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
        for negative in &self.instance_state.negatives {
            if !negative.matches(key, semantics.module) {
                continue;
            }
            if negative.authority_exhausted || negative.retirement.is_some() {
                return false;
            }
        }
        semantics.feed.reseed_eligible()
    }

    /// Whether this pass's pending grant for the admitted key would
    /// reseed its voided feed: the same gates, in the same order, as
    /// the reseed arm of the birth application (linked journal,
    /// reseed eligibility, session health, then the feed's own
    /// acceptance of the receipt).
    fn joint_reseed_will_accept(
        &self,
        input: &AdmittedInstanceCall,
        feed: &crate::semantics_key_use::JointStaging,
    ) -> bool {
        self.joint_grants.get(&input.key).is_some_and(|grant| {
            self.journal_linked()
                && self.joint_reseed_eligible(&input.key)
                && self.reseed_session_healthy()
                && feed.reselect_refusal(&grant.receipt).is_none()
        })
    }

    /// Whether a reseed may arm now: the session published a full
    /// health window of clean passes since its last stuck-session
    /// abandon. Reseeds only — first-time arms never wait (F6
    /// re-scope, round 4): the gate bars re-entry into unauditable
    /// sessions, never new tracking.
    fn reseed_session_healthy(&self) -> bool {
        self.passes_since_session_abandon >= crate::semantics_key_use::RESEED_HEALTH_CLEAN_PASSES
    }

    fn reserve_joint_receipt_at(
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
        {
            return Err(JointReceiptInstallRefusal::AlreadySelected);
        }
        if self.joint_grants.contains_key(&input.key) {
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
        if self.joint_grants.len() >= self.instance_state.limit.min(MAX_REGISTRY_INSTANCES) {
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
            &mut self.joint_grants,
            &mut self.joint_grant_allocation,
            &mut self.joint_grant_storage,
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
    pub(super) fn validate_joint_grants_staged(&mut self) {
        if self.joint_grants.is_empty() {
            return;
        }
        for grant in self.joint_grants.values_mut() {
            grant.application = None;
        }
        // A filtered grant for an already-registered key drops its
        // exempted original silently (neither S1Only-disposed nor
        // Joint-consumed). Name it, like any refused late birth.
        let mut dropped_registered: Vec<InstanceKey> = Vec::new();
        for (at, mutation) in self.staged.iter().enumerate() {
            let (key, caller, original) = match mutation {
                Mutation::NoteInstance(input) => (&input.key, input.caller, None),
                Mutation::ObserveInstanceSemantic(input) => {
                    (&input.key, input.caller, Some(input.collected_origin()))
                }
                _ => continue,
            };
            let Some(grant) = self.joint_grants.get_mut(key) else {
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
                        true
                    }
                    Some(registration) if registration < at && grant.application.is_some() => true,
                    _ => false,
                },
                Some(original) => match grant.application.as_mut() {
                    Some(application) if application.original.is_none() => {
                        application.original = original;
                        original == grant.origin
                            && application.caller == caller
                            && matches!(mutation, Mutation::ObserveInstanceSemantic(input)
                                if grant.receipt.proof().matches_admitted(input))
                    }
                    Some(_) => true,
                    None => false,
                },
            };
            if !valid {
                if self.instance_state.by_key.contains_key(key) {
                    dropped_registered.push(key.clone());
                }
                self.joint_grants.remove(key);
            }
        }
        for (key, grant) in self.joint_grants.iter() {
            if grant.origin.is_none() {
                continue;
            }
            let keep = grant.application.as_ref().is_some_and(|application| {
                Some(application.registration) == grant.registration
                    && application.original == grant.origin
            });
            if !keep && self.instance_state.by_key.contains_key(key) {
                dropped_registered.push(key.clone());
            }
        }
        self.joint_grants.retain(|_, grant| {
            grant.origin.is_none()
                || grant.application.as_ref().is_some_and(|application| {
                    Some(application.registration) == grant.registration
                        && application.original == grant.origin
                })
        });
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
        if self.joint_grants.len() >= self.instance_state.limit
            || self.joint_grants.contains_key(&key)
        {
            return false;
        }
        let reserve = self.semantic_storage_reserver();
        let Some(bytes) = moved_key_bytes(&key) else {
            return false;
        };
        let Ok(storage) = reserve_joint_grant_storage(
            &mut self.joint_grants,
            &mut self.joint_grant_allocation,
            &mut self.joint_grant_storage,
            &reserve,
            bytes,
        ) else {
            return false;
        };
        self.joint_grants.insert(
            key,
            PendingJointGrant {
                receipt,
                origin: None,
                registration: None,
                application: None,
                _key_storage: storage,
            },
        );
        true
    }

    #[cfg(test)]
    pub(crate) fn pending_joint_receipts_for_test(
        &self,
    ) -> Vec<(
        CollectedCallOrigin,
        crate::semantics_objects::journal::JournalDomainProof,
    )> {
        self.joint_grants
            .values()
            .filter_map(|grant| Some((grant.origin?, grant.receipt.proof())))
            .collect()
    }

    /// Joint-mode feeds (the effects-tee guard reads this).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn joint_feeds(&self) -> usize {
        self.joint_feeds
    }

    /// Take queued reseed images for fresh births, clearing the queue.
    /// The Joint machine drains this after births to re-arm their
    /// router retries.
    pub(crate) fn drain_joint_reseed_queue(&mut self) -> Vec<p11scope_ebpf_common::ImageIdentity> {
        std::mem::take(&mut self.joint_reseed_queue)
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
    /// segment with drained staging and no watchdog trip. The machine
    /// calls this every Births phase before draining: a birth refused
    /// on transient pressure retries instead of stranding the feed
    /// until the next void. Duplicates are skipped; offers stay
    /// rate-limited (one birth per image per quantum at most).
    /// Bounded by the queue cap; the scan itself is bounded by the
    /// registry limit. Returns how many images were queued.
    pub(crate) fn queue_reseed_for_awaiting_feeds(&mut self) -> usize {
        self.queue_reseed_where(|record| record.feed.reseed_eligible())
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
            if !semantics.feed.note_reseeded_stuck_pass(now_ns) {
                continue;
            }
            self.joint_feeds = self.joint_feeds.saturating_sub(1);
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

    /// Tick one quantum off every feed's stuck-degrade cooldown, and
    /// lift the stuck bar of every feed whose cooldown is served while
    /// the session is healthy. The machine calls this every Births
    /// phase beside the reseed queue scan, after that phase's births
    /// were offered: the pass that serves a cooldown still refuses its
    /// births as stuck-barred, and the lifted feed re-offers on the
    /// next pass. The scan itself is bounded by the registry limit.
    pub(crate) fn tick_reseed_cooldowns(&mut self) {
        // A served cooldown in a healthy session lifts the stuck bar
        // (fresh proof of health; no void needed), so the reseed queue
        // scan right after this tick can offer the fresh birth.
        let healthy = self.reseed_session_healthy();
        for record in self.instance_state.semantics.values_mut() {
            record.feed.tick_reseed_cooldown();
            record.feed.lift_settled_stuck_bar(healthy);
        }
    }

    fn queue_reseed_where(
        &mut self,
        mut eligible: impl FnMut(&InstanceSemanticRecord) -> bool,
    ) -> usize {
        let mut queued = 0usize;
        let ids: Vec<RegistryInstanceId> = self
            .instance_state
            .semantics
            .iter()
            .filter(|(_, record)| eligible(record))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let Some(record) = self.instance_state.records.get(&id) else {
                continue;
            };
            let image = record.key.image;
            if self.joint_reseed_queue.contains(&image) {
                continue;
            }
            if self.joint_reseed_queue.len() >= crate::discovery::instances::MAX_PENDING {
                break;
            }
            self.joint_reseed_queue.push(image);
            queued += 1;
        }
        queued
    }

    /// Queue one reseed image (a fenced void ending the test arranges
    /// separately, or not at all): the machine twin drives the drain
    /// without a full void.
    #[cfg(test)]
    pub(crate) fn queue_joint_reseed_for_test(
        &mut self,
        image: p11scope_ebpf_common::ImageIdentity,
    ) {
        self.joint_reseed_queue.push(image);
    }

    /// Queue one take-failure reseed for an image whose Joint feed a
    /// take failure just ended without a fence: the birth is dead
    /// (`BootstrapMismatch` never resumes), so only a fresh birth
    /// can attribute again. The feed must still be reseed-eligible
    /// and the image must hold unspent budget; a queued reseed
    /// spends one. Fenced endings use the void arm instead (each
    /// void already required Joint progress). Returns whether an
    /// entry was queued.
    pub(crate) fn maybe_queue_take_reseed(
        &mut self,
        key: &InstanceKey,
        image: ImageIdentity,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
        fenced: bool,
    ) -> bool {
        /// Take-failure reseeds per image before the fallback stays
        /// terminal. Small: one recovers (a fresh birth at current
        /// truth), and two more absorb races where churn overlaps
        /// the fresh birth's own take.
        const MAX_TAKE_RESEEDS_PER_IMAGE: u8 = 3;
        if take_failed.is_none() || fenced || !self.joint_reseed_eligible(key) {
            return false;
        }
        let spent_key = (image.task_cookie, image.exec_id);
        let spent = self
            .joint_take_reseed_spent
            .get(&spent_key)
            .copied()
            .unwrap_or(0);
        if spent >= MAX_TAKE_RESEEDS_PER_IMAGE
            || (spent == 0 && self.joint_take_reseed_spent.len() >= self.instance_state.limit)
        {
            return false;
        }
        if self.joint_reseed_queue.len() >= crate::discovery::instances::MAX_PENDING {
            return false;
        }
        self.joint_take_reseed_spent.insert(spent_key, spent + 1);
        self.joint_reseed_queue.push(image);
        true
    }

    /// Latch the lane's journal linkage from its drain producers. The
    /// Joint birth path calls this every quantum; tests latch the world
    /// they model. Only a linked lane installs Joint feeds.
    pub(crate) fn note_journal_linked(&mut self, linked: bool) {
        self.instance_state.journal_linked = linked;
    }

    /// Whether a journal producer is linked for this lane.
    pub(crate) fn journal_linked(&self) -> bool {
        self.instance_state.journal_linked
    }

    /// Disclose the unlinked journal once per lane: the first call
    /// records the `joint_journal_unavailable` gap; later calls change
    /// nothing, however many births arrive.
    pub(crate) fn disclose_joint_journal_unavailable_once(&mut self) {
        if self.instance_state.journal_unavailable_disclosed {
            return;
        }
        self.instance_state.journal_unavailable_disclosed = true;
        self.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "per-key tracking is off; this capture keeps S1 mechanisms and API results"
                .into(),
            reason: "joint_journal_unavailable".into(),
            budget: None,
            units: None,
        });
    }

    /// Grants the unlinked backstop routed to S1Only. Exact even though
    /// the lane discloses once.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn joint_backstop_routed(&self) -> u64 {
        self.instance_state.joint_backstop_routed
    }

    /// Calls refused for this caller before application for an unproven
    /// or unbound instance: the fourth q2 conservation term (R-59).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn instance_calls_refused(&self, caller: CallerId) -> u64 {
        self.instance_state
            .instance_calls_refused
            .get(&caller)
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn joint_feed_targets(&self) -> impl Iterator<Item = JointFeedTarget> + '_ {
        self.instance_state.semantics.values().filter_map(|record| {
            if record.feed.mode() != FeedMode::Joint {
                return None;
            }
            Some(JointFeedTarget {
                id: record.id,
                caller: record.caller,
                bootstrap: *record.feed.selected_receipt()?,
            })
        })
    }

    /// One real selected incarnation, including its negative-only history
    /// after fallback. Never-selected, retired or superseded S1Only records
    /// do not gain a receipt or positive replay permission here.
    fn joint_history_target(
        &self,
        record: &InstanceSemanticRecord,
    ) -> Option<(JointFeedTarget, FeedMode)> {
        let bootstrap = *record.feed.selected_receipt()?;
        let mode = record.feed.mode();
        if mode == FeedMode::S1Only {
            let current = self.instance_state.records.get(&record.id)?;
            if current.state == InstanceLifecycle::Retired
                || current.caller != record.caller
                || self.instance_state.by_key.get(&current.key) != Some(&record.id)
            {
                return None;
            }
        }
        Some((
            JointFeedTarget {
                id: record.id,
                caller: record.caller,
                bootstrap,
            },
            mode,
        ))
    }

    pub(crate) fn joint_history_targets(
        &self,
    ) -> impl Iterator<Item = (JointFeedTarget, FeedMode)> + '_ {
        self.instance_state
            .semantics
            .values()
            .filter_map(|record| self.joint_history_target(record))
    }

    pub(crate) fn joint_history_mode(&self, target: &JointFeedTarget) -> Option<FeedMode> {
        let (current, mode) =
            self.joint_history_target(self.instance_state.semantics.get(&target.id)?)?;
        (current.caller == target.caller && current.bootstrap == target.bootstrap).then_some(mode)
    }

    /// Read-only selection for this exact admitted instance, including an
    /// as-yet unregistered S1Only sibling. An installed original grant still
    /// selects Joint; no numeric caller/image comparison installs a feed.
    pub(crate) fn admitted_feed_is_s1only(&self, input: &AdmittedInstanceCall) -> bool {
        match self.instance_state.by_key.get(&input.key) {
            // An untouched S1Only registration holding this pass's
            // validated grant selects Joint at the drain, exactly as an
            // unregistered key with a grant: its first original is not
            // an S1Only subject (disposing it would refuse the journal
            // key the new feed is about to seal).
            // Likewise a voided feed whose pending grant this pass's
            // reseed will accept: its originals belong to the reseeded
            // segment, and disposing them as S1-only subjects would
            // refuse the very key the reseed seals (seen live: every
            // post-void reseed died DomainTainted on its own traffic).
            Some(id) => self.instance_state.semantics.get(id).is_none_or(|record| {
                record.caller == input.caller
                    && record.feed.mode() == FeedMode::S1Only
                    && !(self.joint_grants.contains_key(&input.key)
                        && record.feed.upgrade_eligible()
                        && self.joint_upgrade_eligible(&input.key))
                    && !self.joint_reseed_will_accept(input, &record.feed)
            }),
            None => !self.joint_grants.contains_key(&input.key),
        }
    }

    /// Whether this exact admitted key already holds an installed
    /// feed that is not S1Only: a birth offer for it is a healthy
    /// duplicate the per-key path would leave final
    /// (`AlreadySelected`), never defer. The batch-wide deferral
    /// path skips such keys instead of re-offering — and evicting
    /// — a feed that never failed. Held S1Only keys and unheld
    /// keys still re-offer, exactly as the per-key probe decides.
    pub(crate) fn held_feed_is_not_s1only(&self, input: &AdmittedInstanceCall) -> bool {
        self.instance_state.by_key.contains_key(&input.key) && !self.admitted_feed_is_s1only(input)
    }

    /// Whether this exact admitted key is a healthy duplicate: it
    /// holds an installed non-S1Only feed (counting this pass's
    /// validated grant, which reads Joint-selected) and can no
    /// longer upgrade. The per-key install path and the batch-wide
    /// deferral path share this probe, so an upgrade-eligible S1Only
    /// birth is never a final duplicate in one path but not the
    /// other.
    pub(crate) fn held_feed_is_healthy_duplicate(&self, input: &AdmittedInstanceCall) -> bool {
        self.held_feed_is_not_s1only(input) && !self.joint_upgrade_eligible(&input.key)
    }

    /// Whether any applied registry key is registered for one of these
    /// router instances of an image. A re-offer eviction for such an
    /// image would orphan its feed (the reseedable segment, receipt
    /// and cooldown), so the machine declines to evict for an
    /// untouched or receipted registered key, which waits on its own
    /// re-arm retries instead; a birth-stranded row evicts (see
    /// [`Self::joint_image_router_birth_stranded`]). Only applied
    /// records count: staged-but-unapplied rows hold no feed yet.
    /// Matches image plus router exactly; domain and module are
    /// ignored (a superset, fail safe: over-protection only delays
    /// a futile eviction).
    pub(crate) fn joint_image_router_registered(
        &self,
        image: p11scope_ebpf_common::ImageIdentity,
        routers: &[crate::discovery::instances::InstanceId],
    ) -> bool {
        self.instance_state.by_key.keys().any(|key| {
            key.image.task_cookie == image.task_cookie
                && key.image.exec_id == image.exec_id
                && routers.contains(&key.router)
        })
    }

    /// Whether the one applied registry key holding these
    /// observed instances is birth-stranded: S1Only with no
    /// selected receipt and no upgrade path, so neither a later
    /// birth nor any re-arm retry can ever flip it Joint, and
    /// evicting the observation orphans no Joint segment. A row
    /// still upgrade-eligible (untouched: it may select Joint on
    /// a later birth's valid grant), holding a receipt (re-arm
    /// retries can resume/reseed it), or authority-exhausted
    /// protects the observation, as does a staged unapplied grant
    /// for a matching key (a birth mid-flight there). The
    /// surviving row must also pass the shared registration
    /// lattice for a hypothetical fresh key (same caller,
    /// provider module and domain/image scope): evicting when the
    /// replacement registration would refuse destroys live S1
    /// attribution for no recovery. The eviction is atomic over
    /// the whole observation while viability proves only one
    /// replacement, so an observation holding any other row count
    /// never evicts: zero rows have nothing stranded, and two or
    /// more rows keep the observation (a missing key size there
    /// stays a disclosed gap). Fail closed: any refusal — or an
    /// inconsistent row — keeps the observation.
    pub(crate) fn joint_image_router_birth_stranded(
        &self,
        image: p11scope_ebpf_common::ImageIdentity,
        routers: &[crate::discovery::instances::InstanceId],
    ) -> bool {
        // A staged unapplied grant for a matching key is a birth
        // mid-flight there; evicting would orphan it.
        if self.joint_grants.keys().any(|key| {
            key.image.task_cookie == image.task_cookie
                && key.image.exec_id == image.exec_id
                && routers.contains(&key.router)
        }) {
            return false;
        }
        // Displaced-row count: the atomic eviction retires every
        // matching row but viability proves one replacement, so
        // only a single-row observation may evict.
        let mut matching = 0;
        for key in self.instance_state.by_key.keys() {
            if key.image.task_cookie != image.task_cookie
                || key.image.exec_id != image.exec_id
                || !routers.contains(&key.router)
            {
                continue;
            }
            matching += 1;
            let Some((record, semantics)) = self.instance_state.by_key.get(key).and_then(|id| {
                Some((
                    self.instance_state.records.get(id)?,
                    self.instance_state.semantics.get(id)?,
                ))
            }) else {
                return false;
            };
            // Row-state protections (not drain refusals): a receipt
            // selects Joint already, exhaustion names a hopeless
            // row, and an upgrade-eligible row may still birth.
            if semantics.feed.selected_receipt().is_some()
                || semantics.authority_exhausted
                || self.joint_upgrade_eligible(key)
            {
                return false;
            }
            // Shared drain lattice for the hypothetical fresh key:
            // evict only if its registration would be accepted.
            if !matches!(
                self.registration_decision(
                    RegistrationKey::Fresh {
                        domain: key.domain,
                        image: key.image,
                    },
                    &key.module,
                    record.caller,
                    None,
                    None,
                ),
                RegistrationOutcome::Accept { .. }
            ) {
                return false;
            }
        }
        matching == 1
    }

    /// Whether the drain would refuse a reseed onto this key's feed
    /// as segment-unresumable for a birth carrying this proof (see
    /// the feed predicate). Unregistered keys have no feed to doom.
    pub(crate) fn joint_reselect_segment_doomed(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.instance_state
            .by_key
            .get(&input.key)
            .and_then(|id| self.instance_state.semantics.get(id))
            .is_some_and(|record| record.feed.reselect_segment_doomed(new_proof))
    }

    /// Whether the reseed arm would refuse a birth carrying this proof
    /// as stuck-barred (see the feed predicate). Unregistered keys
    /// have no feed to bar.
    pub(crate) fn joint_reselect_stuck_barred(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.instance_state
            .by_key
            .get(&input.key)
            .and_then(|id| self.instance_state.semantics.get(id))
            .is_some_and(|record| record.feed.reseed_stuck_barred(new_proof))
    }

    /// Whether a reseed onto this key's feed would wait out the
    /// unhealthy window: the feed is reseed-eligible but the session
    /// has not published a full health window since its last
    /// stuck-session abandon. Unregistered keys have no feed to gate.
    pub(crate) fn joint_reselect_unhealthy(&self, input: &AdmittedInstanceCall) -> bool {
        self.instance_state
            .by_key
            .get(&input.key)
            .and_then(|id| self.instance_state.semantics.get(id))
            .is_some_and(|record| record.feed.reseed_eligible() && !self.reseed_session_healthy())
    }

    /// Test-only fenced void-ending pose for one feed: the end
    /// state a fenced void delivery leaves (mode, window, fence,
    /// Joint count and one queued reseed birth), without retiring
    /// the test image the way a stream break does — the live
    /// scoped-void shape a rebirth twin needs, which borrowing
    /// (model plus ledger plus registry) keeps the direct delivery
    /// from posing. Projection, gaps and refused counts stay
    /// untouched (irrelevant to the birth path under test).
    #[cfg(test)]
    pub(crate) fn pose_void_ended_feed_for_test(&mut self, key: &InstanceKey, fence: u64) {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return;
        };
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return;
        };
        let was_joint = record.feed.mode() == FeedMode::Joint;
        record.feed.pose_void_ended_for_test(fence);
        if !was_joint {
            return;
        }
        self.joint_feeds = self.joint_feeds.saturating_sub(1);
        let Some(image) = self
            .instance_state
            .records
            .get(&id)
            .map(|record| record.key.image)
        else {
            return;
        };
        if self.joint_reseed_queue.len() < crate::discovery::instances::MAX_PENDING {
            self.joint_reseed_queue.push(image);
        }
    }

    /// Test-only S1 touch pose: the exact record writes an S1-direct
    /// reduction leaves (a counted return plus its ordinal), so the
    /// row reads touched exactly as after a real staged S1 call. Feed
    /// staging is untouched (drained, as after publish).
    #[cfg(test)]
    pub(crate) fn pose_s1_touched_for_test(&mut self, key: &InstanceKey, ordinal: u64) {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return;
        };
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return;
        };
        let previous = record.api_returns.unwrap_or(0);
        record.api_returns = Some(previous.saturating_add(1));
        record.last_reduced = Some(
            record
                .last_reduced
                .map_or(ordinal, |last| last.max(ordinal)),
        );
    }

    /// Test-only identity-exhaustion pose: the global flag a
    /// next-id overflow sets (see the registration drain). The
    /// overflow itself (one registration per u32 id space) is not
    /// drivable; the flag steady state is what twins need.
    #[cfg(test)]
    pub(crate) fn pose_identity_exhausted_for_test(&mut self) {
        self.instance_state.identity_exhausted = true;
    }

    /// Test-only health trip pose: the counter value a stuck-session
    /// abandon leaves (see the discard trip). The direct association
    /// twin cannot run a real discard (model plus ledger plus
    /// registry borrowing); the trip itself is pinned at registry
    /// level, where the ledger is available.
    #[cfg(test)]
    pub(crate) fn pose_session_unhealthy_for_test(&mut self) {
        self.passes_since_session_abandon = 0;
    }

    /// Tests-only fallback segment pose for one applied key's feed.
    pub(crate) fn pose_fallback_segment_for_test(
        &mut self,
        key: &InstanceKey,
        resumable: bool,
        receipt: crate::semantics_objects::journal::BootstrapReceipt,
    ) {
        if let Some(id) = self.instance_state.by_key.get(key).copied()
            && let Some(record) = self.instance_state.semantics.get_mut(&id)
        {
            record
                .feed
                .pose_fallback_segment_for_test(resumable, receipt);
        }
    }

    /// Tests-only stuck-bar pose for one applied key's feed, beside
    /// the fallback pose above.
    #[cfg(test)]
    pub(crate) fn pose_stuck_bar_for_test(&mut self, key: &InstanceKey) {
        if let Some(id) = self.instance_state.by_key.get(key).copied()
            && let Some(record) = self.instance_state.semantics.get_mut(&id)
        {
            record.feed.pose_stuck_bar_for_test();
        }
    }

    pub(crate) fn joint_staged_count(&self, target: &JointFeedTarget) -> Option<usize> {
        let record = self.instance_state.semantics.get(&target.id)?;
        (record.caller == target.caller
            && record.feed.selected_receipt()?.domain() == target.bootstrap.domain())
        .then_some(record.feed.staged_len())
    }

    pub(crate) fn joint_staged_resource(
        &self,
        target: &JointFeedTarget,
        position: u64,
    ) -> Option<&crate::semantics_objects::journal::StagedResourceOrigin> {
        let record = self.instance_state.semantics.get(&target.id)?;
        if record.caller != target.caller
            || record.feed.mode() != FeedMode::Joint
            || record.feed.selected_receipt()?.domain() != target.bootstrap.domain()
        {
            return None;
        }
        record.feed.staged_resource(position)
    }

    pub(crate) fn joint_staged_head_original(
        &self,
        target: &JointFeedTarget,
    ) -> Option<(u64, Option<(u64, u64)>)> {
        let record = self.instance_state.semantics.get(&target.id)?;
        if record.caller != target.caller
            || record.feed.selected_receipt()?.domain() != target.bootstrap.domain()
        {
            return None;
        }
        record.feed.staged_head_original()
    }

    pub(crate) fn joint_staged_original_at(
        &self,
        target: &JointFeedTarget,
        index: usize,
    ) -> Option<(u64, (u64, u64))> {
        let record = self.instance_state.semantics.get(&target.id)?;
        if record.caller != target.caller
            || record.feed.mode() != FeedMode::Joint
            || record.feed.selected_receipt()?.domain() != target.bootstrap.domain()
        {
            return None;
        }
        record.feed.staged_original_at(index)
    }

    /// Count one attributed stop-loss disposal on one feed's typed
    /// history counter (N1: every cursor `disposed`++ outside the
    /// shared tail pairs with one of these, so the feed counter and
    /// the gap text never disagree). Missing feeds stay silent: the
    /// fallback preflight already qualified this target.
    pub(crate) fn note_history_disposed(&mut self, target: &JointFeedTarget) {
        let Some(record) = self.instance_state.semantics.get_mut(&target.id) else {
            return;
        };
        if record.caller != target.caller
            || record
                .feed
                .selected_receipt()
                .is_none_or(|receipt| receipt.domain() != target.bootstrap.domain())
        {
            return;
        }
        record.feed.bump_history_disposed();
    }

    /// Tests-only native-less head: clear one feed's staged head
    /// invocation, so the stop-loss twin drives a staged head with no
    /// native original while its open entry stays retained.
    #[cfg(test)]
    pub(crate) fn clear_joint_staged_head_invocation_for_test(
        &mut self,
        target: &JointFeedTarget,
    ) -> bool {
        let Some(record) = self.instance_state.semantics.get_mut(&target.id) else {
            return false;
        };
        if record.caller != target.caller
            || record.feed.mode() != FeedMode::Joint
            || record
                .feed
                .selected_receipt()
                .is_none_or(|receipt| receipt.domain() != target.bootstrap.domain())
        {
            return false;
        }
        record.feed.clear_staged_head_invocation_for_test()
    }

    /// Tests-only feed-mode read (N1): the feed an instance's
    /// registration selected.
    #[cfg(test)]
    pub(crate) fn feed_mode_for_test(
        &self,
        id: RegistryInstanceId,
    ) -> Option<crate::semantics_key_use::FeedMode> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.mode())
    }

    /// Tests-only lifecycle read (N1): the row's current lifecycle
    /// (observed, uncertain, retired).
    #[cfg(test)]
    pub(crate) fn instance_lifecycle_for_test(
        &self,
        id: RegistryInstanceId,
    ) -> Option<InstanceLifecycle> {
        self.instance_state
            .records
            .get(&id)
            .map(|record| record.state)
    }

    /// Tests-only: whether one feed's fresh reseeds are stuck-barred.
    #[cfg(test)]
    pub(crate) fn feed_stuck_barred_for_test(&self, id: RegistryInstanceId) -> Option<bool> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.fresh_reseed_barred_for_test())
    }

    /// Tests-only: pose one feed's mode (a disjoint S1-only history
    /// beside a deferred negative).
    #[cfg(test)]
    pub(crate) fn pose_feed_mode_for_test(
        &mut self,
        id: RegistryInstanceId,
        mode: crate::semantics_key_use::FeedMode,
    ) {
        self.instance_state
            .semantics
            .get_mut(&id)
            .expect("registered feed")
            .feed
            .pose_mode_for_test(mode);
    }

    /// Tests-only replay-frontier read: a late Joint selection must
    /// leave it alone (it counts H0 positions, not journal cuts).
    #[cfg(test)]
    pub(crate) fn feed_frontier_for_test(&self, id: RegistryInstanceId) -> Option<u64> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.frontier_for_test())
    }

    /// Tests-only staged-depth read: a retried failure must keep
    /// staging intact.
    #[cfg(test)]
    pub(crate) fn feed_staged_len_for_test(&self, id: RegistryInstanceId) -> Option<usize> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.staged_len())
    }

    /// Inspect accounting without granting publication authority.
    #[cfg(test)]
    pub(crate) fn keyuse_for_test(&self) -> &crate::semantics_key_use::KeyUseReducer {
        &self.joint_keyuse
    }

    /// Tests-only: replace the capture-wide key reducer with a
    /// small-capacity one (N/N+1 twins): the production bound stays
    /// `KEY_OP_ROW_CAPACITY`.
    #[cfg(test)]
    pub(crate) fn set_joint_keyuse_capacity_for_test(&mut self, capacity: usize) {
        self.joint_keyuse = crate::semantics_key_use::KeyUseReducer::with_capacity(capacity);
    }

    /// Joint calls reduced S1Only-direct for lack of H8 staging.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn joint_direct_fallback(&self) -> u64 {
        self.joint_direct_fallback
    }

    /// Borrow one original frame result and its private work cursor. A
    /// registry ID or caller-supplied settled vector cannot construct this view.
    #[cfg_attr(not(test), allow(dead_code))] // Ordinary Joint activation remains gated.
    pub(crate) fn deliver_joint_seal(
        &mut self,
        id: RegistryInstanceId,
        batch: &mut crate::semantics_objects::journal::SealBatchDelivery<'_>,
        model: &crate::semantics_objects::ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        remaining: &mut usize,
    ) -> crate::semantics_key_use::SealBatchProgress {
        use crate::semantics_key_use::SealBatchProgress;
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return SealBatchProgress::Held;
        };
        if !record.feed.accepts_seal(batch.seal()) {
            return SealBatchProgress::Held;
        }
        let was_joint = record.feed.mode() == FeedMode::Joint;
        let Some(reducer) = record.semantics.as_mut() else {
            return SealBatchProgress::Held;
        };
        let mut outer = NoSink;
        let (outcome, refused) = record.feed.apply_seal_batch(
            batch,
            model,
            ledger,
            reducer,
            &mut self.joint_keyuse,
            id,
            &mut outer,
            Some(&mut self.assoc_fallback),
            remaining,
        );
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        // Project once for the original completed consumer, rather than
        // rebuilding the whole model projection for each budget-one effect.
        if matches!(outcome, SealBatchProgress::Complete { .. }) {
            self.after_joint_delivery(id, was_joint, model);
        }
        outcome
    }

    /// Legacy algorithm input only. The production dispatcher below requires
    /// the real frame's move-only bounded view and actual terminal steps.
    #[cfg(test)]
    pub(crate) fn deliver_joint_algorithm_seal_for_test(
        &mut self,
        id: RegistryInstanceId,
        seal: &crate::semantics_objects::journal::SealSuccess,
        model: &crate::semantics_objects::ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> crate::semantics_key_use::SealApplyOutcome {
        use crate::semantics_key_use::SealApplyOutcome;
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return SealApplyOutcome::Held;
        };
        if !record.feed.accepts_seal(seal) {
            return SealApplyOutcome::Held;
        }
        let was_joint = record.feed.mode() == FeedMode::Joint;
        let Some(reducer) = record.semantics.as_mut() else {
            return SealApplyOutcome::Held;
        };
        let mut outer = NoSink;
        let (outcome, refused) = record.feed.apply_seal(
            seal,
            model,
            ledger,
            reducer,
            &mut self.joint_keyuse,
            id,
            &mut outer,
            Some(&mut self.assoc_fallback),
        );
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        self.after_joint_delivery(id, was_joint, model);
        outcome
    }

    /// Borrow both original failures before the feed can change mode. The
    /// bounded dispatcher consumes at most one head, allowing the journal to
    /// commit only that exact completed H8 original after successful fallback.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn deliver_joint_failure(
        &mut self,
        id: RegistryInstanceId,
        batch: &mut crate::semantics_objects::journal::joint_audit::FailureBatchDelivery<'_>,
        model: &crate::semantics_objects::ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        remaining: &mut usize,
    ) -> crate::semantics_key_use::FailureBatchProgress {
        use crate::semantics_key_use::FailureBatchProgress;
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return FailureBatchProgress::Held;
        };
        if !record.feed.accepts_failure(batch.audited().failure()) {
            return FailureBatchProgress::Held;
        }
        let was_joint = record.feed.mode() == FeedMode::Joint;
        let caller = record.caller;
        let gap = batch.audited().failure().gap;
        let take_failed = batch.audited().failure().take_failed;
        let Some(reducer) = record.semantics.as_mut() else {
            return FailureBatchProgress::Held;
        };
        let mut outer = NoSink;
        let (outcome, refused) = record.feed.apply_failure_batch(
            batch,
            model,
            ledger,
            reducer,
            &mut self.joint_keyuse,
            id,
            &mut outer,
            Some(&mut self.assoc_fallback),
            remaining,
        );
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        if matches!(
            &outcome,
            FailureBatchProgress::Complete(_) | FailureBatchProgress::NegativeDelivered(_)
        ) {
            self.after_joint_delivery(id, was_joint, model);
            if was_joint
                && let FailureBatchProgress::Complete(applied) = &outcome
                && let Some(class) = match applied {
                    crate::semantics_key_use::FailureApplyOutcome::Degraded { .. } => {
                        Some("history_loss")
                    }
                    crate::semantics_key_use::FailureApplyOutcome::FellBack { .. } => {
                        Some("fallback")
                    }
                    _ => None,
                }
            {
                // Fail-visible: the seal failure that ended this Joint
                // feed is named. With the ordered staging fallback named
                // in `fallback_joint_for_order`, every Joint ending
                // carries a cause, so the section's `authority_lost` or
                // `proof_refused_fallback` never stands without one.
                self.record_gap(joint_ended_gap(caller, joint_seal_reason(gap, class)));
                // A fenced void ending this feed queues one reseed birth
                // for its image; an unfenced take-failure ending queues
                // one bounded take reseed instead (its birth is dead,
                // so no clean-point resume can recover it); other
                // unfenced endings resume without one.
                if batch.audited().fence().is_some() {
                    let image = self.instance_state.records[&id].key.image;
                    if self.joint_reseed_queue.len() < crate::discovery::instances::MAX_PENDING {
                        self.joint_reseed_queue.push(image);
                    }
                } else {
                    let key = self.instance_state.records[&id].key.clone();
                    self.maybe_queue_take_reseed(&key, key.image, take_failed, false);
                }
            }
            if !was_joint && matches!(&outcome, FailureBatchProgress::NegativeDelivered(_)) {
                // A negative-only history still publishes the canonical
                // model's completed loss, once per actual delivery.
                self.key_projection = Some(model.project());
            }
        }
        outcome
    }

    /// Deliver one H8 seal failure (guarded H9 path): loss disposal
    /// or proof-only fallback through the shared reducer, then the
    /// H8 projection is retained for capture. Same holds as seals.
    #[cfg(test)]
    pub(crate) fn deliver_joint_algorithm_failure_for_test(
        &mut self,
        id: RegistryInstanceId,
        failure: &crate::semantics_objects::journal::SealFailure,
        finalizer: &mut impl crate::semantics_objects::journal::H3EvidenceSource,
        model: &crate::semantics_objects::ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> crate::semantics_key_use::FailureApplyOutcome {
        use crate::semantics_key_use::FailureApplyOutcome;
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return FailureApplyOutcome::Ignored;
        };
        if !record.feed.accepts_failure(failure) {
            return FailureApplyOutcome::Ignored;
        }
        let was_joint = record.feed.mode() == FeedMode::Joint;
        let Some(reducer) = record.semantics.as_mut() else {
            return FailureApplyOutcome::Ignored;
        };
        let mut outer = NoSink;
        let (outcome, refused) = record.feed.apply_algorithm_failure_for_test(
            failure,
            finalizer,
            model,
            ledger,
            reducer,
            &mut self.joint_keyuse,
            id,
            &mut outer,
            Some(&mut self.assoc_fallback),
        );
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        self.after_joint_delivery(id, was_joint, model);
        // Test-only mirror of the production reseed queue: a fenced
        // void ending this feed queues one reseed birth for its
        // image, and an unfenced take-failure ending queues one
        // bounded take reseed.
        if was_joint
            && matches!(
                outcome,
                crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
                    | crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
            )
        {
            if failure.fence.is_some() {
                let image = self.instance_state.records[&id].key.image;
                if self.joint_reseed_queue.len() < crate::discovery::instances::MAX_PENDING {
                    self.joint_reseed_queue.push(image);
                }
            } else {
                let key = self.instance_state.records[&id].key.clone();
                self.maybe_queue_take_reseed(&key, key.image, failure.take_failed, false);
            }
        }
        outcome
    }

    /// Post-delivery bookkeeping: decrement the current Joint count
    /// for feeds leaving that mode, and retain delivered Joint evidence
    /// as the H8 projection for capture.
    #[cfg_attr(not(test), allow(dead_code))]
    fn after_joint_delivery(
        &mut self,
        id: RegistryInstanceId,
        was_joint: bool,
        model: &crate::semantics_objects::ObjectSemantics,
    ) {
        let now_joint = self
            .instance_state
            .semantics
            .get(&id)
            .expect("delivered record retained")
            .feed
            .mode()
            == FeedMode::Joint;
        if was_joint && !now_joint {
            self.joint_feeds = self.joint_feeds.saturating_sub(1);
        }
        if was_joint {
            self.key_projection = Some(model.project());
        }
    }

    /// Capture the guarded H9 section: commit from retained Joint
    /// evidence, or unavailable exactly as before without it. Without a
    /// linked journal the reason is `journal_unavailable` (OD33/R-50);
    /// `bootstrap_unavailable` keeps its 0.6.0 meaning (linked, no
    /// birth yet). Status stays unavailable either way.
    pub(crate) fn joint_observations(
        &self,
        revision: u64,
    ) -> crate::key_operation_projection::ObjectObservations {
        let linked = self.journal_linked();
        let stagings: Vec<&JointStaging> = self
            .instance_state
            .semantics
            .values()
            .map(|record| &record.feed)
            .collect();
        // Calls refused before application for an unproven or
        // unbound caller never reach a feed: count them as not
        // attributed, beside the rows of every proven caller.
        let refused = self
            .instance_state
            .instance_calls_refused
            .values()
            .fold(0u64, |total, count| total.saturating_add(*count))
            .saturating_add(self.instance_state.folded_instance_calls_refused)
            .saturating_add(self.foreign_unrouted_calls);
        let Some(projection) = self.key_projection.as_ref() else {
            let mut observations = crate::key_operation_projection::ObjectObservations::unavailable(
                revision,
                if linked {
                    "bootstrap_unavailable"
                } else {
                    "journal_unavailable"
                },
            );
            // Linked, but no feed ever reached Joint (no birth
            // landed): the key calls the feeds and the refusal path
            // did see still count under their named reasons, and
            // the section is partial, never a silent unavailable
            // (observer-first Chromium on fedora).
            if linked {
                for row in crate::key_operation_projection::producer::unattributed(&stagings) {
                    observations.add_unattributed(row.reason, row.count);
                }
                for (reason, count) in self.instance_state.folded_joint.rows() {
                    observations.add_unattributed(reason, count);
                }
                observations.add_unattributed("foreign_or_unproven_caller", refused);
                if !observations.unattributed.is_empty() {
                    // Same reason precedence as the producer: a
                    // counted loss or fallback names itself.
                    observations.status = crate::key_operation_projection::ObsStatus::Partial;
                    // Semantic loss before any delivery disposes staged
                    // history while the feed stays Joint: the disposed
                    // count since the last clean resume is itself the
                    // loss (same precedence as the producer). Folded
                    // feeds lend their final authority the same way.
                    if stagings.iter().any(|staging| {
                        staging.degraded_loss()
                            || staging.watchdog_tripped()
                            || staging.history_disposed_since_resume() > 0
                    }) || self.instance_state.folded_joint.lost
                    {
                        observations.reason = "authority_lost";
                    } else if stagings.iter().any(|staging| staging.fell_back())
                        || self.instance_state.folded_joint.fallback
                    {
                        observations.reason = "proof_refused_fallback";
                    }
                }
            }
            return observations;
        };
        // The linkage derives from the latched flag, never a
        // literal: one commit entry for both worlds, carrying the
        // folded departed-feed evidence beside the live census.
        let mut observations =
            crate::key_operation_projection::producer::commit_with_journal_linked(
                revision,
                &stagings,
                projection,
                &self.joint_keyuse,
                &self.instance_state.folded_joint,
                linked,
            );
        observations.add_unattributed("foreign_or_unproven_caller", refused);
        observations
    }

    /// Note the no-progress watchdog trip on every retained feed:
    /// staged calls no seal will now settle count once as
    /// `watchdog_no_progress` at publication. Idempotent per feed.
    pub(crate) fn note_joint_watchdog_trip(&mut self) {
        for record in self.instance_state.semantics.values_mut() {
            if record.feed.note_watchdog_trip() {
                self.joint_feeds = self.joint_feeds.saturating_sub(1);
            }
        }
    }

    /// Dispose stranded staged Joint calls on every retained feed
    /// (running-rearm and idle-void recovery only): an applied
    /// abandon — or an idle ingest-break void — strands
    /// staged-but-unreduced calls whose history the void fenced, and
    /// the recovery's fallback verification would trip over them. In
    /// the running-rearm case those calls come from the abandoned
    /// quantum (or earlier calls still awaiting a seal); in the idle
    /// case they are calls still awaiting a seal across a finished
    /// frame, for example calls held behind a still-running
    /// same-process call, and are dropped here before the next
    /// collect. Joint feeds dispose through the
    /// counted preservation helper (their observed completions stand
    /// as unknown-key rows beside the `record_lost` count, as on the
    /// loss path); any other feed's leftovers dispose as counted
    /// history. Feed modes are untouched.
    /// Note one feed's staging for the current quantum (watchdog
    /// touched set): called exactly when a head lands on the feed, so
    /// the set names precisely the feeds holding this quantum's
    /// staged history. Fallback replays and direct reductions stage
    /// nothing and touch nothing.
    fn note_quantum_touch(&mut self, id: RegistryInstanceId) {
        self.quantum_touched_feeds.insert(id);
    }

    /// Take and clear the per-quantum touched set (running re-arm
    /// only): the abandoned quantum's staged feeds, which the scoped
    /// recovery disposes and records as the stuck session.
    pub(crate) fn take_quantum_touched_feeds(&mut self) -> BTreeSet<RegistryInstanceId> {
        std::mem::take(&mut self.quantum_touched_feeds)
    }

    /// Clear the per-quantum touched set at publish-complete: a
    /// published quantum is sealed history, never abandoned, so its
    /// feeds leave the stuck-session candidate set. Publishing a
    /// clean pass also ticks the reseed health gate up toward its
    /// window (saturating: healthy stays healthy).
    pub(crate) fn reset_quantum_touched_feeds(&mut self) {
        self.quantum_touched_feeds.clear();
        self.passes_since_session_abandon = self
            .passes_since_session_abandon
            .saturating_add(1)
            .min(crate::semantics_key_use::RESEED_HEALTH_CLEAN_PASSES);
    }

    /// Discard the touched feeds' stranded staged calls as watchdog
    /// stuck-session loss (scoped running-rearm recovery only): every
    /// feed that staged this quantum's heads drops its whole queue by
    /// pure disposal (custody released exactly, no reduction, no
    /// preservation, no replay); every other feed is untouched. Each
    /// feed contributes its depth as disposed history. Returns the
    /// stuck feed ids (nonempty at discard, for the scoped void's
    /// domain/image derivation), the discarded staged-call total and
    /// the number of feeds that held any (the named loss the re-arm
    /// gap counts).
    pub(crate) fn discard_quantum_touched_staged(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> (Vec<RegistryInstanceId>, u64, u64) {
        let touched: Vec<RegistryInstanceId> =
            self.take_quantum_touched_feeds().into_iter().collect();
        self.discard_stuck_feeds(ledger, &touched)
    }

    /// Discard exactly the proven-stuck feeds' stranded staged calls
    /// as watchdog stuck-session loss (scoped running-rearm recovery
    /// with frame provenance only): each named feed drops its whole
    /// queue by pure disposal (custody released exactly, no
    /// reduction, no preservation, no replay). Touched-but-healthy
    /// feeds keep their queues (fresh and carried) for retry; the
    /// per-quantum touched set still clears, so carried heads resume
    /// untracked like any held history. Each discarded feed
    /// contributes its depth as disposed history. Returns the stuck
    /// feed ids (nonempty at discard, for the scoped void's
    /// domain/image derivation), the discarded staged-call total and
    /// the number of feeds that held any (the named loss the re-arm
    /// gap counts).
    pub(crate) fn discard_proven_stuck_staged(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        stuck_ids: &[RegistryInstanceId],
    ) -> (Vec<RegistryInstanceId>, u64, u64) {
        let _ = self.take_quantum_touched_feeds();
        self.discard_stuck_feeds(ledger, stuck_ids)
    }

    /// Drop whole staged queues for exactly the named feeds by pure
    /// disposal, counting each feed's depth as disposed history.
    /// Feeds with no row or an empty queue contribute nothing. The
    /// discard itself trips the reseed health gate even then: a
    /// running re-arm abandon is stuckness evidence however little
    /// it discards (the live abandon before the lethal reseed
    /// discarded nothing), so reseeds wait out the window.
    fn discard_stuck_feeds(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        ids: &[RegistryInstanceId],
    ) -> (Vec<RegistryInstanceId>, u64, u64) {
        self.passes_since_session_abandon = 0;
        let mut stuck = Vec::new();
        let mut calls = 0u64;
        let mut feeds = 0u64;
        for id in ids {
            let Some(record) = self.instance_state.semantics.get_mut(id) else {
                continue;
            };
            let depth = record.feed.staged_len();
            if depth == 0 {
                continue;
            }
            if record.feed.mode() == FeedMode::Joint {
                let discarded = record.feed.discard_staged_as_stuck_loss(Some(&mut *ledger));
                debug_assert_eq!(discarded, depth);
            } else {
                record.feed.drop_abandoned_staged(ledger);
            }
            debug_assert_eq!(record.feed.staged_len(), 0);
            calls = calls.saturating_add(depth as u64);
            feeds = feeds.saturating_add(1);
            stuck.push(*id);
        }
        (stuck, calls, feeds)
    }

    /// Identity of stuck-session feeds for the scoped void: caller
    /// plus the journal domain-key parts (domain tag, image
    /// cookie/exec, router) as primitives, since the journal builds
    /// its private keys. Feeds whose instance row is gone contribute
    /// nothing (their history went with the row).
    pub(crate) fn stuck_session_identities(
        &self,
        ids: &[RegistryInstanceId],
    ) -> Vec<(u32, u64, (u64, u64), u64)> {
        ids.iter()
            .filter_map(|id| {
                let record = self.instance_state.records.get(id)?;
                let key = &record.key;
                Some((
                    record.caller.0,
                    key.domain.journal_tag(),
                    (key.image.task_cookie, key.image.exec_id),
                    key.router.get(),
                ))
            })
            .collect()
    }

    /// Start the resumable stranded staged disposal: walk retained
    /// feeds live by identity order; the machine drives
    /// `poll_staged_disposal` until it completes before collecting
    /// above the fence. A started disposal keeps its exact per-feed
    /// reduction state until it finishes; feeds added later wait for
    /// the next void. Empty registries hold no disposal. The
    /// association fallback's table prepares here, once, outside any
    /// leaf credit: no credited poll pays table-construction work.
    /// A pool-full prepare fails silently and the disposal's mints
    /// refuse Full without a table (honest refusals, never
    /// misbehavior). Marks the fallback's disposal ownership, so
    /// synchronous charges and releases fail fast in debug while the
    /// budgeted cursors own the table.
    pub(crate) fn start_staged_disposal(&mut self) {
        if self.staged_disposal.is_some() {
            return;
        }
        if self.instance_state.semantics.is_empty() {
            return;
        }
        let _ = self.assoc_fallback.prepare_capacity();
        self.staged_disposal = Some(StagedDisposalCursor {
            done_upto: None,
            current: None,
        });
        self.assoc_fallback.set_staged_disposal_in_flight(true);
    }

    /// Whether a stranded staged disposal still owns work: while set,
    /// no instance fold may run (its synchronous fallback mutations
    /// would break the disposal's budgeted cursors, and its record
    /// removal would drop the cursor's preserved reducer). The fold
    /// defers with a counted gap and retries after the disposal.
    pub(crate) fn staged_disposal_pending(&self) -> bool {
        self.staged_disposal.is_some()
    }

    /// Test-only pose of a pending staged disposal: one Joint
    /// instance with two staged heads over `ledger`, disposal
    /// started. The exit-hold twins pose through the coordinator
    /// wrapper, which passes the joint ledger the hold's drain
    /// polls with. Returns the posed instance for fold assertions.
    #[cfg(test)]
    pub(crate) fn pose_joint_staged_disposal_for_test(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> RegistryInstanceId {
        let domain = NativeDomainId::try_mint().expect("fresh domain");
        let caller = CallerId(7);
        let module_key = ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 2,
            ino: 3,
            sha256: None,
        };
        let _module = self.scripted_module_edge(module_key.clone(), caller);
        let key = InstanceKey::scripted(
            domain,
            ImageIdentity {
                task_cookie: 100,
                exec_id: 1,
            },
            InstanceId::from_raw(0),
            module_key,
        );
        self.note_instance(AdmittedInstance::scripted(key, caller));
        self.publish();
        let id = self
            .instances()
            .next()
            .expect("the posed registration retains its instance")
            .id;
        let record = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained semantics");
        record.feed = JointStaging::select_joint_for_test();
        for position in 1..=2u64 {
            let session = 6000 + position;
            let facts = SemanticCall {
                function: "C_SignInit".into(),
                session,
                mechanism: 0x000d,
                capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                    | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                ts_ns: 100 * position,
                ..SemanticCall::default()
            };
            let origin = EffectOrigin {
                function: "C_SignInit".into(),
                session,
                ts_ns: 100 * position,
            };
            record
                .feed
                .stage(facts, origin, position, ledger)
                .expect("the posed heads stage");
        }
        self.start_staged_disposal();
        assert!(
            self.staged_disposal_pending(),
            "the pose leaves a disposal pending"
        );
        id
    }

    /// Test-only read of the disposal feed-visit counter.
    #[cfg(test)]
    pub(crate) fn test_disposal_reads_for_test(&self) -> usize {
        self.test_disposal_reads.get()
    }

    /// Test-only reset of the disposal feed-visit counter.
    #[cfg(test)]
    pub(crate) fn reset_test_disposal_reads_for_test(&self) {
        self.test_disposal_reads.set(0);
    }

    /// Drive stranded staged disposal through the shared pre-debit
    /// gate (one leaf per feed visit, staged head, chain read,
    /// machine pop + terminal, payload drop, or open unbind).
    /// Returns whether disposal completed and the units spent (never
    /// above `budget`). Completion clears the cursor; without a
    /// started disposal it completes at once with no work.
    pub(crate) fn poll_staged_disposal(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        budget: usize,
    ) -> (bool, usize) {
        use crate::semantics_objects::journal::LeafBudget;
        if budget == 0 {
            if self.staged_disposal.is_none() {
                return (true, 0);
            }
            return (false, 0);
        }
        let Some(mut cursor) = self.staged_disposal.take() else {
            return (true, 0);
        };
        let mut gate = LeafBudget::new(budget);
        loop {
            if gate.remaining() == 0 {
                self.staged_disposal = Some(cursor);
                let spent = gate.spent();
                debug_assert!(spent <= budget);
                return (false, spent);
            }
            if let Some((id, current)) = cursor.current.as_mut() {
                let id = *id;
                if !gate.try_charge() {
                    self.staged_disposal = Some(cursor);
                    let spent = gate.spent();
                    debug_assert!(spent <= budget);
                    return (false, spent);
                }
                #[cfg(test)]
                self.test_disposal_reads
                    .set(self.test_disposal_reads.get() + 1);
                let Some(record) = self.instance_state.semantics.get_mut(&id) else {
                    // The instance under disposal was removed (folded)
                    // while its cursor — with its preserved reducer of
                    // already-disposed completions — was in flight. Those
                    // unknown-key rows vanish with the cursor; count the
                    // loss as a named gap, never silently. Unreachable
                    // while folds defer (see `take_instance_for_fold`),
                    // kept as defense-in-depth for future removal paths.
                    self.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: STAGED_DISPOSAL_INSTANCE_LOST_SUBJECT.into(),
                        reason: STAGED_DISPOSAL_INSTANCE_LOST_REASON.into(),
                        budget: None,
                        units: None,
                    });
                    cursor.current = None;
                    cursor.done_upto = Some(id);
                    continue;
                };
                let is_joint = record.feed.mode() == FeedMode::Joint;
                let feed = &mut record.feed;
                let feed_done = if is_joint {
                    current.poll(
                        feed,
                        ledger,
                        Some(&mut self.assoc_fallback),
                        &mut self.joint_keyuse,
                        &mut gate,
                    )
                } else {
                    // Pure feeds keep no preservation reducers; the
                    // fallback stays untouched and the shared key-use
                    // reducer sees no preserved summaries. Pass the live
                    // key-use handle through (unused on this path) to
                    // keep one poll shape.
                    current.poll(feed, ledger, None, &mut self.joint_keyuse, &mut gate)
                };
                if !feed_done {
                    self.staged_disposal = Some(cursor);
                    let spent = gate.spent();
                    debug_assert!(spent <= budget);
                    return (false, spent);
                }
                cursor.current = None;
                cursor.done_upto = Some(id);
                continue;
            }
            if !gate.try_charge() {
                self.staged_disposal = Some(cursor);
                let spent = gate.spent();
                debug_assert!(spent <= budget);
                return (false, spent);
            }
            #[cfg(test)]
            self.test_disposal_reads
                .set(self.test_disposal_reads.get() + 1);
            // The ordered selection and the record borrow are one
            // visit: the mutable range yields the next record's
            // staged length and mode directly under the granted unit
            // (length and mode are field reads on the held record,
            // not further keyed lookups), so no second lookup runs
            // uncharged.
            let next = {
                use std::ops::Bound::{Excluded, Unbounded};
                let map = &mut self.instance_state.semantics;
                match cursor.done_upto {
                    None => map
                        .iter_mut()
                        .next()
                        .map(|(id, record)| (*id, record.feed.staged_len(), record.feed.mode())),
                    Some(done) => map
                        .range_mut((Excluded(done), Unbounded))
                        .next()
                        .map(|(id, record)| (*id, record.feed.staged_len(), record.feed.mode())),
                }
            };
            let Some((next_id, staged_len, mode)) = next else {
                self.assoc_fallback.set_staged_disposal_in_flight(false);
                let spent = gate.spent();
                debug_assert!(spent <= budget);
                return (true, spent);
            };
            if staged_len == 0 {
                cursor.done_upto = Some(next_id);
                continue;
            }
            let is_joint = mode == FeedMode::Joint;
            cursor.current = Some((
                next_id,
                crate::semantics_key_use::FeedDisposalCursor::new(next_id, is_joint),
            ));
            continue;
        }
    }

    /// Abandon a pending stranded staged disposal for exit: the exit
    /// hold's bounded drain could not finish it. The undisposed
    /// calls' completions are lost with a counted named gap, never
    /// silently; the table ownership clears so terminal commits and
    /// folds proceed. A quiet no-op without a disposal.
    pub(crate) fn abandon_staged_disposal(&mut self) {
        if self.staged_disposal.take().is_none() {
            return;
        }
        self.assoc_fallback.set_staged_disposal_in_flight(false);
        self.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: STAGED_DISPOSAL_ABANDONED_SUBJECT.into(),
            reason: STAGED_DISPOSAL_ABANDONED_REASON.into(),
            budget: None,
            units: None,
        });
    }
    pub(crate) fn observe_instance_semantic(&mut self, input: AdmittedInstanceCall) {
        self.staged.push(Mutation::ObserveInstanceSemantic(input));
    }
    pub(crate) fn note_instance_semantic_loss(&mut self, input: InstanceSemanticLoss) {
        self.staged.push(Mutation::InstanceSemanticLoss(input));
    }
    pub(crate) fn retire_instance(&mut self, input: InstanceRetirement) {
        self.staged.push(Mutation::RetireInstance(input));
    }

    /// Take one instance row plus its semantic row for the departed
    /// fold, settlement already applied. A still-live row is torn
    /// down through [`Self::invalidate_instance`] first (its load
    /// lifetime ended with its caller, so its reason reads
    /// `task_retired`); an already-retired row passes through
    /// untouched. The materialized-occupancy count and the
    /// per-caller refused-call count move with the row: the latter
    /// joins the folded counter the key projection sums, so the
    /// projection stays exact without one entry per folded caller.
    /// One taken instance's fold marks — its module, whether it joined
    /// (any API returns), and whether it carried claims.
    pub(crate) fn taken_instance_marks(
        module: ModuleId,
        semantic: Option<&InstanceSemanticRecord>,
    ) -> (ModuleId, bool, bool) {
        let joined = semantic.is_some_and(|row| row.api_returns.unwrap_or(0) > 0);
        let claims = semantic
            .and_then(|row| row.semantics.as_ref())
            .is_some_and(crate::semantics_edge::EdgeSemantics::has_claims);
        (module, joined, claims)
    }

    pub(crate) fn take_instance_for_fold(
        &mut self,
        id: RegistryInstanceId,
    ) -> Option<TakenInstance> {
        // While a staged disposal drains, no fold may run: the
        // retirement-time synchronous disposal would mutate the
        // association fallback under the disposal's budgeted cursors
        // (stale-prev splices corrupt chains), and removing the record
        // would drop the in-flight cursor's preserved reducer (silent
        // row loss). Defer every instance — staged, S1-only or empty —
        // with a counted gap; the fold retries after the disposal.
        // The coordinator's per-caller veto (see `retire_inner`) keeps
        // callers whole; this backstop covers direct takes.
        if self.staged_disposal.is_some() {
            let (caller, module) = self
                .instance_state
                .records
                .get(&id)
                .map(|record| (Some(record.caller), Some(record.module)))
                .unwrap_or((None, None));
            self.record_gap(RegistryGap {
                caller,
                module,
                pid: None,
                subject: FOLD_DEFERRED_DISPOSAL_SUBJECT.into(),
                reason: FOLD_DEFERRED_DISPOSAL_REASON.into(),
                budget: None,
                units: None,
            });
            return None;
        }
        let live = self
            .instance_state
            .records
            .get(&id)
            .is_some_and(|record| record.state != InstanceLifecycle::Retired);
        if live {
            self.invalidate_instance(id, None, InstanceReason::TaskRetired, true, None);
        }
        let record = self.instance_state.records.remove(&id)?;
        self.instance_state.by_key.remove(&record.key);
        if let Some(members) = self
            .instance_state
            .pairs
            .get_mut(&(record.caller, record.module))
        {
            members.remove(&id);
            if members.is_empty() {
                self.instance_state
                    .pairs
                    .remove(&(record.caller, record.module));
            }
        }
        let semantic = self.instance_state.semantics.remove(&id);
        if semantic.as_ref().is_some_and(|row| row.semantics.is_some()) {
            debug_assert!(self.instance_state.occupied > 0);
            self.instance_state.occupied = self.instance_state.occupied.saturating_sub(1);
        }
        // The departing feed's finite counters and final authority
        // fold into the bounded capture-owned evidence (read after
        // the retirement-time disposal above, so disposed counts are
        // carried too), and a Joint feed leaving the census
        // decrements the live-feed count like every other Joint exit.
        if let Some(taken) = semantic.as_ref() {
            let was_joint = taken.feed.mode() == FeedMode::Joint;
            self.instance_state.folded_joint.fold_feed(&taken.feed);
            if was_joint {
                self.joint_feeds = self.joint_feeds.saturating_sub(1);
            }
        }
        if let Some(refused) = self
            .instance_state
            .instance_calls_refused
            .remove(&record.caller)
        {
            self.instance_state.folded_instance_calls_refused = self
                .instance_state
                .folded_instance_calls_refused
                .saturating_add(refused);
        }
        Some(TakenInstance {
            record,
            semantic,
            settled_live: live,
        })
    }

    /// Count one call refused before application for an unproven or
    /// unbound instance (R-59). Registration refusals never count:
    /// only the pre-`api_returns` returns of `apply_instance_call`
    /// call this.
    fn count_refused_instance_call(&mut self, caller: CallerId) {
        let entry = self
            .instance_state
            .instance_calls_refused
            .entry(caller)
            .or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn instance_gap(
        &mut self,
        caller: Option<CallerId>,
        module: Option<ModuleId>,
        reason: InstanceReason,
        budget: Option<BudgetRefusal>,
    ) {
        self.push_gap(RegistryGap {
            caller,
            module,
            pid: None,
            subject: "instance semantics refused".into(),
            reason: reason.label().into(),
            budget,
            units: None,
        });
    }

    /// The registration refusal lattice in drain order, shared by
    /// [`Self::apply_instance`] and the re-offer eviction
    /// predicate: the FIRST refusal for this candidate, or
    /// acceptance/update with the accumulated boundary and
    /// reasons. Pure: no gaps, counts or invalidation — the drain
    /// applies those from the outcome. The predicate simulates a
    /// fresh key (same caller, same provider module, same
    /// domain/image scope, globally-fresh router, no boundary —
    /// production mints carry none-or-same-domain boundaries and
    /// fresh router ids) with no held row, and evicts only on
    /// [`RegistrationOutcome::Accept`].
    fn registration_decision(
        &self,
        key: RegistrationKey<'_>,
        module_key: &ModuleKey,
        caller: CallerId,
        boundary: Option<SemanticPosition>,
        held: Option<HeldRegistration>,
    ) -> RegistrationOutcome {
        use RegistrationOutcome::{Accept, Refuse, Update};
        use RegistrationRefusal as Refusal;
        let (domain, image, router) = match key {
            RegistrationKey::Held(key) => (key.domain, key.image, Some(key.router)),
            RegistrationKey::Fresh { domain, image } => (domain, image, None),
        };
        let module = self.modules_by_key.get(module_key).copied();
        if matches!(module_key, ModuleKey::Unidentified { .. }) || image.task_cookie == 0 {
            return Refuse(Refusal::ProviderInstanceUnproven { module });
        }
        if self.retired.contains(caller)
            || module.is_none_or(|m| !self.edges.contains_key(&(caller, m)))
        {
            return Refuse(Refusal::CallerUnbound { module });
        }
        if boundary.is_some_and(|p| p.domain != domain) {
            return Refuse(Refusal::InstanceUnproven { module });
        }
        let module = module.expect("a bound registration resolved its module");
        if self.instance_state.negative_exhausted {
            return Refuse(Refusal::NegativeStateCapacity { module });
        }
        if self.instance_state.identity_exhausted {
            return Refuse(Refusal::IdentityExhausted { module });
        }
        let mut boundary = boundary.map(|p| p.ordinal);
        let mut reasons = 0u32;
        let mut permanent = None;
        for negative in &self.instance_state.negatives {
            if negative.matches_router_opt(domain, image, router, module) {
                if negative.barrier != 0 {
                    boundary =
                        Some(boundary.map_or(negative.barrier, |old| old.max(negative.barrier)));
                }
                reasons |= negative.reasons;
                if negative.authority_exhausted {
                    permanent = Some(InstanceReason::AuthorityExhausted);
                } else if let Some(reason) = negative.retirement {
                    permanent = Some(reason);
                }
            }
        }
        if let Some(reason) = permanent {
            return Refuse(Refusal::PermanentNegative { module, reason });
        }
        if let Some(held) = held {
            if held.caller != caller {
                return Refuse(Refusal::HeldCallerMismatch { module });
            }
            if held.lifecycle == InstanceLifecycle::Retired {
                return Refuse(Refusal::HeldRetired {
                    module,
                    reason: held.reason.unwrap_or(InstanceReason::InstanceRetired),
                });
            }
            return Update {
                id: held.id,
                module,
                boundary,
                reasons,
            };
        }
        if self.instance_state.records.len() >= self.instance_state.limit {
            return Refuse(Refusal::InstanceCapacity {
                module,
                limit: self.instance_state.limit,
                requested: self.instance_state.records.len() + 1,
            });
        }
        match self.instance_state.next_id.checked_add(1) {
            Some(next) => Accept {
                module,
                boundary,
                reasons,
                next,
            },
            None => Refuse(Refusal::NextIdOverflow { module }),
        }
    }

    pub(super) fn apply_instance(
        &mut self,
        input: AdmittedInstance,
        staged_position: Option<usize>,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let removed = self.joint_grants.remove(&input.key);
        let had_grant = removed.is_some();
        let installed = removed.filter(|grant| match grant.origin {
            Some(origin) => grant.application.as_ref().is_some_and(|application| {
                Some(application.registration) == staged_position
                    && grant.registration == staged_position
                    && application.original == Some(origin)
            }),
            None => cfg!(test),
        });
        // A filtered grant for an already-registered key drops its
        // exempted original silently. Name it at the drain below.
        let filtered_registered =
            had_grant && installed.is_none() && self.instance_state.by_key.contains_key(&input.key);
        let held = self
            .instance_state
            .by_key
            .get(&input.key)
            .copied()
            .map(|id| {
                let record = &self.instance_state.records[&id];
                HeldRegistration {
                    id,
                    caller: record.caller,
                    lifecycle: record.state,
                    reason: record.reason,
                }
            });
        let decision = self.registration_decision(
            RegistrationKey::Held(&input.key),
            &input.key.module,
            input.caller,
            input.boundary,
            held,
        );
        let caller = input.caller;
        match decision {
            RegistrationOutcome::Refuse(refusal) => {
                match refusal {
                    RegistrationRefusal::ProviderInstanceUnproven { module } => {
                        self.instance_gap(
                            Some(caller),
                            module,
                            InstanceReason::ProviderInstanceUnproven,
                            None,
                        );
                    }
                    RegistrationRefusal::CallerUnbound { module } => {
                        self.instance_gap(
                            Some(caller),
                            module,
                            InstanceReason::CallerUnbound,
                            None,
                        );
                    }
                    RegistrationRefusal::InstanceUnproven { module } => {
                        self.instance_gap(
                            Some(caller),
                            module,
                            InstanceReason::InstanceUnproven,
                            None,
                        );
                    }
                    RegistrationRefusal::NegativeStateCapacity { module } => {
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::NegativeStateCapacity,
                            None,
                        );
                    }
                    RegistrationRefusal::IdentityExhausted { module } => {
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::AuthorityExhausted,
                            None,
                        );
                    }
                    RegistrationRefusal::HeldCallerMismatch { module } => {
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::CallerUnbound,
                            None,
                        );
                    }
                    RegistrationRefusal::PermanentNegative { module, reason } => {
                        self.instance_gap(Some(caller), Some(module), reason, None);
                    }
                    RegistrationRefusal::HeldRetired { module, reason } => {
                        self.instance_gap(Some(caller), Some(module), reason, None);
                    }
                    RegistrationRefusal::InstanceCapacity {
                        module,
                        limit,
                        requested,
                    } => {
                        self.instance_state.refused = self.instance_state.refused.saturating_add(1);
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::InstanceCapacity,
                            Some(BudgetRefusal {
                                resource: "instances",
                                limit,
                                requested,
                            }),
                        );
                    }
                    RegistrationRefusal::NextIdOverflow { module } => {
                        self.instance_state.identity_exhausted = true;
                        let ids: Vec<_> = self.instance_state.records.keys().copied().collect();
                        for id in ids {
                            self.invalidate_instance(
                                id,
                                None,
                                InstanceReason::AuthorityExhausted,
                                false,
                                shared.as_deref_mut(),
                            );
                            self.instance_state
                                .semantics
                                .get_mut(&id)
                                .expect("retained edge")
                                .authority_exhausted = true;
                        }
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::AuthorityExhausted,
                            None,
                        );
                    }
                }
                self.note_registration_refused(caller);
            }
            RegistrationOutcome::Update {
                id,
                module,
                boundary,
                reasons,
            } => {
                let record = &self.instance_state.records[&id];
                let last_seen_ns = record.last_seen_ns.max(input.observed_ns);
                if let Some(grant) = installed.as_ref() {
                    // A later birth's validated grant selects Joint for an
                    // untouched S1Only feed. Unlinked attachments route
                    // through the backstop exactly as at first
                    // registration; a touched S1Only feed keeps its mode
                    // and names the refused birth; a Joint feed ignores it.
                    if !self.journal_linked() {
                        self.instance_state.joint_backstop_routed =
                            self.instance_state.joint_backstop_routed.saturating_add(1);
                        self.disclose_joint_journal_unavailable_once();
                    } else {
                        let block = self.joint_upgrade_block(&input.key);
                        if block.is_none()
                            && self
                                .instance_state
                                .semantics
                                .get_mut(&id)
                                .expect("retained edge")
                                .feed
                                .upgrade_to_joint(&grant.receipt)
                        {
                            self.joint_feeds = self.joint_feeds.saturating_add(1);
                            self.joint_accounting = true;
                        } else if self.joint_reseed_eligible(&input.key) {
                            // Health gate: a reseed that would arm into a
                            // stuck/unauditable session stays S1Only with
                            // its wait named; the next fresh proof retries
                            // once the session proves healthy again.
                            if !self.reseed_session_healthy() {
                                self.record_gap(crate::discovery::caller_registry::RegistryGap {
                                    caller: Some(input.caller),
                                    module: Some(module),
                                    pid: None,
                                    subject:
                                        crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                                            .into(),
                                    reason: "joint_birth_reseed_session_unhealthy".into(),
                                    budget: None,
                                    units: None,
                                });
                            } else {
                                // A voided feed reseeds onto the fresh receipt.
                                let reseed = self
                                    .instance_state
                                    .semantics
                                    .get_mut(&id)
                                    .expect("retained edge")
                                    .feed
                                    .try_reselect_joint(&grant.receipt);
                                match reseed {
                                    Ok(()) => {
                                        self.joint_feeds = self.joint_feeds.saturating_add(1);
                                        self.joint_accounting = true;
                                        // The voided window stays counted beside
                                        // this recovery: one row per reseed.
                                        self
                                            .record_gap(crate::discovery::caller_registry::RegistryGap {
                                            caller: Some(input.caller),
                                            module: Some(module),
                                            pid: None,
                                            subject: crate::inventory_present::JOINT_REENTRY_SUBJECT
                                                .into(),
                                            reason:
                                                crate::inventory_present::JOINT_REENTRY_COMPLETED_REASON
                                                    .into(),
                                            budget: None,
                                            units: None,
                                        });
                                    }
                                    Err(refusal)
                                        if self.instance_state.semantics[&id].feed.mode()
                                            == FeedMode::S1Only =>
                                    {
                                        // The fresh receipt names another
                                        // incarnation, a below-fence cut, or no
                                        // progress — or the ended segment's proof
                                        // is destroyed (a tainted fallback the base
                                        // marks non-resumable): it cannot reseed
                                        // this feed, so name the actual blocker.
                                        let reason = match refusal {
                                        crate::semantics_key_use::ReselectRefusal::SegmentUnresumable => {
                                            "joint_birth_segment_unresumable"
                                        }
                                        crate::semantics_key_use::ReselectRefusal::StuckBarred => {
                                            "joint_birth_reseed_stuck_barred"
                                        }
                                        _ => "joint_birth_original_mismatch",
                                    };
                                        self.record_gap(crate::discovery::caller_registry::RegistryGap {
                                        caller: Some(input.caller),
                                        module: Some(module),
                                        pid: None,
                                        subject:
                                            crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                                                .into(),
                                        reason: reason.into(),
                                        budget: None,
                                        units: None,
                                    });
                                    }
                                    Err(_) => {}
                                }
                            }
                        } else if self.instance_state.semantics[&id].feed.mode() == FeedMode::S1Only
                        {
                            // The validated birth cannot select Joint: the
                            // feed keeps S1Only, and the refused birth is
                            // named by its actual blocker (calls before the
                            // birth, lifecycle, exhaustion or feed history)
                            // instead of dropped silently.
                            self.record_gap(crate::discovery::caller_registry::RegistryGap {
                                caller: Some(input.caller),
                                module: Some(module),
                                pid: None,
                                subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                                    .into(),
                                reason: block.unwrap_or_else(|| "joint_birth_feed_selected".into()),
                                budget: None,
                                units: None,
                            });
                        }
                    }
                } else if filtered_registered
                    && self.instance_state.semantics[&id].feed.mode() == FeedMode::S1Only
                {
                    // The grant never reached the upgrade: its staged
                    // original did not match. The exempted original was
                    // neither disposed nor consumed, so name the drop.
                    self.record_gap(crate::discovery::caller_registry::RegistryGap {
                        caller: Some(input.caller),
                        module: Some(module),
                        pid: None,
                        subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                        reason: "joint_birth_original_mismatch".into(),
                        budget: None,
                        units: None,
                    });
                }
                self.instance_state
                    .records
                    .get_mut(&id)
                    .expect("retained instance")
                    .last_seen_ns = last_seen_ns;
                if boundary.is_some_and(|b| {
                    self.instance_state.semantics[&id]
                        .boundary
                        .is_none_or(|old| b > old)
                }) {
                    self.invalidate_instance(
                        id,
                        boundary,
                        InstanceReason::SemanticLoss,
                        false,
                        shared.as_deref_mut(),
                    );
                }
                self.inherit_instance_reasons(id, reasons);
            }
            RegistrationOutcome::Accept {
                module,
                boundary,
                reasons,
                next,
            } => {
                let id = RegistryInstanceId(self.instance_state.next_id);
                self.instance_state.next_id = next;
                self.instance_state.by_key.insert(input.key.clone(), id);
                // Feed selection, once at registration: an installed Joint
                // receipt selects Joint (consumed — one receipt, one feed);
                // without one the feed stays S1Only, exactly as before.
                // OD33/R-50 backstop: a receipt on an unlinked attachment is
                // stray (the Births guard installs none), so it routes to
                // S1Only, counts, and discloses — S1 calls still reduce
                // through the normal S1Only path, never dropped.
                let stray = installed.is_some() && !self.journal_linked();
                let feed = if stray {
                    self.instance_state.joint_backstop_routed =
                        self.instance_state.joint_backstop_routed.saturating_add(1);
                    self.disclose_joint_journal_unavailable_once();
                    JointStaging::select_s1_only()
                } else {
                    JointStaging::select_joint(installed.as_ref().map(|grant| &grant.receipt))
                };
                if feed.mode() == FeedMode::Joint {
                    self.joint_feeds = self.joint_feeds.saturating_add(1);
                    self.joint_accounting = true;
                }
                self.instance_state.records.insert(
                    id,
                    InstanceRecord {
                        id,
                        key: input.key,
                        caller: input.caller,
                        module,
                        state: InstanceLifecycle::Observed,
                        reason: None,
                        first_seen_ns: input.observed_ns,
                        last_seen_ns: input.observed_ns,
                    },
                );
                self.instance_state
                    .pairs
                    .entry((input.caller, module))
                    .or_default()
                    .insert(id);
                self.instance_state.semantics.insert(
                    id,
                    InstanceSemanticRecord {
                        id,
                        caller: input.caller,
                        module,
                        api_returns: None,
                        saturated: false,
                        historical_only_returns: 0,
                        boundary: None,
                        last_reduced: None,
                        reasons: BTreeSet::from([InstanceReason::NoCalls]),
                        lossy: false,
                        semantics: None,
                        authority_exhausted: false,
                        feed,
                    },
                );
                if boundary.is_some() {
                    self.invalidate_instance(
                        id,
                        boundary,
                        InstanceReason::SemanticLoss,
                        false,
                        shared,
                    );
                }
                self.inherit_instance_reasons(id, reasons);
            }
        }
    }

    fn inherit_instance_reasons(&mut self, id: RegistryInstanceId, reasons: u32) {
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained semantic edge");
        for reason in InstanceReason::ALL {
            if reasons & reason.bit() != 0 {
                state.reasons.insert(*reason);
                state.lossy = true;
            }
        }
    }

    pub(super) fn apply_instance_call(
        &mut self,
        input: AdmittedInstanceCall,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let Some(id) = self.instance_state.by_key.get(&input.key).copied() else {
            self.count_refused_instance_call(input.caller);
            self.instance_gap(
                Some(input.caller),
                self.modules_by_key.get(&input.key.module).copied(),
                InstanceReason::InstanceUnproven,
                None,
            );
            return;
        };
        let record = &self.instance_state.records[&id];
        let module = record.module;
        if record.caller != input.caller || input.position.domain != input.key.domain {
            self.count_refused_instance_call(input.caller);
            self.instance_gap(
                Some(input.caller),
                Some(module),
                InstanceReason::CallerUnbound,
                None,
            );
            return;
        }
        // Diagnostic settlement latency: every call past the
        // pre-application refusals is applied (api_returns counts
        // this same population), so record its ENTRY-to-application
        // delay here. One branch when the diagnostic is off.
        if let Some(hist) = self.settlement_latency.as_mut() {
            hist.record(input.facts.ts_ns, super::now_ns());
        }
        let state = &self.instance_state.semantics[&id];
        let historical = if self.instance_state.negative_exhausted {
            Some(InstanceReason::NegativeStateCapacity)
        } else if state.authority_exhausted || self.instance_state.identity_exhausted {
            Some(InstanceReason::AuthorityExhausted)
        } else if record.state == InstanceLifecycle::Retired {
            Some(record.reason.unwrap_or(InstanceReason::InstanceRetired))
        } else if let ReductionPermission::HistoricalOnly(reason) = input.permission {
            Some(reason)
        } else if state.boundary.is_some_and(|b| input.position.ordinal <= b) {
            Some(InstanceReason::BeforeSemanticBoundary)
        } else if state
            .last_reduced
            .is_some_and(|p| input.position.ordinal <= p)
        {
            Some(InstanceReason::OutOfOrderReturn)
        } else if self.edges[&(record.caller, module)].mapping != MappingState::Mapped {
            Some(InstanceReason::SemanticLoss)
        } else {
            None
        };
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained semantic edge");
        let previous = state.api_returns.unwrap_or(0);
        state.api_returns = Some(previous.saturating_add(1));
        state.saturated |= previous == u64::MAX;
        state.reasons.remove(&InstanceReason::NoCalls);
        if let Some(reason) = historical {
            state.historical_only_returns = state.historical_only_returns.saturating_add(1);
            state.reasons.insert(reason);
            state.lossy = true;
            return;
        }
        let downgrade = if !input.facts.authorized {
            Some(InstanceReason::Unauthorized)
        } else if !input.facts.unambiguous {
            Some(InstanceReason::AmbiguousDescriptor)
        } else if input.facts.count_only {
            Some(InstanceReason::CountOnly)
        } else if !input.facts.attributable {
            Some(InstanceReason::InstanceUnproven)
        } else {
            None
        };
        if let Some(reason) = downgrade {
            self.invalidate_instance(
                id,
                Some(input.position.ordinal),
                reason,
                false,
                ledger.as_deref_mut(),
            );
            return;
        }
        let materialize = state.semantics.is_none();
        if materialize
            && self.semantic_occupied + self.instance_state.occupied
                >= self.limits.max_semantic_states
        {
            self.instance_state.semantic_refused =
                self.instance_state.semantic_refused.saturating_add(1);
            self.invalidate_instance(
                id,
                Some(input.position.ordinal),
                InstanceReason::SemanticStateCapacity,
                false,
                ledger.as_deref_mut(),
            );
            self.instance_gap(
                Some(input.caller),
                Some(module),
                InstanceReason::SemanticStateCapacity,
                Some(BudgetRefusal {
                    resource: "instance_semantic_state",
                    limit: self.limits.max_semantic_states,
                    requested: self.semantic_occupied + self.instance_state.occupied + 1,
                }),
            );
            return;
        }
        if materialize {
            let reducer = match EdgeSemantics::with_resources(&self.semantic_resources) {
                Ok(reducer) => reducer,
                Err(refusal) => {
                    self.refuse_instance_resource(
                        id,
                        &input,
                        module,
                        refusal,
                        ledger.as_deref_mut(),
                    );
                    return;
                }
            };
            self.instance_state
                .semantics
                .get_mut(&id)
                .expect("retained edge")
                .semantics = Some(reducer);
            self.instance_state.occupied += 1;
        }
        // Once a Joint feed activates capture-wide accounting, every
        // S1 reduction keeps teeing its effects, including after an
        // ordered fallback before the first seal/failure delivery.
        // The latch carries no object or publication authority.
        let joint_path = self.joint_accounting;
        let linked = self.journal_linked();
        let refused = if joint_path {
            self.reduce_with_joint_path(id, &input, ledger.as_deref_mut())
        } else {
            let state = self
                .instance_state
                .semantics
                .get_mut(&id)
                .expect("retained edge");
            // A linked Joint lane whose feeds never reached Joint (no
            // birth landed yet) still counts each direct key call
            // once, under the reason that kept it from attribution
            // (`started_before_attach` for a feed without a witnessed
            // birth): without this the whole section read
            // `unavailable` with the observed calls unaccounted.
            if linked {
                state.feed.note_direct_reduction(&input.facts.function);
            }
            state
                .semantics
                .as_mut()
                .expect("materialized above")
                .observe_with_resources(&input.facts)
        };
        let refused = match refused {
            Ok(refused) => refused,
            Err(refusal) => {
                self.refuse_instance_resource(id, &input, module, refusal, ledger);
                return;
            }
        };
        if let Some(cause) = input.plain_s1_cause() {
            // The admission could not be certified as Joint evidence, so
            // it reduced S1-direct on either path (capture-wide Joint
            // accounting may still be inactive before the first Joint
            // feed). Count the one lost per-key detail for its caller
            // under the exact cause. The reduction happens while this
            // publication applies, so publish the gap now (a staged gap
            // would trail its call by one pass). Historical, downgrade,
            // capacity and reducer refusals return before this point and
            // keep their own counted reasons.
            self.push_gap(RegistryGap {
                caller: Some(input.caller),
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.into(),
                reason: cause.reason().into(),
                budget: None,
                units: None,
            });
        }
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained edge");
        state.last_reduced = Some(input.position.ordinal);
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        let record = self
            .instance_state
            .records
            .get_mut(&id)
            .expect("retained instance");
        record.state = InstanceLifecycle::Observed;
        record.reason = None;
        record.last_seen_ns = record.last_seen_ns.max(input.facts.ts_ns);
    }

    /// Reduce one call on the guarded Joint path (N1): Joint feeds
    /// stage against the shared H8 ledger for seal replay; S1Only
    /// siblings (and Joint staging fallbacks) reduce direct, teeing
    /// effects into the shared key-use reducer. When staging cannot
    /// hold the order (Full, missing ledger, unsealable with queued
    /// calls), queued calls fall back in order first (C4) — reducing
    /// a later fact direct would overtake them. Unreached before the
    /// first Joint registration activates capture-wide accounting.
    fn reduce_with_joint_path(
        &mut self,
        id: RegistryInstanceId,
        input: &AdmittedInstanceCall,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> Result<u64, crate::semantics_edge::resources::SemanticResourceRefusal> {
        // An admission whose retained original could not be certified
        // is observed history that cannot name a Joint subject: it
        // reduces as plain S1 (keeping its return) beside the feed's
        // normal calls, never as a Joint stage whose H8 the next
        // delivery would refuse. `apply_instance_call` records its one
        // counted gap once the reduction succeeds, naming this caller
        // and the exact cause.
        let plain_s1 = input.plain_s1_cause();
        let mut joint = plain_s1.is_none()
            && self
                .instance_state
                .semantics
                .get(&id)
                .expect("retained edge")
                .feed
                .mode()
                == FeedMode::Joint;
        if !joint
            && plain_s1.is_none()
            && ledger.is_some()
            && crate::semantics_key_use::is_clean_point(&input.facts.function)
        {
            // Clean point after a closed segment: a feed that fell
            // back or lost authority resumes Joint for the segment
            // this call opens; the closed segment stays counted. A
            // resume refused below the recorded void fence names one
            // counted per-feed reason (I2) instead of refusing
            // silently; the feed takes it once per fence.
            let resumed = self
                .instance_state
                .semantics
                .get_mut(&id)
                .expect("retained edge")
                .feed
                .resume_joint();
            if resumed {
                joint = true;
                self.joint_feeds = self.joint_feeds.saturating_add(1);
            } else {
                let (caller, deferred) = {
                    let state = self
                        .instance_state
                        .semantics
                        .get_mut(&id)
                        .expect("retained edge");
                    (state.caller, state.feed.take_below_fence_deferral())
                };
                if deferred {
                    self.record_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: None,
                        subject: crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.into(),
                        reason: "joint_resume_deferred_below_fence".into(),
                        budget: None,
                        units: None,
                    });
                }
            }
        }
        let mut fallback_refused = 0u64;
        // True when staging already counted this call (the
        // unsealable shape that triggered an ordered fallback
        // counts once as `unmodelled_call_shape` at stage time):
        // the direct reduction below must not count it again.
        let mut direct_counted_in_stage = false;
        if joint {
            if let Some(ledger) = ledger.as_deref_mut() {
                let origin = EffectOrigin::from(&input.facts);
                // The stage attempt borrows the feed; the fallback
                // below reborrows the registry, so decide first.
                enum StageAction {
                    Staged,
                    CarveOut,
                    FallbackUncounted,
                    FallbackCounted,
                    Drop,
                }
                let action = {
                    let state = self
                        .instance_state
                        .semantics
                        .get_mut(&id)
                        .expect("retained edge");
                    match state.feed.stage_collected(
                        input.facts.clone(),
                        origin,
                        input.position.ordinal,
                        input.position.domain,
                        input.joint_resource,
                        &mut *ledger,
                    ) {
                        Ok(()) => StageAction::Staged,
                        // By-design carve-out, but ordered (C4): with
                        // queued calls an affecting completion must not
                        // overtake its original — fall back in order
                        // first, then reduce direct below. A
                        // proved-irrelevant call (the frozen endpoint
                        // table: info and session-state reads) touches
                        // nothing the proof relies on and completes no
                        // operation, so it can neither overtake nor
                        // orphan a queued call: it reduces direct and
                        // the feed stays Joint, queued calls still
                        // waiting for their seals. Anything else
                        // unsealable (negative-only, unlisted, unknown)
                        // stays fail-closed on the ordered fallback.
                        Err(StagingRefusal::Unsealable) => {
                            let irrelevant = crate::kinds::function_id(&input.facts.function)
                                .and_then(crate::semantics_objects::journal::endpoint_class)
                                == Some(
                                    crate::semantics_objects::journal::EndpointClass::ProvedIrrelevant,
                                );
                            if irrelevant || state.feed.staged_len() == 0 {
                                StageAction::CarveOut
                            } else {
                                StageAction::FallbackUncounted
                            }
                        }
                        Err(StagingRefusal::Full) => StageAction::FallbackCounted,
                        // NotJoint contradicts the mode branch;
                        // ReplayRefused contradicts the
                        // OutOfOrderReturn guard above (frontier can
                        // only trail staged ordinals): drop, never
                        // double-reduce — counted, never silent.
                        // (Dropped, not reduced: no overtake.)
                        Err(_) => StageAction::Drop,
                    }
                };
                match action {
                    StageAction::Staged => {
                        self.note_quantum_touch(id);
                        return Ok(0);
                    }
                    StageAction::CarveOut => {}
                    StageAction::FallbackUncounted => {
                        direct_counted_in_stage = true;
                        fallback_refused = self.fallback_joint_for_order(
                            id,
                            input.caller,
                            "unsealable",
                            Some(ledger),
                        );
                    }
                    StageAction::FallbackCounted => {
                        self.joint_direct_fallback = self.joint_direct_fallback.saturating_add(1);
                        fallback_refused = self.fallback_joint_for_order(
                            id,
                            input.caller,
                            "staging_full",
                            Some(ledger),
                        );
                    }
                    StageAction::Drop => {
                        self.joint_direct_fallback = self.joint_direct_fallback.saturating_add(1);
                        return Ok(0);
                    }
                }
            } else {
                // No H8 owner, no staging: S1 preserved direct,
                // Joint evidence absent for this call. With queued
                // calls, fall back in order first (C4, releases
                // pend until the next ledger contact).
                self.joint_direct_fallback = self.joint_direct_fallback.saturating_add(1);
                let queued = self
                    .instance_state
                    .semantics
                    .get(&id)
                    .expect("retained edge")
                    .feed
                    .staged_len()
                    > 0;
                if queued {
                    fallback_refused =
                        self.fallback_joint_for_order(id, input.caller, "no_owner", None);
                }
            }
        }
        if plain_s1.is_some() {
            // Counted once as a call reduced S1-direct without Joint
            // evidence. A later plain-S1 call must not overtake calls
            // still awaiting their seals: fall back in order first
            // (counted and named), then reduce this call direct below.
            self.joint_direct_fallback = self.joint_direct_fallback.saturating_add(1);
            let queued = self
                .instance_state
                .semantics
                .get(&id)
                .expect("retained edge")
                .feed
                .mode()
                == FeedMode::Joint
                && self
                    .instance_state
                    .semantics
                    .get(&id)
                    .expect("retained edge")
                    .feed
                    .staged_len()
                    > 0;
            if queued {
                fallback_refused = self.fallback_joint_for_order(
                    id,
                    input.caller,
                    "stashed_admission",
                    ledger.as_deref_mut(),
                );
            }
        }
        // S1Only-direct reduction with effects into the shared
        // reducer (no outer consumer: the committed projection
        // carries S1 facts downstream).
        let origin = EffectOrigin::from(&input.facts);
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained edge");
        // Count the direct reduction once, under the one reason
        // that kept it from attribution (no witnessed birth, or
        // the ended segment's reason in the degraded window);
        // proved-irrelevant calls never count, and a call staging
        // already counted is never counted twice.
        if !direct_counted_in_stage {
            state.feed.note_direct_reduction(&input.facts.function);
        }
        let reducer = state.semantics.as_mut().expect("materialized above");
        let mut outer = NoSink;
        let mut tee = KeyUseTee::new(
            &mut outer,
            &mut self.joint_keyuse,
            id,
            ledger,
            Some(&mut self.assoc_fallback),
        );
        let refused =
            reducer.observe_with_resources_and_effects(&input.facts, &origin, &mut tee)?;
        // The one counted retained-S1 gap is recorded by the caller
        // (`apply_instance_call`) after this reduction succeeds, on both
        // the Joint-accounting and S1-direct paths.
        Ok(fallback_refused.saturating_add(refused))
    }

    /// Ordered fallback for one Joint feed (C4): replay queued calls
    /// S1-direct in original order, degrade to S1Only, decrement the
    /// Joint count. Capture-wide accounting stays active for terminals.
    /// Fail-visible: the ending is named for `caller` as
    /// `joint_fallback_<cause>` (`unsealable`, `staging_full`,
    /// `no_owner`), so its `proof_refused_fallback` never stands without
    /// a cause. Returns fallback per-edge bound refusals.
    fn fallback_joint_for_order(
        &mut self,
        id: RegistryInstanceId,
        caller: CallerId,
        cause: &'static str,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> u64 {
        let mut outer = NoSink;
        let record = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained edge");
        debug_assert_eq!(record.feed.mode(), FeedMode::Joint);
        let (feed, reducer_slot) = (&mut record.feed, &mut record.semantics);
        let reducer = reducer_slot.as_mut().expect("materialized above");
        let (_, refused) = feed.ordered_fallback(
            reducer,
            &mut self.joint_keyuse,
            id,
            &mut outer,
            ledger,
            Some(&mut self.assoc_fallback),
        );
        debug_assert_eq!(feed.mode(), FeedMode::S1Only);
        self.joint_feeds = self.joint_feeds.saturating_sub(1);
        self.record_gap(joint_ended_gap(caller, format!("joint_fallback_{cause}")));
        refused
    }

    fn refuse_instance_resource(
        &mut self,
        id: RegistryInstanceId,
        input: &AdmittedInstanceCall,
        module: ModuleId,
        refusal: crate::semantics_edge::resources::SemanticResourceRefusal,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(1);
        self.invalidate_instance(
            id,
            Some(input.position.ordinal),
            InstanceReason::SemanticResourceCapacity,
            false,
            shared,
        );
        self.instance_gap(
            Some(input.caller),
            Some(module),
            InstanceReason::SemanticResourceCapacity,
            Some(BudgetRefusal {
                resource: "semantic_resource",
                limit: refusal.limit_bytes,
                requested: refusal.requested_bytes,
            }),
        );
    }

    fn invalidate_instance(
        &mut self,
        id: RegistryInstanceId,
        boundary: Option<u64>,
        reason: InstanceReason,
        retire: bool,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        // Joint accounting is active for this feed's S1 (same latch
        // as the reduce path): its starts teed, so its loss
        // terminals must tee too — else opens stick active (C5).
        let joint_accounting = self.joint_accounting;
        // Read before the record borrow below: while a staged disposal
        // drains, no synchronous fallback mutation may run (its budgeted
        // cursors own the table). Takes defer above; applies never
        // overlap the void phase.
        let disposal_pending = self.staged_disposal.is_some();
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained edge");
        if let Some(boundary) = boundary {
            state.boundary = Some(state.boundary.map_or(boundary, |old| old.max(boundary)));
        }
        state.lossy = true;
        state.reasons.insert(reason);
        // C5: dispose/notify the owned feed in order, before
        // publication, once per payload/terminal. Staged payloads at
        // or below the barrier dispose as history (releases pend: no
        // ledger on this path — the ledger-bearing publish flushes);
        // above-barrier staging stays queued for its seals. Disposal
        // preserves observed S1 completions as unknown-key rows (the
        // proof left with the caller; the S1 stands) beside the
        // counted `record_lost`; live S1 is untouched. Live S1
        // invalidates with terminals teed into shared key-use while
        // Joint accounting is active, else plainly as before.
        // Completed history stands; siblings untouched; repeats
        // no-op (empty staging, no live machines).
        let (feed, reducer_slot) = (&mut state.feed, &mut state.semantics);
        if feed.mode() == FeedMode::Joint {
            debug_assert!(
                !disposal_pending,
                "no sync fallback disposal while a budgeted disposal owns the table"
            );
            feed.preserve_and_dispose_below_barrier(
                boundary,
                None,
                id,
                &mut self.joint_keyuse,
                shared.as_deref_mut(),
                Some(&mut self.assoc_fallback),
            );
        }
        if let Some(reducer) = reducer_slot.as_mut() {
            if joint_accounting {
                debug_assert!(
                    !disposal_pending,
                    "no sync fallback tee while a budgeted disposal owns the table"
                );
                let mut outer = NoSink;
                let mut tee = KeyUseTee::new(
                    &mut outer,
                    &mut self.joint_keyuse,
                    id,
                    shared,
                    Some(&mut self.assoc_fallback),
                );
                reducer.invalidate_with_effects(&mut tee);
            } else {
                reducer.invalidate();
            }
        }
        let record = self
            .instance_state
            .records
            .get_mut(&id)
            .expect("retained instance");
        if record.state != InstanceLifecycle::Retired {
            record.state = if retire {
                InstanceLifecycle::Retired
            } else {
                InstanceLifecycle::Uncertain
            };
            record.reason = Some(reason);
        }
    }

    fn compact_negative(&self, scope: &InstanceScope) -> NegativeRecord {
        let mut record = NegativeRecord::domain(scope.domain());
        let (image, module, router) = match scope {
            InstanceScope::Domain(_) => return record,
            InstanceScope::Image(_, i) => (*i, None, None),
            InstanceScope::Module(_, i, m) => (*i, self.modules_by_key.get(m).copied(), None),
            InstanceScope::Exact(k) => (
                k.image,
                self.modules_by_key.get(&k.module).copied(),
                Some(k.router),
            ),
        };
        if image.task_cookie == 0 {
            return record;
        }
        record.kind = NegativeKind::Image;
        record.cookie = image.task_cookie;
        record.exec = image.exec_id;
        if let Some(module) = module {
            record.module = module;
            record.kind = NegativeKind::Module;
            if let Some(router) = router {
                record.router = router.get();
                record.kind = NegativeKind::Exact;
            }
        }
        record
    }

    fn retain_negative(
        &mut self,
        input: NegativeRecord,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> Option<NegativeRecord> {
        if let Some(old) = self
            .instance_state
            .negatives
            .iter_mut()
            .find(|old| old.same_scope(&input))
        {
            old.barrier = old.barrier.max(input.barrier);
            old.reasons |= input.reasons;
            old.retirement = old.retirement.or(input.retirement);
            old.authority_exhausted |= input.authority_exhausted;
            return Some(*old);
        }
        if self.instance_state.negatives.len() < self.instance_state.negative_limit
            && !self.instance_state.negative_exhausted
        {
            self.instance_state.negatives.push(input);
            return Some(input);
        }
        self.instance_state.negative_refused =
            self.instance_state.negative_refused.saturating_add(1);
        if !self.instance_state.negative_exhausted {
            self.instance_state.negative_exhausted = true;
            let ids: Vec<_> = self.instance_state.records.keys().copied().collect();
            for id in ids {
                self.invalidate_instance(
                    id,
                    None,
                    InstanceReason::NegativeStateCapacity,
                    false,
                    shared.as_deref_mut(),
                );
            }
        }
        self.instance_gap(
            None,
            None,
            InstanceReason::NegativeStateCapacity,
            Some(BudgetRefusal {
                resource: "instance_negative_state",
                limit: self.instance_state.negative_limit,
                requested: self.instance_state.negative_limit + 1,
            }),
        );
        None
    }

    fn apply_negative(
        &mut self,
        negative: NegativeRecord,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let Some(negative) = self.retain_negative(negative, shared.as_deref_mut()) else {
            return;
        };
        let ids: Vec<_> = self
            .instance_state
            .records
            .values()
            .filter(|r| negative.matches(&r.key, r.module))
            .map(|r| r.id)
            .collect();
        for id in ids {
            let reason = if negative.authority_exhausted {
                InstanceReason::AuthorityExhausted
            } else {
                negative.retirement.unwrap_or(InstanceReason::SemanticLoss)
            };
            let state = &self.instance_state.semantics[&id];
            let advanced =
                negative.barrier != 0 && state.boundary.is_none_or(|old| negative.barrier > old);
            let newly_permanent = (negative.authority_exhausted && !state.authority_exhausted)
                || (negative.retirement.is_some()
                    && self.instance_state.records[&id].state != InstanceLifecycle::Retired);
            // Replaying an already applied fence must not end an operation
            // that began after it. Historical loss disclosure remains sticky.
            if advanced || newly_permanent {
                self.invalidate_instance(
                    id,
                    (negative.barrier != 0).then_some(negative.barrier),
                    reason,
                    negative.retirement.is_some(),
                    shared.as_deref_mut(),
                );
            }
            self.inherit_instance_reasons(id, negative.reasons);
            self.instance_state
                .semantics
                .get_mut(&id)
                .expect("retained edge")
                .authority_exhausted |= negative.authority_exhausted;
        }
    }

    pub(super) fn apply_instance_loss(
        &mut self,
        input: InstanceSemanticLoss,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        if input
            .position
            .is_some_and(|p| p.domain != input.scope.domain())
        {
            self.instance_gap(None, None, InstanceReason::InstanceUnproven, None);
            return;
        }
        let mut negative = if input.position.is_none() {
            NegativeRecord::domain(input.scope.domain())
        } else {
            self.compact_negative(&input.scope)
        };
        negative.barrier = input.position.map_or(0, |p| p.ordinal);
        negative.reasons = input.reason.bit();
        negative.authority_exhausted =
            input.reason == InstanceReason::AuthorityExhausted || input.position.is_none();
        self.apply_negative(negative, shared);
    }
    pub(super) fn apply_instance_retirement(
        &mut self,
        input: InstanceRetirement,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        if input.position.domain != input.scope.domain() {
            self.instance_gap(None, None, InstanceReason::InstanceUnproven, None);
            return;
        }
        let mut negative = match &input.scope {
            RetirementScope::Domain(d) => NegativeRecord::domain(*d),
            RetirementScope::Image(d, i) => self.compact_negative(&InstanceScope::Image(*d, *i)),
            RetirementScope::Exact(k) => self.compact_negative(&InstanceScope::Exact(k.clone())),
            RetirementScope::Task(d, c) => {
                let mut r = NegativeRecord::domain(*d);
                r.kind = NegativeKind::Task;
                r.cookie = *c;
                r
            }
        };
        negative.barrier = input.position.ordinal;
        negative.reasons = input.reason.bit();
        negative.retirement = Some(input.reason);
        self.apply_negative(negative, shared);
    }
    pub(super) fn invalidate_physical_instances(
        &mut self,
        caller: CallerId,
        module: Option<ModuleId>,
        retire: bool,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let ids: Vec<_> = self
            .instance_state
            .records
            .values()
            .filter(|r| r.caller == caller && module.is_none_or(|m| r.module == m))
            .map(|r| r.id)
            .collect();
        for id in ids {
            self.invalidate_instance(
                id,
                None,
                if retire {
                    InstanceReason::InstanceRetired
                } else {
                    InstanceReason::SemanticLoss
                },
                retire,
                shared.as_deref_mut(),
            );
        }
    }

    /// Flush eligible payload and association releases at each shared
    /// ledger contact, before new admissions and before publication.
    pub(super) fn flush_joint_releases(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) {
        for record in self.instance_state.semantics.values_mut() {
            record.feed.flush_pending_releases(ledger);
        }
        self.joint_keyuse.flush_pending_shared_releases(ledger);
    }

    #[cfg(test)]
    pub(crate) fn reference_negative_limit(&mut self, limit: usize) {
        self.instance_state.negative_limit = limit.min(MAX_INSTANCE_NEGATIVE_SCOPES);
    }
    #[cfg(test)]
    pub(crate) fn reference_negative_occupied(&self) -> usize {
        self.instance_state.negatives.len()
    }

    #[cfg(test)]
    pub(crate) fn reference_instance_limit(&mut self, limit: usize) {
        self.instance_state.limit = limit.min(MAX_REGISTRY_INSTANCES);
    }
}

// ---- H3 Task 3 production conversion (evidence adapter) ----
//
// The sole positive factory consumes one unique opaque `RoutedCall` into
// one move-only envelope, without cloning it or re-minting from a
// borrowed record. The thin by-value move lands in `CallEvidence`; every
// authority decision below combines the coordinator's caller binding, the
// attested subset's descriptor proof and the lane's validated coverage.
// Ordinals are H0-timeline evidence, never caller-selected authority.

/// Owned decomposed call evidence: the thin by-value move out of a unique
/// `RoutedCall`. Production builds it only by consuming the call
/// (exactly-once); tests script equivalent evidence directly.
pub(crate) struct CallEvidence {
    domain: NativeDomainId,
    image: ImageIdentity,
    token: u64,
    router: InstanceId,
    endpoint: Option<Endpoint>,
    event: Event,
    /// Slice D: the private validated object tail moved out of the owned
    /// routed call. No raw-value Debug: the redacted `Debug` below stays.
    object: Option<ValidatedObjectCall>,
    joint_resource: Option<JointResourceOrigin>,
    collected_origin: Option<crate::semantics_objects::journal::joint_driver::CollectedCallOrigin>,
}

impl std::fmt::Debug for CallEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CallEvidence(<private>)")
    }
}

impl CallEvidence {
    /// Consume the unique call. `None` unless the call joined an instance
    /// with a timeline token; pending and unknown routes convert nothing.
    pub(crate) fn from_routed(call: RoutedCall) -> Option<Self> {
        let Route::Joined(router) = call.route() else {
            return None;
        };
        let token = call.token()?;
        let domain = call.domain();
        let image = call.image();
        let endpoint = call.endpoint();
        let event = call.record().event;
        let joint_resource = call.joint_resource();
        let collected_origin = call.collected_origin();
        let object = call.into_object_tail();
        Some(Self {
            domain,
            image,
            token,
            router,
            endpoint,
            event,
            object,
            joint_resource,
            collected_origin,
        })
    }

    /// Tests-only observation of the moved tail: production reads it only
    /// through the consuming admission in this module.
    #[cfg(test)]
    pub(crate) fn object_tail(&self) -> Option<&ValidatedObjectCall> {
        self.object.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        image: ImageIdentity,
        token: u64,
        router: InstanceId,
        endpoint: Option<Endpoint>,
        event: Event,
    ) -> Self {
        Self {
            domain,
            image,
            token,
            router,
            endpoint,
            event,
            object: None,
            joint_resource: None,
            collected_origin: None,
        }
    }

    /// Binding lookup and position ordering read these; conversion still
    /// consumes the whole owned evidence.
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }

    pub(crate) fn token(&self) -> u64 {
        self.token
    }

    pub(crate) fn router(&self) -> InstanceId {
        self.router
    }

    /// Tap facts for a refused Joined call, read before the consuming
    /// conversion: the endpoint plus the event's slot and return.
    /// `None` without an endpoint.
    pub(crate) fn refused_init_facts(&self) -> Option<(Endpoint, u32, u64)> {
        self.endpoint
            .map(|endpoint| (endpoint, self.event.slot, self.event.rv))
    }
}

/// Reduction standing for one call: a validated current-partition proof
/// or a finite historical-only reason.
pub(crate) enum CallStanding<'a> {
    Current(&'a LaneCoverage),
    Historical(InstanceReason),
}

/// Finite conversion refusal: the finalizer records it through the
/// audited path and stages no envelope for the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConversionRefusal {
    Domain,
    Custody,
    Slot,
    /// A canonical count-only setup call (`C_GetFunctionList`,
    /// `C_GetSlotList`, ...): the attested, unambiguous slot of one name
    /// whose own descriptor is COUNT_ONLY and which the journal proves
    /// irrelevant to object proof. It carries no semantic facts, so it
    /// refuses like any count-only slot (same public `slot` code), but
    /// it is not lost history: H3 disposes its position.
    CountOnlyIrrelevant,
    Coverage,
    Position,
    Module,
}

impl ConversionRefusal {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Custody => "custody",
            Self::Slot | Self::CountOnlyIrrelevant => "slot",
            Self::Coverage => "coverage",
            Self::Position => "position",
            Self::Module => "module",
        }
    }

    /// Whether H3 disposes the refused call's H0 position instead of
    /// shedding it as a loss barrier. Only a proved-irrelevant count-only
    /// setup call is disposed; every other refusal may hide a call the
    /// object proof relies on, so it stays loss.
    pub(crate) const fn disposes_h3_position(self) -> bool {
        matches!(self, Self::CountOnlyIrrelevant)
    }
}

/// `joint_seal_<label>_<class>`: the reason naming one seal failure that
/// ended a Joint feed, from the frozen [`JournalGap::label`] vocabulary
/// (never the `Debug` spelling) and the H9 class (`history_loss`,
/// `fallback`).
///
/// [`JournalGap::label`]: crate::semantics_objects::journal::JournalGap::label
fn joint_seal_reason(gap: crate::semantics_objects::journal::JournalGap, class: &str) -> String {
    format!("joint_seal_{}_{class}", gap.label())
}

/// The disclosure for one ended Joint feed: S1 stays, Joint key
/// operations for `caller` are unavailable, and `reason` names the
/// ending (`joint_seal_*` or `joint_fallback_*`).
fn joint_ended_gap(caller: CallerId, reason: String) -> RegistryGap {
    RegistryGap {
        caller: Some(caller),
        module: None,
        pid: None,
        subject: crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.into(),
        reason,
        budget: None,
        units: None,
    }
}

/// Slice D: bind one validated tail to its attested slot name. Only a
/// tail whose descriptor is the slot function's ordinal + 1 survives;
/// anything else (including unknown names) drops the tail while the
/// base call is unaffected.
fn bound_object_tail(
    slot_name: &str,
    tail: Option<ValidatedObjectCall>,
) -> Option<ValidatedObjectCall> {
    match tail {
        Some(tail) => {
            let bound = crate::kinds::function_id(slot_name)
                .is_some_and(|id| tail.descriptor_index() == id + 1);
            bound.then_some(tail)
        }
        None => None,
    }
}

/// Select only a retained physical association. The explicit legacy
/// fixture seam has no production build and never applies to an owner
/// binding with real provider targets, including a bad endpoint.
fn provider_module_for_endpoint(
    binding: &SemanticCallerBinding,
    endpoint: Endpoint,
) -> Option<&ModuleKey> {
    let module = binding
        .provider_for_endpoint(endpoint)
        .map(|provider| provider.module());
    #[cfg(test)]
    let module = module.or_else(|| binding.reference_fixture_module());
    module
}

fn provider_module_for_file(binding: &SemanticCallerBinding, file_slot: u32) -> Option<&ModuleKey> {
    let module = binding
        .provider_for_file(file_slot)
        .map(|provider| provider.module());
    #[cfg(test)]
    let module = module.or_else(|| binding.reference_fixture_module());
    module
}

/// Convert one owned call: assemble the full key from proofs, decode the
/// verbatim record facts, and decide current versus historical-only
/// reduction. `barrier` is the narrowest staged loss ordinal covering
/// this scope in the same publication, if any: a call at or before it is
/// historical even with a validated current proof. No legacy physical
/// reduction happens here; the legacy reducer is never touched.
pub(crate) fn admit_call_from_evidence(
    evidence: CallEvidence,
    binding: &SemanticCallerBinding,
    subset: &AttestedSubset,
    standing: CallStanding<'_>,
    barrier: Option<u64>,
) -> Result<AdmittedInstanceCall, ConversionRefusal> {
    if evidence.domain != binding.domain() {
        return Err(ConversionRefusal::Domain);
    }
    if evidence.image != binding.image() {
        return Err(ConversionRefusal::Custody);
    }
    if evidence.token == 0 {
        return Err(ConversionRefusal::Position);
    }
    let endpoint = evidence.endpoint.ok_or(ConversionRefusal::Slot)?;
    let module =
        provider_module_for_endpoint(binding, endpoint).ok_or(ConversionRefusal::Module)?;
    if matches!(module, ModuleKey::Unidentified { .. }) {
        return Err(ConversionRefusal::Module);
    }
    let plan = subset.plan();
    let slot = plan
        .slots
        .iter()
        .find(|slot| slot.index == evidence.event.slot)
        .ok_or(ConversionRefusal::Slot)?;
    if slot.object != endpoint.object || slot.file_offset != endpoint.offset {
        return Err(ConversionRefusal::Slot);
    }
    if !subset.proves_provider_module(endpoint.object, module) {
        return Err(ConversionRefusal::Module);
    }
    // Descriptor authority comes only from the attested plan: one
    // canonical operator-attested name, unambiguous, never count-only.
    // The flags below are derived from these checks, never selected.
    if !slot.semantic_authorized || slot.aliased || slot.semantic_ambiguous || slot.names.len() != 1
    {
        return Err(ConversionRefusal::Slot);
    }
    if plan.effective_semantics(slot) == SlotSemantics::COUNT_ONLY {
        // The slot's own descriptor (not a module-ambiguity downgrade)
        // is count-only, and its one attested name is proved irrelevant
        // to object proof: a disposed setup call, not lost history.
        let irrelevant = slot.semantics == SlotSemantics::COUNT_ONLY
            && !plan.slot_is_module_ambiguous(slot.index)
            && crate::kinds::function_id(&slot.names[0])
                .and_then(crate::semantics_objects::journal::endpoint_class)
                == Some(crate::semantics_objects::journal::EndpointClass::ProvedIrrelevant);
        return Err(if irrelevant {
            ConversionRefusal::CountOnlyIrrelevant
        } else {
            ConversionRefusal::Slot
        });
    }
    // Slice D: the tail's descriptor must be the attested slot's
    // descriptor (function ordinal + 1). A validated tail bound to the
    // wrong descriptor is dropped: the base call is unaffected, and no
    // misattributed object fact enters the admission result.
    let object = bound_object_tail(&slot.names[0], evidence.object);
    let permission = match standing {
        CallStanding::Historical(reason) => ReductionPermission::HistoricalOnly(reason),
        CallStanding::Current(coverage) => {
            // Partition granularity: the coverage proves the watched file
            // (slot and object) and the instance set current; functions
            // on other endpoints of the same file share it, while their
            // own descriptor authority comes from the slot proof above.
            let covered = coverage.endpoint();
            if !binding.scope_current()
                || coverage.domain() != evidence.domain
                || coverage.image() != evidence.image
                || covered.file_slot != endpoint.file_slot
                || covered.object != endpoint.object
                || !coverage.instances().contains(&evidence.router)
            {
                return Err(ConversionRefusal::Coverage);
            }
            if barrier.is_some_and(|at| evidence.token <= at) {
                ReductionPermission::HistoricalOnly(InstanceReason::BeforeSemanticBoundary)
            } else {
                ReductionPermission::CurrentContinuity
            }
        }
    };
    // Membership gate (ruling 2026-11-11 clause 2): through a
    // standard-layout-only slot, a mechanism value outside the
    // registered CKM_* registry enters the edge reducer as no
    // mechanism at all, so its number is never published per-edge.
    let capture = if plan.is_standard_layout_slot(slot.index)
        && evidence.event.capture & p11scope_ebpf_common::capture::MECHANISM_MASK
            == p11scope_ebpf_common::capture::MECHANISM_VALUE
        && crate::mechanism_names::mechanism_name(evidence.event.mechanism).is_none()
    {
        (evidence.event.capture & !p11scope_ebpf_common::capture::MECHANISM_MASK)
            | p11scope_ebpf_common::capture::MECHANISM_NONE
    } else {
        evidence.event.capture
    };
    Ok(AdmittedInstanceCall {
        key: InstanceKey {
            domain: evidence.domain,
            image: evidence.image,
            router: evidence.router,
            module: module.clone(),
        },
        caller: binding.caller(),
        position: SemanticPosition {
            domain: evidence.domain,
            ordinal: evidence.token,
        },
        facts: SemanticCall {
            function: slot.names[0].clone(),
            rv: evidence.event.rv,
            session: evidence.event.session,
            mechanism: evidence.event.mechanism,
            capture,
            slot_id: evidence.event.slot_id,
            target_function: evidence.event.target_function,
            async_value: evidence.event.async_value,
            flags: evidence.event.flags,
            user_type: evidence.event.user_type,
            authorized: true,
            unambiguous: true,
            count_only: false,
            attributable: true,
            ts_ns: evidence.event.ts_ns,
        },
        permission,
        journal_invocation: JournalInvocationIdentity::from_event(&evidence.event),
        collected_origin: evidence.collected_origin,
        object,
        joint_resource: evidence
            .joint_resource
            .filter(|origin| origin.matches_native(evidence.domain)),
        plain_s1: None,
    })
}

/// Register one exact instance from validated coverage: `router` names one
/// id carried by the coverage itself (re-checked here, never free-chosen).
/// `boundary` inherits the staged barrier ordinal for this scope, if any;
/// `observed_ns` is the batch stamp, non-authority metadata.
pub(crate) fn admit_registration_from_coverage(
    coverage: &LaneCoverage,
    binding: &SemanticCallerBinding,
    subset: &AttestedSubset,
    router: InstanceId,
    observed_ns: u64,
    boundary: Option<u64>,
) -> Result<AdmittedInstance, ConversionRefusal> {
    if coverage.domain() != binding.domain() {
        return Err(ConversionRefusal::Domain);
    }
    if coverage.image() != binding.image() {
        return Err(ConversionRefusal::Custody);
    }
    if !coverage.instances().contains(&router) {
        return Err(ConversionRefusal::Coverage);
    }
    let module = provider_module_for_endpoint(binding, coverage.endpoint())
        .ok_or(ConversionRefusal::Module)?;
    if !binding.scope_current()
        || !subset.proves_provider_module(coverage.endpoint().object, module)
    {
        return Err(ConversionRefusal::Module);
    }
    let boundary = match boundary {
        None => None,
        Some(0) => return Err(ConversionRefusal::Position),
        Some(ordinal) => Some(SemanticPosition {
            domain: coverage.domain(),
            ordinal,
        }),
    };
    Ok(AdmittedInstance {
        key: InstanceKey {
            domain: coverage.domain(),
            image: coverage.image(),
            router,
            module: module.clone(),
        },
        caller: binding.caller(),
        observed_ns,
        boundary,
    })
}

/// Convert one lane negative into the domain loss it proves, if it proves
/// one: a cut barrier becomes the domain loss at its ordinal, while a
/// refused collection is `None` (the finalizer records it through the
/// audited path instead of staging H2 loss).
pub(crate) fn tail_loss_from_negative(
    domain: NativeDomainId,
    negative: &LaneNegative,
) -> Option<Result<InstanceSemanticLoss, ConversionRefusal>> {
    match *negative {
        LaneNegative::CollectionRefused { .. } => None,
        LaneNegative::CutBarrier { ordinal } => {
            if ordinal == 0 {
                return Some(Err(ConversionRefusal::Position));
            }
            Some(Ok(InstanceSemanticLoss {
                scope: InstanceScope::Domain(domain),
                position: Some(SemanticPosition { domain, ordinal }),
                reason: InstanceReason::SemanticLoss,
            }))
        }
    }
}

/// Convert one H0 invalidation into staged losses and exact retirements.
/// Scopes stay as narrow as the proofs allow and widen only within the
/// domain. A superseded partition retires its exact prior ids only when a
/// validated same-batch coverage proves the fresh disjoint partition;
/// otherwise the invalidation is loss, never a silent revival. A missing
/// position (exhaustion) dominates every scope: the domain loss carries no
/// ordinal and persists permanent domain authority refusal.
pub(crate) fn finalize_invalidation(
    scope: &InvalidationScope,
    position: Option<u64>,
    domain: NativeDomainId,
    binding: Option<&SemanticCallerBinding>,
    fresh: &[LaneCoverage],
) -> Result<(Vec<InstanceSemanticLoss>, Vec<InstanceRetirement>), ConversionRefusal> {
    let Some(ordinal) = position else {
        return Ok((
            vec![InstanceSemanticLoss {
                scope: InstanceScope::Domain(domain),
                position: None,
                reason: InstanceReason::AuthorityExhausted,
            }],
            Vec::new(),
        ));
    };
    if ordinal == 0 {
        return Err(ConversionRefusal::Position);
    }
    let at = SemanticPosition { domain, ordinal };
    let loss = |scope: InstanceScope, reason: InstanceReason| InstanceSemanticLoss {
        scope,
        position: Some(at),
        reason,
    };
    let bound = binding.filter(|proof| proof.domain() == domain);
    match scope {
        InvalidationScope::CoverageFailed => Ok((
            vec![loss(
                InstanceScope::Domain(domain),
                InstanceReason::SemanticLoss,
            )],
            Vec::new(),
        )),
        InvalidationScope::AuthorityExhausted => Ok((
            vec![loss(
                InstanceScope::Domain(domain),
                InstanceReason::AuthorityExhausted,
            )],
            Vec::new(),
        )),
        InvalidationScope::FaultEra => Ok((
            vec![loss(
                InstanceScope::Domain(domain),
                InstanceReason::SemanticLoss,
            )],
            Vec::new(),
        )),
        InvalidationScope::Stopped => Ok((
            vec![loss(
                InstanceScope::Domain(domain),
                InstanceReason::CaptureStopped,
            )],
            Vec::new(),
        )),
        InvalidationScope::TaskRetired(cookie) => Ok((
            Vec::new(),
            vec![InstanceRetirement {
                scope: RetirementScope::Task(domain, *cookie),
                position: at,
                reason: InstanceReason::TaskRetired,
            }],
        )),
        InvalidationScope::ImageRetired(image) => Ok((
            vec![loss(
                InstanceScope::Image(domain, *image),
                InstanceReason::ImageRetired,
            )],
            Vec::new(),
        )),
        InvalidationScope::File { image, file_slot } => {
            let module = bound
                .filter(|proof| proof.image() == *image)
                .and_then(|proof| provider_module_for_file(proof, *file_slot));
            let scope = match module {
                Some(module) => InstanceScope::Module(domain, *image, module.clone()),
                None => InstanceScope::Image(domain, *image),
            };
            Ok((vec![loss(scope, InstanceReason::SemanticLoss)], Vec::new()))
        }
        InvalidationScope::InstancesRetired {
            image,
            file_slot,
            ids,
        } => {
            let binding = bound.filter(|proof| proof.image() == *image);
            let module = binding.and_then(|proof| provider_module_for_file(proof, *file_slot));
            let fresh_partition = fresh.iter().any(|coverage| {
                coverage.domain() == domain
                    && coverage.image() == *image
                    && coverage.endpoint().file_slot == *file_slot
                    && module.is_some_and(|module| {
                        binding.is_some_and(|proof| {
                            provider_module_for_endpoint(proof, coverage.endpoint()) == Some(module)
                        })
                    })
                    && !coverage.instances().is_empty()
                    && coverage.instances().iter().all(|id| !ids.contains(id))
            });
            match (module, fresh_partition) {
                (Some(module), true) => {
                    let retirements = ids
                        .iter()
                        .map(|id| InstanceRetirement {
                            scope: RetirementScope::Exact(InstanceKey {
                                domain,
                                image: *image,
                                router: *id,
                                module: module.clone(),
                            }),
                            position: at,
                            reason: InstanceReason::InstanceRetired,
                        })
                        .collect();
                    Ok((Vec::new(), retirements))
                }
                (Some(module), _) => {
                    let losses = ids
                        .iter()
                        .map(|id| {
                            loss(
                                InstanceScope::Exact(InstanceKey {
                                    domain,
                                    image: *image,
                                    router: *id,
                                    module: module.clone(),
                                }),
                                InstanceReason::SemanticLoss,
                            )
                        })
                        .collect();
                    Ok((losses, Vec::new()))
                }
                _ => Ok((
                    vec![loss(
                        InstanceScope::Image(domain, *image),
                        InstanceReason::SemanticLoss,
                    )],
                    Vec::new(),
                )),
            }
        }
    }
}

#[cfg(test)]
pub(crate) use reference::*;

#[cfg(test)]
mod reference {
    use super::*;
    pub(crate) fn key(
        domain: NativeDomainId,
        image: ImageIdentity,
        router: InstanceId,
        module: ModuleKey,
    ) -> InstanceKey {
        InstanceKey {
            domain,
            image,
            router,
            module,
        }
    }
    pub(crate) fn position(domain: NativeDomainId, ordinal: u64) -> SemanticPosition {
        assert!(ordinal > 0);
        SemanticPosition { domain, ordinal }
    }
    pub(crate) fn registration(
        key: InstanceKey,
        caller: CallerId,
        observed_ns: u64,
        boundary: Option<SemanticPosition>,
    ) -> AdmittedInstance {
        AdmittedInstance {
            key,
            caller,
            observed_ns,
            boundary,
        }
    }
    pub(crate) fn call(
        key: InstanceKey,
        caller: CallerId,
        position: SemanticPosition,
        facts: SemanticCall,
        historical: Option<InstanceReason>,
    ) -> AdmittedInstanceCall {
        AdmittedInstanceCall {
            key,
            caller,
            position,
            facts,
            permission: historical.map_or(
                ReductionPermission::CurrentContinuity,
                ReductionPermission::HistoricalOnly,
            ),
            journal_invocation: None,
            object: None,
            joint_resource: None,
            collected_origin: None,
            plain_s1: None,
        }
    }
    pub(crate) enum Scope {
        Domain(NativeDomainId),
        Image(NativeDomainId, ImageIdentity),
        Module(NativeDomainId, ImageIdentity, ModuleKey),
        Exact(InstanceKey),
    }
    fn scope(value: Scope) -> InstanceScope {
        match value {
            Scope::Domain(d) => InstanceScope::Domain(d),
            Scope::Image(d, i) => InstanceScope::Image(d, i),
            Scope::Module(d, i, m) => InstanceScope::Module(d, i, m),
            Scope::Exact(k) => InstanceScope::Exact(k),
        }
    }
    pub(crate) fn loss(
        value: Scope,
        position: SemanticPosition,
        reason: InstanceReason,
    ) -> InstanceSemanticLoss {
        InstanceSemanticLoss {
            scope: scope(value),
            position: Some(position),
            reason,
        }
    }
    pub(crate) enum Retirement {
        Domain(NativeDomainId),
        Image(NativeDomainId, ImageIdentity),
        Exact(InstanceKey),
        Task(NativeDomainId, u64),
    }
    pub(crate) fn exhausted_domain(domain: NativeDomainId) -> InstanceSemanticLoss {
        InstanceSemanticLoss {
            scope: InstanceScope::Domain(domain),
            position: None,
            reason: InstanceReason::AuthorityExhausted,
        }
    }
    pub(crate) fn negative_payload_debug(
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> (usize, bool, String) {
        let record = NegativeRecord {
            domain,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: 0,
            module: ModuleId(0),
            barrier: 0,
            reasons: 0,
            kind: NegativeKind::Image,
            retirement: None,
            authority_exhausted: false,
        };
        (
            std::mem::size_of::<NegativeRecord>(),
            std::mem::needs_drop::<NegativeRecord>(),
            format!("{record:?}"),
        )
    }
    pub(crate) fn retirement(
        value: Retirement,
        position: SemanticPosition,
        reason: InstanceReason,
    ) -> InstanceRetirement {
        InstanceRetirement {
            scope: match value {
                Retirement::Domain(d) => RetirementScope::Domain(d),
                Retirement::Image(d, i) => RetirementScope::Image(d, i),
                Retirement::Exact(k) => RetirementScope::Exact(k),
                Retirement::Task(d, c) => RetirementScope::Task(d, c),
            },
            position,
            reason,
        }
    }
}

#[cfg(test)]
mod object_tail_binding_tests {
    use super::*;
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_CREATE, OBJECT_CALL_BYTES, OBJECT_CALL_VERSION, OBJECT_LAYOUT_LP64,
        OBJECT_TAIL_BYTES, publish_object_descriptors,
    };

    fn create_tail() -> ValidatedObjectCall {
        let table = publish_object_descriptors();
        let mut tail = [0u8; OBJECT_TAIL_BYTES];
        tail[0..2].copy_from_slice(&OBJECT_CALL_VERSION.to_le_bytes());
        tail[2..4].copy_from_slice(&OBJECT_CALL_BYTES.to_le_bytes());
        tail[4..8].copy_from_slice(&21u32.to_le_bytes());
        tail[12] = OBJECT_LAYOUT_LP64;
        tail[13] = OBJECT_ACTION_CREATE;
        tail[32..40].copy_from_slice(&0x1234u64.to_le_bytes());
        tail[114] = 1;
        ValidatedObjectCall::validate(&tail, &table[21]).expect("scripted tail validates")
    }

    #[test]
    fn object_producer_admission_binds_tail_to_attested_descriptor() {
        let tail = create_tail();
        assert_eq!(tail.descriptor_index(), 21);
        // The attested Create slot keeps its exact tail bytes.
        let kept = bound_object_tail("C_CreateObject", Some(tail)).expect("matching tail survives");
        assert_eq!(kept.tail_bytes(), tail.tail_bytes());
        // Any other slot (or none) drops the tail; the base call still
        // admits through the unchanged path.
        assert!(bound_object_tail("C_DestroyObject", Some(tail)).is_none());
        assert!(bound_object_tail("C_NoSuchFunction", Some(tail)).is_none());
        assert!(bound_object_tail("C_CreateObject", None).is_none());
    }
}

/// OD33/R-50: with no journal producer linked (the default without
/// --key-operations), no live run installs a key-operation (Joint)
/// feed. An installed birth receipt on an unlinked attachment routes
/// to S1Only (the backstop), the lane discloses once, S1 mechanisms
/// and API returns stay exact, and `object_observations` reports
/// `unavailable` with `journal_unavailable`.
#[cfg(test)]
mod journal_unavailable_tests {
    use super::*;
    use crate::discovery::caller_registry::RegistryLimits;
    use crate::semantics_objects::journal::tests::AttestationFixture;
    use crate::semantics_objects::journal::{
        BirthKind, BootstrapReceipt, JournalAdapter, JournalLimits, SessionClosureGrant,
    };

    const PLAN_TEXT: &str =
        "per-key tracking is off; this capture keeps S1 mechanisms and API results";
    const MECHANISM: u64 = 0x40;
    const RV_OK: u64 = 0;
    const RV_SIGNATURE_INVALID: u64 = 0xc0;

    struct UnlinkedScene {
        registry: CallerRegistry,
        domain: NativeDomainId,
        caller: CallerId,
        module: ModuleKey,
        next_id: u32,
        next_ordinal: u64,
    }

    impl UnlinkedScene {
        fn new() -> Self {
            let mut registry =
                CallerRegistry::new(RegistryLimits::new(8, 8, 8, 8, 8, 8).expect("limits"));
            let domain = NativeDomainId::try_mint().expect("fresh domain");
            let caller = CallerId(7);
            let module = ModuleKey::Physical {
                dev_major: 1,
                dev_minor: 2,
                ino: 3,
                sha256: None,
            };
            registry.scripted_module_edge(module.clone(), caller);
            Self {
                registry,
                domain,
                caller,
                module,
                next_id: 0,
                next_ordinal: 1,
            }
        }

        fn key(&self, router: u64) -> InstanceKey {
            InstanceKey::scripted(
                self.domain,
                ImageIdentity {
                    task_cookie: 100 + router,
                    exec_id: 1,
                },
                InstanceId::from_raw(router),
                self.module.clone(),
            )
        }

        fn register(&mut self, router: u64) -> (InstanceKey, RegistryInstanceId) {
            let key = self.key(router);
            let id = RegistryInstanceId::from_raw(self.next_id);
            self.next_id += 1;
            self.registry
                .note_instance(AdmittedInstance::scripted(key.clone(), self.caller));
            self.registry.publish();
            assert!(
                self.registry.feed_mode_for_test(id).is_some(),
                "registration retains the instance"
            );
            (key, id)
        }

        fn observe(&mut self, key: &InstanceKey, facts: SemanticCall) {
            let ordinal = self.next_ordinal;
            self.next_ordinal += 1;
            self.registry
                .observe_instance_semantic(AdmittedInstanceCall::scripted(
                    key.clone(),
                    self.caller,
                    ordinal,
                    facts,
                ));
        }
    }

    fn s1_call(function: &str, rv: u64, mechanism: u64) -> SemanticCall {
        use p11scope_ebpf_common::capture;
        SemanticCall {
            function: function.into(),
            rv,
            session: 7,
            mechanism,
            capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ..SemanticCall::default()
        }
    }

    /// One attested birth receipt, minted like the Joint scenes: real
    /// fixture admission, real key attestation, scripted receipt.
    fn birth_receipt() -> BootstrapReceipt {
        birth_receipt_with_cut(0)
    }

    /// Same, with a scripted birth cut (a journal consumption
    /// ordinal, never an H0 position).
    fn birth_receipt_with_cut(cut: u64) -> BootstrapReceipt {
        let mut fixture = AttestationFixture::new(ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        });
        let mut adapter = JournalAdapter::new(JournalLimits::policy());
        let grant = SessionClosureGrant::observe(fixture.attachment());
        let _ = adapter.install_closure_grant(&grant);
        let admitted = fixture.admit_function("C_SignInit");
        let proof = adapter.attest_key(&admitted).expect("key attests");
        BootstrapReceipt::scripted(
            proof,
            BirthKind::ExecMarker,
            cut,
            fixture.attachment().generation(),
        )
    }

    fn edge_semantics(
        scene: &UnlinkedScene,
        id: RegistryInstanceId,
    ) -> &crate::semantics_edge::EdgeSemantics {
        scene
            .registry
            .instance_semantic_edges()
            .find(|record| record.id == id)
            .expect("edge retained")
            .semantics
            .as_ref()
            .expect("S1 materialized")
    }

    /// The installed birth receipt on an unlinked attachment selects no
    /// Joint feed: the instance stays S1Only, S1 reduces directly, and
    /// API returns and mechanisms are exact.
    #[test]
    fn joint_birth_on_unlinked_journal_installs_no_feed() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(false);
        let receipt = birth_receipt();
        let key = scene.key(1);
        assert!(
            scene.registry.install_joint_receipt(key.clone(), receipt),
            "install fits the instance bound"
        );
        let (_, id) = scene.register(1);
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only),
            "no Joint feed on an unlinked journal"
        );
        assert_eq!(scene.registry.joint_feeds(), 0);
        let calls = [
            s1_call("C_SignInit", RV_OK, MECHANISM),
            s1_call("C_Sign", RV_OK, MECHANISM),
            s1_call("C_VerifyInit", RV_OK, MECHANISM),
            s1_call("C_Verify", RV_SIGNATURE_INVALID, MECHANISM),
        ];
        let mut direct = EdgeSemantics::default();
        for facts in &calls {
            scene.observe(&key, facts.clone());
            let origin = EffectOrigin::from(facts);
            direct.observe_with_effects(facts, &origin, &mut NoSink);
        }
        scene.registry.publish();
        let edge = edge_semantics(&scene, id);
        assert_eq!(
            (edge.calls(), direct.calls()),
            (4, 4),
            "S1 reduced directly, nothing staged"
        );
        assert_eq!(edge.completed(), direct.completed());
        assert_eq!(edge.failed(), direct.failed());
        assert_eq!(
            edge.mechanisms().len(),
            direct.mechanisms().len(),
            "mechanisms exact"
        );
        for (mechanism, row) in direct.mechanisms() {
            let kept = edge
                .mechanisms()
                .get(mechanism)
                .expect("same mechanism row");
            assert_eq!((kept.calls, kept.errors), (row.calls, row.errors));
            assert_eq!(kept.returns, row.returns);
        }
        let record = scene
            .registry
            .instance_semantic_edges()
            .find(|record| record.id == id)
            .expect("edge retained");
        assert_eq!(record.api_returns, Some(4), "API returns exact");
    }

    /// Backstop twin: a stray grant on an unlinked attachment routes to
    /// S1Only, counts, and discloses — and S1 calls still reduce.
    #[test]
    fn unlinked_stray_grant_backstop_routes_s1only() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(false);
        let receipt = birth_receipt();
        let key = scene.key(1);
        assert!(scene.registry.install_joint_receipt(key.clone(), receipt));
        let (_, id) = scene.register(1);
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only)
        );
        assert_eq!(scene.registry.joint_feeds(), 0);
        assert_eq!(scene.registry.joint_backstop_routed(), 1);
        scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
        scene.registry.publish();
        let record = scene
            .registry
            .instance_semantic_edges()
            .find(|record| record.id == id)
            .expect("edge retained");
        assert_eq!(
            record.api_returns,
            Some(1),
            "the backstop never drops S1 calls"
        );
        assert_eq!(scene.registry.gaps().len(), 1);
        assert_eq!(scene.registry.gaps()[0].reason, "joint_journal_unavailable");
        assert_eq!(scene.registry.gaps()[0].subject, PLAN_TEXT);
    }

    /// R-59: one call refused for an unproven instance balances q2 only
    /// with the per-call instance-refusal term. A registration refusal
    /// pushes the same named gap row but counts nothing: gap repeats
    /// are not a call counter.
    #[test]
    fn refused_instance_call_balances_q2_only_with_the_instance_term() {
        let mut scene = UnlinkedScene::new();
        // A registration refusal pushes the refused-instance row yet
        // counts no call: the row mixes registration and per-call
        // pushes, so it can never serve the equation.
        let stranger = CallerId(99);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(scene.key(3), stranger));
        scene.registry.publish();
        assert!(
            scene.registry.gaps().iter().any(|gap| {
                gap.subject == "instance semantics refused" && gap.caller == Some(stranger)
            }),
            "the refused registration discloses its gap"
        );
        assert_eq!(
            scene.registry.instance_calls_refused(stranger),
            0,
            "a refused registration counts no refused call"
        );
        assert_eq!(
            scene.registry.instance_calls_refused(scene.caller),
            0,
            "no call refused yet"
        );
        // The one entered call: no instance was ever admitted under its
        // key, so the call refuses for an unproven instance.
        let missing = scene.key(9);
        scene.observe(&missing, s1_call("C_Sign", RV_OK, MECHANISM));
        scene.registry.publish();
        let caller = scene.caller;
        assert!(
            scene.registry.gaps().iter().any(|gap| {
                gap.subject == "instance semantics refused"
                    && gap.reason == "instance_unproven"
                    && gap.caller == Some(caller)
            }),
            "the refused call discloses instance_unproven"
        );
        let entered = 1u64;
        let api: u64 = scene
            .registry
            .instance_semantic_edges()
            .map(|record| record.api_returns.unwrap_or(0))
            .sum();
        // No lane drains in this scene, so nothing sheds; the equation
        // still names the term it would occupy.
        let shed = 0u64;
        let slot = scene
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "semantic input refused" && gap.reason == "slot")
            .count() as u64;
        let inst = scene.registry.instance_calls_refused(caller);
        assert_eq!(api, 0, "the refused call never applies");
        assert_eq!(slot, 0, "no slot refusal staged");
        assert_eq!(inst, 1, "the refused call counts exactly once");
        assert_ne!(
            entered,
            api + shed + slot,
            "without the instance term the call is lost"
        );
        assert_eq!(
            entered,
            api + shed + slot + inst,
            "every entered call is attributed, slot-refused, disclosed-shed or instance-refused"
        );
    }

    /// The second pre-application refusal: a call for an instance bound
    /// to another caller refuses without applying and counts once.
    #[test]
    fn caller_mismatched_call_counts_as_an_instance_refusal() {
        let mut scene = UnlinkedScene::new();
        let (key, _) = scene.register(1);
        let other = CallerId(11);
        scene
            .registry
            .scripted_module_edge(scene.module.clone(), other);
        scene
            .registry
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key,
                other,
                1,
                s1_call("C_Sign", RV_OK, MECHANISM),
            ));
        scene.registry.publish();
        assert!(
            scene.registry.gaps().iter().any(|gap| {
                gap.subject == "instance semantics refused"
                    && gap.reason == "caller_unbound"
                    && gap.caller == Some(other)
            }),
            "the mismatched call discloses caller_unbound"
        );
        let api: u64 = scene
            .registry
            .instance_semantic_edges()
            .map(|record| record.api_returns.unwrap_or(0))
            .sum();
        assert_eq!(api, 0, "the mismatched call never applies");
        assert_eq!(
            scene.registry.instance_calls_refused(other),
            1,
            "the mismatched call counts exactly once"
        );
        assert_eq!(
            scene.registry.instance_calls_refused(scene.caller),
            0,
            "the bound caller counts nothing"
        );
    }

    /// The exp-h8-born shape (bare CALL rows, no journal seals) on an
    /// unlinked lane publishes at once: one publish drains every staged
    /// mutation, no Joint staging waits, S1 is exact, and the
    /// observations are immediately available as unavailable.
    #[test]
    fn unlinked_journal_lane_publishes_without_waiting() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(false);
        let receipt = birth_receipt();
        let key = scene.key(1);
        assert!(scene.registry.install_joint_receipt(key.clone(), receipt));
        let (_, id) = scene.register(1);
        for facts in [
            s1_call("C_SignInit", RV_OK, MECHANISM),
            s1_call("C_Sign", RV_OK, MECHANISM),
            s1_call("C_SignInit", RV_OK, MECHANISM),
            s1_call("C_Sign", RV_OK, MECHANISM),
        ] {
            scene.observe(&key, facts);
        }
        let applied = scene.registry.publish();
        assert!(applied > 0, "one publish drains the staged lane");
        assert_eq!(
            scene.registry.publish(),
            0,
            "nothing pends behind a second publish: no wedge"
        );
        assert_eq!(scene.registry.joint_feeds(), 0);
        assert_eq!(edge_semantics(&scene, id).calls(), 4);
        let observations = scene.registry.joint_observations(1);
        assert_eq!(
            observations.status,
            crate::key_operation_projection::ObsStatus::Unavailable
        );
        assert_eq!(observations.reason, "journal_unavailable");
    }

    /// One thousand births on an unlinked lane: every stray routes
    /// through the backstop counter, but the lane discloses once.
    #[test]
    fn unlinked_journal_discloses_once_per_lane() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(false);
        let receipt = birth_receipt();
        for router in 1..=1000u64 {
            let key = scene.key(router);
            assert!(scene.registry.install_joint_receipt(key.clone(), receipt));
            let (_, id) = scene.register(router);
            assert_eq!(
                scene.registry.feed_mode_for_test(id),
                Some(FeedMode::S1Only)
            );
        }
        assert_eq!(scene.registry.joint_feeds(), 0);
        assert_eq!(scene.registry.joint_backstop_routed(), 1000);
        // Publication drains a snapshot, so a trailing publish proves no
        // further disclosure was staged behind the thousandth birth.
        assert_eq!(scene.registry.publish(), 0, "no trailing disclosure");
        assert_eq!(scene.registry.gaps().len(), 1, "exactly one gap");
        assert_eq!(scene.registry.gaps()[0].reason, "joint_journal_unavailable");
        assert_eq!(scene.registry.gaps()[0].subject, PLAN_TEXT);
        assert_eq!(scene.registry.gap_repeats(), &[1], "disclosed once");
    }

    /// Healthy twin: the #[cfg(test)] seal stays journal-linked, and a
    /// birth receipt on a linked attachment still selects Joint.
    #[test]
    fn linked_journal_test_seal_still_selects_joint() {
        let fixture = AttestationFixture::new(ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        });
        assert!(
            fixture.attachment().journal_linked(),
            "the test sealer stays journal-linked for 0.6.0 suites"
        );
        let mut scene = UnlinkedScene::new();
        scene
            .registry
            .note_journal_linked(fixture.attachment().journal_linked());
        let receipt = birth_receipt();
        let key = scene.key(1);
        assert!(scene.registry.install_joint_receipt(key.clone(), receipt));
        let (_, id) = scene.register(1);
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::Joint),
            "a linked attachment still selects Joint"
        );
        assert_eq!(scene.registry.joint_feeds(), 1);
    }

    /// Truth table for the batch-wide duplicate skip: an unheld
    /// key and an S1Only-held key re-offer (the per-key path
    /// would install or defer them); a Joint-held key never does
    /// (the per-key path would leave the healthy duplicate
    /// final). A key held under another caller reads as held
    /// too: its duplicate is final there as well.
    #[test]
    fn held_feed_probe_skips_only_non_s1only_duplicates() {
        let mut scene = UnlinkedScene::new();
        let fresh = scene.key(1);
        let fresh_input = AdmittedInstanceCall::scripted(
            fresh,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            !scene.registry.held_feed_is_not_s1only(&fresh_input),
            "an unheld key still re-offers"
        );
        let (s1_key, s1_id) = scene.register(2);
        assert_eq!(
            scene.registry.feed_mode_for_test(s1_id),
            Some(FeedMode::S1Only),
            "drained without a receipt"
        );
        let s1_input = AdmittedInstanceCall::scripted(
            s1_key.clone(),
            scene.caller,
            2,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            !scene.registry.held_feed_is_not_s1only(&s1_input),
            "an S1Only-held key still re-offers"
        );
        let receipt = birth_receipt();
        let joint_key = scene.key(3);
        assert!(
            scene
                .registry
                .install_joint_receipt(joint_key.clone(), receipt),
            "the grant installs"
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
        scene.registry.publish();
        assert_eq!(
            scene
                .registry
                .feed_mode_for_test(RegistryInstanceId::from_raw(1)),
            Some(FeedMode::Joint),
            "drained with a receipt on a linked journal"
        );
        let joint_input = AdmittedInstanceCall::scripted(
            joint_key,
            scene.caller,
            3,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            scene.registry.held_feed_is_not_s1only(&joint_input),
            "a Joint-held key is a healthy duplicate"
        );
        let foreign_input = AdmittedInstanceCall::scripted(
            s1_key,
            CallerId(99),
            4,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            scene.registry.held_feed_is_not_s1only(&foreign_input),
            "a key held under another caller is a final duplicate"
        );
    }

    /// Truth table for the shared healthy-duplicate probe: only a
    /// Joint-held key that can no longer upgrade is final. The
    /// upgrade row is the batch-deferral trap: an untouched S1Only
    /// key holding its late grant reads held (the grant exception)
    /// yet stays upgrade-eligible, so the probe says re-offer —
    /// exactly as the per-key path decides.
    #[test]
    fn healthy_duplicate_probe_reoffers_upgrade_eligible_births() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        // Unheld and plain-S1Only keys re-offer.
        let fresh = scene.key(1);
        let fresh_input = AdmittedInstanceCall::scripted(
            fresh,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            !scene.registry.held_feed_is_healthy_duplicate(&fresh_input),
            "an unheld key still re-offers"
        );
        let (plain_key, _) = scene.register(2);
        let plain_input = AdmittedInstanceCall::scripted(
            plain_key,
            scene.caller,
            2,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            !scene.registry.held_feed_is_healthy_duplicate(&plain_input),
            "an S1Only-held key without a grant still re-offers"
        );
        // The trap: S1Only plus a held late grant reads held, yet the
        // key upgrades, so it is not a healthy duplicate.
        let late_key = scene.key(3);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(late_key.clone(), scene.caller));
        scene.registry.publish();
        assert!(
            scene
                .registry
                .install_joint_receipt(late_key.clone(), birth_receipt()),
            "the late grant installs"
        );
        let late_input = AdmittedInstanceCall::scripted(
            late_key,
            scene.caller,
            3,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            scene.registry.held_feed_is_not_s1only(&late_input),
            "the held grant flips the S1Only read"
        );
        assert!(
            !scene.registry.held_feed_is_healthy_duplicate(&late_input),
            "an upgrade-eligible birth re-offers"
        );
        // A Joint-held key is the only final duplicate.
        let joint_key = scene.key(4);
        assert!(
            scene
                .registry
                .install_joint_receipt(joint_key.clone(), birth_receipt()),
            "the twin grant installs"
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
        scene.registry.publish();
        let joint_input = AdmittedInstanceCall::scripted(
            joint_key,
            scene.caller,
            4,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            scene.registry.held_feed_is_healthy_duplicate(&joint_input),
            "a Joint-held key is a healthy duplicate"
        );
    }

    /// Without a linked journal the observations read unavailable with
    /// `journal_unavailable`; linked without births keeps 0.6.0's
    /// `bootstrap_unavailable`. Status stays unavailable either way.
    #[test]
    fn reason_is_journal_unavailable_without_linked_journal() {
        use crate::key_operation_projection::{
            ObjectObservations, ObsStatus, object_observations_json,
        };
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(false);
        let observations = scene.registry.joint_observations(7);
        assert_eq!(observations.status, ObsStatus::Unavailable);
        assert_eq!(observations.reason, "journal_unavailable");
        assert!(observations.key_operations.is_empty());
        let json = object_observations_json(&observations);
        assert_eq!(json["status"], "unavailable");
        assert_eq!(json["reason"], "journal_unavailable");
        scene.registry.note_journal_linked(true);
        let linked = scene.registry.joint_observations(8);
        assert_eq!(linked.status, ObsStatus::Unavailable);
        assert_eq!(
            linked.reason, "bootstrap_unavailable",
            "linked without births keeps its 0.6.0 meaning"
        );
        let _ = ObjectObservations::unavailable(0, "journal_unavailable");
    }

    /// The commit entry takes its linkage from the derived `linked`
    /// flag, never a literal: the unlinked arm must stay honest if
    /// the branch condition ever moves.
    #[test]
    fn joint_observations_commit_derives_linkage_without_literals() {
        let production = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/discovery/caller_registry/instance_input.rs"
        ))
        .split_once("fn joint_observations(")
        .unwrap()
        .1
        .split_once("\n    }\n")
        .unwrap()
        .0;
        assert!(
            production.contains("commit_with_journal_linked("),
            "the commit entry is pinned: {production}"
        );
        assert!(
            !production.contains("false"),
            "linkage derives from the linked flag, not a literal: {production}"
        );
    }

    /// The birth-capacity latch names the first `Capacity` arm and
    /// freezes its table sizes: a later refusal at new sizes must
    /// not overwrite it. Diagnostics only; the errors are unchanged.
    #[test]
    fn birth_capacity_latch_freezes_first_arm() {
        let mut scene = UnlinkedScene::new();
        assert!(scene.registry.first_birth_capacity().is_none());
        scene.registry.reference_instance_limit(1);
        scene.register(0);
        // Stage a second key without draining: the one record fills
        // the limit, so the new row cannot fit.
        let key1 = scene.key(1);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key1.clone(), scene.caller));
        let input1 = AdmittedInstanceCall::scripted(key1, scene.caller, 1, s1_call("C_Sign", 0, 0));
        assert!(matches!(
            scene.registry.reserve_admitted_joint_receipt(&input1),
            Err(JointReceiptInstallRefusal::Capacity)
        ));
        let latched = scene
            .registry
            .first_birth_capacity()
            .expect("fits refusal latches");
        assert_eq!(latched.arm, "fits");
        assert_eq!(
            (latched.records, latched.grants, latched.negatives),
            (1, 0, 0)
        );
        // A second refusal at new sizes keeps the first snapshot.
        scene.registry.reference_instance_limit(2);
        scene.register(1);
        let key2 = scene.key(2);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key2.clone(), scene.caller));
        let input2 = AdmittedInstanceCall::scripted(key2, scene.caller, 2, s1_call("C_Sign", 0, 0));
        assert!(matches!(
            scene.registry.reserve_admitted_joint_receipt(&input2),
            Err(JointReceiptInstallRefusal::Capacity)
        ));
        let kept = scene.registry.first_birth_capacity().expect("latch sticks");
        assert_eq!(kept.arm, "fits");
        assert_eq!((kept.records, kept.grants, kept.negatives), (1, 0, 0));
    }

    /// P6 wall: eight staged junk rows ahead of one genuine row
    /// must not wall the genuine birth's fits assignment.
    /// Scaled-down wall (limit 8, genuine ninth): same code path
    /// as the live 4095-row wall. The drain fate per flavor is
    /// pinned to document the accounting: bound churn mints
    /// (real cap); drain-refused flavors (unbound caller,
    /// unidentified module, zero cookie, caller-mismatched
    /// re-registration, negative-blocked scope) must neither
    /// mint nor consume a genuine row's slot.
    #[test]
    fn p6_genuine_birth_behind_churn_still_registers() {
        #[derive(Clone, Copy)]
        enum Flavor {
            BoundChurn,
            UnboundCaller,
            UnidentifiedModule,
            CookieZero,
            CallerMismatch,
            NegativeBlocked,
        }
        impl Flavor {
            fn name(self) -> &'static str {
                match self {
                    Self::BoundChurn => "bound_churn",
                    Self::UnboundCaller => "unbound_caller",
                    Self::UnidentifiedModule => "unidentified_module",
                    Self::CookieZero => "cookie_zero",
                    Self::CallerMismatch => "caller_mismatch",
                    Self::NegativeBlocked => "negative_blocked",
                }
            }
            fn junk(self, scene: &UnlinkedScene, i: u64) -> (InstanceKey, CallerId) {
                let image = |task_cookie| ImageIdentity {
                    task_cookie,
                    exec_id: 1,
                };
                match self {
                    Self::BoundChurn => (
                        InstanceKey::scripted(
                            scene.domain,
                            image(777),
                            InstanceId::from_raw(i),
                            scene.module.clone(),
                        ),
                        scene.caller,
                    ),
                    Self::UnboundCaller => (
                        InstanceKey::scripted(
                            scene.domain,
                            image(777),
                            InstanceId::from_raw(1000 + i),
                            scene.module.clone(),
                        ),
                        CallerId(99),
                    ),
                    Self::UnidentifiedModule => (
                        InstanceKey::scripted(
                            scene.domain,
                            image(777),
                            InstanceId::from_raw(2000 + i),
                            ModuleKey::Unidentified {
                                path: format!("/junk/{i}"),
                            },
                        ),
                        scene.caller,
                    ),
                    Self::CookieZero => (
                        InstanceKey::scripted(
                            scene.domain,
                            image(0),
                            InstanceId::from_raw(3000 + i),
                            scene.module.clone(),
                        ),
                        scene.caller,
                    ),
                    // Same keys the setup pre-minted, re-staged
                    // under a stranger: bound and edged, but the
                    // drain refuses the caller mismatch.
                    Self::CallerMismatch => (
                        InstanceKey::scripted(
                            scene.domain,
                            image(777),
                            InstanceId::from_raw(4000 + i),
                            scene.module.clone(),
                        ),
                        CallerId(99),
                    ),
                    // Bound and edged like churn, but the setup's
                    // negative blocks the whole cookie scope.
                    Self::NegativeBlocked => (
                        InstanceKey::scripted(
                            scene.domain,
                            image(777),
                            InstanceId::from_raw(5000 + i),
                            scene.module.clone(),
                        ),
                        scene.caller,
                    ),
                }
            }
            /// Flavor setup before staging: limit, edges, records,
            /// negatives. Returns the expected record count after
            /// the final drain.
            fn setup(self, scene: &mut UnlinkedScene) -> usize {
                match self {
                    Self::CallerMismatch => {
                        scene.registry.reference_instance_limit(16);
                        scene
                            .registry
                            .scripted_module_edge(scene.module.clone(), CallerId(99));
                        // Pre-mint the junk keys under the genuine
                        // caller, so the staged rows hit by_key
                        // with a mismatched caller.
                        for i in 0..8u64 {
                            let (key, _) = self.junk(scene, i);
                            scene
                                .registry
                                .note_instance(AdmittedInstance::scripted(key, scene.caller));
                        }
                        scene.registry.publish();
                        9
                    }
                    Self::NegativeBlocked => {
                        scene.registry.reference_instance_limit(8);
                        let module = scene
                            .registry
                            .scripted_module_edge(scene.module.clone(), scene.caller);
                        scene
                            .registry
                            .instance_state
                            .negatives
                            .push(NegativeRecord {
                                domain: scene.domain,
                                cookie: 777,
                                exec: 0,
                                router: 0,
                                module,
                                barrier: 0,
                                reasons: 0,
                                kind: NegativeKind::Task,
                                retirement: Some(InstanceReason::InstanceRetired),
                                authority_exhausted: false,
                            });
                        1
                    }
                    Self::BoundChurn => {
                        scene.registry.reference_instance_limit(8);
                        8
                    }
                    _ => {
                        scene.registry.reference_instance_limit(8);
                        1
                    }
                }
            }
        }
        for flavor in [
            Flavor::BoundChurn,
            Flavor::UnboundCaller,
            Flavor::UnidentifiedModule,
            Flavor::CookieZero,
            Flavor::CallerMismatch,
            Flavor::NegativeBlocked,
        ] {
            let name = flavor.name();
            let mut scene = UnlinkedScene::new();
            let expected_records = flavor.setup(&mut scene);
            for i in 0..8u64 {
                let (key, caller) = flavor.junk(&scene, i);
                scene
                    .registry
                    .note_instance(AdmittedInstance::scripted(key, caller));
            }
            let genuine = InstanceKey::scripted(
                scene.domain,
                ImageIdentity {
                    task_cookie: 999,
                    exec_id: 1,
                },
                InstanceId::from_raw(99999),
                scene.module.clone(),
            );
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(genuine.clone(), scene.caller));
            let input = AdmittedInstanceCall::scripted(
                genuine,
                scene.caller,
                1,
                s1_call("C_Sign", RV_OK, MECHANISM),
            );
            // The wall bites in position() (fits assignment), which
            // needs no origin; the full reserve path also demands a
            // collected origin that scripted inputs cannot carry.
            let mut plan = scene
                .registry
                .joint_registration_plan()
                .expect("plan builds");
            let window = JointRegistrationWindow {
                start: 0,
                end: plan.staged_len,
            };
            let fit = plan.position(&input, &window);
            if name == "bound_churn" {
                // Control: eight bound rows are a real cap; the
                // genuine ninth stays refused (over-commit
                // prevention preserved).
                assert!(
                    matches!(fit, Err(JointReceiptInstallRefusal::Capacity)),
                    "{name}: real cap still refuses"
                );
            } else {
                match fit {
                    Ok(_) => {}
                    Err(refusal) => {
                        panic!("{name}: genuine birth behind churn must fit, got {refusal:?}")
                    }
                }
            }
            drop(plan);
            scene.registry.publish();
            let records = scene.registry.instance_state.records.len();
            // Bound churn mints (real cap); every drain-refused
            // flavor leaves only mintable rows as records.
            assert_eq!(records, expected_records, "{name}: drain fate");
        }
    }

    /// Shared lattice, boundary arm: a registration whose boundary
    /// names a foreign domain refuses instead of minting, through
    /// the same decision the drain and the eviction predicate
    /// share. Dropping the arm mints the skewed row.
    #[test]
    fn registration_lattice_refuses_foreign_domain_boundary() {
        let mut scene = UnlinkedScene::new();
        let foreign = NativeDomainId::try_mint().expect("second domain");
        let key = scene.key(1);
        scene.registry.note_instance(super::registration(
            key,
            scene.caller,
            0,
            Some(super::position(foreign, 1)),
        ));
        scene.registry.publish();
        assert!(
            scene.registry.instance_state.records.is_empty(),
            "a foreign-domain boundary mints nothing"
        );
        assert!(
            scene.registry.registration_refused(scene.caller),
            "the refusal is marked"
        );
        assert!(
            scene
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.reason == "instance_unproven"),
            "the refusal names its reason"
        );
    }

    /// Shared lattice, held-mismatch arm: re-staging a held key
    /// under a different (edged) caller refuses instead of
    /// updating. Dropping the arm updates another caller's row.
    #[test]
    fn registration_lattice_refuses_caller_mismatched_reregistration() {
        let mut scene = UnlinkedScene::new();
        let stranger = CallerId(99);
        let _ = scene
            .registry
            .scripted_module_edge(scene.module.clone(), stranger);
        let (key, _) = scene.register(1);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key, stranger));
        scene.registry.publish();
        assert_eq!(
            scene.registry.instance_state.records.len(),
            1,
            "a mismatched re-registration mints nothing"
        );
        assert!(
            scene.registry.registration_refused(stranger),
            "the refusal is marked"
        );
        assert!(
            scene
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.reason == "caller_unbound"),
            "the refusal names its reason"
        );
    }

    /// Shared lattice, held-retired arm: re-staging a retired row
    /// refuses instead of reviving it. The row retires through the
    /// production invalidation (no retained negative shadows the
    /// arm); dropping the arm updates the dead row.
    #[test]
    fn registration_lattice_refuses_retired_row_reregistration() {
        let mut scene = UnlinkedScene::new();
        let (key, id) = scene.register(1);
        scene
            .registry
            .invalidate_instance(id, None, InstanceReason::InstanceRetired, true, None);
        assert_eq!(
            scene.registry.instance_lifecycle_for_test(id),
            Some(InstanceLifecycle::Retired),
            "the row retired"
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key, scene.caller));
        scene.registry.publish();
        assert_eq!(
            scene.registry.instance_state.records.len(),
            1,
            "a retired re-registration mints nothing"
        );
        assert!(
            scene.registry.registration_refused(scene.caller),
            "the refusal is marked"
        );
        assert!(
            scene
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.reason == "instance_retired"),
            "the refusal names its reason"
        );
    }

    /// Shared lattice, id-overflow arm: a spent id space refuses a
    /// fresh key. Dropping the arm accepts into identifier
    /// exhaustion.
    #[test]
    fn registration_lattice_refuses_next_id_overflow() {
        let mut scene = UnlinkedScene::new();
        scene.registry.instance_state.next_id = u32::MAX;
        let outcome = scene.registry.registration_decision(
            RegistrationKey::Fresh {
                domain: scene.domain,
                image: ImageIdentity {
                    task_cookie: 101,
                    exec_id: 1,
                },
            },
            &scene.module,
            scene.caller,
            None,
            None,
        );
        assert!(
            matches!(
                outcome,
                RegistrationOutcome::Refuse(RegistrationRefusal::NextIdOverflow { .. })
            ),
            "a spent id space refuses"
        );
    }

    /// The drain's overflow arm keeps its side effects through the
    /// shared lattice: the overflowing registration latches global
    /// identity exhaustion, invalidates every row uncertain, flags
    /// each row exhausted, and names the refusal — minting nothing.
    /// Dropping the invalidation leaves rows observed and unflagged.
    #[test]
    fn registration_drain_overflow_latches_exhaustion_and_invalidates_rows() {
        let mut scene = UnlinkedScene::new();
        let (_, id0) = scene.register(1);
        scene.registry.instance_state.next_id = u32::MAX;
        let key = scene.key(2);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key, scene.caller));
        scene.registry.publish();
        assert!(
            scene.registry.instance_state.identity_exhausted,
            "the overflow latches identity exhaustion"
        );
        assert_eq!(
            scene.registry.instance_state.records.len(),
            1,
            "the overflowing registration mints nothing"
        );
        assert_eq!(
            scene.registry.instance_lifecycle_for_test(id0),
            Some(InstanceLifecycle::Uncertain),
            "rows invalidate uncertain"
        );
        assert!(
            scene.registry.instance_state.semantics[&id0].authority_exhausted,
            "rows flag exhausted"
        );
        assert!(
            scene
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.reason == "authority_exhausted"),
            "the refusal names its reason"
        );
    }

    /// A sighting's coverage registered the instance with no birth
    /// (S1Only, untouched); the birth that arrives with its first call
    /// selects Joint. The replay frontier stays in the H0 position
    /// space: the selection never fences it with the journal-scale
    /// cut (41).
    #[test]
    fn untouched_s1only_registration_selects_joint_on_later_valid_grant() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        let (_, id) = scene.register(1);
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only),
            "registration without a birth stays S1Only"
        );
        assert_eq!(scene.registry.joint_feeds(), 0);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
            "the first-call birth's grant installs"
        );
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::Joint),
            "the untouched feed selects Joint"
        );
        assert_eq!(scene.registry.joint_feeds(), 1);
        assert_eq!(
            scene.registry.feed_frontier_for_test(id),
            Some(0),
            "the frontier is not fenced with a journal cut"
        );
        assert!(
            scene
                .registry
                .joint_feed_targets()
                .any(|target| target.id() == id),
            "the selected feed is a Joint target"
        );
        // Scripted calls here have no H8 owner and fall back direct, so
        // the post-birth staging itself is pinned at the staging seam
        // (key_operation_tests: an upgrade with a journal-scale cut
        // still stages H0 position 1).
    }

    /// Proof safety twin: once the instance returned a call S1-direct,
    /// a later birth must not select Joint (that call predates it and
    /// was never journaled under a Joint feed). The feed stays S1Only,
    /// the call stays counted once as not attributed, and the refused
    /// birth is named.
    #[test]
    fn touched_s1only_registration_refuses_later_grant_with_named_gap() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        let (_, id) = scene.register(1);
        scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
        scene.registry.publish();
        let unattributed_before = scene.registry.joint_observations(1).unattributed;
        assert!(
            unattributed_before
                .iter()
                .any(|row| row.reason == "started_before_attach" && row.count == 1),
            "the pre-birth call counts once: {unattributed_before:?}"
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
            "the late grant installs"
        );
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only),
            "a touched feed never selects Joint late"
        );
        assert_eq!(scene.registry.joint_feeds(), 0);
        scene.registry.publish();
        assert!(
            scene.registry.gaps().iter().any(|gap| gap.subject
                == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                && gap.reason == "joint_birth_after_calls"),
            "the refused late birth is named: {:?}",
            scene.registry.gaps()
        );
        let unattributed_after = scene.registry.joint_observations(2).unattributed;
        assert!(
            unattributed_after
                .iter()
                .any(|row| row.reason == "started_before_attach" && row.count == 1),
            "the pre-birth call still counts exactly once: {unattributed_after:?}"
        );
    }

    /// Reason twin: an untouched registration invalidated by a barrier
    /// loss (zero calls) refuses the late grant too, and the gap names
    /// the loss, not calls before the birth.
    #[test]
    fn invalidated_untouched_registration_names_its_actual_blocker() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        let (_, id) = scene.register(1);
        scene
            .registry
            .note_instance_semantic_loss(InstanceSemanticLoss {
                scope: InstanceScope::Exact(key.clone()),
                position: Some(SemanticPosition {
                    domain: key.domain,
                    ordinal: 1,
                }),
                reason: InstanceReason::SemanticLoss,
            });
        scene.registry.publish();
        assert_eq!(
            scene.registry.instance_state.records[&id].state,
            InstanceLifecycle::Uncertain,
            "the barrier loss invalidates the untouched instance"
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
            "the late grant installs"
        );
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only),
            "an invalidated instance never selects Joint late"
        );
        scene.registry.publish();
        let reasons: Vec<_> = scene
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT)
            .map(|gap| gap.reason.clone())
            .collect();
        assert_eq!(
            reasons,
            ["joint_birth_semantic_loss"],
            "the refused birth names the loss, not calls: {:?}",
            scene.registry.gaps()
        );
    }

    /// The first original of an untouched S1Only registration that
    /// holds this pass's grant is not an S1Only journal subject (its
    /// disposal would refuse the very key the late Joint feed seals),
    /// exactly as for an unregistered key with a grant. Without the
    /// grant, or once touched, it stays an S1Only subject.
    #[test]
    fn late_grant_original_is_not_an_s1only_subject_until_touched() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        let (_, _id) = scene.register(1);
        let call = |ordinal| {
            AdmittedInstanceCall::scripted(
                key.clone(),
                scene.caller,
                ordinal,
                s1_call("C_Sign", RV_OK, MECHANISM),
            )
        };
        assert!(
            scene.registry.admitted_feed_is_s1only(&call(1)),
            "control: an S1Only registration without a grant is an S1Only subject"
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
            "the late grant installs"
        );
        assert!(
            !scene.registry.admitted_feed_is_s1only(&call(1)),
            "an untouched registration holding a grant is not an S1Only subject"
        );
        scene.registry.publish();

        let mut touched = UnlinkedScene::new();
        touched.registry.note_journal_linked(true);
        let key = touched.key(1);
        touched.register(1);
        touched.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
        touched.registry.publish();
        touched
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), touched.caller));
        assert!(
            touched
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41))
        );
        assert!(
            touched
                .registry
                .admitted_feed_is_s1only(&AdmittedInstanceCall::scripted(
                    key.clone(),
                    touched.caller,
                    2,
                    s1_call("C_Sign", RV_OK, MECHANISM),
                )),
            "a touched registration stays an S1Only subject despite a grant"
        );
    }

    /// A voided feed's original staged in the pass whose grant the
    /// reseed will accept is not an S1-only subject: disposing it would
    /// refuse the very key the reseed seals (live, every post-void
    /// reseed died DomainTainted on its own traffic). Each reseed gate
    /// alone keeps the original an S1-only subject: no grant, a grant
    /// below the void fence, or an unhealthy session.
    #[test]
    fn reseed_grant_original_is_not_an_s1only_subject() {
        // One domain: every grant re-scripts the same proof at a later
        // cut, so only the gate under test can refuse the reseed.
        let base = birth_receipt_with_cut(41);
        let at = |cut| {
            BootstrapReceipt::scripted(base.proof(), base.birth(), cut, base.closure_generation())
        };
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        let (_, id) = scene.register(1);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(scene.registry.install_joint_receipt(key.clone(), at(41)));
        scene.registry.publish();
        assert_eq!(scene.registry.feed_mode_for_test(id), Some(FeedMode::Joint));
        scene.registry.pose_void_ended_feed_for_test(&key, 50);
        let caller = scene.caller;
        let call = |ordinal| {
            AdmittedInstanceCall::scripted(
                key.clone(),
                caller,
                ordinal,
                s1_call("C_Sign", RV_OK, MECHANISM),
            )
        };
        assert!(
            scene.registry.admitted_feed_is_s1only(&call(60)),
            "control: a voided feed without a grant stages S1-only subjects"
        );

        let reoffer = |scene: &mut UnlinkedScene, cut| {
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(key.clone(), caller));
            assert!(scene.registry.install_joint_receipt(key.clone(), at(cut)));
        };
        reoffer(&mut scene, 45);
        assert!(
            scene.registry.admitted_feed_is_s1only(&call(60)),
            "a below-fence grant will not reseed: the original stays a subject"
        );
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only)
        );

        scene.registry.pose_session_unhealthy_for_test();
        reoffer(&mut scene, 60);
        assert!(
            scene.registry.admitted_feed_is_s1only(&call(61)),
            "an unhealthy session will not reseed: the original stays a subject"
        );
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only)
        );

        let mut healthy = UnlinkedScene::new();
        healthy.registry.note_journal_linked(true);
        let key = healthy.key(1);
        let (_, id) = healthy.register(1);
        healthy
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), healthy.caller));
        assert!(healthy.registry.install_joint_receipt(key.clone(), at(41)));
        healthy.registry.publish();
        healthy.registry.pose_void_ended_feed_for_test(&key, 50);
        healthy
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), healthy.caller));
        assert!(healthy.registry.install_joint_receipt(key.clone(), at(60)));
        assert!(
            !healthy
                .registry
                .admitted_feed_is_s1only(&AdmittedInstanceCall::scripted(
                    key.clone(),
                    healthy.caller,
                    61,
                    s1_call("C_Sign", RV_OK, MECHANISM),
                )),
            "the reseed pass's original belongs to the reseeded segment"
        );
        healthy.registry.publish();
        assert_eq!(
            healthy.registry.feed_mode_for_test(id),
            Some(FeedMode::Joint),
            "the predicted reseed is the one the birth applies"
        );
    }

    /// Grant plus an exempted original that the drain then refuses:
    /// the loss staged before the re-registration invalidates the
    /// untouched instance, so the upgrade refuses with a named gap,
    /// the exempted call still counts once via S1Only, the lane never
    /// trips the watchdog, and a second call still progresses.
    #[test]
    fn late_grant_exempted_original_refused_at_drain_counts_once() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        let (_, id) = scene.register(1);
        scene
            .registry
            .note_instance_semantic_loss(InstanceSemanticLoss {
                scope: InstanceScope::Exact(key.clone()),
                position: Some(SemanticPosition {
                    domain: key.domain,
                    ordinal: 1,
                }),
                reason: InstanceReason::SemanticLoss,
            });
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
            "the late grant installs"
        );
        let first = AdmittedInstanceCall::scripted(
            key.clone(),
            scene.caller,
            2,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            !scene.registry.admitted_feed_is_s1only(&first),
            "the first original is exempted while the grant is held"
        );
        scene.registry.observe_instance_semantic(first);
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only),
            "the invalidated feed never selects Joint late"
        );
        scene.registry.publish();
        assert!(
            scene.registry.gaps().iter().any(|gap| gap.subject
                == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                && gap.reason == "joint_birth_semantic_loss"),
            "the refused birth names the loss: {:?}",
            scene.registry.gaps()
        );
        let observations = scene.registry.joint_observations(2);
        assert!(
            observations
                .unattributed
                .iter()
                .any(|row| row.reason == "started_before_attach" && row.count == 1),
            "the exempted call counts exactly once: {:?}",
            observations.unattributed
        );
        assert!(
            !observations
                .unattributed
                .iter()
                .any(|row| row.reason == "watchdog_no_progress"),
            "no watchdog trip: {:?}",
            observations.unattributed
        );
        let record = scene
            .registry
            .instance_semantic_edges()
            .find(|record| record.id == id)
            .expect("edge retained");
        assert!(
            !record.feed.watchdog_tripped(),
            "the lane keeps progressing"
        );
        scene
            .registry
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key.clone(),
                scene.caller,
                3,
                s1_call("C_Sign", RV_OK, MECHANISM),
            ));
        scene.registry.publish();
        let later = scene.registry.joint_observations(3);
        assert!(
            later
                .unattributed
                .iter()
                .any(|row| row.reason == "started_before_attach" && row.count == 2),
            "a second call still progresses: {:?}",
            later.unattributed
        );
    }

    /// A filtered late grant for an already-registered key must name a
    /// gap: the exempted original was neither disposed as S1Only nor
    /// consumed by a Joint feed, so silence would drop the birth.
    /// The call still counts once and the lane never trips.
    #[test]
    fn filtered_late_grant_for_registered_key_names_gap_and_counts_once() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        let (_, id) = scene.register(1);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
            "the late grant installs"
        );
        {
            let grant = scene
                .registry
                .joint_grants
                .get_mut(&key)
                .expect("grant installed");
            grant.origin = Some(CollectedCallOrigin::scripted(999));
            grant.registration = Some(0);
        }
        let first = AdmittedInstanceCall::scripted(
            key.clone(),
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            !scene.registry.admitted_feed_is_s1only(&first),
            "the first original is exempted while the grant is held"
        );
        scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only),
            "a filtered grant never selects Joint"
        );
        scene.registry.publish();
        assert!(
            scene.registry.gaps().iter().any(|gap| gap.subject
                == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                && gap.reason == "joint_birth_original_mismatch"),
            "the filtered birth is named: {:?}",
            scene.registry.gaps()
        );
        let observations = scene.registry.joint_observations(2);
        assert!(
            observations
                .unattributed
                .iter()
                .any(|row| row.reason == "started_before_attach" && row.count == 1),
            "the exempted call counts exactly once: {:?}",
            observations.unattributed
        );
        assert!(
            !observations
                .unattributed
                .iter()
                .any(|row| row.reason == "watchdog_no_progress"),
            "no watchdog trip: {:?}",
            observations.unattributed
        );
        scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
        scene.registry.publish();
        let later = scene.registry.joint_observations(3);
        assert!(
            later
                .unattributed
                .iter()
                .any(|row| row.reason == "started_before_attach" && row.count == 2),
            "a second call still progresses: {:?}",
            later.unattributed
        );
    }

    /// The upgrade needs a linked journal: on an unlinked lane the
    /// retry grant routes through the backstop, discloses once, and
    /// the feed stays S1Only.
    #[test]
    fn retry_upgrade_refused_on_unlinked_attachment() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(false);
        let key = scene.key(1);
        let (_, id) = scene.register(1);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
            "the retry grant installs"
        );
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only),
            "no upgrade without a linked journal"
        );
        assert_eq!(scene.registry.joint_feeds(), 0);
        assert_eq!(scene.registry.joint_backstop_routed(), 1);
    }

    /// A retry grant against an already-Joint feed changes nothing:
    /// no second feed is counted and the mode never flaps.
    #[test]
    fn retry_grant_against_joint_feed_changes_nothing() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(7)),
            "the first grant installs"
        );
        let (_, id) = scene.register(1);
        assert_eq!(scene.registry.feed_mode_for_test(id), Some(FeedMode::Joint));
        assert_eq!(scene.registry.joint_feeds(), 1);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
            "the retry grant installs"
        );
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::Joint),
            "a Joint feed never reflaps"
        );
        assert_eq!(scene.registry.joint_feeds(), 1, "no second feed counted");
        assert_eq!(
            scene.registry.feed_frontier_for_test(id),
            Some(0),
            "the first birth keeps its frontier"
        );
    }

    /// A watchdog-tripped feed never upgrades: the lane is held for
    /// exit and no seal will settle again.
    #[test]
    fn retry_upgrade_refused_after_watchdog_trip() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        let (_, id) = scene.register(1);
        scene.registry.note_joint_watchdog_trip();
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
            "the retry grant installs"
        );
        scene.registry.publish();
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only),
            "a tripped feed never upgrades"
        );
        assert_eq!(scene.registry.joint_feeds(), 0);
    }

    /// The fits gate admits a birth retry for a pristine registered
    /// key: the row consumes no new slot (its record already holds
    /// one), so the retry path reaches the installer instead of
    /// refusing Capacity.
    #[test]
    fn birth_retry_for_pristine_registered_key_passes_fits() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        scene.register(1);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        let input = AdmittedInstanceCall::scripted(
            key,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        assert!(
            plan.position(&input, &window).is_ok(),
            "a pristine registered row fits its retry"
        );
    }

    /// ...and a registered key that already returned a call refuses
    /// at the fits gate: its late birth could never select Joint.
    #[test]
    fn birth_retry_for_touched_registered_key_stays_capacity() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        scene.register(1);
        scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
        scene.registry.publish();
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        let input = AdmittedInstanceCall::scripted(
            key,
            scene.caller,
            2,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        assert!(
            matches!(
                plan.position(&input, &window),
                Err(JointReceiptInstallRefusal::Capacity)
            ),
            "a touched row still refuses Capacity"
        );
    }

    /// ...while a watchdog-tripped registered key still refuses at
    /// the fits gate: no grant is reserved for a feed that can
    /// never consume it.
    #[test]
    fn birth_retry_for_tripped_registered_key_stays_capacity() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(true);
        let key = scene.key(1);
        scene.register(1);
        scene.registry.note_joint_watchdog_trip();
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        let input = AdmittedInstanceCall::scripted(
            key,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        assert!(
            matches!(
                plan.position(&input, &window),
                Err(JointReceiptInstallRefusal::Capacity)
            ),
            "a tripped row still refuses Capacity"
        );
    }

    /// First-quantum wall: the genuine caller's module and edge
    /// exist only as a staged `NoteMapping` ahead of its staged
    /// registration (the census stages both; the drain applies
    /// the mapping first). The fits priority must see that staged
    /// mapping, or the genuine row sorts with the unbound churn
    /// by registration order and a full staging window refuses
    /// its birth on an otherwise idle registry.
    #[test]
    fn genuine_birth_with_only_staged_mapping_still_fits() {
        use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
        let mut scene = UnlinkedScene::new();
        scene.registry.reference_instance_limit(8);
        for i in 0..8u64 {
            let junk = InstanceKey::scripted(
                scene.domain,
                ImageIdentity {
                    task_cookie: 777,
                    exec_id: 1,
                },
                InstanceId::from_raw(1000 + i),
                scene.module.clone(),
            );
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(junk, CallerId(99)));
        }
        let genuine_caller = CallerId(8);
        let genuine_module = ModuleKey::Physical {
            dev_major: 9,
            dev_minor: 9,
            ino: 99,
            sha256: None,
        };
        scene.registry.note_mapping(
            genuine_caller,
            4242,
            ModuleInfo {
                path: "/genuine/driver.so".into(),
                key: genuine_module.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: None,
                admission: AdmissionState::Admitted,
                admission_class: None,
                admission_endpoints: None,
                admission_reasons: Vec::new(),
            },
            1,
        );
        let genuine = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 999,
                exec_id: 1,
            },
            InstanceId::from_raw(99999),
            genuine_module,
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(genuine.clone(), genuine_caller));
        let input = AdmittedInstanceCall::scripted(
            genuine,
            genuine_caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        let fit = plan.position(&input, &window);
        assert!(
            fit.is_ok(),
            "genuine birth behind churn with a staged mapping must fit, got {fit:?}"
        );
        drop(plan);
        scene.registry.publish();
        assert_eq!(
            scene.registry.instance_state.records.len(),
            1,
            "the drain mints only the genuine row"
        );
    }

    /// Ordering twin for the staged-mapping priority: a staged-only
    /// row blocked by a module-independent retained negative keeps
    /// no priority. Domain/Task/Image match without the module id,
    /// so the drain refuses the row and the mirror must sort it
    /// with the churn; Module/Exact name a drained module id a
    /// staged-only module cannot have yet (ids are never reused),
    /// so they grant priority as before. Every kind asserts its
    /// fits verdict and its drain fate.
    #[test]
    fn staged_only_row_with_module_independent_negative_keeps_no_priority() {
        use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
        // (kind, cookie, exec, router, blocked): the Module/Exact
        // negatives match on every field but the module id, so a
        // fits verdict pins the module exclusion precisely.
        for (kind, cookie, exec, router, blocked) in [
            (NegativeKind::Domain, 0, 0, 0, true),
            (NegativeKind::Task, 999, 0, 0, true),
            (NegativeKind::Image, 999, 1, 0, true),
            (NegativeKind::Module, 999, 1, 0, false),
            (NegativeKind::Exact, 999, 1, 99999, false),
        ] {
            let mut scene = UnlinkedScene::new();
            scene.registry.reference_instance_limit(1);
            let module = scene
                .registry
                .scripted_module_edge(scene.module.clone(), scene.caller);
            let junk = InstanceKey::scripted(
                scene.domain,
                ImageIdentity {
                    task_cookie: 777,
                    exec_id: 1,
                },
                InstanceId::from_raw(1000),
                scene.module.clone(),
            );
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(junk, CallerId(99)));
            let genuine_caller = CallerId(8);
            let genuine_module = ModuleKey::Physical {
                dev_major: 9,
                dev_minor: 9,
                ino: 99,
                sha256: None,
            };
            scene.registry.note_mapping(
                genuine_caller,
                4242,
                ModuleInfo {
                    path: "/genuine/driver.so".into(),
                    key: genuine_module.clone(),
                    double_loaded: false,
                    build_id: None,
                    identity_source: None,
                    admission: AdmissionState::Admitted,
                    admission_class: None,
                    admission_endpoints: None,
                    admission_reasons: Vec::new(),
                },
                1,
            );
            let genuine = InstanceKey::scripted(
                scene.domain,
                ImageIdentity {
                    task_cookie: 999,
                    exec_id: 1,
                },
                InstanceId::from_raw(99999),
                genuine_module,
            );
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(genuine.clone(), genuine_caller));
            scene
                .registry
                .instance_state
                .negatives
                .push(NegativeRecord {
                    domain: scene.domain,
                    cookie,
                    exec,
                    router,
                    module,
                    barrier: 0,
                    reasons: 0,
                    kind,
                    retirement: Some(InstanceReason::InstanceRetired),
                    authority_exhausted: false,
                });
            let input = AdmittedInstanceCall::scripted(
                genuine,
                genuine_caller,
                1,
                s1_call("C_Sign", RV_OK, MECHANISM),
            );
            let mut plan = scene
                .registry
                .joint_registration_plan()
                .expect("plan builds");
            let window = JointRegistrationWindow {
                start: 0,
                end: plan.staged_len,
            };
            let fit = plan.position(&input, &window);
            if blocked {
                assert!(
                    matches!(fit, Err(JointReceiptInstallRefusal::Capacity)),
                    "{kind:?}: a negative-blocked staged-only row keeps no priority, got {fit:?}"
                );
            } else {
                assert!(
                    fit.is_ok(),
                    "{kind:?}: a staged-only row no negative can name must fit, got {fit:?}"
                );
            }
            drop(plan);
            scene.registry.publish();
            assert_eq!(
                scene.registry.instance_state.records.len(),
                usize::from(!blocked),
                "{kind:?}: drain fate"
            );
        }
    }

    /// A birth offered for a touched key whose registration already
    /// drained refuses Capacity at the fits gate: its late birth
    /// could never select Joint, so no grant is reserved for it.
    /// (An untouched held key instead passes the gate: its first
    /// call's birth selects Joint in place. A Joint-held duplicate
    /// instead names AlreadySelected at the gate above and stays
    /// final.) No journal link: linkage must not change the fits
    /// verdict for a held key.
    #[test]
    fn held_touched_key_birth_position_refuses_capacity() {
        let mut scene = UnlinkedScene::new();
        scene.registry.note_journal_linked(false);
        let (key, _) = scene.register(0);
        scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
        scene.registry.publish();
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        let input = AdmittedInstanceCall::scripted(
            key,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        assert!(
            matches!(
                plan.position(&input, &window),
                Err(JointReceiptInstallRefusal::Capacity)
            ),
            "a touched held key refuses capacity, never selects late"
        );
    }

    /// A birth offered for a key already holding an installed Joint
    /// feed is a healthy duplicate: the production reserve path
    /// names it AlreadySelected exactly, never Capacity — a
    /// transient verdict would defer, re-offer and evict a feed
    /// that never failed. No capacity latch fires: nothing is
    /// full. (Touched S1Only-held keys still refuse Capacity at
    /// the fits gate, pinned beside this test.)
    #[test]
    fn held_joint_key_birth_reserve_names_already_selected() {
        let mut scene = UnlinkedScene::new();
        let receipt = birth_receipt();
        let joint_key = scene.key(3);
        assert!(
            scene
                .registry
                .install_joint_receipt(joint_key.clone(), receipt),
            "the grant installs"
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
        scene.registry.publish();
        assert_eq!(
            scene
                .registry
                .feed_mode_for_test(RegistryInstanceId::from_raw(0)),
            Some(FeedMode::Joint),
            "drained with a receipt on a linked journal"
        );
        assert_eq!(
            scene.registry.joint_feeds(),
            1,
            "the duplicate's feed is installed Joint"
        );
        // Stage the duplicate birth offer for the held key.
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
        let input = AdmittedInstanceCall::scripted(
            joint_key,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            scene.registry.held_feed_is_not_s1only(&input),
            "a Joint-held key is a healthy duplicate"
        );
        assert!(
            matches!(
                scene.registry.reserve_admitted_joint_receipt(&input),
                Err(JointReceiptInstallRefusal::AlreadySelected)
            ),
            "a Joint-held duplicate names its selected feed, never capacity"
        );
        assert!(
            scene.registry.first_birth_capacity().is_none(),
            "a final duplicate latches no capacity arm"
        );
    }

    /// The birth-capacity latch ignores drained refusals: a touched
    /// S1Only-held key refuses Capacity for drain state (it needs
    /// no slot), not for a full table, so it must not occupy the
    /// first-arm slot. A later genuinely over-limit birth still
    /// latches `fits` with its own table sizes.
    #[test]
    fn birth_capacity_latch_ignores_drained_refusals() {
        let mut scene = UnlinkedScene::new();
        let (key, _) = scene.register(0);
        scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
        scene.registry.publish();
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        let input = AdmittedInstanceCall::scripted(
            key,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            matches!(
                scene.registry.reserve_admitted_joint_receipt(&input),
                Err(JointReceiptInstallRefusal::Capacity)
            ),
            "a touched held key refuses capacity, never selects late"
        );
        assert!(
            scene.registry.first_birth_capacity().is_none(),
            "a drained refusal latches no capacity arm"
        );
        // A genuinely over-limit birth still latches.
        scene.registry.reference_instance_limit(1);
        let fresh = scene.key(1);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(fresh.clone(), scene.caller));
        let fresh_input = AdmittedInstanceCall::scripted(
            fresh,
            scene.caller,
            2,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        assert!(
            matches!(
                scene.registry.reserve_admitted_joint_receipt(&fresh_input),
                Err(JointReceiptInstallRefusal::Capacity)
            ),
            "an over-limit birth refuses capacity"
        );
        let latched = scene
            .registry
            .first_birth_capacity()
            .expect("a genuine wall latches");
        assert_eq!(latched.arm, "fits");
        assert_eq!(
            (latched.records, latched.grants, latched.negatives),
            (1, 0, 0)
        );
    }

    /// `position()` authority guards: a wrong caller, a window past
    /// the staged end, an unknown key and a first call from another
    /// caller all refuse SubjectMismatch before any fits or
    /// drain-state verdict. The matching control positions cleanly.
    #[test]
    fn joint_position_rejects_foreign_plan_inputs() {
        let mut scene = UnlinkedScene::new();
        let key = scene.key(1);
        let strange = scene.key(9);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        let good = AdmittedInstanceCall::scripted(
            key.clone(),
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let foreign = AdmittedInstanceCall::scripted(
            key,
            CallerId(99),
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let unknown = AdmittedInstanceCall::scripted(
            strange,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        assert!(
            plan.position(&good, &window).is_ok(),
            "the staged registration positions"
        );
        assert!(
            matches!(
                plan.position(&foreign, &window),
                Err(JointReceiptInstallRefusal::SubjectMismatch)
            ),
            "a wrong caller never positions"
        );
        let stale = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len + 1,
        };
        assert!(
            matches!(
                plan.position(&good, &stale),
                Err(JointReceiptInstallRefusal::SubjectMismatch)
            ),
            "a window past the staged end is stale"
        );
        assert!(
            matches!(
                plan.position(&unknown, &window),
                Err(JointReceiptInstallRefusal::SubjectMismatch)
            ),
            "an unstaged key never positions"
        );
        drop(plan);
        // A first call from another caller mismatches the staged row.
        let mut scene = UnlinkedScene::new();
        let key = scene.key(1);
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
        scene
            .registry
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key.clone(),
                CallerId(99),
                5,
                s1_call("C_Sign", RV_OK, MECHANISM),
            ));
        let input = AdmittedInstanceCall::scripted(
            key,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        assert!(
            matches!(
                plan.position(&input, &window),
                Err(JointReceiptInstallRefusal::SubjectMismatch)
            ),
            "a first call from another caller never positions"
        );
    }

    /// Ordering control for the staged-mapping priority: a
    /// mapping staged AFTER the genuine registration applies
    /// after it at the drain, so the row still cannot mint and
    /// keeps no priority.
    #[test]
    fn mapping_staged_after_registration_grants_no_priority() {
        use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
        let mut scene = UnlinkedScene::new();
        scene.registry.reference_instance_limit(8);
        for i in 0..8u64 {
            let junk = InstanceKey::scripted(
                scene.domain,
                ImageIdentity {
                    task_cookie: 777,
                    exec_id: 1,
                },
                InstanceId::from_raw(1000 + i),
                scene.module.clone(),
            );
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(junk, CallerId(99)));
        }
        let genuine_caller = CallerId(8);
        let genuine_module = ModuleKey::Physical {
            dev_major: 9,
            dev_minor: 9,
            ino: 99,
            sha256: None,
        };
        let genuine = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 999,
                exec_id: 1,
            },
            InstanceId::from_raw(99999),
            genuine_module.clone(),
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(genuine.clone(), genuine_caller));
        scene.registry.note_mapping(
            genuine_caller,
            4242,
            ModuleInfo {
                path: "/genuine/driver.so".into(),
                key: genuine_module,
                double_loaded: false,
                build_id: None,
                identity_source: None,
                admission: AdmissionState::Admitted,
                admission_class: None,
                admission_endpoints: None,
                admission_reasons: Vec::new(),
            },
            1,
        );
        let input = AdmittedInstanceCall::scripted(
            genuine,
            genuine_caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        assert!(
            matches!(
                plan.position(&input, &window),
                Err(JointReceiptInstallRefusal::Capacity)
            ),
            "a late mapping cannot mint the earlier registration at the drain"
        );
    }
}

#[cfg(test)]
mod joint_ending_reason_tests {
    use super::joint_seal_reason;
    use crate::semantics_objects::journal::JournalGap::{self, *};

    /// The seal-ending reasons are frozen snake_case labels for both H9
    /// classes; every gap has its own label.
    #[test]
    fn joint_seal_reasons_use_frozen_labels() {
        assert_eq!(
            joint_seal_reason(H3Loss, "history_loss"),
            "joint_seal_h3_loss_history_loss"
        );
        assert_eq!(
            joint_seal_reason(DomainEnded, "fallback"),
            "joint_seal_domain_ended_fallback"
        );
        assert_eq!(
            joint_seal_reason(ClosureStale, "fallback"),
            "joint_seal_closure_stale_fallback"
        );
        let all: [JournalGap; 24] = [
            FaultChanged,
            FaultUnreadable,
            FaultSaturated,
            Malformed,
            CounterUnprovable,
            ResourceUnavailable,
            H3Pending,
            H3Loss,
            AdapterInvalidated,
            DomainTainted,
            ImageTainted,
            FrontierRegression,
            BootstrapMismatch,
            BoundNotReady,
            ModelRefused,
            DomainEnded,
            ClosureStale,
            Stopped,
            DrainMismatch,
            H3Exhausted,
            Discarded,
            CutExhausted,
            ClaimUnmatched,
            IngestBreakLoss,
        ];
        let labels: std::collections::BTreeSet<_> = all.iter().map(|gap| gap.label()).collect();
        assert_eq!(labels.len(), all.len(), "labels are distinct");
        for label in labels {
            assert!(
                !label.is_empty()
                    && label.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'_'),
                "{label} is snake_case"
            );
        }
    }
}

#[cfg(test)]
mod pair_uniqueness_tests {
    use super::super::{CallerId, CallerRegistry, ModuleKey, RegistryLimits};
    use super::{AdmittedInstance, InstanceKey, RegistryInstanceId};
    use crate::attach::capture::NativeDomainId;
    use crate::discovery::instances::InstanceId;
    use p11scope_ebpf_common::ImageIdentity;

    struct PairScene {
        registry: CallerRegistry,
        domain: NativeDomainId,
        caller: CallerId,
        module: super::ModuleId,
        module_key: ModuleKey,
        next_router: u64,
        next_id: u32,
    }

    impl PairScene {
        fn new() -> Self {
            let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
            let domain = NativeDomainId::try_mint().expect("fresh domain");
            let caller = CallerId(7);
            let module_key = ModuleKey::Physical {
                dev_major: 1,
                dev_minor: 2,
                ino: 3,
                sha256: None,
            };
            let module = registry.scripted_module_edge(module_key.clone(), caller);
            Self {
                registry,
                domain,
                caller,
                module,
                module_key,
                next_router: 0,
                next_id: 0,
            }
        }

        fn register(&mut self, caller: CallerId) -> RegistryInstanceId {
            let router = self.next_router;
            self.next_router += 1;
            let key = InstanceKey::scripted(
                self.domain,
                ImageIdentity {
                    task_cookie: 100 + router,
                    exec_id: 1,
                },
                InstanceId::from_raw(router),
                self.module_key.clone(),
            );
            let id = RegistryInstanceId::from_raw(self.next_id);
            self.next_id += 1;
            self.registry
                .note_instance(AdmittedInstance::scripted(key, caller));
            self.registry.publish();
            assert!(
                self.registry.feed_mode_for_test(id).is_some(),
                "registration retains instance {id:?}"
            );
            id
        }
    }

    /// Keymeta Task 7 pair uniqueness (spec §17.5): the
    /// mutation-maintained pair map attaches exactly the proved
    /// instance — one member, never zero, never duplicates — and
    /// tracks registrations and departed folds exactly.
    #[test]
    fn instance_pair_unique_tracks_registrations_and_folds() {
        let mut scene = PairScene::new();
        assert_eq!(
            scene
                .registry
                .instance_pair_unique(scene.caller, scene.module),
            None,
            "no instances attach nothing"
        );
        let first = scene.register(scene.caller);
        assert_eq!(
            scene
                .registry
                .instance_pair_unique(scene.caller, scene.module),
            Some(first),
            "one instance attaches"
        );
        assert_eq!(
            scene
                .registry
                .instance_pair_unique(CallerId(12), scene.module),
            None,
            "other callers do not match"
        );
        let second = scene.register(scene.caller);
        assert_eq!(
            scene
                .registry
                .instance_pair_unique(scene.caller, scene.module),
            None,
            "two instances synthesize nothing"
        );
        scene.registry.take_instance_for_fold(first).unwrap();
        assert_eq!(
            scene
                .registry
                .instance_pair_unique(scene.caller, scene.module),
            Some(second),
            "the surviving member reattaches after a fold"
        );
        scene.registry.take_instance_for_fold(second).unwrap();
        assert_eq!(
            scene
                .registry
                .instance_pair_unique(scene.caller, scene.module),
            None,
            "a folded pair attaches nothing"
        );
    }

    /// Keymeta Task 7 pair uniqueness at scale (spec §17.5): a full
    /// 4096-instance table keeps every pair exact — the crowded
    /// pair attaches nothing, the lone unique pair attaches its own
    /// instance, and absent pairs attach nothing. Each query probes
    /// the pair map once; no query scans the table.
    #[test]
    fn instance_pair_unique_stays_exact_at_full_table() {
        let mut scene = PairScene::new();
        let other_caller = CallerId(9);
        scene
            .registry
            .scripted_module_edge(scene.module_key.clone(), other_caller);
        let lone = scene.register(other_caller);
        for _ in 0..4095 {
            scene.register(scene.caller);
        }
        assert_eq!(
            scene
                .registry
                .instance_pair_unique(scene.caller, scene.module),
            None,
            "a 4095-member pair attaches nothing"
        );
        assert_eq!(
            scene
                .registry
                .instance_pair_unique(other_caller, scene.module),
            Some(lone),
            "the lone unique pair attaches its instance"
        );
        assert_eq!(
            scene
                .registry
                .instance_pair_unique(CallerId(100_000), scene.module),
            None,
            "absent pairs attach nothing"
        );
    }
}

#[cfg(test)]
mod staged_disposal_gate_tests {
    use super::*;
    use crate::discovery::caller_registry::RegistryLimits;
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::StagingLedger;

    fn empty_record(id: RegistryInstanceId) -> InstanceSemanticRecord {
        InstanceSemanticRecord {
            id,
            caller: CallerId(1),
            module: ModuleId(1),
            api_returns: None,
            saturated: false,
            historical_only_returns: 0,
            boundary: None,
            last_reduced: None,
            reasons: BTreeSet::new(),
            lossy: false,
            semantics: None,
            authority_exhausted: false,
            feed: crate::semantics_key_use::JointStaging::select_s1_only(),
        }
    }

    /// Every disposal feed lookup charges before it reads: a zero
    /// unit poll performs no lookup, and the terminal empty lookup
    /// consumes its unit like any other visit.
    #[test]
    fn staged_disposal_terminal_lookup_consumes_its_unit() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        let id = RegistryInstanceId::from_raw(1);
        registry
            .instance_state
            .semantics
            .insert(id, empty_record(id));
        registry.start_staged_disposal();
        let (done, spent) = registry.poll_staged_disposal(&mut ledger, 0);
        assert_eq!((done, spent), (false, 0));
        assert_eq!(
            registry.test_disposal_reads_for_test(),
            0,
            "a zero-unit poll performs no lookup"
        );
        registry.reset_test_disposal_reads_for_test();
        let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
        let reads = registry.test_disposal_reads_for_test();
        assert!(done, "the empty feed disposes");
        assert_eq!(
            (spent, reads),
            (2, 2),
            "the feed visit and the terminal empty lookup each charge first"
        );
    }

    /// A non-empty feed's resume lookup charges like its selection:
    /// one 64-unit poll over two staged Bounded heads performs
    /// exactly the ordered selection visit plus the current-record
    /// visit (two Bounded pops alone need 112 units, so the feed
    /// cannot finish inline and no third visit runs).
    #[test]
    fn staged_disposal_current_resume_consumes_its_unit() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let id = RegistryInstanceId::from_raw(2);
        let mut record = empty_record(id);
        record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
        for (position, session) in [(1u64, 6001u64), (2, 6002)] {
            let facts = crate::semantics_edge::SemanticCall {
                function: "C_SignInit".into(),
                session,
                mechanism: 0x000d,
                capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                    | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                ts_ns: 100 * position,
                ..crate::semantics_edge::SemanticCall::default()
            };
            let origin = crate::semantics_edge::EffectOrigin {
                function: "C_SignInit".into(),
                session,
                ts_ns: 100 * position,
            };
            record
                .feed
                .stage(facts, origin, position, &mut ledger)
                .unwrap();
        }
        registry.instance_state.semantics.insert(id, record);
        registry.start_staged_disposal();
        let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
        let reads = registry.test_disposal_reads_for_test();
        assert!(!done, "two Bounded heads span several credits");
        assert_eq!(spent, 64, "the first credit is fully consumed");
        assert_eq!(
            reads, 2,
            "the ordered selection and the current-record resume each charge first"
        );
    }

    /// Disposal start prepares the association fallback before the
    /// first credit: the table exists before any poll runs, so no
    /// credited poll pays table-construction work, and the staged
    /// head mints normally.
    #[test]
    fn staged_disposal_prepares_fallback_before_first_credit() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        assert!(
            !registry.assoc_fallback.is_prepared_for_test(),
            "premise: the fallback starts cold"
        );
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let id = RegistryInstanceId::from_raw(3);
        let mut record = empty_record(id);
        record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
        let facts = crate::semantics_edge::SemanticCall {
            function: "C_SignInit".into(),
            session: 6003,
            mechanism: 0x000d,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns: 100,
            ..crate::semantics_edge::SemanticCall::default()
        };
        let origin = crate::semantics_edge::EffectOrigin {
            function: "C_SignInit".into(),
            session: 6003,
            ts_ns: 100,
        };
        record.feed.stage(facts, origin, 1, &mut ledger).unwrap();
        registry.instance_state.semantics.insert(id, record);
        registry.start_staged_disposal();
        assert!(
            registry.assoc_fallback.is_prepared_for_test(),
            "start prepares the fallback before any credited poll"
        );
        let mut polls = 0usize;
        loop {
            let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
            assert!(spent <= 64, "poll {polls} spent {spent} above 64");
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "the disposal must complete");
        }
        assert_eq!(
            registry.joint_keyuse.evidence().rows_refused,
            0,
            "the prepared mint succeeds"
        );
        assert_eq!(registry.assoc_fallback.census(), 0);
    }

    /// A pool too small for the fallback table still disposes
    /// honestly: start cannot prepare, every mint refuses Full
    /// without a table, and the feed completes with explicit
    /// refusal evidence instead of misbehaving.
    #[test]
    fn staged_disposal_cold_pool_full_refuses_without_table() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let held = registry.semantic_resources.snapshot().charged_bytes;
        registry.semantic_resources.reference_set_limit(held);
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let id = RegistryInstanceId::from_raw(4);
        let mut record = empty_record(id);
        record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
        let facts = crate::semantics_edge::SemanticCall {
            function: "C_SignInit".into(),
            session: 6004,
            mechanism: 0x000d,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns: 100,
            ..crate::semantics_edge::SemanticCall::default()
        };
        let origin = crate::semantics_edge::EffectOrigin {
            function: "C_SignInit".into(),
            session: 6004,
            ts_ns: 100,
        };
        record.feed.stage(facts, origin, 1, &mut ledger).unwrap();
        registry.instance_state.semantics.insert(id, record);
        registry.start_staged_disposal();
        assert!(
            !registry.assoc_fallback.is_prepared_for_test(),
            "a pool-full start cannot prepare the table"
        );
        let mut polls = 0usize;
        loop {
            let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
            assert!(spent <= 64, "poll {polls} spent {spent} above 64");
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "the disposal must complete");
        }
        assert_eq!(
            registry.joint_keyuse.evidence().rows_refused,
            1,
            "exactly one refused row without a table"
        );
        assert_eq!(registry.assoc_fallback.census(), 0);
    }

    /// The departed-caller fold must defer while a staged disposal is
    /// in flight: two Joint feeds with two Bounded heads each, start
    /// the disposal, yield mid-first-feed, fold the instance under
    /// disposal and its neighbour, poll to completion, then assert
    /// exact row counts and table invariants. Folding mid-disposal
    /// drops the cursor's preserved reducer silently (rows lost) and
    /// mutates the association fallback under budgeted cursors (chain
    /// corruption); deferring keeps every head disposing exactly once.
    #[test]
    fn staged_disposal_fold_mid_disposal_defers_and_preserves() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let domain = NativeDomainId::try_mint().expect("fresh domain");
        let caller = CallerId(7);
        let module_key = ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 2,
            ino: 3,
            sha256: None,
        };
        let _module = registry.scripted_module_edge(module_key.clone(), caller);
        let first = RegistryInstanceId::from_raw(0);
        let second = RegistryInstanceId::from_raw(1);
        for router in [0u64, 1] {
            let key = InstanceKey::scripted(
                domain,
                ImageIdentity {
                    task_cookie: 100 + router,
                    exec_id: 1,
                },
                InstanceId::from_raw(router),
                module_key.clone(),
            );
            registry.note_instance(AdmittedInstance::scripted(key, caller));
            registry.publish();
        }
        assert!(
            registry.feed_mode_for_test(first).is_some()
                && registry.feed_mode_for_test(second).is_some(),
            "both registrations retain their instances"
        );
        for (index, id) in [first, second].iter().enumerate() {
            let record = registry
                .instance_state
                .semantics
                .get_mut(id)
                .expect("retained semantics");
            record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
            // Ledger tickets are global across feeds sharing one ledger,
            // so each feed stages its own positions.
            for offset in 0..2u64 {
                let position = (index as u64) * 2 + offset + 1;
                let session = 6000 + position;
                let facts = SemanticCall {
                    function: "C_SignInit".into(),
                    session,
                    mechanism: 0x000d,
                    capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                        | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                    ts_ns: 100 * position,
                    ..SemanticCall::default()
                };
                let origin = EffectOrigin {
                    function: "C_SignInit".into(),
                    session,
                    ts_ns: 100 * position,
                };
                record
                    .feed
                    .stage(facts, origin, position, &mut ledger)
                    .unwrap();
            }
        }
        registry.start_staged_disposal();
        let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
        assert!(!done, "two Bounded heads span several credits");
        assert_eq!(spent, 64, "the first credit is fully consumed");
        // The fold race: retire both instances while the first feed's
        // disposal cursor (with its preserved reducer and budgeted
        // association state) is in flight.
        let folded_first = registry.take_instance_for_fold(first);
        let folded_second = registry.take_instance_for_fold(second);
        assert!(
            folded_first.is_none() && folded_second.is_none(),
            "both folds defer while the disposal is pending"
        );
        let deferred = registry
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(subject, reason)| {
                subject == "fold deferred: staged disposal in flight"
                    && reason
                        == "the retired instance and its staged feeds remain in inventory while a void disposal drains; the fold retries after the disposal"
            })
            .count();
        assert_eq!(deferred, 2, "each deferred fold counts its gap");
        let mut polls = 1usize;
        loop {
            let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
            assert!(spent <= 64, "poll {polls} spent {spent} above 64");
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "the disposal must complete");
        }
        // Exact rows: four Init heads dispose as four truncated Unknown
        // rows beside four counted history disposals, nothing refused.
        let mut unknown = 0u64;
        for row in registry.joint_keyuse.unknown_counters().iter() {
            unknown += row.unknown;
        }
        assert_eq!(unknown, 4, "four Init heads preserve four Unknown rows");
        assert_eq!(
            registry.joint_keyuse.evidence().rows_refused,
            0,
            "no preserved mint refuses"
        );
        let mut disposed = 0u64;
        for id in [first, second] {
            disposed += registry
                .instance_state
                .semantics
                .get(&id)
                .map_or(0, |record| record.feed.history_disposed());
        }
        assert_eq!(disposed, 4, "every staged head disposes exactly once");
        assert_eq!(ledger.staged(), 0, "every H9 released");
        assert_eq!(registry.assoc_fallback.census(), 0, "every assoc released");
        assert_eq!(
            registry.assoc_fallback.free_list_len_for_test(),
            crate::semantics_objects::journal::MAX_UNSETTLED_STAGED,
            "the fallback table is whole again"
        );
        // The deferred folds complete once the disposal clears.
        assert!(
            registry.take_instance_for_fold(first).is_some()
                && registry.take_instance_for_fold(second).is_some(),
            "deferred folds complete after the disposal"
        );
    }

    /// A disposal that loses its instance mid-disposal counts the loss:
    /// remove the record under an in-flight cursor directly (bypassing
    /// the fold deferral, as a future removal path might), poll to
    /// completion, and assert the named gap. Unreachable through the
    /// fold while takes defer; kept as defense-in-depth.
    #[test]
    fn staged_disposal_lost_instance_counts_its_gap() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let id = RegistryInstanceId::from_raw(11);
        let mut record = empty_record(id);
        record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
        for position in 1..=2u64 {
            let facts = SemanticCall {
                function: "C_SignInit".into(),
                session: 6100 + position,
                mechanism: 0x000d,
                capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                    | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                ts_ns: 100 * position,
                ..SemanticCall::default()
            };
            let origin = EffectOrigin {
                function: "C_SignInit".into(),
                session: 6100 + position,
                ts_ns: 100 * position,
            };
            record
                .feed
                .stage(facts, origin, position, &mut ledger)
                .unwrap();
        }
        registry.instance_state.semantics.insert(id, record);
        registry.start_staged_disposal();
        let (done, _) = registry.poll_staged_disposal(&mut ledger, 64);
        assert!(!done, "two Bounded heads span several credits");
        // Bypass the fold deferral: remove the record directly while
        // its cursor (with its preserved reducer) is in flight.
        registry.instance_state.semantics.remove(&id);
        let mut polls = 1usize;
        loop {
            let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
            assert!(spent <= 64, "poll {polls} spent {spent} above 64");
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "the disposal must complete");
        }
        let lost = registry
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(subject, reason)| {
                subject == "staged disposal instance retired mid-disposal"
                    && reason
                        == "the instance under disposal was removed before its staged calls disposed; its preserved unknown-key rows are lost"
            })
            .count();
        assert_eq!(lost, 1, "the lost cursor counts exactly one named gap");
    }

    /// A synchronous fallback disposal while a budgeted disposal owns
    /// the table fails fast in debug builds. Takes defer above, so
    /// production never poses this; the assert catches regressions
    /// (e.g., an apply path overlapping the void phase). Release
    /// builds omit the check.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "no sync fallback disposal while a budgeted disposal owns the table")]
    fn staged_disposal_sync_fallback_disposal_while_pending_panics_in_debug() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let id = RegistryInstanceId::from_raw(21);
        let mut record = empty_record(id);
        record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
        registry.instance_state.semantics.insert(id, record);
        // A records entry for the invalidate tail (take is bypassed).
        registry.instance_state.records.insert(
            id,
            InstanceRecord {
                id,
                key: InstanceKey::scripted(
                    NativeDomainId::try_mint().expect("fresh domain"),
                    ImageIdentity {
                        task_cookie: 200,
                        exec_id: 1,
                    },
                    InstanceId::from_raw(9),
                    ModuleKey::Physical {
                        dev_major: 1,
                        dev_minor: 2,
                        ino: 9,
                        sha256: None,
                    },
                ),
                caller: CallerId(1),
                module: ModuleId(1),
                state: InstanceLifecycle::Observed,
                reason: None,
                first_seen_ns: 0,
                last_seen_ns: 0,
            },
        );
        registry.start_staged_disposal();
        assert!(registry.staged_disposal_pending());
        registry.invalidate_instance(id, None, InstanceReason::TaskRetired, true, None);
    }

    /// A synchronous fallback tee while a budgeted disposal owns the
    /// table fails fast in debug builds, like the disposal arm above.
    /// Posed on an S1Only feed (no staged disposal) with live S1 under
    /// Joint accounting, so only the tee arm trips.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "no sync fallback tee while a budgeted disposal owns the table")]
    fn staged_disposal_sync_fallback_tee_while_pending_panics_in_debug() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let id = RegistryInstanceId::from_raw(22);
        let mut record = empty_record(id);
        record.semantics = Some(EdgeSemantics::default());
        registry.instance_state.semantics.insert(id, record);
        registry.instance_state.records.insert(
            id,
            InstanceRecord {
                id,
                key: InstanceKey::scripted(
                    NativeDomainId::try_mint().expect("fresh domain"),
                    ImageIdentity {
                        task_cookie: 201,
                        exec_id: 1,
                    },
                    InstanceId::from_raw(10),
                    ModuleKey::Physical {
                        dev_major: 1,
                        dev_minor: 2,
                        ino: 10,
                        sha256: None,
                    },
                ),
                caller: CallerId(1),
                module: ModuleId(1),
                state: InstanceLifecycle::Observed,
                reason: None,
                first_seen_ns: 0,
                last_seen_ns: 0,
            },
        );
        registry.joint_accounting = true;
        registry.start_staged_disposal();
        assert!(registry.staged_disposal_pending());
        registry.invalidate_instance(id, None, InstanceReason::TaskRetired, true, None);
    }

    /// A synchronous association mint under a pending staged disposal
    /// fails fast in debug builds: the disposal's budgeted cursors own
    /// the fallback table, and a sync insert would splice chains under
    /// them. Every sync fallback-mint site funnels through
    /// `charge_role_with_credit`. Release builds omit the check.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "no sync charge while a staged disposal owns the table")]
    fn staged_disposal_sync_charge_while_pending_panics_in_debug() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let id = RegistryInstanceId::from_raw(23);
        registry
            .instance_state
            .semantics
            .insert(id, empty_record(id));
        registry.start_staged_disposal();
        assert!(registry.staged_disposal_pending());
        let _ = registry.assoc_fallback.mint_keyassoc(16);
    }

    /// A synchronous association release under a pending staged
    /// disposal fails fast in debug builds, like the mint arm above.
    /// The ticket mints before the disposal starts (allowed); only
    /// the release under the disposal trips.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "no sync release while a staged disposal owns the table")]
    fn staged_disposal_sync_release_while_pending_panics_in_debug() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        registry.assoc_fallback.prepare_capacity().unwrap();
        let ticket = registry.assoc_fallback.mint_keyassoc(16).unwrap();
        let id = RegistryInstanceId::from_raw(24);
        registry
            .instance_state
            .semantics
            .insert(id, empty_record(id));
        registry.start_staged_disposal();
        assert!(registry.staged_disposal_pending());
        registry.assoc_fallback.release_keyassoc(ticket);
    }

    /// A synchronous bulk H8 release under a pending staged disposal
    /// fails fast in debug builds, like the single-release arm above.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "no sync release while a staged disposal owns the table")]
    fn staged_disposal_sync_release_all_while_pending_panics_in_debug() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let id = RegistryInstanceId::from_raw(25);
        registry
            .instance_state
            .semantics
            .insert(id, empty_record(id));
        registry.start_staged_disposal();
        assert!(registry.staged_disposal_pending());
        registry.assoc_fallback.release_all_h8open();
    }

    /// Draining the disposal clears the table ownership: a mint and
    /// its release after completion succeed (no false trip past the
    /// disposal).
    #[test]
    fn staged_disposal_drain_clears_sync_ownership() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let id = RegistryInstanceId::from_raw(26);
        registry
            .instance_state
            .semantics
            .insert(id, empty_record(id));
        registry.start_staged_disposal();
        let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
        assert!(done, "the empty feed disposes in one credit");
        assert_eq!((spent, registry.test_disposal_reads_for_test()), (2, 2));
        assert!(!registry.staged_disposal_pending());
        let ticket = registry
            .assoc_fallback
            .mint_keyassoc(16)
            .expect("a mint past a drained disposal succeeds");
        registry.assoc_fallback.release_keyassoc(ticket);
    }

    /// Abandoning the disposal clears the table ownership and counts
    /// the loss: one staged head abandoned mid-disposal stages the
    /// named gap exactly once, and a mint past the abandon succeeds.
    #[test]
    fn staged_disposal_abandon_clears_sync_ownership() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let id = RegistryInstanceId::from_raw(27);
        let mut record = empty_record(id);
        record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
        let facts = SemanticCall {
            function: "C_SignInit".into(),
            session: 6201,
            mechanism: 0x000d,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns: 100,
            ..SemanticCall::default()
        };
        let origin = EffectOrigin {
            function: "C_SignInit".into(),
            session: 6201,
            ts_ns: 100,
        };
        record.feed.stage(facts, origin, 1, &mut ledger).unwrap();
        registry.instance_state.semantics.insert(id, record);
        registry.start_staged_disposal();
        assert!(registry.staged_disposal_pending());
        registry.abandon_staged_disposal();
        assert!(!registry.staged_disposal_pending());
        let abandoned = registry
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(subject, reason)| {
                subject == "staged disposal abandoned for exit"
                    && reason
                        == "the exit hold stopped a void disposal before it disposed every staged call; the remaining calls' preserved completions are lost"
            })
            .count();
        assert_eq!(
            abandoned, 1,
            "the abandon stages its named gap exactly once"
        );
        let ticket = registry
            .assoc_fallback
            .mint_keyassoc(16)
            .expect("a mint past an abandoned disposal succeeds");
        registry.assoc_fallback.release_keyassoc(ticket);
    }

    /// Abandoning without a disposal is a quiet no-op: no gap stages
    /// and the table stays unowned.
    #[test]
    fn staged_disposal_abandon_without_disposal_is_quiet() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        assert!(!registry.staged_disposal_pending());
        registry.abandon_staged_disposal();
        assert!(
            registry.staged_scope_gaps_for_test().is_empty(),
            "no disposal means no abandon gap"
        );
        registry
            .assoc_fallback
            .mint_keyassoc(16)
            .expect("the table stays unowned without a disposal");
    }
}

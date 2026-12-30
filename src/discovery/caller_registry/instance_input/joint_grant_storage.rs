//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

pub(super) type JointGrantEntry = (InstanceKey, PendingJointGrant);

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
    /// The program's row is held, and its calls came before this birth: its
    /// history can no longer start at the first call.
    CallsBeforeStart,
    /// The program's row is held for another cause (the blocker names it).
    RowHeld,
    /// A table or its storage is full.
    Capacity,
    Storage,
}

/// A lexical borrow of the actual registry, after all table/key storage was
/// reserved and before the original New can move into native observation.
/// It cannot be installed into another registry or another H0 position.
pub(crate) struct JointReceiptReservation<'a> {
    pub(super) key: Option<InstanceKey>,
    pub(super) registry: &'a mut CallerRegistry,
    pub(super) original: CollectedCallOrigin,
    pub(super) caller: CallerId,
    pub(super) registration: usize,
    pub(super) _key_storage: Option<ResourceLease>,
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
        // grant (the drain selects Joint in place), and a voided (or
        // doomed-awaiting) key accepts a fresh grant (the drain reseeds
        // Joint in place, disposing a doomed backlog first, counted);
        // every other re-install refuses.
        if self.registry.instance_state.by_key.contains_key(&input.key)
            && !self.registry.joint_upgrade_eligible(&input.key)
            && !self.registry.joint_reseed_eligible(&input.key)
            && !self.registry.joint_doomed_awaiting(&input.key)
        {
            return Err((self, JointReceiptInstallRefusal::AlreadySelected));
        }
        if self.registry.grants.joint_grants.contains_key(&input.key) {
            return Err((self, JointReceiptInstallRefusal::AlreadyReserved));
        }
        let key = self.key.take().expect("one original reserved key");
        let grant = PendingJointGrant {
            receipt: *witness.receipt(),
            origin: Some(self.original),
            registration: Some(self.registration),
            application: None,
            application_epoch: 0,
            _key_storage: self
                ._key_storage
                .take()
                .expect("key storage reserved before New"),
        };
        let triple = crate::discovery::caller_registry::CallerRegistry::image_router_triple(&key);
        self.registry.grants.origin_grant_keys.insert(key.clone());
        assert!(
            self.registry
                .grants
                .joint_grants
                .insert(key, grant)
                .is_none()
        );
        self.registry.index_grant_insert(triple);
        Ok(())
    }
}

/// Requested allocation of the private grant table on the pinned Rust1.101.0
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
pub(crate) struct JointGrantTableAllocation {
    pub(super) buckets: usize,
    pub(super) capacity: usize,
    pub(super) requested_bytes: usize,
}

impl JointGrantTableAllocation {
    pub(in crate::discovery::caller_registry) fn for_entries(entries: usize) -> Option<Self> {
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
    pub(super) fn next_growth(self, required: usize) -> Option<Self> {
        Self::for_entries(required.max(self.capacity.checked_add(1)?))
    }

    pub(super) fn charge_bytes(self) -> Option<usize> {
        self.requested_bytes.checked_add(if self.buckets == 0 {
            0
        } else {
            crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING
        })
    }

    /// Full simultaneous old/new-table storage and retained copied key text.
    /// String::clone requests the source length, not its spare capacity; every
    /// nonempty clone and each table allocation keeps its own padding charge.
    #[cfg(test)]
    pub(super) fn resize_peak_charge(
        self,
        next: Self,
        copied_keys: usize,
        text_len: usize,
    ) -> Option<usize> {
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

pub(super) fn copied_key_bytes(key: &InstanceKey) -> Option<usize> {
    let len = match &key.module {
        ModuleKey::Known { sha256, .. } => sha256.as_ref().map_or(0, String::len),
        ModuleKey::Unidentified { path } => path.len(),
    };
    len.checked_add(if len == 0 {
        0
    } else {
        OWNED_ALLOCATION_PADDING
    })
}

/// Grant-specific storage preparation, shared with the real tombstone probe.
/// Preserve original bucket geometry, even when removal lowered capacity().
pub(super) fn reserve_joint_grant_storage(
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
        ModuleKey::Known {
            identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 0, 1),
            sha256: None,
        },
        ModuleKey::Known {
            identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 0, 1),
            sha256: Some(String::with_capacity(31)),
        },
        ModuleKey::Known {
            identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 0, 1),
            sha256: Some(digest),
        },
        ModuleKey::Unidentified { path },
    ] {
        let copied_text = match &module {
            ModuleKey::Known { sha256, .. } => sha256.as_ref().map_or(0, String::len),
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
                                application_epoch: 0,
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
        module: ModuleKey::Known {
            identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 0, 1),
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
                ModuleKey::Known {
                    identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 0, 1),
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
                            application_epoch: 0,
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
                        application_epoch: 0,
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
                            application_epoch: 0,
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

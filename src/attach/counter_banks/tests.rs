//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks.rs

use super::*;
use crate::discovery::identity::PinnedObjectId;
use crate::plan::{AttachPlan, Slot};
use crate::semantics_edge::resources::{
    ResourceLease, SEMANTIC_TRANSITION_SCRATCH, SemanticResourcePool,
};
use std::collections::{BTreeMap, BTreeSet};

fn slot(index: u32, object: u32) -> Slot {
    Slot {
        index,
        descriptor_index: 0,
        object: PinnedObjectId(object),
        object_path: "/owned-provider.so".into(),
        file_offset: 0x80,
        names: vec!["C_Initialize".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[0],
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![],
    }
}

fn plan(count: u32) -> AttachPlan {
    AttachPlan::from_slots_with_policy(
        (0..count).map(|index| slot(index, index + 1)).collect(),
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap()),
    )
    .unwrap()
}

fn reservation() -> BankReservation {
    BankReservation {
        retained_bytes: 64 * 1024,
        transient_bytes: 128 * 1024,
        metadata_bytes: 8 * 1024,
        file_descriptors: 32,
    }
}

// Format2 tests replace only native map/link/provider I/O. The existing
// production BankDirectory::stage_with remains the publication algorithm.
#[derive(Clone, Copy, Debug)]
enum GrowthDamage {
    RouteId,
    OuterId,
    Provider,
    EntrySide,
    ReturnSide,
    Unreadable,
}

#[derive(Default)]
struct GrowthIo<'a> {
    pool: Option<&'a SemanticResourcePool>,
    charged_before: usize,
    cpus: usize,
    trace: Vec<&'static str>,
    maps: BTreeMap<u32, u32>,
    outer: BTreeMap<u32, u32>,
    routes: BTreeMap<u32, CountsBankRoute>,
    commits: BTreeMap<u64, CountsBankCommit>,
    providers: BTreeSet<u32>,
    entries: BTreeSet<u32>,
    returns: BTreeSet<u32>,
    held: Vec<ResourceLease>,
    target_store: Option<&'a PinnedObjects>,
    provider_owner: Option<&'a Mutex<NativeCustody>>,
    checks: usize,
    damage: Option<(usize, GrowthDamage)>,
    target_refusal: Option<BankRefusal>,
    fd_preflight: Option<(usize, Result<FdSnapshot, BankRefusal>)>,
    fd_stage_snapshot: Option<Result<FdSnapshot, BankRefusal>>,
    counter_multi_storage: Option<(&'a mut Vec<super::super::RegisteredLink>, BankReservation)>,
    failure: Option<&'static str>,
    initial_unreadable: bool,
    commit_absent: bool,
    commit_wrong: bool,
    commit_unreadable: bool,
    attempted: BTreeSet<u64>,
    last_check: Option<&'static str>,
}

/// Check name for a scripted fake-IO `Topology` refusal. Real IOs name
/// real checks; the fake names its script so tests can pin the channel.
const COUNTER_CHECK_SCRIPTED_TARGETS: &str = "scripted target refusal";

impl<'a> GrowthIo<'a> {
    fn new(pool: &'a SemanticResourcePool) -> Self {
        Self {
            pool: Some(pool),
            charged_before: pool.snapshot().charged_bytes,
            cpus: 2,
            ..Self::default()
        }
    }

    fn next_stage(&mut self) {
        self.trace.clear();
        self.checks = 0;
        self.charged_before = self.pool.unwrap().snapshot().charged_bytes;
    }

    fn require_precharge(&self) {
        assert!(
            self.pool.unwrap().snapshot().charged_bytes > self.charged_before,
            "actual reservation must precede native reads/mutation"
        );
    }
}

impl BankIo for GrowthIo<'_> {
    fn possible_cpus(&self) -> usize {
        self.cpus
    }

    fn last_check(&self) -> Option<&'static str> {
        self.last_check
    }

    fn validate_targets(
        &mut self,
        slots: &[Slot],
        published: &[u32],
        fresh: BankExtent,
        old_capacity: usize,
    ) -> Result<(), BankRefusal> {
        self.require_precharge();
        self.trace.push("validate");
        self.last_check = None;
        assert!(published.iter().all(|slot| self.routes.contains_key(slot)));
        if let Some(reason) = self.target_refusal {
            if reason == BankRefusal::Topology {
                self.last_check = Some(COUNTER_CHECK_SCRIPTED_TARGETS);
            }
            return Err(reason);
        }
        if let Some((required, snapshot)) = self.fd_preflight.take() {
            check_fd_headroom_with(required, || {
                self.trace.push("fd-query");
                snapshot
            })?;
        }
        if let Some(snapshot) = self.fd_stage_snapshot.take() {
            // Replace only the readonly OS query. Consume the same actual
            // charge calculation NativeIo uses, with this fixture's maps.
            let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512)?;
            let new_banks = (fresh.first / geometry.cells..=(fresh.end - 1) / geometry.cells)
                .filter(|bank| !self.maps.contains_key(bank))
                .count();
            let (_, _, _, required) = stage_requirements(
                geometry,
                slots,
                fresh,
                old_capacity,
                self.cpus,
                new_banks,
                0,
                16,
            )?;
            check_fd_headroom_with(required, || {
                self.trace.push("fd-query");
                snapshot
            })?;
        }
        if let Some((links, envelope)) = &self.counter_multi_storage {
            let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512)?;
            let new_banks = (fresh.first / geometry.cells..=(fresh.end - 1) / geometry.cells)
                .filter(|bank| !self.maps.contains_key(bank))
                .count();
            let fresh_slots = &slots[fresh.first as usize..fresh.end as usize];
            let provider_copies = fresh_slots
                .iter()
                .try_fold(0usize, |bytes, slot| {
                    bytes.checked_add(
                        self.target_store?
                            .retained_target_copy_allocation_charge(slot.object)?
                            .checked_mul(4)?,
                    )
                })
                .ok_or(BankRefusal::Budget)?;
            let base = stage_requirements(
                geometry,
                slots,
                fresh,
                old_capacity,
                self.cpus,
                new_banks,
                provider_copies,
                16,
            )?;
            check_counter_multi_reservation(
                *envelope,
                base,
                fresh_slots,
                links.len(),
                links.capacity(),
            )?;
        }
        Ok(())
    }

    fn retain_charge(&mut self, charge: ResourceLease) {
        self.trace.push("retain");
        if let Some(owner) = self.provider_owner {
            owner.lock().unwrap().retain_charge(charge);
        } else {
            self.held.push(charge);
        }
    }

    fn allocate_bank(&mut self, bank: u32, all_slots: &[Slot]) -> Result<u32, BankRefusal> {
        self.require_precharge();
        self.trace.push("allocate");
        assert!(
            all_slots
                .iter()
                .enumerate()
                .all(|(index, slot)| slot.index as usize == index)
        );
        if self.failure == Some("allocate-cut") {
            panic!("cut at the first native allocation boundary");
        }
        if self.failure == Some("allocate") {
            return Err(BankRefusal::Native);
        }
        assert!(bank < 16 && !self.maps.contains_key(&bank));
        let id = 101 + bank;
        self.maps.insert(bank, id);
        Ok(id)
    }

    fn insert_inner(&mut self, bank: u32, expected_id: u32) -> Result<(), BankRefusal> {
        self.trace.push("inner");
        assert_eq!(self.maps.get(&bank), Some(&expected_id));
        assert!(self.outer.insert(bank, expected_id).is_none());
        Ok(())
    }

    fn insert_route(&mut self, slot: u32, route: CountsBankRoute) -> Result<(), BankRefusal> {
        self.trace.push("route");
        assert!(self.routes.insert(slot, route).is_none());
        self.providers.insert(slot);
        Ok(())
    }

    fn attach_inactive(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        assert!(slots.iter().all(|slot| {
            !self
                .commits
                .contains_key(&self.routes[&slot.index].transaction)
        }));
        if let Some((links, _)) = &mut self.counter_multi_storage {
            super::super::reserve_counter_multi_link_capacity(links, slots.len())?;
        }
        if let Some(owner) = self.provider_owner {
            let mut custody = owner.lock().unwrap();
            custody.retain_targets(slots, self.target_store.unwrap())?;
            assert!(
                slots
                    .iter()
                    .all(|slot| custody.providers[slot.index as usize].is_some())
            );
            self.trace.push("retain-provider");
        }
        self.trace.push("return");
        self.returns.extend(slots.iter().map(|slot| slot.index));
        self.trace.push("entry");
        if self.failure == Some("entry") {
            return Err(BankRefusal::Links);
        }
        self.entries.extend(slots.iter().map(|slot| slot.index));
        Ok(())
    }

    fn verify_candidate(
        &mut self,
        expected: &StagedExtent,
        all_slots: &[Slot],
        _published: &[u32],
    ) -> CandidateCheck {
        self.trace.push("verify");
        assert_eq!(all_slots.len(), expected.commit.end as usize);
        assert!(
            all_slots
                .iter()
                .enumerate()
                .all(|(index, slot)| slot.index as usize == index)
        );
        self.checks += 1;
        if let Some((at, damage)) = self.damage
            && at == self.checks
        {
            let (slot, route) = *expected.routes.last().unwrap();
            match damage {
                GrowthDamage::RouteId => self.routes.get_mut(&slot).unwrap().inner_id = 999,
                GrowthDamage::OuterId => {
                    self.outer.insert(route.bank, 999);
                }
                GrowthDamage::Provider => {
                    self.providers.remove(&slot);
                }
                GrowthDamage::EntrySide => {
                    self.entries.remove(&slot);
                }
                GrowthDamage::ReturnSide => {
                    self.returns.remove(&slot);
                }
                GrowthDamage::Unreadable => return CandidateCheck::Unreadable,
            }
        }
        for (slot, route) in &expected.routes {
            if self.routes.get(slot) != Some(route)
                || self.maps.get(&route.bank) != Some(&route.inner_id)
                || self.outer.get(&route.bank) != Some(&route.inner_id)
                || !expected.bank_ids.contains(&(route.bank, route.inner_id))
                || !self.providers.contains(slot)
                || !self.entries.contains(slot)
                || !self.returns.contains(slot)
            {
                return CandidateCheck::Contradictory;
            }
        }
        CandidateCheck::Exact
    }

    fn insert_commit(
        &mut self,
        transaction: u64,
        commit: CountsBankCommit,
    ) -> Result<(), BankRefusal> {
        self.trace.push("commit");
        self.attempted.insert(transaction);
        if self.commit_absent {
            return Err(BankRefusal::Commit);
        }
        let stored = if self.commit_wrong {
            CountsBankCommit {
                configuration: commit.configuration ^ 1,
                ..commit
            }
        } else {
            commit
        };
        assert!(self.commits.insert(transaction, stored).is_none());
        Ok(())
    }

    fn observe_commit(
        &mut self,
        transaction: u64,
        expected: CountsBankCommit,
    ) -> CommitObservation {
        self.require_precharge();
        self.trace.push("observe");
        if self.initial_unreadable && !self.attempted.contains(&transaction) {
            return CommitObservation::Unreadable;
        }
        if self.commit_unreadable && self.attempted.contains(&transaction) {
            return CommitObservation::Unreadable;
        }
        match self.commits.get(&transaction) {
            None => CommitObservation::Absent,
            Some(actual) if *actual == expected => CommitObservation::Exact,
            Some(_) => CommitObservation::Contradictory,
        }
    }

    fn remove_route_owned(
        &mut self,
        slot: u32,
        expected: CountsBankRoute,
    ) -> Result<(), BankRefusal> {
        self.trace.push("remove-route");
        assert_eq!(self.routes.remove(&slot), Some(expected));
        self.providers.remove(&slot);
        Ok(())
    }

    fn remove_new_bank_owned(&mut self, bank: u32, expected_id: u32) -> Result<(), BankRefusal> {
        self.trace.push("remove-bank");
        assert_eq!(self.outer.remove(&bank), Some(expected_id));
        assert_eq!(self.maps.remove(&bank), Some(expected_id));
        Ok(())
    }

    fn retire_links(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        self.trace.push("retire-entry");
        if self.failure == Some("retire") {
            return Err(BankRefusal::Links);
        }
        for slot in slots {
            self.entries.remove(&slot.index);
        }
        self.trace.push("retire-return");
        for slot in slots {
            self.returns.remove(&slot.index);
        }
        Ok(())
    }
}

fn growth_reservation() -> BankReservation {
    BankReservation {
        retained_bytes: 1024 * 1024,
        transient_bytes: 2 * 1024 * 1024,
        metadata_bytes: 64 * 1024,
        file_descriptors: 128,
    }
}

#[test]
fn bank_shape_causes_are_distinct_and_complete() {
    let mut seen = Vec::with_capacity(BankShapeCause::ALL.len());
    for cause in BankShapeCause::ALL {
        assert!(
            !seen.contains(&cause),
            "duplicate bank shape cause: {cause:?}"
        );
        seen.push(cause);
    }
    assert_eq!(
        BankShapeCause::ALL.len(),
        58,
        "every new cause variant must join ALL"
    );
}

#[test]
fn embedded_bank_objects_match_reader_expectations() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            assert!(
                counter_object_for_mode(mode).is_empty(),
                "{mode:?} must be omitted when disabled"
            );
        }
        return;
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let embedded = counter_object_for_mode(mode);
        assert!(!embedded.is_empty(), "{mode:?} embedded object is empty");
        // The privileged cells use the embedded bytes; the staged
        // OUT_DIR files must equal them.
        let staged = std::fs::read(std::path::Path::new(env!("OUT_DIR")).join(format!(
            "counter-bank-growth-v2/p11scope-ebpf-{}-bank-growth-v2",
            mode.name()
        )))
        .unwrap();
        assert_eq!(embedded, &staged[..], "{mode:?} staged bytes differ");
        let object = aya_obj::Object::parse(embedded).unwrap();
        let geometry = BankGeometry::checked(mode, 16, 512).unwrap();
        validate_object_maps(geometry, |name| object.maps.get(name)).unwrap();
        // The aggregate template stays 24 bytes in every mode; only the
        // bank cells vary.
        let stats = object.maps.get("STATS").unwrap();
        assert_eq!(stats.value_size(), 24, "{mode:?} aggregate template");
        let expected = match mode {
            CounterMode::Counts => 0x0200_0018_0010_0200u64,
            CounterMode::Timestamps => 0x0200_0028_0010_0200u64,
            CounterMode::Latency => 0x0200_0128_0010_0200u64,
        };
        assert_eq!(geometry.configuration, expected, "{mode:?} config word");
    }
}

#[test]
fn production_geometry_selects_mode_and_gates_token() {
    const FULL_OUTPUTS: &str =
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2";
    // Omitted builds carry empty statics, so byte identity is ambiguous
    // and selection refuses; legacy still resolves. This arm asserts
    // instead of early-returning, so =0/WIDE/SMALL builds execute it.
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            assert!(
                counter_object_for_mode(mode).is_empty(),
                "{mode:?} must be omitted when disabled"
            );
        }
        assert_eq!(
            production_geometry_for(counter_object_for_mode(CounterMode::Counts), ""),
            Err(BankRefusal::Shape(BankShapeCause::ObjectAmbiguous))
        );
        assert_eq!(
            production_geometry_for(b"", FULL_OUTPUTS),
            Err(BankRefusal::Shape(BankShapeCause::ObjectAmbiguous))
        );
        assert_eq!(
            production_geometry_for(b"", "counts-bank-proof"),
            Ok(BankGeometry::legacy())
        );
        return;
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        assert_eq!(
            production_geometry_for(counter_object_for_mode(mode), FULL_OUTPUTS),
            Ok(BankGeometry::checked(mode, 16, 512).unwrap()),
            "{mode:?} positive"
        );
    }
    assert_eq!(
        production_geometry_for(
            counter_object_for_mode(CounterMode::Timestamps),
            "counts-bank-growth-v2",
        ),
        Err(BankRefusal::Shape(BankShapeCause::TokenNotEmitted)),
        "a token missing from the emitted outputs refuses"
    );
    assert_eq!(
        production_geometry_for(crate::EBPF_OBJECT, FULL_OUTPUTS),
        Err(BankRefusal::Shape(BankShapeCause::ObjectUnknown)),
        "an unknown object refuses"
    );
    assert_eq!(
        production_geometry_for(crate::EBPF_OBJECT, "counts-bank-proof"),
        Ok(BankGeometry::legacy()),
        "legacy resolves without consulting embedded bytes"
    );
}

#[test]
fn embedded_bank_objects_refuse_wrong_reader_expectations() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        return;
    }
    let counts = aya_obj::Object::parse(counter_object_for_mode(CounterMode::Counts)).unwrap();
    let timestamps =
        aya_obj::Object::parse(counter_object_for_mode(CounterMode::Timestamps)).unwrap();
    // Cross-mode geometry: the inner template width names the mismatch.
    assert_eq!(
        validate_object_maps(
            BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
            |name| timestamps.maps.get(name),
        ),
        Err(BankRefusal::Shape(BankShapeCause::InnerTemplateShape)),
        "counts geometry over timestamps bytes"
    );
    assert_eq!(
        validate_object_maps(
            BankGeometry::checked(CounterMode::Latency, 16, 512).unwrap(),
            |name| counts.maps.get(name),
        ),
        Err(BankRefusal::Shape(BankShapeCause::InnerTemplateShape)),
        "latency geometry over counts bytes"
    );
    // A timestamps-wide aggregate cannot relabel the bank template.
    let mut tampered = timestamps.maps.clone();
    let aya_obj::Map::Legacy(stats) = tampered.get_mut("STATS").unwrap() else {
        unreachable!();
    };
    stats.def.value_size = 40;
    assert_eq!(
        validate_object_maps(
            BankGeometry::checked(CounterMode::Timestamps, 16, 512).unwrap(),
            |name| tampered.get(name),
        ),
        Err(BankRefusal::Shape(BankShapeCause::StatsShape)),
        "timestamps geometry over a relabeled aggregate"
    );
}

#[test]
fn scaled_counts_geometry_and_record_layouts_are_checked() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<CountsBankRoute>(), 32);
    assert_eq!(size_of::<CountsBankCommit>(), 16);
    assert_eq!(
        (
            offset_of!(CountsBankRoute, transaction),
            offset_of!(CountsBankRoute, first),
            offset_of!(CountsBankRoute, end),
            offset_of!(CountsBankRoute, bank),
            offset_of!(CountsBankRoute, cell),
            offset_of!(CountsBankRoute, inner_id),
            offset_of!(CountsBankRoute, reserved_zero)
        ),
        (0, 8, 12, 16, 20, 24, 28)
    );
    assert_eq!(
        (
            offset_of!(CountsBankCommit, first),
            offset_of!(CountsBankCommit, end),
            offset_of!(CountsBankCommit, configuration)
        ),
        (0, 4, 8)
    );
    let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    for (slot, wanted) in [
        (0, (0, 0)),
        (511, (0, 511)),
        (512, (1, 0)),
        (8191, (15, 511)),
    ] {
        assert_eq!(geometry.locate(slot), Ok(wanted));
    }
    assert!(geometry.locate(8192).is_err());
    assert_eq!(geometry.bank_payload_bytes(2), Ok(24_576));
    assert!(geometry.bank_payload_bytes(0).is_err());
    assert!(geometry.bank_payload_bytes(usize::MAX).is_err());
    for (banks, cells) in [
        (0, 512),
        (16, 0),
        (2, 1),
        (17, 512),
        (16, 513),
        (u32::MAX, u32::MAX),
    ] {
        assert!(BankGeometry::checked(CounterMode::Counts, banks, cells).is_err());
    }
    let commit = CountsBankCommit {
        first: 511,
        end: 513,
        configuration: 0x0200_0018_0010_0200,
    };
    let routes = vec![
        (
            511,
            CountsBankRoute {
                transaction: 1,
                first: 511,
                end: 513,
                bank: 0,
                cell: 511,
                inner_id: 101,
                reserved_zero: 0,
            },
        ),
        (
            512,
            CountsBankRoute {
                transaction: 1,
                first: 511,
                end: 513,
                bank: 1,
                cell: 0,
                inner_id: 102,
                reserved_zero: 0,
            },
        ),
    ];
    let ids = vec![(0, 101), (1, 102)];
    assert!(
        StagedExtent::checked(
            NonZeroU64::new(1).unwrap(),
            commit,
            routes.clone(),
            ids.clone()
        )
        .is_ok()
    );
    let mut wrong_bank_id = routes.clone();
    wrong_bank_id[0].1.inner_id = 102; // Real dependency, but for the OTHER bank.
    assert!(
        StagedExtent::checked(
            NonZeroU64::new(1).unwrap(),
            commit,
            wrong_bank_id,
            ids.clone()
        )
        .is_err()
    );
    for damage in 0..5 {
        let mut changed = routes.clone();
        match damage {
            0 => changed[0].1.reserved_zero = 1,
            1 => changed[0].1.cell = 512,
            2 => changed[0].1.bank = 16,
            3 => changed[0].1.transaction = 0,
            _ => {
                changed.remove(0);
            }
        }
        assert!(
            StagedExtent::checked(NonZeroU64::new(1).unwrap(), commit, changed, ids.clone())
                .is_err()
        );
    }
    let legacy = CountsBankCommit {
        configuration: BANK_CONFIG,
        ..commit
    };
    assert!(StagedExtent::checked(NonZeroU64::new(1).unwrap(), legacy, routes, ids).is_err());

    // Actual parsing/preparation rejects a future profile before lifecycle
    // attachment. Build small Aya map definitions, never a host BTF blob.
    let mut format1 = BTreeMap::new();
    for (name, _) in FORMAT1_MAPS {
        let expected = reader_metadata(name).unwrap();
        format1.insert(
            name,
            aya_obj::Map::new_from_params(
                expected.map_type as u32,
                expected.key_size,
                expected.value_size,
                expected.max_entries,
                expected.flags,
            ),
        );
    }
    let aya_obj::Map::Legacy(outer) = format1.get_mut("COUNTER_BANKS").unwrap() else {
        unreachable!();
    };
    outer.inner_def = Some(aya_obj::maps::bpf_map_def {
        map_type: 6,
        key_size: 4,
        value_size: 24,
        max_entries: 1,
        ..Default::default()
    });
    assert_eq!(
        validate_format1_object_maps(|name| format1.get(name)),
        Ok(())
    );
    for damage in 0..5 {
        let mut changed = format1.clone();
        let name = match damage {
            0 | 1 => "COUNTER_BANKS",
            2 => "COUNTER_BANK_META",
            3 => "COUNTER_BANK_COMMIT",
            _ => "STATS",
        };
        let aya_obj::Map::Legacy(map) = changed.get_mut(name).unwrap() else {
            unreachable!();
        };
        match damage {
            0 => map.def.max_entries = 16,
            1 => map.inner_def.as_mut().unwrap().max_entries = 512,
            2 => map.def.value_size = 32,
            3 => map.def.max_entries = 8192,
            _ => map.def.value_size = 40,
        }
        let expected = match damage {
            0 => BankShapeCause::BanksOuterShape,
            1 => BankShapeCause::InnerTemplateShape,
            2 => BankShapeCause::MetaShape,
            3 => BankShapeCause::CommitShape,
            _ => BankShapeCause::StatsShape,
        };
        assert_eq!(
            validate_format1_object_maps(|name| changed.get(name)),
            Err(BankRefusal::Shape(expected)),
            "damage {damage}"
        );
    }
    assert_eq!(
        validate_format1_object_maps(|name| {
            if name == "COUNTER_BANK_META" {
                None
            } else {
                format1.get(name)
            }
        }),
        Err(BankRefusal::Shape(BankShapeCause::MetaShape))
    );
}

#[test]
fn partial_bank_extent_stays_inactive_until_complete_ack() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    let old = io.routes[&0];
    history.extend_exact(plan(2)).unwrap();
    io.next_stage();
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
    assert!(
        !io.trace.contains(&"allocate"),
        "a partial bank is shared, never replaced"
    );
    assert_eq!(io.routes[&0], old);
    assert_eq!(
        (
            io.routes[&1].bank,
            io.routes[&1].cell,
            io.routes[&1].inner_id
        ),
        (0, 1, 101)
    );
    let checks: Vec<_> = io
        .trace
        .iter()
        .enumerate()
        .filter(|(_, step)| **step == "verify")
        .map(|(at, _)| at)
        .collect();
    let commit = io.trace.iter().position(|step| *step == "commit").unwrap();
    assert_eq!(checks.len(), 2);
    assert!(checks[0] < commit && commit < checks[1]);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 1]);
    for at in [1, 2] {
        for damage in [
            GrowthDamage::RouteId,
            GrowthDamage::OuterId,
            GrowthDamage::Provider,
            GrowthDamage::EntrySide,
            GrowthDamage::ReturnSide,
            GrowthDamage::Unreadable,
        ] {
            let mut directory = BankDirectory::counts_growth_v2();
            let mut io = GrowthIo::new(&pool);
            let mut history = plan(1);
            assert!(matches!(
                directory.stage_with(
                    &mut io,
                    &mut history,
                    growth_reservation(),
                    &pool.reserver()
                ),
                BankPublication::Published { .. }
            ));
            let old = io.routes[&0];
            history.extend_exact(plan(2)).unwrap();
            io.next_stage();
            io.damage = Some((at, damage));
            assert!(
                matches!(
                    directory.stage_with(
                        &mut io,
                        &mut history,
                        growth_reservation(),
                        &pool.reserver()
                    ),
                    BankPublication::Quarantined { .. }
                ),
                "check {at}: {damage:?}"
            );
            assert_eq!(io.routes[&0], old);
            assert_eq!(io.maps[&0], 101);
            assert!(!io.trace.contains(&"remove-route") && !io.trace.contains(&"remove-bank"));
            assert_eq!(
                io.trace.contains(&"commit"),
                at == 2,
                "bad precommit read must prevent activation"
            );
            assert!(!io.held.is_empty());
            assert_eq!(
                directory.validate_read_plan(&history),
                Err(BankRefusal::Quarantined)
            );
        }
    }
    for unreadable in [false, true] {
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { .. }
        ));
        history.extend_exact(plan(2)).unwrap();
        io.next_stage();
        io.commit_unreadable = unreadable;
        io.commit_wrong = !unreadable;
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Quarantined { .. }
        ));
        assert_eq!(io.routes.len(), 2);
        assert_eq!(io.maps[&0], 101);
        assert!(!io.trace.contains(&"remove-route") && !io.trace.contains(&"remove-bank"));
        assert!(!io.held.is_empty());
    }
    // ENOENT alone cannot authorize cleanup after an attempted commit:
    // the complete candidate must still have the same ownership facts.
    for damage in [
        None,
        Some(GrowthDamage::Provider),
        Some(GrowthDamage::EntrySide),
        Some(GrowthDamage::ReturnSide),
        Some(GrowthDamage::Unreadable),
    ] {
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { .. }
        ));
        let old = io.routes[&0];
        history.extend_exact(plan(2)).unwrap();
        io.next_stage();
        io.commit_absent = true;
        io.damage = damage.map(|kind| (2, kind));
        let publication = directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver(),
        );
        assert_eq!(io.checks, 2, "post-insert check with {damage:?}");
        assert_eq!(io.routes[&0], old);
        assert_eq!(io.maps[&0], 101);
        assert!(!io.commits.contains_key(&2));
        assert!(
            !io.trace.contains(&"remove-bank"),
            "shared old bank is retained"
        );
        assert!(!io.held.is_empty());
        if damage.is_none() {
            assert!(matches!(publication, BankPublication::RolledBack { .. }));
            assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0]);
            assert!(io.trace.contains(&"remove-route"));
            assert!(!directory.quarantined);
        } else {
            assert!(
                matches!(publication, BankPublication::Quarantined { .. }),
                "{damage:?}"
            );
            assert_eq!(io.routes.len(), 2);
            assert!(!io.trace.contains(&"remove-route"));
            assert!(!io.trace.contains(&"retire-entry") && !io.trace.contains(&"retire-return"));
            // Restoring observable facts cannot revive an owner whose
            // post-insert acknowledgement was already contradictory.
            io.damage = None;
            io.providers.insert(1);
            io.entries.insert(1);
            io.returns.insert(1);
            io.next_stage();
            assert_eq!(
                directory.stage_with(
                    &mut io,
                    &mut history,
                    growth_reservation(),
                    &pool.reserver()
                ),
                BankPublication::Refused(BankRefusal::Quarantined)
            );
            assert!(io.trace.is_empty());
            assert_eq!(
                directory.validate_read_plan(&history),
                Err(BankRefusal::Quarantined)
            );
        }
    }
}

#[test]
fn consumed_rollback_holes_preserve_historical_positions() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    let old = io.routes[&0];
    history.extend_exact(plan(2)).unwrap();
    io.next_stage();
    io.commit_absent = true;
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::RolledBack { .. }
    ));
    assert_eq!(directory.allocated_high_water(), 2);
    assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0]);
    assert!(
        !io.trace.contains(&"remove-bank"),
        "rollback must preserve the shared old bank"
    );
    io.next_stage();
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Allocated)
    ));
    assert!(io.trace.is_empty());
    assert!(!history.is_active(1));
    assert_eq!(history.counter_consumed_end(), 2);
    history.extend_exact(plan(2)).unwrap();
    assert_eq!(
        history
            .slots
            .iter()
            .map(|slot| slot.index)
            .collect::<Vec<_>>(),
        [0, 1, 2]
    );
    assert!(!history.is_active(1) && history.is_active(2));
    assert_eq!(physical(&history.slots[1]), physical(&history.slots[2]));
    io.next_stage();
    io.commit_absent = false;
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    assert_eq!(directory.allocated_high_water(), 3);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 2]);
    assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0, 2]);
    assert_eq!(io.routes[&0], old);
    assert_eq!((io.routes[&2].bank, io.routes[&2].cell), (0, 2));
    // The actual transaction consumes this same plan; retries keep the hole.
    assert_eq!(history.counter_consumed_end(), 3);
}

#[test]
fn same_plan_preflight_refusals_leave_history_and_native_state_unchanged() {
    for case in 0..8 {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        let mut envelope = growth_reservation();
        let reason = match case {
            0 => {
                history = AttachPlan::from_slots(vec![slot(0, 1)]);
                BankRefusal::Shape(BankShapeCause::PlanNotCounters)
            }
            1 => {
                history.slots[0].index = 1;
                BankRefusal::Topology
            }
            2 => {
                history = plan(2);
                history.slots[1].object = history.slots[0].object;
                BankRefusal::Topology
            }
            3 => {
                history.deactivate(0);
                BankRefusal::Topology
            }
            4 => {
                envelope.retained_bytes = 48;
                BankRefusal::Budget
            }
            5 => {
                io.cpus = 0;
                BankRefusal::Topology
            }
            6 => {
                io.target_refusal = Some(BankRefusal::Ownership);
                BankRefusal::Ownership
            }
            _ => {
                // Native preflight also owns CPU/stop/backend continuity.
                io.target_refusal = Some(BankRefusal::Topology);
                BankRefusal::Topology
            }
        };
        let before = history.slots.clone();
        let active: Vec<_> = (0..history.slots.len())
            .map(|index| history.is_active(index as u32))
            .collect();
        let charged = pool.snapshot().charged_bytes;
        assert_eq!(
            directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
            BankPublication::Refused(reason),
            "preflight case {case}"
        );
        assert_eq!(history.counter_consumed_end(), 0, "case {case}");
        assert_eq!(history.slots, before, "case {case}");
        assert_eq!(
            (0..history.slots.len())
                .map(|index| history.is_active(index as u32))
                .collect::<Vec<_>>(),
            active,
            "case {case}"
        );
        assert_eq!(directory.allocated_high_water(), 0);
        assert_eq!(directory.next_transaction, NonZeroU64::new(1));
        assert!(directory.budget.is_none() && !directory.quarantined);
        assert!(
            io.trace
                .iter()
                .all(|step| matches!(*step, "validate" | "observe"))
        );
        assert!(io.maps.is_empty() && io.outer.is_empty() && io.routes.is_empty());
        assert!(io.commits.is_empty() && io.attempted.is_empty());
        assert!(io.providers.is_empty() && io.entries.is_empty() && io.returns.is_empty());
        assert!(io.held.is_empty());
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }
}

#[test]
fn counter_growth_stages_fresh_adopted_plan_after_prefix() {
    // The Engine growth seam: the candidate plan is rebuilt fresh
    // (unconsumed) and adopts the staged prefix from the directory
    // high-water before staging its tail — the same adopt
    // `Session::stage_counter_growth` performs. The fresh tail must
    // publish exactly its extent.
    let (_fixture, pins, first, second, _) = growth_provider_fixture();
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let keepalive = CounterKeepalive::precharge_with_geometry(
        &pool.reserver(),
        16 * 1024 * 1024,
        BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
    )
    .unwrap();
    let policy =
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap());
    let mut history = AttachPlan::from_slots_with_policy(vec![first.clone()], policy).unwrap();
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    io.target_store = Some(&pins);
    io.provider_owner = Some(&keepalive.custody);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 0, end: 1 }
    ));
    let mut candidate = AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap();
    assert_eq!(candidate.counter_consumed_end(), 0);
    candidate.adopt_counter_consumed(1).unwrap();
    io.next_stage();
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut candidate,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 1, end: 2 }
    ));
    assert_eq!(candidate.counter_consumed_end(), 2);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 1]);
}

#[test]
fn counter_growth_fresh_plan_without_adopt_refuses_without_publish() {
    // Failure twin: without the adopt, the fresh candidate's consumed
    // floor disagrees with the directory and staging refuses before
    // any native work, leaving the published prefix intact.
    let (_fixture, pins, first, second, _) = growth_provider_fixture();
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let keepalive = CounterKeepalive::precharge_with_geometry(
        &pool.reserver(),
        16 * 1024 * 1024,
        BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
    )
    .unwrap();
    let policy =
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap());
    let mut history = AttachPlan::from_slots_with_policy(vec![first.clone()], policy).unwrap();
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    io.target_store = Some(&pins);
    io.provider_owner = Some(&keepalive.custody);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    let mut candidate = AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap();
    io.next_stage();
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut candidate,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(
        check,
        Some("counter plan consumed prefix differs from the staged length")
    );
    assert_eq!(candidate.counter_consumed_end(), 0);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
    assert_eq!(io.routes.len(), 1, "no fresh route was inserted");
}

#[test]
fn counter_growth_ceiling_refusal_carries_requested_and_ceiling_counts() {
    // The growth seam checks the plan budget before building bank
    // extents, so the 8,193rd endpoint refuses with the budget (and
    // its counts) instead of a shape error. In-budget plans pass
    // through to the extent shape check.
    let growth = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    assert_eq!(
        counter_growth_ceiling_refusal(8193, budget, growth),
        Some(BankRefusal::BudgetExhausted {
            resource: COUNTER_ENDPOINT_CEILING_RESOURCE,
            needed: 8193,
            available: 8192,
        })
    );
    assert_eq!(counter_growth_ceiling_refusal(8192, budget, growth), None);
    assert_eq!(counter_growth_ceiling_refusal(512, budget, growth), None);
    // The tighter of the budget and the geometry wins: a small budget
    // on the growth geometry refuses at the budget.
    let small = crate::capacity::CounterBudget::new(512).unwrap();
    assert_eq!(
        counter_growth_ceiling_refusal(513, small, growth),
        Some(BankRefusal::BudgetExhausted {
            resource: COUNTER_ENDPOINT_CEILING_RESOURCE,
            needed: 513,
            available: 512,
        })
    );
    assert_eq!(counter_growth_ceiling_refusal(512, small, growth), None);
}

#[test]
fn counter_stage_check_names_inactive_fresh_slots() {
    // The a2-7a root shape: loader arming retired every endpoint, so the
    // Engine stages an all-inactive plan and the refusal must name it.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(2);
    history.deactivate(0);
    history.deactivate(1);
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("counter plan has inactive fresh slots"));
    // The bare twin is unchanged: same value, no name in the value.
    io.next_stage();
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Topology)
    );
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Topology)
    ));
}

#[test]
fn counter_stage_check_names_non_dense_indices() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    history.slots[0].index = 1;
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("counter plan slot indices are not dense"));
}

#[test]
fn counter_stage_check_names_duplicate_endpoints() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(2);
    history.slots[1].object = history.slots[0].object;
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("counter plan has duplicate physical endpoints"));
}

#[test]
fn counter_stage_check_names_consumed_mismatch() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    io.next_stage();
    let mut fresh = plan(2);
    let (publication, check) =
        directory.stage_with_detailed(&mut io, &mut fresh, growth_reservation(), &pool.reserver());
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(
        check,
        Some("counter plan consumed prefix differs from the staged length")
    );
}

#[test]
fn counter_stage_check_names_budget_mismatch() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    io.next_stage();
    let mut other = AttachPlan::from_slots_with_policy(
        vec![slot(0, 1)],
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(1024).unwrap()),
    )
    .unwrap();
    let (publication, check) =
        directory.stage_with_detailed(&mut io, &mut other, growth_reservation(), &pool.reserver());
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(
        check,
        Some("counter plan budget differs from the staged budget")
    );
}

#[test]
fn counter_stage_check_names_key_mismatch() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    io.next_stage();
    let mut other = AttachPlan::from_slots_with_policy(
        vec![slot(0, 2)],
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap()),
    )
    .unwrap();
    other.consume_counter_extent(0, 1).unwrap();
    let (publication, check) =
        directory.stage_with_detailed(&mut io, &mut other, growth_reservation(), &pool.reserver());
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("counter plan slot differs from the staged key"));
}

#[test]
fn counter_stage_check_names_scripted_target_refusal() {
    // The fake names its script so tests can pin the IO half of the
    // check channel end to end.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    io.target_refusal = Some(BankRefusal::Topology);
    let mut history = plan(1);
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("scripted target refusal"));
}

#[test]
fn counter_stage_check_stays_empty_without_topology() {
    // Non-Topology refusals name themselves and carry no check name.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    io.target_refusal = Some(BankRefusal::Ownership);
    let mut history = plan(1);
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(
        publication,
        BankPublication::Refused(BankRefusal::Ownership)
    );
    assert_eq!(check, None);
    io.next_stage();
    io.target_refusal = None;
    let mut detailed = AttachPlan::from_slots(vec![slot(0, 1)]);
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut detailed,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(
        publication,
        BankPublication::Refused(BankRefusal::Shape(BankShapeCause::PlanNotCounters))
    );
    assert_eq!(check, None);
}

#[test]
fn counter_scope_admission_covers_process_and_machine_scopes() {
    // Cgroup/system sessions stage through the same seam: their links
    // are offset-based (scope-independent counts) with membership
    // enforced by the in-BPF scope gate. The diagnostic-only
    // calling-process scope is never a session scope.
    use aya::programs::uprobe::UProbeScope;
    use std::num::NonZeroU32;
    assert!(super::counter_scope_admitted(UProbeScope::OneProcess(
        NonZeroU32::new(7).unwrap()
    )));
    assert!(
        super::counter_scope_admitted(UProbeScope::AllProcesses),
        "cgroup/system sessions stage through the same seam"
    );
    assert!(!super::counter_scope_admitted(UProbeScope::CallingProcess));
}

#[test]
fn native_target_gate_names_each_predicate_in_order() {
    // Each predicate names its own failure, the first failure wins,
    // and a clear gate passes.
    assert_eq!(
        native_target_gate(true, true, true, true, Some(2), 2),
        Err("counter session is stopping or detached")
    );
    assert_eq!(
        native_target_gate(false, false, true, true, Some(2), 2),
        Err("counter banks backend differs from the session backend")
    );
    assert_eq!(
        native_target_gate(false, true, false, true, Some(2), 2),
        Err("counter session scope is not one process or all processes")
    );
    assert_eq!(
        native_target_gate(false, true, true, false, Some(2), 2),
        Err("counter pinned provider changed")
    );
    assert_eq!(
        native_target_gate(false, true, true, true, Some(3), 2),
        Err("counter CPU count changed since preparation")
    );
    assert_eq!(
        native_target_gate(true, false, false, false, None, 2),
        Err("counter session is stopping or detached")
    );
    assert_eq!(
        native_target_gate(false, true, true, true, Some(2), 2),
        Ok(())
    );
}

#[test]
fn same_plan_initial_commit_anomalies_quarantine_without_consumption() {
    for observation in [
        CommitObservation::Exact,
        CommitObservation::Contradictory,
        CommitObservation::Unreadable,
    ] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { transaction: 1, .. }
        ));
        let old = io.routes[&0];
        history.extend_exact(plan(2)).unwrap();
        let before = history.slots.clone();
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        match observation {
            CommitObservation::Exact | CommitObservation::Contradictory => {
                io.commits.insert(
                    2,
                    CountsBankCommit {
                        first: 1,
                        end: 2,
                        configuration: if observation == CommitObservation::Exact {
                            0x0200_0018_0010_0200
                        } else {
                            0x0200_0018_0010_0201
                        },
                    },
                );
            }
            CommitObservation::Unreadable => io.initial_unreadable = true,
            CommitObservation::Absent => unreachable!(),
        }
        let commits = io.commits.clone();
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Refused(BankRefusal::Quarantined),
            "initial {observation:?}"
        );
        assert!(directory.quarantined);
        assert_eq!(directory.allocated_high_water(), 1);
        assert_eq!(directory.next_transaction, NonZeroU64::new(2));
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        assert_eq!(history.counter_consumed_end(), 1);
        assert_eq!(history.slots, before);
        assert!(history.is_active(0) && history.is_active(1));
        assert_eq!(io.trace, ["validate", "observe"]);
        assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
        assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
        assert_eq!(io.routes, BTreeMap::from([(0, old)]));
        assert_eq!(io.commits, commits);
        assert_eq!(io.attempted, BTreeSet::from([1]));
        assert_eq!(io.providers, BTreeSet::from([0]));
        assert_eq!(io.entries, BTreeSet::from([0]));
        assert_eq!(io.returns, BTreeSet::from([0]));
        assert_eq!(io.held.len(), 1);
        assert_eq!(pool.snapshot().charged_bytes, charged);
        io.next_stage();
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Refused(BankRefusal::Quarantined)
        );
        assert!(io.trace.is_empty());
        assert_eq!(
            directory.validate_read_plan(&history),
            Err(BankRefusal::Quarantined)
        );
    }
}

#[test]
fn same_plan_consumption_precedes_first_native_allocation() {
    for cut in [false, true] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        let charged = pool.snapshot().charged_bytes;
        io.failure = Some(if cut { "allocate-cut" } else { "allocate" });
        if cut {
            // Stop at the replaceable native boundary before it can mutate
            // a map. Inspect the SAME plan after unwinding, not a shadow
            // plan or a test-side consumption call.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                directory.stage_with(
                    &mut io,
                    &mut history,
                    growth_reservation(),
                    &pool.reserver(),
                )
            }));
            assert!(result.is_err());
            assert_eq!(io.trace, ["validate", "observe", "retain", "allocate"]);
            assert!(matches!(
                directory.positions[0].state,
                PositionState::Pending
            ));
            assert!(history.is_active(0));
        } else {
            assert_eq!(
                directory.stage_with(
                    &mut io,
                    &mut history,
                    growth_reservation(),
                    &pool.reserver()
                ),
                BankPublication::RolledBack {
                    transaction: 1,
                    extent: BankExtent { first: 0, end: 1 },
                    reason: BankRefusal::Native,
                }
            );
            assert_eq!(
                io.trace,
                ["validate", "observe", "retain", "allocate", "observe"]
            );
            assert!(matches!(
                directory.positions[0].state,
                PositionState::NeverPublishedRetired
            ));
            assert!(!history.is_active(0));
        }
        assert_eq!(history.counter_consumed_end(), 1, "allocation cut {cut}");
        assert_eq!(history.slots.len(), 1);
        assert_eq!(directory.allocated_high_water(), 1);
        assert_eq!(directory.next_transaction, NonZeroU64::new(2));
        assert!(directory.published_indices().next().is_none());
        assert!(io.maps.is_empty() && io.outer.is_empty() && io.routes.is_empty());
        assert!(io.commits.is_empty() && io.attempted.is_empty());
        assert_eq!(io.held.len(), 1);
        // Literal envelope: 1,048,576 retained + 65,536 metadata.
        assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
    }
}

fn same_plan_clean_rollback_keeps_holes(compact: bool) {
    for failure in ["entry", "commit"] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { transaction: 1, .. }
        ));
        let old = io.routes[&0];
        history.extend_exact(plan(3)).unwrap();
        let before = history.slots.clone();
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        io.failure = (failure == "entry").then_some("entry");
        io.commit_absent = failure == "commit";
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::RolledBack {
                transaction: 2,
                extent: BankExtent { first: 1, end: 3 },
                reason: if failure == "entry" {
                    BankRefusal::Links
                } else {
                    BankRefusal::Commit
                },
            },
            "failure {failure}, compact {compact}"
        );
        assert_eq!(history.counter_consumed_end(), 3);
        assert_eq!(history.slots, before);
        assert!(history.is_active(0) && !history.is_active(1) && !history.is_active(2));
        assert_eq!(directory.allocated_high_water(), 3);
        assert_eq!(directory.next_transaction, NonZeroU64::new(3));
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        assert!(
            directory.positions[1..]
                .iter()
                .all(|position| matches!(position.state, PositionState::NeverPublishedRetired))
        );
        assert_eq!(io.routes, BTreeMap::from([(0, old)]));
        assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
        assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
        assert_eq!(io.providers, BTreeSet::from([0]));
        assert_eq!(io.entries, BTreeSet::from([0]));
        assert_eq!(io.returns, BTreeSet::from([0]));
        assert!(!io.trace.contains(&"remove-bank"));
        assert_eq!(io.held.len(), 2);
        assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
        if compact {
            assert_eq!(
                history.excise_unlinked_tail_cells(1, &BTreeSet::from([1, 2, 99])),
                [0, 1, 2]
            );
        } else {
            history.withdraw_unlinked_additions(1);
        }
        assert_eq!(history.slots, before);
        assert_eq!(history.counter_consumed_end(), 3);
        assert!(history.validate_slot_index().is_ok());

        let delta = history.extend_exact(plan(3)).unwrap();
        assert_eq!(
            delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>(),
            [3, 4]
        );
        assert!(delta.replace.is_empty() && delta.retire.is_empty());
        assert_eq!(physical(&history.slots[1]), physical(&history.slots[3]));
        assert_eq!(physical(&history.slots[2]), physical(&history.slots[4]));
        assert!(!history.is_active(1) && !history.is_active(2));
        io.failure = None;
        io.commit_absent = false;
        io.next_stage();
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published {
                transaction: 3,
                extent: BankExtent { first: 3, end: 5 }
            }
        );
        assert_eq!(history.counter_consumed_end(), 5);
        assert_eq!(directory.allocated_high_water(), 5);
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 3, 4]);
        assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0, 3, 4]);
        assert_eq!(io.routes[&0], old);
        assert_eq!(
            (
                io.routes[&3].bank,
                io.routes[&3].cell,
                io.routes[&3].transaction
            ),
            (0, 3, 3)
        );
        assert_eq!(
            (
                io.routes[&4].bank,
                io.routes[&4].cell,
                io.routes[&4].transaction
            ),
            (0, 4, 3)
        );
        assert!(!io.trace.contains(&"allocate") && !io.trace.contains(&"inner"));
        assert_eq!(directory.validate_read_plan(&history), Ok(()));
    }
}

#[test]
fn same_plan_rollback_withdrawal_keeps_holes_and_retries_fresh_ordinals() {
    same_plan_clean_rollback_keeps_holes(false);
}

#[test]
fn same_plan_rollback_compaction_keeps_holes_and_retries_fresh_ordinals() {
    same_plan_clean_rollback_keeps_holes(true);
}

#[test]
fn same_plan_postattempt_uncertainty_retains_floor_and_paid_identities() {
    for case in 0..4 {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { transaction: 1, .. }
        ));
        let old = io.routes[&0];
        history.extend_exact(plan(2)).unwrap();
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        match case {
            0 => io.commit_wrong = true,
            1 => io.commit_unreadable = true,
            2 => io.damage = Some((2, GrowthDamage::Provider)),
            _ => {
                io.commit_absent = true;
                io.failure = Some("retire");
            }
        }
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Quarantined {
                transaction: 2,
                extent: BankExtent { first: 1, end: 2 }
            },
            "uncertainty {case}"
        );
        assert_eq!(history.counter_consumed_end(), 2);
        assert!(history.is_active(0) && history.is_active(1));
        assert_eq!(directory.allocated_high_water(), 2);
        assert_eq!(directory.next_transaction, NonZeroU64::new(3));
        assert!(matches!(
            directory.positions[1].state,
            PositionState::Pending
        ));
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
        assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
        assert_eq!(io.routes[&0], old);
        assert_eq!(io.entries, BTreeSet::from([0, 1]));
        assert_eq!(io.returns, BTreeSet::from([0, 1]));
        assert_eq!(io.held.len(), 2);
        assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
        assert!(!io.trace.contains(&"remove-bank"));
        if case == 3 {
            assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0]);
            assert!(io.trace.contains(&"remove-route") && io.trace.contains(&"retire-entry"));
        } else {
            assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0, 1]);
            assert!(!io.trace.contains(&"remove-route") && !io.trace.contains(&"retire-entry"));
        }
        io.next_stage();
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Refused(BankRefusal::Quarantined)
        );
        assert!(io.trace.is_empty());
        assert_eq!(history.counter_consumed_end(), 2);
        assert_eq!(
            directory.validate_read_plan(&history),
            Err(BankRefusal::Quarantined)
        );
    }
}

#[test]
fn same_plan_success_consumes_once_and_keeps_inactive_published_history() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published {
            transaction: 1,
            extent: BankExtent { first: 0, end: 1 }
        }
    );
    assert_eq!(history.counter_consumed_end(), 1);
    let old = io.routes[&0];
    history.extend_exact(plan(2)).unwrap();
    history.deactivate(0);
    io.next_stage();
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published {
            transaction: 2,
            extent: BankExtent { first: 1, end: 2 }
        }
    );
    assert_eq!(history.counter_consumed_end(), 2);
    assert!(!history.is_active(0) && history.is_active(1));
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 1]);
    assert_eq!(directory.validate_read_plan(&history), Ok(()));
    assert_eq!(io.routes[&0], old);
    assert_eq!(
        io.trace,
        [
            "validate", "observe", "retain", "route", "return", "entry", "verify", "commit",
            "verify", "observe"
        ]
    );
    let charged = pool.snapshot().charged_bytes;
    io.next_stage();
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Allocated)
    );
    assert!(io.trace.is_empty());
    assert_eq!(history.counter_consumed_end(), 2);
    assert_eq!(directory.allocated_high_water(), 2);
    assert_eq!(directory.next_transaction, NonZeroU64::new(3));
    assert_eq!(io.held.len(), 2);
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn same_plan_floor_mismatch_refuses_rebuilt_input_before_io() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { transaction: 1, .. }
    ));
    let old = io.routes[&0];
    let charged = pool.snapshot().charged_bytes;
    let mut rebuilt = plan(2);
    io.next_stage();
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut rebuilt,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Topology)
    );
    assert!(io.trace.is_empty());
    assert_eq!(rebuilt.counter_consumed_end(), 0);
    assert_eq!(history.counter_consumed_end(), 1);
    assert_eq!(directory.allocated_high_water(), 1);
    assert_eq!(directory.next_transaction, NonZeroU64::new(2));
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
    assert_eq!(io.routes, BTreeMap::from([(0, old)]));
    assert_eq!(io.held.len(), 1);
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn scaled_charge_refusal_precedes_every_native_operation() {
    let mut failures = Vec::new();
    for case in 0..8 {
        let mut bad = growth_reservation();
        match case {
            0 => bad.retained_bytes = 48, // One cell at two CPUs, not a full512-cell bank.
            1 => bad.transient_bytes = 1,
            2 => bad.metadata_bytes = 1,
            3 => bad.file_descriptors = 1,
            4 => bad.retained_bytes = usize::MAX,
            5 => bad.metadata_bytes = usize::MAX,
            6 => bad.metadata_bytes = 0,
            _ => bad.file_descriptors = 0,
        }
        failures.push((2, bad));
    }
    failures.extend([
        (0, growth_reservation()),
        (usize::MAX, growth_reservation()),
    ]);
    for (cpus, bad) in failures {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        io.cpus = cpus;
        let charged = pool.snapshot().charged_bytes;
        assert!(matches!(
            directory.stage_with(&mut io, &mut plan(1), bad, &pool.reserver()),
            BankPublication::Refused(BankRefusal::Budget | BankRefusal::Topology)
        ));
        assert!(io.trace.is_empty() && io.maps.is_empty() && io.routes.is_empty());
        assert_eq!(pool.snapshot().charged_bytes, charged);
        assert_eq!(directory.allocated_high_water(), 0);
    }
    // At1024 possible CPUs a whole bank needs12,582,912 payload bytes.
    // The one-cell amount is only24,576: metadata and FD headroom are
    // deliberately ample, so forgetting the other511 cells is causal.
    // The fixed kernel maps alone (~555 MiB at P=1024) exceed the 256 MiB
    // cap, so even the funded envelope refuses the memory cap here.
    let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    assert_eq!(geometry.bank_payload_bytes(1024), Ok(12_582_912));
    for enough in [false, true] {
        let pool = SemanticResourcePool::reference_limit(128 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        io.cpus = 1024;
        let envelope = BankReservation {
            retained_bytes: if enough {
                32 * 1024 * 1024
            } else {
                1024 * 1024
            },
            transient_bytes: 8 * 1024 * 1024,
            metadata_bytes: 1024 * 1024,
            file_descriptors: 65_536,
        };
        let result = directory.stage_with(&mut io, &mut plan(1), envelope, &pool.reserver());
        if enough {
            assert_eq!(
                result,
                BankPublication::Refused(BankRefusal::BudgetExhausted {
                    resource: "counter-memory-limit",
                    needed: 568_068_096,
                    available: 268_435_456,
                }),
                "funded P=1024 refuses the kernel map cap: {result:?}"
            );
            assert!(io.trace.is_empty() && io.maps.is_empty());
            assert!(io.routes.is_empty(), "no route survives the refusal");
            assert_eq!(directory.allocated_high_water(), 0);
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        } else {
            assert_eq!(result, BankPublication::Refused(BankRefusal::Budget));
            assert!(io.trace.is_empty() && io.maps.is_empty());
            assert!(io.routes.is_empty(), "no route survives the refusal");
            assert_eq!(directory.allocated_high_water(), 0);
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        }
    }
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    history.extend_exact(plan(2)).unwrap();
    let old = io.routes[&0];
    let charged = pool.snapshot().charged_bytes;
    io.next_stage();
    let refused = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH);
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &refused.reserver()
        ),
        BankPublication::Refused(BankRefusal::Budget)
    );
    assert!(io.trace.is_empty());
    assert_eq!(io.routes[&0], old);
    assert_eq!(pool.snapshot().charged_bytes, charged);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
}

#[test]
fn full_width_transaction_commit_rejects_high32_alias() {
    let high = 0x1_0000_0007;
    let commit = CountsBankCommit {
        first: 0,
        end: 1,
        configuration: 0x0200_0018_0010_0200,
    };
    let route = CountsBankRoute {
        transaction: 7,
        first: 0,
        end: 1,
        bank: 0,
        cell: 0,
        inner_id: 101,
        reserved_zero: 0,
    };
    assert!(
        StagedExtent::checked(
            NonZeroU64::new(high).unwrap(),
            commit,
            vec![(0, route)],
            vec![(0, 101)]
        )
        .is_err()
    );
    for missing_high in [false, true] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        directory.next_transaction = NonZeroU64::new(high);
        let mut io = GrowthIo::new(&pool);
        io.commits.insert(7, commit);
        io.commit_absent = missing_high;
        let publication = directory.stage_with(
            &mut io,
            &mut plan(1),
            growth_reservation(),
            &pool.reserver(),
        );
        assert_eq!(io.commits[&7], commit);
        if missing_high {
            assert!(matches!(publication, BankPublication::RolledBack { .. }));
            assert!(io.routes.is_empty() && io.maps.is_empty());
            assert!(!io.commits.contains_key(&high));
            assert!(directory.published_indices().next().is_none());
        } else {
            assert!(
                matches!(publication, BankPublication::Published { transaction, .. } if transaction == high)
            );
            assert_eq!(io.routes[&0].transaction, high);
            assert_eq!(io.commits[&high], commit);
            assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        }
    }
}

#[test]
fn fixed_counter_roots_resolve_abis_then_attach_returns_before_entries() {
    use crate::attach::{
        CapturePolicy, StaticRoots, attach_targets_observed_with_roots, pid_continuity,
    };
    use p11scope_manifest::elf::ElfAbi;
    use std::cell::RefCell;

    let slots = plan(2).slots;
    let calls = RefCell::new(Vec::new());
    let outcome = attach_targets_observed_with_roots(
        &slots,
        CapturePolicy::Counter(CounterMode::Counts),
        false,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        |slot| {
            calls.borrow_mut().push(("abi", slot.index));
            Ok(ElfAbi::Lp64)
        },
        |program, slot, _| {
            calls.borrow_mut().push((program, slot.index));
            pid_continuity::NativeAttempt {
                started_ns: Some(1),
                result: Ok(()),
            }
        },
        |_| Some(2),
    )
    .unwrap();
    assert!(outcome.failures.is_empty());
    assert_eq!(outcome.completed.len(), 2);
    assert_eq!(
        calls.into_inner(),
        vec![
            ("abi", 0),
            ("abi", 1),
            ("p11_counter_bank_return", 0),
            ("p11_counter_bank_return", 1),
            ("p11_counter_bank_entry", 0),
            ("p11_counter_bank_entry", 1),
        ]
    );
    let mut attached = false;
    let refused = attach_targets_observed_with_roots(
        &slots,
        CapturePolicy::AggregateOnly,
        false,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        |_| Ok(ElfAbi::Ilp32),
        |_, _, _| {
            attached = true;
            pid_continuity::NativeAttempt {
                started_ns: None,
                result: Ok(()),
            }
        },
        |_| None,
    );
    assert!(refused.is_err(), "this bounded host proof is LP64 only");
    assert!(!attached, "all ABI validation precedes the first link");
    let mut legacy_attached = false;
    let legacy_refused = attach_targets_observed_with_roots(
        &slots,
        CapturePolicy::AggregateOnly,
        false,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| {
            legacy_attached = true;
            pid_continuity::NativeAttempt {
                started_ns: None,
                result: Ok(()),
            }
        },
        |_| None,
    );
    assert!(
        legacy_refused.is_err(),
        "legacy aggregate policy must not take bank roots"
    );
    assert!(!legacy_attached, "policy refusal precedes the first link");
    let mut mismatched_attached = false;
    let mismatched = attach_targets_observed_with_roots(
        &slots,
        CapturePolicy::Counter(CounterMode::Timestamps),
        false,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| {
            mismatched_attached = true;
            pid_continuity::NativeAttempt {
                started_ns: None,
                result: Ok(()),
            }
        },
        |_| None,
    );
    assert!(
        mismatched.is_err(),
        "a timestamps policy must not take counts bank roots"
    );
    assert!(!mismatched_attached, "mode refusal precedes the first link");
}

#[derive(Default)]
struct Native {
    trace: Vec<&'static str>,
    inners: BTreeMap<u32, u32>,
    metadata: BTreeMap<u32, BankMetadata>,
    commits: BTreeMap<u64, BankCommit>,
    entries: BTreeSet<u32>,
    returns: BTreeSet<u32>,
    held: Vec<ResourceLease>,
    acknowledgements: Vec<CommitAck>,
    attempted: BTreeSet<u64>,
    fail: Option<&'static str>,
    foreign_inner: Option<u32>,
    failed_delete: bool,
    failed_retire: bool,
    provider_guard: Option<(PinnedObjects, [Option<RetainedInventoryTarget>; BANKS])>,
}

impl BankIo for Native {
    fn possible_cpus(&self) -> usize {
        2
    }
    fn validate_targets(
        &mut self,
        slots: &[Slot],
        published: &[u32],
        _fresh: BankExtent,
        _old_capacity: usize,
    ) -> Result<(), BankRefusal> {
        self.trace.push("validate");
        let published = legacy_indices_mask(published.iter().copied())?;
        if let Some((pins, retained)) = &self.provider_guard {
            validate_provider_slots(slots, pins, published, |index| {
                retained[index as usize].as_ref()
            })?;
        }
        Ok(())
    }

    fn retain_charge(&mut self, charge: ResourceLease) {
        self.held.push(charge);
    }

    fn allocate_bank(&mut self, slot: u32, all_slots: &[Slot]) -> Result<u32, BankRefusal> {
        assert!(
            !self.held.is_empty(),
            "precharge precedes native allocation"
        );
        self.trace.push("allocate");
        if self.fail == Some("allocate") {
            return Err(BankRefusal::Native);
        }
        if self.foreign_inner == Some(slot) {
            self.inners.insert(slot, 99);
        }
        if let Some((pins, retained)) = &mut self.provider_guard {
            let target = all_slots.get(slot as usize).ok_or(BankRefusal::Topology)?;
            retained[slot as usize] = Some(
                pins.retain_inventory_target(target.object)
                    .map_err(|_| BankRefusal::Ownership)?,
            );
        }
        Ok(slot + 1)
    }

    fn insert_inner(&mut self, slot: u32, expected_id: u32) -> Result<(), BankRefusal> {
        self.trace.push("inner");
        if self.inners.contains_key(&slot) {
            return Err(BankRefusal::Quarantined);
        }
        self.inners.insert(slot, expected_id);
        Ok(())
    }

    fn insert_route(&mut self, slot: u32, route: CountsBankRoute) -> Result<(), BankRefusal> {
        self.trace.push("metadata");
        if self.fail == Some("metadata") || self.metadata.contains_key(&slot) {
            return Err(BankRefusal::Native);
        }
        let metadata = legacy_route(slot, route)?;
        self.metadata.insert(slot, metadata);
        Ok(())
    }

    fn attach_inactive(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        assert!(slots.iter().all(|slot| {
            let metadata = self.metadata[&slot.index];
            !self.commits.contains_key(&metadata.transaction)
        }));
        self.trace.push("return");
        self.returns.extend(slots.iter().map(|slot| slot.index));
        self.trace.push("entry");
        if self.fail == Some("entry") {
            return Err(BankRefusal::Links);
        }
        self.entries.extend(slots.iter().map(|slot| slot.index));
        Ok(())
    }

    fn verify_candidate(
        &mut self,
        expected: &StagedExtent,
        all_slots: &[Slot],
        _published: &[u32],
    ) -> CandidateCheck {
        self.trace.push("verify");
        assert_eq!(all_slots.len(), expected.commit.end as usize);
        if let Some((pins, retained)) = &self.provider_guard {
            let Ok(all) = legacy_indices_mask(all_slots.iter().map(|slot| slot.index)) else {
                return CandidateCheck::Contradictory;
            };
            if validate_provider_slots(all_slots, pins, all, |index| {
                retained[index as usize].as_ref()
            })
            .is_err()
            {
                return CandidateCheck::Contradictory;
            }
        }
        for &(slot, route) in &expected.routes {
            let Ok(wire) = legacy_route(slot, route) else {
                return CandidateCheck::Contradictory;
            };
            if self.metadata.get(&slot) != Some(&wire)
                || self.inners.get(&route.bank) != Some(&route.inner_id)
                || !expected.bank_ids.contains(&(route.bank, route.inner_id))
                || !self.entries.contains(&slot)
                || !self.returns.contains(&slot)
            {
                return CandidateCheck::Contradictory;
            }
        }
        CandidateCheck::Exact
    }

    fn insert_commit(
        &mut self,
        transaction: u64,
        commit: CountsBankCommit,
    ) -> Result<(), BankRefusal> {
        let commit = legacy_commit(commit)?;
        self.trace.push("commit");
        self.attempted.insert(transaction);
        assert!(!self.commits.contains_key(&transaction));
        if self.fail != Some("commit-absent") {
            self.commits.insert(transaction, commit);
        }
        if self.fail == Some("commit-absent") || self.fail == Some("commit-ack-lost") {
            Err(BankRefusal::Commit)
        } else {
            Ok(())
        }
    }

    fn observe_commit(
        &mut self,
        transaction: u64,
        expected: CountsBankCommit,
    ) -> CommitObservation {
        self.trace.push("ack");
        let acknowledgement =
            if self.attempted.contains(&transaction) && !self.acknowledgements.is_empty() {
                self.acknowledgements.remove(0)
            } else {
                match self.commits.get(&transaction) {
                    Some(commit) => CommitAck::Present(*commit),
                    None => CommitAck::Absent,
                }
            };
        match acknowledgement {
            CommitAck::Absent => CommitObservation::Absent,
            CommitAck::Present(actual) if legacy_commit(expected) == Ok(actual) => {
                CommitObservation::Exact
            }
            CommitAck::Present(_) => CommitObservation::Contradictory,
            CommitAck::Unreadable => CommitObservation::Unreadable,
        }
    }

    fn remove_route_owned(
        &mut self,
        slot: u32,
        expected: CountsBankRoute,
    ) -> Result<(), BankRefusal> {
        let expected = legacy_route(slot, expected)?;
        self.trace.push("remove-metadata");
        if self.failed_delete || self.metadata.get(&slot) != Some(&expected) {
            return Err(BankRefusal::Ownership);
        }
        self.metadata.remove(&slot);
        Ok(())
    }

    fn remove_new_bank_owned(&mut self, slot: u32, expected_id: u32) -> Result<(), BankRefusal> {
        self.trace.push("remove-inner");
        if self.failed_delete || self.inners.get(&slot) != Some(&expected_id) {
            return Err(BankRefusal::Ownership);
        }
        self.inners.remove(&slot);
        Ok(())
    }

    fn retire_links(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        self.trace.push("retire-links");
        if self.failed_retire {
            Err(BankRefusal::Links)
        } else {
            for slot in slots {
                self.entries.remove(&slot.index);
                self.returns.remove(&slot.index);
            }
            Ok(())
        }
    }
}

#[test]
fn staging_precharges_before_native_mutation_and_links_return_first() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut directory = BankDirectory::default();
    let mut native = Native::default();
    assert!(matches!(
        directory.stage_with(&mut native, &mut plan(2), reservation(), &pool.reserver()),
        BankPublication::Published {
            extent: BankExtent { first: 0, end: 2 },
            ..
        }
    ));
    let return_at = native
        .trace
        .iter()
        .position(|step| *step == "return")
        .unwrap();
    let entry_at = native
        .trace
        .iter()
        .position(|step| *step == "entry")
        .unwrap();
    let commit_at = native
        .trace
        .iter()
        .position(|step| *step == "commit")
        .unwrap();
    assert!(return_at < entry_at && entry_at < commit_at);
    assert!(pool.snapshot().charged_bytes > SEMANTIC_TRANSITION_SCRATCH);

    // The actual Session gate must remain closed outside the transaction,
    // and a refused overlapping admission must not clear the first guard.
    let banks = CounterBanks {
        geometry: BankGeometry::legacy(),
        directory: Arc::new(Mutex::new(BankDirectory::default())),
        keepalive: CounterKeepalive::precharge(&pool.reserver(), 4096).unwrap(),
        cpus: 2,
        backend: super::super::AttachBackend::Singles,
        link_staging: Arc::new(AtomicU64::new(0)),
        terminal: None,
        detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
    };
    let targets = plan(2).slots;
    assert!(!banks.permits_link_stage(&targets));
    let stage = banks.begin_link_stage(2).unwrap();
    assert!(banks.permits_link_stage(&targets));
    assert!(!banks.permits_link_stage(&targets[..1]));
    assert!(banks.begin_link_stage(1).is_err());
    assert!(banks.permits_link_stage(&targets));
    drop(stage);
    assert!(!banks.permits_link_stage(&targets));

    let refused = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH);
    let mut native = Native::default();
    let mut directory = BankDirectory::default();
    assert_eq!(
        directory.stage_with(
            &mut native,
            &mut plan(1),
            reservation(),
            &refused.reserver()
        ),
        BankPublication::Refused(BankRefusal::Budget)
    );
    assert!(native.trace.is_empty());
    assert_eq!(directory.legacy_published_mask().unwrap(), 0);
    drop(native);
}

#[test]
fn exact_commit_ack_publishes_once_and_preserves_old_routes() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut directory = BankDirectory::default();
    let mut native = Native::default();
    let mut history = plan(1);
    let BankPublication::Published {
        transaction: old,
        extent: BankExtent { first: 0, end: 1 },
    } = directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver())
    else {
        panic!("first real transaction did not publish");
    };
    let original = native.metadata[&0];
    history.extend_exact(plan(2)).unwrap();
    native.fail = Some("commit-ack-lost");
    let BankPublication::Published {
        transaction: new,
        extent: BankExtent { first: 1, end: 2 },
    } = directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver())
    else {
        panic!("matching readback must resolve lost syscall acknowledgement");
    };
    assert!(new > old);
    assert_eq!(native.metadata[&0], original);
    assert_eq!(original.transaction, old);
    assert_eq!(native.metadata[&1].transaction, new);
    assert_eq!(native.commits[&old].mask, 1);
    assert_eq!(native.commits[&new].mask, 2);
    assert_eq!(directory.legacy_published_mask().unwrap(), 3);
    assert!(directory.validate_read_plan(&history).is_ok());

    let before = native.trace.len();
    history.slots[0].object = PinnedObjectId(99);
    assert_eq!(
        directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Topology)
    );
    assert_eq!(
        native.trace.len(),
        before,
        "mismatch precedes native mutation"
    );
    assert_eq!(directory.legacy_published_mask().unwrap(), 3);
}

#[test]
fn absent_commit_rolls_back_only_candidate_owned_keys() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    for failure in ["metadata", "entry", "commit-absent"] {
        let mut directory = BankDirectory::default();
        let mut native = Native {
            fail: Some(failure),
            ..Native::default()
        };
        let mut history = plan(2);
        assert!(
            matches!(
                directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
                BankPublication::RolledBack { .. }
            ),
            "{failure}"
        );
        assert!(native.inners.is_empty(), "{failure}");
        assert!(native.metadata.is_empty(), "{failure}");
        assert!(native.commits.is_empty(), "{failure}");
        assert_eq!(directory.legacy_published_mask().unwrap(), 0);
        assert!(
            !native.held.is_empty(),
            "cleanup custody retains the charge"
        );
        let before = native.trace.len();
        assert!(matches!(
            directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
            BankPublication::Refused(BankRefusal::Allocated)
        ));
        assert_eq!(
            native.trace.len(),
            before,
            "allocated positions are never revived"
        );
    }
    let mut directory = BankDirectory::default();
    let mut native = Native {
        foreign_inner: Some(0),
        ..Native::default()
    };
    assert!(matches!(
        directory.stage_with(&mut native, &mut plan(1), reservation(), &pool.reserver()),
        BankPublication::Quarantined { .. }
    ));
    assert_eq!(native.inners.get(&0), Some(&99));
    assert!(!native.trace.contains(&"remove-inner"));
    assert!(!native.trace.contains(&"commit"));
    assert_eq!(
        directory.validate_read_plan(&plan(1)),
        Err(BankRefusal::Quarantined)
    );
}

#[test]
fn ambiguous_ack_retains_custody_and_refuses_reads() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    for acknowledgement in [
        CommitAck::Unreadable,
        CommitAck::Present(BankCommit {
            mask: 2,
            configuration: BANK_CONFIG,
        }),
        CommitAck::Present(BankCommit {
            mask: 1,
            configuration: BANK_CONFIG ^ 1,
        }),
    ] {
        let mut directory = BankDirectory::default();
        let mut native = Native {
            acknowledgements: vec![acknowledgement],
            ..Native::default()
        };
        let mut history = plan(1);
        assert!(matches!(
            directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
            BankPublication::Quarantined { .. }
        ));
        assert_eq!(native.inners.len(), 1);
        assert_eq!(native.metadata.len(), 1);
        assert!(!native.held.is_empty());
        assert!(!native.trace.contains(&"remove-inner"));
        assert_eq!(
            directory.validate_read_plan(&history),
            Err(BankRefusal::Quarantined)
        );
        history.extend_exact(plan(2)).unwrap();
        let before = native.trace.len();
        assert_eq!(
            directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
            BankPublication::Refused(BankRefusal::Quarantined)
        );
        assert_eq!(native.trace.len(), before);
    }
    let mut directory = BankDirectory::default();
    let mut native = Native {
        fail: Some("commit-absent"),
        failed_delete: true,
        ..Native::default()
    };
    assert!(matches!(
        directory.stage_with(&mut native, &mut plan(1), reservation(), &pool.reserver()),
        BankPublication::Quarantined { .. }
    ));
    assert!(!native.inners.is_empty());
    assert!(!native.held.is_empty());
    assert_eq!(
        directory.validate_read_plan(&plan(1)),
        Err(BankRefusal::Quarantined)
    );
    let mut directory = BankDirectory::default();
    let mut native = Native {
        fail: Some("commit-absent"),
        failed_retire: true,
        ..Native::default()
    };
    assert!(matches!(
        directory.stage_with(&mut native, &mut plan(1), reservation(), &pool.reserver()),
        BankPublication::Quarantined { .. }
    ));
    assert!(
        !native.held.is_empty(),
        "uncertain real link close retains all charges"
    );
    assert_eq!(
        directory.validate_read_plan(&plan(1)),
        Err(BankRefusal::Quarantined)
    );
}

#[test]
fn native_limits_and_transaction_exhaustion_refuse_before_mutation() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut native = Native::default();
    let mut directory = BankDirectory::default();
    assert_eq!(
        directory.stage_with(&mut native, &mut plan(3), reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Shape(BankShapeCause::PlanBudgetMismatch)),
    );
    let mut aliases = plan(2);
    aliases.slots[1].object = aliases.slots[0].object;
    assert_eq!(
        directory.stage_with(&mut native, &mut aliases, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Topology),
    );
    assert!(native.trace.is_empty());
    let mut history = plan(1);
    directory.next_transaction = std::num::NonZeroU64::new(u64::MAX);
    assert!(matches!(
        directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
        BankPublication::Published {
            transaction: u64::MAX,
            ..
        }
    ));
    history.extend_exact(plan(2)).unwrap();
    let before = native.trace.len();
    assert_eq!(
        directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Exhausted),
    );
    assert_eq!(native.trace.len(), before);
    history.deactivate(1);
    history.withdraw_unlinked_additions(1);
    assert_eq!(history.counter_consumed_end(), 1);
    assert_eq!(history.slots.len(), 1);
    assert!(directory.validate_read_plan(&history).is_ok());
    assert_eq!(directory.legacy_published_mask().unwrap(), 1);
}

#[test]
fn retained_provider_prefix_binds_independent_stores_before_staging_or_reading() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().unwrap();
    let old_path = dir.path().join("old-provider.so");
    let foreign_path = dir.path().join("foreign-provider.so");
    std::fs::write(&old_path, b"identical owned provider bytes").unwrap();
    std::fs::write(&foreign_path, b"identical owned provider bytes").unwrap();
    let old = real_scan_pin(&old_path, None, 1, "same-content-digest");
    let same = real_scan_pin(&old_path, None, 2, "same-content-digest");
    let foreign = real_scan_pin(&foreign_path, None, 3, "same-content-digest");
    let id = old.pinned().next().unwrap().id;
    assert_eq!(same.pinned().next().unwrap().id, id);
    assert_eq!(foreign.pinned().next().unwrap().id, id);
    let mut selected_slot = slot(0, 1);
    selected_slot.object = id;
    let policy =
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap());
    let mut selected = AttachPlan::from_slots_with_policy(vec![selected_slot], policy).unwrap();
    let retained = [Some(old.retain_inventory_target(id).unwrap()), None];
    for pins in [&old, &same] {
        assert_eq!(
            validate_provider_slots(&selected.slots, pins, 1, |index| {
                retained[index as usize].as_ref()
            }),
            Ok(()),
            "a fresh pin store of the same opened provider is valid"
        );
    }
    assert_eq!(
        validate_provider_slots(&selected.slots, &foreign, 1, |index| {
            retained[index as usize].as_ref()
        }),
        Err(BankRefusal::Ownership),
        "same local ID, offset and content do not identify the held file"
    );
    assert_eq!(
        validate_provider_slots(&selected.slots, &same, 1, |_| None),
        Err(BankRefusal::Ownership),
        "read labeling requires the actual retained prefix proof"
    );

    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut directory = BankDirectory::default();
    let mut native = Native {
        provider_guard: Some((old, retained)),
        ..Native::default()
    };
    assert!(matches!(
        directory.stage_with(&mut native, &mut selected, reservation(), &pool.reserver()),
        BankPublication::Published {
            transaction: 1,
            extent: BankExtent { first: 0, end: 1 }
        }
    ));
    // A separately built store now assigns zero to a foreign provider and
    // one to the original provider. Numeric prefix checks alone accept it.
    let mut switched = foreign;
    assert!(switched.absorb(same).is_empty());
    assert_eq!(switched.pinned().count(), 2);
    let mut appended_slot = slot(1, 2);
    appended_slot.object = switched
        .pinned()
        .map(|pin| pin.id)
        .find(|&id| id != selected.slots[0].object)
        .unwrap();
    let appended =
        AttachPlan::from_slots_with_policy(vec![selected.slots[0].clone(), appended_slot], policy)
            .unwrap();
    selected.extend_exact(appended).unwrap();
    let bindings = native.provider_guard.as_mut().unwrap();
    bindings.0 = switched;
    let charged = pool.snapshot().charged_bytes;
    let before = native.trace.len();
    assert_eq!(
        directory.stage_with(&mut native, &mut selected, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Ownership)
    );
    assert_eq!(directory.legacy_published_mask().unwrap(), 1);
    assert_eq!(directory.allocated_high_water(), 1);
    assert_eq!(directory.next_transaction.unwrap().get(), 2);
    assert_eq!(native.metadata.len(), 1);
    assert_eq!(native.commits.len(), 1);
    assert_eq!(native.held.len(), 1);
    assert_eq!(pool.snapshot().charged_bytes, charged);
    assert!(!native.trace[before..].iter().any(|step| {
        matches!(
            *step,
            "allocate" | "inner" | "metadata" | "return" | "entry" | "commit"
        )
    }));
    let mut restored = real_scan_pin(&old_path, None, 4, "same-content-digest");
    assert!(
        restored
            .absorb(real_scan_pin(&foreign_path, None, 5, "same-content-digest"))
            .is_empty()
    );
    native.provider_guard.as_mut().unwrap().0 = restored;
    assert!(matches!(
        directory.stage_with(&mut native, &mut selected, reservation(), &pool.reserver()),
        BankPublication::Published {
            transaction: 2,
            extent: BankExtent { first: 1, end: 2 }
        }
    ));
    assert_eq!(native.metadata[&0].transaction, 1);
    assert_eq!(native.commits[&1].mask, 1);
}

#[test]
fn physical_endpoint_duplicates_refuse_even_with_distinct_local_ids() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    use p11scope_manifest::maps::{Device, ObjectKey};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::write(&path, b"one owned kernel file through two mapping keys").unwrap();
    let mut pins = real_scan_pin(&path, None, 1, "provider-digest");
    let old = pins.pinned().next().unwrap().id;
    let retained = pins.retain_inventory_target(old).unwrap();
    let alias = real_scan_pin(
        &path,
        Some(ObjectKey {
            device: Device {
                major: 0,
                minor: 4021,
            },
            inode: 987654,
        }),
        2,
        "provider-digest",
    );
    assert!(pins.absorb(alias).is_empty());
    let ids: Vec<_> = pins.pinned().map(|pin| pin.id).collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert!(retained.same_object_as(&pins, ids[1]));
    let mut duplicate_slots = vec![slot(0, 1), slot(1, 2)];
    duplicate_slots[0].object = ids[0];
    duplicate_slots[1].object = ids[1];
    let duplicate = AttachPlan::from_slots_with_policy(
        duplicate_slots,
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap()),
    )
    .unwrap();
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut native = Native {
        provider_guard: Some((pins, [Some(retained), None])),
        ..Native::default()
    };
    let mut directory = BankDirectory::default();
    let mut first = AttachPlan::from_slots_with_policy(
        duplicate.slots[..1].to_vec(),
        duplicate.admission_policy(),
    )
    .unwrap();
    assert!(matches!(
        directory.stage_with(&mut native, &mut first, reservation(), &pool.reserver()),
        BankPublication::Published {
            extent: BankExtent { first: 0, end: 1 },
            ..
        }
    ));
    first.extend_exact(duplicate).unwrap();
    let before = native.trace.len();
    assert_eq!(
        directory.stage_with(&mut native, &mut first, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Ownership)
    );
    assert_eq!(directory.legacy_published_mask().unwrap(), 1);
    assert_eq!(directory.allocated_high_water(), 1);
    assert_eq!(native.commits.len(), 1);
    assert!(!native.trace[before..].contains(&"allocate"));
    let (pins, retained) = native.provider_guard.as_ref().unwrap();
    first.slots[1].file_offset += 8;
    assert_eq!(
        validate_provider_slots(&first.slots, pins, 1, |index| {
            retained[index as usize].as_ref()
        }),
        Ok(()),
        "different offsets in the same provider remain different endpoints"
    );
}

fn reader_metadata(name: &str) -> Result<super::super::ExactMapMetadata, BankRefusal> {
    let (kind, key, value, entries, flags) = match name {
        "COUNTER_BANKS" => (MapType::HashOfMaps, 4, 4, 2, 128),
        "COUNTER_BANK_META" => (MapType::Hash, 4, 24, 2, 128),
        "COUNTER_BANK_COMMIT" => (MapType::Hash, 8, 16, 2, 128),
        "COUNTER_BANK_FAULT" => (MapType::PerCpuArray, 4, 8, 1, 0),
        "COUNTER_HEALTH" => (MapType::PerCpuArray, 4, 8, 2, 0),
        "STATS" => (MapType::PerCpuArray, 4, 24, 512, 0),
        "RV_COUNTS" => (MapType::PerCpuHash, 16, 8, 4096, 0),
        "START" => (MapType::Hash, 16, 288, 16384, 0),
        _ => {
            return Err(BankRefusal::Shape(
                BankShapeCause::TestReaderMetadataUnknown,
            ));
        }
    };
    Ok(super::super::map_metadata(kind, key, value, entries, flags))
}

/// Detail-window children keep the pre-v0.7.0 4 MiB ring unless the
/// session names `--ring-bytes`; the banks carry the one resolver's
/// value, and the loader sets it from the session's `ring_bytes`.
#[test]
fn detail_child_ring_follows_the_one_resolver() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    assert_eq!(
        reader_banks(&pool).detail_child_ring_bytes(),
        crate::run::DETAIL_CHILD_RING_BYTES
    );
    assert_eq!(crate::run::DETAIL_CHILD_RING_BYTES, 4 * 1024 * 1024);
    assert_eq!(
        reader_banks(&pool)
            .with_detail_child_ring_bytes(None)
            .detail_child_ring_bytes(),
        4 * 1024 * 1024
    );
    assert_eq!(
        reader_banks(&pool)
            .with_detail_child_ring_bytes(Some(1 << 26))
            .detail_child_ring_bytes(),
        1 << 26
    );
    let attach = crate::test_support::split_sources::read("src/attach.rs");
    assert_eq!(
        attach
            .matches(concat!(".with_detail_child_", "ring_bytes(ring_bytes)"))
            .count(),
        1,
        "the loader sizes detail children from the session's --ring-bytes"
    );
}

fn reader_banks(pool: &SemanticResourcePool) -> CounterBanks {
    CounterBanks {
        geometry: BankGeometry::legacy(),
        directory: Arc::new(Mutex::new(BankDirectory::default())),
        keepalive: CounterKeepalive::precharge(&pool.reserver(), 4096).unwrap(),
        cpus: 2,
        backend: super::super::AttachBackend::Singles,
        link_staging: Arc::new(AtomicU64::new(0)),
        terminal: None,
        detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
    }
}

pub(in crate::attach) fn growth_provider_fixture()
-> (tempfile::TempDir, PinnedObjects, Slot, Slot, String) {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    use sha2::Digest;
    let dir = tempfile::tempdir().unwrap();
    let first_path = dir.path().join("first-provider.so");
    let second_path = dir.path().join("second-provider.so");
    let bytes = b"same owned provider bytes, distinct opened kernel files";
    std::fs::write(&first_path, bytes).unwrap();
    std::fs::write(&second_path, bytes).unwrap();
    let digest = p11scope_manifest::identity::hex(&sha2::Sha256::digest(bytes));
    let mut pins = real_scan_pin(&first_path, None, 1, &digest);
    let first_id = pins.pinned().next().unwrap().id;
    assert!(
        pins.absorb(real_scan_pin(&second_path, None, 2, &digest))
            .is_empty()
    );
    let second_id = pins
        .pinned()
        .map(|pin| pin.id)
        .find(|&id| id != first_id)
        .unwrap();
    let mut first = slot(0, 1);
    first.object = first_id;
    first.object_path = first_path.to_str().unwrap().into();
    let mut second = slot(1, 2);
    second.object = second_id;
    second.object_path = second_path.to_str().unwrap().into();
    (dir, pins, first, second, digest)
}

struct GrowthOwnedHistory {
    dir: tempfile::TempDir,
    history: AttachPlan,
    banks: CounterBanks,
    pool: SemanticResourcePool,
    digest: String,
}

fn growth_owned_history(last_slot: bool) -> GrowthOwnedHistory {
    growth_owned_history_for(CounterMode::Counts, last_slot)
}

fn growth_owned_history_for(mode: CounterMode, last_slot: bool) -> GrowthOwnedHistory {
    growth_owned_history_with_backend(mode, last_slot, super::super::AttachBackend::Singles)
}

fn growth_owned_history_with_backend(
    mode: CounterMode,
    last_slot: bool,
    backend: super::super::AttachBackend,
) -> GrowthOwnedHistory {
    let (dir, pins, first, second, digest) = growth_provider_fixture();
    let pool = SemanticResourcePool::reference_limit(256 * 1024 * 1024);
    let geometry = BankGeometry::checked(mode, 16, 512).unwrap();
    let keepalive =
        CounterKeepalive::precharge_with_geometry(&pool.reserver(), 16 * 1024 * 1024, geometry)
            .unwrap();
    let policy =
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap());
    let mut history = AttachPlan::from_slots_with_policy(vec![first.clone()], policy).unwrap();
    let mut directory = BankDirectory::growth_v2_for(mode);
    let mut io = GrowthIo::new(&pool);
    io.target_store = Some(&pins);
    io.provider_owner = Some(&keepalive.custody);
    let envelope = BankReservation {
        retained_bytes: 32 * 1024 * 1024,
        transient_bytes: 64 * 1024 * 1024,
        metadata_bytes: 8 * 1024 * 1024,
        file_descriptors: 131_072,
    };
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
        BankPublication::Published { transaction: 1, .. }
    ));
    let mut candidate = vec![first.clone()];
    for index in 1..if last_slot { 8191 } else { 2 } {
        let mut addition = second.clone();
        addition.index = index;
        addition.file_offset = 0x80 + 16 * u64::from(index - 1);
        candidate.push(addition);
    }
    history
        .extend_exact(AttachPlan::from_slots_with_policy(candidate, policy).unwrap())
        .unwrap();
    io.next_stage();
    if last_slot {
        // Burn a real Directory extent before the first new map can be
        // created. This is a host model, not 8192 native attachments.
        io.failure = Some("allocate");
    } else {
        io.commit_absent = true;
    }
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
        BankPublication::RolledBack { transaction: 2, .. }
    ));
    io.next_stage();
    io.failure = None;
    io.commit_absent = false;
    history
        .extend_exact(AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap())
        .unwrap();
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
        BankPublication::Published { transaction: 3, .. }
    ));
    history.deactivate(0);
    let last = if last_slot { 8191 } else { 2 };
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, last]);
    assert_eq!(history.counter_consumed_end(), last + 1);
    drop(io);
    GrowthOwnedHistory {
        dir,
        history,
        banks: CounterBanks {
            geometry,
            directory: Arc::new(Mutex::new(directory)),
            keepalive,
            cpus: 2,
            backend,
            link_staging: Arc::new(AtomicU64::new(0)),
            terminal: None,
            detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
        },
        pool,
        digest,
    }
}

/// Actual Directory publication/rollback and real retained files supply
/// the charged selection. Only map/link I/O above it is replaced.
pub(crate) fn growth_snapshot_fixture(
    last_slot: bool,
) -> (
    tempfile::TempDir,
    AttachPlan,
    super::CounterPublishedSnapshot,
    SemanticResourcePool,
) {
    growth_snapshot_fixture_for(CounterMode::Counts, last_slot)
}

/// The same charged selection for a timing preparation. The publication
/// shape is mode-independent; only the geometry word differs.
pub(crate) fn growth_snapshot_fixture_for(
    mode: CounterMode,
    last_slot: bool,
) -> (
    tempfile::TempDir,
    AttachPlan,
    super::CounterPublishedSnapshot,
    SemanticResourcePool,
) {
    let owned = growth_owned_history_for(mode, last_slot);
    let snapshot = owned
        .banks
        .published_snapshot(
            &owned.history,
            &PinnedObjects::empty(),
            &owned.pool.reserver(),
        )
        .unwrap();
    (owned.dir, owned.history, snapshot, owned.pool)
}

#[test]
fn format2_fd_headroom_preflight_preserves_existing_publication() {
    for (label, required, snapshot, refusal) in [
        (
            "finite exact fit",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(124),
                observed_open: 100,
            }),
            None,
        ),
        (
            "finite one short",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(123),
                observed_open: 100,
            }),
            Some(BankRefusal::BudgetExhausted {
                resource: "file descriptors",
                needed: 124,
                available: 123,
            }),
        ),
        (
            "unreadable",
            24,
            Err(BankRefusal::Native),
            Some(BankRefusal::Native),
        ),
        (
            "finite overflow",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(u64::MAX),
                observed_open: u64::MAX - 23,
            }),
            Some(BankRefusal::Budget),
        ),
        (
            "unlimited healthy",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: 100,
            }),
            None,
        ),
        (
            "unlimited overflow",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: u64::MAX - 23,
            }),
            Some(BankRefusal::Budget),
        ),
        (
            "zero request",
            0,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: 100,
            }),
            Some(BankRefusal::Budget),
        ),
    ] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut history = plan(1);
        let mut io = GrowthIo::new(&pool);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { transaction: 1, .. }
        ));
        let old = io.routes[&0];
        history.extend_exact(plan(2)).unwrap();
        let slots = history.slots.clone();
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        // An explicit 24-FD request isolates OS arithmetic from the caller's
        // 128-FD allowance. The actual fresh-extent calculation is covered
        // separately below; only OS headroom differs across these twins.
        io.fd_preflight = Some((required, snapshot));
        let result = directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver(),
        );
        assert_eq!(
            io.trace.iter().filter(|&&step| step == "fd-query").count(),
            usize::from(required != 0),
            "{label}"
        );
        if let Some(reason) = refusal {
            assert_eq!(result, BankPublication::Refused(reason), "{label}");
            assert_eq!(history.counter_consumed_end(), 1);
            assert_eq!(history.slots, slots);
            assert!(history.is_active(0) && history.is_active(1));
            assert_eq!(directory.allocated_high_water(), 1);
            assert_eq!(directory.next_transaction, NonZeroU64::new(2));
            assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
            assert!(!directory.quarantined);
            assert!(
                io.trace
                    .iter()
                    .all(|step| matches!(*step, "validate" | "fd-query"))
            );
            assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
            assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
            assert_eq!(io.routes, BTreeMap::from([(0, old)]));
            assert_eq!(io.providers, BTreeSet::from([0]));
            assert_eq!(io.entries, BTreeSet::from([0]));
            assert_eq!(io.returns, BTreeSet::from([0]));
            assert_eq!(io.commits.len(), 1);
            assert_eq!(io.attempted, BTreeSet::from([1]));
            assert_eq!(io.held.len(), 1);
            assert_eq!(pool.snapshot().charged_bytes, charged);
        } else {
            assert_eq!(
                result,
                BankPublication::Published {
                    transaction: 2,
                    extent: BankExtent { first: 1, end: 2 }
                },
                "{label}"
            );
            assert_eq!(history.counter_consumed_end(), 2);
            assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 1]);
            assert_eq!(io.routes[&0], old);
            assert_eq!(io.held.len(), 2);
            assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
            let query = io
                .trace
                .iter()
                .position(|&step| step == "fd-query")
                .unwrap();
            let observe = io.trace.iter().position(|&step| step == "observe").unwrap();
            assert!(query < observe);
        }
    }
}

#[test]
fn one_process_singles_8192_fd_admission_fits_existing_soft_limit() {
    let (_fixture, pins, first, _, _) = growth_provider_fixture();
    for cpus in [2, 12] {
        for caller_fds in [1_048_576, 65_536] {
            let pool = SemanticResourcePool::reference_limit(256 * 1024 * 1024);
            let mut directory = BankDirectory::counts_growth_v2();
            let mut history = AttachPlan::from_slots_with_policy(
                (0..8192)
                    .map(|index| {
                        let mut selected = first.clone();
                        selected.index = index;
                        selected.file_offset = 0x1000 + 16 * u64::from(index);
                        selected
                    })
                    .collect(),
                crate::plan::AdmissionPolicy::counters(
                    crate::capacity::CounterBudget::new(8192).unwrap(),
                ),
            )
            .unwrap();
            let mut io = GrowthIo::new(&pool);
            io.cpus = cpus;
            io.target_store = Some(&pins);
            io.fd_stage_snapshot = Some(Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(65_536),
                observed_open: 100,
            }));
            // A deliberate first-allocation refusal isolates admission;
            // this control creates no native links or 8192-row model maps.
            io.failure = Some("allocate");
            let charged = pool.snapshot().charged_bytes;
            let outcome = directory.stage_with(
                &mut io,
                &mut history,
                BankReservation {
                    retained_bytes: 64 * 1024 * 1024,
                    transient_bytes: 64 * 1024 * 1024,
                    metadata_bytes: 16 * 1024 * 1024,
                    file_descriptors: caller_fds,
                },
                &pool.reserver(),
            );
            assert_eq!(
                outcome,
                BankPublication::RolledBack {
                    transaction: 1,
                    extent: BankExtent {
                        first: 0,
                        end: 8192
                    },
                    reason: BankRefusal::Native,
                },
                "OneProcess/Singles must admit the 8192-fresh/16-map FD demand under the existing 65536 soft limit; cpus={cpus}, caller_fds={caller_fds}, trace={:?}",
                io.trace
            );
            assert_eq!(
                io.trace,
                [
                    "validate", "fd-query", "observe", "retain", "allocate", "observe"
                ]
            );
            assert_eq!(
                stage_requirements(
                    BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
                    &history.slots,
                    BankExtent {
                        first: 0,
                        end: 8192
                    },
                    0,
                    cpus,
                    16,
                    0,
                    16,
                )
                .unwrap()
                .3,
                16_401,
                "8192 fresh pairs +16 maps +one transient perf FD"
            );
            assert_eq!(history.counter_consumed_end(), 8192);
            assert!((0..8192).all(|index| !history.is_active(index)));
            assert_eq!(directory.allocated_high_water(), 8192);
            assert_eq!(directory.next_transaction, NonZeroU64::new(2));
            assert_eq!(directory.published_indices().count(), 0);
            assert!(!directory.quarantined);
            assert!(io.maps.is_empty() && io.outer.is_empty() && io.routes.is_empty());
            assert!(io.commits.is_empty() && io.entries.is_empty() && io.returns.is_empty());
            assert_eq!(io.held.len(), 1, "the attempted extent remains paid");
            assert_eq!(pool.snapshot().charged_bytes, charged + 80 * 1024 * 1024);
        }
    }
}

#[test]
fn one_process_singles_fd_charge_uses_fresh_extent_and_shared_provider_fds() {
    use std::os::fd::AsRawFd;
    let (_fixture, pins, first, _, _) = growth_provider_fixture();
    let held = pins.retain_inventory_target(first.object).unwrap();
    let shared = held.share();
    let original_fd = pins.file_for(first.object).unwrap().as_raw_fd();
    assert_eq!(held.borrowed_file_and_digest().0.as_raw_fd(), original_fd);
    assert_eq!(shared.borrowed_file_and_digest().0.as_raw_fd(), original_fd);
    let provider_bytes = held.retained_copy_allocation_charge().unwrap() * 4;
    assert!(provider_bytes > 0);
    let slots: Vec<_> = (0..513)
        .map(|index| {
            let mut selected = first.clone();
            selected.index = index;
            selected.file_offset = 0x1000 + 16 * u64::from(index);
            selected
        })
        .collect();
    let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    let fresh = BankExtent {
        first: 512,
        end: 513,
    };
    let mut retained = Vec::new();
    for cpus in [2, 12] {
        let bare = stage_requirements(geometry, &slots, fresh, 512, cpus, 1, 0, 16).unwrap();
        let owned =
            stage_requirements(geometry, &slots, fresh, 512, cpus, 1, provider_bytes, 16).unwrap();
        assert_eq!(
            bare.3, 4,
            "one fresh pair, one new bank, one transient perf FD"
        );
        assert_eq!(owned.3, 4, "retained File owners share the original FD");
        assert_eq!(owned.0, bare.0 + provider_bytes);
        retained.push(bare.0);
    }
    assert_eq!(
        retained[1] - retained[0],
        122_880,
        "the full512-cell bank still charges 24 bytes across all additional possible CPUs"
    );
    assert_eq!(
        stage_requirements(geometry, &slots, fresh, 512, usize::MAX, 1, 0, 16),
        Err(BankRefusal::Budget),
        "CPU map-byte arithmetic must still refuse checked overflow"
    );
}

#[test]
fn one_process_singles_fd_preflight_preserves_publication_at_headroom_boundary() {
    use std::os::fd::AsRawFd;
    for (label, caller_fds, snapshot, refusal) in [
        (
            "OS exact fit",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(103),
                observed_open: 100,
            }),
            None,
        ),
        (
            "caller exact fit",
            3,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(103),
                observed_open: 100,
            }),
            None,
        ),
        (
            "caller one short",
            2,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(103),
                observed_open: 100,
            }),
            Some(BankRefusal::Budget),
        ),
        (
            "OS one short",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(102),
                observed_open: 100,
            }),
            Some(BankRefusal::BudgetExhausted {
                resource: "file descriptors",
                needed: 103,
                available: 102,
            }),
        ),
        (
            "unreadable",
            128,
            Err(BankRefusal::Native),
            Some(BankRefusal::Native),
        ),
        (
            "finite checked overflow",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(u64::MAX),
                observed_open: u64::MAX - 2,
            }),
            Some(BankRefusal::Budget),
        ),
        (
            "unlimited exact arithmetic fit",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: u64::MAX - 3,
            }),
            None,
        ),
        (
            "unlimited checked overflow",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: u64::MAX - 2,
            }),
            Some(BankRefusal::Budget),
        ),
    ] {
        let (_fixture, pins, first, second, _) = growth_provider_fixture();
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let keepalive = CounterKeepalive::precharge_with_geometry(
            &pool.reserver(),
            16 * 1024 * 1024,
            BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
        )
        .unwrap();
        let policy = crate::plan::AdmissionPolicy::counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        );
        let mut history = AttachPlan::from_slots_with_policy(vec![first.clone()], policy).unwrap();
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        io.target_store = Some(&pins);
        io.provider_owner = Some(&keepalive.custody);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { transaction: 1, .. }
        ));
        let old = io.routes[&0];
        let old_fd = keepalive.custody.lock().unwrap().providers[0]
            .as_ref()
            .unwrap()
            .borrowed_file_and_digest()
            .0
            .as_raw_fd();
        history
            .extend_exact(AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap())
            .unwrap();
        let before = history.slots.clone();
        let charged = pool.snapshot().charged_bytes;
        let mut envelope = growth_reservation();
        envelope.file_descriptors = caller_fds;
        io.next_stage();
        // Existing open descriptors already include the old pair, map and
        // pinned providers. Only this fresh pair + transient FD needs room.
        io.fd_stage_snapshot = Some(snapshot);
        let result = directory.stage_with(&mut io, &mut history, envelope, &pool.reserver());
        assert_eq!(
            io.trace.iter().filter(|&&step| step == "fd-query").count(),
            usize::from(caller_fds >= 3),
            "{label}"
        );
        assert_eq!(io.routes[&0], old, "{label}");
        assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
        assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
        assert!(!directory.quarantined);
        let custody = keepalive.custody.lock().unwrap();
        assert_eq!(
            custody.providers[0]
                .as_ref()
                .unwrap()
                .borrowed_file_and_digest()
                .0
                .as_raw_fd(),
            old_fd
        );
        if let Some(reason) = refusal {
            assert_eq!(result, BankPublication::Refused(reason), "{label}");
            assert_eq!(history.counter_consumed_end(), 1);
            assert_eq!(history.slots, before);
            assert!(history.is_active(0) && history.is_active(1));
            assert_eq!(directory.allocated_high_water(), 1);
            assert_eq!(directory.next_transaction, NonZeroU64::new(2));
            assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
            assert!(
                io.trace
                    .iter()
                    .all(|step| matches!(*step, "validate" | "fd-query"))
            );
            assert_eq!(io.routes, BTreeMap::from([(0, old)]));
            assert_eq!(io.providers, BTreeSet::from([0]));
            assert_eq!(io.entries, BTreeSet::from([0]));
            assert_eq!(io.returns, BTreeSet::from([0]));
            assert_eq!(
                io.commits,
                BTreeMap::from([(
                    1,
                    CountsBankCommit {
                        first: 0,
                        end: 1,
                        configuration: COUNTS_GROWTH_V2_CONFIG
                    }
                )])
            );
            assert_eq!(io.attempted, BTreeSet::from([1]));
            assert_eq!(custody.charges.len(), 1);
            assert!(custody.providers[1].is_none());
            assert_eq!(pool.snapshot().charged_bytes, charged);
        } else {
            assert_eq!(
                result,
                BankPublication::Published {
                    transaction: 2,
                    extent: BankExtent { first: 1, end: 2 }
                },
                "{label}"
            );
            assert_eq!(history.counter_consumed_end(), 2);
            assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 1]);
            assert_eq!(custody.charges.len(), 2);
            assert!(custody.providers[1].is_some());
            assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
            let query = io
                .trace
                .iter()
                .position(|&step| step == "fd-query")
                .unwrap();
            let observe = io.trace.iter().position(|&step| step == "observe").unwrap();
            let retain = io.trace.iter().position(|&step| step == "retain").unwrap();
            assert!(query < observe && observe < retain);
        }
    }
}

#[test]
fn fd_budget_refusal_names_resource_with_needed_and_available() {
    // Small-host shape: a 512-endpoint first stage charges 512 * 2 links
    // + 1 bank + 1 transient = 1026 FDs, which already exceeds a soft
    // RLIMIT_NOFILE of 1024 before counting observed-open FDs. The
    // refusal must name the resource and both numbers, in print and value.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut history = plan(1);
    let mut io = GrowthIo::new(&pool);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { transaction: 1, .. }
    ));
    history.extend_exact(plan(2)).unwrap();
    io.next_stage();
    io.fd_preflight = Some((
        1026,
        Ok(FdSnapshot {
            soft_limit: FdLimit::Finite(1024),
            observed_open: 40,
        }),
    ));
    let result = directory.stage_with(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(
        result,
        BankPublication::Refused(BankRefusal::BudgetExhausted {
            resource: "file descriptors",
            needed: 1066,
            available: 1024,
        })
    );
    let printed = format!("{result:?}");
    assert!(
        printed.contains("file descriptors")
            && printed.contains("1066")
            && printed.contains("1024"),
        "{printed}"
    );
}

#[test]
fn counter_map_memory_table_reports_fixed_per_bank_and_ceiling() {
    use super::{
        COUNTER_MAP_MEMORY_LIMIT, check_counter_map_memory, counter_affordable_banks,
        counter_affordable_endpoints, counter_bank_map_bytes, counter_fixed_map_bytes,
    };
    let modes = [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ];
    let cpus_list = [1usize, 4, 12, 64, 128, 172, 256];
    // One literal per-bank count: a `+ cpus` scaling mutant reads
    // self-consistently everywhere else in this table, so the literal
    // is what kills it directly.
    assert_eq!(
        counter_bank_map_bytes(CounterMode::Counts, 12).unwrap(),
        147_456,
        "512 cells * 24 value bytes * 12 CPUs"
    );
    println!("mode P fixed per_bank banks endpoints total");
    for mode in modes {
        for cpus in cpus_list {
            let fixed = counter_fixed_map_bytes(cpus).unwrap();
            let per_bank = counter_bank_map_bytes(mode, cpus).unwrap();
            let banks = counter_affordable_banks(mode, cpus).unwrap();
            let endpoints = counter_affordable_endpoints(mode, cpus).unwrap();
            assert_eq!(endpoints, banks * 512, "{mode:?} P={cpus}");
            assert!(banks <= 16, "{mode:?} P={cpus}: {banks} banks");
            let total = fixed
                .checked_add(banks.checked_mul(per_bank).unwrap())
                .unwrap();
            assert!(
                total <= COUNTER_MAP_MEMORY_LIMIT,
                "{mode:?} P={cpus}: {total} > {COUNTER_MAP_MEMORY_LIMIT}"
            );
            if banks < 16 {
                let next = fixed
                    .checked_add((banks + 1).checked_mul(per_bank).unwrap())
                    .unwrap();
                assert!(
                    next > COUNTER_MAP_MEMORY_LIMIT,
                    "{mode:?} P={cpus}: next {next} still fits"
                );
                let refusal = check_counter_map_memory(mode, cpus, banks + 1);
                assert!(
                    matches!(
                        refusal,
                        Err(BankRefusal::BudgetExhausted {
                            resource: "counter-memory-limit",
                            ..
                        })
                    ),
                    "{mode:?} P={cpus}: {refusal:?}"
                );
            }
            assert!(
                check_counter_map_memory(mode, cpus, banks).is_ok(),
                "{mode:?} P={cpus}: affordable {banks} banks must fit"
            );
            println!(
                "{} {cpus} {fixed} {per_bank} {banks} {endpoints} {total}",
                mode.name()
            );
        }
    }
}

#[test]
fn counter_fixed_map_bytes_match_configured_payload() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let embedded = super::counter_object_for_mode(mode);
        let object = aya_obj::Object::parse(embedded).unwrap();
        for cpus in [1usize, 12, 256] {
            let mut fixed = 0usize;
            for name in ["RV_COUNTS", "START", "STATS"] {
                let map = object.maps.get(name).unwrap();
                fixed = fixed
                    .checked_add(super::configured_payload(map, cpus).unwrap())
                    .unwrap();
            }
            assert_eq!(
                super::counter_fixed_map_bytes(cpus).unwrap(),
                fixed,
                "{mode:?} P={cpus}: fixed must equal the configured payload"
            );
        }
        let stats = object.maps.get("STATS").unwrap();
        assert_eq!(stats.value_size(), 24, "{mode:?} aggregate template");
    }
}

#[test]
fn counter_map_memory_preflight_names_mode_cpus_and_ceiling() {
    use super::{counter_affordable_endpoints, counter_bank_map_bytes, counter_fixed_map_bytes};
    for (mode, cpus) in [
        (CounterMode::Counts, 256usize),
        (CounterMode::Timestamps, 256),
        (CounterMode::Latency, 256),
        (CounterMode::Latency, 12),
    ] {
        let fixed = counter_fixed_map_bytes(cpus).unwrap();
        let per_bank = counter_bank_map_bytes(mode, cpus).unwrap();
        let ceiling = counter_affordable_endpoints(mode, cpus).unwrap();
        assert!(
            super::check_counter_endpoints_fit(mode, cpus, ceiling).is_ok(),
            "{mode:?} P={cpus}: ceiling {ceiling} must fit"
        );
        if ceiling < 8192 {
            let refusal = super::check_counter_endpoints_fit(mode, cpus, ceiling + 1)
                .expect_err("N+1 must refuse");
            for word in [
                "counter-memory-limit",
                mode.name(),
                &cpus.to_string(),
                &fixed.to_string(),
                &per_bank.to_string(),
                &ceiling.to_string(),
            ] {
                assert!(
                    refusal.contains(word),
                    "{mode:?} P={cpus}: message names {word}: {refusal}"
                );
            }
        }
    }
}

#[test]
fn counter_preflight_names_ceiling_before_preparation() {
    // The S4 preflight names the requested count and charges nothing:
    // refusal happens before preparation with the pool untouched.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    for (mode, cpus, requested) in [
        (CounterMode::Counts, 12usize, 8193usize),
        (CounterMode::Latency, 490usize, 1usize),
    ] {
        let ceiling = super::counter_affordable_endpoints(mode, cpus).unwrap();
        assert!(
            requested > ceiling,
            "{mode:?} P={cpus}: requested {requested} must exceed ceiling {ceiling}"
        );
        let refusal = super::check_counter_endpoints_fit(mode, cpus, requested)
            .expect_err("over-ceiling request must refuse");
        assert!(
            refusal.starts_with("counter-memory-limit:"),
            "{mode:?} P={cpus}: {refusal}"
        );
        assert!(
            refusal.contains(&format!("(requested {requested})")),
            "{mode:?} P={cpus}: refusal names the requested count: {refusal}"
        );
    }
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

#[test]
fn counter_memory_growth_to_ceiling_then_n_plus_one_refuses() {
    use super::{BankExtent, BankGeometry, counter_affordable_endpoints};
    let mode = CounterMode::Latency;
    let cpus = 256usize;
    let ceiling = counter_affordable_endpoints(mode, cpus).unwrap();
    assert!(
        ceiling > 512 && ceiling < 8192 && ceiling.is_multiple_of(512),
        "latency P=256 must have a partial ceiling, got {ceiling}"
    );
    let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
    let mut directory = BankDirectory::growth_v2_for(mode);
    let mut history = plan(512);
    let mut io = GrowthIo::new(&pool);
    io.cpus = cpus;
    let envelope_for = |all: usize, first: u32, end: u32, old_capacity: usize, new_banks: usize| {
        let all_plan = plan(all as u32);
        estimate_counter_stage_reservation(
            mode,
            16,
            512,
            &all_plan.slots,
            first,
            end,
            old_capacity,
            cpus,
            new_banks,
            0,
            None,
        )
        .unwrap()
    };
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            envelope_for(512, 0, 512, 0, 1),
            &pool.reserver()
        ),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 0, end: 512 }
    ));
    history.extend_exact(plan(ceiling as u32)).unwrap();
    io.next_stage();
    let banks_after_first = 1usize;
    let banks_after_second = ceiling / 512;
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            envelope_for(
                ceiling,
                512,
                ceiling as u32,
                512,
                banks_after_second - banks_after_first
            ),
            &pool.reserver()
        ),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 512, end: ceiling as u32 }
    ));
    let published_before: Vec<u32> = directory.published_indices().collect();
    assert_eq!(published_before.len(), ceiling);
    history.extend_exact(plan(ceiling as u32 + 1)).unwrap();
    io.next_stage();
    let result = directory.stage_with(
        &mut io,
        &mut history,
        envelope_for(ceiling + 1, ceiling as u32, ceiling as u32 + 1, ceiling, 1),
        &pool.reserver(),
    );
    assert!(
        matches!(
            result,
            BankPublication::Refused(BankRefusal::BudgetExhausted {
                resource: "counter-memory-limit",
                ..
            })
        ),
        "N+1 must refuse the memory cap: {result:?}"
    );
    let published_after: Vec<u32> = directory.published_indices().collect();
    assert_eq!(
        published_after, published_before,
        "the published prefix stays intact"
    );
    assert_eq!(io.routes.len(), ceiling, "routes keep the prefix");
    assert_eq!(
        directory.allocated_high_water(),
        ceiling,
        "no hole consumes the refused extent"
    );
    let geometry = BankGeometry::checked(mode, 16, 512).unwrap();
    let _ = geometry;
}

#[test]
fn counter_growth_cannot_consume_terminal_reserve() {
    use super::{
        counter_read_storage_bytes, counter_read_transient_bytes, counter_snapshot_bytes_for,
        counter_terminal_reserve_bytes,
    };
    let mode = CounterMode::Counts;
    let cpus = 2usize;
    // The old 45 MiB plus the 3 MiB terminal cleanup raise (1 to 4 MiB):
    // available-after-hold stays byte-identical, so every margin below
    // evaluates exactly as before.
    let pool = SemanticResourcePool::reference_limit(48 * 1024 * 1024);
    let terminal = counter_terminal_reserve_bytes(mode, cpus).unwrap();
    assert!(
        terminal > 30 * 1024 * 1024,
        "the terminal hold must dominate: {terminal}"
    );
    let _hold = pool.reserver().reserve(terminal).unwrap();
    let mut directory = BankDirectory::growth_v2_for(mode);
    let mut history = plan(512);
    let mut io = GrowthIo::new(&pool);
    io.cpus = cpus;
    let first_plan = plan(512);
    let first_envelope = estimate_counter_stage_reservation(
        mode,
        16,
        512,
        &first_plan.slots,
        0,
        512,
        0,
        cpus,
        1,
        0,
        None,
    )
    .unwrap();
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, first_envelope, &pool.reserver()),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 0, end: 512 }
    ));
    let second_plan = plan(1024);
    let second_need = estimate_counter_stage_reservation(
        mode,
        16,
        512,
        &second_plan.slots,
        512,
        1024,
        512,
        cpus,
        1,
        0,
        None,
    )
    .unwrap();
    let available = pool.snapshot().limit_bytes - pool.snapshot().charged_bytes;
    let second_charge =
        second_need.retained_bytes + second_need.metadata_bytes + second_need.transient_bytes;
    assert!(
        second_charge > available,
        "the second stage must need the reserve: {second_charge} > {available}"
    );
    history.extend_exact(plan(1024)).unwrap();
    io.next_stage();
    let result = directory.stage_with(&mut io, &mut history, second_need, &pool.reserver());
    assert_eq!(
        result,
        BankPublication::Refused(BankRefusal::Budget),
        "growth needing the reserve refuses Budget: {result:?}"
    );
    let published: Vec<u32> = directory.published_indices().collect();
    assert_eq!(published.len(), 512, "the published prefix stays intact");
    assert_eq!(io.routes.len(), 512, "routes keep the prefix");
    assert_eq!(directory.allocated_high_water(), 512);
    let small_transient = counter_read_transient_bytes(mode, cpus, 12, 8192, 512).unwrap();
    let small_storage = counter_read_storage_bytes(512, 12).unwrap();
    let small_snapshot = counter_snapshot_bytes_for(512, 512).unwrap();
    let fresh = small_transient + small_storage + small_snapshot;
    let available_after = pool.snapshot().limit_bytes - pool.snapshot().charged_bytes;
    assert!(
        fresh <= available_after,
        "the terminal fresh must fit: {fresh} <= {available_after}"
    );
    pool.reserver().reserve(fresh).unwrap();
}

#[test]
fn counter_terminal_cleanup_constant_dominates_derived_bound() {
    use super::super::{OwnedLink, ProducerProgram};
    // Both backends retire at most two owned links per endpoint: Singles
    // carries an entry and a return uprobe per endpoint (the budgets FD
    // row charges 2*published), and Multi staging reserves at most two
    // leaves per endpoint (`counter_multi_requirements`).
    let links: usize = 2 * 8192;
    // Worker batch: the terminal transfer push-grows one Vec of owned
    // links; old+new backing coexist during a doubling, so twice the
    // final backing plus one allocation padding dominates the peak.
    let batch = links
        .checked_mul(size_of::<(OwnedLink, ProducerProgram)>())
        .and_then(|final_backing| final_backing.checked_mul(2))
        .and_then(|peak| peak.checked_add(OWNED_ALLOCATION_PADDING))
        .unwrap();
    // One `retain_counter` box per transferred link, padded each.
    let boxes = links
        .checked_mul(
            size_of::<OwnedLink>()
                .checked_add(OWNED_ALLOCATION_PADDING)
                .unwrap(),
        )
        .unwrap();
    // One transient single-link transfer Vec at a time.
    let transient = size_of::<OwnedLink>()
        .checked_add(OWNED_ALLOCATION_PADDING)
        .unwrap();
    // Retirement leases: at most one Arc per slot.
    let leases = 8192usize
        .checked_mul(size_of::<std::sync::Arc<std::fs::File>>())
        .and_then(|n| n.checked_add(2 * OWNED_ALLOCATION_PADDING))
        .unwrap();
    // Receipt, worker batch and channel command: fixed small structs and
    // fixed worker-level strings. The production closer is infallible
    // (`drop` only), so no per-close failure string can accrue; map close
    // and keepalive drop free their precharged backing without allocating.
    let receipts = 4096usize;
    let bound = batch
        .checked_add(boxes)
        .and_then(|n| n.checked_add(transient))
        .and_then(|n| n.checked_add(leases))
        .and_then(|n| n.checked_add(receipts))
        .unwrap();
    assert!(
        super::COUNTER_TERMINAL_CLEANUP_BYTES >= bound,
        "cleanup constant {} must dominate derived {bound} (batch {batch}, boxes {boxes}, transient {transient}, leases {leases}, receipts {receipts})",
        super::COUNTER_TERMINAL_CLEANUP_BYTES
    );
}

#[test]
fn counter_budgets_pin_each_field_against_scripted_session() {
    let owned = growth_owned_history(false);
    assert_eq!(
        owned
            .banks
            .directory
            .lock()
            .unwrap()
            .published_indices()
            .collect::<Vec<_>>(),
        [0, 2]
    );
    let budgets = owned.banks.budgets(5).unwrap();
    assert_eq!(budgets.endpoints.published, 2);
    assert_eq!(budgets.endpoints.holes, 1);
    assert_eq!(budgets.endpoints.ceiling, 8192);
    assert_eq!(budgets.rv_keys.used, 5);
    assert_eq!(budgets.rv_keys.limit, 65536);
    assert_eq!(budgets.start.limit, 16384);
    assert_eq!(budgets.fd.projected, 6);
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    if limit.rlim_cur == libc::RLIM_INFINITY {
        assert_eq!(budgets.fd.soft, None);
    } else {
        assert_eq!(budgets.fd.soft, Some(limit.rlim_cur));
    }
    let fixed = super::counter_fixed_map_bytes(2).unwrap();
    let per_bank = super::counter_bank_map_bytes(CounterMode::Counts, 2).unwrap();
    assert_eq!(budgets.memory.charged, fixed + per_bank);
    assert_eq!(budgets.memory.limit, super::COUNTER_MAP_MEMORY_LIMIT);
}

#[test]
fn counter_budgets_multi_omits_singles_extra_fd() {
    let owned = growth_owned_history_with_backend(
        CounterMode::Counts,
        false,
        super::super::AttachBackend::Multi,
    );
    assert_eq!(
        owned
            .banks
            .directory
            .lock()
            .unwrap()
            .published_indices()
            .collect::<Vec<_>>(),
        [0, 2]
    );
    let budgets = owned.banks.budgets(5).unwrap();
    assert_eq!(budgets.endpoints.published, 2);
    assert_eq!(budgets.endpoints.holes, 1);
    assert_eq!(budgets.endpoints.ceiling, 8192);
    // Parent §3 FD row: Singles projects 2*published + banks + 1 (the
    // twin above pins 6); Multi projects 2*published + banks, no extra.
    assert_eq!(budgets.fd.projected, 5);
}

#[test]
fn counter_bank_multi_storage_remains_paid_after_clean_rollback() {
    use super::super::RegisteredLink;
    for short in [None, Some(0), Some(1), Some(2)] {
        let (_fixture, pins, first, second, _) = growth_provider_fixture();
        let pool = SemanticResourcePool::reference_limit(256 * 1024 * 1024);
        let initial = pool.snapshot().charged_bytes;
        let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
        let keepalive =
            CounterKeepalive::precharge_with_geometry(&pool.reserver(), 16 * 1024 * 1024, geometry)
                .unwrap();
        let mut links: Vec<RegisteredLink> = ["p11_counter_bank_return", "p11_counter_bank_entry"]
            .into_iter()
            .map(|program| RegisteredLink::MultiUProbe {
                program,
                slots: vec![0],
                fds: vec![tempfile::tempfile().unwrap().into()],
                registration: None,
            })
            .collect::<Box<[_]>>()
            .into_vec();
        let original_fds: Vec<_> = links
            .iter()
            .flat_map(|link| match link {
                RegisteredLink::MultiUProbe { fds, .. } => {
                    fds.iter().map(AsRawFd::as_raw_fd).collect::<Vec<_>>()
                }
                _ => unreachable!(),
            })
            .collect();
        let old_capacity = links.capacity();
        let policy = crate::plan::AdmissionPolicy::counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        );
        let mut history = AttachPlan::from_slots_with_policy(vec![first.clone()], policy).unwrap();
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        io.target_store = Some(&pins);
        io.provider_owner = Some(&keepalive.custody);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { transaction: 1, .. }
        ));
        let old = io.routes[&0];
        history
            .extend_exact(AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap())
            .unwrap();
        let fresh = BankExtent { first: 1, end: 2 };
        let fresh_slots = &history.slots[1..];
        let provider_bytes = pins
            .retained_target_copy_allocation_charge(fresh_slots[0].object)
            .unwrap()
            .checked_mul(4)
            .unwrap();
        let base = stage_requirements(
            geometry,
            &history.slots,
            fresh,
            directory.positions.capacity(),
            2,
            0,
            provider_bytes,
            16,
        )
        .unwrap();
        let extra: (usize, usize, usize) =
            counter_multi_requirements(fresh_slots, links.len(), links.capacity()).unwrap();
        assert!(extra.0 > 0 && extra.1 > 0 && extra.2 > 0);
        if short.is_none() {
            let large_slots: Vec<_> = (0..8192)
                .map(|index| {
                    let mut slot = fresh_slots[0].clone();
                    slot.index = index;
                    slot.file_offset = 0x1000 + 16 * u64::from(index);
                    slot
                })
                .collect();
            let large: (usize, usize, usize) =
                counter_multi_requirements(&large_slots, 0, 0).unwrap();
            assert!(
                large.0.checked_add(large.2).unwrap()
                    >= 16_384
                        * (size_of::<RegisteredLink>()
                            + size_of::<u32>()
                            + size_of::<std::os::fd::OwnedFd>()
                            + 2 * OWNED_ALLOCATION_PADDING),
                "8192 worst-bisect pairs must pay all retained leaf headers/member/FD backing"
            );
            assert!(
                large.1 >= 8192 * (2 * size_of::<(u64, u64)>() + 2 * size_of::<usize>()),
                "return/entry sites and overlapping bisect indices need real transient backing"
            );
            let mut wide = fresh_slots.to_vec();
            wide[0].names[0].reserve(4096);
            let extra_name = wide[0].names[0].capacity() - fresh_slots[0].names[0].capacity();
            let wide_charge: (usize, usize, usize) =
                counter_multi_requirements(&wide, links.len(), links.capacity()).unwrap();
            assert!(
                wide_charge.1 >= extra.1 + extra_name,
                "a cloned group member must charge its deep name backing"
            );
        }
        assert!(
            extra.0 + extra.2
                >= 4 * size_of::<RegisteredLink>()
                    + 2 * (size_of::<u32>() + size_of::<std::os::fd::OwnedFd>())
                    + 4 * OWNED_ALLOCATION_PADDING,
            "new registry backing and both possible leaf member/FD vectors need retained payment"
        );
        assert!(
            extra.1 >= old_capacity * size_of::<RegisteredLink>(),
            "old/new backing overlap must remain paid"
        );
        let overflow: Result<(usize, usize, usize), BankRefusal> =
            counter_multi_requirements(fresh_slots, usize::MAX, usize::MAX);
        assert_eq!(overflow, Err(BankRefusal::Budget));
        let mut envelope = BankReservation {
            retained_bytes: base.0.checked_add(extra.0).unwrap(),
            transient_bytes: base.1.checked_add(extra.1).unwrap(),
            metadata_bytes: base.2.checked_add(extra.2).unwrap(),
            file_descriptors: base.3,
        };
        match short {
            Some(0) => envelope.retained_bytes -= 1,
            Some(1) => envelope.transient_bytes -= 1,
            Some(2) => envelope.metadata_bytes -= 1,
            None => {}
            _ => unreachable!(),
        }
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        io.failure = Some("entry");
        io.counter_multi_storage = Some((&mut links, envelope));
        let result = directory.stage_with(&mut io, &mut history, envelope, &pool.reserver());
        if short.is_some() {
            assert_eq!(result, BankPublication::Refused(BankRefusal::Budget));
            assert!(io.trace.iter().all(|step| *step == "validate"));
            assert_eq!(history.counter_consumed_end(), 1);
            assert!(history.is_active(1));
            assert_eq!(directory.allocated_high_water(), 1);
            assert_eq!(directory.next_transaction, NonZeroU64::new(2));
            assert_eq!(keepalive.custody.lock().unwrap().charges.len(), 1);
            assert_eq!(pool.snapshot().charged_bytes, charged);
        } else {
            assert_eq!(
                result,
                BankPublication::RolledBack {
                    transaction: 2,
                    extent: fresh,
                    reason: BankRefusal::Links
                }
            );
            assert_eq!(history.counter_consumed_end(), 2);
            assert!(!history.is_active(1));
            assert_eq!(directory.next_transaction, NonZeroU64::new(3));
            assert_eq!(keepalive.custody.lock().unwrap().charges.len(), 2);
            assert_eq!(
                pool.snapshot().charged_bytes,
                charged + envelope.charges().unwrap().0,
                "clean rollback refunds scratch, never the retained extent lease paying registry backing"
            );
        }
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        assert_eq!(io.routes, BTreeMap::from([(0, old)]));
        assert_eq!(io.entries, BTreeSet::from([0]));
        assert_eq!(io.returns, BTreeSet::from([0]));
        drop(io);
        assert_eq!(links.len(), 2);
        if short.is_some() {
            assert_eq!(links.capacity(), old_capacity);
        } else {
            assert!(links.capacity() >= 4 && links.capacity() > old_capacity);
        }
        assert!(
            original_fds
                .iter()
                .all(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
        );
        drop(links);
        assert!(
            pool.snapshot().charged_bytes > initial,
            "releasing registry storage alone cannot refund retained history"
        );
        drop(keepalive);
        assert_eq!(pool.snapshot().charged_bytes, initial);
    }
}

#[test]
fn counter_bank_explicit_backend_is_fixed_before_loading() {
    use super::super::{AttachBackend, BackendSelection, RegisteredLink};
    // API pins: a requested backend creates a NEW Session; no existing
    // Session or setter participates. The old constructor remains Singles.
    let _: fn(&Scope, &[u8], BankReservation, &SemanticResourceReserver) -> Result<Session> =
        Session::prepare_counter_banks;
    let _: fn(
        &Scope,
        &[u8],
        BankReservation,
        &SemanticResourceReserver,
        AttachBackend,
    ) -> Result<Session> = Session::prepare_counter_banks_with_backend;
    let _load_for_backend =
        |preparation: &CounterPreparation<'_>, ebpf: &mut Ebpf, backend: AttachBackend| {
            preparation.validate_and_load(ebpf, backend)
        };
    let singles = super::super::select_session_backend(
        BackendSelection::Singles,
        true,
        || panic!("Singles must not probe Multi"),
        || panic!("Singles must not probe the Multi PID filter"),
    )
    .unwrap();
    assert_eq!(singles.backend, AttachBackend::Singles);
    let refused = super::super::select_session_backend(
        BackendSelection::Multi,
        true,
        || panic!("PID scope uses its PID gate"),
        || Err("actual PID-filter gate refused".into()),
    );
    assert!(
        refused.is_err(),
        "forced Multi cannot silently select Singles"
    );
    let activated = std::cell::Cell::new(false);
    let refusal_before_activation =
        super::super::activate_after_preparation_with(refused.map(|_| ()), || {
            activated.set(true);
            Ok(())
        });
    assert!(refusal_before_activation.is_err() && !activated.get());
    let selected = super::super::select_session_backend(
        BackendSelection::Multi,
        true,
        || panic!("PID scope uses its PID gate"),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(selected.backend, AttachBackend::Multi);
    assert!(selected.fallback.is_none());
    for backend in [AttachBackend::Singles, AttachBackend::Multi] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
        let banks = CounterBanks {
            directory: Arc::new(Mutex::new(BankDirectory::counts_growth_v2())),
            keepalive: CounterKeepalive::precharge_with_geometry(
                &pool.reserver(),
                16 * 1024 * 1024,
                geometry,
            )
            .unwrap(),
            cpus: 2,
            geometry,
            link_staging: Arc::new(AtomicU64::new(0)),
            terminal: None,
            detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
            backend,
        };
        let foreign = if backend == AttachBackend::Singles {
            AttachBackend::Multi
        } else {
            AttachBackend::Singles
        };
        assert_eq!(banks.backend, backend);
        let validate_backend =
            |value: AttachBackend| -> Result<(), BankRefusal> { banks.validate_backend(value) };
        let validate_unlinked =
            |value: AttachBackend, links: &[RegisteredLink]| -> Result<(), BankRefusal> {
                banks.validate_unlinked_backend(value, links)
            };
        assert_eq!(validate_backend(backend), Ok(()));
        assert_eq!(validate_backend(foreign), Err(BankRefusal::Topology));
        assert_eq!(validate_unlinked(backend, &[]), Ok(()));
        assert_eq!(validate_unlinked(foreign, &[]), Err(BankRefusal::Topology));
        let links = vec![RegisteredLink::MultiUProbe {
            program: "p11_counter_bank_entry",
            slots: vec![0],
            fds: vec![tempfile::tempfile().unwrap().into()],
            registration: None,
        }];
        assert_eq!(
            validate_unlinked(backend, &links),
            Err(BankRefusal::Allocated),
            "constructor admission cannot reuse an active registry"
        );
        let activated = std::cell::Cell::new(false);
        let active_owner =
            validate_unlinked(backend, &links).map_err(|reason| anyhow::anyhow!("{reason:?}"));
        let refused = super::super::activate_after_preparation_with(active_owner, || {
            activated.set(true);
            Ok(())
        });
        assert!(refused.is_err() && !activated.get());
        assert_eq!(
            validate_backend(backend),
            Ok(()),
            "ordinary later appends keep their healthy old links"
        );
        assert!(super::super::loads_with_multi_flag(
            AttachBackend::Multi,
            "p11_counter_bank_entry",
            false
        ));
        assert!(super::super::loads_with_multi_flag(
            AttachBackend::Multi,
            "p11_counter_bank_return",
            false
        ));
        assert!(!super::super::loads_with_multi_flag(
            AttachBackend::Singles,
            "p11_counter_bank_entry",
            false
        ));
        assert!(!super::super::loads_with_multi_flag(
            AttachBackend::Singles,
            "p11_counter_bank_return",
            false
        ));
    }
}

#[test]
fn format2_charge_holders_cover_8192_nonempty_extents() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let charged = pool.snapshot().charged_bytes;
    let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    assert!(
        CounterKeepalive::precharge_with_geometry(&pool.reserver(), 32 * 1024, geometry).is_err(),
        "even 8192 lease holders alone exceed this request; reject before allocation"
    );
    assert_eq!(pool.snapshot().charged_bytes, charged);
    let held =
        CounterKeepalive::precharge_with_geometry(&pool.reserver(), 16 * 1024 * 1024, geometry)
            .unwrap();
    let baseline = pool.snapshot().charged_bytes;
    {
        let mut custody = held.custody.lock().unwrap();
        assert!(custody.charges.capacity() >= 8192);
        assert!(custody.providers.capacity() >= 8192);
        let storage = custody.charges.as_ptr();
        for transaction in 1..=8192 {
            custody.retain_charge(pool.reserver().reserve(1).unwrap());
            assert_eq!(
                custody.charges.as_ptr(),
                storage,
                "handoff {transaction} allocated after the floor"
            );
            assert_eq!(custody.charges.len(), transaction);
            assert_eq!(pool.snapshot().charged_bytes, baseline + transaction);
        }
    }
    assert_eq!(
        pool.snapshot().charged_bytes,
        charged + 16 * 1024 * 1024 + 8192
    );
    drop(held);
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn format2_partial_bank_retains_each_provider() {
    let (_dir, pins, first, second, digest) = growth_provider_fixture();
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let owner = CounterKeepalive::precharge_with_geometry(
        &pool.reserver(),
        16 * 1024 * 1024,
        BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
    )
    .unwrap();
    let policy =
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap());
    let mut history = AttachPlan::from_slots_with_policy(vec![first.clone()], policy).unwrap();
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    io.target_store = Some(&pins);
    io.provider_owner = Some(&owner.custody);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { transaction: 1, .. }
    ));
    history
        .extend_exact(
            AttachPlan::from_slots_with_policy(vec![first.clone(), second.clone()], policy)
                .unwrap(),
        )
        .unwrap();
    io.next_stage();
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { transaction: 2, .. }
    ));
    assert!(
        !io.trace.contains(&"allocate"),
        "new provider shares the already allocated bank"
    );
    assert_eq!(
        (
            io.routes[&1].bank,
            io.routes[&1].cell,
            io.routes[&1].inner_id
        ),
        (0, 1, 101)
    );
    let provider = io
        .trace
        .iter()
        .position(|&step| step == "retain-provider")
        .unwrap();
    let first_link = io.trace.iter().position(|&step| step == "return").unwrap();
    assert!(provider < first_link);
    let mut custody = owner.custody.lock().unwrap();
    assert_eq!(custody.charges.len(), 2);
    for target in [&first, &second] {
        let retained = custody.providers[target.index as usize].as_ref().unwrap();
        assert_eq!(retained.abi(), p11scope_manifest::elf::ElfAbi::Lp64);
        assert_eq!(retained.check_unchanged(), Ok(true));
        assert!(retained.same_object_as(&pins, target.object));
        let (file, sha256) = retained.borrowed_file_and_digest();
        assert!(std::ptr::eq(file, pins.file_for(target.object).unwrap()));
        assert_eq!(sha256, digest);
    }
    let mut foreign = first;
    foreign.object = second.object;
    assert_eq!(
        custody.retain_targets(&[foreign], &pins),
        Err(BankRefusal::Ownership)
    );
    assert!(
        custody.providers[0]
            .as_ref()
            .unwrap()
            .same_object_as(&pins, history.slots[0].object)
    );
}

#[test]
fn format2_view_preserves_holes_and_retained_identity() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let owned = growth_owned_history(false);
    let empty = PinnedObjects::empty();
    let snapshot = owned
        .banks
        .published_snapshot(&owned.history, &empty, &owned.pool.reserver())
        .unwrap();
    assert_eq!(snapshot.original_indices(), [0, 2]);
    assert_eq!(snapshot.validate_plan(&owned.history), Ok(()));
    assert!(
        !owned.history.is_active(0) && !owned.history.is_active(1) && owned.history.is_active(2)
    );
    assert!(
        owned.banks.keepalive.custody.lock().unwrap().providers[1].is_some(),
        "the omitted hole deliberately has retained identity; only Directory authority omits it"
    );
    for index in [0, 2] {
        let proof = owned.banks.keepalive.custody.lock().unwrap().providers[index].take();
        assert!(proof.is_some());
        assert_eq!(
            snapshot.validate_plan(&owned.history),
            Err(BankRefusal::Ownership)
        );
        assert!(
            matches!(
                owned
                    .banks
                    .published_snapshot(&owned.history, &empty, &owned.pool.reserver()),
                Err(BankRefusal::Ownership)
            ),
            "missing published proof {index} must not prune the row"
        );
        owned.banks.keepalive.custody.lock().unwrap().providers[index] = proof;
    }
    let hole = owned.banks.keepalive.custody.lock().unwrap().providers[1].take();
    assert!(hole.is_some());
    assert_eq!(
        owned
            .banks
            .published_snapshot(&owned.history, &empty, &owned.pool.reserver())
            .unwrap()
            .original_indices(),
        [0, 2]
    );
    let first_path = owned.dir.path().join("first-provider.so");
    let same = real_scan_pin(&first_path, None, 20, &owned.digest);
    assert_eq!(
        owned
            .banks
            .published_snapshot(&owned.history, &same, &owned.pool.reserver())
            .unwrap()
            .original_indices(),
        [0, 2]
    );
    let foreign_path = owned.dir.path().join("foreign-provider.so");
    std::fs::copy(&first_path, &foreign_path).unwrap();
    let foreign = real_scan_pin(&foreign_path, None, 21, &owned.digest);
    assert!(
        matches!(
            owned
                .banks
                .published_snapshot(&owned.history, &foreign, &owned.pool.reserver()),
            Err(BankRefusal::Ownership)
        ),
        "present foreign ID 0 must never use missing-pin fallback"
    );
    let mut relabelled = owned.history.clone();
    relabelled.slots[0].object = PinnedObjectId(u32::MAX);
    assert_eq!(
        snapshot.validate_plan(&relabelled),
        Err(BankRefusal::Topology)
    );
    let refused = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH);
    assert!(matches!(
        owned
            .banks
            .published_snapshot(&owned.history, &empty, &refused.reserver()),
        Err(BankRefusal::Budget)
    ));
    assert_eq!(
        refused.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH
    );
    std::fs::write(first_path, b"changed retained provider").unwrap();
    assert_eq!(
        snapshot.validate_plan(&owned.history),
        Err(BankRefusal::Ownership)
    );
    assert!(
        matches!(
            owned
                .banks
                .published_snapshot(&owned.history, &empty, &owned.pool.reserver()),
            Err(BankRefusal::Ownership)
        ),
        "retained FD mutation cannot become historical success"
    );
}

/// Bank geometry is fixed and profile-independent: every release
/// build carries the same format2 bank objects.
#[test]
fn format2_preparation_rejects_mixed_profiles_before_lifecycle() {
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let path = std::path::Path::new(env!("OUT_DIR"))
        .join("counter-bank-growth-v2")
        .join("p11scope-ebpf-counts-bank-growth-v2");
    let bytes = std::fs::read(path).expect("compile the actual selected format2 artifact");
    let parsed = aya_obj::Object::parse(&bytes).unwrap();
    for (name, expected) in [
        ("COUNTER_BANKS", (13, 4, 4, 16, 128)),
        ("COUNTER_BANK_META", (1, 4, 32, 8192, 128)),
        ("COUNTER_BANK_COMMIT", (1, 8, 16, 8192, 128)),
        ("RV_COUNTS", (5, 16, 8, 65536, 0)),
        ("SLOT_FILE", (2, 4, 4, 8192, 128)),
        ("STATS", (6, 4, 24, 512, 0)),
        ("START", (1, 16, 288, 16384, 0)),
    ] {
        let map = parsed.maps.get(name).expect("actual required format2 map");
        assert_eq!(
            (
                map.map_type(),
                map.key_size(),
                map.value_size(),
                map.max_entries(),
                map.map_flags()
            ),
            expected,
            "actual emitted {name}"
        );
    }
    let inner = parsed.maps["COUNTER_BANKS"].inner().unwrap();
    assert_eq!(
        (
            inner.map_type(),
            inner.key_size(),
            inner.value_size(),
            inner.max_entries(),
            inner.map_flags()
        ),
        (6, 4, 24, 512, 0)
    );
    drop(parsed);
    // These are explicit request ceilings, not allocations of a GiB or
    // evidence that any native map/program has loaded successfully.
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024 * 1024,
        transient_bytes: 512 * 1024 * 1024,
        metadata_bytes: 64 * 1024 * 1024,
        file_descriptors: 1_048_576,
    };
    let preparation = CounterPreparation::new(&bytes, envelope, &pool.reserver());
    assert!(
        preparation.is_ok(),
        "actual valid format2 preparation: {:?}",
        preparation.err()
    );
    // Ordinary bytes and malformed bytes must fail at the same real
    // constructor before the actual constructor's lifecycle boundary.
    for wrong in [crate::EBPF_OBJECT, &b"not an ELF object"[..]] {
        let charged = pool.snapshot().charged_bytes;
        let activated = std::cell::Cell::new(false);
        let preparation = CounterPreparation::new(wrong, envelope, &pool.reserver());
        let result = super::super::activate_after_preparation_with(preparation.map(|_| ()), || {
            activated.set(true);
            Ok(())
        });
        assert!(result.is_err());
        assert!(
            !activated.get(),
            "wrong actual shape must never reach lifecycle attachment"
        );
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }
}

/// Bank geometry is fixed and profile-independent: every release
/// build carries the same format2 bank objects.
#[test]
fn format2_preparation_charges_custody_and_payload_together() {
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let bytes = std::fs::read(
        std::path::Path::new(env!("OUT_DIR"))
            .join("counter-bank-growth-v2/p11scope-ebpf-counts-bank-growth-v2"),
    )
    .unwrap();
    let parsed = aya_obj::Object::parse(&bytes).unwrap();
    let cpus = aya::util::nr_cpus().unwrap();
    let payload = parsed
        .maps
        .values()
        .try_fold(0usize, |total, map| {
            total.checked_add(configured_payload(map, cpus)?)
        })
        .unwrap();
    let old_floor = payload
        + size_of::<CounterBanks>()
        + size_of::<CounterKeepalive>()
        + size_of::<Session>()
        + 16 * OWNED_ALLOCATION_PADDING;
    // This actual object needs 8192 provider holders AND 8192 consumed
    // extent leases, alongside every configured map. The old floor already
    // includes CounterKeepalive inline; count only its backing/Arc here.
    let combined_floor = old_floor
        + 8192 * (size_of::<Option<RetainedInventoryTarget>>() + size_of::<ResourceLease>())
        + 2 * size_of::<usize>()
        + 3 * OWNED_ALLOCATION_PADDING;
    let transient = bytes.len().checked_mul(32).unwrap();
    // The Counts object selects the Counts geometry, so preparation holds
    // the same terminal figure production reserves for it.
    let terminal = super::counter_terminal_reserve_bytes(CounterMode::Counts, cpus).unwrap();
    drop(parsed);
    for (one_short, healthy) in [(0, true), (1, false)] {
        let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        let envelope = BankReservation {
            retained_bytes: combined_floor - 1 - one_short,
            transient_bytes: transient,
            metadata_bytes: 1,
            file_descriptors: 1_048_576,
        };
        assert!(
            envelope.retained_bytes >= old_floor,
            "both twins satisfy the old payload-only minimum"
        );
        let preparation = CounterPreparation::new(&bytes, envelope, &pool.reserver());
        if healthy {
            assert!(
                preparation.is_ok(),
                "exact combined fit: {:?}",
                preparation.as_ref().err()
            );
            assert_eq!(
                pool.snapshot().charged_bytes,
                baseline + combined_floor + transient + terminal
            );
        } else {
            assert!(
                preparation.is_err(),
                "one byte short cannot independently spend one charge on maps and custody"
            );
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        }
        drop(preparation);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }
}

#[test]
fn bank_mode_artifacts_select_exactly_three_growth_v2_modes() {
    for (token, object, value_bytes, configuration) in [
        (
            "counts-bank-growth-v2",
            "p11scope-ebpf-counts-bank-growth-v2",
            24u32,
            0x0200_0018_0010_0200u64,
        ),
        (
            "timestamps-bank-growth-v2",
            "p11scope-ebpf-timestamps-bank-growth-v2",
            40u32,
            0x0200_0028_0010_0200u64,
        ),
        (
            "latency-bank-growth-v2",
            "p11scope-ebpf-latency-bank-growth-v2",
            296u32,
            0x0200_0128_0010_0200u64,
        ),
    ] {
        let artifact = bank_mode_artifact(token).unwrap();
        assert_eq!(artifact.token, token);
        assert_eq!(artifact.object, object);
        assert_eq!(artifact.value_bytes, value_bytes);
        assert_eq!(artifact.configuration, configuration);
    }
    for bad in [
        "",
        "counts-bank-proof",
        "counts-bank-growth-v3",
        "Counts-Bank-Growth-v2",
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2",
    ] {
        assert!(
            matches!(
                bank_mode_artifact(bad),
                Err(BankRefusal::Shape(BankShapeCause::TestArtifactUnknown))
            ),
            "{bad:?}"
        );
    }
}

fn format2_object_maps(inner_value: u32) -> BTreeMap<&'static str, aya_obj::Map> {
    let mut maps = BTreeMap::new();
    for (name, expected) in FORMAT2_MAPS {
        maps.insert(
            name,
            aya_obj::Map::new_from_params(
                expected.map_type as u32,
                expected.key_size,
                expected.value_size,
                expected.max_entries,
                expected.flags,
            ),
        );
    }
    let aya_obj::Map::Legacy(outer) = maps.get_mut("COUNTER_BANKS").unwrap() else {
        unreachable!();
    };
    outer.inner_def = Some(aya_obj::maps::bpf_map_def {
        map_type: 6,
        key_size: 4,
        value_size: inner_value,
        max_entries: 512,
        ..Default::default()
    });
    maps
}

#[test]
fn bank_geometry_selects_exactly_three_modes_and_legacy() {
    // Token twins: exactly the three growth tokens plus legacy.
    for (token, mode, configuration) in [
        (
            "counts-bank-growth-v2",
            CounterMode::Counts,
            COUNTS_GROWTH_V2_CONFIG,
        ),
        (
            "timestamps-bank-growth-v2",
            CounterMode::Timestamps,
            TIMESTAMPS_GROWTH_V2_CONFIG,
        ),
        (
            "latency-bank-growth-v2",
            CounterMode::Latency,
            LATENCY_GROWTH_V2_CONFIG,
        ),
    ] {
        let geometry = BankGeometry::selected(token).unwrap();
        assert_eq!(geometry.mode(), mode);
        assert_eq!(geometry.configuration, configuration);
        assert_eq!((geometry.banks, geometry.cells), (16, 512));
        assert_eq!(geometry.limit(), 8192);
        // The configuration word carries the per-cell value size.
        assert_eq!((configuration >> 32) & 0xffff, mode.stats_bytes());
        assert_eq!(BankGeometry::checked(mode, 16, 512).unwrap(), geometry);
    }
    let legacy = BankGeometry::selected("counts-bank-proof").unwrap();
    assert!(legacy.is_legacy());
    assert_eq!(legacy.mode(), CounterMode::Counts);
    assert_eq!(legacy.configuration, BANK_CONFIG);
    for bad in [
        "",
        "counts-bank-growth-v3",
        "Counts-Bank-Growth-v2",
        "timestamps-bank-growth-v3",
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2",
        "latency-bank-growth-v2,timestamps-bank-growth-v2",
    ] {
        assert!(
            matches!(
                BankGeometry::selected(bad),
                Err(BankRefusal::Shape(BankShapeCause::UnknownProfile))
            ),
            "{bad:?}"
        );
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        for (banks, cells) in [(0, 512), (16, 0), (2, 1), (17, 512), (16, 513)] {
            assert!(
                BankGeometry::checked(mode, banks, cells).is_err(),
                "{mode:?} {banks}x{cells}"
            );
        }
    }
    // Value-size twins: the inner bank template must match the mode, and
    // the legacy aggregate template stays 24 bytes in every bank object.
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let geometry = BankGeometry::checked(mode, 16, 512).unwrap();
        let value = mode.stats_bytes() as u32;
        let maps = format2_object_maps(value);
        assert_eq!(
            validate_object_maps(geometry, |name| maps.get(name)),
            Ok(())
        );
        for wrong in [24u32, 40, 296] {
            if wrong == value {
                continue;
            }
            let maps = format2_object_maps(wrong);
            assert_eq!(
                validate_object_maps(geometry, |name| maps.get(name)),
                Err(BankRefusal::Shape(BankShapeCause::InnerTemplateShape)),
                "{mode:?} must refuse a {wrong}-byte inner template"
            );
        }
        let mut maps = format2_object_maps(value);
        let aya_obj::Map::Legacy(outer) = maps.get_mut("COUNTER_BANKS").unwrap() else {
            unreachable!();
        };
        outer.inner_def = None;
        assert_eq!(
            validate_object_maps(geometry, |name| maps.get(name)),
            Err(BankRefusal::Shape(BankShapeCause::InnerTemplateMissing)),
            "{mode:?} must refuse a missing inner template"
        );
    }
    let mut maps = format2_object_maps(40);
    let aya_obj::Map::Legacy(stats) = maps.get_mut("STATS").unwrap() else {
        unreachable!();
    };
    stats.def.value_size = 40;
    assert_eq!(
        validate_object_maps(
            BankGeometry::checked(CounterMode::Timestamps, 16, 512).unwrap(),
            |name| maps.get(name)
        ),
        Err(BankRefusal::Shape(BankShapeCause::StatsShape)),
        "a timestamps-shaped aggregate map cannot relabel the bank template"
    );
}

#[test]
fn bank_payload_charges_mode_bytes_times_possible_cpus() {
    for (mode, bytes) in [
        (CounterMode::Counts, 24usize),
        (CounterMode::Timestamps, 40usize),
        (CounterMode::Latency, 296usize),
    ] {
        let geometry = BankGeometry::checked(mode, 16, 512).unwrap();
        for cpus in [1usize, 2, 12, 256] {
            assert_eq!(
                geometry.bank_payload_bytes(cpus),
                Ok(512 * bytes * cpus),
                "{mode:?} at P={cpus}"
            );
        }
        assert_eq!(
            geometry.bank_payload_bytes(0),
            Err(BankRefusal::Topology),
            "{mode:?}"
        );
        assert_eq!(
            geometry.bank_payload_bytes(usize::MAX),
            Err(BankRefusal::Budget),
            "{mode:?}"
        );
    }
    // Per-bank latency bytes at P=256 stay exactly representable; the
    // sixteen-bank growth below is what the 256 MiB envelope refuses.
    let latency = BankGeometry::checked(CounterMode::Latency, 16, 512).unwrap();
    assert_eq!(latency.bank_payload_bytes(256), Ok(512 * 296 * 256));
    assert_eq!(
        latency.bank_payload_bytes(usize::MAX / (512 * 296) + 1),
        Err(BankRefusal::Budget)
    );
    // Sixteen latency banks at P=256 (~620 MiB of payload) refuse against
    // a 256 MiB envelope before any allocation; counts and timestamps fit
    // the same envelope, and funded latency refuses the 256 MiB kernel map
    // cap (fixed 143,394,816 plus 16 banks, needed 764,151,808).
    for (mode, retained, funded) in [
        (CounterMode::Counts, 256 * 1024 * 1024, true),
        (CounterMode::Timestamps, 256 * 1024 * 1024, true),
        (CounterMode::Latency, 256 * 1024 * 1024, false),
    ] {
        let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        let mut directory = BankDirectory::growth_v2_for(mode);
        let mut history = plan(8192);
        let mut io = GrowthIo::new(&pool);
        io.cpus = 256;
        let envelope = BankReservation {
            retained_bytes: retained,
            transient_bytes: 256 * 1024 * 1024,
            metadata_bytes: 16 * 1024 * 1024,
            file_descriptors: 131_072,
        };
        let publication = directory.stage_with(&mut io, &mut history, envelope, &pool.reserver());
        if funded {
            assert!(
                matches!(
                    publication,
                    BankPublication::Published { extent, .. }
                        if extent.first == 0 && extent.end == 8192
                ),
                "{mode:?} with {retained} retained bytes: {publication:?}"
            );
            assert_eq!(directory.published_indices().count(), 8192, "{mode:?}");
        } else {
            assert_eq!(publication, BankPublication::Refused(BankRefusal::Budget));
            assert!(
                io.trace.is_empty(),
                "budget refusal precedes native work: {:?}",
                io.trace
            );
            assert_eq!(pool.snapshot().charged_bytes, baseline);
            assert!(directory.published_indices().next().is_none());
            assert_eq!(directory.allocated_high_water(), 0);
        }
    }
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let mut directory = BankDirectory::growth_v2_for(CounterMode::Latency);
    let mut history = plan(8192);
    let mut io = GrowthIo::new(&pool);
    io.cpus = 256;
    let publication = directory.stage_with(
        &mut io,
        &mut history,
        BankReservation {
            retained_bytes: 1024 * 1024 * 1024,
            transient_bytes: 256 * 1024 * 1024,
            metadata_bytes: 16 * 1024 * 1024,
            file_descriptors: 131_072,
        },
        &pool.reserver(),
    );
    assert_eq!(
        publication,
        BankPublication::Refused(BankRefusal::BudgetExhausted {
            resource: "counter-memory-limit",
            needed: 764_151_808,
            available: 268_435_456,
        }),
        "funded latency 16 banks refuse the kernel map cap: {publication:?}"
    );
    assert!(
        io.trace.is_empty(),
        "memory-cap refusal precedes native work: {:?}",
        io.trace
    );
    assert_eq!(pool.snapshot().charged_bytes, baseline);
    assert!(directory.published_indices().next().is_none());
    assert_eq!(directory.allocated_high_water(), 0);
}

#[test]
fn counter_build_gate_refuses_disabled() {
    for disabled in ["0", "", "2", "yes"] {
        let refusal = super::check_counter_build(disabled, "").unwrap_err();
        assert!(
            refusal.contains("counter-mode-unavailable-in-build"),
            "{disabled:?}: {refusal}"
        );
    }
    assert!(
        super::check_counter_build(
            "1",
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2",
        )
        .is_ok()
    );
}

#[test]
fn counter_preparation_refuses_when_objects_disabled() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1" {
        assert_eq!(
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
        );
        return;
    }
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024,
        transient_bytes: 1024 * 1024,
        metadata_bytes: 64 * 1024,
        file_descriptors: 1024,
    };
    // The build gate refuses before the kernel probe: even a kernel that
    // would allow counters gets the build token, and a kernel refusal
    // never masks it (deterministic checks run first).
    for verdict in [
        BpfLoopVerdict::Available,
        BpfLoopVerdict::Unavailable("needs Linux 5.17+".into()),
    ] {
        let Err(refusal) = CounterPreparation::new_with_backend_and_probe(
            b"not an object",
            envelope,
            &pool.reserver(),
            AttachBackend::Singles,
            || verdict.clone(),
        ) else {
            panic!("disabled build must refuse preparation");
        };
        let message = format!("{refusal:#}");
        assert!(
            message.contains("counter-mode-unavailable-in-build"),
            "{message}"
        );
    }
}

#[cfg(feature = "wide-detailed-2112")]
#[test]
fn counter_preparation_stays_healthy_on_wide_build() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    assert!(!crate::EBPF_COUNTER_COUNTS_OBJECT.is_empty());
    // The build gate passes; garbage bytes fail at object parsing or the
    // embedded pin, never with a build or kernel token.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024,
        transient_bytes: 1024 * 1024,
        metadata_bytes: 64 * 1024,
        file_descriptors: 1024,
    };
    let Err(error) = CounterPreparation::new_with_backend_and_probe(
        b"not an object",
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    ) else {
        panic!("garbage bytes must fail");
    };
    let text = format!("{error:#}");
    assert!(
        !text.contains("counter-mode-unavailable-in-build"),
        "wide must stay healthy: {text}"
    );
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "wide must stay healthy: {text}"
    );
}

#[cfg(feature = "stub-object-attributes")]
#[test]
fn counter_preparation_stays_healthy_on_p0_build() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    assert!(!crate::EBPF_COUNTER_COUNTS_OBJECT.is_empty());
    // The build gate passes; garbage bytes fail at object parsing or the
    // embedded pin, never with a build or kernel token.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024,
        transient_bytes: 1024 * 1024,
        metadata_bytes: 64 * 1024,
        file_descriptors: 1024,
    };
    let Err(error) = CounterPreparation::new_with_backend_and_probe(
        b"not an object",
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    ) else {
        panic!("garbage bytes must fail");
    };
    let text = format!("{error:#}");
    assert!(
        !text.contains("counter-mode-unavailable-in-build"),
        "p0 must stay healthy: {text}"
    );
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "p0 must stay healthy: {text}"
    );
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[test]
fn counter_preparation_stays_healthy_on_unsafe_build() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    assert!(!crate::EBPF_COUNTER_COUNTS_OBJECT.is_empty());
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024,
        transient_bytes: 1024 * 1024,
        metadata_bytes: 64 * 1024,
        file_descriptors: 1024,
    };
    let Err(error) = CounterPreparation::new_with_backend_and_probe(
        b"not an object",
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    ) else {
        panic!("garbage bytes must fail");
    };
    let text = format!("{error:#}");
    assert!(
        !text.contains("counter-mode-unavailable-in-build"),
        "unsafe must stay healthy: {text}"
    );
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "unsafe must stay healthy: {text}"
    );
}

/// Loads every bank mode object: sixteen per-mode inner maps are staged
/// into the outer map, then the two bank roots and the two lifecycle
/// roots load against them. No attachment, commit publication or
/// workload runs here.
#[test]
#[ignore = "requires the default build with embedded counter objects, BPF privilege and LP64 map/program load"]
fn counter_bank_mode_objects_load_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        super::assert_counter_build_omitted_twin(
            "attach::counter_banks::tests::counter_bank_mode_objects_load_lp64",
        );
        return;
    }
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let directory = tempfile::tempdir().expect("counter load directory");
    for (mode, token, counter_mode) in [
        ("counts", "counts-bank-growth-v2", CounterMode::Counts),
        (
            "timestamps",
            "timestamps-bank-growth-v2",
            CounterMode::Timestamps,
        ),
        ("latency", "latency-bank-growth-v2", CounterMode::Latency),
    ] {
        let artifact = bank_mode_artifact(token).unwrap();
        let path = directory.path().join(artifact.object);
        std::fs::write(&path, super::counter_object_for_mode(counter_mode))
            .expect("write embedded bank object");
        let check = std::process::Command::new("python3")
            .args([
                "-I",
                "scripts/check-counter-object.py",
                "--mode",
                mode,
                "--profile",
                token,
            ])
            .arg(&path)
            .output()
            .expect("run bank checker");
        assert!(
            check.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&check.stderr)
        );
        let bytes = std::fs::read(&path).unwrap();
        let parsed = aya_obj::Object::parse(&bytes).unwrap();
        for (name, expected) in [
            ("COUNTER_BANKS", (13, 4, 4, 16, 128)),
            ("COUNTER_BANK_META", (1, 4, 32, 8192, 128)),
            ("COUNTER_BANK_COMMIT", (1, 8, 16, 8192, 128)),
            ("RV_COUNTS", (5, 16, 8, 65536, 0)),
            ("SLOT_FILE", (2, 4, 4, 8192, 128)),
            ("STATS", (6, 4, 24, 512, 0)),
            ("START", (1, 16, 288, 16384, 0)),
        ] {
            let map = parsed.maps.get(name).expect("actual required bank map");
            assert_eq!(
                (
                    map.map_type(),
                    map.key_size(),
                    map.value_size(),
                    map.max_entries(),
                    map.map_flags()
                ),
                expected,
                "{mode} actual emitted {name}"
            );
        }
        let inner = parsed.maps["COUNTER_BANKS"].inner().unwrap();
        assert_eq!(
            (
                inner.map_type(),
                inner.key_size(),
                inner.value_size(),
                inner.max_entries(),
                inner.map_flags()
            ),
            (6, 4, artifact.value_bytes, 512, 0),
            "{mode} actual inner template"
        );
        drop(parsed);
        let mut object = aya::EbpfLoader::new()
            .allow_unsupported_maps()
            .load_file(&path)
            .expect("load bank BTF and maps");
        let storage: std::collections::BTreeMap<_, _> = object
            .maps()
            .filter_map(|(name, map)| match map {
                aya::maps::Map::Unsupported(data) => Some((name, data)),
                _ => None,
            })
            .collect();
        let expected = std::collections::BTreeMap::from([
            ("PROC_EPOCH", 152u32),
            ("ROOT_AFFILIATION", 8),
            ("TASK_COOKIE", 8),
            ("THREAD_OWNER", 560),
        ]);
        assert_eq!(
            storage.keys().collect::<Vec<_>>(),
            expected.keys().collect::<Vec<_>>(),
            "{mode}"
        );
        for (name, value_size) in expected {
            let info = storage[name].info().expect("read native task-storage info");
            assert_eq!(
                (
                    info.map_type().unwrap(),
                    info.key_size(),
                    info.value_size(),
                    info.max_entries(),
                    info.map_flags(),
                ),
                (aya::maps::MapType::TaskStorage, 4, value_size, 0, 1),
                "{mode} {name}"
            );
        }
        drop(storage);
        let native_banks: Vec<_> = (0..16)
            .map(|bank| {
                aya::maps::MapData::create(
                    aya_obj::Map::new_from_params(6, 4, artifact.value_bytes, 512, 0),
                    &format!("{mode}_bank{bank}"),
                    None,
                )
                .expect("allocate actual 512-cell bank")
            })
            .collect();
        let ids: std::collections::BTreeSet<_> = native_banks
            .iter()
            .map(|bank| {
                let info = bank.info().expect("actual inner-map metadata");
                assert_eq!(
                    (
                        info.map_type().unwrap(),
                        info.key_size(),
                        info.value_size(),
                        info.max_entries(),
                        info.map_flags()
                    ),
                    (
                        aya::maps::MapType::PerCpuArray,
                        4,
                        artifact.value_bytes,
                        512,
                        0
                    ),
                    "{mode}",
                );
                assert_ne!(info.id(), 0, "{mode}");
                info.id()
            })
            .collect();
        assert_eq!(
            ids.len(),
            16,
            "{mode} all sixteen banks retain distinct native IDs"
        );
        {
            let mut banks: aya::maps::HashOfMaps<_, u32> = object
                .map_mut("COUNTER_BANKS")
                .expect("real outer map")
                .try_into()
                .expect("real HashOfMaps ABI");
            for (index, bank) in native_banks.iter().enumerate() {
                banks
                    .insert(index as u32, bank, 1)
                    .expect("stage bank with BPF_NOEXIST");
                assert_eq!(
                    banks.get(&(index as u32), 0).unwrap().info().unwrap().id(),
                    bank.info().unwrap().id(),
                    "{mode}",
                );
            }
        }
        for name in PROGRAMS {
            let program: &mut aya::programs::UProbe = object
                .program_mut(name)
                .expect("bank root")
                .try_into()
                .expect("uprobe program kind");
            program
                .load()
                .expect("actual outer-to-inner verifier bridge");
        }
        for name in ["sched_process_exec", "sched_process_exit"] {
            let program: &mut aya::programs::RawTracePoint = object
                .program_mut(name)
                .expect("actual lifecycle root")
                .try_into()
                .expect("raw tracepoint program kind");
            program
                .load()
                .expect("actual full-bound owner cleanup verifier");
        }
    }
}

/// C1 live twin: the doctor counter preflight loads every counter
/// object through the production Session preparation. Gate-1 builds
/// once refused all three here (the build-wide gate flag applied to
/// gate-free counter objects) while doctor reported them available.
#[test]
#[ignore = "privileged: counter preflight loads every counter object through Session preparation"]
fn counter_object_preflight_loads_all_modes() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        super::assert_counter_build_omitted_twin(
            "attach::counter_banks::tests::counter_object_preflight_loads_all_modes",
        );
        return;
    }
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        super::counter_object_preflight(mode)
            .unwrap_or_else(|failure| panic!("{mode:?} preflight: {failure}"));
    }
}

#[test]
fn format2_link_stage_requires_exact_extent() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut banks = reader_banks(&pool);
    banks.geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    *banks.directory.lock().unwrap() = BankDirectory::counts_growth_v2();
    let slots = vec![slot(511, 1), slot(512, 2)];
    // The existing atomic is an exact (first,end) guard, not a slot mask.
    // This literal crosses a bank boundary and cannot be mistaken for2.
    let stage = banks
        .begin_link_stage(0x0000_01ff_0000_0201)
        .expect("format2 extent511..513 must admit its complete target pair");
    assert!(banks.permits_link_stage(&slots));
    assert!(!banks.permits_link_stage(&slots[..1]));
    assert!(!banks.permits_link_stage(&[slot(511, 1), slot(513, 2)]));
    assert!(banks.begin_link_stage(0x0000_0200_0000_0201).is_err());
    assert!(
        banks.permits_link_stage(&slots),
        "overlap refusal preserves the existing guard"
    );
    drop(stage);
    assert!(!banks.permits_link_stage(&slots));
    for invalid in [
        0,
        0x0000_0200_0000_0200,
        0x0000_0201_0000_0200,
        0x0000_2000_0000_2001,
    ] {
        assert!(
            banks.begin_link_stage(invalid).is_err(),
            "invalid extent {invalid:#x}"
        );
    }
    let last = banks.begin_link_stage(0x0000_1fff_0000_2000).unwrap();
    assert!(banks.permits_link_stage(&[slot(8191, 3)]));
    assert!(!banks.permits_link_stage(&[slot(8192, 3)]));
    drop(last);
}

#[test]
fn counter_reader_binding_distinguishes_legacy_from_present_refusal() {
    assert!(
        reader_profile_with(
            None,
            |_| panic!("legacy absence must not inspect counter maps"),
            || panic!("legacy absence must not query counter CPU topology"),
        )
        .unwrap()
        .is_none()
    );
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let banks = reader_banks(&pool);
    assert!(matches!(
        reader_profile_with(Some(&banks), |_| Err(BankRefusal::Native), || Ok(2)),
        Err(BankRefusal::Native)
    ));
    assert!(matches!(
        reader_profile_with(Some(&banks), reader_metadata, || Err(BankRefusal::Native)),
        Err(BankRefusal::Native)
    ));
    banks.directory.lock().unwrap().quarantined = true;
    assert!(matches!(
        reader_profile_with(
            Some(&banks),
            |_| panic!("quarantine must not become a healthy profile"),
            || Ok(2)
        ),
        Err(BankRefusal::Quarantined)
    ));
    *banks.directory.lock().unwrap() = BankDirectory::counts_growth_v2();
    assert!(matches!(
        reader_profile_with(
            Some(&banks),
            |_| panic!("incomplete format2 must refuse before map I/O"),
            || panic!("incomplete format2 must refuse before CPU I/O")
        ),
        Err(BankRefusal::Shape(BankShapeCause::BindingGeometryChanged))
    ));
}

#[test]
fn counter_reader_binding_reports_validated_prepared_counts_bounds() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let banks = reader_banks(&pool);
    let profile = reader_profile_with(Some(&banks), reader_metadata, || Ok(2))
        .unwrap()
        .unwrap();
    assert_eq!(profile.mode(), p11scope_ebpf_common::CounterMode::Counts);
    assert_eq!(profile.logical_slots(), 512);
    assert_eq!(profile.rv_keys(), 4096);
    assert_eq!(profile.start_rows(), 16384);
    assert_eq!(profile.possible_cpus(), 2);
    assert!(matches!(
        reader_profile_with(Some(&banks), reader_metadata, || Ok(3)),
        Err(BankRefusal::Topology)
    ));
    assert!(
        matches!(
            reader_profile_with(
                Some(&banks),
                |name| {
                    let mut actual = reader_metadata(name)?;
                    if name == "STATS" {
                        actual.value_size = 40;
                    }
                    Ok(actual)
                },
                || Ok(2)
            ),
            Err(BankRefusal::Shape(BankShapeCause::StatsShape))
        ),
        "a timestamps-shaped map cannot relabel this Counts preparation"
    );
}

/// Bank geometry is fixed and profile-independent: every release
/// build carries the same format2 bank objects.
#[test]
fn counter_preparation_refuses_when_bpf_loop_is_absent() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    // Garbage bytes: the kernel refusal precedes parsing entirely.
    let refused = CounterPreparation::new_with_backend_and_probe(
        b"not an ELF object",
        reservation(),
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Unavailable("test kernel lacks helper 181".into()),
    );
    let Err(error) = refused else {
        panic!("kernel refusal must fail");
    };
    let text = format!("{error:#}");
    assert!(
        text.starts_with("counter-mode-unavailable-on-kernel:"),
        "{text}"
    );
    assert!(text.contains("helper 181"), "{text}");
    assert_eq!(pool.snapshot().charged_bytes, baseline);
    // An unproven probe defers: some later gate refuses, never the
    // kernel token, and nothing stays charged.
    for verdict in [
        BpfLoopVerdict::Available,
        BpfLoopVerdict::Unknown("test control load failed".into()),
    ] {
        let charged = pool.snapshot().charged_bytes;
        let result = CounterPreparation::new_with_backend_and_probe(
            b"not an ELF object",
            reservation(),
            &pool.reserver(),
            AttachBackend::Singles,
            || verdict,
        );
        let Err(error) = result else {
            panic!("deferred preparation of garbage bytes must fail");
        };
        let text = format!("{error:#}");
        assert!(
            !text.contains("counter-mode-unavailable-on-kernel"),
            "must defer past the kernel gate: {text}"
        );
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }
}

#[test]
fn counter_preparation_charges_terminal_reserve_from_pool() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    // Omitted-object builds refuse at the build gate before any reserve;
    // that refusal has its own cell. This cell pins the terminal wiring
    // through the constructor the Session calls.
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    let object = super::counter_object_for_mode(CounterMode::Counts);
    assert!(!object.is_empty());
    let cpus = aya::util::nr_cpus().unwrap();
    let mode = CounterMode::Counts;
    let terminal_bytes = super::counter_terminal_reserve_bytes(mode, cpus).unwrap();
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024 * 1024,
        transient_bytes: 512 * 1024 * 1024,
        metadata_bytes: 64 * 1024 * 1024,
        file_descriptors: 1_048_576,
    };
    // Success grows charged bytes by retained + transient + terminal.
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let preparation = CounterPreparation::new_with_backend_and_probe(
        object,
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    )
    .expect("healthy preparation charges the terminal reserve");
    assert!(
        preparation.banks.terminal.is_some(),
        "preparation must hold the terminal lease"
    );
    let (retained, transient) = envelope.charges().unwrap();
    assert_eq!(
        pool.snapshot().charged_bytes,
        baseline + retained + transient + terminal_bytes,
        "preparation charges the terminal reserve from the pool"
    );
    drop(preparation);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
    // A pool one byte short of the terminal figure refuses with the
    // terminal token and leaves the pool at baseline.
    let short = SemanticResourcePool::reference_limit(terminal_bytes - 1);
    let short_baseline = short.snapshot().charged_bytes;
    let Err(refusal) = CounterPreparation::new_with_backend_and_probe(
        object,
        envelope,
        &short.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
    ) else {
        panic!("a pool below the terminal reserve must refuse");
    };
    let message = format!("{refusal:#}");
    assert!(
        message.contains("counter terminal reserve refused"),
        "{message}"
    );
    assert_eq!(short.snapshot().charged_bytes, short_baseline);
}

#[test]
fn counter_preparation_memory_preflight_precedes_pool_reserves() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    // Same build gate as the terminal cell above: omitted-object builds
    // refuse before the preflight.
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    let object = super::counter_object_for_mode(CounterMode::Counts);
    assert!(!object.is_empty());
    // P=1024 through the CPU-count seam: the fixed maps alone (~555 MiB)
    // exceed the 256 MiB cap, so the affordable ceiling is zero. No host
    // reaches this count; the seam is the only way to stage it.
    assert_eq!(
        super::counter_affordable_endpoints(CounterMode::Counts, 1024).unwrap(),
        0
    );
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024 * 1024,
        transient_bytes: 512 * 1024 * 1024,
        metadata_bytes: 64 * 1024 * 1024,
        file_descriptors: 1_048_576,
    };
    // A funded pool still refuses with the token and stays at baseline.
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let Err(refusal) = CounterPreparation::new_with_backend_probe_and_cpus(
        object,
        envelope,
        &pool.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
        Some(1024),
    ) else {
        panic!("fixed-exceeds preparation must refuse");
    };
    let message = format!("{refusal:#}");
    assert!(message.contains("counter-memory-limit"), "{message}");
    assert_eq!(pool.snapshot().charged_bytes, baseline);
    // A pool too small for keepalive still reports the cap first: the
    // preflight runs before any pool reservation.
    let small = SemanticResourcePool::reference_limit(1024 * 1024);
    let small_baseline = small.snapshot().charged_bytes;
    let Err(refusal) = CounterPreparation::new_with_backend_probe_and_cpus(
        object,
        envelope,
        &small.reserver(),
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
        Some(1024),
    ) else {
        panic!("fixed-exceeds preparation must refuse before keepalive");
    };
    let message = format!("{refusal:#}");
    assert!(message.contains("counter-memory-limit"), "{message}");
    assert_eq!(small.snapshot().charged_bytes, small_baseline);
}

#[test]
fn counter_verifier_budget_refusal_maps_e2big_only() {
    // A kernel verifier-budget rejection (E2BIG from BPF_PROG_LOAD,
    // shaped as the genuine loader error) becomes the finite named
    // refusal without the raw verifier log.
    let loaded = anyhow::Error::new(aya::programs::ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        verifier_log: aya_obj::VerifierLog::new("verifier-line\n".repeat(9000)),
    })
    .context("loading function_list_return");
    let mapped = map_counter_verifier_budget_refusal(loaded);
    assert_eq!(
        mapped.to_string(),
        "counter-mode-unavailable-on-kernel: the kernel verifier rejected a counter program as too complex (E2BIG)"
    );
    assert!(
        !format!("{mapped:#}").contains("verifier-line"),
        "the raw verifier log must not survive the mapping"
    );
    // Every other failure passes through with its chain unchanged: the
    // old-kernel token (no E2BIG), the Multi pid-filter errno (EINVAL),
    // a bare io E2BIG without a program load, and an unrelated error.
    for untouched in [
        anyhow::anyhow!(
            "counter-mode-unavailable-on-kernel: the kernel loads BPF programs but rejects the bpf_loop (helper 181) probe"
        ),
        std::io::Error::from_raw_os_error(libc::EINVAL).into(),
        std::io::Error::from_raw_os_error(libc::E2BIG).into(),
        anyhow::anyhow!("some other failure"),
    ] {
        let before = format!("{untouched:#}");
        let after = map_counter_verifier_budget_refusal(untouched);
        assert_eq!(format!("{after:#}"), before);
    }
}

#[test]
fn counter_verifier_budget_refusal_keeps_log_exhaustion_untouched() {
    // ENOSPC (verifier log exhaustion) classifies as a budget refusal
    // only at the attach/doctor seam; the counter mapping rewrites
    // E2BIG alone, so an ENOSPC chain passes through with its errno
    // intact instead of taking the kernel-specific token.
    let untouched: anyhow::Error = std::io::Error::from_raw_os_error(libc::ENOSPC).into();
    let untouched = untouched.context("loading function_list_return");
    let before = format!("{untouched:#}");
    assert!(before.contains("os error 28"), "{before}");
    let after = map_counter_verifier_budget_refusal(untouched);
    assert_eq!(format!("{after:#}"), before);
    assert!(
        !format!("{after:#}").contains("counter-mode-unavailable-on-kernel"),
        "ENOSPC must not take the kernel-specific token: {after:#}"
    );
}

#[test]
fn counter_verifier_budget_refusal_keeps_map_create_e2big() {
    // A map-create E2BIG is not a program-load refusal: only a genuine
    // BPF_PROG_LOAD E2BIG takes the old-kernel token. The map error
    // keeps its own text and errno.
    let map_create =
        anyhow::Error::new(aya::EbpfError::MapError(aya::maps::MapError::CreateError {
            name: "COUNTS".to_string(),
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        }))
        .context("creating counter map");
    let before = format!("{map_create:#}");
    assert!(before.contains("os error 7"), "{before}");
    let after = map_counter_verifier_budget_refusal(map_create);
    assert_eq!(format!("{after:#}"), before);
    assert!(
        !format!("{after:#}").contains("counter-mode-unavailable-on-kernel"),
        "a map-create E2BIG must keep its own error: {after:#}"
    );
}

#[test]
fn counter_start_error_maps_e2big_load_chain_to_the_named_refusal() {
    // The 6.1 production shape: aya's load error (E2BIG source, long
    // verifier log) under a loader context, as start_on_backend sees
    // it. The token replaces the whole chain; neither generic hint
    // may survive.
    let loaded = anyhow::Error::new(aya::programs::ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        verifier_log: aya_obj::VerifierLog::new("verifier-line\n".repeat(9000)),
    })
    .context("loading function_list_return");
    let mapped = super::map_counter_start_error(loaded);
    let text = format!("{mapped:#}");
    assert!(
        text.starts_with("counter-mode-unavailable-on-kernel:"),
        "{text}"
    );
    assert!(!text.contains("p11scope bug"), "{text}");
    assert!(!text.contains("CAP_BPF"), "{text}");
    assert!(!text.contains("verifier-line"), "{text}");
}

#[test]
fn counter_start_error_passes_named_refusals_through_unwrapped() {
    // The old-kernel token and the build token pass through with no
    // generic hint; a wrapped token keeps the token and gains no
    // hint; anything else keeps the generic hint.
    for token in [
        "counter-mode-unavailable-on-kernel: the kernel loads BPF programs but rejects the bpf_loop (helper 181) probe (test); counter bank objects need Linux 5.17+",
        "counter-mode-unavailable-in-build: this build omits counter objects",
    ] {
        let mapped = super::map_counter_start_error(anyhow::anyhow!("{token}"));
        assert_eq!(format!("{mapped:#}"), token);
    }
    let wrapped = anyhow::anyhow!(
            "counter-mode-unavailable-on-kernel: the kernel loads BPF programs but rejects the bpf_loop (helper 181) probe (test)"
        )
        .context("preparing counter banks");
    let text = format!("{:#}", super::map_counter_start_error(wrapped));
    assert!(
        text.contains("counter-mode-unavailable-on-kernel:"),
        "{text}"
    );
    assert!(!text.contains("CAP_BPF"), "{text}");
    assert!(!text.contains("p11scope bug"), "{text}");
    let other = super::map_counter_start_error(anyhow::anyhow!("some other failure"));
    let text = format!("{other:#}");
    assert!(text.contains("some other failure"), "{text}");
    assert!(text.contains("CAP_BPF"), "{text}");
}

#[test]
fn counter_budget_token_applies_only_to_real_e2big() {
    // ENOSPC (an exhausted verifier log buffer, never the
    // instruction budget) keeps its errno and never becomes the
    // old-kernel token, at the mapping and at the start seam alike:
    // both read the shared E2BIG-only budget errno predicate.
    let loaded: anyhow::Error = std::io::Error::from_raw_os_error(libc::ENOSPC).into();
    let mapped = super::map_counter_verifier_budget_refusal(loaded.context("loading p11_return"));
    let text = format!("{mapped:#}");
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "{text}"
    );
    assert!(
        mapped.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.raw_os_error() == Some(libc::ENOSPC))),
        "{text}"
    );
    let loaded: anyhow::Error = std::io::Error::from_raw_os_error(libc::ENOSPC).into();
    let started = super::map_counter_start_error(loaded.context("loading p11_return"));
    let text = format!("{started:#}");
    assert!(
        !text.contains("counter-mode-unavailable-on-kernel"),
        "{text}"
    );
    assert!(text.contains("CAP_BPF"), "{text}");
}

#[test]
fn counter_load_refusal_names_e2big_and_bounds_other_failures() {
    // The preflight names the same token for a real E2BIG, even
    // wrapped under loader context; any other failure is a
    // one-line errno-class text (unproven, never refused), and a
    // failure with no errno at all gets the static fallback.
    let e2big = anyhow::Error::new(aya::programs::ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        verifier_log: aya_obj::VerifierLog::new("verifier-line\n".repeat(9000)),
    })
    .context("loading function_list_return");
    assert_eq!(
        super::counter_load_refusal(&e2big),
        super::COUNTER_VERIFIER_BUDGET_REFUSAL
    );
    let denied: anyhow::Error = std::io::Error::from_raw_os_error(libc::EPERM).into();
    let text = super::counter_load_refusal(&denied.context("loading p11_return"));
    assert!(text.starts_with("counter object load failed ("), "{text}");
    assert!(!text.contains('\n'), "{text}");
    assert!(!text.contains("counter-mode-"), "{text}");
    let bare = anyhow::anyhow!("no errno here");
    assert_eq!(
        super::counter_load_refusal(&bare),
        "counter object load failed before the verifier ran"
    );
}

#[test]
fn counter_load_refusal_keeps_map_create_e2big() {
    // A map-create E2BIG is not a program-load refusal: the preflight
    // must not take the verifier-budget token for it. Fails while the
    // preflight matches any io E2BIG in the chain.
    let map_create =
        anyhow::Error::new(aya::EbpfError::MapError(aya::maps::MapError::CreateError {
            name: "COUNTS".to_string(),
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        }))
        .context("creating counter map");
    let text = super::counter_load_refusal(&map_create);
    assert!(text.starts_with("counter object load failed ("), "{text}");
    assert!(!text.contains("counter-mode-"), "{text}");
}

#[test]
fn counter_load_refusal_keeps_bare_io_e2big() {
    // A bare io E2BIG with no program load behind it is unproven, never
    // a verifier verdict. Fails while the preflight matches any io E2BIG.
    let bare: anyhow::Error = std::io::Error::from_raw_os_error(libc::E2BIG).into();
    let text = super::counter_load_refusal(&bare.context("loading BPF object"));
    assert!(text.starts_with("counter object load failed ("), "{text}");
    assert!(!text.contains("counter-mode-"), "{text}");
}

/// The C producer's bucket index must equal the shared `bucket_of` over
/// the full equality boundary set, in both timing modes.
#[test]
fn counter_bank_bucket_matches_bucket_of() {
    use p11scope_ebpf_common::bucket_of;
    use std::collections::BTreeSet;
    use std::process::Command;
    let mut inputs = BTreeSet::from([0u64, u64::MAX]);
    for shift in 0..64u32 {
        let power = 1u64 << shift;
        inputs.insert(power - 1);
        inputs.insert(power);
        inputs.insert(power + 1);
    }
    let inputs: Vec<u64> = inputs.into_iter().collect();
    assert_eq!(
        inputs.len(),
        190,
        "boundary set dedups only the small-k overlaps"
    );
    let temporary = tempfile::tempdir().expect("counter bucket probe directory");
    for mode in ["TIMESTAMPS", "LATENCY"] {
        let binary = temporary.path().join(format!("bank-bucket-{mode}"));
        let mode_flag = format!("-DP11SCOPE_BANK_MODE_{mode}");
        let output = Command::new("clang-18")
            .arg(&mode_flag)
            .args([
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-DP11SCOPE_COUNTER_BANK_PROOF",
                "-I",
                "crates/ebpf/native",
                "tests/fixtures/task-owner/bank_bucket_probe.c",
                "-o",
            ])
            .arg(&binary)
            .output()
            .expect("compile actual bank_bucket producer");
        assert!(
            output.status.success(),
            "native {mode} bucket compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let hex: Vec<String> = inputs.iter().map(|value| format!("{value:x}")).collect();
        let output = Command::new(&binary)
            .args(&hex)
            .output()
            .expect("run actual bank_bucket producer");
        assert!(
            output.status.success(),
            "native {mode} bucket run: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("bucket lines are text");
        let buckets: Vec<u32> = stdout
            .lines()
            .map(|line| line.parse().expect("bucket index per line"))
            .collect();
        assert_eq!(buckets.len(), inputs.len());
        for (input, actual) in inputs.iter().zip(buckets) {
            assert_eq!(
                actual,
                bucket_of(*input),
                "C bank_bucket({input:#x}) in {mode} mode"
            );
        }
    }
}

/// Bank roots never touch the legacy per-slot aggregate map: the timing
/// producer must not even name it. (The counts twin is pinned the same
/// way by the object checker; timing profiles land with the checker.)
#[test]
fn counter_bank_timing_roots_never_touch_stats() {
    let source = std::fs::read_to_string("crates/ebpf/native/counter_bank_timing.c")
        .expect("timing bank producer source");
    assert!(
        !source.contains("STATS"),
        "timing producer must not name the legacy aggregate map"
    );
}

/// 5.15 refusal cell: without helper 181, counter preparation refuses
/// with the kernel token before parsing or charging anything. Runs on
/// pre-5.17 kernels with BPF privilege; the 6.1/6.6/host positive side
/// is the existing growth cells, which must keep passing unmodified.
#[test]
#[ignore = "requires the default build with embedded counter objects, BPF privilege and a pre-5.17 kernel"]
fn counter_preparation_refuses_without_bpf_loop_on_old_kernels() {
    use super::super::BpfLoopVerdict;
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    // Wrong kernel for this cell fails loud here, never as a vacuous pass.
    assert!(
        matches!(
            super::super::kernel_bpf_loop_probe(),
            BpfLoopVerdict::Unavailable(_)
        ),
        "this refusal cell runs only where the kernel lacks helper 181"
    );
    // Embedded bytes, never staged OUT_DIR files: privileged cells
    // also run from a delivered binary (CI shards, Fedora live
    // hosts), where the build directory does not exist.
    let bytes = counter_object_for_mode(CounterMode::Counts);
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024 * 1024,
        transient_bytes: 512 * 1024 * 1024,
        metadata_bytes: 64 * 1024 * 1024,
        file_descriptors: 1_048_576,
    };
    let refused = CounterPreparation::new(bytes, envelope, &pool.reserver());
    let Err(error) = refused else {
        panic!("old-kernel preparation must refuse");
    };
    let text = format!("{error:#}");
    assert!(
        text.starts_with("counter-mode-unavailable-on-kernel:"),
        "{text}"
    );
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

#[test]
fn counter_spec_prepares_requested_mode() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        // Disabled builds refuse at the build gate (twin below); the
        // healthy path needs embedded objects.
        return;
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        assert!(!super::counter_object_for_mode(mode).is_empty());
        let spec =
            super::CounterSpec::for_production(mode, 8, pool.reserver()).expect("spec sizes");
        let prepared = spec
            .prepare_with_probe_and_cpus(
                AttachBackend::Singles,
                || BpfLoopVerdict::Available,
                Some(8),
            )
            .expect("spec prepares");
        assert_eq!(prepared.banks.geometry_mode(), mode);
        assert!(
            pool.snapshot().charged_bytes > baseline,
            "{mode:?}: preparation holds terminal, keepalive and scratch"
        );
    }
}

#[test]
fn counter_spec_production_prepare_matches_probe_and_build() {
    use super::super::AttachBackend;
    let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
    let cpus = aya::util::nr_cpus().expect("possible CPUs");
    let spec = super::CounterSpec::for_production(CounterMode::Counts, cpus, pool.reserver())
        .expect("spec sizes");
    match spec.prepare(AttachBackend::Singles) {
        Ok(prepared) => {
            assert_eq!(
                env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
                "1",
                "success needs embedded objects"
            );
            assert_eq!(prepared.banks.geometry_mode(), CounterMode::Counts);
        }
        Err(error) => {
            let text = format!("{error:#}");
            assert!(
                text.contains("counter-mode-unavailable-in-build")
                    || text.starts_with("counter-mode-unavailable-on-kernel:"),
                "production prepare refuses only at the build or kernel gate: {text}"
            );
        }
    }
}

#[test]
fn counter_spec_refuses_when_objects_disabled() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1" {
        assert_eq!(
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
        );
        return;
    }
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let spec =
            super::CounterSpec::for_production(mode, 8, pool.reserver()).expect("spec sizes");
        let Err(error) = spec.prepare_with_probe_and_cpus(
            AttachBackend::Singles,
            || BpfLoopVerdict::Available,
            Some(8),
        ) else {
            panic!("{mode:?}: disabled builds must refuse preparation");
        };
        assert!(
            format!("{error:#}").contains("counter-mode-unavailable-in-build"),
            "{mode:?}: {error:#}"
        );
    }
    assert_eq!(
        pool.snapshot().charged_bytes,
        baseline,
        "build refusal charges nothing and attaches zero links (no session)"
    );
}

#[test]
fn counter_spec_prepare_validates_envelope() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let zero = BankReservation {
        retained_bytes: 0,
        transient_bytes: 0,
        metadata_bytes: 0,
        file_descriptors: 0,
    };
    let spec = super::CounterSpec::new(CounterMode::Counts, zero, pool.reserver());
    let Err(error) = spec.prepare_with_probe_and_cpus(
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
        Some(8),
    ) else {
        panic!("a zero envelope must refuse");
    };
    let text = format!("{error:#}");
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1" {
        assert!(text.contains("invalid counter reservation"), "{text}");
    } else {
        assert!(text.contains("counter-mode-unavailable-in-build"), "{text}");
    }
}

#[test]
fn counter_production_envelope_keeps_base_on_small_hosts() {
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        for cpus in [1usize, 8, 64] {
            let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
            let spec = super::CounterSpec::for_production(mode, cpus, pool.reserver())
                .expect("spec sizes");
            assert_eq!(
                spec.reservation.retained_bytes,
                128 * 1024 * 1024,
                "{mode:?} P {cpus}: small hosts keep the proven base"
            );
        }
    }
}

#[test]
fn counter_production_envelope_resumes_above_base_on_large_hosts() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    // P256: the fixed maps exceed the 128 MiB stage base but fit the
    // 256 MiB cap, so the fixed base aborted a start the cap allows.
    let cpus = 256;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
        let spec =
            super::CounterSpec::for_production(mode, cpus, pool.reserver()).expect("spec sizes");
        let object = super::counter_object_for_mode(mode);
        let geometry =
            super::production_geometry_for(object, env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"))
                .expect("growth geometry");
        let parsed = aya_obj::Object::parse(object).expect("embedded object parses");
        let floor =
            super::counter_prepare_retained_floor(&parsed, geometry, cpus).expect("floor sizes");
        assert!(
            floor > 128 * 1024 * 1024,
            "{mode:?} P {cpus}: the floor exceeds the base"
        );
        assert_eq!(
            spec.reservation.retained_bytes, floor,
            "{mode:?} P {cpus}: retained resumes to the table-derived floor"
        );
        let prepared = spec
            .prepare_with_probe_and_cpus(
                AttachBackend::Singles,
                || BpfLoopVerdict::Available,
                Some(cpus),
            )
            .expect("the sized spec prepares");
        assert_eq!(prepared.banks.geometry_mode(), mode);
    }
}

#[test]
fn counter_production_envelope_impossible_hosts_keep_memory_limit_refusal() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
    let cpus = 100_000;
    let spec = super::CounterSpec::for_production(CounterMode::Counts, cpus, pool.reserver())
        .expect("spec sizes");
    assert!(
        spec.reservation.retained_bytes > 256 * 1024 * 1024,
        "the sized envelope names the unaffordable floor"
    );
    let Err(error) = spec.prepare_with_probe_and_cpus(
        AttachBackend::Singles,
        || BpfLoopVerdict::Available,
        Some(cpus),
    ) else {
        panic!("an impossible host must refuse preparation");
    };
    let text = format!("{error:#}");
    assert!(
        text.starts_with("counter-memory-limit:"),
        "impossible hosts refuse with the cap token: {text}"
    );
}

#[test]
fn counter_budgets_view_reports_all_legs() {
    use super::super::{AttachBackend, BpfLoopVerdict};
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
    let spec = super::CounterSpec::for_production(CounterMode::Counts, 8, pool.reserver())
        .expect("spec sizes");
    let prepared = spec
        .prepare_with_probe_and_cpus(
            AttachBackend::Singles,
            || BpfLoopVerdict::Available,
            Some(8),
        )
        .expect("spec prepares");
    let view = prepared.banks.budgets(0).expect("budgets");
    assert_eq!(view.endpoints.published, 0);
    assert_eq!(view.endpoints.holes, 0);
    assert_eq!(view.endpoints.ceiling, 8192);
    assert_eq!(view.rv_keys.used, 0);
    assert_eq!(view.rv_keys.limit, 65536);
    assert_eq!(view.start.limit, 16384);
    assert_eq!(view.fd.projected, 1);
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one initialized rlimit value; no change.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    assert_eq!(
        view.fd.soft,
        (limit.rlim_cur != libc::RLIM_INFINITY).then_some(limit.rlim_cur)
    );
    assert_eq!(
        view.memory.charged,
        super::counter_fixed_map_bytes(8).unwrap()
    );
    assert!(
        view.memory.charged <= view.memory.limit,
        "charged must stay within the kernel-map cap"
    );
    // A staged 512-endpoint plan projects the 1,026-FD first stage.
    let mut history = plan(512);
    let mut io = GrowthIo::new(&pool);
    io.cpus = 8;
    let envelope = super::estimate_counter_stage_reservation(
        CounterMode::Counts,
        16,
        512,
        &history.slots,
        0,
        512,
        0,
        8,
        1,
        0,
        None,
    )
    .unwrap();
    let mut directory = prepared.banks.directory.lock().expect("directory lock");
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
        super::BankPublication::Published { extent, .. }
            if extent.first == 0 && extent.end == 512
    ));
    drop(directory);
    let staged = prepared.banks.budgets(0).expect("staged budgets");
    assert_eq!(staged.endpoints.published, 512);
    assert_eq!(staged.fd.projected, 1026);
    assert!(staged.memory.charged <= staged.memory.limit);
}

#[test]
fn counter_rv_key_pool_matches_geometry() {
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let geometry = super::BankGeometry::checked(mode, 16, 512).unwrap();
        assert_eq!(geometry.rv_keys(), super::COUNTER_RV_KEY_POOL);
    }
}

#[test]
fn counter_stage_envelope_funds_first_512_fds() {
    let history = plan(512);
    let envelope = super::estimate_counter_stage_reservation(
        CounterMode::Counts,
        16,
        512,
        &history.slots,
        0,
        512,
        0,
        12,
        1,
        0,
        Some((0, 0)),
    )
    .unwrap();
    // 512 endpoints times two link FDs, plus one bank and one transient:
    // the soft-1024 failure twin's `needed >= 1026` floor.
    assert_eq!(envelope.file_descriptors, 1026);
}

// ---- selected-detail toggle (A2.8, R5) ----

/// Same-provider slots with distinct offsets: the growth shape the
/// privileged toggle cells stage (bank 0 full, bank 1 entered).
/// Shared with the 6.15 detail adapter's tests (which stage their
/// own broad banks through the same genuine publication path).
pub(crate) fn toggle_object_plan(object: PinnedObjectId, count: u32) -> AttachPlan {
    AttachPlan::from_slots_with_policy(
        (0..count)
            .map(|index| {
                let mut target = slot(index, 0);
                target.object = object;
                target.file_offset = 0x80 + u64::from(index) * 0x10;
                target.names = vec![format!("C_Toggle{index:04x}")];
                target
            })
            .collect(),
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap()),
    )
    .unwrap()
}

/// Shared with the 6.15 detail adapter's tests.
pub(crate) fn toggle_provider(
    dir: &tempfile::TempDir,
    name: &str,
    bytes: &[u8],
) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// Admission for 513+ same-provider slots: per-slot provider-copy
/// charges times staging overlap exceed the small growth reservation.
fn toggle_reservation() -> BankReservation {
    BankReservation {
        retained_bytes: 32 * 1024 * 1024,
        transient_bytes: 16 * 1024 * 1024,
        metadata_bytes: 1024 * 1024,
        file_descriptors: 4096,
    }
}

/// Scripted broad banks with `history` staged through the injected
/// map-I/O seam: published positions plus retained providers, the
/// same state the gate reads live. Shared with the 6.15 detail
/// adapter's tests (returns the banks only; the growth twin keeps
/// its own injected seam for trace asserts).
pub(crate) fn stage_toggle_banks(
    pool: &SemanticResourcePool,
    objects: &PinnedObjects,
    history: &mut AttachPlan,
) -> CounterBanks {
    let geometry =
        BankGeometry::checked(p11scope_ebpf_common::CounterMode::Counts, 16, 512).unwrap();
    let keepalive_bytes = CounterKeepalive::allocation_bytes(geometry).unwrap();
    let banks = CounterBanks {
        geometry,
        directory: Arc::new(Mutex::new(BankDirectory::counts_growth_v2())),
        keepalive: CounterKeepalive::precharge_with_geometry(
            &pool.reserver(),
            keepalive_bytes,
            geometry,
        )
        .unwrap(),
        cpus: 2,
        backend: crate::attach::AttachBackend::Singles,
        link_staging: Arc::new(AtomicU64::new(0)),
        terminal: None,
        detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
    };
    let mut io = GrowthIo::new(pool);
    io.target_store = Some(objects);
    io.provider_owner = Some(&banks.keepalive.custody);
    // Size the staging envelope from the plan through the same
    // production estimator growth staging uses, floored by the
    // fixed reservation: small scenes keep their exact historical
    // charges, while WIDE-scale scenes (past the old 4096-FD
    // ceiling) stage instead of refusing `Budget`.
    let publication = {
        let mut directory = banks.directory.lock().unwrap();
        let end = history.slots.len() as u32;
        let new_banks = if end == 0 {
            0
        } else {
            (0..geometry.banks as usize)
                .filter(|&bank| {
                    directory.bank_ids.get(bank).copied().flatten().is_none()
                        && bank <= ((end - 1) / geometry.cells) as usize
                })
                .count()
        };
        let estimated = super::estimate_counter_stage_reservation(
            p11scope_ebpf_common::CounterMode::Counts,
            geometry.banks,
            geometry.cells,
            &history.slots,
            0,
            end,
            directory.positions.capacity(),
            2,
            new_banks,
            0,
            None,
        )
        .expect("toggle extent sizes");
        let floor = toggle_reservation();
        let reservation = BankReservation {
            retained_bytes: floor.retained_bytes.max(estimated.retained_bytes),
            transient_bytes: floor.transient_bytes.max(estimated.transient_bytes),
            metadata_bytes: floor.metadata_bytes.max(estimated.metadata_bytes),
            file_descriptors: floor.file_descriptors.max(estimated.file_descriptors),
        };
        directory.stage_with(&mut io, history, reservation, &pool.reserver())
    };
    assert!(
        matches!(publication, BankPublication::Published { .. }),
        "toggle prefix stages: {publication:?}"
    );
    banks
}

fn poison_toggle_mutex<T>(mutex: &Mutex<T>) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = mutex.lock().unwrap();
        panic!("intentional toggle-test poison");
    }));
    assert!(mutex.is_poisoned(), "the mutex stays poisoned");
}

#[test]
fn detail_child_envelope_sizes_maps_fds_and_links() {
    use p11scope_ebpf_common::{CallStart, MAX_SLOTS, RV_ENTRIES, START_ENTRIES, SlotStats};
    // The detail child keeps the pre-v0.7.0 4 MiB ring by default.
    const DETAIL: u32 = crate::run::DETAIL_CHILD_RING_BYTES;
    assert_eq!(DETAIL, 4 * 1024 * 1024);
    assert_eq!(crate::run::resolve_detail_child_ring_bytes(None), DETAIL);
    assert_eq!(
        crate::run::resolve_detail_child_ring_bytes(Some(1 << 26)),
        1 << 26
    );
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle child provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let slots = toggle_object_plan(object, 1).slots;
    let copy = objects
        .retained_target_copy_allocation_charge(object)
        .unwrap();
    assert!(copy > 0, "a real provider copy charges nonzero bytes");
    let envelope = super::detail_child_envelope(&slots, &objects, 2, DETAIL).unwrap();
    let stats = MAX_SLOTS as usize * size_of::<SlotStats>() * 2;
    let start = START_ENTRIES as usize * (16 + size_of::<CallStart>());
    let rv = RV_ENTRIES as usize * (16 + 8 * 2);
    // Full child maps plus the documented control block and one
    // provider copy with staging overlap; nothing is per-endpoint
    // except the copies, because the child loads the full shape.
    assert_eq!(
        envelope.bytes,
        stats + start + rv + DETAIL as usize + 64 * 1024 + copy * 4
    );
    // Entry+return per endpoint plus map/pin/pidfd slack: the
    // worst case covers Singles exactly and Multi loosely.
    assert_eq!(envelope.file_descriptors, 2 + 64);
    let wide = toggle_object_plan(object, 512).slots;
    let wide_envelope = super::detail_child_envelope(&wide, &objects, 2, DETAIL).unwrap();
    assert_eq!(
        wide_envelope.bytes - envelope.bytes,
        copy * 4 * 511,
        "only provider copies scale with child endpoints"
    );
    assert_eq!(wide_envelope.file_descriptors, 2 * 512 + 64);
    // Floors: no child without endpoints, no Detailed child past the
    // slot bound, no per-CPU sizing without CPUs, no unknown object.
    assert_eq!(
        super::detail_child_envelope(&[], &objects, 2, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::ChildShape
    );
    let over = toggle_object_plan(object, MAX_SLOTS + 1).slots;
    assert_eq!(
        super::detail_child_envelope(&over, &objects, 2, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::ChildShape
    );
    assert_eq!(
        super::detail_child_envelope(&slots, &objects, 0, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    let mut foreign_slot = slots[0].clone();
    foreign_slot.object = PinnedObjectId(object.0 + 1000);
    assert_eq!(
        super::detail_child_envelope(&[foreign_slot], &objects, 2, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    assert_eq!(
        super::detail_child_envelope(&slots, &objects, usize::MAX, DETAIL).unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
}

#[test]
fn counter_detail_reserve_charges_child_and_snapshots_broad() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle broad provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let custody = banks.keepalive.custody.lock().unwrap();
    assert!(
        custody.providers[512].is_some(),
        "bank-1 slot retains its provider"
    );
    drop(custody);
    let generation = NonZeroU64::new(7).unwrap();
    let child_slots = history.slots[512..513].to_vec();
    let expected = super::detail_child_envelope(
        &child_slots,
        &objects,
        aya::util::nr_cpus().unwrap(),
        crate::run::DETAIL_CHILD_RING_BYTES,
    )
    .unwrap();
    // Reserve additionally retains the bind-time identity: the
    // child slot keys, one retained live target for the distinct
    // child object (never the whole pin store), and the broad
    // share.
    let retained = child_slots.len() * std::mem::size_of::<crate::plan::AttachKey>()
        + std::mem::size_of::<(
            crate::discovery::identity::PinnedObjectId,
            crate::discovery::identity::RetainedInventoryTarget,
        )>()
        + objects
            .retained_target_copy_allocation_charge(object)
            .expect("provider copy charge sizes")
        + banks.keepalive.custody.lock().unwrap().providers[512]
            .as_ref()
            .unwrap()
            .retained_copy_allocation_charge()
            .expect("broad share charge sizes")
        + 3 * crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
    let before = pool.snapshot().charged_bytes;
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    // The R6 child row plus the retained bind-time identity:
    // charged at reserve through the capture reserver, to the byte.
    assert_eq!(
        pool.snapshot().charged_bytes - before,
        expected.bytes + retained,
        "reserve charges exactly envelope plus retention"
    );
    assert_eq!(reservation.selected(), 512);
    assert_eq!(
        reservation.physical(),
        crate::plan::AttachKey {
            object,
            file_offset: 0x80 + 512 * 0x10,
        }
    );
    let mark = reservation.mark_before();
    assert_eq!((mark.seq, mark.generation), (41, generation));
    assert_eq!(
        mark.indices,
        (0..513).collect::<Vec<_>>(),
        "the before-mark carries every published original index"
    );
    assert_eq!(mark.transaction, NonZeroU64::new(2));
    // Binding assigns the sealed generation and keeps the marks.
    let window = reservation.bind_generation(9);
    assert_eq!(window.selected(), 512);
    assert_eq!(window.detail_generation(), 9);
    assert_eq!(window.mark_before().seq, 41);
}

#[test]
fn counter_detail_window_refuses_stopping_broad() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle stopping provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let charged = pool.snapshot().charged_bytes;
    assert_eq!(
        banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: true
                },
                &history,
                &objects,
                512,
                child_slots.as_slice(),
                41,
                &pool.reserver(),
            )
            .unwrap_err(),
        super::DetailToggleRefusal::BroadStopping
    );
    assert_eq!(
        pool.snapshot().charged_bytes,
        charged,
        "a refused reserve charges nothing"
    );
}

#[test]
fn counter_detail_window_refuses_unpublished_selection() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle unpublished provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    // Genuine directory states, set directly: the transitions that
    // produce them belong to staging (covered there); the gate must
    // match every non-published state.
    {
        let mut directory = banks.directory.lock().unwrap();
        directory.positions[7].state = super::PositionState::Pending;
        directory.positions[8].state = super::PositionState::NeverPublishedRetired;
    }
    for selected in [7, 8, 513, 8191] {
        let child_slots = history.slots[..1].to_vec();
        assert_eq!(
            banks
                .reserve_detail_window(
                    super::BroadToggleFacts {
                        generation: NonZeroU64::new(7).unwrap(),
                        stopped: false
                    },
                    &history,
                    &objects,
                    selected,
                    child_slots.as_slice(),
                    41,
                    &pool.reserver(),
                )
                .unwrap_err(),
            super::DetailToggleRefusal::NotPublished,
            "selection {selected} is not a published broad row"
        );
    }
    // A plan row that no longer names its published key is not the
    // published selection either, even at a published index.
    let mut relabeled = history.clone();
    relabeled.slots[9].file_offset += 0x10;
    let child_slots = relabeled.slots[9..10].to_vec();
    assert_eq!(
        banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: false,
                },
                &relabeled,
                &objects,
                9,
                child_slots.as_slice(),
                41,
                &pool.reserver(),
            )
            .unwrap_err(),
        super::DetailToggleRefusal::NotPublished
    );
}

#[test]
fn counter_detail_window_refuses_foreign_and_changed_provider() {
    let dir = tempfile::tempdir().unwrap();
    let old_path = toggle_provider(&dir, "old-provider.so", b"identical owned provider bytes");
    let foreign_path = toggle_provider(
        &dir,
        "foreign-provider.so",
        b"identical owned provider bytes",
    );
    let old =
        crate::discovery::identity::test_fixture::real_scan_pin(&old_path, None, 1, "same-digest");
    let foreign = crate::discovery::identity::test_fixture::real_scan_pin(
        &foreign_path,
        None,
        2,
        "same-digest",
    );
    let object = old.pinned().next().unwrap().id;
    assert_eq!(foreign.pinned().next().unwrap().id, object);
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &old, &mut history);
    let open = |objects: &PinnedObjects,
                child_slots: &[Slot],
                selected: u32|
     -> Result<super::DetailWindowReservation, super::DetailToggleRefusal> {
        banks.reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            objects,
            selected,
            child_slots,
            41,
            &pool.reserver(),
        )
    };
    // Same local id, offset and content do not identify the held
    // file: the child covers the selected offset but names another
    // kernel file.
    let mut foreign_slots = toggle_object_plan(object, 1).slots;
    foreign_slots[0].file_offset = 0x80 + 512 * 0x10;
    assert_eq!(
        open(&foreign, foreign_slots.as_slice(), 512).unwrap_err(),
        super::DetailToggleRefusal::Foreign
    );
    // A child that does not cover the selected endpoint is foreign
    // to the selection, even on the same file.
    let elsewhere = history.slots[511..512].to_vec();
    assert_eq!(
        open(&old, elsewhere.as_slice(), 512).unwrap_err(),
        super::DetailToggleRefusal::Foreign
    );
    // An in-place rewrite keeps the kernel file but changes the
    // bytes: same file, changed provider.
    std::fs::write(&old_path, b"identical owned provider bytes, rewritten").unwrap();
    let child_slots = history.slots[512..513].to_vec();
    assert_eq!(
        open(&old, child_slots.as_slice(), 512).unwrap_err(),
        super::DetailToggleRefusal::Changed
    );
}

#[test]
fn counter_detail_window_refuses_quarantined_broad() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle quarantined provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    for poison_directory in [false, true] {
        for poison_custody in [false, true] {
            if !poison_directory && !poison_custody {
                continue;
            }
            let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
            let mut history = toggle_object_plan(object, 513);
            let banks = stage_toggle_banks(&pool, &objects, &mut history);
            if poison_directory {
                poison_toggle_mutex(&banks.directory);
            }
            if poison_custody {
                poison_toggle_mutex(&banks.keepalive.custody);
            }
            let child_slots = history.slots[512..513].to_vec();
            assert_eq!(
                banks
                    .reserve_detail_window(
                        super::BroadToggleFacts {
                            generation: NonZeroU64::new(7).unwrap(),
                            stopped: false
                        },
                        &history,
                        &objects,
                        512,
                        child_slots.as_slice(),
                        41,
                        &pool.reserver(),
                    )
                    .unwrap_err(),
                super::DetailToggleRefusal::Quarantined,
                "poisoned directory={poison_directory} custody={poison_custody} refuses"
            );
        }
    }
    // The flag twin: a quarantined directory refuses with live locks.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    banks.directory.lock().unwrap().quarantined = true;
    let child_slots = history.slots[512..513].to_vec();
    assert_eq!(
        banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: false
                },
                &history,
                &objects,
                512,
                child_slots.as_slice(),
                41,
                &pool.reserver(),
            )
            .unwrap_err(),
        super::DetailToggleRefusal::Quarantined
    );
}

#[test]
fn counter_detail_window_refuses_unfunded_child_charge() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle budget provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    // Staging funds from its own pool; the window charges against a
    // pool too small for the child envelope.
    let staging = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&staging, &objects, &mut history);
    let poor = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH);
    let child_slots = history.slots[512..513].to_vec();
    assert_eq!(
        banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: false
                },
                &history,
                &objects,
                512,
                child_slots.as_slice(),
                41,
                &poor.reserver(),
            )
            .unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    assert_eq!(
        poor.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH,
        "a refused reserve leaves the poor pool at its construction charge"
    );
    // The FD headroom check behind the gate, over scripted
    // snapshots: exact headroom passes, a short soft limit names
    // file descriptors, unlimited always passes.
    let envelope = super::detail_child_envelope(
        &child_slots,
        &objects,
        2,
        crate::run::DETAIL_CHILD_RING_BYTES,
    )
    .unwrap();
    let fds = envelope.file_descriptors;
    assert!(
        super::admit_detail_child_fds(fds, || Ok(super::FdSnapshot::scripted(fds as u64, 0)))
            .is_ok()
    );
    assert_eq!(
        super::admit_detail_child_fds(fds, || Ok(super::FdSnapshot::scripted(fds as u64 - 1, 0)))
            .unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    assert!(
        super::admit_detail_child_fds(fds, || Ok(super::FdSnapshot::scripted_unlimited(
            1_000_000_000
        )))
        .is_ok()
    );
    // An observed count that cannot admit any headroom refuses even
    // under an unlimited soft cap.
    assert_eq!(
        super::admit_detail_child_fds(fds, || Ok(super::FdSnapshot::scripted_unlimited(u64::MAX)))
            .unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    assert_eq!(
        super::admit_detail_child_fds(fds, || Err(super::BankRefusal::Native)).unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
}

#[test]
fn counter_detail_window_refuses_malformed_child() {
    use p11scope_ebpf_common::MAX_SLOTS;
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle child-shape provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let over = toggle_object_plan(object, MAX_SLOTS + 1).slots;
    for child_slots in [&[][..], &over[..]] {
        assert_eq!(
            banks
                .reserve_detail_window(
                    super::BroadToggleFacts {
                        generation: NonZeroU64::new(7).unwrap(),
                        stopped: false
                    },
                    &history,
                    &objects,
                    512,
                    child_slots,
                    41,
                    &pool.reserver(),
                )
                .unwrap_err(),
            super::DetailToggleRefusal::ChildShape,
            "a child with {} endpoints is not a Detailed child",
            child_slots.len()
        );
    }
}

#[test]
fn counter_detail_window_close_verifies_prefix_and_reports_drift() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle close provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let generation = NonZeroU64::new(7).unwrap();
    let child_slots = history.slots[512..513].to_vec();
    // A clean close joins through the lineage: same generation and
    // prefix, the injected bracketing seqs, no drift.
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let charged = pool.snapshot().charged_bytes;
    let (lineage, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(drift, None);
    assert_eq!(
        (
            lineage.broad_generation,
            lineage.broad_original_index,
            lineage.detail_generation,
        ),
        (generation, 512, 9)
    );
    assert_eq!(
        lineage.broad_physical,
        crate::plan::AttachKey {
            object,
            file_offset: 0x80 + 512 * 0x10,
        }
    );
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87),
        "the marks carry the injected driver seqs, minted nowhere else"
    );
    assert_eq!(
        lineage.broad_mark_before.indices,
        lineage.broad_mark_after.indices
    );
    assert_eq!(
        lineage.broad_mark_after.transaction,
        lineage.broad_mark_before.transaction
    );
    // The start charge releases with the window: closing frees
    // exactly what opening held.
    assert!(
        pool.snapshot().charged_bytes < charged,
        "the window lease releases at close"
    );
    // A replacement broad (new generation) never joins silently.
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let after = NonZeroU64::new(8).unwrap();
    let (_, drift) = window.close(&banks, after, 87).unwrap();
    assert_eq!(
        drift,
        Some(super::DetailToggleDrift::Generation {
            before: generation,
            after,
        })
    );
    // A retired published row breaks the prefix.
    let route9 = match banks.directory.lock().unwrap().positions[9].state {
        super::PositionState::Published(route) => route,
        _ => panic!("slot 9 stages published"),
    };
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    banks.directory.lock().unwrap().positions[9].state =
        super::PositionState::NeverPublishedRetired;
    let (lineage, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(lineage.broad_mark_before.indices.len(), 513);
    assert_eq!(lineage.broad_mark_after.indices.len(), 512);
    assert!(
        matches!(drift, Some(super::DetailToggleDrift::Indices { .. })),
        "retiring a published row drifts the prefix: {drift:?}"
    );
    banks.directory.lock().unwrap().positions[9].state = super::PositionState::Published(route9);
    // A rewound transaction waterline cannot order the brackets.
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let waterline = lineage.broad_mark_before.transaction;
    banks.directory.lock().unwrap().next_transaction = NonZeroU64::new(1);
    let (_, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(
        drift,
        Some(super::DetailToggleDrift::Transaction {
            before: waterline,
            after: NonZeroU64::new(1),
        })
    );
}

#[test]
fn counter_detail_mark_verify_names_first_drift_in_order() {
    let generation = NonZeroU64::new(7).unwrap();
    let before = super::BroadReadMark {
        seq: 0,
        generation,
        indices: vec![0, 1, 2],
        bank_ids: vec![(0, 101)],
        transaction: NonZeroU64::new(2),
    };
    // Clean and growth-prefix scenes verify without drift.
    assert_eq!(
        super::verify_broad_mark(&before, &before),
        None,
        "identical marks verify clean"
    );
    let grown = super::BroadReadMark {
        seq: 1,
        indices: vec![0, 1, 2, 3],
        bank_ids: vec![(0, 101)],
        transaction: NonZeroU64::new(3),
        ..before.clone()
    };
    assert_eq!(
        super::verify_broad_mark(&before, &grown),
        None,
        "an appended tail keeps the prefix"
    );
    // Each drift kind reports exactly, in check order.
    let generation_after = NonZeroU64::new(8).unwrap();
    for (after, expected) in [
        (
            super::BroadReadMark {
                generation: generation_after,
                ..before.clone()
            },
            super::DetailToggleDrift::Generation {
                before: generation,
                after: generation_after,
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                indices: vec![0, 1],
                ..before.clone()
            },
            super::DetailToggleDrift::Indices {
                before: vec![0, 1, 2],
                after: vec![0, 1],
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                indices: vec![0, 1, 9],
                ..before.clone()
            },
            super::DetailToggleDrift::Indices {
                before: vec![0, 1, 2],
                after: vec![0, 1, 9],
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                bank_ids: vec![(0, 102)],
                ..before.clone()
            },
            super::DetailToggleDrift::BankIds {
                bank: 0,
                before: Some(101),
                after: Some(102),
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                bank_ids: vec![],
                ..before.clone()
            },
            super::DetailToggleDrift::BankIds {
                bank: 0,
                before: Some(101),
                after: None,
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                transaction: NonZeroU64::new(1),
                ..before.clone()
            },
            super::DetailToggleDrift::Transaction {
                before: NonZeroU64::new(2),
                after: NonZeroU64::new(1),
            },
        ),
    ] {
        assert_eq!(super::verify_broad_mark(&before, &after), Some(expected));
    }
    // Exhaustion past the open mark still orders after it: no drift.
    // Fresh banks appended past the open mark keep the prefix too.
    for after in [
        super::BroadReadMark {
            seq: 1,
            transaction: None,
            ..before.clone()
        },
        super::BroadReadMark {
            seq: 1,
            indices: vec![0, 1, 2, 3],
            bank_ids: vec![(0, 101), (1, 201)],
            transaction: NonZeroU64::new(3),
            ..before.clone()
        },
    ] {
        assert_eq!(super::verify_broad_mark(&before, &after), None);
    }
    // An exhausted open mark stays exhausted; a waterline that comes
    // back from exhaustion is impossible and drifts.
    let exhausted = super::BroadReadMark {
        transaction: None,
        ..before.clone()
    };
    assert_eq!(
        super::verify_broad_mark(&exhausted, &exhausted),
        None,
        "exhausted-to-exhausted verifies clean"
    );
    assert_eq!(
        super::verify_broad_mark(&exhausted, &before),
        Some(super::DetailToggleDrift::Transaction {
            before: None,
            after: NonZeroU64::new(2),
        })
    );
    // First drift wins, in generation/indices/bank-ids/transaction order.
    let everything = super::BroadReadMark {
        seq: 1,
        generation: generation_after,
        indices: vec![0],
        bank_ids: vec![(0, 102)],
        transaction: NonZeroU64::new(1),
    };
    assert_eq!(
        super::verify_broad_mark(&before, &everything),
        Some(super::DetailToggleDrift::Generation {
            before: generation,
            after: generation_after,
        })
    );
}

#[test]
fn counter_detail_growth_during_window_inserts_only_fresh_extent() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle growth provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    // Two stages retain a full envelope each; size for both plus
    // the window charge.
    let pool = SemanticResourcePool::reference_limit(256 * 1024 * 1024);
    let geometry =
        BankGeometry::checked(p11scope_ebpf_common::CounterMode::Counts, 16, 512).unwrap();
    let keepalive_bytes = CounterKeepalive::allocation_bytes(geometry).unwrap();
    let banks = CounterBanks {
        geometry,
        directory: Arc::new(Mutex::new(BankDirectory::counts_growth_v2())),
        keepalive: CounterKeepalive::precharge_with_geometry(
            &pool.reserver(),
            keepalive_bytes,
            geometry,
        )
        .unwrap(),
        cpus: 2,
        backend: crate::attach::AttachBackend::Singles,
        link_staging: Arc::new(AtomicU64::new(0)),
        terminal: None,
        detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
    };
    let mut history = toggle_object_plan(object, 513);
    let mut io = GrowthIo::new(&pool);
    io.target_store = Some(&objects);
    io.provider_owner = Some(&banks.keepalive.custody);
    assert!(matches!(
        banks.directory.lock().unwrap().stage_with(
            &mut io,
            &mut history,
            toggle_reservation(),
            &pool.reserver(),
        ),
        BankPublication::Published {
            extent: BankExtent { first: 0, end: 513 },
            ..
        }
    ));
    assert_eq!(io.maps, BTreeMap::from([(0, 101), (1, 102)]));
    // Detail opens on a bank-1 endpoint while broad holds 513 rows.
    let generation = NonZeroU64::new(7).unwrap();
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let prefix_routes = io.routes.clone();
    let prefix_maps = io.maps.clone();
    assert_eq!(prefix_routes.len(), 513);
    // One broad append while detail is open: bank 1 fills and bank 2
    // is fresh. Only fresh-extent inserts may run; no published cell,
    // RV key or route is written, deleted or zeroed.
    io.next_stage();
    let grown = toggle_object_plan(object, 1536);
    history.extend_exact(grown).unwrap();
    assert!(matches!(
        banks.directory.lock().unwrap().stage_with(
            &mut io,
            &mut history,
            toggle_reservation(),
            &pool.reserver(),
        ),
        BankPublication::Published {
            extent: BankExtent {
                first: 513,
                end: 1536
            },
            ..
        }
    ));
    assert_eq!(
        io.trace.iter().filter(|step| **step == "allocate").count(),
        1,
        "only the fresh bank allocates: {:?}",
        io.trace
    );
    assert_eq!(io.maps.get(&0), Some(&101));
    assert_eq!(io.maps.get(&1), Some(&102));
    assert_eq!(io.maps.len(), 3, "banks 0-1 keep their ids");
    for (slot, route) in &prefix_routes {
        assert_eq!(
            io.routes.get(slot),
            Some(route),
            "published route {slot} is byte-identical across growth"
        );
    }
    assert_eq!(io.routes.len(), 1536);
    assert!(
        !io.trace.contains(&"remove-route") && !io.trace.contains(&"remove-bank"),
        "growth removes nothing: {:?}",
        io.trace
    );
    drop(prefix_maps);
    let directory = banks.directory.lock().unwrap();
    assert_eq!(
        directory.published_indices().collect::<Vec<_>>(),
        (0..1536).collect::<Vec<_>>(),
        "published indices keep their prefix across growth"
    );
    drop(directory);
    let (lineage, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(drift, None, "an appended tail closes clean");
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87),
        "growth keeps the injected bracketing seqs"
    );
}

#[test]
fn counter_detail_toggle_drives_promotion_service_to_disposal() {
    use crate::attach::selected_detailed::SelectedConstructionPermit;
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    use crate::inventory_promotion::lifecycle::{
        NativeActivationSource, NativeCasReceipt, PendingInstall, PreparationOutcome,
        SelectedActivationBinding, SelectedActivationProof, SelectedLifecycleService,
    };
    use std::sync::Arc;
    // Scripted broad banks with 513 published rows.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle service provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let generation = NonZeroU64::new(7).unwrap();
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    // The real V5-18 promotion service, start to terminal status:
    // a failed preparation disposes through the genuine joined
    // path and reports PreparationFailed, never installing.
    let (mut promoter, request) = crate::inventory_promotion::lifecycle::taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    let coordinator = crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
        crate::attach::Scope::Pid(std::process::id()),
        crate::discovery::hooks::HookRegistry::builtin(),
        Vec::new(),
        vec![],
        crate::discovery::caller_registry::OsProcessSource,
        crate::discovery::caller_registry::RegistryLimits::default_limits(),
    )
    .expect("a test coordinator builds");
    struct StubSource;
    impl NativeActivationSource for StubSource {
        fn activate(
            &mut self,
            _session: &crate::attach::Session,
            expected: &SelectedActivationBinding,
        ) -> Result<NativeCasReceipt, crate::inventory_promotion::lifecycle::NativeActivationRefusal>
        {
            Ok(NativeCasReceipt::scripted(*expected))
        }
    }
    service
        .start(
            request,
            coordinator.reserve_promotion_install().expect("capacity"),
            Box::new(StubSource),
            || {
                PreparationOutcome::Failed(
                    crate::attach::selected_detailed::SelectedPreparationFailure::scripted_settled(
                    ),
                )
            },
        )
        .expect("start runs");
    let mut sink = std::io::sink();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let event = loop {
        if let Some(event) = service.poll(&mut sink) {
            break event;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the service emits its terminal event"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    let crate::inventory_promotion::lifecycle::LifecycleEvent::Status(update) = event else {
        panic!("a failed job must not install");
    };
    assert_eq!(
        promoter.set_status(update),
        Some(crate::inventory_promotion::PromotionState::Refused(
            crate::inventory_promotion::PromotionRefusal::PreparationFailed
        ))
    );
    assert!(service.is_idle());
    // The reclaim path through the same real service: a posed
    // install reclaims into genuine lane disposal and ends.
    let (_promoter, request) = crate::inventory_promotion::lifecycle::taken_request_for_test();
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("a test domain mints");
    let binding = SelectedActivationBinding::new(
        domain,
        7,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 71,
            exec_id: 72,
        },
    );
    let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
    let custody = crate::process::WeakProcessCustody::pinned_for_test(&pin);
    let view =
        crate::inventory_promotion::lifecycle::scripted_promotion_view_with_baseline_for_test(
            pin.pid(),
            pin.start_time(),
            1,
            custody,
            0xC00,
            0xE9E,
        );
    let mut promoter = crate::inventory_promotion::Promoter::new();
    assert!(promoter.enable(crate::inventory_promotion::CaptureId::new(11)));
    promoter
        .request(Arc::clone(&view), CallerId(3), ModuleId(5))
        .expect("exact pair queues");
    let baseline_request = promoter.take_request().expect("mailbox holds it");
    let baseline = view
        .baseline()
        .expect("paired")
        .for_request(&baseline_request, &pin, 1)
        .expect("genuine derivation");
    let slot = Slot {
        index: 0,
        descriptor_index: 0,
        object: crate::discovery::identity::PinnedObjectId(7),
        object_path: "toggle-reclaim-test".into(),
        file_offset: 0x1000,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: Vec::new(),
    };
    let subset_plan = crate::plan::AttachPlan::from_slots(vec![slot]);
    let lane = crate::inventory_semantics::AttestedSemanticLane::start(
        crate::inventory_semantics::AttestedSubset::scripted(
            subset_plan,
            crate::discovery::identity::PinnedObjects::empty(),
            BTreeMap::new(),
        ),
        &crate::attach::Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("one scripted slot forms a shell lane");
    let permit = SelectedConstructionPermit::scripted_for_test(
        crate::events::EventsDomain::test_standin(0x70),
        Arc::clone(&pin),
        crate::attach::Scope::Pid(pin.pid()),
        domain,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 71,
            exec_id: 72,
        },
        7,
        baseline,
    );
    let lane = crate::inventory_semantics::selected::ProvisionalSelectedLane::scripted_for_test(
        lane, permit,
    );
    let proof =
        SelectedActivationProof::mint(&request, binding, NativeCasReceipt::scripted(binding))
            .expect("matching receipt mints");
    service.seed_installing_for_test(request);
    service
        .reclaim_install(
            PendingInstall::from_parts(
                proof,
                lane,
                coordinator.reserve_promotion_install().expect("capacity"),
            ),
            None,
        )
        .expect("a posed install reclaims");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let event = loop {
        if let Some(event) = service.poll(&mut sink) {
            break event;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "disposal settles to its terminal event"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    assert!(
        matches!(
            event,
            crate::inventory_promotion::lifecycle::LifecycleEvent::Status(_)
        ),
        "reclaim ends in a terminal status"
    );
    assert!(service.is_idle());
    // Both promotion drives left broad untouched: the window that
    // stayed open across them closes clean with identical broad
    // identity under both injected bracketing seqs.
    let (lineage, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(drift, None);
    assert_eq!(
        (
            &lineage.broad_mark_after.generation,
            &lineage.broad_mark_after.indices,
            &lineage.broad_mark_after.bank_ids,
            &lineage.broad_mark_after.transaction,
        ),
        (
            &lineage.broad_mark_before.generation,
            &lineage.broad_mark_before.indices,
            &lineage.broad_mark_before.bank_ids,
            &lineage.broad_mark_before.transaction,
        )
    );
    assert_eq!(
        (lineage.broad_mark_before.seq, lineage.broad_mark_after.seq),
        (41, 87)
    );
}

#[test]
fn counter_detail_reserve_holds_no_generation_until_bind() {
    // The split: reserve carries no detail generation; binding
    // assigns exactly the sealed generation it is given, and
    // keeps the reservation's marks and selection.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle split provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    for generation in [9, 10] {
        let reservation = banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: false,
                },
                &history,
                &objects,
                512,
                child_slots.as_slice(),
                41,
                &pool.reserver(),
            )
            .unwrap();
        assert_eq!(reservation.selected(), 512);
        let window = reservation.bind_generation(generation);
        assert_eq!(window.detail_generation(), generation);
        assert_eq!(window.selected(), 512);
        assert_eq!(window.mark_before().seq, 41);
        let (lineage, drift) = window
            .close(&banks, NonZeroU64::new(7).unwrap(), 87)
            .unwrap();
        assert_eq!(drift, None);
        assert_eq!(lineage.detail_generation, generation);
    }
    // A never-bound reservation abandons with its selection and
    // no lineage: nothing ran, nothing joins.
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let charged = pool.snapshot().charged_bytes;
    let abandoned = reservation.abandon();
    assert_eq!(abandoned.selected, 512);
    assert_eq!(abandoned.before.seq, 41);
    assert!(
        pool.snapshot().charged_bytes < charged,
        "abandon releases the reservation charge"
    );
}

#[test]
fn counter_detail_bind_revalidates_live_identity() {
    // Bind-time re-validation without banks access: an in-place
    // rewrite between reserve and bind refuses Changed (live file
    // checks on the retained clones), while a forged reservation
    // whose child names another file refuses Foreign. Both keep
    // their windows closeable: the refusal never drops the lease.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle bind provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    window
        .validate_live_match()
        .expect("an unchanged window validates");
    std::fs::write(&path, b"toggle bind provider bytes, rewritten").unwrap();
    assert_eq!(
        window.validate_live_match().unwrap_err(),
        super::DetailToggleRefusal::Changed,
        "a rewrite between reserve and bind refuses"
    );
    // The refused window still closes with true marks: validation
    // refuses the match, never the close.
    let (lineage, _) = window
        .close(&banks, NonZeroU64::new(7).unwrap(), 87)
        .unwrap();
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87)
    );
    // Forged foreign retention: the child clone names another
    // file than the broad share was proved against. Fresh
    // fixtures: the scene above rewrote its provider file.
    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh_path = toggle_provider(&fresh_dir, "provider.so", b"toggle bind fresh bytes");
    let fresh_objects = crate::discovery::identity::test_fixture::real_scan_pin(
        &fresh_path,
        None,
        1,
        "toggle-fresh",
    );
    let fresh_object = fresh_objects.pinned().next().unwrap().id;
    let fresh_pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut fresh_history = toggle_object_plan(fresh_object, 513);
    let fresh_banks = stage_toggle_banks(&fresh_pool, &fresh_objects, &mut fresh_history);
    let foreign_dir = tempfile::tempdir().unwrap();
    let foreign_path = toggle_provider(
        &foreign_dir,
        "foreign.so",
        b"toggle bind foreign provider bytes",
    );
    let foreign_objects = crate::discovery::identity::test_fixture::real_scan_pin(
        &foreign_path,
        None,
        1,
        "toggle-foreign",
    );
    let fresh_slots = fresh_history.slots[9..10].to_vec();
    let reservation = fresh_banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &fresh_history,
            &fresh_objects,
            9,
            fresh_slots.as_slice(),
            41,
            &fresh_pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let foreign_key = crate::plan::AttachKey {
        object: foreign_objects.pinned().next().unwrap().id,
        file_offset: 0x80 + 9 * 0x10,
    };
    // Same-module forgery: identical marks and selection, but the
    // retained child target names another kernel file.
    let foreign_id = foreign_objects.pinned().next().unwrap().id;
    let forged = super::CounterDetailWindow {
        before: window.mark_before().clone(),
        selected: window.selected(),
        physical: window.physical(),
        detail_generation: window.detail_generation(),
        child_keys: vec![foreign_key],
        child_targets: vec![(
            foreign_id,
            foreign_objects.retain_inventory_target(foreign_id).unwrap(),
        )],
        broad: fresh_banks.keepalive.custody.lock().unwrap().providers[9]
            .as_ref()
            .unwrap()
            .share(),
        admission: None,
        _charge: fresh_pool.reserver().reserve(1).unwrap(),
    };
    drop(window);
    assert_eq!(
        forged.validate_live_match().unwrap_err(),
        super::DetailToggleRefusal::Foreign,
        "a child naming another file refuses Foreign at bind"
    );
    let (lineage, _) = forged
        .close(&fresh_banks, NonZeroU64::new(7).unwrap(), 87)
        .unwrap();
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87),
        "the refused window still closes with true marks"
    );
}

#[test]
fn counter_detail_bind_after_selected_retirement_closes_with_indices_drift() {
    // Retirement between reserve and bind is invisible to the bind
    // (no live directory at that seam — a documented gap): the
    // bind succeeds on owned data, and the close discloses the
    // retirement as Indices drift with real seqs. Never silent,
    // never fabricated.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle retire provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    banks.directory.lock().unwrap().positions[512].state =
        super::PositionState::NeverPublishedRetired;
    let window = reservation.bind_generation(9);
    window
        .validate_live_match()
        .expect("retirement is invisible to the owned-data bind");
    let (lineage, drift) = window
        .close(&banks, NonZeroU64::new(7).unwrap(), 87)
        .unwrap();
    assert_eq!(lineage.broad_mark_before.indices.len(), 513);
    assert_eq!(lineage.broad_mark_after.indices.len(), 512);
    assert!(
        matches!(drift, Some(super::DetailToggleDrift::Indices { .. })),
        "the retired selection discloses Indices drift: {drift:?}"
    );
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87)
    );
}

#[test]
fn counter_detail_close_on_quarantined_banks_refuses_without_lineage() {
    // A quarantined close refuses with no lineage at all: the
    // driver records an explicit close_refused ledger entry
    // instead. The after-mark is never fabricated from dead locks.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle close-quarantine bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    poison_toggle_mutex(&banks.directory);
    assert_eq!(
        window
            .close(&banks, NonZeroU64::new(7).unwrap(), 87)
            .unwrap_err(),
        super::DetailToggleRefusal::Quarantined
    );
}

#[test]
fn counter_detail_retention_covers_only_the_selected_child() {
    // Retention must cover the selected subset only: a small child
    // selected from a store with many unrelated pins retains just
    // its own objects, never the whole store.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle retention provider bytes");
    let mut objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    for index in 0..32 {
        let other = toggle_provider(
            &dir,
            &format!("unrelated-{index}.so"),
            b"toggle unrelated provider bytes",
        );
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            &other,
            None,
            1,
            "toggle-unrelated",
        );
        assert!(
            objects.absorb(pins).is_empty(),
            "distinct files merge without skips"
        );
    }
    let object = objects
        .pinned()
        .find(|pin| pin.path.ends_with("provider.so"))
        .unwrap()
        .id;
    assert_eq!(
        objects.pinned().count(),
        33,
        "the premise: one provider plus 32 unrelated pins"
    );
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let before = pool.snapshot().charged_bytes;
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let wide_charge = pool.snapshot().charged_bytes - before;
    assert_eq!(
        reservation.child_targets.len(),
        1,
        "retention holds the selected object only, not the whole store"
    );
    assert_eq!(
        reservation.child_targets[0].0, object,
        "the retained target is the selected provider"
    );
    reservation.abandon();
    // Absorbing 32 MORE unrelated pins into the same store changes
    // neither the retained set nor the charge: retention is bounded
    // to the selected subset, never to the store.
    for index in 32..64 {
        let other = toggle_provider(
            &dir,
            &format!("extra-{index}.so"),
            b"toggle extra unrelated bytes",
        );
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            &other,
            None,
            1,
            "toggle-extra",
        );
        assert!(
            objects.absorb(pins).is_empty(),
            "distinct files merge without skips"
        );
    }
    assert_eq!(objects.pinned().count(), 65, "the store doubled");
    let before = pool.snapshot().charged_bytes;
    let again = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    assert_eq!(
        pool.snapshot().charged_bytes - before,
        wide_charge,
        "doubling the unrelated pins charges not one byte more"
    );
    assert_eq!(
        again.child_targets.len(),
        1,
        "doubling the unrelated pins retains not one object more"
    );
    again.abandon();
}

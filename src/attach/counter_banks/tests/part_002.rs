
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

/// A file that changed stops the new counter slots in it, and no others.
#[test]
fn a_changed_file_stops_only_new_counter_slots_in_it() {
    let directory = tempfile::tempdir().unwrap();
    let mut objects = PinnedObjects::empty();
    let paths = ["changed.so", "kept.so"].map(|name| {
        let path = directory.path().join(name);
        std::fs::write(&path, name).unwrap();
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "00");
        assert!(objects.absorb(pins).is_empty());
        path
    });
    let slots: Vec<_> = objects
        .pinned()
        .enumerate()
        .map(|(index, pin)| (pin.path.to_string(), slot(index as u32, pin.id.0)))
        .collect();
    std::fs::write(&paths[0], "other bytes").unwrap();
    for (path, slot) in slots {
        let fresh = BankExtent { first: 0, end: 1 };
        let kept = std::path::Path::new(&path) == paths[1];
        assert_eq!(fresh_files_unchanged(&[slot], fresh, &objects), kept, "{path}");
    }
    let missing = BankExtent { first: 0, end: 1 };
    assert!(!fresh_files_unchanged(&[], missing, &objects));
}

/// A watched library that changes for good costs its own counters. Another
/// library that appears later is counted, and the capture says what changed.
#[test]
fn a_changed_library_does_not_stop_the_counters_of_a_later_one() {
    let (_dir, pins, first, second, _digest) = growth_provider_fixture();
    let held = pins.retain_inventory_target(first.object).unwrap();
    let custody = provider_custody(Some(held));
    let slots = [first.clone(), second];
    let later = BankExtent { first: 1, end: 2 };
    let union = || validate_provider_union(&slots, &[0], later, &pins, &custody, false);
    assert_eq!(union(), Ok(()), "both files as they were");
    assert_eq!(pins.check_unchanged(), Ok(true));
    std::fs::write(&*first.object_path, "other bytes, written into the same file").unwrap();
    assert_eq!(union(), Ok(()), "the first file changed");
    assert_eq!(pins.check_unchanged(), Ok(false));
    assert!(pins.provider_changed());
    let new_slots_in_it = BankExtent { first: 0, end: 1 };
    assert_eq!(
        validate_provider_union(&slots, &[], new_slots_in_it, &pins, &custody, false),
        Err(BankRefusal::Ownership)
    );
}

fn budget(endpoints: u64) -> InventoryBudget {
    InventoryBudget::new(endpoints, endpoints * 8).unwrap()
}

pub(crate) fn provider(dir: &tempfile::TempDir, name: &str, bytes: &str) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// One pass's pin store: every `(path, sha256)` opened afresh, the way
/// each catalog pass pins its objects.
pub(crate) fn pass_pins(files: &[(&Path, &str)]) -> PinnedObjects {
    let mut pins = PinnedObjects::empty();
    for (path, sha256) in files {
        assert!(pins.absorb(real_scan_pin(path, None, 1, sha256)).is_empty());
    }
    pins
}

fn id_of(pins: &PinnedObjects, path: &Path) -> PinnedObjectId {
    pins.pinned()
        .find(|summary| summary.path == path.to_str().unwrap())
        .unwrap()
        .id
}

/// A scanned module publishing one table whose entries all target its own
/// object at `offsets`, in the order given.
pub(crate) fn module(pins: &PinnedObjects, path: &Path, offsets: &[u64]) -> ReconciledModule {
    let targets: Vec<(&Path, u64)> = offsets.iter().map(|offset| (path, *offset)).collect();
    module_with_targets(pins, path, &targets)
}

/// A scanned module at `path` whose one table's entries target
/// `(object path, offset)` pairs — its own object or another one.
/// Cross-object targets share the target's endpoints (P3
/// shared-endpoint fixtures).
pub(crate) fn module_with_targets(
    pins: &PinnedObjects,
    path: &Path,
    targets: &[(&Path, u64)],
) -> ReconciledModule {
    let object = id_of(pins, path);
    let key = pins.summary(object).unwrap().key;
    let entries: Vec<ScannedEntry> = targets
        .iter()
        .map(|(target, file_offset)| ScannedEntry {
            name: "C_Sign",
            object: pins.summary(id_of(pins, target)).unwrap().key,
            object_path: target.to_str().unwrap().to_string(),
            file_offset: *file_offset,
        })
        .collect();
    let entry_objects = targets
        .iter()
        .map(|(target, _)| id_of(pins, target))
        .collect();
    let path = path.to_str().unwrap().to_string();
    ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object,
        entry_objects: vec![entry_objects],
        forward_verified: vec![vec![false; targets.len()]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId::for_test(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path,
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries,
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    }
}

/// A scanned module like [`module_with_targets`], but each entry
/// carries its own name and the module exports each own-object
/// name exactly at its entry's offset, so export agreement
/// authorizes the names (the production shape for setup hooks and
/// their ordinary neighbors). Names must be distinct per object,
/// as a real `.dynsym` is.
pub(crate) fn module_with_named_targets(
    pins: &PinnedObjects,
    path: &Path,
    targets: &[(&Path, u64, &'static str)],
) -> ReconciledModule {
    let plain: Vec<(&Path, u64)> = targets
        .iter()
        .map(|(target, file_offset, _)| (*target, *file_offset))
        .collect();
    let mut module = module_with_targets(pins, path, &plain);
    for (entry, (_, _, name)) in module.scanned.tables[0]
        .entries
        .iter_mut()
        .zip(targets.iter())
    {
        entry.name = name;
    }
    module.exports = targets
        .iter()
        .filter(|(target, _, _)| *target == path)
        .map(|(_, file_offset, name)| (name.to_string(), *file_offset))
        .collect::<Vec<_>>()
        .into();
    module
}

pub(crate) fn offsets(count: u64) -> Vec<u64> {
    (0..count).map(|index| 0x1000 + index * 16).collect()
}

/// The production lowering shape: shared scope, scan evidence only. The
/// budget must leave room beside the shared-scope reserve (at least 104
/// endpoints) for the heuristic tables these fixtures publish.
pub(crate) fn lower(
    modules: &[ReconciledModule],
    pins: &PinnedObjects,
    policy: AdmissionPolicy,
) -> AttachPlan {
    plan::build_from_sources_for_policy_scoped(modules, &[], pins, policy, AdmissionScope::Shared)
}

/// First-come whole-module lowering, for budgets too small to leave a
/// shared-scope reserve for heuristic providers.
pub(crate) fn lower_named(
    modules: &[ReconciledModule],
    pins: &PinnedObjects,
    policy: AdmissionPolicy,
) -> AttachPlan {
    plan::build_from_sources_for_policy(modules, &[], pins, policy)
}

fn object_key(path: &Path) -> ObjectKey {
    let metadata = std::fs::metadata(path).unwrap();
    use std::os::unix::fs::MetadataExt as _;
    ObjectKey {
        device: Device {
            major: u64::from(libc::major(metadata.dev())),
            minor: u64::from(libc::minor(metadata.dev())),
        },
        inode: metadata.ino(),
    }
}

/// The module key a pin store files `path` under (raw key may be forged).
fn key_in(pins: &PinnedObjects, path: &Path) -> AttachModuleKey {
    super::module_key(pins, id_of(pins, path)).unwrap()
}

/// The module key a pin store files the pin with this digest under.
/// For pairs that share one maps key (copy-up tests), where the digest
/// tells the pins apart.
fn key_for(pins: &PinnedObjects, sha256: &str) -> AttachModuleKey {
    let id = pins
        .pinned()
        .find(|summary| summary.sha256 == sha256)
        .unwrap()
        .id;
    super::module_key(pins, id).unwrap()
}

/// `path` held with no scan rendering yet: a zero raw maps key, so the pin
/// reads held-only (`was_reported` false) while its identity triple stays the
/// file's own, exactly as the later scan pass pins it.
pub(crate) fn held_pins(path: &Path, sha256: &str) -> PinnedObjects {
    let key = ObjectKey {
        device: Device { major: 0, minor: 0 },
        inode: 0,
    };
    let mut pins = PinnedObjects::empty();
    assert!(
        pins.absorb(real_scan_pin(path, Some(key), 1, sha256))
            .is_empty()
    );
    pins
}

/// `path` pinned under another raw maps key and mount: a container view.
fn view_pins(path: &Path, minor: u64, mount_id: u64, sha256: &str) -> PinnedObjects {
    let inode = std::fs::metadata(path).map(|metadata| {
        use std::os::unix::fs::MetadataExt as _;
        metadata.ino()
    });
    let key = ObjectKey {
        device: Device { major: 0, minor },
        inode: inode.unwrap(),
    };
    let mut pins = PinnedObjects::empty();
    assert!(
        pins.absorb(real_scan_pin(path, Some(key), mount_id, sha256))
            .is_empty()
    );
    pins
}

/// Every endpoint as `(retained path, offset) -> id`.
fn ids_by_target(set: &InventoryAttachSet) -> BTreeMap<(String, u64), u32> {
    set.endpoints()
        .map(|endpoint| {
            (
                (
                    set.target(endpoint.object).unwrap().path().to_string(),
                    endpoint.file_offset,
                ),
                endpoint.id.0,
            )
        })
        .collect()
}

#[test]
fn cgroup_prepared_absorption_keeps_reads_before_no_read_commit() {
    let dir = tempfile::tempdir().unwrap();
    let path = provider(&dir, "prepared.so", "provider");
    let pins = pass_pins(&[(&path, "sha-a")]);
    let mut set = InventoryAttachSet::new(budget(4096));
    let plan = lower(
        &[module(&pins, &path, &offsets(3))],
        &pins,
        AdmissionPolicy::Inventory(set.budget()),
    );
    let reads = std::rc::Rc::new(std::cell::Cell::new(0));
    let counter = reads.clone();
    let prepared = provider_read_test::observe(
        move || counter.set(counter.get() + 1),
        || set.prepare_absorption(&pins, |_| true).unwrap(),
    );
    assert_eq!(reads.get(), 1);
    assert_eq!(prepared.set.len(), 0, "preparation cannot grow endpoints");
    assert_eq!(prepared.set.aliases, 0);
    let result = provider_read_test::observe_all(
        || panic!("no provider retention or identity read at consumption"),
        || prepared.absorb(&plan, &pins, |_| true).unwrap(),
    );
    assert_eq!(result.delta.endpoints.len(), 3);
    assert_eq!(set.len(), 3);
}

#[test]
fn cgroup_prepared_absorption_rejects_another_aggregate_with_equal_scalars() {
    let dir = tempfile::tempdir().unwrap();
    let path = provider(&dir, "prepared.so", "provider");
    let pins = pass_pins(&[(&path, "sha-a")]);
    let other = pass_pins(&[(&path, "sha-a")]);
    let mut set = InventoryAttachSet::new(budget(4096));
    let plan = lower(
        &[module(&other, &path, &offsets(3))],
        &other,
        AdmissionPolicy::Inventory(set.budget()),
    );
    let prepared = set.prepare_absorption(&pins, |_| true).unwrap();
    assert!(prepared.absorb(&plan, &other, |_| true).is_err());
    assert_eq!(set.len(), 0);
    assert!(set.by_raw.is_empty());
}

#[test]
fn cgroup_prepared_alias_resolution_uses_held_read_facts_and_stable_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let path = provider(&dir, "alias.so", "provider");
    let pins = pass_pins(&[(&path, "sha-a")]);
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let plan = lower(&[module(&pins, &path, &offsets(3))], &pins, policy);
    set.absorb(&plan, &pins);
    let before = ids_by_target(&set);
    let view = view_pins(&path, 4242, 2, "sha-a");
    let plan = lower(&[module(&view, &path, &offsets(3))], &view, policy);
    let comparisons = std::rc::Rc::new(std::cell::Cell::new(0));
    let counter = comparisons.clone();
    let prepared = provider_read_test::observe_comparisons(
        move || counter.set(counter.get() + 1),
        || set.prepare_absorption(&view, |_| true).unwrap(),
    );
    assert!(
        comparisons.get() > 0,
        "cross-mount preparation performed actual held-FD comparisons"
    );
    assert_eq!(prepared.set.aliases, 0);
    let outcome = provider_read_test::observe_all(
        || panic!("prepared consumption must not retain or stat again"),
        || prepared.absorb(&plan, &view, |_| true).unwrap(),
    );
    assert!(outcome.delta.is_empty());
    assert_eq!(ids_by_target(&set), before);
    assert_eq!(set.aliases, 1);
}

#[test]
fn endpoint_ids_stay_stable_across_passes() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let modules = [
        module(&pins, &a, &[0x1000, 0x1010, 0x1020]),
        module(&pins, &b, &[0x2000, 0x2010]),
    ];
    let first = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert_eq!(
        first
            .delta
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3, 4]
    );
    assert_eq!(first.delta.objects.len(), 2);
    assert!(first.gaps.is_empty(), "{:?}", first.gaps);
    let before = ids_by_target(&set);
    assert_eq!(before.len(), 5);
    for (index, endpoint) in first.delta.endpoints.iter().enumerate() {
        assert_eq!(endpoint.id.0 as usize, index);
        assert_eq!(set.endpoint(endpoint.id), Some(endpoint));
    }
    assert_eq!(set.endpoint(EndpointId(5)), None);

    // A later pass opens and hashes everything again: new pin store,
    // new capture-local IDs, same physical endpoints.
    let pins = pass_pins(&[(&b, "sha-b"), (&a, "sha-a")]);
    let modules = [
        module(&pins, &b, &[0x2000, 0x2010]),
        module(&pins, &a, &[0x1000, 0x1010, 0x1020]),
    ];
    let second = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert!(second.delta.is_empty(), "{:?}", second.delta);
    assert_eq!(ids_by_target(&set), before);
    assert_eq!(set.len(), 5);
    assert_eq!(
        second.verdicts.get(&key_in(&pins, &a)),
        Some(&AttachVerdict::Admitted {
            endpoints: 3,
            reasons: vec![]
        })
    );
    assert_eq!(
        second.verdicts.get(&key_in(&pins, &b)),
        Some(&AttachVerdict::Admitted {
            endpoints: 2,
            reasons: vec![]
        })
    );
}

#[test]
fn drain_order_prefers_the_smaller_module_first() {
    let dir = tempfile::tempdir().unwrap();
    let big = provider(&dir, "big.so", "provider-big");
    let small = provider(&dir, "small.so", "provider-small");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    // Discovery order puts the big module first (low endpoint IDs);
    // the small workload provider arrives late, as on a busy host.
    let pins = pass_pins(&[(&big, "sha-big"), (&small, "sha-small")]);
    let modules = [
        module(&pins, &big, &offsets(40)),
        module(&pins, &small, &[0x2000, 0x2010]),
    ];
    let absorbed = set.absorb(&lower(&modules, &pins, policy), &pins);
    let mut endpoints = absorbed.delta.endpoints;
    assert_eq!(endpoints.len(), 42);
    assert_eq!(
        endpoints.first().map(|endpoint| endpoint.id.0),
        Some(0),
        "discovery order keeps the big module first"
    );
    set.sort_drain_order(&mut endpoints, AttachBackend::Singles);
    let ids: Vec<u32> = endpoints.iter().map(|endpoint| endpoint.id.0).collect();
    let small_ids: Vec<u32> = (40..42).collect();
    let big_ids: Vec<u32> = (0..40).collect();
    assert_eq!(
        ids,
        small_ids.into_iter().chain(big_ids).collect::<Vec<_>>(),
        "the small module drains first, ID order holds within each module"
    );
}

#[test]
fn drain_order_prefers_the_most_mapped_module_first() {
    // A busy desktop: the big module (40 endpoints here, p11-kit's shape)
    // is mapped by 35 processes, the small one by a single caller.
    // Discovery order still puts the big module first (low endpoint IDs);
    // the drain must lead with what applications actually map.
    let dir = tempfile::tempdir().unwrap();
    let big = provider(&dir, "big.so", "provider-big");
    let small = provider(&dir, "small.so", "provider-small");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let pins = pass_pins(&[(&big, "sha-big"), (&small, "sha-small")]);
    let modules = [
        module(&pins, &big, &offsets(40)),
        module(&pins, &small, &[0x2000, 0x2010]),
    ];
    let absorbed = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert_eq!(absorbed.delta.endpoints.len(), 42);
    let big_key = object_key(&big);
    let small_key = object_key(&small);
    set.note_mappers(true, [(&big_key, 35), (&small_key, 1)]);
    let mut endpoints = absorbed.delta.endpoints;
    set.sort_drain_order(&mut endpoints, AttachBackend::Multi);
    let ids: Vec<u32> = endpoints.iter().map(|endpoint| endpoint.id.0).collect();
    let big_ids: Vec<u32> = (0..40).collect();
    let small_ids: Vec<u32> = (40..42).collect();
    assert_eq!(
        ids,
        big_ids.into_iter().chain(small_ids).collect::<Vec<_>>(),
        "the most-mapped module drains first, ID order holds within each module"
    );
}

#[test]
fn drain_order_small_modules_first_despite_a_heavily_mapped_giant() {
    // A heavier desktop: p11-kit holds 6734 endpoints mapped by 200
    // processes, so most-mapped-first would lead with its multi-pass
    // tail and starve the token providers queued behind it. Discovery
    // order still puts the giant first (low endpoint IDs); the drain
    // must lead with the small providers, then the giant before the
    // other large provider. The two boundary providers share one
    // mapper count, so only the 512 threshold separates them: the
    // exact-512 module drains in the small tier while the 513 module
    // drains in the large tier.
    let dir = tempfile::tempdir().unwrap();
    let kit = provider(&dir, "libp11-kit.so.0", "provider-p11kit");
    let opensc = provider(&dir, "opensc.so", "provider-opensc");
    let ykcs11 = provider(&dir, "ykcs11.so", "provider-ykcs11");
    let other = provider(&dir, "other.so", "provider-other");
    let boundary512 = provider(&dir, "boundary512.so", "provider-boundary512");
    let boundary513 = provider(&dir, "boundary513.so", "provider-boundary513");
    let mut set = InventoryAttachSet::new(budget(32768));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let pins = pass_pins(&[
        (&kit, "sha-kit"),
        (&opensc, "sha-opensc"),
        (&ykcs11, "sha-ykcs11"),
        (&other, "sha-other"),
        (&boundary512, "sha-boundary512"),
        (&boundary513, "sha-boundary513"),
    ]);
    let modules = [
        module(&pins, &kit, &offsets(6734)),
        module(&pins, &opensc, &offsets(70)),
        module(&pins, &ykcs11, &offsets(100)),
        module(&pins, &other, &offsets(1000)),
        module(&pins, &boundary512, &offsets(512)),
        module(&pins, &boundary513, &offsets(513)),
    ];
    let absorbed = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert_eq!(
        absorbed.delta.endpoints.len(),
        6734 + 70 + 100 + 1000 + 512 + 513
    );
    let kit_key = object_key(&kit);
    let opensc_key = object_key(&opensc);
    let ykcs11_key = object_key(&ykcs11);
    let other_key = object_key(&other);
    let boundary512_key = object_key(&boundary512);
    let boundary513_key = object_key(&boundary513);
    set.note_mappers(
        true,
        [
            (&kit_key, 200),
            (&opensc_key, 1),
            (&ykcs11_key, 6),
            (&other_key, 10),
            (&boundary512_key, 5),
            (&boundary513_key, 5),
        ],
    );
    let mut endpoints = absorbed.delta.endpoints;
    set.sort_drain_order(&mut endpoints, AttachBackend::Multi);
    let ids: Vec<u32> = endpoints.iter().map(|endpoint| endpoint.id.0).collect();
    // Endpoint IDs follow discovery order: kit 0..6734, opensc
    // 6734..6804, ykcs11 6804..6904, other 6904..7904, boundary512
    // 7904..8416, boundary513 8416..8929.
    let ykcs11_ids: Vec<u32> = (6804..6904).collect();
    let boundary512_ids: Vec<u32> = (7904..8416).collect();
    let opensc_ids: Vec<u32> = (6734..6804).collect();
    let kit_ids: Vec<u32> = (0..6734).collect();
    let other_ids: Vec<u32> = (6904..7904).collect();
    let boundary513_ids: Vec<u32> = (8416..8929).collect();
    let small: Vec<u32> = ids
        .iter()
        .copied()
        .filter(|id| (6734..6904).contains(id) || (7904..8416).contains(id))
        .collect();
    assert_eq!(
        small,
        [ykcs11_ids, boundary512_ids, opensc_ids].concat(),
        "small providers keep their order (most-mapped first, exact-512 among them)"
    );
    let large: Vec<u32> = ids
        .iter()
        .copied()
        .filter(|id| !small.contains(id))
        .collect();
    let link = |object: &ObjectKey| {
        let id = set.by_raw[object][0];
        crate::attach::capture::multi_link_sites(set.mappers(id), None)
    };
    let (kit, other, last) = (link(&kit_key), link(&other_key), link(&boundary513_key));
    assert_eq!(
        large,
        [
            &kit_ids[..kit],
            &other_ids[..other],
            &boundary513_ids[..last],
            &kit_ids[kit..],
            &other_ids[other..],
            &boundary513_ids[last..],
        ]
        .concat(),
        "each large provider gets one link, then p11-kit goes before the others"
    );
    assert_eq!(ids[0], 6804, "a small provider leads");
    let waited = ids.iter().position(|id| *id == 0).unwrap();
    assert!(
        waited <= 3 * 96,
        "p11-kit waits for three links, not for all small providers: {waited}"
    );
}

#[test]
fn drain_order_applies_the_mapper_key_only_on_multi() {
    // The Singles backend keeps the previous smallest-module-first
    // order even when a system pass counted mappers: at 512 endpoints
    // per pass the giant takes the whole run, so small providers must
    // not wait behind it. Multi still leads with the most-mapped
    // module on the same fixture.
    let dir = tempfile::tempdir().unwrap();
    let big = provider(&dir, "big.so", "provider-big");
    let small = provider(&dir, "small.so", "provider-small");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let pins = pass_pins(&[(&big, "sha-big"), (&small, "sha-small")]);
    let modules = [
        module(&pins, &big, &offsets(40)),
        module(&pins, &small, &[0x2000, 0x2010]),
    ];
    let absorbed = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert_eq!(absorbed.delta.endpoints.len(), 42);
    let big_key = object_key(&big);
    let small_key = object_key(&small);
    set.note_mappers(true, [(&big_key, 35), (&small_key, 1)]);
    let mut singles = absorbed.delta.endpoints.clone();
    set.sort_drain_order(&mut singles, AttachBackend::Singles);
    let singles_ids: Vec<u32> = singles.iter().map(|endpoint| endpoint.id.0).collect();
    let small_ids: Vec<u32> = (40..42).collect();
    let big_ids: Vec<u32> = (0..40).collect();
    assert_eq!(
        singles_ids,
        small_ids
            .into_iter()
            .chain(big_ids.clone())
            .collect::<Vec<_>>(),
        "Singles keeps smallest-module-first despite the mapper counts"
    );
    let mut multi = absorbed.delta.endpoints;
    set.sort_drain_order(&mut multi, AttachBackend::Multi);
    let multi_ids: Vec<u32> = multi.iter().map(|endpoint| endpoint.id.0).collect();
    let small_ids: Vec<u32> = (40..42).collect();
    assert_eq!(
        multi_ids,
        big_ids.into_iter().chain(small_ids).collect::<Vec<_>>(),
        "Multi still leads with the most-mapped module"
    );
}

#[test]
fn drain_order_with_scope_limited_counts_keeps_smallest_first() {
    // A scope-limited view (--pid) counts only what it sees while the
    // kernel walks every mapper, so its counts never order the drain:
    // smallest-module-first still applies.
    let dir = tempfile::tempdir().unwrap();
    let big = provider(&dir, "big.so", "provider-big");
    let small = provider(&dir, "small.so", "provider-small");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let pins = pass_pins(&[(&big, "sha-big"), (&small, "sha-small")]);
    let modules = [
        module(&pins, &big, &offsets(40)),
        module(&pins, &small, &[0x2000, 0x2010]),
    ];
    let absorbed = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert_eq!(absorbed.delta.endpoints.len(), 42);
    let big_key = object_key(&big);
    let small_key = object_key(&small);
    set.note_mappers(false, [(&big_key, 35), (&small_key, 1)]);
    let mut endpoints = absorbed.delta.endpoints;
    set.sort_drain_order(&mut endpoints, AttachBackend::Singles);
    let ids: Vec<u32> = endpoints.iter().map(|endpoint| endpoint.id.0).collect();
    let small_ids: Vec<u32> = (40..42).collect();
    let big_ids: Vec<u32> = (0..40).collect();
    assert_eq!(
        ids,
        small_ids.into_iter().chain(big_ids).collect::<Vec<_>>(),
        "scope-limited counts keep smallest-module-first"
    );
}

#[test]
fn drain_order_keeps_a_small_module_first_past_the_membership_bound() {
    // Budget 16: membership bound 64. P holds 8 endpoints; seven
    // forwarders each target all eight (64 memberships, exactly the
    // bound); then a 1-endpoint module S is admitted but unrecorded.
    let dir = tempfile::tempdir().unwrap();
    let p = provider(&dir, "p.so", "provider-p");
    let forwarders: Vec<PathBuf> = (0..7)
        .map(|index| provider(&dir, &format!("f{index}.so"), &format!("forwarder-{index}")))
        .collect();
    let s = provider(&dir, "s.so", "provider-s");
    let mut set = InventoryAttachSet::new(budget(16));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let mut files: Vec<(&Path, String)> = vec![(p.as_path(), "sha-p".into())];
    files.extend(
        forwarders
            .iter()
            .enumerate()
            .map(|(index, path)| (path.as_path(), format!("sha-f{index}"))),
    );
    files.push((s.as_path(), "sha-s".into()));
    let borrowed: Vec<(&Path, &str)> = files
        .iter()
        .map(|(path, sha)| (*path, sha.as_str()))
        .collect();
    let pins = pass_pins(&borrowed);
    let targets: Vec<(&Path, u64)> = offsets(8).into_iter().map(|o| (p.as_path(), o)).collect();
    let mut modules = vec![module(&pins, &p, &offsets(8))];
    modules.extend(
        forwarders
            .iter()
            .map(|path| module_with_targets(&pins, path, &targets)),
    );
    modules.push(module(&pins, &s, &[0x3000]));
    let absorbed = set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert_eq!(set.len(), 9, "P holds 8 endpoints, S holds 1");
    assert_eq!(set.memberships, 64, "the bound is exactly saturated");
    assert_eq!(
        set.module_members(&key_in(&pins, &s)),
        Some(ModuleMembers::Unrecorded),
        "S is admitted past the bound, so its membership is unrecorded"
    );
    let mut endpoints = absorbed.delta.endpoints;
    assert_eq!(endpoints.len(), 9);
    set.sort_drain_order(&mut endpoints, AttachBackend::Singles);
    let ids: Vec<u32> = endpoints.iter().map(|endpoint| endpoint.id.0).collect();
    assert_eq!(
        ids,
        vec![8, 0, 1, 2, 3, 4, 5, 6, 7],
        "the 1-endpoint module drains first even though it is unrecorded: {ids:?}"
    );
}

#[test]
fn an_alias_path_or_view_of_one_inode_adds_no_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let alias = dir.path().join("a-alias.so");
    std::fs::hard_link(&a, &alias).unwrap();
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &offsets(3))];
    assert_eq!(
        set.absorb(&lower(&modules, &pins, policy), &pins)
            .delta
            .endpoints
            .len(),
        3
    );

    // The hard link: another path, the same inode and raw key.
    let pins = pass_pins(&[(&alias, "sha-a")]);
    let modules = [module(&pins, &alias, &offsets(3))];
    let outcome = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert!(outcome.delta.is_empty(), "{:?}", outcome.delta);
    assert_eq!(
        outcome.verdicts.get(&key_in(&pins, &alias)),
        Some(&AttachVerdict::Admitted {
            endpoints: 3,
            reasons: vec![]
        })
    );

    // The same file through another mount view: another raw maps key
    // and mount, the same kernel file behind the fd.
    let view_key = ObjectKey {
        device: Device {
            major: 0,
            minor: 4242,
        },
        inode: object_key(&a).inode,
    };
    let mut pins = PinnedObjects::empty();
    assert!(
        pins.absorb(real_scan_pin(&a, Some(view_key), 2, "sha-a"))
            .is_empty()
    );
    let modules = [module(&pins, &a, &offsets(3))];
    let outcome = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert!(outcome.delta.is_empty(), "{:?}", outcome.delta);
    assert_eq!(set.len(), 3);
}

/// Review R3/R4: mapper counts key by raw object key and sum an
/// object's aliases, ignore keys of no retained object, are replaced
/// every pass, and count only from a whole-system view.
#[test]
fn mapper_counts_sum_aliases_replace_per_pass_and_need_a_system_view() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &offsets(3))];
    let delta = set.absorb(&lower(&modules, &pins, policy), &pins).delta;
    let object = delta.endpoints[0].object;
    let key = object_key(&a);
    // The same file through another mount view: an alias raw key.
    let view_key = ObjectKey {
        device: Device {
            major: 0,
            minor: 4242,
        },
        inode: key.inode,
    };
    let mut pins = PinnedObjects::empty();
    assert!(
        pins.absorb(real_scan_pin(&a, Some(view_key), 2, "sha-a"))
            .is_empty()
    );
    let modules = [module(&pins, &a, &offsets(3))];
    assert!(
        set.absorb(&lower(&modules, &pins, policy), &pins)
            .delta
            .is_empty()
    );
    let stranger = ObjectKey {
        device: Device {
            major: 0,
            minor: 4343,
        },
        inode: key.inode + 1,
    };

    assert_eq!(
        set.mappers(object),
        MapperEstimate::Unknown,
        "before a pass"
    );
    set.note_mappers(true, [(&key, 3), (&view_key, 2), (&stranger, 7)]);
    assert_eq!(set.mappers(object), MapperEstimate::System(5));
    // The next pass replaces the counts; one that did not see it, none.
    set.note_mappers(true, [(&view_key, 4)]);
    assert_eq!(set.mappers(object), MapperEstimate::System(4));
    set.note_mappers(true, []);
    assert_eq!(set.mappers(object), MapperEstimate::System(0));
    // A scope-limited view never estimates, whatever it counted.
    set.note_mappers(false, [(&key, 1)]);
    assert_eq!(set.mappers(object), MapperEstimate::ScopeLimited);
    set.note_mappers(true, [(&key, 9)]);
    assert_eq!(set.mappers(object), MapperEstimate::System(9));
}

#[test]
fn identical_bytes_at_a_distinct_inode_get_distinct_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "identical-provider-bytes");
    let copy = provider(&dir, "copy.so", "identical-provider-bytes");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-same")]);
    let modules = [module(&pins, &a, &offsets(3))];
    set.absorb(&lower(&modules, &pins, policy), &pins);

    let pins = pass_pins(&[(&copy, "sha-same")]);
    let modules = [module(&pins, &copy, &offsets(3))];
    let outcome = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert_eq!(
        outcome
            .delta
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0)
            .collect::<Vec<_>>(),
        [3, 4, 5]
    );
    assert_eq!(outcome.delta.objects.len(), 1);
    let objects: BTreeSet<AttachObjectId> =
        set.endpoints().map(|endpoint| endpoint.object).collect();
    assert_eq!(objects.len(), 2);
}

#[test]
fn budget_exhaustion_refuses_the_module_by_name_with_one_gap() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let mut set = InventoryAttachSet::new(budget(8));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &offsets(6))];
    set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert_eq!(set.len(), 6);

    // A has exited; B alone fits a fresh 8-endpoint lowering, but the
    // set's lifetime budget holds A's six for the whole capture.
    let pins = pass_pins(&[(&b, "sha-b")]);
    let modules = [module(&pins, &b, &offsets(4))];
    let plan = lower_named(&modules, &pins, policy);
    assert_eq!(plan.refused_modules().count(), 0, "the lowering admits B");
    let outcome = set.absorb(&plan, &pins);
    assert!(outcome.delta.is_empty(), "{:?}", outcome.delta);
    assert_eq!(set.len(), 6);
    let Some(AttachVerdict::Refused { reason }) = outcome.verdicts.get(&key_in(&pins, &b))
    else {
        panic!("B must be refused: {:?}", outcome.verdicts);
    };
    assert!(reason.contains("needs 4 more endpoints"), "{reason}");
    assert!(reason.contains("6 of 8"), "{reason}");
    assert_eq!(outcome.gaps.len(), 1, "{:?}", outcome.gaps);
    assert_eq!(outcome.gaps[0].subject, REFUSED_SUBJECT);
    assert!(outcome.gaps[0].reason.contains(b.to_str().unwrap()));
    assert_eq!(outcome.gaps[0].budget, Some((ENDPOINT_RESOURCE, 8, 10)));

    // The next pass refuses it again, without a second gap.
    let pins = pass_pins(&[(&b, "sha-b")]);
    let modules = [module(&pins, &b, &offsets(4))];
    let outcome = set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert!(matches!(
        outcome.verdicts.get(&key_in(&pins, &b)),
        Some(AttachVerdict::Refused { .. })
    ));
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    assert_eq!(set.len(), 6);
}

#[test]
fn growth_past_the_budget_keeps_retained_endpoints_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let mut set = InventoryAttachSet::new(budget(8));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let modules = [
        module(&pins, &a, &offsets(5)),
        module(&pins, &b, &offsets(3)),
    ];
    set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert_eq!(set.len(), 8);
    let retained_ids = ids_by_target(&set);

    // A grows by one: the fresh lowering admits A whole (6) first-come
    // and refuses B, which no longer fits beside it.
    let pins = pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let modules = [
        module(&pins, &a, &offsets(6)),
        module(&pins, &b, &offsets(3)),
    ];
    let plan = lower_named(&modules, &pins, policy);
    assert_eq!(plan.refused_modules().count(), 1);
    let outcome = set.absorb(&plan, &pins);
    assert!(outcome.delta.is_empty(), "{:?}", outcome.delta);
    assert_eq!(set.len(), 8);
    assert_eq!(ids_by_target(&set), retained_ids);
    let Some(AttachVerdict::Admitted { endpoints, reasons }) =
        outcome.verdicts.get(&key_in(&pins, &a))
    else {
        panic!("A keeps its endpoints: {:?}", outcome.verdicts);
    };
    assert_eq!(*endpoints, 5);
    assert_eq!(reasons.len(), 1);
    assert!(plan::is_growth_omission(&reasons[0]), "{reasons:?}");
    assert_eq!(plan::growth_omitted_count(&reasons[0]), Some(1));
    assert!(reasons[0].contains("kept its 5"), "{reasons:?}");
    let Some(AttachVerdict::Admitted { endpoints, reasons }) =
        outcome.verdicts.get(&key_in(&pins, &b))
    else {
        panic!("B keeps its endpoints: {:?}", outcome.verdicts);
    };
    assert_eq!(*endpoints, 3);
    assert_eq!(reasons.len(), 1, "the lowering's refusal is disclosed");
    assert_eq!(outcome.gaps.len(), 1, "{:?}", outcome.gaps);
    assert_eq!(outcome.gaps[0].budget, Some((ENDPOINT_RESOURCE, 8, 9)));
    assert_eq!(set.module_endpoints(&key_in(&pins, &a)), Some(5));
    assert_eq!(set.module_endpoints(&key_in(&pins, &b)), Some(3));
}

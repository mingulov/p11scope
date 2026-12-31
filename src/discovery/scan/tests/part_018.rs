
/// Stale carried entries from another descriptor device or pin are
/// reclaimed for the current pass's files in every carried map, so a
/// restarted container or remounted overlay cannot leave the whole
/// bundle pinned on dead keys.
#[test]
fn inventory_stale_carried_entries_are_reclaimed_for_new_files() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let export_facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    let loader_facts = LoaderElfFacts {
        abi: ElfAbi::Lp64,
        hook: Ok(None),
        state_address: Ok(None),
    };
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    let stale_key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        stamp: scopekit_identity::Stamp::joined(7, pin, None),
    };
    for inode in 0..4u64 {
        let key = stale_key(inode);
        assert!(first.note_inspected_file(key, inspected.clone()));
        assert!(first.note_elf_export_facts(key, export_facts.clone()));
        assert!(first.note_table_cap_refusal(key, "stale table-cap refusal".into()));
        assert!(first.note_loader_elf_facts(
            scopekit_identity::Stamp::joined(100 + inode, pin, None),
            loader_facts.clone(),
        ));
    }
    let snapshot = first.retained_counts();
    let (inspected_len, exports_len) = (snapshot.inspected, snapshot.exports);
    assert_eq!((inspected_len, exports_len), (4, 4));
    assert_eq!(first.loader_cache_len(), 4);
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    let counts = carried.counts();
    assert_eq!(
        (
            counts.inspection,
            counts.export,
            counts.refusal,
            counts.loader
        ),
        (4, 4, 4, 4),
        "every carried map is full before the stale-entry pass"
    );

    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    // A different descriptor device and inode: every carried entry is
    // dead for this pass.
    let fresh = InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode: 99,
        stamp: scopekit_identity::Stamp::joined(8, pin, None),
    };
    let fresh_loader = scopekit_identity::Stamp::joined(999, pin, None);
    assert!(second.inspected_file(&fresh).is_none());
    assert!(second.elf_export_facts_for(&fresh).is_none());
    assert!(second.table_cap_refusal_for(&fresh).is_none());
    assert!(second.loader_elf_facts_for(&fresh_loader).is_none());
    // Use the smallest carried key in every map: key-order reclamation
    // would otherwise pick it first, so surviving the insertion proves
    // touched carried entries are protected.
    let used_stale = stale_key(0);
    let used_loader = scopekit_identity::Stamp::joined(100, pin, None);
    assert!(second.inspected_file(&used_stale).is_some());
    assert!(second.elf_export_facts_for(&used_stale).is_some());
    assert!(second.table_cap_refusal_for(&used_stale).is_some());
    assert!(second.loader_elf_facts_for(&used_loader).is_some());
    assert!(second.note_inspected_file(fresh, inspected.clone()));
    assert!(second.note_elf_export_facts(fresh, export_facts.clone()));
    assert!(second.note_table_cap_refusal(fresh, "fresh table-cap refusal".into()));
    assert!(second.note_loader_elf_facts(fresh_loader, loader_facts.clone()));
    assert_eq!(
        second.inspected_file(&fresh),
        Some(inspected),
        "the new file's inspection is cached after reclaiming a stale entry"
    );
    assert_eq!(second.elf_export_facts_for(&fresh), Some(export_facts));
    assert_eq!(
        second.table_cap_refusal_for(&fresh),
        Some("fresh table-cap refusal".into())
    );
    assert_eq!(
        second.loader_elf_facts_for(&fresh_loader),
        Some(loader_facts)
    );
    assert_eq!(second.loader_cache_len(), 4);
    assert!(
        second.inspected_file(&used_stale).is_some(),
        "an inspected entry this pass used is never reclaimed"
    );
    assert!(
        second.elf_export_facts_for(&used_stale).is_some(),
        "an export entry this pass used is never reclaimed"
    );
    assert!(
        second.table_cap_refusal_for(&used_stale).is_some(),
        "a refusal entry this pass used is never reclaimed"
    );
    assert!(
        second.loader_elf_facts_for(&used_loader).is_some(),
        "a loader entry this pass used is never reclaimed"
    );
    assert_eq!(
        second.retained_counts().bytes,
        second.retained_file_bytes_recount(),
        "reclamation keeps the retained byte counter exact"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// Pre-open facts carry across the collector pass boundary: store →
/// take → install keeps the entry, the byte counter exact, and the
/// second budget hits. The take must move the entries with their
/// bytes; dropping the map while carrying its counter trips the
/// install byte assert (debug) and inflates the ceiling (release).
#[test]
fn preopen_facts_carry_across_take_install_with_exact_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("carry.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let reading = scopekit_identity::file::reading::read_path(&path).unwrap();
    let key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        Device { major: 8, minor: 1 },
        3,
        &reading,
    );
    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);
    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    let stored_ns = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert!(
        first.note_preopen_facts(
            key,
            PreopenEntry {
                facts: facts.clone(),
                stored_ns,
            },
        ),
        "the first pass stores one pre-open entry"
    );
    let bytes_before_take = first.retained_counts().bytes;
    assert!(
        bytes_before_take > 0,
        "storing accounts bytes: {bytes_before_take}"
    );
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    assert_eq!(
        carried.counts().preopen,
        1,
        "the carried bundle holds the pre-open entry"
    );
    assert_eq!(
        carried.counts().bytes,
        bytes_before_take,
        "the carried byte counter travels with its entries"
    );
    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    assert_eq!(
        second.preopen_cache_len(),
        1,
        "install carries the pre-open map"
    );
    assert_eq!(
        second.retained_counts().bytes,
        second.retained_file_bytes_recount(),
        "install keeps the retained byte counter exact"
    );
    assert_eq!(
        second.retained_counts().bytes,
        bytes_before_take,
        "carried bytes survive the take/install round trip"
    );
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    let now_ns = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert_eq!(
        second.preopen_facts_for(&key, now_ns),
        Some(facts),
        "the second budget hits the carried pre-open entry"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// RAII guard for the forced-consult thread-local in these twins:
/// sets true on creation, false on drop, so a panicking test never
/// pollutes the worker thread for the next test.
struct ForcePreopenConsultGuard;
impl ForcePreopenConsultGuard {
    fn forced() -> Self {
        FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(true));
        Self
    }
    fn unforced() -> Self {
        FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
        Self
    }
}
impl Drop for ForcePreopenConsultGuard {
    fn drop(&mut self) {
        FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
    }
}

/// The call-site consult gate pins each fail-closed clause: a fully
/// eligible group consults, while a replaced-file join, a narrowed
/// run, a custody offer, a hinted run or an excluded run keeps the
/// full path. Dropping any clause consults where it must not.
#[test]
fn preopen_call_site_eligible_pins_each_fail_closed_clause() {
    assert!(
        preopen_call_site_eligible(false, false, false, true, true),
        "a plain unhinted unexcluded group consults"
    );
    for (name, eligible) in [
        (
            "deleted",
            preopen_call_site_eligible(true, false, false, true, true),
        ),
        (
            "narrowed",
            preopen_call_site_eligible(false, true, false, true, true),
        ),
        (
            "custody",
            preopen_call_site_eligible(false, false, true, true, true),
        ),
        (
            "hints",
            preopen_call_site_eligible(false, false, false, false, true),
        ),
        (
            "excludes",
            preopen_call_site_eligible(false, false, false, true, false),
        ),
    ] {
        assert!(!eligible, "a {name} group keeps the full path");
    }
}

/// Scan one live child through the production examined entry (the
/// real pre-open call site). Fails unless the maps bracket completed
/// and the shared budget never stopped, so a zero-hit third scan
/// names the guard, never a stopped or incomplete scan. Full-path
/// evidence comes from provider metadata reads (hinted runs and
/// observer-unmapped files never populate `examined`).
fn preopen_call_site_scan(
    pid: u32,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
) {
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("the child view opens");
    let (outcome, _, _, _) =
        scan_process_view_examined(&ScanRequest { pid, hints, hooks }, &view, budget)
            .expect("the child scan runs");
    assert!(
        outcome.mapping_scan_completed(),
        "the scan bracket completed: {:?}",
        outcome.skipped()
    );
    assert!(
        budget.stopped_reason().is_none(),
        "the shared budget never stops across the three scans"
    );
}

/// One mapped shared library of a child, by absolute path: the
/// hint/exclude target these twins own without hard-coding a host
/// path.
fn preopen_call_site_mapped_so(pid: u32) -> String {
    let maps =
        std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("the child maps are readable");
    maps.lines()
        .filter_map(|line| line.rsplit(' ').next())
        .find(|path| path.contains(".so") && std::path::Path::new(path).is_absolute())
        .expect("the child maps at least one shared library")
        .to_string()
}

/// A hinted run never consults: the first two plain scans store
/// then hit every group, while the third scan with a `--module`
/// hint takes the full path (re-opens) and adds zero hits.
/// Removing the hints clause serves the hinted group from cache.
#[test]
fn preopen_call_site_hinted_group_skips_consult() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let so = preopen_call_site_mapped_so(pid);
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    let hints = vec![PathBuf::from(&so)];
    let (_, reads) =
        metadata_reads_during(|| preopen_call_site_scan(pid, &hints, &hooks, &mut budget));
    assert!(
        reads > 0,
        "the hinted group re-opens instead of hitting: {reads}"
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "the hinted run consults nothing"
    );
}

/// A narrowed-out group never consults: with a hint plus an
/// exclude present the narrowed groups reach the call site (no
/// early skip) and still take the full path. The narrowed clause
/// alone is redundant (a narrowed group is always a hinted run,
/// so the hints clause co-blocks); only a fail-open of the whole
/// narrowed barrier (narrowed+hints+exclude-paths) serves a
/// narrowed-group hit, and the narrowed single flip stays
/// equivalent (hints+exclude-paths alone serves the hinted group).
#[test]
fn preopen_call_site_narrowed_group_skips_consult() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let so = preopen_call_site_mapped_so(pid);
    // A resolvable exclude that matches no mapped file: it keeps
    // narrowed groups on the call-site path without excluding the
    // hinted file (hinted-plus-excluded would refuse the scan).
    let scratch = tempfile::tempdir().unwrap();
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    budget.set_excludes(vec![scratch.path().to_path_buf()]);
    let hints = vec![PathBuf::from(&so)];
    let (_, reads) =
        metadata_reads_during(|| preopen_call_site_scan(pid, &hints, &hooks, &mut budget));
    assert!(
        reads > 0,
        "scan 3 re-opens (hinted group) instead of hitting: {reads}"
    );
    // Proved by the narrowed-only mutant (fails here with this
    // message): broader guard mutants trip the reads assert
    // above first, so they prove nothing about this line.
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "narrowed groups never consult"
    );
}

/// A custody-held scan never consults: the first two plain scans
/// store then hit, while the held third scan re-opens every group
/// via the full path and adds zero hits. Removing the custody
/// clause serves the held groups from cache.
#[test]
fn preopen_call_site_custody_scan_skips_consult() {
    use crate::discovery::kernel_identity::ExaminedCustody;
    use crate::discovery::sweep_attribution::{SegmentPolicy};
    use scopekit_hostenv::lease::{ReservationOwner};
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(64, 0, 0), 64);
    let mut custody = ExaminedCustody::new(owner.clone(), BTreeMap::new());
    let scan = custody.begin_scan();
    let held = || {
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("the child view opens");
        scan_process_view_held(
            &ScanRequest {
                pid,
                hints: &[],
                hooks: &hooks,
            },
            &view,
            &mut budget,
            &mut custody,
            scan,
        )
        .expect("the held scan runs")
    };
    let ((outcome, _, _, _), reads) = metadata_reads_during(held);
    assert!(
        outcome.mapping_scan_completed(),
        "the held scan bracket completed: {:?}",
        outcome.skipped()
    );
    assert!(
        budget.stopped_reason().is_none(),
        "the shared budget never stops across the three scans"
    );
    assert!(
        reads > 0,
        "the held scan re-opens instead of hitting: {reads}"
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "a custody-held scan consults nothing"
    );
}

/// An `--exclude-module` path run never consults: the excluded
/// file is still opened for its attribution, but no group hits.
/// Removing the exclude-paths clause serves every group from
/// cache and records the excluded file examined instead.
#[test]
fn preopen_call_site_excluded_path_scan_skips_consult() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let so = preopen_call_site_mapped_so(pid);
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    budget.set_excludes(vec![PathBuf::from(&so)]);
    let (_, reads) =
        metadata_reads_during(|| preopen_call_site_scan(pid, &[], &hooks, &mut budget));
    assert!(
        reads > 0,
        "the excluded run re-opens instead of hitting: {reads}"
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "an excluded-paths run consults nothing"
    );
}

/// A bare-name `--exclude-module` run never consults: same shape
/// as the path twin, through the exclude-names clause. Removing
/// that clause serves every group from cache.
#[test]
fn preopen_call_site_excluded_name_scan_skips_consult() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let _force = ForcePreopenConsultGuard::forced();
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let so = preopen_call_site_mapped_so(pid);
    let name = std::path::Path::new(&so)
        .file_name()
        .expect("the mapped library has a file name");
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the cold first scan misses every group"
    );
    preopen_call_site_scan(pid, &[], &hooks, &mut budget);
    let hits = budget.preopen_hits_for_test();
    assert!(
        hits > 0,
        "the plain repeat hits (entries stored and hittable): {hits}"
    );
    budget.set_excludes(vec![PathBuf::from(name)]);
    let (_, reads) =
        metadata_reads_during(|| preopen_call_site_scan(pid, &[], &hooks, &mut budget));
    assert!(
        reads > 0,
        "the excluded run re-opens instead of hitting: {reads}"
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        hits,
        "an excluded-names run consults nothing"
    );
}

/// A replaced-file join never consults: the maps render the
/// group deleted, the join opens the VMA's own file through
/// `map_files`, and the call-site gate keeps the joined group off
/// the consult even though a matching seeded entry exists.
/// Scripted join (a live join needs privileges the test host
/// lacks); the `map_files` log line plus the examined key prove
/// the group reached the call site. Removing the deleted clause
/// together with the single-path gate (the deleted+single double)
/// hits the seed instead of skipping; the single flip is
/// co-blocked by the single-path gate for this all-deleted
/// rendering (the mixed-rendering twin pins the single kill).
#[test]
fn preopen_call_site_deleted_join_skips_consult() {
    use scopekit_identity::file::keys::StatFileId;
    use std::os::unix::fs::MetadataExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let mut fixture = MapFilesFallbackFixture::new();
    // Suffix shape with the file still on disk: the scan branches
    // on the marker, and the consult under test needs a statable
    // usable path.
    fixture.set_deleted_suffix();
    // Premise on the production parser, grouper and predicate: the
    // fixture text must stay one two-entry group that is NOT
    // single-path, else the co-block claim below would rot silently
    // (the mixed twin pins the single-path shape).
    let parsed = parse_maps(fixture.maps.as_bytes()).expect("the deleted maps parse");
    let parsed_index = MapIndex::new(&parsed).expect("the deleted entries index");
    let groups = candidate_groups(&parsed);
    assert_eq!(
        groups.len(),
        1,
        "the deleted renderings share one key: {groups:?}"
    );
    let group = groups.values().next().expect("one deleted group");
    assert_eq!(group.len(), 2, "the deleted group keeps both renderings");
    assert!(
        !preopen_group_single_path(group, &parsed_index),
        "premise: the all-deleted group is not single-path"
    );
    let identity = StatFileId::from_word(37, 9, None);
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    // The joined consult key: the observer namespace (the fixture
    // view is the observer itself), the scripted maps identity,
    // and the replaced path's live pin.
    let ns_meta = std::fs::metadata("/proc/self/ns/mnt").expect("stat observer mount ns");
    let target = scopekit_identity::file::reading::read_path(&fixture.path)
        .expect("stat the replaced path");
    let seed_key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: ns_meta.dev(),
            inode: ns_meta.ino(),
        },
        fixture.key.device,
        fixture.key.inode,
        &target,
    );
    let mut budget = CaptureWorkBudget::default();
    let now_ns = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert!(
        budget.note_preopen_facts(
            seed_key,
            PreopenEntry {
                facts: elf_export_facts(scopekit_elf::ElfAbi::Lp64, Vec::new()),
                stored_ns: now_ns,
            },
        ),
        "the deleted-join seed stores"
    );
    assert!(
        budget.preopen_facts_for(&seed_key, now_ns).is_some(),
        "the seed is hittable before the scan"
    );
    let (outcome, examined, _, _) = fixture.run(&mut budget).unwrap();
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .any(|line| line.starts_with("map_files 1000-2000")),
        "the join opens the group's VMA range, got {:?}",
        fixture.log.borrow()
    );
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the joined group takes the full path, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the joined group never consults (its seed never hits)"
    );
}

/// A mixed deleted+usable same-key group never consults: the first
/// range renders `<path> (deleted)` so the join still runs (`usable`
/// derives from the first entry only), while the second range
/// renders a usable hardlink alias of the same key (suffix shape:
/// the file stays on disk; the scan branches on the marker). The
/// group IS single-path, so the deleted clause is the only barrier
/// before the consult. Removing the deleted clause hits the seed
/// instead of skipping.
#[test]
fn preopen_call_site_mixed_deleted_usable_group_skips_consult() {
    use scopekit_identity::file::keys::StatFileId;
    use std::os::unix::fs::MetadataExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let mut fixture = MapFilesFallbackFixture::new();
    // A real hardlink alias: the same inode under a second path,
    // so both maps lines render the fixture key while only the
    // first carries the deleted marker.
    let alias = fixture.path.with_file_name("libfixture-alias.so");
    std::fs::hard_link(&fixture.path, &alias).unwrap();
    fixture.render_mixed_deleted_usable_maps(&alias.display().to_string());
    // Premise on the production parser, grouper and predicate: the
    // fixture text must stay one two-entry group that IS
    // single-path, else this twin would pass without pinning the
    // deleted clause.
    let parsed = parse_maps(fixture.maps.as_bytes()).expect("the mixed maps parse");
    let parsed_index = MapIndex::new(&parsed).expect("the mixed entries index");
    let groups = candidate_groups(&parsed);
    assert_eq!(
        groups.len(),
        1,
        "the mixed renderings share one key: {groups:?}"
    );
    let group = groups.values().next().expect("one mixed group");
    assert_eq!(group.len(), 2, "the mixed group keeps both renderings");
    assert!(
        preopen_group_single_path(group, &parsed_index),
        "premise: the mixed deleted+usable group is single-path"
    );
    let identity = StatFileId::from_word(37, 9, None);
    fixture.map_files = MapFilesScript::Serve(File::open(fixture.path.clone()).unwrap());
    fixture.mapped = Some((MapFilesFallbackFixture::scripted_held(identity), identity));
    // The joined consult key: the observer namespace (the fixture
    // view is the observer itself), the scripted maps identity,
    // and the replaced path's live pin.
    let ns_meta = std::fs::metadata("/proc/self/ns/mnt").expect("stat observer mount ns");
    let target = scopekit_identity::file::reading::read_path(&fixture.path)
        .expect("stat the replaced path");
    let seed_key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: ns_meta.dev(),
            inode: ns_meta.ino(),
        },
        fixture.key.device,
        fixture.key.inode,
        &target,
    );
    let mut budget = CaptureWorkBudget::default();
    let now_ns = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert!(
        budget.note_preopen_facts(
            seed_key,
            PreopenEntry {
                facts: elf_export_facts(scopekit_elf::ElfAbi::Lp64, Vec::new()),
                stored_ns: now_ns,
            },
        ),
        "the mixed-join seed stores"
    );
    assert!(
        budget.preopen_facts_for(&seed_key, now_ns).is_some(),
        "the seed is hittable before the scan"
    );
    let (outcome, examined, _, _) = fixture.run(&mut budget).unwrap();
    assert!(
        fixture
            .log
            .borrow()
            .iter()
            .any(|line| line.starts_with("map_files 1000-2000")),
        "the mixed join opens the group's VMA range, got {:?}",
        fixture.log.borrow()
    );
    assert!(
        examined.iter().any(|object| object.key == fixture.key),
        "the mixed joined group takes the full path, got examined={examined:?} skipped={:?}",
        outcome.skipped()
    );
    assert_eq!(
        budget.preopen_hits_for_test(),
        0,
        "the mixed joined group never consults (its seed never hits)"
    );
}

/// The same-root comparison behind the consult gate: the same
/// directory matches, distinct directories differ, and unreadable
/// inputs fail closed (never consult).
#[test]
fn preopen_roots_match_compares_directories_fail_closed() {
    let left = tempfile::tempdir().unwrap();
    let right = tempfile::tempdir().unwrap();
    assert!(
        preopen_roots_match(left.path(), left.path()),
        "the same root matches itself"
    );
    assert!(
        !preopen_roots_match(left.path(), right.path()),
        "distinct roots never match"
    );
    assert!(
        !preopen_roots_match(left.path(), &left.path().join("missing")),
        "an unreadable target root fails closed"
    );
    assert!(
        !preopen_roots_match(&left.path().join("missing"), left.path()),
        "an unreadable observer root fails closed"
    );
}

/// The observer's own view shares its root: the gate admits the
/// common same-root case and only refuses genuinely chrooted views.
#[test]
fn preopen_same_root_matches_own_view() {
    let view = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    assert!(preopen_same_root(&view), "the observer shares its own root");
}

/// The filesystem plumbing behind the consult gate: a real file
/// reports its magic and flags, while a NUL-containing path fails
/// closed. A dead probe (always `None`) would leave production
/// never consulting while forced tests still pass.
#[test]
fn preopen_target_fs_reports_real_filesystem_and_rejects_nul() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("probe.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let (magic, _) = preopen_target_fs(&path).expect("a real file reports its filesystem");
    assert!(
        magic.is_some(),
        "a real file reports a filesystem magic: {magic:?}"
    );
    let nul = std::path::Path::new("bad\0path");
    assert_eq!(
        preopen_target_fs(nul),
        None,
        "a NUL-containing path fails closed"
    );
}

/// One synthetic mapping entry rendering `raw_path` at a fixed
/// address, for direct consult twins that need a single-path group.
fn preopen_test_entry(raw_path: &[u8], start: u64) -> MapEntry {
    MapEntry {
        start,
        end: start + 0x1000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: Device { major: 8, minor: 1 },
        inode: 999,
        raw_path: Some(raw_path.to_vec()),
    }
}

/// The consult skips foreign mount namespaces even when forced:
/// usable paths resolve per namespace, so a cross-namespace stat
/// would key the wrong file. Dropping the check consults across
/// namespaces.
#[test]
fn preopen_consult_skips_when_mount_namespace_differs() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ns.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                false,
                true
            ),
            PreopenConsult::Skip
        ),
        "a foreign-namespace group keeps the full path"
    );
}

/// The consult skips differing roots even when forced and under the
/// same mount namespace: a chrooted target resolves the same path
/// to a different file, so the observer stat would key the wrong
/// generation. Dropping the check reuses across roots.
#[test]
fn preopen_consult_skips_when_root_differs() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("root.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                true,
                false
            ),
            PreopenConsult::Skip
        ),
        "a differing-root group keeps the full path"
    );
}

/// R82: the numbers return with a new file of the same stamp, and nobody
/// holds the old one: the new birth misses the old facts instead of
/// reusing them, while the old birth still hits. The birth travels
/// inside the key's stamp.
#[test]
fn preopen_facts_for_a_new_birth_under_one_stamp_miss() {
    use std::os::unix::fs::MetadataExt as _;
    use std::time::{Duration, UNIX_EPOCH};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reused.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let reading = scopekit_identity::file::reading::read_path(&path).unwrap();
    let old = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        Device { major: 8, minor: 1 },
        9,
        &reading,
    );
    let other = scopekit_identity::Stamp::joined(
        reading.identity().dev.word(),
        reading.pin(),
        Some(UNIX_EPOCH + Duration::from_secs(9_999_999_999)),
    );
    let new = PreopenFileKey {
        stamp: other,
        ..old
    };
    // The test pins a differing birth; the far-future one never equals
    // the real file's own birth or its missing one.
    assert_ne!(old.stamp, new.stamp);
    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);
    let mut budget = CaptureWorkBudget::for_inventory(limits());
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let _scan = budget.checkpoint(window.clone()).unwrap();
    assert!(
        budget.note_preopen_facts(
            old,
            PreopenEntry {
                facts: facts.clone(),
                stored_ns: 1_000,
            },
        ),
        "the first pass stores one pre-open entry"
    );
    assert_eq!(
        budget.preopen_facts_for(&new, 1_000),
        None,
        "a new birth under one stamp misses the old facts"
    );
    assert_eq!(
        budget.preopen_facts_for(&old, 1_000),
        Some(facts),
        "the old birth still hits"
    );
}

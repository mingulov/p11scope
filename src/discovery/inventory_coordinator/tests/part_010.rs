
/// Command a running driver's provider reload and stop it after
/// READY2: same files, fresh addresses, so pins held from an earlier
/// pass survive while decode cursors miss and scan fresh.
fn reload_and_stop_child(
    child: &mut crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild,
    cmd: &std::path::Path,
    ready2: &std::path::Path,
) {
    std::fs::write(cmd, b"reload\n").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !ready2.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "owned driver did not finish its provider reload"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    child.stop();
}

/// One scene pass before the fold: deep-scan gaps, module paths,
/// per-module decoded table counts, attempted file I/O and shared
/// pass work spent.
#[derive(Debug)]
struct CgroupTablePass {
    gaps: Vec<(u32, String, String)>,
    modules: Vec<String>,
    tables: Vec<(String, usize)>,
    attempted_io: Option<u64>,
    used_work: usize,
}

/// One cgroup transaction over an owned child that maps large-table
/// fixtures (and optionally loads a real provider), with the
/// production inventory budget.
struct CgroupTableScene {
    _dir: tempfile::TempDir,
    driver: std::path::PathBuf,
    children: Vec<crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild>,
    coordinator: Box<InventoryCoordinator<OsProcessSource>>,
}

impl CgroupTableScene {
    fn new(
        dir: tempfile::TempDir,
        mapped: &[std::path::PathBuf],
        provider: Option<&std::path::Path>,
    ) -> Self {
        let providers: Vec<&std::path::Path> = provider.into_iter().collect();
        Self::new_with_providers(dir, mapped, &providers)
    }

    fn new_with_providers(
        dir: tempfile::TempDir,
        mapped: &[std::path::PathBuf],
        providers: &[&std::path::Path],
    ) -> Self {
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let driver = gcc(
            dir.path(),
            "large-table-driver",
            &manifest.join("tests/fixtures/large-table-driver.c"),
            &["-O2", "-Wall", "-Wextra", "-Werror"],
            &["-ldl"],
        );
        let child =
            spawn_table_driver_multi(dir.path(), &driver, "large-table-ready", mapped, providers);
        std::fs::write(dir.path().join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
        let mut coordinator = Box::new(
            InventoryCoordinator::new(
                crate::scope::cgroup(dir.path()).unwrap(),
                HookRegistry::builtin(),
                vec![],
                vec![],
                OsProcessSource,
                RegistryLimits::default_limits(),
            )
            .unwrap(),
        );
        coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
        Self {
            _dir: dir,
            driver,
            children: vec![child],
            coordinator,
        }
    }

    /// Replace the cgroup membership with `count` fresh owned children
    /// that map only `mapped`. The earlier children stay owned and
    /// paused, so the next pass sees another file population while the
    /// carried facts still name the earlier one.
    fn remap_members(&mut self, mapped: &[std::path::PathBuf], count: usize) {
        let mut members = String::new();
        for index in 0..count {
            let child = spawn_table_driver(
                self._dir.path(),
                &self.driver,
                &format!("remapped-ready-{index}"),
                mapped,
                None,
            );
            members.push_str(&format!("{}\n", child.id()));
            self.children.push(child);
        }
        std::fs::write(self._dir.path().join("cgroup.procs"), members).unwrap();
    }

    /// Variant of [`new_with_providers`](Self::new_with_providers) whose
    /// child reloads its providers on command (same files, fresh
    /// addresses): returns the scene plus the reload command and
    /// READY2 paths. The child stops after READY1; the test resumes
    /// it, runs a roomy pass that pins, commands the reload, and stops
    /// it again before the small passes (pins hold, decode restarts).
    fn new_with_providers_reloadable(
        dir: tempfile::TempDir,
        mapped: &[std::path::PathBuf],
        providers: &[&std::path::Path],
    ) -> (Self, std::path::PathBuf, std::path::PathBuf) {
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let driver = gcc(
            dir.path(),
            "large-table-driver",
            &manifest.join("tests/fixtures/large-table-driver.c"),
            &["-O2", "-Wall", "-Wextra", "-Werror"],
            &["-ldl"],
        );
        let (child, cmd, ready2) = spawn_table_driver_reloadable(
            dir.path(),
            &driver,
            "large-table-ready",
            mapped,
            providers,
            "large-table-reload-cmd",
            "large-table-reload-ready",
        );
        std::fs::write(dir.path().join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
        let mut coordinator = Box::new(
            InventoryCoordinator::new(
                crate::scope::cgroup(dir.path()).unwrap(),
                HookRegistry::builtin(),
                vec![],
                vec![],
                OsProcessSource,
                RegistryLimits::default_limits(),
            )
            .unwrap(),
        );
        coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
        (
            Self {
                _dir: dir,
                driver,
                children: vec![child],
                coordinator,
            },
            cmd,
            ready2,
        )
    }

    /// One full collect/apply/commit transaction under the default
    /// walk limits; returns the collection's deep-scan gaps, module
    /// paths, decoded table counts and attempted file I/O before
    /// the fold.
    fn pass(&mut self) -> CgroupTablePass {
        self.pass_with_limits(CgroupWalkLimits::default())
    }

    /// One full collect/apply/commit transaction under `limits`.
    fn pass_with_limits(&mut self, limits: CgroupWalkLimits) -> CgroupTablePass {
        let collection = self
            .coordinator
            .cgroup_collector(
                CgroupWalkState::default(),
                limits,
                CollectionControl::new(None),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        let pass = CgroupTablePass {
            gaps: collection.member_gaps_for_test(),
            modules: collection.module_paths_for_test(),
            tables: collection.module_tables_for_test(),
            attempted_io: collection.attempted_io_bytes_for_test(),
            used_work: collection.used_work(),
        };
        self.coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        self.coordinator.commit_batch(false).unwrap();
        let _completion = self.coordinator.take_cgroup_completion().unwrap();
        pass
    }

    /// One full collect/apply/commit transaction whose pass budget
    /// carries a custom scan-window work ceiling (the production
    /// path always sizes the shared allowance; tests shrink the
    /// window to pin the window leg binding first).
    fn pass_with_window(&mut self, window_work: u64, limits: CgroupWalkLimits) -> CgroupTablePass {
        let collection = collect_with_window(
            &mut self.coordinator,
            CgroupWalkState::default(),
            limits,
            window_work,
        );
        let pass = CgroupTablePass {
            gaps: collection.member_gaps_for_test(),
            modules: collection.module_paths_for_test(),
            tables: collection.module_tables_for_test(),
            attempted_io: collection.attempted_io_bytes_for_test(),
            used_work: collection.used_work(),
        };
        self.coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        self.coordinator.commit_batch(false).unwrap();
        let _completion = self.coordinator.take_cgroup_completion().unwrap();
        pass
    }
}

/// Collect one cgroup pass whose scan budget carries a custom
/// scan-window work ceiling, building the request the coordinator's
/// collector would with the custom scan budget substituted. The
/// caller applies, commits and takes the completion.
fn collect_with_window(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    state: CgroupWalkState,
    limits: CgroupWalkLimits,
    window_work: u64,
) -> crate::inspect_system::inventory_cgroup::CgroupCollection {
    use crate::discovery::scan::{
        CaptureWorkBudget, DiscoveryPolicy, InventoryDiscoveryLimits, InventoryWindowLimits,
    };
    use crate::inspect_system::inventory_cgroup::CgroupCollectRequest;
    let Scope::Cgroup { dir, .. } = &coordinator.engine.inputs.scope else {
        panic!("cgroup scene requires a retained cgroup root");
    };
    let root = Arc::clone(dir);
    let DiscoveryPolicy::Inventory(work) = coordinator.engine.budget.policy() else {
        panic!("cgroup inventory requires the Inventory work policy");
    };
    let hints = coordinator.engine.inputs.module_hints.clone();
    let hooks = coordinator.engine.inputs.hooks.clone();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let count_manifests = coordinator.count_manifests.clone();
    let prearm_prior = coordinator.prearm_watch.prearm_prior;
    let window = InventoryWindowLimits::new(
        work.window.io_bytes,
        window_work,
        work.window.decoded_tables,
        work.window.decoded_entries,
        work.window.interfaces,
    )
    .expect("the test window keeps the run's non-zero ceilings");
    let shrunk = InventoryDiscoveryLimits::new(work.per_operation_bytes, window, work.retained())
        .expect("the test window keeps the run's byte ceiling");
    let carried = std::mem::take(&mut coordinator.cgroup_pass.cgroup_file_facts);
    let fence = coordinator.cgroup_pass.cgroup_fence.issue();
    let scan_budget = coordinator.collector_budget(
        CaptureWorkBudget::for_inventory(shrunk).with_retained_file_facts(carried),
        false,
    );
    let request = CgroupCollectRequest {
        round: Default::default(),
        root,
        fence,
        state,
        limits,
        control: CollectionControl::new(None),
        max_scan_pids: None,
        scan_budget,
        observer: None,
        count_manifests,
        prearm_prior,
        progress: scopekit_cgroup::walk::CollectionProgress::new(),
        scripted_member_gaps: Vec::new(),
        scripted_member_gaps_only: None,
    };
    crate::inspect_system::inventory_cgroup::collect(request, &hints, &hooks, policy)
}

/// Create empty placeholders for the fixture roles, order them by
/// inode, rename them to the role names in that order, then let `fill`
/// write each role's contents in place. ext4 hands out the lowest free
/// inode and reuses freed ones, so creation order cannot establish the
/// scan's object-key order; sorting the placeholders can. Renames,
/// truncating writes and `std::fs::copy` all keep the placeholder
/// inode, so the returned paths stay in scan order.
fn inode_ordered_role_paths(
    dir: &std::path::Path,
    names: &[&str],
    fill: impl FnOnce(&[std::path::PathBuf]),
) -> Vec<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let mut slots: Vec<_> = (0..names.len())
        .map(|index| {
            let path = dir.join(format!("fixture-slot-{index:03}"));
            std::fs::write(&path, b"").unwrap();
            path
        })
        .collect();
    slots.sort_by_key(|path| std::fs::metadata(path).unwrap().ino());
    let mut paths = Vec::with_capacity(names.len());
    for (slot, name) in slots.into_iter().zip(names) {
        let path = dir.join(name);
        std::fs::rename(&slot, &path).unwrap();
        paths.push(path);
    }
    fill(&paths);
    assert!(
        paths.windows(2).all(|pair| {
            let before = std::fs::metadata(&pair[0]).unwrap();
            let after = std::fs::metadata(&pair[1]).unwrap();
            before.dev() == after.dev() && before.ino() < after.ino()
        }),
        "the fixture roles keep the inode order the scan's object-key order uses"
    );
    paths
}

/// The reported gap twin: a pandoc-sized table object plus a
/// ghci-sized one exhaust the pass window, so a provider scanned
/// after them is refused. The next pass reuses the unchanged
/// file facts (same file identity and pin) and reaches the
/// provider with no I/O-ceiling gap.
#[test]
fn cgroup_passes_carry_large_table_facts_and_reach_a_later_provider() {
    let dir = tempfile::tempdir().unwrap();
    let roles = inode_ordered_role_paths(
        dir.path(),
        &["pandoc-sized.so", "ghci-like.so", "scoped-provider.so"],
        |roles| {
            write_dynsym_dynstr_elf(&roles[0], 11_497_776, 43_660_724);
            write_dynsym_dynstr_elf(&roles[1], 10_497_792, 20_000_000);
            let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let compiled = gcc(
                dir.path(),
                "scoped-provider-build.so",
                &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
                &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
                &[],
            );
            std::fs::copy(&compiled, &roles[2]).unwrap();
        },
    );
    let provider = &roles[2];
    let mut scene = CgroupTableScene::new(dir, &roles[..2], Some(provider));

    let first = scene.pass();
    assert!(
        first.gaps.iter().any(|(_, subject, reason)| {
            subject.contains("ghci-like")
                && reason.contains(crate::discovery::scan::IO_CEILING_REASON)
        }),
        "the first pass must exhaust its window on the large tables: {:?}",
        first.gaps
    );
    assert!(
        first.gaps.iter().any(|(_, subject, reason)| {
            subject.contains("scoped-provider")
                && reason.contains(crate::discovery::scan::IO_CEILING_REASON)
        }),
        "a provider after the large tables is refused in the first pass: {:?}",
        first.gaps
    );
    assert!(
        !first
            .modules
            .iter()
            .any(|path| path.contains("scoped-provider")),
        "the first pass cannot reach the provider: {:?}",
        first.modules
    );

    let second = scene.pass();
    let ceiling: Vec<_> = second
        .gaps
        .iter()
        .filter(|(_, _, reason)| reason.contains(crate::discovery::scan::IO_CEILING_REASON))
        .collect();
    assert!(
        ceiling.is_empty(),
        "pass 2 must reuse the unchanged large-table facts, not re-read them: {ceiling:?}"
    );
    assert!(
        second
            .modules
            .iter()
            .any(|path| path.contains("scoped-provider")),
        "pass 2 must find the provider placed after the large objects: {:?}",
        second.modules
    );
}

/// The haskoki twin: one member maps two 6 MiB-data objects ahead of
/// a real provider. Together they cost past one 1M-unit pass work
/// allowance, so the first pass must stop with resumable progress
/// named (never with terminal exhaustion) and the resumed passes
/// must converge on the provider placed after the large-data
/// objects. This pins resume, not fit: a pass allowance that
/// fits the whole member in one pass fails the first assertion.
#[test]
fn cgroup_pass_scans_haskoki_sized_data_and_reaches_its_provider() {
    const BIG_DATA_BYTES: usize = 6 << 20;
    const PASS_CAP: usize = 10;
    let dir = tempfile::tempdir().unwrap();
    let roles = inode_ordered_role_paths(
        dir.path(),
        &["big-data-a.so", "big-data-b.so", "scoped-provider.so"],
        |roles| {
            let first = gcc_big_data_fixture(dir.path(), "big-data-a-build.so", BIG_DATA_BYTES);
            std::fs::copy(&first, &roles[0]).unwrap();
            let second = gcc_big_data_fixture(dir.path(), "big-data-b-build.so", BIG_DATA_BYTES);
            std::fs::copy(&second, &roles[1]).unwrap();
            let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let compiled = gcc(
                dir.path(),
                "scoped-provider-build.so",
                &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
                &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
                &[],
            );
            std::fs::copy(&compiled, &roles[2]).unwrap();
        },
    );
    let mut scene = CgroupTableScene::new_with_providers(
        dir,
        &[],
        &[roles[0].as_path(), roles[1].as_path(), roles[2].as_path()],
    );

    // Thread the real walk continuation across passes, like the
    // driver threads it: every pass resumes where the last stopped.
    let mut state = CgroupWalkState::default();
    let (first, _) = continued_cgroup_pass(&mut scene, &mut state, CgroupWalkLimits::default());
    assert!(
        first
            .gaps
            .iter()
            .any(|(_, subject, _)| subject == "scan_in_progress"),
        "pass one must leave resumable progress at the 1M allowance: {first:?}"
    );
    assert!(
        scene.coordinator.live_scan_progress_gap().is_some(),
        "the carried progress is live after pass one"
    );
    assert!(
        first.used_work <= (1 << 20),
        "one pass never spends past its allowance: used {} units",
        first.used_work
    );
    let mut total_work = first.used_work;
    let mut passes = 1;
    let mut modules = first.modules.clone();
    let mut converged = false;
    while passes < PASS_CAP {
        let (report, _) =
            continued_cgroup_pass(&mut scene, &mut state, CgroupWalkLimits::default());
        total_work = total_work.saturating_add(report.used_work);
        passes += 1;
        modules = report.modules.clone();
        let busy = report.gaps.iter().any(|(_, subject, reason)| {
            subject == "scan_in_progress"
                || reason.contains(crate::discovery::scan::WORK_CEILING_REASON)
                || reason.contains(crate::discovery::scan::COLLECTION_STOP_REASON)
        });
        if !busy {
            converged = true;
            break;
        }
    }
    assert!(
        converged,
        "the resumed passes must converge to a clean view within {PASS_CAP} passes"
    );
    assert!(
        modules.iter().any(|path| path.contains("scoped-provider")),
        "the resumed passes must reach the provider placed after the large-data objects: {modules:?}"
    );
    assert!(
        total_work > (1 << 20),
        "the member must actually cost haskoki-class work (past one 1M allowance), \
             not skip the large data: spent {total_work} units over {passes} passes"
    );
    assert!(
        !has_terminal_work_exhaustion(&scene.coordinator),
        "no stale exhaustion verdict survives the converged passes: {:?}",
        scene.coordinator.registry().gaps()
    );
    assert!(
        scene.coordinator.live_scan_progress_gap().is_none(),
        "the converged terminal shows no in-progress gap"
    );
}

/// The table-last fixture self-check: under a roomy production pass
/// the provider's table decodes in one pass. This pins fixture
/// validity independently of resume: the resume twins below fail
/// because the pass allowance is small, never because the table
/// cannot decode.
#[test]
fn table_last_provider_fixture_decodes_in_a_roomy_pass() {
    let dir = tempfile::tempdir().unwrap();
    let provider = gcc_table_last_provider(dir.path(), "table-last.so", 1_600_000);
    let mut scene = CgroupTableScene::new_with_providers(dir, &[], &[provider.as_path()]);
    let first = scene.pass();
    let tables: usize = first
        .tables
        .iter()
        .filter(|(path, _)| path.contains("table-last"))
        .map(|(_, count)| count)
        .sum();
    assert_eq!(
        tables, 1,
        "a roomy pass must decode the table-last fixture's one table: {:?} {:?}",
        first.tables, first.gaps
    );
}

/// Resume twin, shared-walk leg: one member maps a table-last
/// provider whose decode costs ten times the pass walk allowance
/// (300K words against 30K units). Pass 0 runs roomy (decoding,
/// pinning and counting everything); the child then reloads its
/// providers (same files, fresh addresses: pins hold while decode
/// cursors miss) and the allowance shrinks. Early small passes
/// cannot reach the table; after enough passes the provider is found
/// again (its table re-decodes) and stays counted (its 68 endpoints
/// hold, pins retained), unfinished passes name their in-progress
/// gap, and the converged view shows no work-exhaustion gap. Pinning
/// (whole-file hashing against the same shared allowance) is why
/// the roomy first pass exists: a 10x file can never hash under a
/// 10x-small allowance, but it hashes once roomy and stays pinned.
/// The walk allowance binds here (the scan window stays roomy); the
/// companion twin binds the window leg.
#[test]
fn cgroup_passes_resume_a_provider_costing_ten_times_the_walk_allowance() {
    const ALLOWANCE: usize = 30_000;
    const BLOB_BYTES: usize = 2_400_000;
    const MAX_PASSES: usize = 15;
    let dir = tempfile::tempdir().unwrap();
    let provider = gcc_table_last_provider(dir.path(), "table-last.so", BLOB_BYTES);
    let (mut scene, cmd, ready2) =
        CgroupTableScene::new_with_providers_reloadable(dir, &[], &[provider.as_path()]);
    // Pass 0, roomy: the scene works end to end (found + counted).
    let roomy = scene.pass_with_limits(CgroupWalkLimits::default());
    assert!(
        roomy
            .tables
            .iter()
            .filter(|(path, _)| path.contains("table-last"))
            .map(|(_, count)| count)
            .sum::<usize>()
            > 0,
        "the roomy first pass must decode the provider: {roomy:?}"
    );
    assert_eq!(
        scene.coordinator.attach_set().len(),
        68,
        "the roomy first pass must count the provider's 68 slots"
    );
    // Reload: same files, fresh addresses. Pins hold; decode restarts.
    let pid = scene.children[0].id();
    cont_child(pid);
    reload_and_stop_child(&mut scene.children[0], &cmd, &ready2);
    let limits = CgroupWalkLimits {
        work_units: ALLOWANCE,
        ..CgroupWalkLimits::default()
    };
    let mut found_at = None;
    let mut saw_in_progress = false;
    for pass in 0..MAX_PASSES {
        let report = scene.pass_with_limits(limits.clone());
        let tables: usize = report
            .tables
            .iter()
            .filter(|(path, _)| path.contains("table-last"))
            .map(|(_, count)| count)
            .sum();
        if pass == 0 {
            assert_eq!(
                tables, 0,
                "the first small pass must not reach the table (else the 10x sizing is vacuous)"
            );
        }
        saw_in_progress |= report
            .gaps
            .iter()
            .any(|(_, subject, _)| subject == "scan_in_progress");
        assert_eq!(
            scene.coordinator.attach_set().len(),
            68,
            "counting holds while decode resumes (pass {pass})"
        );
        if tables > 0 {
            found_at = Some(pass);
            break;
        }
    }
    let found_at = found_at.expect(
        "the cgroup provider costing 10x the walk allowance must be found after enough passes",
    );
    assert!(
        found_at > 0,
        "the provider must be found by resuming across passes, not in the first pass"
    );
    assert!(
        saw_in_progress,
        "unfinished cgroup passes must name the scan_in_progress gap"
    );
    // Finding the table is not convergence (the interface sweep
    // costs a second full pass over the object, and pinning needs an
    // unstopped pass): further passes finish them, and only the
    // converged pass counts the endpoints.
    let mut converged = None;
    for _ in 0..12 {
        let report = scene.pass_with_limits(limits.clone());
        let busy = report.gaps.iter().any(|(_, subject, reason)| {
            subject == "scan_in_progress"
                || reason.contains(crate::discovery::scan::WORK_CEILING_REASON)
                || reason.contains(crate::discovery::scan::COLLECTION_STOP_REASON)
        });
        if !busy {
            converged = Some(report);
            break;
        }
    }
    let converged = converged.expect("resumed passes must converge to a clean view");
    for (_, subject, reason) in &converged.gaps {
        assert_ne!(
            subject, "scan_in_progress",
            "the converged pass must not still be in progress: {converged:?}"
        );
        assert!(
            !reason.contains(crate::discovery::scan::WORK_CEILING_REASON)
                && !reason.contains(crate::discovery::scan::COLLECTION_STOP_REASON),
            "the converged view must show no work-exhaustion gap: {converged:?}"
        );
    }
    assert_eq!(
        scene.coordinator.attach_set().len(),
        68,
        "the found provider's 68 slots must be counted as endpoints"
    );
}

/// Resume twin, scan-window leg: a table-last provider whose decode
/// costs ten times the scan window (300K words against 30K units)
/// while the walk allowance stays roomy, so the window work ceiling
/// (not the shared walk stop) is the per-pass bound the scan resumes
/// across. Pinning (whole-file hashing against the roomy walk
/// allowance) fits every pass, so no reload is needed: after enough
/// passes the provider is found and counted, unfinished passes name
/// their in-progress gap, and the converged view is clean.
#[test]
fn cgroup_passes_resume_when_the_scan_window_binds_first() {
    const ALLOWANCE: u64 = 30_000;
    const BLOB_BYTES: usize = 2_400_000;
    // A work-starved bracket clears its publication (flood contract),
    // so the table publishes only once a pass completes both sweeps
    // and the bracket inside the window (~28K words/pass over a
    // 300K-word object, then the interface sweep alike): bound for
    // full convergence, not first decode.
    const MAX_PASSES: usize = 30;
    let dir = tempfile::tempdir().unwrap();
    let provider = gcc_table_last_provider(dir.path(), "table-last.so", BLOB_BYTES);
    let mut scene = CgroupTableScene::new_with_providers(dir, &[], &[provider.as_path()]);
    let mut found_at = None;
    let mut saw_in_progress = false;
    for pass in 0..MAX_PASSES {
        let report = scene.pass_with_window(ALLOWANCE, CgroupWalkLimits::default());
        let tables: usize = report
            .tables
            .iter()
            .filter(|(path, _)| path.contains("table-last"))
            .map(|(_, count)| count)
            .sum();
        if pass == 0 {
            assert_eq!(
                tables, 0,
                "the first small pass must not reach the table (else the 10x sizing is vacuous)"
            );
        }
        saw_in_progress |= report
            .gaps
            .iter()
            .any(|(_, subject, _)| subject == "scan_in_progress");
        if tables > 0 {
            found_at = Some(pass);
            break;
        }
    }
    found_at.expect(
        "the cgroup provider costing 10x the window allowance must be found after enough passes",
    );
    assert!(
        saw_in_progress,
        "unfinished cgroup passes must name the scan_in_progress gap"
    );
    // Finding the table is not convergence (the interface sweep
    // costs a second full pass over the object, and pinning needs an
    // unstopped pass): further passes finish them, and only the
    // converged pass counts the endpoints.
    let mut converged = false;
    for _ in 0..12 {
        let report = scene.pass_with_window(ALLOWANCE, CgroupWalkLimits::default());
        let busy = report.gaps.iter().any(|(_, subject, reason)| {
            subject == "scan_in_progress"
                || reason.contains(crate::discovery::scan::WORK_CEILING_REASON)
                || reason.contains(crate::discovery::scan::COLLECTION_STOP_REASON)
        });
        if !busy {
            converged = true;
            break;
        }
    }
    assert!(converged, "resumed passes must converge to a clean view");
    assert_eq!(
        scene.coordinator.attach_set().len(),
        68,
        "the found provider's 68 slots must be counted as endpoints"
    );
}

/// One full collect/apply/commit transaction threading the real walk
/// continuation across passes (like the driver threads it), instead
/// of restarting every walk from a default state and discarding the
/// returned completion. Returns the pass report and the outcome.
fn continued_cgroup_pass(
    scene: &mut CgroupTableScene,
    state: &mut CgroupWalkState,
    limits: CgroupWalkLimits,
) -> (CgroupTablePass, ScopedCollectionOutcome) {
    let taken = std::mem::take(state);
    let collection = scene
        .coordinator
        .cgroup_collector(
            taken,
            limits,
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    let pass = CgroupTablePass {
        gaps: collection.member_gaps_for_test(),
        modules: collection.module_paths_for_test(),
        tables: collection.module_tables_for_test(),
        attempted_io: collection.attempted_io_bytes_for_test(),
        used_work: collection.used_work(),
    };
    scene
        .coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    scene.coordinator.commit_batch(false).unwrap();
    let completion = scene.coordinator.take_cgroup_completion().unwrap();
    *state = completion.state;
    (pass, completion.outcome)
}

/// Whether the coordinator's terminal registry history carries the
/// transaction-incomplete verdict with a work-exhaustion reason.
fn has_terminal_work_exhaustion(
    coordinator: &InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource>,
) -> bool {
    coordinator.registry().gaps().iter().any(|gap| {
        gap.subject == "cgroup scope transaction incomplete"
            && gap.reason.contains("shared work allowance exhausted")
    })
}

/// A work-stopped pass with genuine resumable progress projects
/// continuation, not terminal exhaustion: pass one (small decode
/// allowance, roomy walk) leaves the provider unfinished; pass two's
/// walk allowance is gone, so its transaction stops on shared work
/// with the carried progress intact. The commit must record no
/// terminal work-exhaustion verdict, and the live terminal gap must
/// name the in-progress resume state instead.
#[test]
fn partial_cgroup_pass_projects_continuation_not_terminal_exhaustion() {
    const ALLOWANCE: u64 = 30_000;
    const BLOB_BYTES: usize = 2_400_000;
    let dir = tempfile::tempdir().unwrap();
    let provider = gcc_table_last_provider(dir.path(), "table-last.so", BLOB_BYTES);
    let mut scene = CgroupTableScene::new_with_providers(dir, &[], &[provider.as_path()]);
    let mut state = CgroupWalkState::default();
    let (first, _) = continued_cgroup_pass_with_window(
        &mut scene,
        &mut state,
        CgroupWalkLimits::default(),
        ALLOWANCE,
    );
    assert!(
        first
            .gaps
            .iter()
            .any(|(_, subject, _)| subject == "scan_in_progress"),
        "pass one must leave resumable progress: {first:?}"
    );
    assert!(
        scene.coordinator.live_scan_progress_gap().is_some(),
        "the carried progress is live after pass one"
    );
    // Pass two: the walk allowance is gone before any member scans.
    let starved = CgroupWalkLimits {
        work_units: 0,
        ..CgroupWalkLimits::default()
    };
    let (_, outcome) = continued_cgroup_pass(&mut scene, &mut state, starved);
    assert_eq!(
        outcome,
        ScopedCollectionOutcome::Incomplete(
            crate::inspect_system::inventory_cgroup::ScopedCollectionGap::Membership(
                scopekit_cgroup::walk::CgroupIncomplete::WorkLimit
            )
        ),
        "pass two must stop on shared work (setup pin)"
    );
    assert!(
        !has_terminal_work_exhaustion(&scene.coordinator),
        "a work stop with resumable progress records no terminal exhaustion verdict: {:?}",
        scene.coordinator.registry().gaps()
    );
    assert!(
        scene.coordinator.live_scan_progress_gap().is_some(),
        "the live terminal gap still names the in-progress resume state"
    );
}

/// The converged successor of a work-stopped pass leaves no stale
/// exhaustion behind: after the walk allowance returns and the
/// resumed passes converge, the terminal history carries no
/// work-exhaustion verdict and no live in-progress gap remains.
#[test]
fn converged_cgroup_pass_leaves_no_stale_exhaustion_gap() {
    const ALLOWANCE: u64 = 30_000;
    const BLOB_BYTES: usize = 2_400_000;
    let dir = tempfile::tempdir().unwrap();
    let provider = gcc_table_last_provider(dir.path(), "table-last.so", BLOB_BYTES);
    let mut scene = CgroupTableScene::new_with_providers(dir, &[], &[provider.as_path()]);
    let mut state = CgroupWalkState::default();
    let _ = continued_cgroup_pass_with_window(
        &mut scene,
        &mut state,
        CgroupWalkLimits::default(),
        ALLOWANCE,
    );
    let starved = CgroupWalkLimits {
        work_units: 0,
        ..CgroupWalkLimits::default()
    };
    let _ = continued_cgroup_pass(&mut scene, &mut state, starved);
    let mut converged = false;
    for _ in 0..27 {
        let (report, _) = continued_cgroup_pass_with_window(
            &mut scene,
            &mut state,
            CgroupWalkLimits::default(),
            ALLOWANCE,
        );
        let busy = report.gaps.iter().any(|(_, subject, reason)| {
            subject == "scan_in_progress"
                || reason.contains(crate::discovery::scan::WORK_CEILING_REASON)
                || reason.contains(crate::discovery::scan::COLLECTION_STOP_REASON)
        });
        if !busy {
            converged = true;
            break;
        }
    }
    assert!(
        converged,
        "the resumed passes must converge to a clean view"
    );
    assert_eq!(
        scene.coordinator.attach_set().len(),
        68,
        "the found provider's 68 slots must be counted as endpoints"
    );
    assert!(
        !has_terminal_work_exhaustion(&scene.coordinator),
        "no stale exhaustion verdict survives the converged pass: {:?}",
        scene.coordinator.registry().gaps()
    );
    assert!(
        scene.coordinator.live_scan_progress_gap().is_none(),
        "the converged terminal shows no in-progress gap"
    );
}

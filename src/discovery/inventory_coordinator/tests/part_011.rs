
/// While a worker owns the carried bundle, the last valid progress
/// summary stays live: taking the next job must not empty the
/// terminal progress source, so a stop that discards that job still
/// reports the previously committed progress.
#[test]
fn discarded_worker_keeps_the_last_progress_summary() {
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
    assert!(
        scene.coordinator.live_scan_progress_gap().is_some(),
        "pass one must leave live progress (setup pin)"
    );
    // The next job takes the bundle into the worker; the stop
    // discards it before apply, so the coordinator never takes it back.
    let taken = std::mem::take(&mut state);
    let _job = scene
        .coordinator
        .cgroup_collector(
            taken,
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap();
    assert!(
        scene.coordinator.live_scan_progress_gap().is_some(),
        "the last valid progress summary stays live while the worker owns the bundle"
    );
}

/// A work stop with no resumable progress keeps its raw refusal: a
/// pass that never scanned anything records the terminal
/// work-exhaustion verdict verbatim instead of translating it into a
/// continuation that names nothing.
#[test]
fn work_stop_without_progress_keeps_its_raw_refusal() {
    const BLOB_BYTES: usize = 2_400_000;
    let dir = tempfile::tempdir().unwrap();
    let provider = gcc_table_last_provider(dir.path(), "table-last.so", BLOB_BYTES);
    let mut scene = CgroupTableScene::new_with_providers(dir, &[], &[provider.as_path()]);
    let mut state = CgroupWalkState::default();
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
        "the walk must stop on shared work (setup pin)"
    );
    assert!(
        has_terminal_work_exhaustion(&scene.coordinator),
        "a non-resumable stall keeps its raw work refusal: {:?}",
        scene.coordinator.registry().gaps()
    );
    assert!(
        scene.coordinator.live_scan_progress_gap().is_none(),
        "nothing resumable means no live progress gap"
    );
}

/// The cold cgroup twin: no roomy pre-pass admits anything first —
/// the scan window binds at 10x while the walk (pinning) allowance
/// stays roomy, so the large provider first enters after resumption.
/// Drives the real walk continuation across passes, asserts the
/// provider cursor's advancing offsets and the rendered done/total
/// pass by pass, then its identity, admitted slots and endpoint
/// count on the converged pass.
#[test]
fn cold_cgroup_provider_enters_after_resumption_with_offsets_and_counts() {
    use std::os::unix::fs::MetadataExt as _;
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
    let provider_inode = std::fs::metadata(&provider).unwrap().ino();
    let mut scene = CgroupTableScene::new_with_providers(dir, &[], &[provider.as_path()]);
    assert_eq!(
        scene.coordinator.attach_set().len(),
        0,
        "cold: nothing is admitted before the first small pass"
    );
    let mut state = CgroupWalkState::default();
    let frontier_of = |scene: &CgroupTableScene| {
        scene
            .coordinator
            .cgroup_pass.cgroup_file_facts
            .decode_cursors_for_test()
            .into_iter()
            .find(|(key, _)| key.file.inode == provider_inode)
            .map(|(_, cursor)| {
                (
                    cursor.tables.snapshot,
                    cursor.tables.word,
                    cursor.interfaces.snapshot,
                    cursor.interfaces.word,
                    cursor.complete,
                )
            })
    };
    let mut found_at = None;
    let mut saw_in_progress = false;
    let mut advances = 0u32;
    let mut last: Option<(usize, u64)> = None;
    for pass in 0..MAX_PASSES {
        let (report, _) = continued_cgroup_pass_with_window(
            &mut scene,
            &mut state,
            CgroupWalkLimits::default(),
            ALLOWANCE,
        );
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
        let frontier = frontier_of(&scene).expect("every pass records the provider's cursor");
        if let Some(previous) = last {
            assert!(
                (frontier.0, frontier.1) >= (previous.0, previous.1),
                "the table frontier never moves backward (pass {pass})"
            );
            if (frontier.0, frontier.1) > (previous.0, previous.1) {
                advances += 1;
            }
        }
        last = Some((frontier.0, frontier.1));
        saw_in_progress |= report.gaps.iter().any(|(_, subject, reason)| {
            subject == "scan_in_progress" && reason.contains("objects finished")
        });
        if tables > 0 {
            found_at = Some(pass);
            break;
        }
    }
    let found_at = found_at.expect(
        "the cold cgroup provider costing 10x the window allowance must be found after enough passes",
    );
    assert!(
        found_at > 0,
        "the provider must be found by resuming across passes, not in the first pass"
    );
    assert!(
        advances > 0,
        "the provider cursor must advance across passes"
    );
    assert!(
        saw_in_progress,
        "unfinished cgroup passes must name the scan_in_progress gap with done/total"
    );
    let mut converged = false;
    for _ in 0..12 {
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
    assert!(converged, "resumed passes must converge to a clean view");
    assert_eq!(
        scene.coordinator.attach_set().len(),
        68,
        "the found provider's 68 slots must be counted as endpoints"
    );
    let mut offsets: Vec<u64> = scene
        .coordinator
        .attach_set()
        .endpoints()
        .map(|endpoint| endpoint.file_offset)
        .collect();
    offsets.sort_unstable();
    offsets.dedup();
    assert_eq!(
        offsets.len(),
        68,
        "the 68 admitted slots name distinct file offsets"
    );
}

/// Continued pass variant whose scan budget carries a custom
/// scan-window work ceiling (see `collect_with_window`).
fn continued_cgroup_pass_with_window(
    scene: &mut CgroupTableScene,
    state: &mut CgroupWalkState,
    limits: CgroupWalkLimits,
    window_work: u64,
) -> (CgroupTablePass, ScopedCollectionOutcome) {
    let taken = std::mem::take(state);
    let collection = collect_with_window(&mut scene.coordinator, taken, limits, window_work);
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

/// The changed-file twin: pass 1 caches the changed file's facts,
/// the file is rewritten in place under the same inode, and pass 2
/// must miss on the changed pin and read the new bytes (the file
/// now exports the provider hook). A stale cache hit would keep
/// reporting the old, hook-less facts.
#[test]
fn cgroup_passes_re_read_a_changed_file() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let roles = inode_ordered_role_paths(
        dir.path(),
        &["changed-table.so", "pandoc-sized.so", "ghci-like.so"],
        |roles| {
            write_dynsym_dynstr_elf(&roles[0], 24, 64);
            write_dynsym_dynstr_elf(&roles[1], 11_497_776, 43_660_724);
            write_dynsym_dynstr_elf(&roles[2], 10_497_792, 20_000_000);
        },
    );
    let changed = roles[0].clone();
    let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let provider = gcc(
        dir.path(),
        "scoped-provider.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let mut scene = CgroupTableScene::new(dir, &roles, None);

    let first = scene.pass();
    assert!(
        !first
            .modules
            .iter()
            .any(|path| path.contains("changed-table")),
        "the initial changed-table file exports no hook: {:?}",
        first.modules
    );

    // Rewrite in place: the same inode keeps the maps identity, a new
    // size and ctime move the pin.
    let original = std::fs::metadata(&changed).unwrap().ino();
    std::fs::copy(&provider, &changed).unwrap();
    assert_eq!(
        std::fs::metadata(&changed).unwrap().ino(),
        original,
        "the rewritten fixture must keep its inode"
    );

    let second = scene.pass();
    let ceiling: Vec<_> = second
        .gaps
        .iter()
        .filter(|(_, _, reason)| reason.contains(crate::discovery::scan::IO_CEILING_REASON))
        .collect();
    assert!(
        ceiling.is_empty(),
        "pass 2 re-reads only the changed file, not the cached large tables: {ceiling:?}"
    );
    assert!(
        second
            .modules
            .iter()
            .any(|path| path.contains("changed-table")),
        "the changed pin must invalidate the cache and re-read the new provider bytes: {:?}",
        second.modules
    );
}

/// Past the 128-entry carried ceiling: the first pass fills the export
/// map with a 130-file population whose large table object sorts last.
/// A restart-shaped second pass maps that one 40 MiB object from two
/// fresh members, so the first member's insertion must reclaim a dead
/// carried entry for the second member's lookup to be a zero-read hit.
/// Without reclamation the second member re-reads 40 MiB, exhausts the
/// 64 MiB pass window and names an I/O-ceiling gap.
#[test]
fn cgroup_passes_reclaim_a_full_carry_after_more_than_128_files() {
    let dir = tempfile::tempdir().unwrap();
    let names: Vec<String> = (0..129)
        .map(|index| format!("small-{index:03}.so"))
        .chain(std::iter::once("large-table.so".to_string()))
        .collect();
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let roles = inode_ordered_role_paths(dir.path(), &name_refs, |roles| {
        for small in &roles[..129] {
            std::fs::copy("/bin/sh", small).unwrap();
        }
        write_dynsym_dynstr_elf(&roles[129], 20_000_016, 20_000_000);
    });
    let large = roles[129].clone();
    let mut scene = CgroupTableScene::new(dir, &roles, None);

    let first = scene.pass();
    let first_ceiling: Vec<_> = first
        .gaps
        .iter()
        .filter(|(_, _, reason)| reason.contains(crate::discovery::scan::IO_CEILING_REASON))
        .collect();
    assert!(
        first_ceiling.is_empty(),
        "the first pass fits its window while filling the carried cache: {first_ceiling:?}"
    );
    let carried = scene.coordinator.cgroup_pass.cgroup_file_facts.counts();
    assert_eq!(
        carried.export, 128,
        "the first pass fills the carried export map to its 128-entry ceiling: {carried:?}"
    );
    assert!(
        carried.bytes <= 16 << 20,
        "carried bytes stay within their 16 MiB ceiling: {carried:?}"
    );

    scene.remap_members(std::slice::from_ref(&large), 2);
    let second = scene.pass();
    let second_io = second
        .attempted_io
        .expect("the second pass ran a collection budget");
    let second_ceiling: Vec<_> = second
        .gaps
        .iter()
        .filter(|(_, _, reason)| reason.contains(crate::discovery::scan::IO_CEILING_REASON))
        .collect();
    assert!(
        second_ceiling.is_empty(),
        "the second pass must reclaim dead carried entries instead of re-reading: {second_ceiling:?}"
    );
    assert!(
        second_io > 40_000_000,
        "the second pass read the large table's 40,000,016-byte dynamic \
             spans: {second_io} attempted bytes"
    );
    assert!(
        second_io < crate::discovery::scan::INVENTORY_WINDOW_IO_BYTES,
        "the second member reused the first member's facts instead of \
             re-reading the table: {second_io} attempted bytes"
    );
}

/// The cgroup commit feeds the no-manifest scan seal: with a seal
/// requested, the absorbed lowering's scan modules stash as the
/// mint's sources, exactly like the legacy `absorb_lowering`.
/// Without the stash the cgroup seal would mint over a stale
/// snapshot and never seat.
#[test]
fn cgroup_commit_stashes_scan_mint_sources_when_requested() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    coordinator.note_scan_mint_requested();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    let _completion = coordinator.take_cgroup_completion().unwrap();
    assert!(
        coordinator.scan_mint.scan_mint_sources.is_some(),
        "the cgroup commit stashes this pass's scan modules for the seal mint"
    );
}

/// Cgroup twin of the stale-stash class: after a scan that found the
/// provider, an incomplete scan that never reached it and then an
/// empty scope each replace the stash with an empty, fresh list, so
/// the settle peek mints no subset (a failed peek) instead of the
/// older scan's provider; a pass that stashes nothing is not fresh.
#[test]
fn cgroup_incomplete_or_empty_scan_never_keeps_the_departed_provider() {
    let (fixture, child, mut coordinator) = cgroup_provider_scene();
    coordinator.note_scan_mint_requested();
    let pid = child.id();
    let mut state = CgroupWalkState::default();
    let mut pass = |coordinator: &mut InventoryCoordinator<OsProcessSource>,
                    members: String,
                    limits: CgroupWalkLimits,
                    n: u64| {
        std::fs::write(fixture.path().join("cgroup.procs"), members).unwrap();
        let collection = coordinator
            .cgroup_collector(
                std::mem::take(&mut state),
                limits,
                CollectionControl::new(None),
                Some(1),
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        coordinator
            .apply_cgroup_collection(collection, 1_000 + n)
            .unwrap();
        coordinator.commit_batch(false).unwrap();
        let completion = coordinator.take_cgroup_completion().unwrap();
        state = completion.state;
        completion.outcome
    };
    pass(
        &mut coordinator,
        format!("{pid}\n"),
        CgroupWalkLimits::default(),
        0,
    );
    assert!(
        !coordinator.scan_mint_scan_is_empty(),
        "the first scan stashes the provider"
    );
    assert!(coordinator.take_scan_mint_fresh());
    assert!(
        !coordinator.take_scan_mint_fresh(),
        "a stash counts as fresh once"
    );
    // Incomplete: one member per pass, and the first is not the child.
    let outcome = pass(
        &mut coordinator,
        format!("4000000000\n{pid}\n"),
        CgroupWalkLimits {
            members: 1,
            ..CgroupWalkLimits::default()
        },
        1,
    );
    assert_ne!(outcome, ScopedCollectionOutcome::Complete);
    assert!(
        coordinator.scan_mint_scan_is_empty(),
        "an incomplete scan that reached no provider replaces the stash"
    );
    assert!(coordinator.take_scan_mint_fresh());
    assert!(
        coordinator.peek_scan_semantic_subset().subset.is_none(),
        "the departed provider never mints from the older scan"
    );
    pass(
        &mut coordinator,
        String::new(),
        CgroupWalkLimits::default(),
        2,
    );
    assert!(
        coordinator.scan_mint_scan_is_empty(),
        "an empty scope replaces the stash"
    );
    assert!(coordinator.take_scan_mint_fresh());
    assert!(coordinator.peek_scan_semantic_subset().subset.is_none());
}

/// Twin: with no seal requested the cgroup commit stashes
/// nothing, like the legacy path (the stash's pins must not
/// outlive broad admission for providers it never took).
#[test]
fn cgroup_commit_stashes_no_scan_mint_sources_without_request() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    let _completion = coordinator.take_cgroup_completion().unwrap();
    assert!(
        coordinator.scan_mint.scan_mint_sources.is_none(),
        "with no seal requested the cgroup commit stashes nothing"
    );
}

#[test]
fn scoped_driver_child_inherits_no_observer_fds() {
    // Anti-wedge regression: a SIGSTOPped fixture orphaned by an
    // aborted run must hold no observer fd — notably the
    // cargo-lane lock, which flock(1) holds without CLOEXEC by
    // design and which an inheriting orphan wedges via the shared
    // open file description. The twin holds two marker fds with
    // CLOEXEC cleared (mimicking the lock fd) across the real
    // spawn, then asserts the stopped child's table carries
    // neither file. Fails pre-fix with both markers inherited.
    use std::os::fd::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let provider = gcc(
        dir.path(),
        "scoped-provider.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    gcc(
        dir.path(),
        "scoped-driver",
        &manifest.join("tests/fixtures/catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let held_a = std::fs::File::open(&provider).unwrap();
    let held_b = std::fs::File::open(dir.path().join("scoped-driver")).unwrap();
    let mut markers = Vec::new();
    for held in [&held_a, &held_b] {
        let fd = held.as_raw_fd();
        assert!(fd >= 3, "markers stand past stdio");
        // SAFETY: fd names our own open marker; clearing CLOEXEC
        // mimics flock(1)'s lock fd across exec.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        markers.push(std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap());
    }
    let ready = dir.path().join("ready");
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::spawn_stopped(
            std::process::Command::new(dir.path().join("scoped-driver"))
                .arg("--ready")
                .arg(&ready)
                .arg("--call")
                .arg(&provider)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null()),
            |pid| {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !ready.exists() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "owned provider child did not finish startup"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                // SAFETY: pid names the child retained by spawn_stopped.
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
            },
        );
    // A stopped child still answers /proc: compare file targets,
    // never bare numbers (the child's own fds may reuse them).
    let mut leaked = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{}/fd", child.id())).unwrap() {
        let target = std::fs::read_link(entry.unwrap().path()).unwrap();
        if markers.contains(&target) {
            leaked.push(target);
        }
    }
    assert!(
        leaked.is_empty(),
        "the fixture inherits no observer fds, leaked: {leaked:?}"
    );
}

/// (marker_min, lowered_soft) for the lowered-limit twins: a high
/// marker placed above the lowered soft limit, derived from the
/// current limit so the twins run wherever the suite runs (the
/// typical soft limit is 1024, giving marker 512 under limit 256).
fn lowered_limit_pair() -> (libc::c_int, libc::rlim_t) {
    let current = crate::test_support::isolation::FdLimitGuard::current();
    assert!(
        current.rlim_cur >= 48,
        "the suite needs headroom above a lowered fd limit"
    );
    let marker = current.rlim_cur.saturating_sub(8).min(512) as libc::c_int;
    (marker, marker as libc::rlim_t / 2)
}

/// Duplicates `file` onto a descriptor at or above `min_fd` with
/// CLOEXEC cleared (mimicking flock(1)'s lock fd). Must run
/// BEFORE the soft limit drops: new fds cannot be created above
/// it, while existing ones survive the lowering — the gap under
/// test.
fn dup_high_marker(file: &std::fs::File, min_fd: libc::c_int) -> std::os::fd::OwnedFd {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: fcntl names our own open marker and returns a fresh
    // owned fd, which FromRawFd then owns exactly once.
    let high = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, min_fd) };
    assert!(
        high >= min_fd,
        "the marker must sit above the lowered soft limit"
    );
    assert_eq!(unsafe { libc::fcntl(high, libc::F_SETFD, 0) }, 0);
    unsafe { std::os::fd::OwnedFd::from_raw_fd(high) }
}

#[test]
fn rust_spawn_scrubs_fds_above_lowered_limit() {
    // The limit is of the whole process: other tests would fail to open files.
    const TEST: &str = "discovery::engine::inventory_coordinator::tests::rust_spawn_scrubs_fds_above_lowered_limit";
    if !crate::test_support::isolation::enter(TEST, "fd-limit-rust") {
        return;
    }
    // Lowered-limit twin for the Rust pre-exec scrub: a marker fd
    // opened BEFORE the soft limit drops survives the lowering,
    // and an rlimit-bounded sweep then misses it. The shell
    // fixture performs no scrub of its own, so only
    // OwnedStoppedChild::harden_spawn stands between the marker
    // and the child. Fails pre-fix with the marker inherited.
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    use std::os::fd::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let probe = dir.path().join("high-marker");
    std::fs::write(&probe, b"marker").unwrap();
    let held = std::fs::File::open(&probe).unwrap();
    let (marker_min, lowered) = lowered_limit_pair();
    let high = dup_high_marker(&held, marker_min);
    let target = std::fs::read_link(format!("/proc/self/fd/{}", high.as_raw_fd())).unwrap();
    let mut limit = crate::test_support::isolation::FdLimitGuard::lower_soft(lowered);
    // The child's table is fixed at spawn, so the suite's limit
    // is restored inside the handshake.
    let child = OwnedStoppedChild::spawn_stopped(
        std::process::Command::new("/bin/sh")
            .args(["-c", "kill -STOP $$; exit 99"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()),
        |_pid| limit.restore(),
    );
    drop(limit);
    // A stopped child still answers /proc: compare file targets,
    // never bare numbers (the child's own fds may reuse them).
    let mut leaked = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{}/fd", child.id())).unwrap() {
        if std::fs::read_link(entry.unwrap().path()).unwrap() == target {
            leaked.push(target.clone());
        }
    }
    assert!(
        leaked.is_empty(),
        "high marker fd leaked past the Rust scrub: {leaked:?}"
    );
}

#[test]
fn catalog_driver_scrubs_fds_above_lowered_limit() {
    // The limit is of the whole process: other tests would fail to open files.
    const TEST: &str = "discovery::engine::inventory_coordinator::tests::catalog_driver_scrubs_fds_above_lowered_limit";
    if !crate::test_support::isolation::enter(TEST, "fd-limit-driver") {
        return;
    }
    // Lowered-limit twin for the C startup scrub: the driver is
    // spawned WITHOUT the Rust hardening, so only its own live
    // table sweep stands between the high marker and the fixture.
    // Fails pre-fix with the marker inherited.
    use std::os::fd::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let (provider, driver) = build_scoped_pair(dir.path());
    let probe = dir.path().join("high-marker");
    std::fs::write(&probe, b"marker").unwrap();
    let held = std::fs::File::open(&probe).unwrap();
    let (marker_min, lowered) = lowered_limit_pair();
    let high = dup_high_marker(&held, marker_min);
    let target = std::fs::read_link(format!("/proc/self/fd/{}", high.as_raw_fd())).unwrap();
    let ready = dir.path().join("ready");
    let mut limit = crate::test_support::isolation::FdLimitGuard::lower_soft(lowered);
    // The driver inherits the lowered limit at fork; restoring
    // the suite's limit right after spawn cannot reopen what its
    // startup sweep already decided.
    let child = std::process::Command::new(&driver)
        .arg("--ready")
        .arg(&ready)
        .arg("--call")
        .arg(&provider)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    limit.restore();
    let child = ChildReaper(child);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !ready.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "unhardened driver did not finish startup"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    // The ready file appears at fopen, so the running driver may
    // still be closing it while its table is listed: an fd gone
    // before readlink is not the inherited marker.
    let mut leaked = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{}/fd", child.0.id())).unwrap() {
        match std::fs::read_link(entry.unwrap().path()) {
            Ok(found) if found == target => leaked.push(target.clone()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("cannot read the driver's fd table: {error}"),
        }
    }
    assert!(
        leaked.is_empty(),
        "high marker fd leaked past the C scrub: {leaked:?}"
    );
}

/// Builds the scoped provider/driver pair for the orphan-policy twins.
fn build_scoped_pair(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let provider = gcc(
        dir,
        "scoped-provider.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let driver = gcc(
        dir,
        "scoped-driver",
        &manifest.join("tests/fixtures/catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    (provider, driver)
}

/// Builds the isolated orphan reaper for the orphan-policy twins.
fn build_orphan_reaper(dir: &std::path::Path) -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    gcc(
        dir,
        "orphan-reaper",
        &manifest.join("tests/fixtures/orphan-reaper.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &[],
    )
}

/// Choreographed abortable observer: records its own pid, spawns
/// the driver, records the driver pid, waits for readiness,
/// optionally SIGSTOPs it, stages the sync file, then waits for
/// the twin's release before exiting.
/// Positional args: driver ready provider pidfile sync go log
/// owned(1/0) dostop(1/0) shellpid. Owned drivers get
/// `--die-with-parent $$` so the shell is their expected owner. The
/// bounded waits and the short driver sleep keep a failed twin from
/// leaking sleepers.
const ORPHAN_CHOREOGRAPHY: &str = r#"
DRIVER=$1; READY=$2; PROVIDER=$3; PIDFILE=$4; SYNC=$5; GO=$6; LOG=$7; OWNED=$8; DOSTOP=$9; SHELLPID=${10}
echo $$ > "$SHELLPID"
if [ "$OWNED" = 1 ]; then
  "$DRIVER" --die-with-parent $$ --sleep 60 --ready "$READY" --call "$PROVIDER" </dev/null >"$LOG" 2>&1 &
else
  "$DRIVER" --sleep 60 --ready "$READY" --call "$PROVIDER" </dev/null >"$LOG" 2>&1 &
fi
DPID=$!
echo "$DPID" > "$PIDFILE"
i=0
while [ ! -f "$READY" ]; do
  i=$((i + 1))
  if [ "$i" -gt 100 ]; then echo "driver never ready" >&2; exit 3; fi
  sleep 0.1
done
if [ "$DOSTOP" = 1 ]; then kill -STOP "$DPID"; fi
touch "$SYNC"
i=0
while [ ! -f "$GO" ]; do
  i=$((i + 1))
  if [ "$i" -gt 600 ]; then echo "twin never released the observer" >&2; exit 4; fi
  sleep 0.05
done
exit 0
"#;

/// Single-letter state from /proc/<pid>/status; None once reaped.
/// Unlike kill(pid, 0) — which answers for zombies — this tells a
/// lingering zombie (Z) apart from survival (R/S/T) and death.
fn proc_state(pid: u32) -> Option<char> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            return rest.split_whitespace().next()?.chars().next();
        }
    }
    None
}

/// Parent pid from /proc/<pid>/stat; None once reaped.
fn proc_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = stat.rsplit_once(')')?.1;
    after.split_whitespace().nth(1)?.parse().ok()
}

/// A choreographed observer run under the isolated helper reaper:
/// the reaper (the twin's direct child) adopts and reaps the
/// orphaned driver, so disappearance never depends on PID 1 or an
/// unrelated subreaper.
struct OrphanTwin {
    reaper: ChildReaper,
    pidfile: PathBuf,
    sync: PathBuf,
    go: PathBuf,
    log: PathBuf,
    shell: PathBuf,
    reaped: PathBuf,
    reaper_log: PathBuf,
}

/// Spawns the choreographed observer under the helper reaper.
fn spawn_orphan_observer(
    dir: &std::path::Path,
    reaper: &std::path::Path,
    driver: &std::path::Path,
    provider: &std::path::Path,
    owned: &str,
    dostop: &str,
) -> OrphanTwin {
    let ready = dir.join("ready");
    let pidfile = dir.join("driver.pid");
    let sync = dir.join("sync");
    let go = dir.join("go");
    let log = dir.join("driver.log");
    let shell = dir.join("shell.pid");
    let reaped = dir.join("reaped");
    let reaper_log = dir.join("reaper.log");
    let reaper_stderr = std::fs::File::create(&reaper_log).unwrap();
    let child = std::process::Command::new(reaper)
        .arg(&pidfile)
        .arg(&reaped)
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(ORPHAN_CHOREOGRAPHY)
        .arg("orphan-observer")
        .arg(driver)
        .arg(&ready)
        .arg(provider)
        .arg(&pidfile)
        .arg(&sync)
        .arg(&go)
        .arg(&log)
        .arg(owned)
        .arg(dostop)
        .arg(&shell)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(reaper_stderr))
        .die_with_parent()
        .spawn()
        .unwrap();
    OrphanTwin {
        reaper: ChildReaper(child),
        pidfile,
        sync,
        go,
        log,
        shell,
        reaped,
        reaper_log,
    }
}

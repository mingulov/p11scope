
/// A settled recovery for a live caller drops with that caller's
/// pid: the tombstone survives the keep window for the live task.
#[test]
fn settled_recovery_drops_with_its_live_caller_pid() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    let endpoint = native.scene.delta.endpoints[0].id;
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Bound {
            caller,
            module: ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7000), None),
            endpoint,
            base: 5,
            staged: 5,
            staged_ns: at,
            base_since: at,
        },
    );
    let recovery = PairRecovery::scripted(caller, 0, ModuleId(3));
    native.scene.coordinator.recovery.recovery_order.push(key);
    native
        .scene
        .coordinator
        .settle_pair_recovery(key, recovery, None, None);
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Dropped {
                base: 5,
                pid: 7,
                ..
            })
        ),
        "the settle drops with the live caller's pid"
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "the settled live caller's tombstone survives the drain"
    );
}

/// A caller fold drops its live pair targets with the folded
/// caller's record pid: the pid plumbing resolves the record.
#[test]
fn caller_fold_drops_pair_targets_with_the_record_pid() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    let endpoint = native.scene.delta.endpoints[0].id;
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Bound {
            caller,
            module: ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7001), None),
            endpoint,
            base: 5,
            staged: 5,
            staged_ns: at,
            base_since: at,
        },
    );
    let mut work = PairFoldWork {
        targets: HashMap::from([(caller, vec![key])]),
        recoveries: HashMap::new(),
        order_pos: HashMap::new(),
    };
    native
        .scene
        .coordinator
        .drop_caller_pairs_for_fold(caller, &mut work);
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Dropped {
                base: 5,
                pid: 7,
                ..
            })
        ),
        "the fold drops with the record pid"
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "the folded record's live tombstone survives the drain"
    );
}

/// Resolution source (b): the coordinator exposes the
/// scan-learned exe identities of admitted callers by their
/// maps-domain `(dev, ino)`, probing each distinct path once per
/// capture through the sticky cache. A caller whose path probes
/// nothing (a placeholder or a deleted binary) contributes
/// nothing.
#[test]
fn scan_learned_exe_map_names_admitted_callers() {
    let dir = tempfile::tempdir().unwrap();
    let (path, dev, ino) = staged_tool(&dir, "tool-a");
    let (mut native, _) = NativeScene::new();
    native.scene.source.spawn(9, 900);
    native.scene.source.exec(9, 101, path.to_str().unwrap());
    native
        .scene
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let map = native.scene.coordinator.scan_learned_exe_map();
    assert_eq!(
        map.get(&scopekit_identity::KernelExeId::from_record(dev, ino)),
        Some(&path.to_string_lossy().into_owned()),
        "the admitted caller's probed maps identity is exposed: {map:?}"
    );
    assert_eq!(
        map.len(),
        1,
        "the default caller's placeholder path probes nothing: {map:?}"
    );
}

/// The learned-path probe runs once per distinct caller path no
/// matter how many backfills rebuild the map: two callers
/// sharing one binary probe it once, a second build probes
/// nothing new, and a caller admitted later probes only its own
/// path.
#[test]
fn exe_probe_cache_probes_each_path_once() {
    use std::cell::RefCell;
    let dir = tempfile::tempdir().unwrap();
    let (path_a, _, _) = staged_tool(&dir, "tool-a");
    let (path_b, _, _) = staged_tool(&dir, "tool-b");
    let (path_c, _, _) = staged_tool(&dir, "tool-c");
    let pair_of = |path: &std::path::PathBuf| {
        let sum = path
            .to_string_lossy()
            .bytes()
            .fold(0u64, |sum, byte| sum.wrapping_add(u64::from(byte)));
        scopekit_identity::KernelExeId::from_record(sum, 7)
    };
    let (mut native, _) = NativeScene::new();
    for (pid, path) in [(9u32, &path_a), (10, &path_a), (11, &path_b)] {
        native.scene.source.spawn(pid, 100);
        native.scene.source.exec(pid, 101, path.to_str().unwrap());
        native
            .scene
            .coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, 100)
            .unwrap();
    }
    let counts: RefCell<HashMap<String, usize>> = RefCell::new(HashMap::new());
    let probe = |path: &str| {
        *counts.borrow_mut().entry(path.to_string()).or_default() += 1;
        Some(pair_of(&PathBuf::from(path)))
    };
    let mut cache = HashMap::new();
    let build = |native: &NativeScene,
                 cache: &mut HashMap<String, Option<scopekit_identity::KernelExeId>>,
                 probe: &dyn Fn(&str) -> Option<scopekit_identity::KernelExeId>| {
        InventoryCoordinator::scan_exe_identities_cached(
            &native.scene.coordinator.adapter,
            cache,
            probe,
        )
    };
    let first = build(&native, &mut cache, &probe);
    assert_eq!(
        first.get(&pair_of(&path_a)),
        Some(&path_a.to_string_lossy().into_owned())
    );
    assert_eq!(
        first.get(&pair_of(&path_b)),
        Some(&path_b.to_string_lossy().into_owned())
    );
    native.scene.source.spawn(12, 100);
    native.scene.source.exec(12, 101, path_c.to_str().unwrap());
    native
        .scene
        .coordinator
        .adapter
        .admit(12, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let second = build(&native, &mut cache, &probe);
    assert_eq!(
        second.get(&pair_of(&path_c)),
        Some(&path_c.to_string_lossy().into_owned()),
        "a caller admitted later joins the map: {second:?}"
    );
    for (path, count) in counts.borrow().iter() {
        assert_eq!(*count, 1, "path {path} probes exactly once");
    }
    assert!(
        counts.borrow().len() >= 3,
        "every staged path probed: {:?}",
        counts.borrow().keys().collect::<Vec<_>>()
    );
}

/// A full probe cache stops retaining: the overflow tail probes
/// per build, still correct, while retained entries keep hitting.
#[test]
fn exe_probe_cache_overflow_probes_per_build() {
    use std::cell::Cell;
    let dir = tempfile::tempdir().unwrap();
    let (path_a, _, _) = staged_tool(&dir, "tool-a");
    let (mut native, _) = NativeScene::new();
    native.scene.source.spawn(9, 100);
    native.scene.source.exec(9, 101, path_a.to_str().unwrap());
    native
        .scene
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let mut cache = HashMap::new();
    for index in 0..DEFAULT_MAX_EXE_PROBE_CACHE_ENTRIES {
        cache.insert(format!("/dummy/{index}"), None);
    }
    let probes = Cell::new(0usize);
    let probe = |path: &str| {
        probes.set(probes.get() + 1);
        Some(scopekit_identity::KernelExeId::from_record(path.len() as u64, 7))
    };
    for _ in 0..2 {
        let map = InventoryCoordinator::scan_exe_identities_cached(
            &native.scene.coordinator.adapter,
            &mut cache,
            probe,
        );
        assert!(
            map.values().any(|path| path == path_a.to_str().unwrap()),
            "the overflow path still joins the map: {map:?}"
        );
    }
    // Two builds over the admitted callers (the staged tool plus
    // the scene's own callers), none retained past the cap.
    let callers = native
        .scene
        .coordinator
        .adapter
        .records()
        .filter(|record| record.exe.as_ref().is_some_and(|exe| exe.path.is_some()))
        .count();
    assert_eq!(probes.get(), 2 * callers);
    assert_eq!(cache.len(), DEFAULT_MAX_EXE_PROBE_CACHE_ENTRIES);
}

/// LIM-1: the exe-probe cache cap mirrors the default caller
/// bound (one entry per admitted caller at most) and is never
/// lowered.
#[test]
fn exe_probe_cache_cap_is_pinned() {
    assert_eq!(DEFAULT_MAX_EXE_PROBE_CACHE_ENTRIES, 4_096);
}

fn staged_tool(dir: &tempfile::TempDir, name: &str) -> (std::path::PathBuf, u64, u64) {
    let path = dir.path().join(name);
    std::fs::write(&path, b"tool").unwrap();
    let (dev, ino) = crate::discovery::unbound_exe::real_maps_identity(path.to_str().unwrap())
        .expect("the staged tool maps")
        .words();
    (path, dev, ino)
}

/// The concise executable line groups unidentified callers by
/// executable with call counts and pids; the count headline
/// stays byte-identical beside it.
#[test]
fn concise_names_unidentified_executables_grouped_with_counts() {
    let dir = tempfile::tempdir().unwrap();
    let (_, adev, aino) = staged_tool(&dir, "tool-a");
    let (_, bdev, bino) = staged_tool(&dir, "tool-b");
    let (mut native, _) = NativeScene::new();
    native
        .scene
        .coordinator
        .set_exe_index_dirs(vec![dir.path().to_path_buf()]);
    native.execs(vec![
        exec_record(41, 9, 100, adev, aino),
        exec_record(42, 10, 100, bdev, bino),
        exec_record(43, 11, 100, adev, aino),
    ]);
    let first = native.row(41, 1, 9, 210, 0);
    let second = native.row(42, 1, 10, 220, 0);
    let third = native.row(43, 1, 11, 230, 0);
    native.witness(vec![first, second, third]);
    let (text, _) = slice_one_views(&native);
    let line =
        "unidentified executables: tool-a (2 calls, host pids 9, 11); tool-b (1 call, host pid 10)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "concise groups by executable:\n{text}"
    );
    let headline = "unidentified callers: at least 3 calls from 3 caller processes not fully identified (exited or never scanned); host pids 9, 10, 11 (not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == headline),
        "the count headline stays byte-identical:\n{text}"
    );
}

/// Concise ambiguity: two teacher spellings for one pair keep
/// the executable name first with an `(ambiguous: <path>,
/// <path>)` marker listing the candidates' full paths; the
/// count headline still counts one caller, and JSON keeps the
/// path with the additive ambiguity keys. The hardlinked pair
/// shares its mapped identity like snapshot clones share
/// theirs.
#[test]
fn concise_marks_an_ambiguous_executable_without_changing_counts() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("tool-a");
    std::fs::write(&first, b"tool").unwrap();
    let second = dir.path().join("tool-b");
    std::fs::hard_link(&first, &second).unwrap();
    let (dev, ino) = crate::discovery::unbound_exe::real_maps_identity(first.to_str().unwrap())
        .expect("the staged tool maps")
        .words();
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    for (pid, path) in [(20u32, &first), (21, &second)] {
        native.scene.source.spawn(pid, 100);
        native.scene.source.exec(pid, 101, path.to_str().unwrap());
        native
            .scene
            .coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, 100)
            .unwrap();
    }
    native.execs(vec![exec_record(41, 9, 100, dev, ino)]);
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let (text, document) = slice_one_views(&native);
    let line = format!(
        "unidentified executables: tool-a (ambiguous: {}, {}) (1 call, host pid 9)",
        first.display(),
        second.display()
    );
    assert!(
        text.lines().any(|candidate| candidate == line),
        "concise keeps the name first with the candidates' full paths:\n{text}"
    );
    let headline = "unidentified callers: at least 1 call from 1 caller process not fully identified (exited or never scanned); host pids 9 (not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == headline),
        "the caller stays one caller:\n{text}"
    );
    assert_eq!(document["modules"][0]["unbound_use"]["images"], 1);
    let exe = &document["modules"][0]["unbound_use"]["executables"][0];
    assert_eq!(exe["resolution"], "scan_learned");
    assert_eq!(exe["exe"], serde_json::json!(first.to_string_lossy()));
    assert_eq!(exe["identity_ambiguous"], true);
    assert_eq!(
        exe["identity_candidates"],
        serde_json::json!([first.to_string_lossy(), second.to_string_lossy()]),
        "JSON lists both candidates: {exe}"
    );
}

/// Verbose ambiguity: the per-executable detail lists every
/// other spelling that verified to the same pair.
#[test]
fn verbose_ambiguous_executable_lists_every_candidate() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("tool-a");
    std::fs::write(&first, b"tool").unwrap();
    let second = dir.path().join("tool-b");
    std::fs::hard_link(&first, &second).unwrap();
    let (dev, ino) = crate::discovery::unbound_exe::real_maps_identity(first.to_str().unwrap())
        .expect("the staged tool maps")
        .words();
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    for (pid, path) in [(20u32, &first), (21, &second)] {
        native.scene.source.spawn(pid, 100);
        native.scene.source.exec(pid, 101, path.to_str().unwrap());
        native
            .scene
            .coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, 100)
            .unwrap();
    }
    native.execs(vec![exec_record(41, 9, 100, dev, ino)]);
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let presentation = crate::inventory_present::Presentation::capture(
        &native.scene.coordinator,
        "native",
        0,
        2_000,
        1,
    );
    let text = crate::inventory_present::render_snapshot_with_verbosity(
        &presentation,
        crate::cli::TextVerbosity::Verbose,
    );
    let device = scopekit_identity::dev::KernelDev::from_word(dev).decode();
    let detail = format!(
        "{} host pid 9 (first call 1.8us ago; dev {}:{} ino {ino}; via scan record; ambiguous: same identity as 1 other file: {})",
        first.display(),
        device.major,
        device.minor,
        second.display(),
    );
    assert!(
        text.contains(&detail),
        "verbose lists every candidate:\n{text}"
    );
}

/// Concise unknown groups: lost EXEC records read
/// `Unknown executable (exec record lost)` with their count;
/// unjoined images without loss read `no exec record`.
#[test]
fn concise_counts_executables_unknown_with_reasons() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    let first = native.row(41, 1, 9, 210, 0);
    let second = native.row(42, 1, 10, 220, 0);
    native.witness(vec![first, second]);
    let at = native.stamps.tick();
    let mut lost = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
    lost.failure = Some("scripted lifecycle loss".into());
    native.stage(NativeBatch::Lifecycle(lost));
    let (text, _) = slice_one_views(&native);
    let line = "unidentified executables: Unknown executable (exec record lost) (2 calls, host pids 9, 10)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "concise counts the lost executables:\n{text}"
    );
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let (text, _) = slice_one_views(&native);
    let line = "unidentified executables: Unknown executable (no exec record) (1 call, host pid 9)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "unjoined images without loss name their reason:\n{text}"
    );
}

/// Concise truncation: five groups and five pids per group read
/// in full; the rest counts.
#[test]
fn concise_executable_groups_truncate_with_counts() {
    let dir = tempfile::tempdir().unwrap();
    let mut tools = Vec::new();
    for name in ["tool-0", "tool-1", "tool-2", "tool-3", "tool-4", "tool-5"] {
        tools.push(staged_tool(&dir, name));
    }
    let (mut native, _) = NativeScene::new();
    native
        .scene
        .coordinator
        .set_exe_index_dirs(vec![dir.path().to_path_buf()]);
    let mut records = Vec::new();
    let mut rows = Vec::new();
    for (i, (_, dev, ino)) in tools.iter().enumerate() {
        let members = if i == 0 { 6 } else { 1 };
        for j in 0..members {
            let ticket = 41 + (i * 6 + j) as u64;
            let pid = (9 + (i * 6 + j)) as u32;
            records.push(exec_record(ticket, pid, 100, *dev, *ino));
            rows.push(native.row(ticket, 1, pid, 210 + (i * 6 + j) as u64 * 10, 0));
        }
    }
    native.execs(records);
    native.witness(rows);
    let (text, _) = slice_one_views(&native);
    let line = "unidentified executables: tool-0 (6 calls, host pids 9, 10, 11, 12, 13 (+1 more)); tool-1 (1 call, host pid 15); tool-2 (1 call, host pid 21); tool-3 (1 call, host pid 27); tool-4 (1 call, host pid 33) (+1 more)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "concise truncates groups and pids with counts:\n{text}"
    );
}

/// Two executables sharing a basename read by full path.
#[test]
fn concise_disambiguates_shared_executable_names() {
    let root = tempfile::tempdir().unwrap();
    let da = root.path().join("dir-a");
    let db = root.path().join("dir-b");
    std::fs::create_dir(&da).unwrap();
    std::fs::create_dir(&db).unwrap();
    let pa = da.join("tool");
    let pb = db.join("tool");
    std::fs::write(&pa, b"a").unwrap();
    std::fs::write(&pb, b"b").unwrap();
    let (adev, aino) = crate::discovery::unbound_exe::real_maps_identity(pa.to_str().unwrap())
        .expect("the first tool maps")
        .words();
    let (bdev, bino) = crate::discovery::unbound_exe::real_maps_identity(pb.to_str().unwrap())
        .expect("the second tool maps")
        .words();
    let (mut native, _) = NativeScene::new();
    native
        .scene
        .coordinator
        .set_exe_index_dirs(vec![da.clone(), db.clone()]);
    native.execs(vec![
        exec_record(41, 9, 100, adev, aino),
        exec_record(42, 10, 100, bdev, bino),
    ]);
    native.witness(vec![
        native.row(41, 1, 9, 210, 0),
        native.row(42, 1, 10, 220, 0),
    ]);
    let (text, _) = slice_one_views(&native);
    let line = format!(
        "unidentified executables: {} (1 call, host pid 9); {} (1 call, host pid 10)",
        pa.display(),
        pb.display()
    );
    assert!(
        text.lines().any(|candidate| candidate == line),
        "shared basenames read by full path:\n{text}"
    );
}

/// End to end on a split-device host: the EXEC's mapped device
/// differs from the staged tool's stat device, and the concise
/// line still names the tool through the system index.
#[test]
fn concise_names_executables_across_split_devices() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let meta = std::fs::metadata(&path).unwrap();
    let mapped_dev = meta.dev().wrapping_add(0x1_0000_0000);
    assert_ne!(
        mapped_dev,
        meta.dev(),
        "the test needs split stat/maps devices"
    );
    let path_text = path.to_string_lossy().into_owned();
    let (mut native, _) = NativeScene::new();
    native
        .scene
        .coordinator
        .set_exe_index_dirs(vec![dir.path().to_path_buf()]);
    native
        .scene
        .coordinator
        .set_scripted_maps_identities(std::collections::HashMap::from([(
            path_text,
            scopekit_identity::KernelExeId::from_record(mapped_dev, meta.ino()),
        )]));
    native.execs(vec![exec_record(41, 9, 100, mapped_dev, meta.ino())]);
    native.witness(vec![native.row(41, 1, 9, 210, 0)]);
    let (text, _) = slice_one_views(&native);
    let line = "unidentified executables: tool (1 call, host pid 9)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "concise names the bridged executable:\n{text}"
    );
}

/// Verbose module detail names every collected executable with
/// its pid, dev:ino, resolution source, and first-call time.
#[test]
fn verbose_unidentified_use_lists_executable_detail() {
    let dir = tempfile::tempdir().unwrap();
    let (path, dev, ino) = staged_tool(&dir, "tool-a");
    let (mut native, _) = NativeScene::new();
    native
        .scene
        .coordinator
        .set_exe_index_dirs(vec![dir.path().to_path_buf()]);
    native.execs(vec![exec_record(41, 9, 100, dev, ino)]);
    native.witness(vec![
        native.row(41, 1, 9, 210, 0),
        native.row(42, 1, 10, 220, 0),
    ]);
    let at = native.stamps.tick();
    let mut lost = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
    lost.failure = Some("scripted lifecycle loss".into());
    native.stage(NativeBatch::Lifecycle(lost));
    let presentation = crate::inventory_present::Presentation::capture(
        &native.scene.coordinator,
        "native",
        0,
        2_000,
        1,
    );
    let text = crate::inventory_present::render_snapshot_with_verbosity(
        &presentation,
        crate::cli::TextVerbosity::Verbose,
    );
    let device = scopekit_identity::dev::KernelDev::from_word(dev).decode();
    let resolved = format!(
        "{} host pid 9 (first call 1.8us ago; dev {}:{} ino {ino}; via system index)",
        path.display(),
        device.major,
        device.minor,
    );
    assert!(
        text.contains(&resolved),
        "verbose names the resolved executable:\n{text}"
    );
    assert!(
        text.contains("Unknown executable (exec record lost) host pid 10 (first call 1.8us ago; dev 0:0 ino 0; lifecycle evidence lost)"),
        "verbose names the lost executable with its reason:\n{text}"
    );
}

/// Resolution source (a) wiring: a live unadmitted process
/// whose start predates the EXEC resolves through the process
/// source's live reads. The scripted process stands in for
/// `/proc` (scenes resolve through the scripted source); start
/// 0 predates every EXEC. Host pidns and comparable clocks (the
/// scene's standing assumption for exec hooks).
#[test]
fn live_unadmitted_process_resolves_through_its_proc_reads() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    native.scene.source.spawn(9, 0);
    let hook = crate::discovery::pause::boot_ns().expect("boottime reads");
    native.execs(vec![exec_record(41, 9, hook, 1, 100)]);
    native.witness(vec![native.row(41, 1, 9, hook + 1, 0)]);
    let pids = native.scene.coordinator.registry.unidentified_pids();
    assert_eq!(pids.len(), 1);
    assert_eq!(
        pids[0].exe,
        UnboundExe {
            id: scopekit_identity::KernelExeId::from_record(1, 100),
            path: Some("/bin/driver".to_string()),
            resolution: ExeResolution::ProcAlive,
            identity_candidates: vec!["/bin/driver".to_string()],
        }
    );
}

/// Resolution source (a) reads the maps-domain identity: the live
/// process's stat-domain reading differs (a split-device host),
/// so only the maps-domain reading joins the EXEC.
#[test]
fn live_process_resolves_through_maps_identity_not_stat() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.set_exe_index_dirs(Vec::new());
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    native.scene.source.spawn(9, 0);
    native
        .scene
        .source
        .diverge_maps_exe(9, 7, 700, "/bin/maps-driver");
    let hook = crate::discovery::pause::boot_ns().expect("boottime reads");
    native.execs(vec![exec_record(41, 9, hook, 7, 700)]);
    native.witness(vec![native.row(41, 1, 9, hook + 1, 0)]);
    let pids = native.scene.coordinator.registry.unidentified_pids();
    assert_eq!(pids.len(), 1);
    assert_eq!(
        pids[0].exe,
        UnboundExe {
            id: scopekit_identity::KernelExeId::from_record(7, 700),
            path: Some("/bin/maps-driver".to_string()),
            resolution: ExeResolution::ProcAlive,
            identity_candidates: vec!["/bin/maps-driver".to_string()],
        }
    );
}

/// JSON carries the complete per-module executable list; the pid
/// entries keep their exact shape beside it.
#[test]
fn json_unbound_use_carries_complete_executables() {
    let dir = tempfile::tempdir().unwrap();
    let (path, dev, ino) = staged_tool(&dir, "tool-a");
    let (mut native, _) = NativeScene::new();
    native
        .scene
        .coordinator
        .set_exe_index_dirs(vec![dir.path().to_path_buf()]);
    native.execs(vec![exec_record(41, 9, 100, dev, ino)]);
    native.witness(vec![
        native.row(41, 1, 9, 210, 0),
        native.row(42, 1, 11, 220, 0),
    ]);
    let (_, document) = slice_one_views(&native);
    let device = scopekit_identity::dev::KernelDev::from_word(dev).decode();
    assert_eq!(
        document["modules"][0]["unbound_use"]["executables"],
        serde_json::json!([
            {"exe": path.to_string_lossy(), "dev": {"major": device.major, "minor": device.minor}, "ino": ino, "resolution": "system_index", "identity_ambiguous": false, "identity_candidates": [path.to_string_lossy()], "pid_host": 9, "first_call_ns": 210, "calls_at_least": 1},
            {"exe": null, "dev": {"major": 0, "minor": 0}, "ino": 0, "resolution": "no_exec_record", "identity_ambiguous": false, "identity_candidates": [], "pid_host": 11, "first_call_ns": 220, "calls_at_least": 1},
        ])
    );
    assert_eq!(
        document["modules"][0]["unbound_use"]["pids"],
        serde_json::json!([
            {"pid_host": 9, "first_call_ns": 210},
            {"pid_host": 11, "first_call_ns": 220},
        ])
    );
}

/// Slice 1: an F4 retained-bound row attributes its caller and
/// counts no unidentified caller.
#[test]
fn a_retained_bound_row_counts_no_unidentified_caller() {
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Pid(
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ));
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::PidHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 400, 0);
    let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, vec![row]) else {
        unreachable!("the scripted read constructs a witness batch");
    };
    batch.custody = ScopeCustody::PidExited {
        at_ns: 500,
        proof: crate::attach::capture::OriginalPidExit::scripted(
            native.domain,
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ),
    };
    native.stage(NativeBatch::Witness(batch));
    native.drain();
    native.stage(native.stamps.read(native.domain, Vec::new()));
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!((census.rows, census.bound, census.pending), (1, 1, 0));
    let (text, document) = slice_one_views(&native);
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images"],
        0
    );
    assert!(
        !text.contains("unidentified callers:"),
        "a bound row is attributed, never unidentified:\n{text}"
    );
}

/// Slice 1: unidentified callers publish even when the gap table
/// is full (no gap carries them).
#[test]
fn unidentified_callers_survive_a_full_gap_table() {
    let (mut native, _) = NativeScene::new();
    for i in 0..DEFAULT_MAX_GAPS + 1 {
        native
            .scene
            .coordinator
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("filler gap {i}"),
                reason: format!("filler reason {i}"),
                budget: None,
                units: None,
            });
    }
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native.scene.coordinator.registry.gaps_suppressed() > 0,
        "the table is full"
    );
    let row = native.row(41, 1, 9, 210, 0);
    native.witness(vec![row]);
    let (text, document) = slice_one_views(&native);
    assert_eq!(document["modules"][0]["unbound_use"]["images"], 1);
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images"],
        1
    );
    assert!(
        text.contains("unidentified callers: at least 1 call"),
        "the caller survives the full table:\n{text}"
    );
}

/// Slice 1: past the per-module image bound the module count
/// stays a disclosed lower bound while the run-wide count stays
/// exact.
#[test]
fn unidentified_images_saturate_with_a_lower_bound() {
    let (mut native, _) = NativeScene::new();
    let rows: Vec<_> = (0..4097u64)
        .map(|ticket| native.row(1000 + ticket, 1, 9, 210, 0))
        .collect();
    native.witness(rows);
    // Bounded re-sight visits drain over continuations: read on
    // until every row was attempted and decided.
    for _ in 0..8 {
        if native.scene.coordinator.binder.census().pending == 0 {
            break;
        }
        native.witness(Vec::new());
    }
    assert_eq!(native.scene.coordinator.binder.census().pending, 0);
    let (text, document) = slice_one_views(&native);
    assert_eq!(document["modules"][0]["unbound_use"]["images"], 4096);
    assert_eq!(
        document["modules"][0]["unbound_use"]["images_saturated"],
        true
    );
    assert_eq!(
        document["modules"][0]["unbound_use"]["pids"]
            .as_array()
            .unwrap()
            .len(),
        4096
    );
    assert_eq!(document["modules"][0]["unbound_use"]["pids_dropped"], 1);
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images"],
        4097
    );
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images_saturated"],
        false
    );
    let line = "unidentified callers: at least 4097 calls from 4097 caller processes not fully identified (exited or never scanned); host pids 9, 9, 9, 9, 9 (+4092 more; not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "the run-wide count stays exact:\n{text}"
    );
}

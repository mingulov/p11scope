
/// RED (§8.2 fix1): the reverse direction. A cached user process
/// reused within one jiffy by a kernel thread (same start time, new
/// directory identity, flipped flags) must leave the filtered set.
#[test]
fn cached_pid_filter_reclassifies_same_jiffy_reuse_user_to_kthread() {
    let proc_root =
        std::env::temp_dir().join(format!("perf-pidrejiffy-rev-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    pid_cache_fixture(
        &proc_root,
        &[(101, "worker", 0, 3135074), (102, "worker", 0, 200)],
    );
    let mut engine = Engine::empty();
    engine.inputs.proc_root = proc_root.clone();
    let pids = vec![101u32, 102];
    assert_eq!(engine.cached_user_process_pids(&pids), vec![101, 102]);
    // The new directory mtime is set explicitly distinct: no sleep,
    // no timestamp-granularity assumption.
    let old_mtime = std::fs::metadata(proc_root.join("101"))
        .unwrap()
        .modified()
        .unwrap();
    std::fs::remove_dir_all(proc_root.join("101")).unwrap();
    pid_cache_fixture(
        &proc_root,
        &[(101, "kworker", scopekit_procfs::stat::PF_KTHREAD, 3135074)],
    );
    set_pid_dir_mtime(
        &proc_root.join("101"),
        old_mtime + std::time::Duration::from_secs(3600),
    );
    assert_eq!(
        engine.cached_user_process_pids(&pids),
        vec![102],
        "same start time with a new mtime is reuse, not the same generation"
    );
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// RED (§8.2): departed pids leave the cache, so it never outgrows the
/// live scope.
#[test]
fn cached_pid_filter_prunes_departed_pids() {
    let proc_root = std::env::temp_dir().join(format!("perf-pidprune-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    pid_cache_fixture(
        &proc_root,
        &[
            (101, "kworker", scopekit_procfs::stat::PF_KTHREAD, 100),
            (102, "worker", 0, 200),
        ],
    );
    let mut engine = Engine::empty();
    engine.inputs.proc_root = proc_root.clone();
    assert_eq!(engine.cached_user_process_pids(&[101u32, 102]), vec![102]);
    assert_eq!(engine.pid_class_cache_len_for_test(), 2);
    assert_eq!(
        engine.cached_user_process_pids(&[101u32]),
        Vec::<u32>::new()
    );
    assert_eq!(engine.pid_class_cache_len_for_test(), 1);
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// RED (§8.2): unreadable pids stay eligible (fail-closed) and uncached:
/// a pid missing on one refresh is re-read on the next, so a later
/// kernel thread still excludes.
#[test]
fn cached_pid_filter_leaves_unreadable_pids_eligible_and_uncached() {
    let proc_root = std::env::temp_dir().join(format!("perf-pidfail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    let mut engine = Engine::empty();
    engine.inputs.proc_root = proc_root.clone();
    assert_eq!(
        engine.cached_user_process_pids(&[999999u32]),
        vec![999999],
        "an unreadable pid stays eligible"
    );
    assert_eq!(engine.pid_class_cache_len_for_test(), 0);
    pid_cache_fixture(
        &proc_root,
        &[(999999, "kworker", scopekit_procfs::stat::PF_KTHREAD, 100)],
    );
    assert_eq!(
        engine.cached_user_process_pids(&[999999u32]),
        Vec::<u32>::new(),
        "the next refresh re-reads and excludes the kernel thread"
    );
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// RED (§8.2 fix2): reuse with a colliding directory mtime still
/// re-classifies. The directory mtime is coarse (tick granularity,
/// set when the inode is created), so two generations can share one;
/// only the inode number tells them apart. Here a cached kernel
/// thread is reused by a user process under the identical mtime; it
/// must rejoin the filtered set. Both mtimes are whole seconds, so
/// any filesystem granularity preserves the collision, and the
/// fixture retries until the recreated directory has a fresh inode
/// (a just-freed inode may be reused immediately).
#[test]
fn cached_pid_filter_reclassifies_on_inode_change_with_same_mtime() {
    use std::os::unix::fs::MetadataExt as _;
    let proc_root = std::env::temp_dir().join(format!("perf-pidinocollide-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    pid_cache_fixture(
        &proc_root,
        &[
            (101, "kworker", scopekit_procfs::stat::PF_KTHREAD, 100),
            (102, "worker", 0, 200),
        ],
    );
    let generation_mtime =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    set_pid_dir_mtime(&proc_root.join("101"), generation_mtime);
    let old_ino = std::fs::metadata(proc_root.join("101")).unwrap().ino();
    let mut engine = Engine::empty();
    engine.inputs.proc_root = proc_root.clone();
    let pids = vec![101u32, 102];
    assert_eq!(engine.cached_user_process_pids(&pids), vec![102]);
    let mut new_ino = old_ino;
    for attempt in 0..64 {
        std::fs::remove_dir_all(proc_root.join("101")).unwrap();
        // Occupy one fresh inode per attempt: retries alone could
        // spin on a lifo-reused inode forever.
        std::fs::create_dir_all(proc_root.join(format!("filler-{attempt}"))).unwrap();
        pid_cache_fixture(&proc_root, &[(101, "reused", 0, 400)]);
        set_pid_dir_mtime(&proc_root.join("101"), generation_mtime);
        new_ino = std::fs::metadata(proc_root.join("101")).unwrap().ino();
        if new_ino != old_ino {
            break;
        }
    }
    assert_ne!(
        new_ino, old_ino,
        "the fixture needs a fresh inode for the reused pid"
    );
    assert_eq!(
        std::fs::metadata(proc_root.join("101"))
            .unwrap()
            .modified()
            .unwrap(),
        generation_mtime,
        "precondition: the mtimes collide exactly"
    );
    assert_eq!(
        engine.cached_user_process_pids(&pids),
        vec![101, 102],
        "same mtime with a new inode is reuse, not the same generation"
    );
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// RED (§8.2 fix2): the mtime half of the guard. A changed directory
/// mtime on the same inode re-reads the class: here the flags flip
/// kthread→user under an explicitly bumped mtime with no recreate,
/// so the pid must rejoin the filtered set.
#[test]
fn cached_pid_filter_reclassifies_on_mtime_change_with_same_inode() {
    use std::os::unix::fs::MetadataExt as _;
    let proc_root = std::env::temp_dir().join(format!("perf-pidmtimeleg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    pid_cache_fixture(
        &proc_root,
        &[
            (101, "kworker", scopekit_procfs::stat::PF_KTHREAD, 100),
            (102, "worker", 0, 200),
        ],
    );
    let mtime_before =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    set_pid_dir_mtime(&proc_root.join("101"), mtime_before);
    let ino_before = std::fs::metadata(proc_root.join("101")).unwrap().ino();
    let mut engine = Engine::empty();
    engine.inputs.proc_root = proc_root.clone();
    let pids = vec![101u32, 102];
    assert_eq!(engine.cached_user_process_pids(&pids), vec![102]);
    std::fs::write(
        proc_root.join("101").join("stat"),
        pid_cache_stat_line(101, "reused", 0, 100),
    )
    .unwrap();
    let mtime_after = mtime_before + std::time::Duration::from_secs(3600);
    set_pid_dir_mtime(&proc_root.join("101"), mtime_after);
    assert_eq!(
        std::fs::metadata(proc_root.join("101")).unwrap().ino(),
        ino_before,
        "precondition: no recreate, the inode is unchanged"
    );
    assert_eq!(
        engine.cached_user_process_pids(&pids),
        vec![101, 102],
        "a changed mtime re-reads the class even on the same inode"
    );
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// RED (§8.2 fix2): unparsable stats stay eligible (fail-closed) and
/// uncached, like unreadable ones: a garbage stat line is re-read on
/// the next refresh, so a later well-formed kernel-thread stat still
/// excludes.
#[test]
fn cached_pid_filter_leaves_unparsable_stats_eligible_and_uncached() {
    let proc_root = std::env::temp_dir().join(format!("perf-pidgarbage-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    let dir = proc_root.join("101");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("stat"), "not a stat line\n").unwrap();
    let mut engine = Engine::empty();
    engine.inputs.proc_root = proc_root.clone();
    assert_eq!(
        engine.cached_user_process_pids(&[101u32]),
        vec![101],
        "an unparsable pid stays eligible"
    );
    assert_eq!(
        engine.pid_class_cache_len_for_test(),
        0,
        "an unparsable stat is never cached"
    );
    pid_cache_fixture(
        &proc_root,
        &[(101, "kworker", scopekit_procfs::stat::PF_KTHREAD, 100)],
    );
    assert_eq!(
        engine.cached_user_process_pids(&[101u32]),
        Vec::<u32>::new(),
        "the next refresh re-reads and excludes the kernel thread"
    );
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// The deep-scan default is 1024 user processes, pinned by the 2026-11-12
/// guard round: the raised cap stays (owner 14:35) once the fd wall is
/// fixed at the cause (rlimit raise + reserve), the 512 choice is
/// superseded, and 2048 still needs a clean sm1 TTC re-measure. Selection
/// binds exactly at the cap.
#[test]
fn default_deep_scan_cap_is_1024_by_guard_round() {
    assert_eq!(
        MAX_SCAN_PIDS, 1024,
        "guard 2026-11-12: raised cap stays with the fd fix; 512 superseded"
    );
    let sweep: Vec<(u32, Vec<MapEntry>)> = (0..MAX_SCAN_PIDS + 1)
        .map(|index| {
            (
                50000 + index as u32,
                vec![MapEntry {
                    start: 0x1000,
                    end: 0x2000,
                    file_offset: 0,
                    permissions: *b"r-xp",
                    device: Device { major: 8, minor: 1 },
                    inode: 9000 + index as u64,
                    raw_path: Some(format!("/usr/lib/shape-{index}.so").into_bytes()),
                }],
            )
        })
        .collect();
    let selected = select_scan_candidates(&sweep, &Default::default(), MAX_SCAN_PIDS, ScanPreference::LowestPid);
    assert_eq!(selected.len(), MAX_SCAN_PIDS);
}

/// A tick arms late arrivals before the refreshed backlog: the view admitted
/// after the initial backlog (possibly carrying a brand-new provider file)
/// jumps the FIFO queue, views order within each tier.
#[test]
fn tick_arms_order_newcomers_before_the_backlog() {
    let views = vec![
        ProcessViewId::for_test(1),
        ProcessViewId::for_test(2),
        ProcessViewId::for_test(3),
        ProcessViewId::for_test(4),
    ];
    let refreshed: BTreeSet<ProcessViewId> = views.iter().copied().collect();
    let newcomers: BTreeSet<ProcessViewId> = [ProcessViewId::for_test(3)].into_iter().collect();
    assert_eq!(
        order_tick_arms_newcomers_first(&views, &refreshed, &newcomers),
        vec![2, 0, 1, 3]
    );
    let newcomers: BTreeSet<ProcessViewId> =
        [ProcessViewId::for_test(2), ProcessViewId::for_test(4)].into_iter().collect();
    assert_eq!(
        order_tick_arms_newcomers_first(&views, &refreshed, &newcomers),
        vec![1, 3, 0, 2]
    );
    // Views the tick did not refresh stay out of the arm list entirely.
    let refreshed: BTreeSet<ProcessViewId> =
        [ProcessViewId::for_test(2), ProcessViewId::for_test(3)].into_iter().collect();
    let newcomers: BTreeSet<ProcessViewId> = [ProcessViewId::for_test(3)].into_iter().collect();
    assert_eq!(
        order_tick_arms_newcomers_first(&views, &refreshed, &newcomers),
        vec![2, 1]
    );
}

/// Failure pair: with no newcomers the tick order is the unchanged FIFO, and
/// stale ids (admitted then retired before the tick) never index the views.
#[test]
fn tick_arms_order_without_newcomers_stays_fifo() {
    let views = vec![ProcessViewId::for_test(1), ProcessViewId::for_test(2), ProcessViewId::for_test(3)];
    let refreshed: BTreeSet<ProcessViewId> = views.iter().copied().collect();
    assert_eq!(
        order_tick_arms_newcomers_first(&views, &refreshed, &BTreeSet::new()),
        vec![0, 1, 2]
    );
    let newcomers: BTreeSet<ProcessViewId> =
        [ProcessViewId::for_test(2), ProcessViewId::for_test(99)].into_iter().collect();
    assert_eq!(
        order_tick_arms_newcomers_first(&views, &refreshed, &newcomers),
        vec![1, 0, 2]
    );
    assert!(order_tick_arms_newcomers_first(&[], &BTreeSet::new(), &BTreeSet::new()).is_empty());
}

/// The exclusion is conjunctive and fail-closed: a zombie shape (empty maps,
/// no thread flag), an unavailable snapshot, a flagged pid with mappings,
/// and an unreadable stat all stay eligible for deep scanning.
#[test]
fn kernel_thread_exclusion_needs_empty_maps_and_the_thread_flag() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let proc_root =
        std::env::temp_dir().join(format!("demo2-kthreads-edge-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    for (pid, flags) in [
        (10u32, scopekit_procfs::stat::PF_KTHREAD),
        (11, 0x0040_0000u32),
        (12, scopekit_procfs::stat::PF_KTHREAD),
        (13, scopekit_procfs::stat::PF_KTHREAD),
    ] {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stat"), stat_line(pid, "p", flags)).unwrap();
    }
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (10, Vec::new()),
        (11, Vec::new()),
        (12, Vec::new()),
        (13, vec![map_entry("/usr/bin/worker", 7)]),
        (14, Vec::new()),
    ];
    let unavailable: BTreeSet<u32> = [12].into_iter().collect();
    let excluded = kernel_thread_exclusions(&sweep, &unavailable, &proc_root);
    assert_eq!(excluded, [10].into_iter().collect(), "{excluded:?}");
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// The selection call sites share one helper: kernel threads with no
/// user memory are excluded before the cap, counted on the pass budget,
/// and the rest select by rarity. The twins above pin the exclusion
/// predicate; this pins the helper the call sites run, including the
/// budget count.
#[test]
fn select_excluding_kernel_threads_counts_absences_on_the_budget() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let proc_root =
        std::env::temp_dir().join(format!("demo2-select-nokthreads-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc_root);
    for (pid, flags) in [
        (10u32, scopekit_procfs::stat::PF_KTHREAD),
        (11, 0x0040_0000u32),
        (12, scopekit_procfs::stat::PF_KTHREAD),
        (13, scopekit_procfs::stat::PF_KTHREAD),
    ] {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stat"), stat_line(pid, "p", flags)).unwrap();
    }
    let sweep: SweepSnapshots = vec![
        (10, Vec::new()),
        (11, Vec::new()),
        (12, Vec::new()),
        (13, vec![map_entry("/usr/bin/worker", 7)]),
        (14, Vec::new()),
    ];
    let unavailable: BTreeSet<u32> = [12].into_iter().collect();
    let mut budget = CaptureWorkBudget::default();
    let tiers = crate::discovery::scan_pass::MemberTiers {
        identity_checks: 7,
        ..Default::default()
    };
    let selected =
        select_excluding_kernel_threads(&sweep, &[], &unavailable, &proc_root, 4, &mut budget, &tiers);
    // Only pid 10 is a flagged thread with an empty available snapshot;
    // the cap then fits every remaining pid.
    assert_eq!(selected, vec![11, 12, 13, 14], "{selected:?}");
    assert_eq!(budget.kernel_thread_absences(), 1);
    assert_eq!(
        budget.work_units_count(),
        7,
        "selection charges the tier projection's start-time reads"
    );
    let _ = std::fs::remove_dir_all(&proc_root);
}

/// Package C: rotation's fairness tier agrees with plain selection when
/// nothing is stale, prefers never-evicted members within each rarity
/// class, and still lets global rarity beat pid order across groups.
#[test]
fn rotation_selection_tiers_fresh_before_stale_within_rarity() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (30, vec![map_entry("/usr/lib/liba.so", 11)]),
        (31, vec![map_entry("/usr/lib/liba.so", 11)]),
        (32, vec![map_entry("/usr/lib/liba.so", 11)]),
        (40, vec![map_entry("/usr/lib/libb.so", 12)]),
        (41, vec![map_entry("/usr/lib/libb.so", 12)]),
        (90, vec![]),
        (91, vec![]),
    ];
    let empty: BTreeSet<u32> = BTreeSet::new();
    // No stale pids: exact agreement with plain selection.
    assert_eq!(
        select_scan_candidates(&sweep, &Default::default(), 3, ScanPreference::NotStale(&empty)),
        select_scan_candidates(&sweep, &Default::default(), 3, ScanPreference::LowestPid),
        "fresh-only rotation matches plain rarity selection"
    );
    // One class's lowest member is stale: the representative moves to the
    // lowest fresh member, and unmapped staleness sorts behind fresh. The
    // rarer libb group still leads liba: rarity orders groups, freshness
    // only members.
    let stale: BTreeSet<u32> = [30, 40, 90].into_iter().collect();
    assert_eq!(
        select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::NotStale(&stale)),
        vec![41, 31],
        "group representatives skip stale members for fresh ones"
    );
    assert_eq!(
        select_scan_candidates(&sweep, &Default::default(), 4, ScanPreference::NotStale(&stale)),
        vec![41, 31, 91, 90],
        "unmapped pids trail fresh-first, then stale"
    );
    // A stale rare singleton still beats fresh commons: rarity is global,
    // freshness only orders within a class.
    let rare: Vec<(u32, Vec<MapEntry>)> = vec![
        (7, vec![map_entry("/tmp/uniq-p11.so", 10)]),
        (100, vec![map_entry("/usr/lib/liba.so", 11)]),
        (101, vec![map_entry("/usr/lib/liba.so", 11)]),
        (102, vec![map_entry("/usr/lib/liba.so", 11)]),
    ];
    let stale_rare: BTreeSet<u32> = [7].into_iter().collect();
    assert_eq!(
        select_scan_candidates(&rare, &Default::default(), 1, ScanPreference::NotStale(&stale_rare)),
        vec![7],
        "global rarity beats freshness across groups"
    );
}

/// A4 Task 1: file-level rarity beats pid order — a high-pid singleton mapping
/// a globally-unique file sorts before a low-pid singleton whose files are all
/// widely mapped. (Set-level rarity ties both at len 1 and the low pid wins.)
#[test]
fn globally_rare_file_sorts_before_common_singletons() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    let mut sweep: Vec<(u32, Vec<MapEntry>)> = Vec::new();
    // 200 pids mapping only the widely-shared provider A.
    for pid in 100..300u32 {
        sweep.push((pid, vec![map_entry("/usr/lib/common-a.so", 1)]));
    }
    // 55 pids mapping only the widely-shared provider B.
    for pid in 300..355u32 {
        sweep.push((pid, vec![map_entry("/usr/lib/common-b.so", 2)]));
    }
    // Low-pid singleton whose set is unique but every file is widely mapped
    // (A: 201 pids, B: 56 pids).
    sweep.push((
        7,
        vec![
            map_entry("/usr/lib/common-a.so", 1),
            map_entry("/usr/lib/common-b.so", 2),
        ],
    ));
    // High-pid singleton mapping one globally-unique file.
    sweep.push((9001, vec![map_entry("/tmp/uniq-p11.so", 3)]));
    assert_eq!(sweep.len(), 257);
    let selected = select_scan_candidates(&sweep, &Default::default(), 256, ScanPreference::LowestPid);
    assert_eq!(&selected[..2], &[9001, 7]);
}

/// A4 Task 1: equal file-rarity keeps today's (group len, lowest pid) order.
#[test]
fn tie_break_stays_len_then_lowest_pid() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    // Every file is mapped by exactly 2 pids, so every group has
    // min-global-count 2 and the order falls through to (len, lowest pid).
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (30, vec![map_entry("/usr/lib/liba.so", 11)]),
        (31, vec![map_entry("/usr/lib/liba.so", 11)]),
        (40, vec![map_entry("/usr/lib/libb.so", 12)]),
        (
            41,
            vec![
                map_entry("/usr/lib/libb.so", 12),
                map_entry("/usr/lib/libc.so", 13),
            ],
        ),
        (42, vec![map_entry("/usr/lib/libc.so", 13)]),
    ];
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 4, ScanPreference::LowestPid), vec![40, 41, 42, 30]);
}

/// A4 Task 1: the under-cap identity path is untouched — pids ascending.
#[test]
fn under_cap_order_unchanged() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (9001, vec![map_entry("/tmp/uniq-p11.so", 10)]),
        (7, vec![map_entry("/usr/lib/libp11-kit.so", 9)]),
    ];
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::LowestPid), vec![7, 9001]);
    assert_eq!(select_scan_candidates(&sweep, &Default::default(), 256, ScanPreference::LowestPid), vec![7, 9001]);
}

/// View-collapse fix1c (stable): over the cap, unselected processes
/// sharing an examined exact `.so`-set count as shape-covered; unique
/// shapes past truncation and unmapped individuals do not. Three
/// shapes over a 2-cap: the two survivors share one shape, the third
/// shape is truncated. Kernel-thread exclusions never count. Each
/// retained scan was complete and saw its sweep shape (stable maps),
/// so the examined set holds the retained sweep shapes.
#[test]
fn deep_scan_shape_covered_counts_same_shape_sharing() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    fn examined_of(
        sweep: &[(u32, Vec<MapEntry>)],
        retained: &[u32],
    ) -> BTreeSet<BTreeSet<ObjectKey>> {
        retained
            .iter()
            .filter_map(|pid| sweep.iter().find(|(p, _)| p == pid))
            .map(|(_, entries)| shape_key(entries))
            .filter(|key| !key.is_empty())
            .collect()
    }
    // Collapse with full coverage: A=[10], B=[20,21,22]; cap 2 selects
    // [10,20], leaving [21,22] sharing B with the examined 20.
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (10, vec![map_entry("/tmp/rare-p11.so", 1)]),
        (20, vec![map_entry("/usr/lib/libcommon.so", 2)]),
        (21, vec![map_entry("/usr/lib/libcommon.so", 2)]),
        (22, vec![map_entry("/usr/lib/libcommon.so", 2)]),
    ];
    let selected = select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::LowestPid);
    assert_eq!(selected, vec![10, 20]);
    let excluded = BTreeSet::new();
    assert_eq!(
        deep_scan_shape_covered(
            &sweep,
            &selected,
            &excluded,
            &examined_of(&sweep, &selected)
        ),
        2,
        "21,22 share B with examined 20"
    );
    // Truncation: three singleton shapes over a 2-cap; the third shape
    // has no examined representative.
    let truncated: Vec<(u32, Vec<MapEntry>)> = vec![
        (10, vec![map_entry("/tmp/a.so", 1)]),
        (20, vec![map_entry("/tmp/b.so", 2)]),
        (30, vec![map_entry("/tmp/c.so", 3)]),
    ];
    let selected = select_scan_candidates(&truncated, &Default::default(), 2, ScanPreference::LowestPid);
    assert_eq!(selected, vec![10, 20]);
    assert_eq!(
        deep_scan_shape_covered(
            &truncated,
            &selected,
            &excluded,
            &examined_of(&truncated, &selected)
        ),
        0,
        "30's unique shape was never examined"
    );
    // Unmapped individuals never count as shape-covered, even when
    // unselected past the cap.
    let unmapped: Vec<(u32, Vec<MapEntry>)> = vec![
        (10, vec![map_entry("/tmp/a.so", 1)]),
        (20, vec![]),
        (21, vec![]),
    ];
    let selected = select_scan_candidates(&unmapped, &Default::default(), 2, ScanPreference::LowestPid);
    assert_eq!(selected, vec![10, 20]);
    assert_eq!(
        deep_scan_shape_covered(
            &unmapped,
            &selected,
            &excluded,
            &examined_of(&unmapped, &selected)
        ),
        0,
        "empty keys share no examination"
    );
}

/// View-collapse fix1c: both PIDs initially map A; selection chooses
/// 10; 10 unloads A and loads B before its view/deep scan. The
/// retained scan examines B, so unselected 20 (still A) shares no
/// examined shape and stays in the remainder.
#[test]
fn changed_retained_maps_must_not_cover_old_shape() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (10, vec![map_entry("/tmp/a.so", 1)]),
        (20, vec![map_entry("/tmp/a.so", 1)]),
    ];
    // Retained PID 10; its complete scan saw B (unloaded A, loaded B).
    let retained = vec![10];
    let excluded = BTreeSet::new();
    let scanned_b = vec![map_entry("/tmp/b.so", 2)];
    let examined: BTreeSet<BTreeSet<ObjectKey>> = BTreeSet::from([shape_key(&scanned_b)]);
    let reported = deep_scan_shape_covered(&sweep, &retained, &excluded, &examined);
    assert_eq!(
        reported, 0,
        "reported shape_covered={reported}; retained scan saw B, unselected PID 20 maps only A"
    );
}

/// View-collapse fix1c: both PIDs map A; 10 is retained but its scan
/// was incomplete (unavailable/truncated), so it examined nothing and
/// contributes no shape. Unselected 20 stays in the remainder.
#[test]
fn incomplete_retained_scan_must_not_cover_old_shape() {
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (10, vec![map_entry("/tmp/a.so", 1)]),
        (20, vec![map_entry("/tmp/a.so", 1)]),
    ];
    // Retained PID 10; its scan was incomplete: no examined shape.
    let retained = vec![10];
    let excluded = BTreeSet::new();
    let examined: BTreeSet<BTreeSet<ObjectKey>> = BTreeSet::new();
    let reported = deep_scan_shape_covered(&sweep, &retained, &excluded, &examined);
    assert_eq!(
        reported, 0,
        "reported shape_covered={reported}; retained scan incomplete, unselected PID 20 unexamined"
    );
}

/// View-collapse fix4 F1 (codex probe
/// `preread_churn_must_not_credit_unexamined_shape`): the phase-1 sweep
/// sees A in retained PID 10, but PID 10 unloads A and loads B before
/// the scanner's own initial read. The scan examines B, validates B,
/// and completes. Only the scan's own B shape may be credited, so
/// unselected PID 20 (still A) shares no examined shape and stays in
/// the remainder.
#[test]
fn preread_churn_must_not_credit_unexamined_shape() {
    use crate::discovery::identity::ExaminedObject;
    use scopekit_identity::file::keys::StatFileId;
    fn map_entry(path: &str, inode: u64) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    // Phase 1: both PIDs map A; selection retains 10.
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (10, vec![map_entry("/tmp/a.so", 1)]),
        (20, vec![map_entry("/tmp/a.so", 1)]),
    ];
    let retained = vec![10];
    let excluded = BTreeSet::new();
    // The retained scan's own maps read B (churned after the sweep),
    // and the scan proved B examined (opened, identified, read: not a
    // provider) within its validated bracket.
    let scan_maps = vec![map_entry("/tmp/b.so", 2)];
    let own_shape = shape_key(&scan_maps);
    assert_eq!(own_shape.len(), 1, "the scan saw exactly B");
    let examined = vec![ExaminedObject {
        key: ObjectKey::of(&scan_maps[0]),
        identity: StatFileId::from_word(0x801, 2, None),
        key_is_identity: true,
    }];
    let credited = credited_scan_shape(true, &own_shape, &[], &examined);
    assert_eq!(
        credited,
        Some(own_shape),
        "a complete scan credits only its own examined shape"
    );
    let examined_shapes: BTreeSet<BTreeSet<ObjectKey>> = credited.into_iter().collect();
    let reported = deep_scan_shape_covered(&sweep, &retained, &excluded, &examined_shapes);
    assert_eq!(
        reported, 0,
        "reported shape_covered={reported}; scan saw B, unselected PID 20 maps only A"
    );
}

/// View-collapse fix4 F2 (codex probe
/// `data_only_representative_must_not_credit_unopened_file`): PID 10
/// maps A read-only while PID 20 maps the same A executable, so their
/// shape keys are identical and selection collapses them. PID 10's
/// complete scan never opens A — `candidate_groups` drops the
/// data-only group before the scan loop — so the full shape must be
/// withheld even though the scan is complete. PID 20 stays in the
/// remainder, never vanishes.
#[test]
fn data_only_representative_must_not_credit_unopened_file() {
    use crate::discovery::scan::candidate_groups;
    fn map_entry(path: &str, inode: u64, permissions: &[u8; 4]) -> MapEntry {
        MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *permissions,
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(path.as_bytes().to_vec()),
        }
    }
    let ten_maps = vec![map_entry("/tmp/a.so", 1, b"r--p")];
    let twenty_maps = vec![map_entry("/tmp/a.so", 1, b"r-xp")];
    // Identical shape keys (selection collapses them), but the
    // retained representative has zero candidate groups to scan while
    // the unselected process has one executable group.
    assert_eq!(shape_key(&ten_maps), shape_key(&twenty_maps));
    assert!(
        candidate_groups(&ten_maps).is_empty(),
        "a data-only mapping offers no candidate group"
    );
    assert_eq!(candidate_groups(&twenty_maps).len(), 1);
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![(10, ten_maps.clone()), (20, twenty_maps)];
    let retained = vec![10];
    let excluded = BTreeSet::new();
    // Stable maps: the scan's own read agrees (data-only A), the scan
    // completes, and it proves nothing examined — A was never opened.
    let own_shape = shape_key(&ten_maps);
    assert_eq!(own_shape.len(), 1, "the data-only .so is a shape member");
    let credited = credited_scan_shape(true, &own_shape, &[], &[]);
    assert_eq!(
        credited, None,
        "an unopened shape member withholds the whole shape"
    );
    let examined_shapes: BTreeSet<BTreeSet<ObjectKey>> = credited.into_iter().collect();
    let reported = deep_scan_shape_covered(&sweep, &retained, &excluded, &examined_shapes);
    assert_eq!(
        reported, 0,
        "reported shape_covered={reported}; A was never opened, unselected PID 20 stays counted"
    );
}

/// Repeated passes while programs with libraries of their own keep arriving,
/// as many in each pass as it can scan. The programs that share a library are
/// less rare than every newcomer and still get their scan.
#[test]
fn a_shared_library_is_reached_while_rarer_programs_keep_arriving() {
    use crate::discovery::scan_pass::{MemberOutcome, ResumeCursor};
    fn mapping(pid: u32, inode: u64) -> (u32, Vec<MapEntry>) {
        let entry = MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode,
            raw_path: Some(format!("/opt/p11-{inode}.so").into_bytes()),
        };
        (pid, vec![entry])
    }
    for newcomers_per_pass in [2_u32, 3] {
        let mut cursor = ResumeCursor::default();
        let mut sweep: Vec<_> = (1..=3).map(|pid| mapping(pid, 1)).collect();
        let shared_reached = (0..12_u32).find(|pass| {
            for newcomer in 0..newcomers_per_pass {
                let pid = 100 + pass * 3 + newcomer;
                sweep.push(mapping(pid, u64::from(pid)));
            }
            let tiers = cursor.tiers_for_selection(|_| Some(1));
            let selected = select_scan_candidates(&sweep, &Default::default(), 2, ScanPreference::Tiers(&tiers));
            let outcomes: Vec<_> = sweep
                .iter()
                .map(|(pid, _)| {
                    let outcome = if selected.contains(pid) {
                        MemberOutcome::Decoded
                    } else {
                        MemberOutcome::Unattempted
                    };
                    ((*pid, Some(1)), outcome, 1)
                })
                .collect();
            cursor.note_member_outcomes(&outcomes);
            selected.iter().any(|pid| *pid <= 3)
        });
        assert!(
            shared_reached.is_some(),
            "{newcomers_per_pass} newcomers per pass"
        );
    }
}

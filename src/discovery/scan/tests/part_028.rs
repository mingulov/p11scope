
/// The sub-stage readout shares the stage gate exactly: any value
/// but `=1` (including `=0`) prints neither line.
#[test]
fn substage_gate_matches_the_stage_gate() {
    struct RestoreEnv {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }
    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            // SAFETY: no other thread in this test process touches
            // this variable (no other Rust test reads it), and the
            // value is restored on every exit path.
            unsafe {
                match &self.previous {
                    Some(value) => std::env::set_var(self.key, value),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }
    let _restore = RestoreEnv {
        key: "P11SCOPE_STAGE_TIMINGS",
        previous: std::env::var_os("P11SCOPE_STAGE_TIMINGS"),
    };
    // SAFETY: same confinement as the `Drop` above.
    unsafe {
        std::env::set_var("P11SCOPE_STAGE_TIMINGS", "0");
    }
    assert!(
        !crate::inspect_system::stage_timings_requested(),
        "=0 requests no stage line"
    );
    assert!(
        !crate::discovery::scan::substage::enabled(),
        "=0 enables no sub-stage line either"
    );
}

#[test]
fn k1_guard_stale_lower_refuses_with_named_gap() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    assert_eq!(io.held_magic, Some(K1_RED_OVERLAY_MAGIC));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    assert!(matches!(outcome, GuardOutcome::UnprovenOverlay { .. }));
    assert_eq!(io.prove_calls, 0, "marking spends nothing");
    io.script_other_file();
    let reason = run_k1_prove(&mut io, held, outcome)
        .expect("the stale lower mapping must refuse, never join the held upper file");
    assert!(
        reason.contains("original_file_unproven"),
        "the refusal carries the finite gap, got {reason:?}"
    );
    assert_eq!(io.prove_calls, 1, "the refusal came from the witness");
}

#[test]
fn k1_guard_fresh_upper_joins_through_one_witness_query() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    assert_eq!(io.held_magic, Some(K1_RED_OVERLAY_MAGIC));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    assert!(matches!(outcome, GuardOutcome::UnprovenOverlay { .. }));
    io.script_same_file();
    assert!(
        run_k1_prove(&mut io, held, outcome).is_none(),
        "the fresh upper mapping joins the held upper file"
    );
    assert_eq!(io.prove_calls, 1, "the join came from the witness");
    assert_eq!(io.witness_used, 1, "one budgeted query per file");
}

#[test]
fn k1_guard_budget_exhaustion_refuses_never_joins() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    io.exhaust();
    let outcome = run_k1_guard(&mut io, held, &[&entry]).expect("marking needs no budget");
    assert!(matches!(outcome, GuardOutcome::UnprovenOverlay { .. }));
    io.script_same_file();
    let reason = run_k1_prove(&mut io, held, outcome)
        .expect("exhaustion refuses, never degrades to (dev, ino)");
    assert!(
        reason.contains("original_file_unproven"),
        "exhaustion carries the finite gap, got {reason:?}"
    );
    assert_eq!(io.prove_calls, 0, "no query runs past the budget");
}

#[test]
fn k1_prove_appends_plain_stage_for_unavailable() {
    // RED: an unavailable verdict with a diagnosis refuses with the
    // canonical prefix plus the plain-words stage.
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    io.script_diagnosed(WitnessOutcome {
        verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
        diagnosis: Some(WitnessDiagnosis {
            stage: WitnessStage::WaitsForNextPass,
        }),
    });
    let reason = run_k1_prove(&mut io, held, outcome).expect("unavailable refuses");
    assert_eq!(
        reason,
        "original_file_unproven: kernel witness unavailable: \
             this pass has asked its share; the next pass goes on"
    );
    assert_eq!(io.prove_calls, 1, "the refusal came from the witness");
}

#[test]
fn k1_prove_keeps_canonical_reason_without_diagnosis() {
    // RED: an unavailable verdict without a diagnosis (scripted IOs,
    // old behavior) refuses with the exact canonical reason.
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    io.script_unavailable();
    let reason = run_k1_prove(&mut io, held, outcome).expect("unavailable refuses");
    assert_eq!(reason, GAP_WITNESS_UNAVAILABLE);
    assert_eq!(io.prove_calls, 1, "the refusal came from the witness");
}

#[test]
fn k1_prove_spends_one_query_per_file() {
    // Nine witness-requiring ranges in one file: the guard marks the
    // first and the prove step runs exactly one query for all of
    // them, however large the group.
    let held = k1_red_identity();
    let entries: Vec<MapEntry> = (0..9)
        .map(|index| k1_red_entry(0x7f00_0000 + index * 0x1000, b"r-xp"))
        .collect();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let reads: std::collections::BTreeMap<(u64, u64), scopekit_identity::file::keys::StatFileId> =
        entries
            .iter()
            .map(|entry| ((entry.start, entry.end), held))
            .collect();
    let mut io = K1RedIo::overlay(reads);
    let outcome = run_k1_guard(&mut io, held, &group)
        .expect("the guard marks a multi-range overlay group unproven");
    assert_eq!(
        outcome,
        GuardOutcome::UnprovenOverlay {
            range: (entries[0].start, entries[0].end),
        },
        "the outcome names the first witness-requiring range"
    );
    assert_eq!(io.prove_calls, 0, "marking spends nothing");
    io.script_same_file();
    assert!(
        run_k1_prove(&mut io, held, outcome).is_none(),
        "one verdict joins the whole file"
    );
    assert_eq!(io.prove_calls, 1, "exactly one query ran for nine ranges");
    assert_eq!(io.witness_used, 1, "exactly one budget unit spent");
}

#[test]
fn k1_guard_witness_unavailable_refuses_with_gap() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    io.script_unavailable();
    let reason = run_k1_prove(&mut io, held, outcome)
        .expect("an unavailable witness refuses, never silently joins");
    assert!(
        reason.contains("original_file_unproven"),
        "unavailability carries the finite gap, got {reason:?}"
    );
    assert_eq!(
        io.prove_calls, 1,
        "the failed attempt still spends the budget"
    );
}

#[test]
fn k1_guard_anchor_binding_failure_refuses_with_gap() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("the guard marks an equal overlay range unproven");
    io.script_binding_failed();
    let reason = run_k1_prove(&mut io, held, outcome)
        .expect("an anchor binding failure refuses with the named gap");
    assert!(
        reason.contains("original_file_unproven"),
        "binding failure carries the finite gap, got {reason:?}"
    );
    assert_eq!(
        io.prove_calls, 1,
        "the failed attempt still spends the budget"
    );
}

#[test]
fn explicit_userspace_deep_scan_witness_stays_off() {
    // Explicit `--identity-backend userspace` loads no BPF: the
    // production deep-scan witness refuses with its named reason,
    // spending neither budget nor query.
    use crate::discovery::overlay_witness::witness_stats_for_test;
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(1), std::process::id()).unwrap();
    let file = std::fs::File::open("/dev/null").unwrap();
    let held = MappedFile {
        identity: k1_red_identity(),
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    let mut budget = CaptureWorkBudget::default();
    budget.set_explicit_userspace();
    let mut io = ProcScanIo::new();
    let (queries_before, _) = witness_stats_for_test();
    let outcome = io.prove_original_file_diagnosed(
        &view,
        &file,
        &held,
        k1_red_key(),
        (0x7f00_0000, 0x7f00_1000),
        &mut budget,
    );
    assert_eq!(
        outcome.verdict,
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    );
    assert_eq!(
        outcome.diagnosis.map(|diagnosis| diagnosis.stage),
        Some(WitnessStage::ExplicitUserspace)
    );
    assert_eq!(io.witness_used(), 0, "the refusal spends no budget");
    let (queries_after, _) = witness_stats_for_test();
    assert_eq!(
        queries_before, queries_after,
        "the refusal runs no witness query"
    );
    let mut join_io = ProcScanIo::new();
    let reason = witness_join(
        &mut join_io,
        &view,
        &file,
        &held,
        k1_red_key(),
        (0x7f00_0000, 0x7f00_1000),
        &mut budget,
    )
    .expect("explicit userspace refuses with a gap");
    assert_eq!(
        reason,
        "original_file_unproven: kernel witness unavailable: \
             explicit userspace disables the kernel witness"
    );
}

#[test]
fn auto_deep_scan_witness_attempts_a_query() {
    // Twin: without the explicit flag the production witness
    // spends its budget and runs a query (which fails at load in
    // an unprivileged unit test, but still counts).
    use crate::discovery::overlay_witness::witness_stats_for_test;
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(1), std::process::id()).unwrap();
    let file = std::fs::File::open("/dev/null").unwrap();
    let held = MappedFile {
        identity: k1_red_identity(),
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    let mut budget = CaptureWorkBudget::default();
    let mut io = ProcScanIo::new();
    let (queries_before, _) = witness_stats_for_test();
    let outcome = io.prove_original_file_diagnosed(
        &view,
        &file,
        &held,
        k1_red_key(),
        (0x7f00_0000, 0x7f00_1000),
        &mut budget,
    );
    assert_eq!(io.witness_used(), 1, "the attempt spends its budget");
    let (queries_after, _) = witness_stats_for_test();
    assert!(
        queries_after > queries_before,
        "the attempt runs a witness query"
    );
    // The unprivileged load fails, but never at the explicit stage.
    assert_ne!(
        outcome.diagnosis.map(|diagnosis| diagnosis.stage),
        Some(WitnessStage::ExplicitUserspace)
    );
}

#[test]
fn k1_guard_non_overlay_keys_join_without_witness() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    // No script: any witness consultation fails loud.
    let mut io = K1RedIo::ext4(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    assert_eq!(io.held_magic, Some(K1_RED_EXT4_MAGIC));
    let outcome =
        run_k1_guard(&mut io, held, &[&entry]).expect("non-overlay keys keep today's join");
    assert_eq!(
        outcome,
        GuardOutcome::Proven,
        "no witness marking off overlayfs"
    );
    assert_eq!(io.prove_calls, 0, "the witness is never consulted");
    assert_eq!(io.witness_used, 0, "no budget spent off the witness path");
}

#[test]
fn k1_guard_legacy_refusal_needs_no_witness() {
    let held = k1_red_identity();
    let other = scopekit_identity::file::keys::StatFileId::from_word(42, 9, None);
    let entry = k1_red_entry(0x7f00_0000, b"r-xp");
    // No script: any witness consultation fails loud.
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        other,
    )]));
    let reason = run_k1_guard(&mut io, held, &[&entry])
        .expect_err("an already-unequal (dev, ino) keeps today's refusal");
    assert!(
        reason.contains("names more than one file"),
        "the legacy refusal text stands, got {reason:?}"
    );
    assert_eq!(io.prove_calls, 0, "the witness is never consulted");
    assert_eq!(io.witness_used, 0, "no budget spent off the witness path");
}

#[test]
fn k1_guard_data_range_needs_no_witness() {
    let held = k1_red_identity();
    let entry = k1_red_entry(0x7f00_0000, b"r--p");
    // No script: any witness consultation fails loud.
    let mut io = K1RedIo::overlay(std::collections::BTreeMap::from([(
        (entry.start, entry.end),
        held,
    )]));
    let outcome = run_k1_guard(&mut io, held, &[&entry])
        .expect("a data range keeps the legacy equality join");
    assert_eq!(outcome, GuardOutcome::Proven, "data ranges need no witness");
    assert_eq!(io.prove_calls, 0, "only caller ranges consult the witness");
    assert_eq!(io.witness_used, 0, "no budget spent off the witness path");
}

/// Full-scan fixture for one overlay-held provider file: scripted
/// maps over a small real ELF (`/bin/true` copied under a `.so`
/// name), zeroed memory, an overlayfs held identity whose
/// `(dev, ino)` equals the maps key, and a witness that either
/// delegates to the production original-file proof (which
/// early-outs, kernel-free, under scoped collection) or serves a
/// scripted verdict.
struct OverlayPublishFixture {
    maps: Vec<u8>,
    held: MappedFile,
    scripted: Option<WitnessOutcome>,
}

struct OverlayPublishMemory;

impl ScanMemory for OverlayPublishMemory {
    fn read_memory_at(&self, bytes: &mut [u8], _offset: u64) -> std::io::Result<usize> {
        bytes.fill(0);
        Ok(bytes.len())
    }
}

impl ScanIo for OverlayPublishFixture {
    type Memory = OverlayPublishMemory;

    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }

    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<OverlayPublishMemory> {
        Ok(OverlayPublishMemory)
    }

    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }

    fn held_identity(&mut self, _file: &File) -> Option<MappedFile> {
        Some(self.held)
    }

    fn range_identity(
        &mut self,
        _: &ProcessView,
        _: u64,
        _: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<scopekit_identity::file::keys::StatFileId>, String> {
        Ok(Ok(self.held.identity))
    }

    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        match self.scripted {
            Some(outcome) => outcome,
            None => prove_original_file_diagnosed(view.pid(), file, held, key, &[range], budget),
        }
    }
}

/// Drive one full deep scan over the overlay fixture: `collection`
/// installs the cgroup scoped-collection hook (the production
/// witness then deactivates, kernel-free), `scripted` replaces the
/// witness verdict instead of delegating to production.
fn scan_overlay_provider(
    dir: &tempfile::TempDir,
    collection: bool,
    scripted: Option<WitnessOutcome>,
) -> (ScanOutcome, std::path::PathBuf) {
    use std::os::unix::fs::MetadataExt as _;
    let so_path = dir.path().join("libprov.so");
    // A small real ELF under a `.so` name (the test image itself is
    // hundreds of megabytes and would blow the fixture's budget).
    let exe = std::fs::read("/bin/true").expect("a small system ELF reads");
    std::fs::write(&so_path, &exe).expect("the fixture provider writes");
    // The maps key comes from the same production function the
    // opened-file guard validates against (on btrfs the stat
    // device differs from the mapped device).
    let view =
        ProcessView::open(ProcessViewId::for_test(701), std::process::id()).expect("the test process opens");
    let key_file = std::fs::File::open(&so_path).expect("the fixture provider opens");
    let mut mounts = MountTableCache::default();
    let mut key_budget = CaptureWorkBudget::default();
    let key = crate::discovery::identity::retained_object_key_cached(
        &view,
        &key_file,
        &mut mounts,
        &mut key_budget,
    )
    .expect("the fixture key resolves");
    let (major, minor, ino) = (key.device.major, key.device.minor, key.inode);
    let maps = format!(
        "7f1000000000-7f1000001000 r-xp 00000000 {major:02x}:{minor:02x} {ino} {}\n\
             7f1000001000-7f1000002000 r--p 00001000 {major:02x}:{minor:02x} {ino} {}\n\
             7f1000002000-7f1000003000 rw-p 00002000 {major:02x}:{minor:02x} {ino} {}\n",
        so_path.display(),
        so_path.display(),
        so_path.display(),
    );
    // The held identity is the file's own stat namespace (what
    // `map_files` reports), distinct from the maps key above.
    let meta = std::fs::metadata(&so_path).expect("the fixture provider stats");
    let held = MappedFile {
        identity: scopekit_identity::file::keys::StatFileId::from_word(meta.dev(), meta.ino(), None),
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    let mut fixture = OverlayPublishFixture {
        maps: maps.into_bytes(),
        held,
        scripted,
    };
    let mut budget = CaptureWorkBudget::default();
    if collection {
        budget.set_collection_work(CollectionWork::new(|_| true));
    }
    let hooks = HookRegistry::builtin();
    let (outcome, _, _, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: std::slice::from_ref(&so_path),
            hooks: &hooks,
        },
        &view,
        &mut budget,
        &mut fixture,
        true,
    )
    .expect("the scan must complete, not error");
    (outcome, so_path)
}

/// An unavailable witness under scoped collection is a named gap,
/// not unfinished decoding: the object's decode cursor completes
/// (the gap is re-derived and named on every pass), so the view
/// holds no scan in progress and a cgroup member scan can finish.
/// The module itself still claims no finished tables scan. Twin: a
/// proven witness completes its cursor the same way.
#[test]
fn cgroup_scoped_unproven_witness_completes_its_decode_cursor() {
    let run = |collection: bool, magic: u64| {
        let mut fixture = BracketFixture::new(8, true);
        let identity = scopekit_identity::file::keys::StatFileId::from_word(37, 9, None);
        fixture.mapped = Some((identity, identity));
        fixture.held_magic = magic;
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
        .with_retained_file_facts(RetainedFileFacts::default());
        if collection {
            budget.set_collection_work(CollectionWork::new(|_| true));
        }
        let outcome = fixture.run(&mut budget).unwrap();
        (outcome, budget.take_retained_file_facts())
    };
    let (outcome, carried) = run(true, K1_RED_OVERLAY_MAGIC);
    assert_eq!(outcome.modules().len(), 1, "{:?}", outcome.skipped());
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .starts_with("original_file_unproven: kernel witness unavailable")),
        "the witness gap is named: {:?}",
        outcome.skipped()
    );
    assert!(!outcome.modules()[0].tables_scan_finished);
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 0,
        },
        "a fully decoded object waits on no later pass: {:?}",
        carried.decode_cursors_for_test()
    );
    // Twin: an ordinary filesystem proves the join and completes.
    let (outcome, carried) = run(true, 0xef53);
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "{:?}",
        outcome.skipped()
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 0
        }
    );
}

/// Cgroup inventory on an overlay rootfs: a pass that has asked its
/// share leaves the overlay provider without an answer from the
/// kernel until the next pass — but the scan must still
/// publish the found module with that named gap (PARTIAL coverage
/// downstream), never an empty view. No proof is claimed: the
/// tables scan never finishes on the degraded module.
#[test]
fn cgroup_scoped_scan_publishes_overlay_module_with_unproven_gap() {
    let dir = tempfile::tempdir().unwrap();
    let (outcome, so_path) = scan_overlay_provider(
        &dir,
        true,
        Some(WitnessOutcome {
            verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
            diagnosis: Some(WitnessDiagnosis {
                stage: WitnessStage::WaitsForNextPass,
            }),
        }),
    );
    let modules = outcome.modules();
    assert_eq!(
        modules.len(),
        1,
        "scoped collection publishes the found overlay module, got {modules:?} with skips {:?}",
        outcome.skipped(),
    );
    assert_eq!(modules[0].path, so_path.display().to_string());
    assert!(
        !modules[0].tables_scan_finished,
        "the degraded module claims no finished tables scan"
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip.reason
            == "original_file_unproven: kernel witness unavailable: \
                    this pass has asked its share; the next pass goes on"),
        "the named unavailable gap stands, got {:?}",
        outcome.skipped(),
    );
}

/// Healthy twin: without scoped collection the witness proves the
/// fresh mapping and the module joins with no unproven gap (the
/// `--system`/`--pid` shape on overlayfs).
#[test]
fn unscoped_scan_with_proven_witness_joins_without_gap() {
    let dir = tempfile::tempdir().unwrap();
    let (outcome, so_path) = scan_overlay_provider(
        &dir,
        false,
        Some(WitnessOutcome {
            verdict: WitnessVerdict::SameFile,
            diagnosis: None,
        }),
    );
    let modules = outcome.modules();
    assert_eq!(
        modules.len(),
        1,
        "a proven overlay module joins, got {modules:?} with skips {:?}",
        outcome.skipped(),
    );
    assert_eq!(modules[0].path, so_path.display().to_string());
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("original_file_unproven")),
        "a proven join carries no unproven gap, got {:?}",
        outcome.skipped(),
    );
}

/// Soundness twin: a proven-another-file verdict still refuses,
/// even under scoped collection — a stale lower mapping never
/// publishes the fresh upper file's facts.
#[test]
fn cgroup_scoped_scan_refuses_proven_stale_overlay_module() {
    let dir = tempfile::tempdir().unwrap();
    let (outcome, _) = scan_overlay_provider(
        &dir,
        true,
        Some(WitnessOutcome {
            verdict: WitnessVerdict::OtherFile,
            diagnosis: None,
        }),
    );
    assert!(
        outcome.modules().is_empty(),
        "a proven-stale mapping never publishes, got {:?}",
        outcome.modules(),
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("original_file_unproven")),
        "the stale refusal carries the finite gap, got {:?}",
        outcome.skipped(),
    );
}

/// Boundary twins: budget exhaustion and anchor failure say
/// nothing against the file either, so under scoped collection the
/// module is published with that gap and claims no finished tables.
#[test]
fn cgroup_scoped_scan_publishes_exhausted_and_anchor_failures_with_their_gap() {
    for verdict in [
        WitnessVerdict::Failed(WitnessFailure::BudgetExhausted),
        WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (outcome, _) = scan_overlay_provider(
            &dir,
            true,
            Some(WitnessOutcome {
                verdict,
                diagnosis: None,
            }),
        );
        assert!(
            matches!(outcome.modules(), [module] if !module.tables_scan_finished),
            "{verdict:?}: {:?}",
            outcome.modules(),
        );
        assert!(
            (outcome.skipped().iter()).any(|skip| Some(&*skip.reason) == verdict.gap_reason()),
            "{verdict:?}: {:?}",
            outcome.skipped(),
        );
    }
}

/// Scope twin: without scoped collection an unavailable witness
/// keeps refusing (the `--system`/`--pid` fail-closed shape where
/// the proof substrate itself is broken) — only the
/// userspace-only cgroup path degrades.
/// How the fallback fixture answers a `map_files` open: serve a
/// fixture file (cloned per open), or fail with a scripted errno.
enum MapFilesScript {
    Serve(File),
    Fail(i32),
}

/// A scan fixture whose target-root open is scripted while its
/// `map_files` range opens a real fixture file: the sandboxed-process
/// shape (an unreachable root, a working `map_files` route), with the
/// maps key, guards and ELF facts all real.
struct MapFilesFallbackFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    key: ObjectKey,
    view: ProcessView,
    maps: String,
    mem: File,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    /// Scripted target-root open failure; `None` performs the real
    /// open (the healthy route).
    root_failure: Option<MappedOpenError>,
    map_files: MapFilesScript,
    /// Scripted `vm_file` identities (held fd with its filesystem
    /// magic, target range).
    mapped: Option<(
        scopekit_identity::file::mapped::MappedFile,
        scopekit_identity::file::keys::StatFileId,
    )>,
    /// A held handle to the fixture file after its path was
    /// unlinked: the replaced-on-disk shape (the maps line reads
    /// `<path> (deleted)` while the running bytes stay open).
    deleted_held: Option<File>,
    /// Scripted mount-table emptiness for the exemption probe;
    /// `None` runs the live probe (this fixture's own table reads
    /// nonempty). `Some(false)` scripts both collapsed states at
    /// once: an unreadable and a nonempty table both keep the guard.
    mountinfo_empty: Option<bool>,
    /// Scripted re-stated key of the served file for the
    /// exempt-path maps-key check; `None` stats the live fd.
    restated: Option<ObjectKey>,
    /// Scripted re-stat failure for the exempt-path maps-key
    /// check; `Some` fails the re-stat instead of keying the fd.
    restated_err: Option<String>,
}

struct MapFilesFallbackMemory {
    file: File,
}

impl ScanMemory for MapFilesFallbackMemory {
    fn read_memory_at(&self, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
        self.file.read_at(bytes, offset)
    }
}

impl ScanIo for MapFilesFallbackFixture {
    type Memory = MapFilesFallbackMemory;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(
            self.maps.as_bytes().to_vec(),
        )))
    }
    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<MapFilesFallbackMemory> {
        Ok(MapFilesFallbackMemory {
            file: self.mem.try_clone()?,
        })
    }
    fn open_mapped_object(
        &mut self,
        view: &ProcessView,
        path: &str,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, MappedOpenError> {
        self.log.borrow_mut().push(format!("root open {path}"));
        match &self.root_failure {
            Some(failure) => Err(failure.clone()),
            // The healthy route: the real open, mirroring the
            // default (the fixture path exists under our own root).
            None => match view.with_filesystem(budget, |filesystem, _| {
                Ok(filesystem.open_mapped_object(Path::new(path)))
            }) {
                Ok(opened) => opened,
                Err(reason) => Err(MappedOpenError {
                    reason,
                    foreign_target_root: None,
                    errno: None,
                }),
            },
        }
    }
    fn open_map_files(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        self.log
            .borrow_mut()
            .push(format!("map_files {start:x}-{end:x} pid {}", view.pid()));
        match &self.map_files {
            MapFilesScript::Serve(file) => file.try_clone(),
            MapFilesScript::Fail(errno) => Err(std::io::Error::from_raw_os_error(*errno)),
        }
    }
    fn held_identity(&mut self, file: &File) -> Option<scopekit_identity::file::mapped::MappedFile> {
        match self.mapped {
            Some((held, _)) => Some(held),
            None => crate::discovery::identity::self_mapped_file(file).ok(),
        }
    }
    fn range_identity(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<scopekit_identity::file::keys::StatFileId>, String> {
        match self.mapped {
            Some((_, range)) => Ok(Ok(range)),
            None => view.run_while_same(|| {
                scopekit_identity::file::map_files::map_files_identity(view.pid(), start, end)
            }),
        }
    }
    fn target_mountinfo_is_empty(
        &mut self,
        view: &ProcessView,
        mounts: &mut crate::process::MountTableCache,
        budget: &mut CaptureWorkBudget,
    ) -> bool {
        match self.mountinfo_empty {
            Some(scripted) => scripted,
            // The live probe, deciding through the shared predicate.
            None => mountinfo_read_is_empty(&view.open_then_cached_mountinfo(
                |_| Ok(()),
                mounts,
                budget,
            )),
        }
    }
    fn restated_fd_key(&mut self, file: &File) -> std::io::Result<ObjectKey> {
        if let Some(reason) = &self.restated_err {
            return Err(std::io::Error::other(reason.clone()));
        }
        match self.restated {
            Some(key) => Ok(key),
            // The live re-stat, mirroring the default.
            None => file.metadata().map(|metadata| ObjectKey {
                device: Device {
                    major: u64::from(libc::major(metadata.dev())),
                    minor: u64::from(libc::minor(metadata.dev())),
                },
                inode: metadata.ino(),
            }),
        }
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

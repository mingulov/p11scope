/// A writer that fails every write with a distinctive error, so a
/// report-write failure is attributable to the writer, never the
/// scan.
struct FailingWriter;
impl std::io::Write for FailingWriter {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("injected report-write failure"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Exit-1 derivation: after a successful system scan, a report-write
/// failure exits 1 even though the machine was read. The healthy
/// run first proves the scan works in this environment, so the
/// failing run pins the writer, not the scan.
#[test]
fn successful_system_scan_with_failing_writer_fails_the_command() {
    let mut healthy = Vec::new();
    let code = super::run_with_writer(
        &[],
        &[],
        &crate::discovery::hooks::HookRegistry::builtin(),
        true,
        None,
        &mut healthy,
    )
    .expect("the system scan must succeed in this environment");
    assert_eq!(code, 0);
    assert!(!healthy.is_empty());
    let error = super::run_with_writer(
        &[],
        &[],
        &crate::discovery::hooks::HookRegistry::builtin(),
        true,
        None,
        &mut FailingWriter,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("injected report-write failure"),
        "the writer failure must surface: {error:#}"
    );
}

/// `inventory --manifest` refuses a manifest that names getters by
/// name (it never hooks one), instead of a misleading mapping refusal.
#[test]
fn inventory_refuses_a_getter_manifest_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("getters.json");
    let manifest = crate::plan::tests::getter_only_manifest(&[("C_GetFunctionList", 0x1a70)]);
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let error = super::read_count_manifest_file(
        &path,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains(super::INVENTORY_GETTER_REFUSAL),
        "{error:#}"
    );
}

/// `inventory --manifest` reads operator manifests through its own
/// budgeted reader: deeply nested bytes are a typed refusal, never
/// a crash. Plain brackets hit serde_json's recursion limit; the
/// RUSTSEC-2026-0650 proof-of-concept shape (inert without serde's
/// `raw_value` feature, which this workspace does not enable)
/// parses and is refused by the schema gate. The valid doc reads
/// back its single object (positive control).
#[test]
fn count_manifest_read_deep_nesting_is_a_typed_refusal() {
    let (_dir, doc) = count_manifest_doc();
    let back = super::read_count_manifest_file(
        &doc,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .unwrap();
    assert_eq!(back.objects.len(), 1);
    let dir = tempfile::tempdir().unwrap();
    let brackets = dir.path().join("brackets.json");
    std::fs::write(
        &brackets,
        format!("{}1{}", "[".repeat(10_000), "]".repeat(10_000)),
    )
    .unwrap();
    let err = super::read_count_manifest_file(
        &brackets,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("parsing manifest"), "{err}");
    let probe = dir.path().join("probe.json");
    std::fs::write(
        &probe,
        crate::inventory::saved_report::rustsec_2026_0650_probe(400),
    )
    .unwrap();
    let err = super::read_count_manifest_file(
        &probe,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("parsing manifest") || err.contains("schema mismatch"),
        "typed manifest refusal, got {err:?}"
    );
}

#[test]
fn progress_gate_tracks_the_dashboard_switch() {
    // The `progress!` gate (and the census lines routed through
    // it) reads this switch: off while the dashboard owns the
    // terminal, restored after. Output-only while flipped; the
    // guard restores the previous setting and serializes with
    // every other test-side owner.
    let guard = super::ProgressLinesGuard::new(false);
    assert!(!super::progress_lines_on());
    guard.set(true);
    assert!(super::progress_lines_on());
}

#[test]
fn no_route_userspace_pass_takes_the_witness() {
    // RED: a userspace-mechanics pass proves its refused overlay
    // keys through the private witness exactly when the selection
    // allows BPF and the sweep planned proof but runs no kernel
    // run (auto fell back). Explicit userspace never loads BPF;
    // kernel passes already prove through their own run; without
    // proof demand nothing loads.
    assert!(no_route_userspace_witness(
        false,
        true,
        &PassAttempt::Userspace
    ));
    assert!(!no_route_userspace_witness(
        true,
        true,
        &PassAttempt::Userspace
    ));
    assert!(!no_route_userspace_witness(
        false,
        false,
        &PassAttempt::Userspace
    ));
    assert!(!no_route_userspace_witness(
        false,
        true,
        &PassAttempt::Kernel { threshold: None }
    ));
}

#[test]
fn aimed_system_capture_lowers_without_shared_reserve() {
    let hints = vec![std::path::PathBuf::from("/opt/provider.so")];
    assert_eq!(
        super::collector_admission_scope(&hints, false),
        crate::plan::AdmissionScope::Named
    );
}

#[test]
fn unaimed_system_capture_keeps_shared_reserve() {
    assert_eq!(
        super::collector_admission_scope(&[], false),
        crate::plan::AdmissionScope::Shared
    );
}

#[test]
fn pid_capture_is_always_named() {
    assert_eq!(
        super::collector_admission_scope(&[], true),
        crate::plan::AdmissionScope::Named
    );
}

/// Under confinement the empty explanation names the observer-profile
/// fix instead of sudo; without the named gap the sudo advice stays.
#[test]
fn empty_explanation_prefers_the_confinement_fix_to_sudo() {
    fn collection() -> super::Collection {
        super::Collection {
            enumerated: vec![1001, 1002],
            selected: vec![1001],
            cap: 256,
            cap_hit: false,
            members: vec![super::MemberResult {
                read_ns: None,
                libraries: None,
                pid: 1001,
                view: super::ProcessViewId::for_test(0),
                status: super::MemberStatus::Unreadable {
                    reason: "the process generation could not be pinned: Permission denied (os error 13)".into(),
                },
                work_disposition: super::MemberWorkDisposition::NoBudgetStop,
                own_work: 0,
                generation: None,
                complete_scan: None,
                application: super::InspectApplicationResult::Unknown(
                    super::InspectIdentityUnknown::NotExamined,
                ),
                mapping_scan_completed: false,
                hints_examined: false,
                modules: Vec::new(),
                examined: Vec::new(),
                pins: super::PinnedObjects::empty(),
                gaps: Vec::new(),
                scan_ms: 0,
            }],
            scope_gaps: Vec::new(),
            proc_list_failed: false,
            sweep: Vec::new(),
            sweep_unavailable: std::collections::BTreeSet::new(),
            budget: crate::discovery::scan::CaptureWorkBudget::default(),
            digests: std::collections::BTreeMap::new(),
            generations: std::collections::BTreeMap::new(),
            unchanged: Default::default(),
            stopped: false,
        }
    }
    let confined = vec![super::PidGap::scope(super::Skipped {
        subject: crate::process_access::CHECK_NAME.into(),
        reason: "confinement (the named gap carries the label)".into(),
    })];
    let text = super::empty_explanation(&collection(), 0, &confined);
    assert!(
        text.contains("--security-opt apparmor=p11scope-observer"),
        "{text}"
    );
    assert!(!text.contains("sudo p11scope"), "{text}");
    let plain = super::empty_explanation(&collection(), 0, &[]);
    let fix = crate::caps::Rights::current()
        .read_fix(&crate::caps::current_binary(), "inspect --system");
    assert!(plain.contains(&fix), "{plain}");
}

fn shared_with(
    selection: IdentityBackendSelection,
    checks: ScriptedIdentityChecks,
) -> (IdentityShared, *const ScriptedIdentityChecks) {
    // The shared state owns the scripted checks; the raw pointer
    // reads back call counts (the Arc outlives the test).
    let checks = Box::new(checks);
    let ptr: *const ScriptedIdentityChecks = &*checks;
    let shared = std::sync::Arc::new(std::sync::Mutex::new(IdentityRunShared::new(
        selection, checks,
    )));
    (shared, ptr)
}

/// A 1-object count-manifest document over a real file, modeled on
/// identity's `count_manifest_file` helper.
fn count_manifest_doc() -> (tempfile::TempDir, std::path::PathBuf) {
    use p11scope_manifest::manifest::*;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("count-object.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let spelling = path.to_str().unwrap().to_string();
    let manifest = Manifest {
        schema: SCHEMA.into(),
        module_path: spelling.clone(),
        objects: vec![ObjectRecord {
            id: 0,
            path: spelling.clone(),
            identity: inspected.identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path: spelling,
            device_major: mapping.device_major,
            device_minor: mapping.device_minor,
            inode: mapping.inode,
            identity: inspected.identity,
        }],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version {
                major: 2,
                minor: 40,
            }),
            walk: WalkOutcome::Full,
            functions: vec![FunctionRecord {
                name: "C_Initialize".into(),
                resolution: Resolution::NullPointer,
            }],
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: Default::default(),
        getters: Vec::new(),
    };
    assert!(crate::manifest_input::validate_structure(&manifest).is_empty());
    let doc = dir.path().join("count.json");
    std::fs::write(&doc, serde_json::to_vec(&manifest).unwrap()).unwrap();
    (dir, doc)
}

fn empty_collection() -> super::Collection {
    super::Collection {
        enumerated: Vec::new(),
        selected: Vec::new(),
        cap: 0,
        cap_hit: false,
        members: Vec::new(),
        scope_gaps: Vec::new(),
        proc_list_failed: false,
        sweep: Vec::new(),
        sweep_unavailable: std::collections::BTreeSet::new(),
        budget: crate::discovery::scan::CaptureWorkBudget::new(
            crate::discovery::scan::ScanLimits {
                per_object_bytes: 8 << 20,
                total_bytes: 64 << 20,
            },
        ),
        digests: std::collections::BTreeMap::new(),
        generations: std::collections::BTreeMap::new(),
        unchanged: Default::default(),
        stopped: false,
    }
}

#[test]
fn count_manifest_reservation_holds_one_row_per_object() {
    // The pin-phase reservation: a readable manifest holds one
    // collector row per object before member pins take them; a
    // bad path reserves nothing (the pin phase gaps it). Counting
    // spends no budget: first-come ordering keeps scans ahead of
    // manifest reads.
    let (_dir, doc) = count_manifest_doc();
    let budget = crate::discovery::scan::CaptureWorkBudget::default();
    let mut table = crate::discovery::handle_table::HandleTable::new(
        crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES,
    );
    let io_before = budget.attempted_io_bytes();
    super::reserve_count_manifest_rows(
        &mut table,
        &[
            doc,
            std::path::PathBuf::from("/nonexistent/count-manifest.json"),
        ],
        &budget,
    );
    assert_eq!(
        table.scan_cap(),
        crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES - 1,
        "the one-object doc holds one row; the bad path holds none"
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        io_before,
        "counting spends no budget"
    );
}

#[test]
fn staged_count_manifest_defers_to_the_next_pass() {
    // A count manifest deferred by a full collector table waits
    // for the next pass (retried every pass), never "skipped
    // permanently": the row carries the count-manifest wait text.
    // The zero-cap table defers every trusted-class filing, so no
    // prefill can mask the row text.
    let (_dir, doc) = count_manifest_doc();
    let mut collection = empty_collection();
    let mut bound = super::bind_collection(&mut collection);
    let mut table = crate::discovery::handle_table::HandleTable::new(0);
    super::prepare_count_manifests(
        &mut collection,
        &mut bound,
        std::slice::from_ref(&doc),
        0,
        0,
        &mut table,
        false,
    );
    assert_eq!(collection.scope_gaps.len(), 1);
    assert!(
        collection.scope_gaps[0]
            .reason
            .contains(crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST),
        "the deferral waits for the next pass: {:?}",
        collection.scope_gaps[0].reason
    );
}

#[test]
fn staged_count_manifest_oneshot_names_no_retry() {
    // One-shot twin of the next-pass deferral above: a count
    // manifest deferred by a full table in a one-shot run names
    // the terminal wait — the run never retries, so no "next
    // pass". The zero-cap table defers every trusted-class filing,
    // so no prefill can mask the row text.
    let (_dir, doc) = count_manifest_doc();
    let mut collection = empty_collection();
    let mut bound = super::bind_collection(&mut collection);
    let mut table = crate::discovery::handle_table::HandleTable::new(0);
    super::prepare_count_manifests(
        &mut collection,
        &mut bound,
        std::slice::from_ref(&doc),
        0,
        0,
        &mut table,
        true,
    );
    assert_eq!(collection.scope_gaps.len(), 1);
    assert!(
        collection.scope_gaps[0]
            .reason
            .contains(crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST_ONESHOT),
        "the one-shot deferral names the terminal wait: {:?}",
        collection.scope_gaps[0].reason
    );
    assert!(
        !collection.scope_gaps[0].reason.contains("next pass"),
        "no next pass in a one-shot run: {:?}",
        collection.scope_gaps[0].reason
    );
}

#[test]
fn oneshot_reasons_name_the_terminal_wait() {
    // The one-shot reason table: one-shot runs never retry, so
    // member pins file the inspect reason (terminal tail) and
    // count manifests file the one-shot count reason (terminal
    // gap); multi-pass runs keep the retry reasons. The count
    // twin above proves the flag reaches its sink end to end; the
    // member sink shares the same threaded chain, and the inspect
    // tail itself is pinned in the identity tests.
    assert_eq!(
        super::member_pin_reason(true),
        crate::discovery::handle_table::DeferredReason::Inspect,
    );
    assert_eq!(
        super::member_pin_reason(false),
        crate::discovery::handle_table::DeferredReason::Live,
    );
    assert_eq!(
        super::count_manifest_reason(true),
        crate::discovery::handle_table::DeferredReason::CountManifestOneShot,
    );
    assert_eq!(
        super::count_manifest_reason(false),
        crate::discovery::handle_table::DeferredReason::CountManifest,
    );
}

#[test]
fn count_manifest_fifo_counts_zero_without_blocking() {
    // A count manifest replaced with a FIFO: the first pass
    // consumes the writer's bytes; the next pass must refuse
    // promptly — it is not a regular file, so it reserves nothing
    // (the pin phase gaps it) — instead of blocking in open
    // forever. The probe runs on a thread with a bounded wait; on
    // failure a writer-side open releases the blocked reader, so
    // RED never hangs the suite.
    use std::os::unix::ffi::OsStrExt as _;
    let (_dir, doc) = count_manifest_doc();
    let bytes = std::fs::read(&doc).unwrap();
    let fifo_dir = tempfile::tempdir().unwrap();
    let fifo = fifo_dir.path().join("count.json");
    let raw = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: NUL-free path, mode bits only.
    assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o644) }, 0);
    let budget = crate::discovery::scan::CaptureWorkBudget::default();
    let writer = std::thread::spawn({
        let fifo = fifo.clone();
        let bytes = bytes.clone();
        move || {
            std::fs::write(&fifo, &bytes).unwrap();
        }
    });
    assert_eq!(
        super::count_manifest_objects_for_reservation(&fifo, &budget),
        0,
        "the consumed first pass counts nothing (length mismatch)"
    );
    // A transient self-reader, opened only after the code ran: it
    // releases a writer the code never read from (the fixed path
    // refuses without opening), so the join below always completes.
    // When the code consumed the writer, this open and close is a
    // no-op on an empty writerless fifo.
    let releaser = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo)
        .unwrap();
    writer.join().unwrap();
    drop(releaser);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let probe = std::thread::spawn({
        let fifo = fifo.clone();
        move || {
            let budget = crate::discovery::scan::CaptureWorkBudget::default();
            let _ = done_tx.send(super::count_manifest_objects_for_reservation(
                &fifo, &budget,
            ));
        }
    });
    let got = done_rx.recv_timeout(std::time::Duration::from_secs(15));
    if got.is_err() {
        let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
    }
    let got = got.expect("the count must not block on a writerless FIFO");
    probe.join().unwrap();
    assert_eq!(got, 0, "a FIFO reserves nothing");
}

/// Advisory-only reservation: unreadable or invalid manifests
/// count zero. Deeply nested bytes count zero, never crash; the
/// valid doc counts its single object (positive control).
#[test]
fn count_manifest_reservation_deep_nesting_counts_zero() {
    let (_dir, doc) = count_manifest_doc();
    let budget = crate::discovery::scan::CaptureWorkBudget::default();
    assert_eq!(
        super::count_manifest_objects_for_reservation(&doc, &budget),
        1
    );
    let dir = tempfile::tempdir().unwrap();
    let brackets = dir.path().join("brackets.json");
    std::fs::write(
        &brackets,
        format!("{}1{}", "[".repeat(10_000), "]".repeat(10_000)),
    )
    .unwrap();
    assert_eq!(
        super::count_manifest_objects_for_reservation(&brackets, &budget),
        0
    );
    let probe = dir.path().join("probe.json");
    std::fs::write(
        &probe,
        crate::inventory::saved_report::rustsec_2026_0650_probe(400),
    )
    .unwrap();
    assert_eq!(
        super::count_manifest_objects_for_reservation(&probe, &budget),
        0
    );
}

#[test]
fn count_manifest_growing_file_is_bounded() {
    // Post-fstat growth must neither hang the count nor slurp
    // unboundedly: the writer holds the manifest open past the size
    // check with only half the bytes written and no EOF coming. A
    // FIFO embodies the arrival deterministically — a regular
    // file's growth cannot interleave deterministically — and the
    // pinned fstat plus bounded exact-length read refuses both
    // identically. The probe runs on a thread with a bounded wait;
    // the writer closes on release, so RED never hangs the suite.
    use std::io::Write as _;
    use std::os::unix::ffi::OsStrExt as _;
    let (_dir, doc) = count_manifest_doc();
    let bytes = std::fs::read(&doc).unwrap();
    assert!(bytes.len() > 1, "the doc has bytes to split");
    let fifo_dir = tempfile::tempdir().unwrap();
    let fifo = fifo_dir.path().join("count.json");
    let raw = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: NUL-free path, mode bits only.
    assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o644) }, 0);
    // A transient self-reader: the writer's open succeeds
    // whether or not the code under test ever reads, then it drops
    // once half the bytes are in — the writer itself holds the
    // fifo open past the size check from there.
    let releaser = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo)
        .unwrap();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let (half_tx, half_rx) = std::sync::mpsc::channel::<()>();
    let writer = std::thread::spawn({
        let fifo = fifo.clone();
        let bytes = bytes.clone();
        move || {
            let mut file = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
            file.write_all(&bytes[..bytes.len() / 2]).unwrap();
            file.flush().unwrap();
            let _ = half_tx.send(());
            let _ = stop_rx.recv();
        }
    });
    half_rx.recv().unwrap();
    drop(releaser);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let probe = std::thread::spawn({
        let fifo = fifo.clone();
        move || {
            let budget = crate::discovery::scan::CaptureWorkBudget::default();
            let _ = done_tx.send(super::count_manifest_objects_for_reservation(
                &fifo, &budget,
            ));
        }
    });
    let got = done_rx.recv_timeout(std::time::Duration::from_secs(15));
    drop(stop_tx);
    let got = got.expect("the count must not wait out post-fstat growth");
    probe.join().unwrap();
    writer.join().unwrap();
    assert_eq!(got, 0, "a growing file reserves nothing");
}

#[test]
fn prepare_count_manifests_charges_retained_prearm_prior() {
    // Packet 6.13 round-3 (re-audit finding 3): per-pass count pins
    // charge already-retained pre-arm usage against the shared cap —
    // a full retained set refuses one more count object by budget.
    let (_dir, doc) = count_manifest_doc();
    let mut collection = empty_collection();
    let mut bound = super::bind_collection(&mut collection);
    let mut table = crate::discovery::handle_table::HandleTable::new(1000);
    super::prepare_count_manifests(
        &mut collection,
        &mut bound,
        std::slice::from_ref(&doc),
        512,
        0,
        &mut table,
        false,
    );
    assert!(bound.count_manifests.is_empty());
    assert_eq!(collection.scope_gaps.len(), 1);
    assert!(
        collection.scope_gaps[0].reason.contains("512-object limit"),
        "over-budget count pin refuses by budget: {:?}",
        collection.scope_gaps[0].reason
    );
    // Control: the same document without retained usage pins — it is
    // refused later for scope reasons (nothing collected), not budget.
    let mut collection = empty_collection();
    let mut bound = super::bind_collection(&mut collection);
    let mut table = crate::discovery::handle_table::HandleTable::new(1000);
    super::prepare_count_manifests(
        &mut collection,
        &mut bound,
        std::slice::from_ref(&doc),
        0,
        0,
        &mut table,
        false,
    );
    assert!(bound.count_manifests.is_empty());
    assert_eq!(collection.scope_gaps.len(), 1);
    let reason = &collection.scope_gaps[0].reason;
    assert!(
        reason.contains("no process that uses the library"),
        "{reason}"
    );
    assert!(!reason.contains("object limit"), "{reason}");
}

/// D3d: forced preflight refuses each arm with its finite label,
/// and cheap failures never reach the session attempt.
#[test]
fn d3d_preflight_refuses_each_arm_with_its_finite_label() {
    for reason in [
        IdentityUnavailable::NumberingMismatch,
        IdentityUnavailable::NumberingUnknown,
        IdentityUnavailable::KernelFixMissing,
        IdentityUnavailable::NoTaskIterPidfd,
        IdentityUnavailable::NoBtf,
        IdentityUnavailable::PermissionDenied,
        IdentityUnavailable::LoadFailed,
        IdentityUnavailable::ProbeFailed,
        IdentityUnavailable::FdHeadroom,
    ] {
        let checks = ScriptedIdentityChecks::refuse(reason);
        match preflight_forced_kernel(&checks) {
            Err(got) => assert_eq!(got, reason, "arm {}", reason.label()),
            Ok(_) => panic!("arm {} must refuse", reason.label()),
        }
        assert_eq!(
            forced_kernel_refusal(reason),
            format!(
                "--identity-backend kernel: kernel identity is unavailable: {}",
                reason.label()
            )
        );
        // Cheap arms never load; session arms load exactly once.
        let expect_session = matches!(
            reason,
            IdentityUnavailable::PermissionDenied
                | IdentityUnavailable::LoadFailed
                | IdentityUnavailable::ProbeFailed
                | IdentityUnavailable::FdHeadroom
        );
        assert_eq!(
            checks.session_calls.load(Ordering::SeqCst),
            usize::from(expect_session),
            "arm {}",
            reason.label()
        );
        assert!(
            checks.numbering_calls.load(Ordering::SeqCst) >= 1,
            "arm {}",
            reason.label()
        );
    }
}

/// D3d: userspace never consults capability or probe sources.
#[test]
fn d3d_userspace_selection_never_loads_or_probes() {
    let checks = ScriptedIdentityChecks::must_not_load();
    // decide_pass_attempt must not call anything for userspace,
    // with or without proof. checked via counts below using a
    // shared handle (must_not_load panics only on session).
    let (shared, ptr) = shared_with(IdentityBackendSelection::Userspace, checks);
    for has_proof in [false, true] {
        assert!(matches!(
            decide_pass_attempt(&shared, has_proof),
            super::PassAttempt::Userspace
        ));
    }
    let checks = unsafe { &*ptr };
    assert_eq!(checks.numbering_calls.load(Ordering::SeqCst), 0);
    assert_eq!(checks.btf_calls.load(Ordering::SeqCst), 0);
    assert_eq!(checks.session_calls.load(Ordering::SeqCst), 0);
    let shared = shared.lock().unwrap();
    assert_eq!(shared.summary().backend, super::IdentityBackend::Userspace);
    assert_eq!(shared.summary().fallback, None);
    assert!(!shared.loaded());
}

/// D3d: auto without proof never loads and stays userspace/null.
#[test]
fn d3d_auto_without_proof_never_loads() {
    let (shared, ptr) = shared_with(
        IdentityBackendSelection::Auto,
        ScriptedIdentityChecks::must_not_load(),
    );
    assert!(matches!(
        decide_pass_attempt(&shared, false),
        super::PassAttempt::Userspace
    ));
    let checks = unsafe { &*ptr };
    assert_eq!(checks.numbering_calls.load(Ordering::SeqCst), 0);
    assert_eq!(checks.btf_calls.load(Ordering::SeqCst), 0);
    assert_eq!(checks.session_calls.load(Ordering::SeqCst), 0);
    let shared = shared.lock().unwrap();
    assert_eq!(shared.summary().backend, super::IdentityBackend::Userspace);
    assert_eq!(shared.summary().fallback, None);
    assert!(!shared.loaded());
}

/// D3d: auto's first proof with cheap failures stays userspace
/// with the finite reason, sticky, without a session attempt.
#[test]
fn d3d_auto_cheap_failure_stays_userspace_sticky_without_session() {
    for reason in [
        IdentityUnavailable::NumberingMismatch,
        IdentityUnavailable::NumberingUnknown,
        IdentityUnavailable::KernelFixMissing,
        IdentityUnavailable::NoTaskIterPidfd,
        IdentityUnavailable::NoBtf,
    ] {
        let (shared, ptr) = shared_with(
            IdentityBackendSelection::Auto,
            ScriptedIdentityChecks::refuse(reason),
        );
        assert!(matches!(
            decide_pass_attempt(&shared, true),
            super::PassAttempt::Userspace
        ));
        // Sticky: a second proof pass consults nothing further.
        assert!(matches!(
            decide_pass_attempt(&shared, true),
            super::PassAttempt::Userspace
        ));
        let checks = unsafe { &*ptr };
        assert_eq!(
            checks.session_calls.load(Ordering::SeqCst),
            0,
            "{}",
            reason.label()
        );
        let shared = shared.lock().unwrap();
        assert_eq!(shared.summary().backend, super::IdentityBackend::Userspace);
        assert_eq!(shared.summary().fallback.as_deref(), Some(reason.label()));
        assert!(!shared.loaded());
    }
}

/// D3d: auto with passing cheap checks attempts kernel once per
/// pass decision (the session attempt itself is the eligibility
/// probe); the threshold rides along for the proof.
#[test]
fn d3d_auto_cheap_pass_attempts_kernel_with_threshold() {
    let (shared, ptr) = shared_with(
        IdentityBackendSelection::Auto,
        ScriptedIdentityChecks::session_fails(IdentityUnavailable::ProbeFailed),
    );
    match decide_pass_attempt(&shared, true) {
        super::PassAttempt::Kernel { threshold } => assert_eq!(
            threshold,
            Some(crate::discovery::kernel_identity::AUTO_KERNEL_PROOF_PID_THRESHOLD)
        ),
        super::PassAttempt::Userspace => panic!("cheap pass must attempt kernel"),
    }
    let checks = unsafe { &*ptr };
    assert_eq!(checks.numbering_calls.load(Ordering::SeqCst), 1);
    assert_eq!(checks.btf_calls.load(Ordering::SeqCst), 1);
    assert_eq!(checks.session_calls.load(Ordering::SeqCst), 0);
}

/// D3d: forced kernel attempts every proof pass with no cost
/// threshold and skips no-proof passes without loading.
#[test]
fn d3d_forced_kernel_bypasses_threshold_only() {
    let (shared, _) = shared_with(
        IdentityBackendSelection::Kernel,
        ScriptedIdentityChecks::session_fails(IdentityUnavailable::ProbeFailed),
    );
    assert!(matches!(
        decide_pass_attempt(&shared, false),
        super::PassAttempt::Userspace
    ));
    match decide_pass_attempt(&shared, true) {
        super::PassAttempt::Kernel { threshold } => assert_eq!(threshold, None),
        super::PassAttempt::Userspace => panic!("forced proof must attempt kernel"),
    }
}

/// A precreated dir, symlink or file at the probe path is refused,
/// never adopted: exclusive creation fails and the squatter survives.
#[test]
fn probe_dir_rejects_precreated_dir() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let scratch = tempfile::tempdir().expect("probe scratch");
    // A precreated directory with a sentinel inside.
    let taken = scratch.path().join("taken");
    std::fs::create_dir(&taken).expect("precreate dir");
    std::fs::write(taken.join("sentinel"), b"sentinel").expect("write sentinel");
    assert!(
        ProbeDir::create_at(&taken).is_err(),
        "a precreated probe dir must be refused, not adopted"
    );
    assert_eq!(
        std::fs::read(taken.join("sentinel")).expect("read sentinel"),
        b"sentinel"
    );
    // A precreated symlink to a victim dir.
    let victim = scratch.path().join("victim");
    std::fs::create_dir(&victim).expect("create victim");
    let link = scratch.path().join("linked");
    std::os::unix::fs::symlink(&victim, &link).expect("plant link");
    assert!(
        ProbeDir::create_at(&link).is_err(),
        "a symlinked probe path must be refused, not followed"
    );
    assert!(
        std::fs::symlink_metadata(&link)
            .expect("stat link")
            .is_symlink()
    );
    // A precreated regular file.
    let file = scratch.path().join("file");
    std::fs::write(&file, b"squatter").expect("write squatter");
    assert!(
        ProbeDir::create_at(&file).is_err(),
        "a precreated probe file must be refused"
    );
    // The happy path is an owned 0700 dir, removed on drop.
    let fresh = scratch.path().join("fresh");
    let dir = ProbeDir::create_at(&fresh).expect("fresh probe dir");
    let meta = std::fs::symlink_metadata(&fresh).expect("stat fresh");
    assert!(meta.is_dir());
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    drop(dir);
    assert!(!fresh.exists(), "drop removes the owned probe dir");
}

/// `Drop` removes only the directory this value created: a swapped-in
/// symlink is left alone and its target keeps its bytes.
#[test]
fn probe_dir_drop_skips_swapped_symlink() {
    let scratch = tempfile::tempdir().expect("probe scratch");
    let path = scratch.path().join("probe");
    let dir = ProbeDir::create_at(&path).expect("fresh probe dir");
    std::fs::remove_dir(&path).expect("remove probe dir");
    let victim = scratch.path().join("victim");
    std::fs::create_dir(&victim).expect("create victim");
    std::fs::write(victim.join("keep"), b"keep").expect("write keep");
    std::os::unix::fs::symlink(&victim, &path).expect("swap in link");
    drop(dir);
    assert_eq!(
        std::fs::read(victim.join("keep")).expect("read keep"),
        b"keep",
        "drop deleted through a swapped-in symlink"
    );
    assert!(
        std::fs::symlink_metadata(&path)
            .expect("stat link")
            .is_symlink(),
        "drop removed the swapped-in symlink"
    );
}

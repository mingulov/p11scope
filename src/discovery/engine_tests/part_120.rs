
/// A file-changed learned pin recovers on its own per-pass budget
/// across the pass boundary: the retry re-proves through the
/// production pin path against a fresh per-pass allowance — never the
/// capture budget — so recovery needs no capture credit and leaves
/// the capture allowance exactly as it found it. DetailedLegacy still
/// offers no renewable window; the per-pass budget is a separate small
/// allowance per retry attempt, like the per-tick pin bound.
#[test]
fn learned_pin_retry_recovers_on_its_pass_budget() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    // The production lifecycle: the default DetailedLegacy allowance,
    // the same object the retry below reuses.
    assert_eq!(
        engine.budget.policy(),
        crate::discovery::scan::DiscoveryPolicy::DetailedLegacy
    );
    let limits = engine.budget.limits();
    let work_ceiling = engine.budget.work_ceiling();
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.service_learned_files();
    assert!(
        !engine.learn.pending_learned.is_empty(),
        "the race requeues the candidate"
    );
    let attempted_before_retry = engine.budget.attempted_io_bytes();
    let work_before_retry = engine.budget.work_units_count();
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the retry stages on its pass budget"
    );
    // The retry drew no capture credit: the capture allowance is
    // exactly as the failed attempt left it — same policy, same
    // limits, same counters, still unexhausted, no sticky stop.
    assert_eq!(
        engine.budget.attempted_io_bytes(),
        attempted_before_retry,
        "the re-proof charges the pass budget, not the capture total"
    );
    assert_eq!(
        engine.budget.work_units_count(),
        work_before_retry,
        "the re-proof spends pass work, not capture work"
    );
    assert_eq!(
        engine.budget.policy(),
        crate::discovery::scan::DiscoveryPolicy::DetailedLegacy
    );
    assert_eq!(engine.budget.limits(), limits);
    assert_eq!(engine.budget.work_ceiling(), work_ceiling);
    assert!(
        engine.budget.attempted_io_bytes() < limits.total_bytes,
        "attempted I/O stays below the capture total"
    );
    assert!(
        engine.budget.remaining_window_io().unwrap() > 0,
        "the capture window still admits reads"
    );
    assert!(
        engine.budget.work_units_count() < work_ceiling,
        "work stays below the capture ceiling"
    );
    assert!(
        engine.budget.stopped_reason().is_none(),
        "no sticky stop latched"
    );
}

/// A file-changed learned pin still recovers when capture pressure
/// lands between the race and the retry: the first attempt requeues
/// on the production capture budget, the capture allowance then
/// exhausts the production way (charged reads, no budget touched
/// otherwise), and the retry re-proves against its own fresh per-pass
/// budget and stages — the capture budget stays exhausted throughout
/// (no capture credit, no hand-fed replacement).
#[test]
fn learned_pin_retry_recovers_when_pressure_lands_between_passes() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.service_learned_files();
    assert!(
        !engine.learn.pending_learned.is_empty(),
        "the race requeues the candidate"
    );
    // Capture pressure arrives between the passes, the way production
    // scans charge it (charged reads, no budget replacement).
    engine.budget.record_io(512 * 1024 * 1024);
    assert_eq!(
        engine.budget.remaining_window_io().unwrap(),
        0,
        "the capture allowance is spent before the retry"
    );
    let spent = engine.budget.attempted_io_bytes();
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the retry stages on its pass budget despite exhausted capture credit"
    );
    assert!(engine.learn.learned_settled.contains_key(&stamp.numbers()));
    // The capture budget paid nothing for the recovery: still
    // exhausted, still the same DetailedLegacy allowance.
    assert_eq!(
        engine.budget.remaining_window_io().unwrap(),
        0,
        "the retry drew no capture credit"
    );
    assert_eq!(
        engine.budget.attempted_io_bytes(),
        spent,
        "the re-proof left the capture total alone"
    );
    assert_eq!(
        engine.budget.policy(),
        crate::discovery::scan::DiscoveryPolicy::DetailedLegacy
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        !public
            .iter()
            .any(|skip| skip.reason == "prearm object unavailable"),
        "no prearm gap after a recovered pin stages: {public:?}"
    );
    assert!(
        public
            .iter()
            .any(|skip| skip.name == "learned provider file"),
        "the staged file files its first-use row: {public:?}"
    );
}

/// A file-changed learned pin stages from the same large mount table
/// the initial pin accepted: the retry re-proves through the
/// production pin path with the same per-operation proof limits as
/// the initial pin, so a supported table above the old 1 MiB retry
/// cap (here ~1.06 MiB with preserved mount identities) stages
/// instead of refusing. The re-proof still draws no capture credit.
#[test]
fn learned_pin_retry_stages_from_large_mount_table() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    crate::discovery::identity::prearm_pin_test::inject_mountinfo_append_for_reads(2, 1_048_589);
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.service_learned_files();
    assert!(
        !engine.learn.pending_learned.is_empty(),
        "the race requeues the candidate on the large table"
    );
    assert_eq!(engine.learned_staged_files_for_test(), 0);
    let attempted_before_retry = engine.budget.attempted_io_bytes();
    assert!(
        attempted_before_retry > 1_048_576,
        "the initial pin proved the large table on capture credit: {attempted_before_retry}"
    );
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the retry stages from the same supported table"
    );
    assert!(engine.learn.learned_settled.contains_key(&stamp.numbers()));
    assert_eq!(
        engine.budget.attempted_io_bytes(),
        attempted_before_retry,
        "the large-table re-proof drew no capture credit"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        !public
            .iter()
            .any(|skip| skip.reason == "prearm object unavailable"),
        "no prearm gap after a large-table retry stages: {public:?}"
    );
    assert!(
        public
            .iter()
            .any(|skip| skip.name == "learned provider file"),
        "the staged file files its first-use row: {public:?}"
    );
}

/// A mount table above the 64 MiB table cap refuses on the initial
/// pin with the named mount-table ceiling: the refusal is permanent
/// (same cap the retry enforces), files at once with no retry slot,
/// and names its mountinfo stage.
#[test]
fn learned_pin_refuses_overlimit_mount_table() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    crate::discovery::identity::prearm_pin_test::inject_mountinfo_append_for_reads(1, 67_108_865);
    engine.service_learned_files();
    assert!(
        engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "an over-limit pin settles at once"
    );
    assert!(
        engine.learn.pending_learned.is_empty(),
        "an over-limit pin requeues nothing"
    );
    assert!(
        !engine.learn.learned_pin_retries.contains_key(&stamp.numbers()),
        "an over-limit pin leaves no retry count"
    );
    assert_eq!(engine.learned_staged_files_for_test(), 0);
    let internal: Vec<_> = engine.publish.counters.object_skips.iter().collect();
    assert!(
        internal
            .iter()
            .any(|skip| skip.reason.contains("mount table")),
        "the refusal names the mount table: {internal:?}"
    );
    assert!(
        internal.iter().any(|skip| {
            crate::discovery::identity::learned_pin_stage(&skip.reason) == "mountinfo"
        }),
        "the refusal maps to the mountinfo stage: {internal:?}"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public
            .iter()
            .any(|skip| skip.reason == "prearm object unavailable"),
        "an over-limit pin files its failure at once: {public:?}"
    );
}

/// Synthetic maps lines chained in front of the real maps for the
/// padded overlay probe twins: 140 MiB sits past one aggregate pass
/// under the old retry total (129 MiB shared by the mountinfo read
/// and the probe) yet inside the per-operation proof allowance the
/// pin-time probe actually reads under, so the initial pin proves
/// it and a cut retry cannot.
const OVERLAY_MAPS_PROBE_PADDING_BYTES: usize = 140 * 1024 * 1024;

/// The initial pin completes the padded overlay maps proof: one
/// 140 MiB padded probe, no race, stages with the proof complete
/// (never the unproven note) and the filed key matching the probe's
/// answer. Control for the retry twin below: the padding is
/// well-formed and inside the initial pass's proof range.
#[test]
fn learned_pin_initial_completes_padded_overlay_maps_proof() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    crate::discovery::identity::prearm_pin_test::inject_overlay_maps_padding_for_pins(
        1,
        OVERLAY_MAPS_PROBE_PADDING_BYTES,
    );
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the padded pin stages"
    );
    assert!(engine.learn.learned_settled.contains_key(&stamp.numbers()));
    let (answer, consumed) =
        crate::discovery::identity::prearm_pin_test::take_last_overlay_probe_for_test()
            .expect("the padded overlay probe ran");
    assert!(
        consumed > OVERLAY_MAPS_PROBE_PADDING_BYTES as u64,
        "the proof crossed the whole padding before answering: {consumed}"
    );
    let states = engine
        .inputs.prearm_input
        .as_ref()
        .expect("the staged pin files its input")
        .pins
        .probed_maps_state_for_test();
    assert_eq!(states.len(), 1, "one filed pin carries the proof");
    let (fd_key, filed_key, unproven) = states[0];
    assert!(
        !unproven,
        "the initial pin completes the padded proof: {states:?}"
    );
    match answer {
        Some(rendered) if rendered != fd_key => assert_eq!(
            filed_key,
            Some(rendered),
            "the proved split key files on the entry"
        ),
        Some(_) => assert_eq!(filed_key, None, "an agreeing rendering files no split key"),
        None => panic!("the probe answered nothing on well-formed input"),
    }
    assert!(
        !crate::discovery::identity::prearm_pin_test::overlay_maps_padding_armed_for_test(),
        "the injector armed exactly the probes that ran"
    );
}

/// A file-changed learned pin retries the padded overlay maps proof
/// under the same per-pass proof range: the initial attempt requeues
/// at the bracket, and the retry re-proves the settled file through
/// the production pin path with the matching mapping past one
/// aggregate pass, stages, and files the completed proof (never the
/// unproven note) with no capture credit drawn.
#[test]
fn learned_pin_retry_completes_padded_overlay_maps_proof() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    crate::discovery::identity::prearm_pin_test::inject_overlay_maps_padding_for_pins(
        1,
        OVERLAY_MAPS_PROBE_PADDING_BYTES,
    );
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.service_learned_files();
    assert!(
        !engine.learn.pending_learned.is_empty(),
        "the race requeues the candidate on the padded input"
    );
    assert_eq!(engine.learned_staged_files_for_test(), 0);
    let attempted_before_retry = engine.budget.attempted_io_bytes();
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the retry stages past the padded proof"
    );
    assert!(engine.learn.learned_settled.contains_key(&stamp.numbers()));
    assert_eq!(
        engine.budget.attempted_io_bytes(),
        attempted_before_retry,
        "the padded re-proof drew no capture credit"
    );
    let (answer, consumed) =
        crate::discovery::identity::prearm_pin_test::take_last_overlay_probe_for_test()
            .expect("the padded overlay probe ran on the retry");
    assert!(
        consumed > OVERLAY_MAPS_PROBE_PADDING_BYTES as u64,
        "the retry proof crossed the whole padding before answering: {consumed}"
    );
    let states = engine
        .inputs.prearm_input
        .as_ref()
        .expect("the staged pin files its input")
        .pins
        .probed_maps_state_for_test();
    assert_eq!(states.len(), 1, "one filed pin carries the proof");
    let (fd_key, filed_key, unproven) = states[0];
    assert!(
        !unproven,
        "the retry completes the padded proof it cut: {states:?}"
    );
    match answer {
        Some(rendered) if rendered != fd_key => assert_eq!(
            filed_key,
            Some(rendered),
            "the proved split key files on the entry"
        ),
        Some(_) => assert_eq!(filed_key, None, "an agreeing rendering files no split key"),
        None => panic!("the retry probe answered nothing on well-formed input"),
    }
    assert!(
        !crate::discovery::identity::prearm_pin_test::overlay_maps_padding_armed_for_test(),
        "the injector armed exactly the probes that ran"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        !public
            .iter()
            .any(|skip| skip.reason == "prearm object unavailable"),
        "no prearm gap after a padded retry stages: {public:?}"
    );
    assert!(
        public
            .iter()
            .any(|skip| skip.name == "learned provider file"),
        "the staged file files its first-use row: {public:?}"
    );
}

/// A learned pin that keeps hitting the file-changed race files after
/// a bounded number of retries instead of requeueing forever: a
/// persistent failure is a real loss and must be disclosed, never
/// silently dropped.
#[test]
fn learned_pin_failure_files_after_bounded_retries() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    for _ in 0..10 {
        crate::discovery::identity::prearm_pin_test::inject_file_change_once();
        engine.service_learned_files();
        assert!(
            engine.publish.counters.object_skips.is_empty(),
            "retries file nothing: {:?}",
            engine.publish.counters.object_skips
        );
        assert!(
            !engine.learn.learned_settled.contains_key(&stamp.numbers()),
            "retries settle nothing"
        );
    }
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.service_learned_files();
    assert!(
        engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "exhausted retries settle the candidate"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public
            .iter()
            .any(|skip| skip.reason == "prearm object unavailable"),
        "exhausted retries file the pin failure: {public:?}"
    );
}

/// Redirects process stderr to `path` until dropped (restores even on
/// panic), mirroring the prearm sentinel capture. Callers hold the
/// crate-wide [`crate::cli::VerbosityTestGuard`] across the swap so
/// concurrent verbosity flips cannot interleave with the capture.
struct LearnedPinStderrCapture {
    saved: std::os::fd::OwnedFd,
}

impl LearnedPinStderrCapture {
    fn start(path: &std::path::Path) -> (Self, std::fs::File) {
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
        let file = std::fs::File::create(path).expect("stderr capture file");
        // SAFETY: dup of the stderr fd; checked return.
        let saved_raw = unsafe { libc::dup(2) };
        assert!(saved_raw >= 0, "dup stderr");
        // SAFETY: owned dup from the checked call above.
        let saved = unsafe { std::os::fd::OwnedFd::from_raw_fd(saved_raw) };
        // SAFETY: flush C streams before swapping the fd.
        unsafe {
            libc::fflush(std::ptr::null_mut());
        }
        // SAFETY: stderr (fd 2) redirected to the capture file; checked.
        let redirected = unsafe { libc::dup2(file.as_raw_fd(), 2) };
        assert_eq!(redirected, 2, "redirect stderr");
        (Self { saved }, file)
    }
}

impl Drop for LearnedPinStderrCapture {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: restore stderr from the saved dup; best effort.
        unsafe {
            libc::fflush(std::ptr::null_mut());
            libc::dup2(self.saved.as_raw_fd(), 2);
        }
    }
}

/// One learned-pin candidate engine: the seed provider's file plus a
/// live sender, like the retry twins above. Returns the fixture (it
/// owns the library file), the engine, the (dev, ino) identity, and
/// the sender (it must outlive the services).
fn learned_pin_lines_engine() -> (
    LoadedSeedProvider,
    Engine,
    scopekit_identity::Stamp,
    std::sync::mpsc::SyncSender<crate::fanotify::LearnMsg>,
) {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            loader_pid: None,
            run_learned: false,
            proving_retained: false,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    (fixture, engine, stamp, tx)
}

/// Restores `P11SCOPE_CAPTURE_DIAGNOSTICS` on drop. Held under the
/// crate-wide verbosity guard, which serializes every writer and
/// reader of this gate's inputs for the test process.
struct RestoreCaptureDiagnosticsEnv {
    previous: Option<std::ffi::OsString>,
}

impl RestoreCaptureDiagnosticsEnv {
    fn set(value: &str) -> Self {
        let previous = std::env::var_os("P11SCOPE_CAPTURE_DIAGNOSTICS");
        // SAFETY: confinement per the struct doc; restored on drop.
        unsafe {
            std::env::set_var("P11SCOPE_CAPTURE_DIAGNOSTICS", value);
        }
        Self { previous }
    }

    fn cleared() -> Self {
        let previous = std::env::var_os("P11SCOPE_CAPTURE_DIAGNOSTICS");
        // SAFETY: confinement per the struct doc; restored on drop.
        unsafe {
            std::env::remove_var("P11SCOPE_CAPTURE_DIAGNOSTICS");
        }
        Self { previous }
    }
}

impl Drop for RestoreCaptureDiagnosticsEnv {
    fn drop(&mut self) {
        // SAFETY: confinement per the struct doc.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var("P11SCOPE_CAPTURE_DIAGNOSTICS", value),
                None => std::env::remove_var("P11SCOPE_CAPTURE_DIAGNOSTICS"),
            }
        }
    }
}

/// Drives one candidate through requeue into filing at `verbosity`
/// (plus the diagnostics env var when `with_env`), capturing
/// stderr, and returns the captured text. Asserts the path ran
/// (requeued, then settled with its structured skip row), so an
/// absence assertion on the returned text is non-vacuous.
fn drive_learned_pin_lines(
    verbosity: crate::cli::TextVerbosity,
    stderr_path: &std::path::Path,
    with_env: bool,
) -> String {
    let _guard = crate::cli::VerbosityTestGuard::set(verbosity);
    let _env = if with_env {
        RestoreCaptureDiagnosticsEnv::set("1")
    } else {
        // Silent phases must not depend on the ambient shell.
        RestoreCaptureDiagnosticsEnv::cleared()
    };
    let (_fixture, mut engine, stamp, _alive) = learned_pin_lines_engine();
    let (capture, _file) = LearnedPinStderrCapture::start(stderr_path);
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.service_learned_files();
    assert!(
        !engine.learn.pending_learned.is_empty(),
        "the pin requeues at {verbosity:?}"
    );
    for _ in 0..10 {
        crate::discovery::identity::prearm_pin_test::inject_file_change_once();
        engine.service_learned_files();
    }
    assert!(
        engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "exhausted retries settle the candidate at {verbosity:?}"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public
            .iter()
            .any(|skip| skip.reason == "prearm object unavailable"),
        "exhausted retries file the structured row at {verbosity:?}: {public:?}"
    );
    drop(capture);
    std::fs::read_to_string(stderr_path).expect("read captured stderr")
}

/// The learned-pin operator lines print only on the diagnostics
/// channel: concise, quiet and JSON-shaped runs stay silent while
/// the structured skip row still files; `-v` and the diagnostics
/// env var print. (`--json` never arms the channel, so the concise
/// phase covers it.)
#[test]
fn learned_pin_operator_lines_print_only_under_diagnostics() {
    // No outer lock: each phase below re-acquires the crate-wide
    // guard inside `drive_learned_pin_lines` (a second take here
    // would deadlock the non-reentrant mutex), and phases re-set
    // their level, so between-phase interleaving is harmless.
    let dir = tempfile::tempdir().expect("stderr dir");
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let path = dir.path().join(format!("{verbosity:?}.log"));
        let text = drive_learned_pin_lines(verbosity, &path, false);
        assert!(
            !text.contains("learned pin"),
            "{verbosity:?} prints no learned-pin line: {text:?}"
        );
    }
    let path = dir.path().join("Env.log");
    let text = drive_learned_pin_lines(crate::cli::TextVerbosity::Concise, &path, true);
    assert!(
        text.contains("learned pin requeued"),
        "diagnostics env names the requeue without -v: {text:?}"
    );
    let path = dir.path().join("Verbose.log");
    let text = drive_learned_pin_lines(crate::cli::TextVerbosity::Verbose, &path, false);
    assert!(
        text.contains("learned pin requeued"),
        "verbose names the requeue: {text:?}"
    );
    assert!(
        text.contains("learned pin filed"),
        "verbose names the filing: {text:?}"
    );
}

/// The learned-pin line helper prints only on the diagnostics
/// channel: concise and quiet return false with no bytes, verbose
/// returns true with the line verbatim, and the diagnostics env var
/// prints without `-v`.
#[test]
fn learned_pin_line_helper_prints_only_under_diagnostics() {
    let dir = tempfile::tempdir().expect("stderr dir");
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let _guard = crate::cli::VerbosityTestGuard::set(verbosity);
        let _env = RestoreCaptureDiagnosticsEnv::cleared();
        let path = dir.path().join(format!("{verbosity:?}.log"));
        let (capture, _file) = LearnedPinStderrCapture::start(&path);
        let printed =
            Engine::note_learned_pin_line("p11scope: learned pin filed (x): y".to_string());
        drop(capture);
        assert!(!printed, "{verbosity:?} prints nothing");
        let text = std::fs::read_to_string(&path).expect("read captured stderr");
        assert!(
            !text.contains("learned pin"),
            "{verbosity:?} writes no learned-pin line: {text:?}"
        );
    }
    {
        let _guard = crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
        let _env = RestoreCaptureDiagnosticsEnv::set("1");
        let path = dir.path().join("Env.log");
        let (capture, _file) = LearnedPinStderrCapture::start(&path);
        let printed =
            Engine::note_learned_pin_line("p11scope: learned pin filed (x): y".to_string());
        drop(capture);
        assert!(printed, "diagnostics env prints the line");
        let text = std::fs::read_to_string(&path).expect("read captured stderr");
        assert!(
            text.contains("p11scope: learned pin filed (x): y"),
            "diagnostics env writes the line verbatim: {text:?}"
        );
    }
    let _guard = crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Verbose);
    let _env = RestoreCaptureDiagnosticsEnv::cleared();
    let path = dir.path().join("Verbose.log");
    let (capture, _file) = LearnedPinStderrCapture::start(&path);
    let printed = Engine::note_learned_pin_line("p11scope: learned pin filed (x): y".to_string());
    drop(capture);
    assert!(printed, "verbose prints the line");
    let text = std::fs::read_to_string(&path).expect("read captured stderr");
    assert!(
        text.contains("p11scope: learned pin filed (x): y"),
        "verbose writes the line verbatim: {text:?}"
    );
}

/// Drives both owe-incomplete arms for one unmistakable view at
/// `verbosity` (plus the diagnostics env var when `with_env`),
/// capturing stderr. Returns the captured text with both verdicts,
/// so an absence assertion on the text is non-vacuous.
fn drive_owe_incomplete_lines(
    verbosity: crate::cli::TextVerbosity,
    stderr_path: &std::path::Path,
    with_env: bool,
) -> (String, bool, bool) {
    let _guard = crate::cli::VerbosityTestGuard::set(verbosity);
    let _env = if with_env {
        RestoreCaptureDiagnosticsEnv::set("1")
    } else {
        // Silent phases must not depend on the ambient shell.
        RestoreCaptureDiagnosticsEnv::cleared()
    };
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let (capture, _file) = LearnedPinStderrCapture::start(stderr_path);
    let view = ProcessViewId::for_test(424_242);
    let owed = engine.owe_incomplete_owned_rescan(view, true, true, true, false);
    let clean = engine.owe_incomplete_owned_rescan(view, true, true, false, false);
    drop(capture);
    let stderr = std::fs::read_to_string(stderr_path).expect("read captured stderr");
    (stderr, owed, clean)
}

/// Both owe-incomplete decision lines print only under the
/// diagnostics env var: plain `-v` stays silent while the decisions
/// themselves are unchanged.
#[test]
fn owe_incomplete_lines_print_only_under_the_diagnostics_env() {
    // No outer lock: each phase re-acquires the crate-wide guard
    // inside `drive_owe_incomplete_lines` (a second take here would
    // deadlock the non-reentrant mutex).
    let dir = tempfile::tempdir().expect("stderr dir");
    let silent = dir.path().join("v.stderr");
    let (stderr, owed, clean) =
        drive_owe_incomplete_lines(crate::cli::TextVerbosity::Verbose, &silent, false);
    assert!(owed, "the gap scan owes its rescan");
    assert!(!clean, "the clean scan owes nothing");
    assert!(
        !stderr.contains("owe-incomplete view=424242"),
        "plain -v prints no owe-incomplete line: {stderr:?}"
    );
    let loud = dir.path().join("env.stderr");
    let (stderr, owed, clean) =
        drive_owe_incomplete_lines(crate::cli::TextVerbosity::Concise, &loud, true);
    assert!(owed && !clean, "the decisions are unchanged");
    assert_eq!(
        stderr.matches("owe-incomplete view=424242").count(),
        2,
        "the diagnostics env var prints both owe-incomplete lines: {stderr:?}"
    );
}

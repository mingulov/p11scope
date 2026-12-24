
#[test]
fn finalize_quiescence_and_walk_rules() {
    // Busy settles: one walk suffices (visited, no second walk).
    let mut backend = ScriptFinalize::clean();
    super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        backend.ops.iter().filter(|op| *op == "walk").count(),
        1,
        "one walk on success: {:?}",
        backend.ops
    );
    // Fatal walk: `walk` after exactly one walk (no second walk:
    // an abandoned walk emits no END, so a retry could never satisfy
    // `walk_end == 1`; EAGAIN resumes inside the single walk).
    let mut backend = ScriptFinalize::clean();
    backend.walks = vec![super::WalkOutcome::Fatal("snapshot".into())];
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![super::FileVerdict::Keep(super::KeepReason::Walk)]
    );
    assert_eq!(
        backend.ops.iter().filter(|op| *op == "walk").count(),
        1,
        "exactly one walk even on failure: {:?}",
        backend.ops
    );
    // Unsettled busy: `quiesce`.
    let mut backend = ScriptFinalize::clean();
    backend.busy_settles = false;
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![super::FileVerdict::Keep(super::KeepReason::Quiesce)]
    );
}

#[test]
fn finalize_pending_reads_state_once() {
    // Spec §4.6 step 4 reads PW_STATE once: pending is frozen after
    // deactivate + settle (later hooks return before touching it),
    // so re-reading cannot observe a change.
    let mut backend = ScriptFinalize::clean();
    backend.state.pending_in = 2;
    backend.state.pending_out = 1;
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![super::FileVerdict::Keep(super::KeepReason::Pending)]
    );
    assert_eq!(
        backend.ops.iter().filter(|op| *op == "read").count(),
        1,
        "single state read: {:?}",
        backend.ops
    );
}

#[test]
fn finalize_quiesce_bound_is_one_second() {
    // Spec §4.6 step 3: poll busy with a 1 s deadline. Each flip is
    // one 1 ms sleep plus a read, so 1000 flips ≈ 1 s.
    let mut backend = ScriptFinalize::clean();
    super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        backend.settle_max,
        Some(1000),
        "quiesce deadline flips: {:?}",
        backend.settle_max
    );
}

/// Scripted balance reads: each entry is one `read()` outcome, in
/// order; once the script runs out it repeats its last entry, so a
/// timeout test never runs dry.
struct BalanceScript {
    reads: Vec<Option<(u64, u64, u64)>>,
    read_count: usize,
    sleep_count: usize,
}

impl BalanceScript {
    fn run(&mut self, max_flips: u32) -> bool {
        let mut script = std::mem::take(&mut self.reads);
        let mut last = script.last().copied().unwrap_or(None);
        let result = super::settle_balance_with(
            || {
                self.read_count += 1;
                if !script.is_empty() {
                    last = script.remove(0);
                }
                last
            },
            max_flips,
            || self.sleep_count += 1,
        );
        self.reads = script;
        result
    }
}

#[test]
fn settle_balance_with_balances_fast() {
    // Two lagged completions, then an idle balanced read: true after
    // exactly three reads and two sleeps (no trailing sleep on success).
    let mut script = BalanceScript {
        reads: vec![Some((0, 2, 1)), Some((0, 3, 2)), Some((0, 3, 3))],
        read_count: 0,
        sleep_count: 0,
    };
    assert!(script.run(1000), "lagged completions settle");
    assert_eq!(script.read_count, 3, "reads to balance");
    assert_eq!(script.sleep_count, 2, "sleeps to balance");
}

#[test]
fn settle_balance_with_times_out() {
    // A pinned teardown never balances: false after exactly the bound,
    // one read and one sleep per flip.
    let mut script = BalanceScript {
        reads: vec![Some((0, 2, 1))],
        read_count: 0,
        sleep_count: 0,
    };
    assert!(!script.run(5), "pinned teardown times out");
    assert_eq!(script.read_count, 5, "bounded reads");
    assert_eq!(script.sleep_count, 5, "bounded sleeps");
}

#[test]
fn settle_balance_with_requires_idle() {
    // Balanced counters under an in-flight hook are not balance: the
    // first read misses, the idle one settles.
    let mut script = BalanceScript {
        reads: vec![Some((1, 2, 2)), Some((0, 2, 2))],
        read_count: 0,
        sleep_count: 0,
    };
    assert!(script.run(1000), "idle balance settles");
    assert_eq!(script.read_count, 2, "busy read is a miss");
    assert_eq!(script.sleep_count, 1, "one miss sleeps once");
}

#[test]
fn settle_balance_with_tolerates_read_gaps() {
    // An unreadable state is a miss, never an error: the next idle
    // balanced read still settles, and the close-time read decides.
    let mut script = BalanceScript {
        reads: vec![None, Some((0, 2, 2))],
        read_count: 0,
        sleep_count: 0,
    };
    assert!(script.run(1000), "read gap is a miss");
    assert_eq!(script.read_count, 2, "gap read counts");
    assert_eq!(script.sleep_count, 1, "gap sleeps once");
}

#[test]
fn settle_balance_with_zero_flips_never_reads() {
    // No flips means no observation and no balance claim: false with
    // zero reads and zero sleeps.
    let mut script = BalanceScript {
        reads: vec![Some((0, 2, 2))],
        read_count: 0,
        sleep_count: 0,
    };
    assert!(!script.run(0), "zero flips claim nothing");
    assert_eq!(script.read_count, 0, "no read without flips");
    assert_eq!(script.sleep_count, 0, "no sleep without flips");
}

#[test]
fn finalize_drains_balance_after_deactivate() {
    // Close ordering gains the balance drain between the deactivate
    // and the busy settle, with the 1 s flip bound: arrivals freeze
    // at the deactivate while ungated torn-completions land.
    let mut backend = ScriptFinalize::clean();
    super::finalize_with(&mut backend, 1, Some("1".into()));
    let ops = backend.ops.join(",");
    let deact = ops.find("deactivate").unwrap();
    let balance = ops.find("balance").unwrap();
    let settle = ops.find("settle").unwrap();
    assert!(
        deact < balance && balance < settle,
        "balance drain between deactivate and settle: {ops}"
    );
    assert_eq!(
        backend.balance_max,
        Some(1000),
        "balance deadline flips: {:?}",
        backend.balance_max
    );
}

#[test]
fn finalize_skips_balance_drain_on_doomed_close() {
    // A failed walk or a failed deactivate skips the drain: no
    // balance poll on a close whose verdict is already decided.
    let mut backend = ScriptFinalize::clean();
    backend.walks = vec![super::WalkOutcome::Fatal("snapshot".into())];
    super::finalize_with(&mut backend, 1, Some("1".into()));
    assert!(
        !backend.ops.iter().any(|op| op == "balance"),
        "no drain after a failed walk: {:?}",
        backend.ops
    );
    let mut backend = ScriptFinalize::clean();
    backend.deactivate_err = Some("cfg map gone".into());
    super::finalize_with(&mut backend, 1, Some("1".into()));
    assert!(
        !backend.ops.iter().any(|op| op == "balance"),
        "no drain after a failed deactivate: {:?}",
        backend.ops
    );
}

#[test]
fn finalize_ignores_balance_timeout() {
    // A balance timeout is timing-only, never a verdict: an otherwise
    // clean close still clears.
    let mut backend = ScriptFinalize::clean();
    backend.balanced = false;
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(verdicts, vec![super::FileVerdict::Clear]);
}

#[test]
fn finalize_balance_timeout_keeps_pending_reason() {
    // A timeout behind a real imbalance keeps the Pending reason: the
    // timeout must not relabel it as Quiesce.
    let mut backend = ScriptFinalize::clean();
    backend.balanced = false;
    backend.state.pending_in = 2;
    backend.state.pending_out = 1;
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![super::FileVerdict::Keep(super::KeepReason::Pending)]
    );
}

#[test]
fn finalize_verdict_boundaries_keep_windows() {
    use super::KeepReason;
    // Each boundary condition keeps the window with its exact reason
    // (P2-5 RED: each nonclean §8 group 3-5 input → that exact reason).
    type StateCase = (KeepReason, Box<dyn Fn(&mut super::PwState)>);
    let mut cases: Vec<StateCase> = vec![
        (KeepReason::Latched, Box::new(|s| s.latch_slots = 1)),
        (KeepReason::Torn, Box::new(|s| s.torn_slots = 1)),
        (KeepReason::Found, Box::new(|s| s.found_slots = 1)),
        (KeepReason::Migration, Box::new(|s| s.migrations = 1)),
        (KeepReason::Pending, Box::new(|s| s.pending_out = 1)),
        (KeepReason::Fault, Box::new(|s| s.faults = 1)),
        (KeepReason::Stuck, Box::new(|s| s.stuck = 1)),
        (KeepReason::Walk, Box::new(|s| s.walk_end = 2)),
    ];
    for (reason, mutate) in cases.drain(..) {
        let mut backend = ScriptFinalize::clean();
        mutate(&mut backend.state);
        let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
        assert_eq!(
            verdicts,
            vec![super::FileVerdict::Keep(reason)],
            "{} keeps the window",
            reason.as_str(),
        );
    }
    // Recursion misses keep with `recursion`.
    let mut backend = ScriptFinalize::clean();
    backend.misses = 1;
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![super::FileVerdict::Keep(KeepReason::Recursion)]
    );
    // ftrace not 1 keeps with `ftrace`.
    let mut backend = ScriptFinalize::clean();
    let verdicts = super::finalize_with(&mut backend, 1, Some("0".into()));
    assert_eq!(verdicts, vec![super::FileVerdict::Keep(KeepReason::Ftrace)]);
    // Second slot with a latch keeps only that slot (lattice row).
    let mut backend = ScriptFinalize::clean();
    backend.state.latch_slots = 0b10;
    let verdicts = super::finalize_with(&mut backend, 2, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![
            super::FileVerdict::Clear,
            super::FileVerdict::Keep(KeepReason::Latched)
        ]
    );
    // Priority: found beats latch beats torn (the mprotect dance
    // latches spuriously while the mapping stays present).
    let mut backend = ScriptFinalize::clean();
    backend.state.latch_slots = 1;
    backend.state.torn_slots = 1;
    backend.state.found_slots = 1;
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(verdicts, vec![super::FileVerdict::Keep(KeepReason::Found)]);
    let mut backend = ScriptFinalize::clean();
    backend.state.latch_slots = 1;
    backend.state.torn_slots = 1;
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![super::FileVerdict::Keep(KeepReason::Latched)]
    );
}

#[test]
fn finalize_recursion_misses_error_keeps_recursion() {
    // Spec §2 condition 7 needs the health fact verified, not
    // assumed: an unreadable recursion-miss count keeps windows.
    let mut backend = ScriptFinalize::clean();
    backend.misses_err = Some("prog info omits recursion misses".into());
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![super::FileVerdict::Keep(super::KeepReason::Recursion)]
    );
}

#[test]
fn finalize_deactivate_error_keeps_quiesce() {
    // A close that never proved its hooks quiet cannot trust the
    // state read; cleanup (settle, read, release) still runs.
    let mut backend = ScriptFinalize::clean();
    backend.deactivate_err = Some("cfg rewrite refused".into());
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![super::FileVerdict::Keep(super::KeepReason::Quiesce)]
    );
    for op in ["walk", "deactivate", "settle", "read", "release"] {
        assert!(
            backend.ops.iter().any(|seen| seen == op),
            "cleanup still runs {op}: {:?}",
            backend.ops
        );
    }
}

#[test]
fn finalize_read_state_error_keeps_fault() {
    // An unreadable close-time state is a fault, not evidence.
    let mut backend = ScriptFinalize::clean();
    backend.read_err = Some("PW_STATE unreadable".into());
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(
        verdicts,
        vec![super::FileVerdict::Keep(super::KeepReason::Fault)]
    );
}

/// One-file started witness over a scripted clean backend, for the
/// driver `finalize` twins. The dir outlives the witness: dropping it
/// would unlink the file and rotate ctime, which the finalize pin
/// re-check must (and does) flag.
fn scripted_started_witness() -> (tempfile::TempDir, super::StartupWitness<ScriptFinalize>) {
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::io::{FromRawFd as _, IntoRawFd as _};
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("witness-assembly.so");
    std::fs::write(&path, [0x7fu8, b'E', b'L', b'F']).expect("write");
    let meta = std::fs::metadata(&path).expect("fstat");
    let file = std::fs::File::open(&path).expect("open");
    let pin = scopekit_identity::file::change::pin_of(&file).expect("pin");
    let raw = file.into_raw_fd();
    // SAFETY: owned fd from an open File.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    let witnessed = super::StartupWitness {
        backend: ScriptFinalize::clean(),
        files: vec![super::WitnessFile {
            fd,
            dev: meta.dev(),
            ino: meta.ino(),
            pin,
            key: super::PwWatchedKey {
                s_dev: meta.dev(),
                i_ino: meta.ino(),
            },
        }],
        active_ns: 40,
        scope_start_ns: Some(50),
    };
    (dir, witnessed)
}

#[test]
fn driver_finalize_owned_drops_without_verdict() {
    let (_dir, witnessed) = scripted_started_witness();
    assert_eq!(witnessed.finalize(true), None);
}

#[test]
fn driver_finalize_assembles_verdict_from_clean_close() {
    let (_dir, witnessed) = scripted_started_witness();
    let (dev, ino) = (witnessed.files[0].dev, witnessed.files[0].ino);
    let verdict = witnessed.finalize(false).expect("clean close verdict");
    assert_eq!(verdict.active_ns, 40);
    assert_eq!(verdict.scope_start_ns, Some(50));
    assert!(verdict.walk_started_ns > 0, "walk clock stamped");
    assert_eq!(verdict.slots.len(), 1);
    assert_eq!(verdict.slots[0].verdict, super::FileVerdict::Clear);
    assert_eq!(verdict.slots[0].fd_dev, dev);
    assert_eq!(verdict.slots[0].fd_ino, ino);
}

/// One-file started witness over a live temp path (the dir outlives
/// the witness), for the finalize re-check twin: the file must stay
/// rewritable after startup.
fn scripted_started_witness_live() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    super::StartupWitness<ScriptFinalize>,
) {
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::io::{FromRawFd as _, IntoRawFd as _};
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("witness-recheck.so");
    std::fs::write(&path, [0x7fu8, b'E', b'L', b'F']).expect("write");
    let meta = std::fs::metadata(&path).expect("fstat");
    let file = std::fs::File::open(&path).expect("open");
    let pin = scopekit_identity::file::change::pin_of(&file).expect("pin");
    let raw = file.into_raw_fd();
    // SAFETY: owned fd from an open File.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    let witnessed = super::StartupWitness {
        backend: ScriptFinalize::clean(),
        files: vec![super::WitnessFile {
            fd,
            dev: meta.dev(),
            ino: meta.ino(),
            pin,
            key: super::PwWatchedKey {
                s_dev: meta.dev(),
                i_ino: meta.ino(),
            },
        }],
        active_ns: 40,
        scope_start_ns: Some(50),
    };
    (dir, path, witnessed)
}

#[test]
fn driver_finalize_changed_witness_fd_keeps_calibration() {
    // The witness fd's file changed between startup and finalize
    // (a copy-up rewrites ctime the same way; size is preserved):
    // the calibration-time key watches the old file, so the slot
    // must keep its window with the calibration reason even though
    // the walk was clean.
    let (_dir, path, witnessed) = scripted_started_witness_live();
    std::fs::write(&path, [0x7fu8, b'E', b'L', b'F', 1, 2, 3, 4]).expect("rewrite");
    let verdict = witnessed.finalize(false).expect("finalize verdict");
    assert_eq!(verdict.slots.len(), 1);
    assert_eq!(
        verdict.slots[0].verdict,
        super::FileVerdict::Keep(super::KeepReason::Calibration)
    );
}

#[test]
fn keep_reasons_carry_exact_section_61_spellings() {
    let spelled: Vec<&str> = super::KeepReason::all()
        .iter()
        .map(|reason| reason.as_str())
        .collect();
    assert_eq!(
        spelled,
        [
            "latched",
            "torn",
            "found",
            "migration",
            "pending",
            "fault",
            "stuck",
            "recursion",
            "ftrace",
            "walk",
            "quiesce",
            "calibration",
        ]
    );
}

/// P2-5 contract: this module never names the four kernel-only maps
/// (departed, visited, self, run) outside map-shape validation.
/// Production code names none of them at all; test code names them
/// only in the shape table, the map-cap enumeration, or a line marked
/// `test-only` (one privileged cell setup). The names below are
/// assembled from fragments so this test does not name them itself.
#[test]
fn witness_source_confines_kernel_only_map_names() {
    use crate::test_support::split_sources;
    const HOME: &str = "src/attach/prearm_witness.rs";
    let production = split_sources::production(HOME);
    let source = split_sources::read(HOME);
    let names = [
        ["PW_", "DEPARTED"].concat(),
        ["PW_", "VISITED"].concat(),
        ["PW_", "SELF"].concat(),
        ["PW_", "RUN"].concat(),
    ];
    for name in &names {
        assert!(
            !production.contains(name),
            "production names a kernel-only map: {name}"
        );
    }
    // The map-cap enumeration span (fmt-proof: whatever layout the
    // array body takes, it stays between its opener and `]`). The
    // opener match anchors at line start so these very lines (which
    // name the opener pattern) do not open a span themselves.
    let openers = source
        .lines()
        .filter(|line| line.trim_start().starts_with("for cap in ["))
        .count();
    assert_eq!(openers, 1, "exactly one map-cap enumeration");
    let mut in_caps = false;
    for (index, line) in source.lines().enumerate() {
        let number = index + 1;
        if line.trim_start().starts_with("for cap in [") {
            in_caps = true;
        }
        let in_enumeration = in_caps;
        if in_caps && line.contains(']') {
            in_caps = false;
        }
        if !names.iter().any(|name| line.contains(name)) {
            continue;
        }
        let trimmed = line.trim_start();
        let allowed = trimmed.starts_with("(\"PW_") || in_enumeration || line.contains("test-only");
        assert!(
            allowed,
            "test line {number} names a kernel-only map outside shape validation: {line}"
        );
    }
}

/// Privileged twin: live start + two-walk finalize on the host.
#[test]
#[ignore = "privileged: live witness finalize on the host"]
fn privileged_finalize_clears_clean_start() {
    use super::FinalizeBackend as _;
    // Private temp file: nothing else on the host maps it, so FOUND
    // stays clear (SoftHSM may be mapped by other processes).
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("witness-clean.so");
    std::fs::write(&path, vec![0x7f, b'E', b'L', b'F', 0, 1, 2, 3]).expect("write");
    let raw_btf =
        std::fs::read(crate::attach::identity_iter::VMLINUX_BTF_PATH).expect("host BTF bytes");
    let family = super::resolve_depart_family(&raw_btf).expect("depart family");
    super::check_target_protos(&raw_btf, false).expect("target protos");
    let btf = aya::Btf::from_sys_fs().expect("host BTF");
    let depart: &[&'static str] = match family {
        super::DepartFamily::Pair => &[super::PROGRAM_DEPART_EXIT, super::PROGRAM_DEPART_EXEC],
        super::DepartFamily::Single => &[super::PROGRAM_DEPART],
    };
    let loaded = super::load_witness_programs(&btf, depart, false).expect("witness loads");
    let backend = super::LiveBackend::from_loaded(loaded.ebpf);
    let canary = path.with_extension("canary");
    std::fs::write(&canary, [0x7f, b'E', b'L', b'F']).expect("write canary");
    let mut witnessed = super::start_with(
        &[path.clone(), canary.clone()],
        3,
        0,
        0,
        false,
        family,
        backend,
        || crate::attach::monotonic_ns().expect("clock"),
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("live start succeeds");
    let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled").ok();
    map_in_child(&canary);
    let verdicts = super::finalize_with(&mut witnessed.backend, 2, ftrace);
    let clean_beside_canary = vec![
        super::FileVerdict::Clear,
        super::FileVerdict::Keep(super::KeepReason::Latched),
    ];
    if verdicts != clean_beside_canary {
        let state = witnessed.backend.read_state().expect("read state");
        eprintln!(
            "witness state: latch={:#x} torn={:#x} found={:#x} mig={} pin={} pout={} faults={} stuck={} wend={} wruns={} wvmas={} busy={}",
            state.latch_slots,
            state.torn_slots,
            state.found_slots,
            state.migrations,
            state.pending_in,
            state.pending_out,
            state.faults,
            state.stuck,
            state.walk_end,
            state.walk_runs,
            state.walk_vmas,
            state.busy
        );
    }
    assert_eq!(verdicts, clean_beside_canary);
    eprintln!("witness live finalize ok: Clear");
}

/// Maps and unmaps `path` in a forked child and reaps it. A live witness
/// must latch such a canary, which shows that its hooks fire in this run.
pub(super) fn map_in_child(path: &std::path::Path) {
    use std::os::unix::io::AsRawFd as _;
    let file = std::fs::File::open(path).expect("open canary");
    let fd = file.as_raw_fd();
    // SAFETY: the child only calls mmap, munmap and _exit, safe after fork.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork the canary mapper");
    if pid == 0 {
        // SAFETY: as above, on the child's own mapping.
        unsafe {
            let addr = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd,
                0,
            );
            let failed = addr == libc::MAP_FAILED || libc::munmap(addr, 4096) != 0;
            libc::_exit(i32::from(failed));
        }
    }
    let mut status = 0;
    // SAFETY: reaping our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
}

/// Privileged twin: quiesce settles under parallel maps churn.
#[test]
#[ignore = "privileged: witness quiesce under maps churn"]
fn privileged_finalize_settles_under_churn() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("witness-churn.so");
    std::fs::write(&path, vec![0x7f, b'E', b'L', b'F', 4, 5, 6, 7]).expect("write");
    let raw_btf =
        std::fs::read(crate::attach::identity_iter::VMLINUX_BTF_PATH).expect("host BTF bytes");
    let family = super::resolve_depart_family(&raw_btf).expect("depart family");
    super::check_target_protos(&raw_btf, false).expect("target protos");
    let btf = aya::Btf::from_sys_fs().expect("host BTF");
    let depart: &[&'static str] = match family {
        super::DepartFamily::Pair => &[super::PROGRAM_DEPART_EXIT, super::PROGRAM_DEPART_EXEC],
        super::DepartFamily::Single => &[super::PROGRAM_DEPART],
    };
    let loaded = super::load_witness_programs(&btf, depart, false).expect("witness loads");
    let backend = super::LiveBackend::from_loaded(loaded.ebpf);
    let canary = path.with_extension("canary");
    std::fs::write(&canary, [0x7f, b'E', b'L', b'F']).expect("write canary");
    let mut witnessed = super::start_with(
        &[path.clone(), canary.clone()],
        3,
        0,
        0,
        false,
        family,
        backend,
        || crate::attach::monotonic_ns().expect("clock"),
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("live start succeeds");
    // Churn an unwatched temp file mapping while finalizing.
    let churn_dir = tempfile::tempdir().expect("tempdir");
    let churn_path = churn_dir.path().join("churn.bin");
    std::fs::write(&churn_path, vec![0u8; 8192]).expect("write churn");
    let churn_file = std::fs::File::open(&churn_path).expect("open churn");
    use std::os::unix::io::AsRawFd as _;
    let churn_fd = churn_file.as_raw_fd();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = stop.clone();
    let churner = std::thread::spawn(move || {
        while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
            // SAFETY: short-lived private mapping of an open file.
            let addr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    churn_fd,
                    0,
                )
            };
            if addr != libc::MAP_FAILED {
                unsafe { libc::munmap(addr, 4096) };
            }
        }
    });
    let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled").ok();
    map_in_child(&canary);
    let verdicts = super::finalize_with(&mut witnessed.backend, 2, ftrace);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    churner.join().expect("churner joins");
    // Unwatched churn must not latch or break quiescence.
    assert_eq!(
        verdicts,
        vec![
            super::FileVerdict::Clear,
            super::FileVerdict::Keep(super::KeepReason::Latched),
        ]
    );
    eprintln!("witness quiesce under churn ok: Clear");
}

#[test]
fn userspace_reads_only_state_and_calib() {
    // Contract (§4.0 rules): userspace map reads are PW_STATE/PW_CALIB
    // only. Fail on any other `.map("PW_...")` reader in this module.
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/attach/prearm_witness.rs"
    ))
    .expect("read own source");
    for (index, line) in source.lines().enumerate() {
        let line_no = index + 1;
        // Skip this contract test itself (it names the maps).
        if line.contains("PW_STATE/PW_CALIB") || line.contains(".map(map_key!(\"PW_") {
            // Allow the two readers; fail on any other map name.
            for cap in [
                "PW_CFG",
                "PW_WATCHED",
                "PW_DEPARTED",
                "PW_VISITED",
                "PW_SELF",
                "PW_RUN",
            ] {
                let probe = format!(".map(map_key!(\"{cap}\"");
                assert!(!line.contains(&probe), "line {line_no} reads {cap}: {line}");
            }
        }
    }
}

// -- BTF-once: start shares the process-wide host parse --------------

/// A cached shared-cache failure: malformed bytes never parse, so the
/// cell holds the parse error the classifier must preserve.
fn malformed_cached_error() -> crate::attach::host_btf::CachedError {
    let cell = std::sync::OnceLock::new();
    crate::attach::host_btf::cached(&cell, || Ok(vec![0x7f; 64])).expect_err("must not parse")
}

#[test]
fn shared_host_resolves_pair_family_on_the_shared_parse() {
    // Healthy twin: prototype checks run over the shared parse's own
    // raw bytes and `start` loads from that same parse — one read
    // and one parse serve the witness and the attach path.
    let cell = std::sync::OnceLock::new();
    let blob = witness_btf_fixture(1, None);
    let expected = blob.clone();
    let host = crate::attach::host_btf::cached(&cell, || Ok(blob)).expect("byte fixture parses");
    let (family, parsed) = super::btf_for_start(host, true).expect("pair fixture passes");
    assert_eq!(family, super::DepartFamily::Pair);
    assert!(
        std::ptr::eq(parsed, host.btf()),
        "start loads from the shared parse, never a re-read"
    );
    parsed
        .id_by_type_name_kind("exit_mm_release", aya_obj::btf::BtfKind::Func)
        .expect("the shared parse resolves witness names");
    assert_eq!(
        host.original_bytes_for(parsed)
            .expect("the shared parse binds its raw bytes"),
        expected.as_slice(),
        "the prototype checks read the cached bytes"
    );
}

#[test]
fn shared_host_resolves_single_family_for_start() {
    // The 7.3+ departure shape resolves through the share too.
    let cell = std::sync::OnceLock::new();
    let host = crate::attach::host_btf::cached(&cell, || Ok(witness_btf_fixture(2, None)))
        .expect("byte fixture parses");
    let (family, parsed) = super::btf_for_start(host, true).expect("single fixture passes");
    assert_eq!(family, super::DepartFamily::Single);
    parsed
        .id_by_type_name_kind("mm_exit_exec_release", aya_obj::btf::BtfKind::Func)
        .expect("the shared parse resolves witness names");
}

#[test]
fn shared_host_refuses_broken_migrate_only_for_cgroup() {
    // Twin: a broken migrate prototype refuses `--cgroup` with the
    // exact pre-share message, while pid/system skip migrate on the
    // same shared bytes.
    let broken = witness_btf_fixture(1, Some(("cgroup_migrate", 0)));
    let cell = std::sync::OnceLock::new();
    let host =
        crate::attach::host_btf::cached(&cell, || Ok(broken.clone())).expect("byte fixture parses");
    let refused = super::btf_for_start(host, true).expect_err("cgroup needs migrate");
    assert_eq!(refused.class(), "btf");
    assert_eq!(
        refused,
        super::check_target_protos(&broken, true).expect_err("same refusal")
    );
    let cell = std::sync::OnceLock::new();
    let host = crate::attach::host_btf::cached(&cell, || Ok(broken)).expect("byte fixture parses");
    let (family, _) = super::btf_for_start(host, false).expect("pid/system skip migrate");
    assert_eq!(family, super::DepartFamily::Pair);
}

#[test]
fn shared_failure_replays_unreadable_first_for_start() {
    // The shared read failed and the re-read agrees: the exact
    // pre-share unreadable refusal, not the parse error.
    let cached = malformed_cached_error();
    assert_eq!(
        super::unavailable_for_shared_failure(&cached, true, || Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "gone"
        ))),
        super::Unavailable::Btf("host BTF unreadable: gone".into())
    );
}

#[test]
fn shared_failure_replays_proto_before_parse_for_start() {
    // Bytes the prototype checks refuse keep their exact refusal
    // even though the shared parse failed: raw checks ran first.
    let bad = witness_btf_fixture(1, Some(("exit_mmap", 0)));
    let cached = malformed_cached_error();
    assert_eq!(
        super::unavailable_for_shared_failure(&cached, true, || Ok(bad.clone())),
        super::check_target_protos(&bad, true).expect_err("same refusal")
    );
}

#[test]
fn shared_failure_with_clean_raw_reports_parse_for_start() {
    // The re-read passes every prototype check, so the shared
    // failure is the parse: its text is preserved exactly.
    let good = witness_btf_fixture(1, None);
    let cached = malformed_cached_error();
    let reported = super::unavailable_for_shared_failure(&cached, true, || Ok(good));
    assert_eq!(reported.class(), "btf");
    assert_eq!(reported, super::Unavailable::Btf(format!("{cached:?}")));
}

#[test]
fn start_shares_the_one_host_parse() {
    // Source guard for the lane's core property (same `split_once`
    // precedent as `witness_preload_sits_before_owned_spawn`): `start`
    // routes through the shared cache and the single sysfs path
    // constant, never a second BTF read. A revert to `fs::read` plus
    // `from_sys_fs` must fail here.
    fn contract(body: &str) -> std::result::Result<(), String> {
        for marker in [
            "host_btf::shared()",
            "btf_for_start",
            "unavailable_for_shared_failure",
            "VMLINUX_BTF_PATH",
        ] {
            if !body.contains(marker) {
                return Err(format!("witness start lacks {marker}"));
            }
        }
        for banned in ["from_sys_fs", "\"/sys/kernel/btf/vmlinux\""] {
            if body.contains(banned) {
                return Err(format!("witness start keeps a second BTF read ({banned})"));
            }
        }
        Ok(())
    }
    let source = crate::test_support::split_sources::read("src/attach/prearm_witness.rs");
    let body = source
        .split_once("pub(crate) fn start(")
        .expect("the witness start exists")
        .1
        .split_once("\n}\n")
        .expect("the witness start ends")
        .0;
    contract(body).expect("the witness start shares the one host parse");
    // Non-vacuity: a redundant parse alongside the helpers is
    // rejected, as is an unshared start body.
    let redundant = format!("{body}\n    let _redundant = aya::Btf::from_sys_fs();\n");
    assert_ne!(redundant, body, "the mutation changes the start body");
    contract(&redundant).expect_err("the redundant parse must be rejected");
    let unshared = body.replacen("btf_for_start", "btf_for_legacy_start", 1);
    assert_ne!(unshared, body, "the mutation changes the start body");
    contract(&unshared).expect_err("the unshared start must be rejected");
}

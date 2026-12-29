
/// A report of the healthy hold cell: two held mappers, the learned
/// file, and no program missed or left unread.
fn held_report() -> serde_json::Value {
    serde_json::json!({
        "evidence": {
            "member_stop_attached": 2,
            "completeness": "PARTIAL",
            "pause_partial": 1,
            "learned_staged_files": 1,
            "pid_descendant_gaps": 0,
            "member_stop_unattached": 0,
            "unseen_programs": {
                "alive_at_end": 0,
                "alive_at_end_pids": [],
                "ended_unread": 0,
                "ended_unread_pids": [],
                "not_tracked": 0,
            },
        }
    })
}

/// The hold pin fires on a zero held count with everything else green:
/// a fast attach that merely beat every mapper fails exactly at the hold
/// assertion, never passes as a held run. The live RED run fails earlier
/// at zero-early, so this twin is the pin's failure-branch proof.
#[test]
#[should_panic(expected = "the first-map stop held a mapper until attach")]
fn hold_cell_pins_reject_zero_held_count() {
    let mut report = held_report();
    report["evidence"]["member_stop_attached"] = 0.into();
    assert_hold_cell_pins(&report);
}

/// The hold pins accept the healthy shape.
#[test]
fn hold_cell_pins_accept_held_mapper_shape() {
    assert_hold_cell_pins(&held_report());
}

/// COMPLETE goes with no partial stop and PARTIAL with some; either one
/// beside the other count is refused.
#[test]
fn the_verdict_must_follow_the_partial_stops() {
    for (completeness, partial, ok) in [
        ("COMPLETE", 0, true),
        ("PARTIAL", 1, true),
        ("PARTIAL", 0, false),
        ("COMPLETE", 1, false),
    ] {
        let mut report = held_report();
        report["evidence"]["completeness"] = completeness.into();
        report["evidence"]["pause_partial"] = partial.into();
        let passed = std::panic::catch_unwind(|| assert_hold_cell_pins(&report)).is_ok();
        assert_eq!(passed, ok, "{completeness} with {partial} partial stops");
    }
}

/// One missed descendant, one stop left without its hooks and one unread
/// program each fail the check, and each is named.
#[test]
fn every_program_held_rejects_one_gap_one_unattached_one_unread() {
    for (field, pointer) in [
        ("pid_descendant_gaps", "/evidence/pid_descendant_gaps"),
        ("member_stop_unattached", "/evidence/member_stop_unattached"),
        (
            "unseen_programs",
            "/evidence/unseen_programs/alive_at_end",
        ),
        (
            "unseen_programs",
            "/evidence/unseen_programs/ended_unread",
        ),
        ("unseen_programs", "/evidence/unseen_programs/not_tracked"),
    ] {
        let mut report = held_report();
        *report.pointer_mut(pointer).expect("field") = 1.into();
        let failed = std::panic::catch_unwind(|| assert_every_program_held(&report))
            .expect_err(pointer);
        let text = failed.downcast_ref::<String>().expect("message");
        assert!(text.contains(field), "{pointer}: {text}");
    }
    assert_every_program_held(&held_report());
}

/// The exact counts of the cells reject one missing call.
#[test]
#[should_panic(expected = "exact count for C_Sign")]
fn exact_counts_reject_one_missing_call() {
    let ledger = BTreeMap::from([("C_Sign".to_string(), 3)]);
    assert_exact_counts(&ledger, &ledger);
    assert_exact_counts(&BTreeMap::from([("C_Sign".to_string(), 2)]), &ledger);
}

/// Unprearmed short-lived descendants under `--pause never`: 32 sequential
/// grandchildren (each 300 ms linger, twice the auto-pause twin's 150 ms)
/// with NO prearm hint. Frames admit (the pause never holds them back),
/// and the first-map stop normally stages the provider before any frame
/// admission commits the key, so the `run_learned` staging bypass rarely
/// triggers here: a bypass-removal mutant still passes this cell with
/// exact accounting fully ok (measured post-fix on sm1). The bypass
/// itself is pinned deterministically by the unit twin
/// (`learned_run_learned_scan_covered_file_still_stages`, which fails
/// the same mutant); this cell covers exact accounting under
/// never-pause admission instead. The 300 ms linger (vs 150 ms) is
/// load-bearing for stability: `--pause never` admits, scans and arms
/// every mapper (heavy under shared-host load), so 150 ms workers time
/// out before slow frames (measured 0.54 coverage in the 8-cell gate);
/// 300 ms survives and holds 1.0.
/// Judged by exact accounting (owner ruling 2026-11-15), not a floor:
/// every call that started after the report's disclosed pre-attach
/// window must be observed (`assert_exact_first_use_accounting`).
#[test]
#[ignore = "privileged: run-tree unprearmed shortlived never-pause cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_unprearmed_shortlived_never_pause_still_learns() {
    const CHILDREN: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for i in 0..CHILDREN {
        let ledger = dir.path().join(format!("l{i}"));
        script.push_str(&format!(
            "{} {} {} 1 300; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    script.push_str("exec sleep 2");
    // No --module/--prearm-module, plus --pause never so frames admit.
    let mut args = vec![
        "run".to_string(),
        "--pause".to_string(),
        "never".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    assert_exact_first_use_accounting(&profile, &module, &ledgers);
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    let gaps = evidence
        .get("pid_descendant_gaps")
        .and_then(|gaps| gaps.as_u64())
        .expect("pid_descendant_gaps");
    assert!(
        gaps > 0,
        "members that retired before admission stay counted: {profile}"
    );
}

/// Unprearmed short-lived descendants in parallel waves under
/// `--pause never`: 6 waves of 8 concurrent grandchildren (each 1
/// iteration, 2000 ms linger, `wait` between waves) with NO prearm
/// hint. The sequential twin above cannot catch parallel-only
/// regressions (a fork burst that overwhelms admission while the
/// first file stages); this cell pins the parallel shape instead.
/// Judged by exact accounting (owner ruling 2026-11-15), not a floor:
/// wave-0 mappers may race the initial stage+attach, so their calls
/// inside the report's disclosed pre-attach window may be missed, and
/// every call that started after it must be observed
/// (`assert_exact_first_use_accounting`). The 2000 ms linger keeps the
/// mappers alive while admission and attach catch up under the burst
/// (measured waves-1+ floor bound 0.0 at 300 ms, 0.4 at 1000 ms, 0.8 at
/// 2000 ms under the old check).
#[test]
#[ignore = "privileged: run-tree unprearmed shortlived parallel never-pause cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_unprearmed_shortlived_parallel_never_pause_covers_waves() {
    const WAVES: u32 = 6;
    const PER_WAVE: u32 = 8;
    const LINGER_MS: u32 = 2000;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for wave in 0..WAVES {
        for slot in 0..PER_WAVE {
            let ledger = dir.path().join(format!("w{wave}s{slot}"));
            script.push_str(&format!(
                "{} {} {} 1 {LINGER_MS} & ",
                workload.display(),
                module.display(),
                ledger.display()
            ));
            ledgers.push(ledger);
        }
        script.push_str("wait; ");
    }
    script.push_str("exec sleep 2");
    let mut args = vec![
        "run".to_string(),
        "--pause".to_string(),
        "never".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    assert_exact_first_use_accounting(&profile, &module, &ledgers);
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    let gaps = evidence
        .get("pid_descendant_gaps")
        .and_then(|gaps| gaps.as_u64())
        .expect("pid_descendant_gaps");
    assert!(
        gaps > 0,
        "members that retired before admission stay counted: {profile}"
    );
}

/// Arming-exhaustion run: 280 sleepers in 14 waves of 20, started 3 s
/// apart and living until a common death once the last wave's 50 s end,
/// so all of them are live together from the last start to the run's end;
/// then 32 sequential SoftHSM grandchildren (each 1
/// iteration, 150 ms linger) with NO prearm hint — all under `--pause
/// never`. Every owned member arms a loader context (E1, even
/// provider-free sleepers). Loader slots are recycled once their member
/// retires, so exhaustion is a count of LIVE contexts: the sleepers must
/// overlap for members to hold 248 at once. Admissions past the
/// 248-context reserve line then refuse: 8 stay held for the direct
/// child's exec chain while members name the reserve (`loader contexts
/// 249-256 are reserved for the run's own command; ...`) exactly once
/// (mark dedupes), the capture stays PARTIAL, yet the watch still stages
/// the provider by scan (staging needs no loader context) and the later
/// SoftHSM mappers' calls still land via the file-identity probes (exact
/// accounting like the twin cells: every call after the disclosed
/// pre-attach window is observed). Without the watch staging this cell
/// would see 0 probes; without the honest gap the exhaustion would be
/// silent. Small waves (20, not 30+) are load-bearing for admission:
/// 30-wide waves admit ~50 total regardless of count (frames miss
/// retirements under fork load). Sequential waves that each exited before
/// the next started (the shape before slot recycling) never hold more
/// than one wave of live contexts, so they can no longer reach the line.
/// The unit twin `loader_exhaustion_names_once_and_watch_still_stages`
/// pins the same once-naming + staging logic via direct registry fill.
#[test]
#[ignore = "privileged: run-tree arming-exhaustion cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_arming_exhaustion_still_stages_and_counts() {
    const SLEEPER_WAVES: u32 = 14;
    const SLEEPERS_PER_WAVE: u32 = 20;
    const WAVE_GAP_SECS: u32 = 3;
    // Every wave dies with the last one (spawned ~3k s in, living
    // LAST_DEATH_SECS - 3k s): no member exits before the run's end, so
    // live loader contexts grow monotonically with completed arms and the
    // 248 line is hit iff 248 arms complete before the wait. Arm lag then
    // delays the crossing instead of losing it to mid-run deaths (a
    // loaded host arms too slowly for 50 s uniform lives: the line is
    // touched in one narrow window before the provider phase, and any
    // lag pushes the climb past it). The run still ends when the last
    // wave dies, so its length is unchanged.
    const LAST_DEATH_SECS: u32 = 89;
    const PROVIDER_WORKERS: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut script = String::new();
    // Phase 1: 280 overlapping sleepers to hold the member loader
    // contexts live at once. A member spends its context only once the
    // observer has scanned and armed it, so the per-member scan must stay
    // cheap: the cell's own sleeper maps only libc and ld.so (the system
    // `sleep` may be a multicall binary mapping a dozen libraries). Waves
    // start 3 s apart (admission keeps up with 20 per gap) and live until
    // the common death at LAST_DEATH_SECS, so every wave is still live
    // when the last one starts AND none exits mid-run; the provider phase
    // runs inside that window, and the run then waits for the sleepers so
    // no member outlives the command. The whole run stays inside this
    // file's 120 s harness bound.
    let sleeper = build_c(dir.path(), "rt-sleeper", SLEEPER_C);
    for wave in 0..SLEEPER_WAVES {
        let life = LAST_DEATH_SECS - wave * WAVE_GAP_SECS;
        for _ in 0..SLEEPERS_PER_WAVE {
            script.push_str(&format!("{} {life} & ", sleeper.display()));
        }
        script.push_str(&format!("sleep {WAVE_GAP_SECS}; "));
    }
    // Phase 2: 32 sequential provider workers AFTER exhaustion. The first
    // stages via the watch (no context needed); later ones land via the
    // file-identity probes.
    let mut ledgers = Vec::new();
    for i in 0..PROVIDER_WORKERS {
        let ledger = dir.path().join(format!("p{i}"));
        script.push_str(&format!(
            "{} {} {} 1 150; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    script.push_str("wait; exec sleep 2");
    let mut args = vec![
        "run".to_string(),
        "--pause".to_string(),
        "never".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    // Exhaustion named exactly once (non-vacuous: admitted >= 256 proves
    // the member contexts were really spent past the reserve line, not
    // merely spawned).
    let admitted = evidence
        .get("scheduling")
        .and_then(|scheduling| scheduling.get("newcomer_queue"))
        .and_then(|queue| queue.get("admitted"))
        .and_then(|admitted| admitted.as_u64())
        .expect("newcomer_queue.admitted");
    assert!(
        admitted >= 256,
        "the run admitted 256+ members to spend the member contexts: admitted={admitted}"
    );
    let skipped = evidence
        .get("skipped")
        .and_then(|skipped| skipped.as_array())
        .expect("evidence.skipped");
    let exhaustion = skipped
        .iter()
        .filter(|entry| {
            entry
                .get("reason")
                .and_then(|reason| reason.as_str())
                .is_some_and(|reason| reason.contains("loader contexts 249-256 are reserved"))
        })
        .count();
    assert_eq!(
        exhaustion, 1,
        "the 248-context member reserve names itself once: {skipped:?}"
    );
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    // The watch still stages the provider despite exhaustion.
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    // Every call after the disclosed pre-attach window lands
    // (file-identity probes need no loader context).
    assert_exact_first_use_accounting(&profile, &module, &ledgers);
}

/// Non-member privacy: a process outside the run cgroup opens a different
/// provider file (a copy of SoftHSM at another path) and the SAME provider
/// file (the owned module itself, same inode) while an owned run captures
/// its own prearmed SoftHSM grandchildren ledger-exact. The non-member's
/// files are never staged and its calls never land: fanotify never arms
/// for `run` (unit-pinned `start_file_learning` no-op), the watch scans
/// only owned-cgroup members, and the cgroup BPF filter drops non-member
/// hits even on the shared inode. The profile lists the owned provider
/// only, with owned counts exact.
#[test]
#[ignore = "privileged: run-tree non-member privacy cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_non_member_provider_is_never_staged() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    // A second provider file (same bytes, different inode): the
    // non-member's private copy. Same-device copy keeps the fixture fast.
    let copy = dir.path().join("copy-softhsm2.so");
    std::fs::copy(&module, &copy).expect("copy SoftHSM for the non-member");
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    // Non-member script: loop opening the copy, then the owned module
    // itself (same inode as the owned grandchildren map), while the run
    // captures. Runs as the test (outside the run cgroup), proving both
    // files were opened concurrently yet never staged and never counted.
    let (nonmember_ledger, nonmember_done) =
        (dir.path().join("nm-ledger"), dir.path().join("nm-done"));
    let nonmember_same_ledger = dir.path().join("nm-same-ledger");
    // Both loops overlap the owned capture by construction: the
    // non-member starts only after the owned command marks itself
    // running (it runs inside the capture), and the owned command stays
    // alive until the non-member marks itself done. Each wait is
    // bounded (60 s); a timeout fails the cell on the missing marker.
    let owned_started = dir.path().join("owned-started");
    let nm_script = format!(
        "n=0; while [ ! -e {started} ] && [ $n -lt 1200 ]; do sleep 0.05; n=$((n+1)); done; \
         [ -e {started} ] || exit 3; \
         for i in 1 2 3 4 5 6 7 8; do {w} {copy} {nml} 1; sleep 0.25; done; \
         for i in 1 2 3 4; do {w} {module} {nms} 1; sleep 0.25; done; touch {done}",
        started = owned_started.display(),
        w = workload.display(),
        copy = copy.display(),
        nml = nonmember_ledger.display(),
        module = module.display(),
        nms = nonmember_same_ledger.display(),
        done = nonmember_done.display()
    );
    let mut nonmember = Command::new("sh")
        .arg("-c")
        .arg(&nm_script)
        .env("SOFTHSM2_CONF", &conf)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn non-member");
    // Owned run: two prearmed grandchildren, ledger-exact (shell-wrapper
    // shape, without the wrapper's settle comment duplication).
    let (ledger1, ledger2) = (dir.path().join("l1"), dir.path().join("l2"));
    let script = format!(
        "touch {started}; {w} {module} {l1} 3; {w} {module} {l2} 3; \
         n=0; while [ ! -e {done} ] && [ $n -lt 1200 ]; do sleep 0.05; n=$((n+1)); done; \
         [ -e {done} ] || exit 4; exec sleep 2",
        started = owned_started.display(),
        w = workload.display(),
        module = module.display(),
        l1 = ledger1.display(),
        l2 = ledger2.display(),
        done = nonmember_done.display()
    );
    let mut args = run_prefix(&module, &out);
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(
        status.success(),
        "run exits with the shell's status (4: the non-member never finished inside the capture)"
    );
    assert!(
        nonmember_done.is_file(),
        "the non-member finished while the owned capture still ran"
    );
    // Reap the non-member (bounded): it must have run to make this cell
    // non-vacuous.
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(nm_status) = nonmember.try_wait().expect("try_wait non-member") {
            assert!(
                nm_status.success(),
                "the non-member workload exits 0 (it opened the copy)"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the non-member would not exit within {}s",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        nonmember_done.is_file(),
        "the non-member loop completed (its file was opened during the run)"
    );
    let nm_ledger = read_ledger_file(&nonmember_ledger);
    assert!(
        nm_ledger.values().sum::<u64>() > 0,
        "the non-member made calls through its copy: {nm_ledger:?}"
    );
    // Same-inode arm: the non-member also called through the owned
    // module itself (non-vacuous: its ledger is non-empty), so the
    // owned-exact assertion below covers the shared-inode BPF filter
    // path — any leaked hit would break exactness.
    let nm_same_ledger = read_ledger_file(&nonmember_same_ledger);
    assert!(
        nm_same_ledger.values().sum::<u64>() > 0,
        "the non-member made calls through the shared inode: {nm_same_ledger:?}"
    );
    // Owned calls land exact; the copy never appears.
    let profile = read_profile(&out);
    let want = sum_ledgers(&[ledger1, ledger2]);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
    let modules = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("discovery"))
        .and_then(|discovery| discovery.as_array())
        .expect("evidence.discovery");
    let copy_str = copy.to_str().expect("utf8 copy path");
    assert!(
        modules
            .iter()
            .all(|record| { record.get("path").and_then(|p| p.as_str()) != Some(copy_str) }),
        "the non-member's file is never staged: {:?}",
        modules
            .iter()
            .filter_map(|record| record.get("path"))
            .collect::<Vec<_>>()
    );
    // Prearmed owned run stages nothing learned (and certainly not the copy).
    let evidence = profile.get("evidence").expect("evidence");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert_eq!(
        learned, 0,
        "a prearmed run stages no learned files: {profile}"
    );
}

/// Many children: 32 sequential grandchildren through one shell loop
/// land ledger-exact in one profile with no descendant gap: each one is
/// held at its load of the provider until the hooks are set.
#[test]
#[ignore = "privileged: run-tree many-children cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_many_children_land_exact() {
    const CHILDREN: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for i in 0..CHILDREN {
        let ledger = dir.path().join(format!("l{i}"));
        script.push_str(&format!(
            "{} {} {} 1; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    // Drain settle (see the shell-wrapper cell): two seconds between the
    // last grandchild and loop end, same PID via `exec`.
    script.push_str("exec sleep 2");
    let mut args = run_prefix(&module, &out);
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    assert_honest_tree(&profile);
    let want = sum_ledgers(&ledgers);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
}

/// A minimal dynamically linked sleeper (libc and ld.so only): `rt-sleeper N`
/// sleeps N seconds.
const SLEEPER_C: &str = r#"
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    unsigned seconds = argc > 1 ? (unsigned)atoi(argv[1]) : 5;
    while (seconds) seconds = sleep(seconds);
    return 0;
}
"#;

/// A supervisor that watches its own children: each one is a fresh
/// SoftHSM workload, and the parent counts every stop and continue the
/// kernel reports for it (`WUNTRACED | WCONTINUED`). `grandchild` mode
/// puts one forked process in between, so the watched programs are
/// grandchildren of the owned command.
const WATCHER_C: &str = r#"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int watch(pid_t pid, int *stopped, int *continued)
{
    for (;;) {
        int status;
        if (waitpid(pid, &status, WUNTRACED | WCONTINUED) < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (WIFSTOPPED(status))
            (*stopped)++;
        else if (WIFCONTINUED(status))
            (*continued)++;
        else
            return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
    }
}

static int supervise(char **argv)
{
    int stopped = 0, continued = 0;
    for (int i = 0; i < 4; i++) {
        char ledger[4096];
        snprintf(ledger, sizeof ledger, "%s/l%d", argv[5], i);
        pid_t pid = fork();
        if (pid < 0)
            return 1;
        if (pid == 0) {
            execl(argv[3], argv[3], argv[4], ledger, "1", (char *)NULL);
            _exit(127);
        }
        if (watch(pid, &stopped, &continued) != 0)
            return 1;
    }
    FILE *report = fopen(argv[2], "w");
    if (!report)
        return 1;
    fprintf(report, "%d %d\n", stopped, continued);
    return fclose(report) == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc != 6)
        return 2;
    if (strcmp(argv[1], "grandchild") != 0)
        return supervise(argv);
    pid_t pid = fork();
    if (pid < 0)
        return 1;
    if (pid == 0)
        _exit(supervise(argv));
    int stopped = 0, continued = 0;
    return watch(pid, &stopped, &continued) == 0 ? 0 : 1;
}
"#;

/// `--pause never` stops nothing: a parent watching its children, or its
/// grandchildren, sees no stop or continue. The `auto` run of the same
/// program is the control that the watcher does see a first-map stop.
#[test]
#[ignore = "privileged: run-tree never-pause stops-nothing cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_pause_never_stops_no_child_or_grandchild() {
    for generation in ["child", "grandchild"] {
        for policy in ["never", "auto"] {
            let dir = tempfile::tempdir().expect("cell dir");
            let module = softhsm_path();
            let conf = init_token(dir.path());
            let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
            let watcher = build_c(dir.path(), "rt-watcher", WATCHER_C);
            open_cell_dir(dir.path());
            let (_outdir, out) = out_dir();
            let seen = dir.path().join("seen");
            let args: Vec<String> = [
                "run",
                "--pause",
                policy,
                "-o",
                out.to_str().expect("utf8 out"),
                "--",
                watcher.to_str().expect("utf8 watcher"),
                generation,
                seen.to_str().expect("utf8 seen"),
                workload.to_str().expect("utf8 workload"),
                module.to_str().expect("utf8 module"),
                dir.path().to_str().expect("utf8 dir"),
            ]
            .map(str::to_string)
            .to_vec();
            let short = dir.path().join("short");
            let kept = std::fs::File::create(&short).expect("short report");
            let mut capture = spawn_run_to(&args, &conf, kept.into());
            let status = capture.wait_expect("run");
            let short = std::fs::read_to_string(&short).expect("short report");
            let case = format!("--pause {policy}, {generation}");
            // The children here exit at once: without the stop some of
            // them are never looked at, and the report names the way out.
            assert_eq!(
                short.contains("--pause auto holds them"),
                policy == "never",
                "{case}: {short}"
            );
            assert!(status.success(), "{case}: run exits with the status 0");
            let seen = std::fs::read_to_string(&seen).expect("watcher report");
            let counts: Vec<u32> = seen
                .split_whitespace()
                .map(|count| count.parse().expect("a count"))
                .collect();
            let profile = read_profile(&out);
            let held = profile["evidence"]["member_stop_attached"]
                .as_u64()
                .expect("member_stop_attached");
            if policy == "never" {
                assert_eq!(counts, [0, 0], "{case}: stops and continues seen");
                assert_eq!(held, 0, "{case}: {profile}");
            } else {
                assert!(counts[0] >= 1, "{case}: no stop seen: {seen}");
                assert!(held >= 1, "{case}: {profile}");
            }
        }
    }
}

/// Hashes through one or two provider files: per file one session and N
/// times `C_DigestInit` (SHA-256) and `C_Digest`. The second file is loaded
/// only after the work with the first one is done.
const DIGEST_C: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

typedef unsigned long ck;
struct mechanism { ck type; void *parameter; ck length; };

static int hash(const char *module, int times)
{
    void *library = dlopen(module, RTLD_NOW | RTLD_LOCAL), **list = NULL;
    if (!library)
        return 1;
    ck (*get)(void ***) = (ck (*)(void ***))dlsym(library, "C_GetFunctionList");
    if (!get || get(&list) || !list)
        return 2;
    void **call = list + 1;
    ck slots[8], count = 8, session = 0;
    if (((ck (*)(void *))call[0])(NULL)
        || ((ck (*)(unsigned char, ck *, ck *))call[4])(1, slots, &count) || !count
        || ((ck (*)(ck, ck, void *, void *, ck *))call[12])(slots[0], 4, NULL, NULL, &session))
        return 3;
    for (int i = 0; i < times; i++) {
        struct mechanism sha256 = {0x250, NULL, 0};
        unsigned char text[16] = {0}, digest[32];
        ck length = sizeof digest;
        if (((ck (*)(ck, struct mechanism *))call[37])(session, &sha256)
            || ((ck (*)(ck, unsigned char *, ck, unsigned char *, ck *))call[38])(
                   session, text, sizeof text, digest, &length))
            return 4;
    }
    return ((ck (*)(ck))call[13])(session) || ((ck (*)(void *))call[1])(NULL) ? 5 : 0;
}

int main(int argc, char **argv)
{
    if (argc < 3)
        return 2;
    for (int i = 2; i < argc; i++) {
        if (i > 2)
            usleep(300000);
        int failed = hash(argv[i], atoi(argv[1]));
        if (failed) {
            fprintf(stderr, "digest: %s failed at step %d\n", argv[i], failed);
            return 10 + failed;
        }
    }
    return 0;
}
"#;

/// The mechanisms and sessions of children are in the report, exactly: a
/// child of `sh`, a second and a third one with the then known library, a
/// grandchild, many short children, and a child that loads a second library
/// later. Nothing about them is reported as lost.
#[test]
#[ignore = "privileged: run-tree child details cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_children_show_mechanisms_and_sessions() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let digest = build_c(dir.path(), "rt-digest", DIGEST_C);
    let copy = dir.path().join("second-softhsm.so");
    std::fs::copy(&module, &copy).expect("copy of the provider");
    open_cell_dir(dir.path());
    let (d, m, c) = (digest.display(), module.display(), copy.display());
    let many = format!("i=0; while [ $i -lt 20 ]; do {d} 1 {m} || exit 1; i=$((i+1)); done; exit 0");
    // (case, script, hashes and sessions per file: the provider, its copy)
    let cases = [
        ("one child", format!("{d} 50 {m}; exit $?"), [(50, 1), (0, 0)]),
        (
            "three children",
            format!("{d} 7 {m} && {d} 8 {m} && {d} 9 {m}; exit $?"),
            [(24, 3), (0, 0)],
        ),
        (
            "grandchild",
            format!("sh -c '{d} 11 {m}; exit $?'; exit $?"),
            [(11, 1), (0, 0)],
        ),
        ("many short children", many, [(20, 20), (0, 0)]),
        (
            "a second library later",
            format!("{d} 13 {m} {c}; exit $?"),
            [(13, 1), (13, 1)],
        ),
    ];
    for (case, script, want) in cases {
        let (_outdir, out) = out_dir();
        let args: Vec<String> = ["run", "-o", out.to_str().expect("utf8 out"), "--", "sh", "-c"]
            .map(str::to_string)
            .into_iter()
            .chain([script])
            .collect();
        let status = spawn_run(&args, &conf).wait_expect("run");
        assert!(status.success(), "{case}: run exits with the shell's status");
        let profile = read_profile(&out);
        let evidence = &profile["evidence"];
        let hashes: u64 = want.iter().map(|(hashes, _)| hashes).sum();
        let sessions: u64 = want.iter().map(|(_, sessions)| sessions).sum();
        let rows = profile["mechanisms"].as_array().expect("mechanisms");
        // First: every counted call is there with its mechanism and session,
        // however many calls were counted.
        let counted = |name: &str| -> u64 {
            let functions = profile["functions"].as_array().expect("functions");
            let of_name = functions.iter().filter(|row| row["names"][0] == name);
            of_name.map(|row| row["calls"].as_u64().expect("calls")).sum()
        };
        let named: u64 = rows
            .iter()
            .map(|row| row["calls"].as_u64().expect("calls"))
            .sum();
        let digests = counted("C_DigestInit") + counted("C_Digest");
        assert_eq!(
            (named, profile["sessions"]["opened"].as_u64()),
            (digests, Some(counted("C_OpenSession"))),
            "{case}: counted calls are without their mechanism or session: {profile}"
        );
        // Then: no child is missing from the counts. That is another fault
        // than the one above: a child that maps the provider between its
        // release and the removal of its stop is not stopped again, and it
        // can end before the hooks are in place.
        assert_eq!(
            (digests, counted("C_OpenSession")),
            (2 * hashes, sessions),
            "{case}: the calls of a child are missing from the counts: it was not stopped at \
             the provider (known open fault of the child stop, not of the details): {evidence}"
        );
        // One row, for the one mechanism used; a hash is two calls.
        assert_eq!(rows.len(), 1, "{case}: {rows:?}");
        assert_eq!(rows[0]["name"], "CKM_SHA256", "{case}: {rows:?}");
        assert_eq!(rows[0]["calls"], 2 * hashes, "{case}: {rows:?}");
        for (file, (hashes, _)) in [&module, &copy].into_iter().zip(want) {
            let inode = std::os::unix::fs::MetadataExt::ino(
                &std::fs::metadata(file).expect("provider file"),
            );
            let calls: u64 = rows[0]["by_module"]
                .as_array()
                .expect("by_module")
                .iter()
                .filter(|row| row["module"]["ino"] == inode)
                .map(|row| row["calls"].as_u64().expect("calls"))
                .sum();
            assert_eq!(calls, 2 * hashes, "{case}, {}: {rows:?}", file.display());
        }
        assert_eq!(profile["sessions"]["opened"], sessions, "{case}: {profile}");
        assert_eq!(profile["sessions"]["closed"], sessions, "{case}: {profile}");
        assert_eq!(evidence["semantic_capture_failures"], 0, "{case}: {profile}");
        assert!(
            evidence["pause_confirmed"].as_u64() >= Some(1),
            "{case}: no child was held while its hooks were set: {evidence}"
        );
    }
}

/// A container changes a library that a program in it used before: the owner,
/// the mode or a time is enough. Its overlay then gives the next program a copy
/// with the same number and the same bytes, which is another file for the
/// kernel. Both short programs are counted, call for call.
#[test]
#[ignore = "privileged: run-tree touched-library cell (root BPF capture, overlay mount, runtime SoftHSM workload + token)"]
fn privileged_run_tree_library_touched_in_a_container_is_counted_on() {
    let dir = tempfile::tempdir().expect("cell dir");
    let path = |name: &str| dir.path().join(name);
    for name in ["lower", "upper", "work", "merged"] {
        std::fs::create_dir(path(name)).expect("overlay dir");
    }
    std::fs::copy(softhsm_path(), path("lower/libsofthsm2.so")).expect("copy the library");
    let module = path("merged/libsofthsm2.so");
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    open_cell_dir(dir.path());
    let ledgers = [path("l1"), path("l2")];
    let (_outdir, out) = out_dir();
    let [first, second] = ledgers.each_ref().map(|ledger| {
        let (workload, module) = (workload.display(), module.display());
        format!("{workload} {module} {} 3", ledger.display())
    });
    let script = format!(
        "{first} && sleep 1 && touch {} && {second} && exec sleep 2",
        module.display()
    );
    // The mount is gone with the capture, whatever becomes of the cell.
    let mount = format!(
        "mount -t overlay overlay -o lowerdir={0}/lower,upperdir={0}/upper,workdir={0}/work \
         {0}/merged && exec \"$@\"",
        dir.path().display()
    );
    let child = Command::new("unshare")
        .args(["-m", "--propagation", "private", "sh", "-c", &mount, "sh"])
        .arg(bin())
        .args(["run", "-o", out.to_str().expect("utf8 out"), "--"])
        .args(["sh", "-c", &script])
        .env("SOFTHSM2_CONF", &conf)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn run in a mount namespace");
    let status = GuardedChild { child }.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    assert!(path("upper/libsofthsm2.so").is_file(), "the library was copied");
    let profile = read_profile(&out);
    let sha = record_sha256(&profile, &module);
    let want = sum_ledgers(&ledgers);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
    let skipped = profile.pointer("/evidence/skipped").expect("skipped rows");
    let skipped = skipped.to_string();
    assert!(!skipped.contains("after its first use"), "{skipped}");
}


/// Journal READY writer: in a `--key-operations` (journal-object) session,
/// an exec before closure publishes nothing (healthy twin: the pre-closure
/// exec stays unborn with word 0 and no admission); the first exec after
/// the mint publishes READY with the minted generation and one admission,
/// so the exec-born candidate is born instead of refusing with
/// `joint_birth_native_MarkerNotReady`. A DIRTY word stays DIRTY across a
/// later in-scope exec (failure twin, cgroup phase). On builds that omit
/// the journal the cell asserts the finite refusal instead.
#[test]
#[ignore = "privileged: journal READY exec after closure publishes READY"]
fn privileged_journal_ready_exec_after_closure_publishes_ready() -> Result<()> {
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        ensure!(
            crate::EBPF_JOURNAL_OBJECT.is_empty(),
            "an omitted build must embed no journal bytes"
        );
        let spec = super::journal::JournalSpec { key_sizes: false };
        let error = spec
            .prepare()
            .err()
            .context("the omitted build refuses journal preparation")?;
        ensure!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the omitted build refuses with its finite reason: {error:#}"
        );
        eprintln!("JOURNAL_READY journal=inapplicable");
        return Ok(());
    }
    // Phase 1 (PID scope): a pre-closure exec stays unborn; the first
    // post-closure exec publishes READY with the minted generation.
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let harness = Harness::start_journal(&plan, pid, &pins)?;
    ensure!(
        harness.session.instance_maps().attach_cell()? == 0,
        "a fresh journal session must not have minted a closure"
    );
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let pre = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&pre) == 0,
        "a pre-closure exec must leave word 0 or no row: {}",
        marker_summary(&pre)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 0 && control.failed == 0,
        "a pre-closure exec must spend nothing: {control:?}"
    );
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    ensure!(
        harness.session.instance_maps().attach_cell()? == minted,
        "the mint must land in the attach cell"
    );
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let row = proc_record_of(&harness, &target)?;
    let exec = ready_exec_of(&row, "a post-closure journal exec")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "READY must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "one exec, one admission: {control:?}"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "JOURNAL_READY exec={exec} minted={minted} control={control:?} counters={counters:?}"
    );
    ensure!(counters.faults == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    drop(harness);
    // Phase 2 (cgroup scope): DIRTY stays DIRTY across an in-scope exec.
    let CmdSetup {
        _directory: _directory2,
        provider: provider2,
        target: mut target2,
    } = spawn_cmd_target()?;
    let pid2 = target2.pid();
    let home = current_cgroup(pid2)?;
    let group = MarkerCgroup::create("journal-ready-dirty")?;
    group.move_in(pid2)?;
    let scope = crate::scope::cgroup(&group.path)?;
    let (_view2, pins2, plan2, _key2) = pin_and_plan(pid2, &provider2, &["C_GetSlotInfo"])?;
    let harness2 = Harness::start_journal_cgroup(&plan2, &scope, &pins2)?;
    let minted2 = harness2.session.instance_maps().mint_attach_generation()?;
    let ready = target2.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let row = proc_record_of(&harness2, &target2)?;
    let _exec2 = ready_exec_of(&row, "the in-scope journal exec")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted2),
        "READY must name the minted closure: {} minted {minted2}",
        marker_summary(&row)
    );
    move_process_to(pid2, &home)?;
    target2.command(b'c')?;
    let dirtied = proc_record_of(&harness2, &target2)?;
    ensure!(
        marker_word_of(&dirtied) == journal_marker::MARKER_DIRTY,
        "an out-of-cgroup call must dirty: {}",
        marker_summary(&dirtied)
    );
    let control = admission_of(&harness2)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "dirtying READY charges nothing: {control:?}"
    );
    group.move_in(pid2)?;
    let ready = target2.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let kept = proc_record_of(&harness2, &target2)?;
    ensure!(
        marker_word_of(&kept) == journal_marker::MARKER_DIRTY,
        "an in-scope exec must not clear DIRTY: {}",
        marker_summary(&kept)
    );
    let control = admission_of(&harness2)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "a DIRTY exec spends nothing: {control:?}"
    );
    let counters = harness2.session.instance_maps().counters()?;
    eprintln!("JOURNAL_READY_DIRTY minted={minted2} control={control:?} counters={counters:?}");
    ensure!(counters.faults == 0);
    ensure!(harness2.session.instance_maps().sticky()? == 0);
    drop(harness2);
    move_process_to(pid2, &home)?;
    std::fs::remove_dir(&group.path).context("owned cgroup cleanup")?;
    Ok(())
}

/// A plain process (never maps the watched provider) holding `pid`: the
/// kernel's next PID is set through `ns_last_pid` (the CRIU technique) and
/// the spawn retried, since other host processes may take the number first.
/// Unlike a cmd target, `sleep` maps no watched file, so Stage A creates
/// no row for its mappings; the spawn fork itself may still leave a plain
/// Stage A row (a vfork child shares the mm until its exec), which the
/// marker must never publish on.
struct ReusedProc {
    child: Child,
    pin: Arc<PidPin>,
}

impl Drop for ReusedProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_plain_with_pid(pid: u32) -> Result<ReusedProc> {
    for attempt in 0..64 {
        std::fs::write("/proc/sys/kernel/ns_last_pid", format!("{}", pid - 1))
            .context("writing ns_last_pid (needs CONFIG_CHECKPOINT_RESTORE and root)")?;
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("spawning plain reuse process")?;
        if child.id() != pid {
            let _ = child.kill();
            let _ = child.wait();
            continue;
        }
        let pin = match PidPin::open(pid) {
            Ok(pin) => Arc::new(pin),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                continue;
            }
        };
        // The spawn exec is the admitted event: the readback must follow the
        // exec hook. `/proc/PID/exe` alone is not enough: the kernel switches
        // it in `begin_new_exec`, inside the ELF load, while the
        // `sched_process_exec` tracepoint fires only after the whole binary
        // and interpreter load returns, so a readback keyed on the image
        // alone can see the spawn's unstamped row. Wait until the process
        // is blocked in its own sleep syscall (`clock_nanosleep` 230, or
        // `nanosleep` 35): it has returned to user space, after the hook.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                .map(|link| link.to_string_lossy().into_owned())
                .unwrap_or_default();
            let syscall =
                std::fs::read_to_string(format!("/proc/{pid}/syscall")).unwrap_or_default();
            let sleeping = matches!(syscall.split_whitespace().next(), Some("230" | "35"));
            if exe.contains("sleep") && sleeping {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "the reused process never exec'd its image and reached its sleep"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!("MARKER_PID_REUSE pid={pid} attempt={attempt}");
        return Ok(ReusedProc { child, pin });
    }
    bail!("could not reuse pid {pid} in 64 attempts")
}

/// Birth marker under Scope::Pid with PID reuse: PID scope admits the exec
/// hook by number alone, so a process that later reuses the target's number
/// reaches the hook; the marker births it only by start-time identity. The
/// marker must never publish there: after the reused process's exec its row
/// stays UNPUBLISHED (or absent, when the spawn forked no row) and the
/// admission row is unchanged. The target's own exec first publishes READY
/// (positive control: PID scope still updates an existing row), spending
/// exactly one admission.
#[test]
#[ignore = "privileged: birth marker PID reuse exec creates no row"]
fn privileged_journal_marker_pid_reuse_exec_creates_no_row() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let harness = Harness::start(&plan, pid, &pins)?;
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    // Positive control: the admitted target's exec publishes READY.
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let row = proc_record_of(&harness, &target)?;
    let exec = ready_exec_of(&row, "the target exec")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "READY must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "one exec, one admission: {control:?}"
    );
    // The target exits and is reaped, freeing its number; a plain process
    // (no watched mapping, so no Stage A row) reuses it and execs.
    drop(target);
    let reused = spawn_plain_with_pid(pid)?;
    let absent = harness
        .session
        .instance_maps()
        .record(reused.pin.pidfd()?)?;
    ensure!(
        marker_word_of(&absent) == 0,
        "a reused PID must gain no marker publication: {}",
        marker_summary(&absent)
    );
    // Liveness, not the birth proof: the plain exec path stamps any
    // existing row (`p11_instance_exec`), so a matching generation only
    // proves the hook ran. No birth is proved by the zero marker word
    // above plus the unchanged admission row below.
    if let Some(row) = &absent {
        ensure!(
            row.exec_attach_gen == minted,
            "the reused row keeps the minted generation (plain-exec stamp, not a birth): {} minted {minted}",
            marker_summary(&absent)
        );
    }
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "a reused-PID exec must spend nothing: {control:?}"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_PID_REUSE_EXEC exec={exec} minted={minted} control={control:?} \
         counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Task 1d overhead gate: the mapping hooks attach for profile sessions
/// but stay down for metrics (aggregate-only) sessions, whose attach still
/// succeeds with every slot unmapped (`NO_FILE`: no stamp can ever route).
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_hooks_attach_for_profile_but_not_metrics() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        target,
    } = spawn_cmd_target()?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let object = plan.slots[0].object;
    let metrics = Session::start(
        &plan,
        &Scope::Pid(target.pid()),
        &pins,
        CapturePolicy::AggregateOnly,
        None,
        None,
        None,
        BackendSelection::Singles,
    )?;
    ensure!(
        metrics.attach_failures().is_empty(),
        "metrics attach failures: {:?}",
        metrics.attach_failures()
    );
    let refused = metrics
        .instance_tracking()
        .refused()
        .context("a metrics session attached the instance hooks")?;
    ensure!(
        refused.contains("aggregate-only (metrics)"),
        "metrics refusal names the policy: {refused}"
    );
    ensure!(
        metrics.instance_tracking().watched(object).is_none(),
        "a metrics session watched a provider file"
    );
    drop(metrics);
    let profile = Session::start(
        &plan,
        &Scope::Pid(target.pid()),
        &pins,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        BackendSelection::Singles,
    )?;
    ensure!(
        profile.attach_failures().is_empty(),
        "profile attach failures: {:?}",
        profile.attach_failures()
    );
    ensure!(
        profile.instance_tracking().refused().is_none(),
        "profile refused: {:?}",
        profile.instance_tracking().refused()
    );
    ensure!(
        profile.instance_tracking().watched(object).is_some(),
        "a profile session watched nothing"
    );
    Ok(())
}

/// Decision §3c fault injection: `OVERFLOW` at the 9th watched file in one
/// process. Nine provider files load before attach (unwatched, unclaimed);
/// post-attach reloads claim the eight record cells in order, and the
/// ninth file's reload overflows: its mutations go to its global epoch,
/// its calls stamp `OVERFLOW` and never join, and no other file's global
/// moves. The record flag is process-wide, so every later call from this
/// process is unknown — fail closed.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_overflow_at_ninth_file_is_unknown() -> Result<()> {
    let directory = tempfile::tempdir()?;
    // Nine distinct files (distinct inodes) with identical bytes.
    let first = compile(directory.path(), true)?;
    let mut copies = vec![first];
    for n in 1..9 {
        let copy = directory.path().join(format!("provider{n}.so"));
        std::fs::copy(&copies[0], &copy)?;
        copies.push(copy);
    }
    let driver = compile(directory.path(), false)?;
    let mut args: Vec<&std::ffi::OsStr> = vec!["ovf".as_ref()];
    args.extend(copies.iter().map(|path| path.as_os_str()));
    let mut target = Target::spawn(&driver, &args, &[])?;
    let ready = target.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    // Slot 0 is the scanned and called file (file 8); the rest follow.
    let mut ordered = vec![copies[8].clone()];
    ordered.extend(copies[..8].iter().cloned());
    let (_view, pins, plan) = pin_and_plan_multi(target.pid(), &ordered)?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    let file_slots: Vec<u32> = plan
        .slots
        .iter()
        .map(|slot| {
            harness
                .session
                .instance_tracking()
                .watched(slot.object)
                .map(|watched| watched.file_slot)
                .with_context(|| format!("slot {} not watched", slot.index))
        })
        .collect::<Result<_>>()?;
    for n in 0..8u8 {
        let reopened = target.command(b'0' + n)?;
        ensure!(reopened == format!("REOPENED {n}"), "{reopened}");
    }
    let maps = harness.session.instance_maps();
    ensure!(
        maps.counters()?.overflow == 0,
        "eight files must fit the record"
    );
    let reopened = target.command(b'8')?;
    ensure!(reopened == "REOPENED 8", "{reopened}");
    let maps = harness.session.instance_maps();
    ensure!(
        maps.counters()?.overflow >= 1,
        "the ninth file did not overflow the record"
    );
    let pidfd = target.pin.pidfd()?;
    let record = maps
        .record(pidfd)?
        .context("the target must own a record after nine reloads")?;
    ensure!(
        record.flags & instance::RECORD_OVERFLOW != 0,
        "record flags {:x} lack OVERFLOW",
        record.flags
    );
    ensure!(
        maps.global(file_slots[0])? >= 1,
        "the ninth file's mutations must go global"
    );
    for (slot, file) in file_slots[1..].iter().enumerate() {
        ensure!(
            maps.global(*file)? == 0,
            "file {slot}'s mutations must stay local"
        );
    }
    target.command(b'c')?;
    let routed = pump_until(&mut harness, &target, 1)?;
    ensure!(
        routed
            == vec![Routed {
                slot: 0,
                tag: TAG_MAIN,
                route: Route::Unknown(UnknownReason::Overflow),
            }],
        "the ninth file's call must be Overflow-unknown: {routed:?}"
    );
    ensure!(
        harness.joined_ids().is_empty(),
        "nothing may join past OVERFLOW"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "T3A_OVERFLOW counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Decision §3c fault injection: the registration race — attach while a
/// second thread loops dlmopen/dlclose. The loop-iteration counts around
/// attach prove churn overlapped it; afterwards calls join one instance
/// with zero false joins.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_attach_during_reload_loop_has_zero_false_joins() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let looping = target.command(b'L')?;
    ensure!(looping == "LOOPING", "{looping}");
    let before = loop_iterations(&target.command(b'n')?)?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    let during = loop_iterations(&target.command(b'n')?)?;
    ensure!(
        during > before,
        "no reload churn overlapped attach ({before} -> {during})"
    );
    let looped = target.command(b'l')?;
    ensure!(looped.starts_with("LOOPED"), "{looped}");
    for _ in 0..3 {
        target.command(b'c')?;
    }
    let routed = pump_until(&mut harness, &target, 3)?;
    single_join(&routed)?;
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "T3A_RACE churned_during_attach={} counters={counters:?} scans={:?}",
        during - before,
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// F5 LRU-eviction injection: under a small-state build (one-entry
/// `INSTANCE_START`) two hammer threads' overlapping in-flight calls evict
/// each other, so evicted calls surface `Unstamped` and never join — while
/// sequential calls still join. Static skip: needs a
/// `P11SCOPE_SMALL_STATE_MAPS=1` build; run by hand as root with that
/// variable set.
#[test]
#[ignore = "privileged: needs a small-state build, run by hand"]
fn privileged_instance_small_state_lru_eviction_never_joins() -> Result<()> {
    ensure!(
        std::env::var("P11SCOPE_SMALL_STATE_MAPS").as_deref() == Ok("1"),
        "run by hand under a small-state build: P11SCOPE_SMALL_STATE_MAPS=1 <libtest> --exact {} --ignored",
        "attach::instance_tests::privileged_instance_small_state_lru_eviction_never_joins",
    );
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    // A sequential baseline joins even at LRU=1 (no overlap, no eviction).
    target.command(b'c')?;
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    target.send(b'H')?;
    let started = target.line(Duration::from_secs(20))?;
    ensure!(started == "HAMMERING", "{started}");
    // Pump while the hammers run; ring loss is tolerated (no ledger
    // equality here), but the drain must stay non-vacuous.
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut hammered = None;
    while hammered.is_none() {
        harness.pump(&target)?;
        while let Ok(line) = target.lines.try_recv() {
            ensure!(!line.starts_with("FAIL"), "fixture failed: {line}");
            target.ledger.push(line.clone());
            if line.starts_with("HAMMERED") {
                hammered = Some(line);
            }
        }
        ensure!(Instant::now() < deadline, "timed out waiting for HAMMERED");
        std::thread::sleep(Duration::from_millis(5));
    }
    let hammered = hammered.expect("loop exits only on HAMMERED");
    ensure!(hammered == "HAMMERED 100000", "{hammered}");
    for _ in 0..20 {
        harness.pump(&target)?;
        std::thread::sleep(Duration::from_millis(5));
    }
    let unstamped = harness
        .routed
        .iter()
        .filter(|routed| routed.route == Route::Unknown(UnknownReason::Unstamped))
        .count();
    let joined = harness
        .routed
        .iter()
        .filter(|routed| matches!(routed.route, Route::Joined(_)))
        .count();
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "T3A_EVICT observed={} joined={joined} unstamped={unstamped} unknown={:?} counters={counters:?} scans={:?}",
        harness.events,
        harness.unknown_reasons(),
        harness.scan
    );
    ensure!(
        unstamped >= 1,
        "no eviction observed - is this a small-state build?"
    );
    ensure!(joined >= 1, "no positive routing at all");
    ensure!(harness.events >= 100, "drain went vacuous");
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// F5 stale-key control on a live btrfs filesystem: the provider's
/// kernel-observed `s_dev`/`i_ino` (anonymous btrfs device numbers) flows
/// through calibration into hook keys and map_files-confirmed scans, and
/// same-address reload still separates. Static skip: needs TMPDIR on
/// btrfs; run by hand as root with a suitable TMPDIR.
#[test]
#[ignore = "privileged: needs TMPDIR on btrfs, run by hand"]
fn privileged_instance_routing_on_btrfs_tmpdir() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    ensure!(
        dir_is_btrfs(_directory.path())?,
        "needs TMPDIR on btrfs, run by hand: TMPDIR=<btrfs dir> <binary> --exact {} --ignored",
        "attach::instance_tests::privileged_instance_routing_on_btrfs_tmpdir",
    );
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    target.command(b'c')?;
    let a = single_join(&pump_until(&mut harness, &target, 1)?)?;
    let reload = target.command(b'r')?;
    let fields: Vec<_> = reload.split_whitespace().collect();
    ensure!(
        fields.len() == 4 && fields[2] == fields[3],
        "not same-address: {reload}"
    );
    target.command(b'c')?;
    let b = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        b != a,
        "same-address reload on btrfs revived instance {a:?}"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!("T3A_BTRFS counters={counters:?} scans={:?}", harness.scan);
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

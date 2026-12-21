
/// The bounded continuity experiment (transfer plan Task 3): SoftHSM2 with a
/// long-lived key, `P11SCOPE_T3A_SECONDS` (default 60) under
/// `P11SCOPE_T3A_RATE` (default 0) unrelated mapping operations per second.
#[test]
#[ignore = "privileged: 60 s SoftHSM2 continuity experiment"]
fn privileged_instance_continuity_experiment_softhsm() -> Result<()> {
    let env_u64 = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let seconds = env_u64("P11SCOPE_T3A_SECONDS", 60);
    let rate = env_u64("P11SCOPE_T3A_RATE", 0);
    let directory = tempfile::tempdir()?;
    let driver = compile(directory.path(), false)?;
    let tokens = directory.path().join("tokens");
    std::fs::create_dir(&tokens)?;
    let conf = directory.path().join("softhsm2.conf");
    std::fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            tokens.display()
        ),
    )?;
    let init = Command::new("softhsm2-util")
        .env("SOFTHSM2_CONF", &conf)
        .args([
            "--init-token",
            "--free",
            "--label",
            "t3a",
            "--so-pin",
            "5678",
            "--pin",
            "1234",
        ])
        .output()?;
    ensure!(
        init.status.success(),
        "token init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let unrelated_file = directory.path().join("unrelated.dat");
    std::fs::write(&unrelated_file, vec![0x5au8; 8192])?;
    let unrelated_so = directory.path().join("unrelated.so");
    let so_source = directory.path().join("unrelated.c");
    std::fs::write(&so_source, "int unrelated_marker(void) { return 7; }\n")?;
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&unrelated_so)
        .arg(&so_source)
        .output()?;
    ensure!(built.status.success());
    let seconds_arg = seconds.to_string();
    let rate_arg = rate.to_string();
    let mut target = Target::spawn(
        &driver,
        &[
            "churn".as_ref(),
            softhsm().as_ref(),
            unrelated_file.as_os_str(),
            unrelated_so.as_os_str(),
            seconds_arg.as_ref(),
            rate_arg.as_ref(),
        ],
        &[("SOFTHSM2_CONF", &conf)],
    )?;
    let ready = target.line(Duration::from_secs(30))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    let key_line = target.line(Duration::from_secs(10))?;
    let (_view, pins, plan, _key) = pin_and_plan(
        target.pid(),
        Path::new(softhsm()),
        &["C_GetSlotInfo", "C_EncryptInit", "C_Encrypt"],
    )?;
    let _stats = enable_bpf_stats()?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    let maps = harness.session.instance_maps();
    let counters_start = maps.counters()?;
    let global_start = maps.global(harness.file_slot)?;
    let hooks_start = harness.session.instance_hook_stats()?;
    let started = Instant::now();
    target.send(b'g')?;
    let mut ledger = None;
    let mut ops = None;
    let mut last_periodic = Instant::now();
    let mut first_local = None;
    while ops.is_none() {
        harness.pump(&target)?;
        if last_periodic.elapsed() >= Duration::from_secs(1) {
            last_periodic = Instant::now();
            harness.scan(&target, false)?;
            if first_local.is_none() {
                first_local = harness
                    .session
                    .instance_maps()
                    .record(target.pin.pidfd()?)?
                    .map(|record| (record.slot_plus1, record.epoch));
            }
        }
        while let Ok(line) = target.lines.try_recv() {
            ensure!(!line.starts_with("FAIL"), "{line}");
            if line.starts_with("LEDGER") {
                ledger = Some(line.clone());
            } else if line.starts_with("OPS") {
                ops = Some(line.clone());
            }
            target.ledger.push(line);
        }
        ensure!(
            started.elapsed() < Duration::from_secs(seconds + 60),
            "experiment overran"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let elapsed = started.elapsed();
    for _ in 0..20 {
        harness.pump(&target)?;
        std::thread::sleep(Duration::from_millis(5));
    }
    harness.scan(&target, false)?;
    let maps = harness.session.instance_maps();
    let counters_end = maps.counters()?;
    let global_end = maps.global(harness.file_slot)?;
    let last_local = maps
        .record(target.pin.pidfd()?)?
        .map(|record| (record.slot_plus1, record.epoch));
    let hooks_end = harness.session.instance_hook_stats()?;
    let ledger = ledger.context("ledger line")?;
    let ledger_calls: u64 = ledger
        .split_whitespace()
        .find_map(|field| field.strip_prefix("calls=")?.parse().ok())
        .context("ledger calls")?;
    let observed_tags = harness
        .routed
        .iter()
        .filter(|r| r.slot == 0 && r.tag == TAG_MAIN)
        .count() as u64;
    let ids = harness.joined_ids();
    let joined = harness
        .routed
        .iter()
        .filter(|r| matches!(r.route, Route::Joined(_)))
        .count();
    let unknown = harness.unknown_reasons();
    let hook_delta: Vec<_> = hooks_start
        .iter()
        .zip(&hooks_end)
        .map(|((name, start), (_, end))| {
            (
                *name,
                end.run_cnt - start.run_cnt,
                end.run_time_ns - start.run_time_ns,
                end.recursion_misses - start.recursion_misses,
            )
        })
        .collect();
    let hook_ns: u64 = hook_delta.iter().map(|(_, _, ns, _)| ns).sum();
    let hook_calls: u64 = hook_delta.iter().map(|(_, calls, _, _)| calls).sum();
    eprintln!(
        "T3A_EXPERIMENT rate={rate} seconds={seconds} elapsed_ms={} {key_line} {ledger} {} \
         observed_calls={} observed_tagged={observed_tags} joined={joined} unknown={unknown:?} \
         ids={ids:?} first_record={first_local:?} last_record={last_local:?} \
         global=({global_start},{global_end}) counters_delta=(watched {} local {} global {} \
         remote {} shared {} null {} overflow {} teardown {} faults {}) hook_calls={hook_calls} \
         hook_ns={hook_ns} hook_cpu_pct={:.4} hooks={hook_delta:?} scans={:?} router=(minted {} \
         ranges {} pending {}) misses={}",
        elapsed.as_millis(),
        ops.as_deref().unwrap_or(""),
        harness.events,
        counters_end.watched_hits - counters_start.watched_hits,
        counters_end.local_bumps - counters_start.local_bumps,
        counters_end.global_bumps - counters_start.global_bumps,
        counters_end.remote - counters_start.remote,
        counters_end.shared - counters_start.shared,
        counters_end.storage_null - counters_start.storage_null,
        counters_end.overflow - counters_start.overflow,
        counters_end.teardown_skips - counters_start.teardown_skips,
        counters_end.faults - counters_start.faults,
        hook_ns as f64 / elapsed.as_nanos() as f64 * 100.0,
        harness.scan,
        harness.capture.router().instances_minted(),
        harness.capture.router().ranges_retained(),
        harness.capture.router().pending_len(),
        harness.misses,
    );
    target.send(b'x')?;
    ensure!(ids.len() == 1, "instance IDs not stable: {ids:?}");
    ensure!(unknown.is_empty(), "unknown routing: {unknown:?}");
    ensure!(
        observed_tags == ledger_calls,
        "observed {observed_tags} tagged calls, ledger {ledger_calls}"
    );
    ensure!(
        first_local == last_local,
        "watched epoch moved under unrelated churn"
    );
    ensure!(
        global_start == global_end,
        "global epoch moved under unrelated churn"
    );
    ensure!(
        counters_end.watched_hits == counters_start.watched_hits,
        "provider file was mutated during the run"
    );
    ensure!(harness.misses == 0);
    Ok(())
}

/// Decision §3c: a pure `MREMAP_DONTUNMAP` keeps the old VMA (no munmap
/// hook) while the new VMA reaches the copy_vma fexit hook. Both mappings
/// stay live (the fixture mincore-checks them); the move renews the
/// incarnation, and unmapping the pair renews it again. Zero false joins.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_mremap_dontunmap_keeps_both_and_renews() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let _stats = enable_bpf_stats()?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    let call = |harness: &mut Harness, target: &mut Target| -> Result<InstanceId> {
        target.command(b'c')?;
        single_join(&pump_until(harness, target, 1)?)
    };
    let a = call(&mut harness, &mut target)?;
    target.command(b'p')?;
    let b = call(&mut harness, &mut target)?;
    ensure!(b != a, "extra provider mapping kept the instance");
    let copies = copy_hook_runs(&harness)?;
    let moved = target.command(b'U')?;
    ensure!(moved == "PUREMOVE", "DONTUNMAP dropped a mapping: {moved}");
    let copied = copy_hook_runs(&harness)? - copies;
    ensure!(
        copied >= 1,
        "DONTUNMAP move did not reach the copy_vma hook"
    );
    let after_move = call(&mut harness, &mut target)?;
    ensure!(after_move != b, "DONTUNMAP move kept the instance");
    target.command(b'P')?;
    let after_unmap = call(&mut harness, &mut target)?;
    ensure!(
        after_unmap != after_move,
        "DONTUNMAP pair unmap kept the instance"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "T3A_DONTUNMAP copied={copied} counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Decision §3c: a true vfork child (parent suspended) unmapping the
/// shared provider page. The child is marked at fork, so the unmap goes
/// to the file's global epoch and renews the parent's incarnation.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_vfork_unmap_globalizes() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    let call = |harness: &mut Harness, target: &mut Target| -> Result<InstanceId> {
        target.command(b'c')?;
        single_join(&pump_until(harness, target, 1)?)
    };
    let a = call(&mut harness, &mut target)?;
    target.command(b'p')?;
    let b = call(&mut harness, &mut target)?;
    ensure!(b != a, "extra provider mapping kept the instance");
    let before = harness.session.instance_maps().counters()?;
    let unmapped = target.command(b'V')?;
    ensure!(unmapped == "VUNMAP", "{unmapped}");
    let after = harness.session.instance_maps().counters()?;
    ensure!(
        after.shared > before.shared && after.global_bumps > before.global_bumps,
        "vfork unmap was not globalized: {before:?} -> {after:?}"
    );
    let c = call(&mut harness, &mut target)?;
    ensure!(c != b, "vfork unmap kept the instance");
    eprintln!("T3A_VFORK counters={after:?} scans={:?}", harness.scan);
    ensure!(harness.false_joins().is_empty());
    ensure!(after.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Best-effort killer for a fixture sharer pid: the leak regressions must
/// not leave a blocked child behind when they fail (RED) or flake.
struct SharerGuard {
    pid: u32,
}

impl Drop for SharerGuard {
    fn drop(&mut self) {
        // SAFETY: signaling a possibly-dead pid by number; ESRCH is fine.
        unsafe {
            libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
        }
    }
}

fn process_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

fn hold_sharer(target: &mut Target) -> u32 {
    let held = target.command(b'w').unwrap();
    assert!(held.starts_with("SHARER_HELD"), "{held}");
    let pid: u32 = held.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(process_alive(pid), "the fixture held no live sharer");
    pid
}

/// Sol B2 (`w` -> `x`): graceful shutdown wakes (EOF) and reaps the held
/// sharer — the driver exits promptly and no child is left behind.
#[test]
fn held_sharer_is_reaped_on_graceful_exit() {
    let mut setup = spawn_cmd_target().unwrap();
    let sharer = hold_sharer(&mut setup.target);
    let _guard = SharerGuard { pid: sharer };
    let start = Instant::now();
    setup.target.send(b'x').unwrap();
    let mut exited = false;
    for _ in 0..1000 {
        if setup.target.child.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(exited, "the driver did not exit after w -> x");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "graceful shutdown took too long"
    );
    assert!(
        !process_alive(sharer),
        "held sharer {sharer} leaked after w -> x"
    );
}

/// Sol B2 (failure before `W`): when the parent dies without cleanup (as
/// on a Rust setup failure), the held sharer must see EOF and exit on its
/// own instead of blocking forever on its inherited write end.
#[test]
fn held_sharer_exits_when_parent_dies_before_wake() {
    let mut setup = spawn_cmd_target().unwrap();
    let sharer = hold_sharer(&mut setup.target);
    let _guard = SharerGuard { pid: sharer };
    // SIGKILL: no handlers, no cleanup — the leak shape under test.
    setup.target.child.kill().unwrap();
    setup.target.child.wait().unwrap();
    let mut gone = false;
    for _ in 0..500 {
        if !process_alive(sharer) {
            gone = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        gone,
        "held sharer {sharer} leaked after its parent died before W"
    );
}

/// P2-2: a CLONE_VM non-thread sharer that predates the attach carries no
/// SHARED_MM mark (marking happens on forks observed after attachment);
/// its watched mutations still globalize — the mm has users beyond the
/// thread group — but the target's mapping and own epoch are unchanged,
/// so this process's incarnation continues.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_pre_attachment_sharer_globalizes() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    // The sharer predates the attach: held here, mutating after.
    let held = target.command(b'w')?;
    ensure!(held.starts_with("SHARER_HELD"), "{held}");
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    let call = |harness: &mut Harness, target: &mut Target| -> Result<InstanceId> {
        target.command(b'c')?;
        single_join(&pump_until(harness, target, 1)?)
    };
    let a = call(&mut harness, &mut target)?;
    let before = harness.session.instance_maps().counters()?;
    let woke = target.command(b'W')?;
    ensure!(woke == "SHARER_WOKE", "{woke}");
    let after = harness.session.instance_maps().counters()?;
    ensure!(
        after.shared >= before.shared + 2
            && after.global_bumps >= before.global_bumps + 2
            && after.local_bumps == before.local_bumps,
        "pre-attachment sharer was not globalized: {before:?} -> {after:?}"
    );
    let b = call(&mut harness, &mut target)?;
    ensure!(
        b == a,
        "a pre-attachment sharer's mutation did not continue the instance"
    );
    eprintln!("T3A_PRESHARER counters={after:?} scans={:?}", harness.scan);
    ensure!(harness.false_joins().is_empty());
    ensure!(after.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// F3 soundness: a zombie group leader still counted in `nr_threads` plus
/// one live external CLONE_VM sharer — mm_users 2 against nr_threads 2
/// under the old equality — still globalizes, since the zombie holds
/// no mm reference, but the target's mapping and own epoch are unchanged,
/// so its incarnation continues. The window predates the attach (no fork
/// marks); the fixture self-validates it (leader State Z, Threads 2,
/// sharer alive) and fails loudly when it is not live.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_zombie_leader_sharer_globalizes() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    // The zombie window plus the sharer predate the attach.
    let held = target.command(b'z')?;
    ensure!(held.starts_with("ZOMBIE_HELD"), "{held}");
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    let call = |harness: &mut Harness, target: &mut Target| -> Result<InstanceId> {
        target.command(b'c')?;
        single_join(&pump_until(harness, target, 1)?)
    };
    let a = call(&mut harness, &mut target)?;
    let before = harness.session.instance_maps().counters()?;
    let woke = target.command(b'Z')?;
    ensure!(woke == "ZOMBIE_WOKE", "{woke}");
    let after = harness.session.instance_maps().counters()?;
    ensure!(
        after.shared >= before.shared + 2
            && after.global_bumps >= before.global_bumps + 2
            && after.local_bumps == before.local_bumps
            && after.storage_null == before.storage_null,
        "zombie-leader sharer was not globalized: {before:?} -> {after:?}"
    );
    let b = call(&mut harness, &mut target)?;
    ensure!(
        b == a,
        "a zombie-leader sharer's mutation did not continue the instance"
    );
    eprintln!("T3A_ZOMBIE counters={after:?} scans={:?}", harness.scan);
    ensure!(harness.false_joins().is_empty());
    ensure!(after.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Decision §3c: a punch-hole on the provider file from another process,
/// settled as correct fail-closed behavior (R-39). The hole
/// changes the file on disk, so the watched provider's `(ino, size,
/// ctime)` identity pin no longer proves the instance it calibrated:
/// `LiveImageScan::audit` refuses every later scan with Custody, and
/// the post-hole call stays unjoined (`Unknown`, never a join to the
/// old instance or a new one) instead of attributing calls to an
/// instance that can no longer be proven. The loaded image keeps
/// executing from untouched text while the header page's VMAs are
/// zapped through `unmap_mapping_range`, which must still reach the
/// munmap hook — a miss there stays a hook-completeness finding, not
/// a soft control. Default campaign cell: needs punch-hole support under
/// the runner's TMPDIR (btrfs/ext4/xfs; tmpfs refuses).
#[test]
#[ignore = "privileged: loads BPF; needs punch-hole-capable runner TMPDIR"]
fn privileged_instance_cross_process_punch_hole_renews() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    let object = plan.slots[0].object;
    let call = |harness: &mut Harness, target: &mut Target, which: &str| -> Result<InstanceId> {
        target
            .command(b'c')
            .with_context(|| format!("punch-hole call {which}: fixture did not answer"))?;
        let routed = pump_until(&mut *harness, target, 1)?;
        single_join(&routed).with_context(|| {
            let counters = harness.session.instance_maps().counters();
            format!(
                "punch-hole call {which} did not join \
                 (routed={routed:?} counters={counters:?} scans={:?})",
                harness.scan
            )
        })
    };
    let epochs_of = |harness: &Harness, target: &Target| -> Result<(u64, u64, u64, u64, u64)> {
        let reading = harness.session.instance_maps().complete_epochs(
            target.pin.pidfd().map_err(anyhow::Error::msg)?,
            harness.file_slot,
        )?;
        Ok((
            reading.local,
            reading.global,
            reading.fault,
            reading.sticky,
            reading.record_flags,
        ))
    };
    // The cause proof: the watched provider's fail-closed state plus
    // the file's own (ctime, length). Read-only while unchanged.
    let watched_state = |harness: &Harness| -> Result<(bool, (i64, i64, u64))> {
        let tracking = harness.session.instance_tracking();
        let watched = tracking.watched(object).with_context(|| {
            format!(
                "not watched after attach: {:?}",
                tracking.watch_refusal(object)
            )
        })?;
        let unchanged = watched.check_unchanged().map_err(anyhow::Error::msg)?;
        let metadata = std::fs::metadata(&provider)?;
        let stamp = (
            std::os::unix::fs::MetadataExt::ctime(&metadata),
            std::os::unix::fs::MetadataExt::ctime_nsec(&metadata),
            metadata.len(),
        );
        Ok((unchanged, stamp))
    };
    let a = call(&mut harness, &mut target, "a (before the hole)")?;
    let (unchanged_before, stamp_before) = watched_state(&harness)?;
    ensure!(
        unchanged_before,
        "watched provider already reports changed before the hole (stamp {stamp_before:?})"
    );
    let before = harness.session.instance_maps().counters()?;
    let epochs_before = epochs_of(&harness, &target)?;
    let scans_before = harness.scan.outcomes.clone();
    let holed = target.command(b'h')?;
    ensure!(holed == "PHOLE", "{holed}");
    let (unchanged_after, stamp_after) = watched_state(&harness)?;
    ensure!(
        stamp_after != stamp_before,
        "punch-hole left the provider file unchanged on disk: {stamp_before:?} vs {stamp_after:?}"
    );
    ensure!(
        !unchanged_after,
        "watched provider still reports unchanged after the hole \
         (stamp {stamp_before:?} -> {stamp_after:?})"
    );
    let after_hole = harness.session.instance_maps().counters()?;
    let epochs_after = epochs_of(&harness, &target)?;
    let hole_bumps = after_hole.local_bumps - before.local_bumps;
    eprintln!(
        "T3A_PHOLE_DIAG counters_before={before:?} counters_after={after_hole:?} \
         target_local={}->{} target_global={}->{} fault={}->{} sticky={}->{} flags={}->{} \
         unchanged={unchanged_before}->{unchanged_after} stamp={stamp_before:?}->{stamp_after:?} \
         scans={:?}",
        epochs_before.0,
        epochs_after.0,
        epochs_before.1,
        epochs_after.1,
        epochs_before.2,
        epochs_after.2,
        epochs_before.3,
        epochs_after.3,
        epochs_before.4,
        epochs_after.4,
        harness.scan
    );
    ensure!(
        hole_bumps >= 1,
        "punch-hole did not reach uprobe_munmap (hook gap?)"
    );
    // Call b is collected but never joined: the changed provider
    // refuses every scan, so the call expires unjoined instead of
    // attributing to an unprovable instance. Bounded: the unjoined
    // outcome must arrive promptly, not after an unbounded wait.
    target
        .command(b'c')
        .with_context(|| "punch-hole call b (after the hole): fixture did not answer")?;
    let routed = pump_until_routed(&mut harness, &target, 1, Duration::from_secs(10))?;
    ensure!(
        routed.len() == 1,
        "punch-hole call b: expected one routed outcome, got {routed:?}"
    );
    ensure!(
        matches!(routed[0].route, Route::Unknown(_)),
        "punch-hole call b joined after the provider changed (fail-open): \
         {:?} (a={a:?} scans={:?})",
        routed[0].route,
        harness.scan
    );
    // Every scan after the hole refused Custody (at least one ran),
    // and no New/Continued observation was sealed after the hole:
    // every other ledger entry is frozen at its pre-hole count.
    let custody_before = scans_before.get("Custody").copied().unwrap_or(0);
    let custody_after = harness.scan.outcomes.get("Custody").copied().unwrap_or(0);
    ensure!(
        custody_after > custody_before,
        "no Custody scan refusal after the hole: {scans_before:?} -> {:?}",
        harness.scan.outcomes
    );
    for (outcome, after) in &harness.scan.outcomes {
        if outcome == "Custody" {
            continue;
        }
        let before_count = scans_before.get(outcome).copied().unwrap_or(0);
        ensure!(
            *after == before_count,
            "post-hole scan ledger entry {outcome:?} moved {before_count}->{after}; \
             only Custody refusals are allowed after a provider change"
        );
    }
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "T3A_PHOLE hole_bumps={hole_bumps} counters={counters:?} \
         target_local={}->{} target_global={}->{} custody={custody_before}->{custody_after} \
         b_route={:?} scans={:?}",
        epochs_before.0,
        epochs_after.0,
        epochs_before.1,
        epochs_after.1,
        routed[0].route,
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Decision §3c: exec renews the instance. The leader's record survives
/// (same task), but the post-exec provider reload bumps past every
/// pre-exec epoch, so post-exec calls join a new instance, never the old.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_exec_renews_the_instance() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, pid, &pins)?;
    target.command(b'c')?;
    let a = single_join(&pump_until(&mut harness, &target, 1)?)?;
    let ready = target.command(b'e')?;
    let fields: Vec<_> = ready.split_whitespace().collect();
    ensure!(
        fields.len() >= 2 && fields[0] == "READY" && fields[1] == pid.to_string(),
        "not the same process after exec: {ready}"
    );
    target.command(b'c')?;
    let b = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(b != a, "exec kept the instance");
    let counters = harness.session.instance_maps().counters()?;
    eprintln!("T3A_EXEC counters={counters:?} scans={:?}", harness.scan);
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Reads one byte of the target's memory (own child, as root).
fn probe_byte(pid: u32, address: u64) -> Result<(isize, u8)> {
    let mut byte = [0u8; 1];
    let local = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let remote = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: 1,
    };
    // SAFETY: two live one-byte iovecs.
    let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
    Ok((n, byte[0]))
}

/// Decision §3c: a non-leader thread execs. BOUND-documented outcome: the
/// old leader dies, which silently detaches the classic (Singles) uprobe
/// attachments — the new image's endpoint carries the original text byte,
/// not `int3`, so post-exec calls execute untraced. No events means zero
/// false joins (fail closed and visible); reattach on leader death is a
/// product attach-layer gap (DR-T3A-6, Stage 5 non-leader-exec handoff),
/// not witness misrouting. The gate pins the bound: no post-exec events
/// with the detached-breakpoint mechanism shown, and no scan either (no
/// traced call ever identifies the new leader, so it has no cookie).
/// Nothing is routable, and nothing routes.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_nonleader_exec_detaches_without_misrouting() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, pid, &pins)?;
    target.command(b'c')?;
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    let events_before = harness.events;
    let ready = target.command(b'E')?;
    let fields: Vec<_> = ready.split_whitespace().collect();
    ensure!(
        fields.len() >= 3 && fields[0] == "READY" && fields[1] == pid.to_string(),
        "not the same process after nonleader exec: {ready}"
    );
    target.command(b'c')?;
    for _ in 0..20 {
        harness.pump(&target)?;
        std::thread::sleep(Duration::from_millis(50));
    }
    ensure!(
        harness.events == events_before,
        "post-exec calls unexpectedly traced"
    );
    // The mechanism: no breakpoint in the new mapping (original text byte,
    // not int3). If a backend fix reattaches here, this fails and the gate
    // must be upgraded to expect routing.
    let base = u64::from_str_radix(fields[2], 16)?;
    let offset = *harness.offsets.get(&0).context("slot 0 offset")?;
    let (n, byte) = probe_byte(pid, base + offset)?;
    ensure!(n == 1, "could not read the endpoint byte");
    ensure!(
        byte != 0xcc,
        "breakpoint present after nonleader exec: reattach landed, upgrade this gate"
    );
    // No scan either: without a traced call the new leader has no cookie,
    // so the scan protocol refuses (rather than scanning an unidentified
    // process).
    let outcome = harness.scan(&target, false)?;
    ensure!(
        outcome.is_none(),
        "post-exec scan unexpectedly worked: {outcome:?}"
    );
    ensure!(
        harness.scan.outcomes.contains_key("Unknown"),
        "post-exec full-image query must remain Unknown: {:?}",
        harness.scan.outcomes
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "T3A_NONLEADER_EXEC_DETACHED byte={byte:02x} counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Decision §3c: fork without exec. Whether `dup_mmap` reaches the hooks
/// is kernel behavior; the gate pins consistency (a new instance exactly
/// when the fork bumped) and zero false joins either way.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_fork_without_exec_stays_consistent() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    target.command(b'c')?;
    let a = single_join(&pump_until(&mut harness, &target, 1)?)?;
    let before = harness.session.instance_maps().counters()?;
    let forked = target.command(b'f')?;
    ensure!(forked == "FORKED", "{forked}");
    let after = harness.session.instance_maps().counters()?;
    let bumps =
        (after.local_bumps - before.local_bumps) + (after.global_bumps - before.global_bumps);
    target.command(b'c')?;
    let b = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(
        (bumps == 0) == (b == a),
        "fork outcome inconsistent with its {bumps} bumps"
    );
    eprintln!(
        "T3A_FORK bumps={bumps} counters={after:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(after.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Off-flavor guard shared by the birth-marker cells: without a
/// marker-enabled build the Detailed object carries no marker map or
/// bodies, and the cell asserts that absence instead of running live.
/// This is a healthy twin, not a skip.
fn assert_marker_absent_from_detailed() -> Result<()> {
    let object =
        aya_obj::Object::parse(crate::EBPF_OBJECT).expect("parse Detailed object for marker");
    ensure!(
        !object.maps.contains_key("JOURNAL_MARKER_CTL"),
        "a markerless build must not allocate the marker control map"
    );
    ensure!(
        !object.maps.contains_key("PID_START_TICK"),
        "a markerless build must not allocate the PID-scope birth witness"
    );
    for global in ["p11_instance_exec_birth", "p11_instance_scope_gap"] {
        ensure!(
            !object
                .functions
                .values()
                .any(|function| function.name == global),
            "a markerless build must not retain {global}"
        );
    }
    eprintln!("MARKER_OFF flavor=off");
    Ok(())
}

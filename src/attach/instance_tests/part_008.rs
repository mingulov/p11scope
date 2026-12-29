/// An overlay mount over one lower directory, unmounted when dropped.
struct OverlayMount {
    directory: tempfile::TempDir,
}

impl OverlayMount {
    fn new() -> Result<Self> {
        let directory = tempfile::tempdir()?;
        for name in ["lower", "upper", "work", "merged"] {
            std::fs::create_dir(directory.path().join(name))?;
        }
        let at = |name: &str| directory.path().join(name).display().to_string();
        let status = Command::new("mount")
            .args(["-t", "overlay", "overlay", "-o"])
            .arg(format!(
                "lowerdir={},upperdir={},workdir={}",
                at("lower"),
                at("upper"),
                at("work")
            ))
            .arg(directory.path().join("merged"))
            .status()?;
        ensure!(status.success(), "overlay mount: {status}");
        Ok(Self { directory })
    }

    fn at(&self, layer: &str, name: &str) -> PathBuf {
        self.directory.path().join(layer).join(name)
    }
}

impl Drop for OverlayMount {
    fn drop(&mut self) {
        // Detach, do not ask: the kernel lets go of the probes and their
        // files a moment after they are closed, so a plain umount at the end
        // of the test is refused as busy and the mount stays behind.
        let _ = Command::new("umount")
            .arg("--lazy")
            .arg(self.directory.path().join("merged"))
            .status();
    }
}

fn spawn_target_with(driver: &Path, provider: &Path) -> Result<Target> {
    let mut target = Target::spawn(driver, &["cmd".as_ref(), provider.as_os_str()], &[])?;
    let ready = target.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    Ok(target)
}

/// Run `body` while this process certainly has a second thread, as the
/// observer does during a capture.
fn with_second_thread<T>(body: impl FnOnce() -> T) -> T {
    let (done, wait) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let _ = wait.recv();
        });
        let out = body();
        drop(done);
        out
    })
}

fn target_epochs(harness: &Harness, target: &Target) -> Result<crate::attach::image_query::CompleteEpochs> {
    harness.session.instance_maps().complete_epochs(
        target.pin.pidfd().map_err(anyhow::Error::msg)?,
        harness.file_slot,
    )
}

/// The observer maps a watched file on overlayfs, as every identity scan of
/// a container does, while another process is inside a call: the call joins
/// its load and nothing says a reload could have happened.
#[test]
#[ignore = "privileged: overlay mount, loads BPF, attaches fentry hooks and uprobes"]
fn privileged_observer_mapping_on_overlayfs_keeps_calls_in_flight() -> Result<()> {
    let overlay = OverlayMount::new()?;
    let built = compile(&overlay.directory.path().join("lower"), true)?;
    let driver = compile(overlay.directory.path(), false)?;
    let provider = overlay.at("merged", "provider.so");
    ensure!(built == overlay.at("lower", "provider.so"));
    let mut target = spawn_target_with(&driver, &provider)?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    target.command(b'c')?;
    let first = single_join(&pump_until(&mut harness, &target, 1)?)?;

    ensure!(target.command(b'b')? == "HELD");
    let before = target_epochs(&harness, &target)?;
    let counted = harness.session.instance_maps().counters()?;
    let file = std::fs::File::open(&provider)?;
    with_second_thread(|| crate::discovery::identity::self_mapped_file(&file))
        .map_err(anyhow::Error::msg)?;
    let after = target_epochs(&harness, &target)?;
    let recounted = harness.session.instance_maps().counters()?;
    ensure!(
        recounted.watched_hits >= counted.watched_hits + 2,
        "the hooks did not see the observer's mapping: {counted:?} -> {recounted:?}"
    );
    ensure!(
        before == after,
        "the observer's own mapping moved an epoch: {before:?} -> {after:?}"
    );
    target.command(b'u')?;
    let held = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(held == first, "the call in flight left its load");
    let routed = harness.capture.router().counters();
    ensure!(
        routed.continued_across_global == 0 && routed.joined_across_global == 0,
        "{routed:?}"
    );
    Ok(())
}

/// The other half: another process with several threads maps the file, and
/// so does the observer itself when stores could reach the file. Both move
/// the epoch every process shares.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_foreign_or_shared_writable_mapping_moves_the_epoch() -> Result<()> {
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let driver = _directory.path().join("driver");
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, target.pid(), &pins)?;
    target.command(b'c')?;
    single_join(&pump_until(&mut harness, &target, 1)?)?;

    // A child of the observer with a second thread of its own.
    let mut other = spawn_target_with(&driver, &provider)?;
    ensure!(other.command(b'b')? == "HELD");
    let before = target_epochs(&harness, &target)?;
    ensure!(other.command(b'p')? == "PMAP");
    let after = target_epochs(&harness, &target)?;
    ensure!(
        after.global > before.global && after.local == before.local,
        "a foreign mapping left the epoch: {before:?} -> {after:?}"
    );
    other.command(b'u')?;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&provider)?;
    let before = target_epochs(&harness, &target)?;
    with_second_thread(|| -> Result<()> {
        use std::os::fd::AsRawFd as _;
        // SAFETY: one fresh page of a file this test owns; never touched.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        ensure!(page != libc::MAP_FAILED, "{}", std::io::Error::last_os_error());
        // SAFETY: exactly the page mapped above.
        unsafe { libc::munmap(page, 4096) };
        Ok(())
    })?;
    let after = target_epochs(&harness, &target)?;
    ensure!(
        after.global > before.global,
        "a shared writable mapping left the epoch: {before:?} -> {after:?}"
    );
    Ok(())
}

/// Writes into the kernel's task storage on `cpu`, again and again, while
/// `body` runs elsewhere. Also returns the processes that had a note meanwhile.
fn with_storage_calls_on<T>(
    cpu: usize,
    harness: &Harness,
    target: &mut Target,
    body: impl FnOnce(&mut Target) -> Result<T>,
) -> Result<(T, BTreeSet<u32>)> {
    let stop = std::sync::atomic::AtomicBool::new(false);
    let maps = harness.session.instance_maps();
    std::thread::scope(|scope| {
        let calls = scope.spawn(|| -> Result<BTreeSet<u32>> {
            // SAFETY: a plain bit set, and this thread's own affinity.
            let bound = unsafe {
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(cpu, &mut set);
                libc::sched_setaffinity(0, size_of_val(&set), &raw const set)
            };
            ensure!(bound == 0, "{}", std::io::Error::last_os_error());
            let mut noted = BTreeSet::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                // A write, not a lookup: it allocates inside the kernel's
                // per-CPU storage lock, so a fork that interrupts it is
                // refused far more often.
                maps.rewrite_observer_mark()?;
                if maps.sharer_notes()? > 0 {
                    noted.extend(maps.unmarked_sharers()?);
                }
            }
            Ok(noted)
        });
        let out = body(target);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let noted = calls.join().expect("the storage calls")?;
        Ok((out?, noted))
    })
}

/// Calls that leave no record because the kernel refused storage for them,
/// and the count that names each: the call's own row was refused, or the
/// storage for its process's identity was.
fn calls_without_a_record(session: &Session) -> Result<u64> {
    let owner: Array<_, ThreadOwnerControl> =
        Array::try_from(session.ebpf.map_for_test("OWNER_CTL").context("OWNER_CTL")?)?;
    let (_, _, no_identity) = object_call_evidence(session)?;
    Ok(owner.get(&0, 0)?.admission_failures + no_identity)
}

/// Before Linux 7.0 a kernel that interrupts its own code refuses to create
/// task storage while it is inside another storage call on that CPU. An
/// unreadable preemption file is an error, never a quiet "no".
fn kernel_refuses_storage_at_times() -> Result<bool> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let major: u32 = release.split('.').next().unwrap_or_default().parse()?;
    // Asked first: a kernel locked down by Secure Boot does not show its mode.
    if major >= 7 {
        return Ok(false);
    }
    Ok(crate::forced_cells::disturb::kernel_preempt_modes()?.contains("(full)"))
}

/// A process that shares the program's memory, and whose fork got no storage
/// for the mark, is refused by name at its call, although its parent is a
/// stranger: it was made as a sibling, or its creator has ended. That holds for
/// a thread that outlives the first one, and the note goes with the last. The
/// program's own calls go on.
#[test]
#[ignore = "privileged: loads BPF, attaches fentry hooks and uprobes"]
fn privileged_instance_sharer_forked_without_storage_is_refused_by_name() -> Result<()> {
    /// Processes in one round. How many of them meet the refusal depends on
    /// the processor (hosted runners have met from 1 in 2,500 to 1 in 100),
    /// so rounds go on until enough did or the time is over.
    const SHARERS: usize = 400;
    const ENOUGH: usize = 8;
    const LONGEST: Duration = Duration::from_secs(120);
    let directory = tempfile::tempdir()?;
    let provider = compile(directory.path(), true)?;
    let source = directory.path().join("instance-sharers.c");
    std::fs::write(
        &source,
        include_str!("../../../tests/fixtures/instance-sharers.c"),
    )?;
    let driver = directory.path().join("sharers");
    let built = Command::new("cc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .args([&driver, &source])
        .arg("-ldl")
        .output()?;
    ensure!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    // SAFETY: a plain bit set, filled with this thread's own affinity.
    let cpu = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        let read = libc::sched_getaffinity(0, size_of_val(&set), &raw mut set);
        ensure!(read == 0, "{}", std::io::Error::last_os_error());
        (0..libc::CPU_SETSIZE as usize)
            .find(|cpu| libc::CPU_ISSET(*cpu, &set))
            .context("no CPU")?
    };
    let (on, count) = (cpu.to_string(), SHARERS.to_string());
    let mut target = Target::spawn(
        &driver,
        &[provider.as_os_str(), on.as_ref(), count.as_ref()],
        &[],
    )?;
    ensure!(target.line(Duration::from_secs(10))? == "READY");
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness =
        Harness::start_with_scope(&plan, &Scope::System, &pins, BackendSelection::Singles)?;
    target.command(b'c')?;
    let before = single_join(&pump_until(&mut harness, &target, 1)?)?;

    let refuses = kernel_refuses_storage_at_times()?;
    let (mut noted, mut shared, mut started) = (BTreeSet::new(), Vec::new(), 0);
    let mut unrecorded;
    let until = Instant::now() + LONGEST;
    loop {
        let (made, seen) =
            with_storage_calls_on(cpu, &harness, &mut target, |target| target.command(b's'))?;
        ensure!(made == format!("SHARERS {SHARERS}"), "{made}");
        noted.extend(seen);
        started += SHARERS;
        unrecorded = usize::try_from(calls_without_a_record(&harness.session)?)?;
        let recorded = started - unrecorded - shared.len();
        let calls = pump_until(&mut harness, &target, recorded)?;
        ensure!(calls.len() == recorded, "{} of {recorded}", calls.len());
        shared.extend(calls);
        if !refuses || noted.len() >= ENOUGH || Instant::now() >= until {
            break;
        }
    }
    let mut told: BTreeMap<String, u64> = BTreeMap::new();
    for routed in &shared {
        *told.entry(format!("{:?}", routed.route)).or_default() += 1;
    }
    let noted = noted.len();
    eprintln!(
        "{noted} of {started} forks got no storage; {unrecorded} calls got none and were counted; \
         the others: {told:?}"
    );
    // The call itself can meet the same refusal; it then has no record and is
    // counted, or has one without an image.
    ensure!(
        shared.iter().all(|routed| matches!(
            routed.route,
            Route::Unknown(
                UnknownReason::SharedMm | UnknownReason::InvalidImage | UnknownReason::Unstamped
            )
        )),
        "a sharer was taken for an ordinary process: {told:?}"
    );
    let by_name = shared
        .iter()
        .filter(|routed| routed.route == Route::Unknown(UnknownReason::SharedMm))
        .count();
    ensure!(by_name > started / 2, "{told:?}");
    // Every sharer's call was judged above, so each fork that met the refusal
    // is a proof of its own; fewer than wanted is a thinner test, none is none.
    ensure!(
        noted > 0 || !refuses,
        "no fork of {started} met the refusal, so it was not tested"
    );
    if refuses && noted < ENOUGH {
        eprintln!(
            "thin test: only {noted} forks met the refusal in {LONGEST:?}, {ENOUGH} are wanted; \
             what is said about a sharer without storage holds for those {noted}"
        );
    }

    // The last sharer reports its end just before the hook of its end runs.
    let maps = harness.session.instance_maps();
    let until = Instant::now() + Duration::from_secs(5);
    while maps.sharer_notes()? > 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    let (left, count) = (maps.unmarked_sharers()?, maps.sharer_notes()?);
    ensure!(
        left.is_empty() && count == 0,
        "notes of ended processes stayed: {left:?}, counted {count}"
    );

    target.command(b'c')?;
    let after = single_join(&pump_until(&mut harness, &target, 1)?)?;
    ensure!(after == before, "the sharers ended the program's instance");
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

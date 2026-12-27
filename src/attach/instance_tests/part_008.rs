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

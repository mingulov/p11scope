
#[test]
#[ignore = "privileged: a named-pid capture with a getter-only manifest counts a provider object the process dlopens after the capture started exactly"]
fn privileged_getter_manifest_counts_a_later_dlopen_under_a_named_pid() -> Result<()> {
    // A named-pid tick with no refresh request does nothing else, so the
    // getter pass the loader hit owes must still run on that tick.
    let tag = "pid-dlopen";
    let observer = observer_binary()?;
    let dir = tempfile::tempdir()?;
    let (library, loader) = build_dlopen_fixture(dir.path())?;
    let manifest = dir.path().join("getters.json");
    getter_manifest(&library, &manifest, &[])?;
    let getter_offsets = manifest_getter_offsets(&manifest)?;
    let library_arg = library.display().to_string();
    let mut app = App::spawn_with(&loader, &[library_arg.as_str(), "25", "both"])?;
    let loader_line = parse_fields(&app.expect("LOADER ")?);
    let pid: u32 = loader_line.get("pid").context("loader pid")?.parse()?;
    let report = dir.path().join("profile.json");
    let log = dir.path().join("observer.log");
    let keep = keep_dir(tag);
    let log_file = std::fs::File::create(&log)?;
    let mut child = Command::new(&observer)
        .arg("profile")
        .args(["--pid", pid.to_string().as_str()])
        .arg("--manifest")
        .arg(&manifest)
        .args(["--duration", "120s", "-o"])
        .arg(&report)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file)
        .die_with_parent()
        .spawn()
        .context("spawning the observer")?;
    let result = (|| -> Result<(serde_json::Value, String)> {
        wait_for_text(&log, "p11scope: capturing:", &mut child)?;
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
        ensure!(
            !maps.contains(&library_arg),
            "the provider object is mapped before the dlopen"
        );
        // Let the capture settle into quiet ticks before the dlopen.
        settle();
        // The startup getter slots already sit at the getter offsets.
        let baseline = getter_hook_probes(&child, &library, &getter_offsets)?.unwrap_or_default();
        let links_before = multi_link_count(&child)?;
        app.gate(b'L')?;
        let ready = parse_fields(&app.expect("READY ")?);
        let getters: Vec<u64> = ["C_GetFunctionList", "C_GetInterface", "C_GetInterfaceList"]
            .iter()
            .map(|name| {
                let value = ready
                    .get(&format!("getter_{name}"))
                    .with_context(|| format!("ready getter {name}"))?;
                Ok(u64::from_str_radix(value.trim_start_matches("0x"), 16)?)
            })
            .collect::<Result<_>>()?;
        wait_for_breakpoints(pid, &getters, &mut child, &log)?;
        wait_for_getter_hooks_since(
            &mut child,
            &library,
            &getter_offsets,
            &baseline,
            Some(links_before),
            &log,
        )?;
        app.gate(b'G')?;
        let published = parse_fields(&app.expect("PUBLISHED ")?);
        let addresses: Vec<u64> = published
            .iter()
            .filter(|(key, _)| key.starts_with("C_"))
            .map(|(_, value)| u64::from_str_radix(value.trim_start_matches("0x"), 16))
            .collect::<Result<_, _>>()?;
        ensure!(!addresses.is_empty(), "no published table addresses");
        wait_for_breakpoints(pid, &addresses, &mut child, &log)?;
        app.gate(b'C')?;
        let done = app.expect("DONE ")?;
        println!("GETTER_CELL {tag} ledger {done}");
        settle();
        app.gate(b'X')?;
        let deadline = Instant::now() + STEP * 3;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            ensure!(
                Instant::now() < deadline,
                "the observer never stopped: {}",
                tail(&log)
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        println!("GETTER_CELL {tag} observer {status}");
        ensure!(status.success(), "profile exited {status}: {}", tail(&log));
        let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&report)?)?;
        let judged = JudgedCell {
            tag,
            report: &report,
            done: &done,
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        check_counts(&judged, |_| (true, false))?;
        Ok((report, done))
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        println!("GETTER_CELL {tag} observer log:\n{}", tail(&log));
    }
    let (report, done) = result?;
    drop(app);
    // Named, not lost: a dlopen in a running process has no pause to prove
    // it ran before the library's constructor (`loader_discovery`), and
    // nothing holds the program until all its functions have hooks
    // (`used_before_hooks`). The getter hooks attach before the program calls
    // a getter, so its interface selection is observed; the ended process
    // retires its probes with no physical gap.
    let judged = JudgedCell {
        tag,
        report: &report,
        done: &done,
        manifest: &manifest,
        log: &log,
        keep_dir: &keep,
    };
    check_evidence(&judged, &["loader_discovery", "used_before_hooks"], &[])
}

#[test]
#[ignore = "privileged: run with a getter-only manifest counts a provider object its child dlopens after the capture started exactly"]
fn privileged_getter_manifest_counts_a_later_dlopen_in_a_run_child() -> Result<()> {
    let tag = "dlopen";
    let observer = observer_binary()?;
    let dir = tempfile::tempdir()?;
    let (library, loader) = build_dlopen_fixture(dir.path())?;
    // The run child drops to the sudo invoker, which cannot traverse the
    // root-owned 0700 TMPDIR tree: stage the fixture where it can read
    // and execute it, and generate the manifest from the staged library.
    let staging = run_child_staging_dir()?;
    let (library, loader) = stage_run_child_fixture(&staging, &library, &loader)?;
    let manifest = dir.path().join("getters.json");
    getter_manifest(&library, &manifest, &[])?;
    let getter_offsets = manifest_getter_offsets(&manifest)?;
    let report = dir.path().join("run.json");
    let log = dir.path().join("observer.log");
    let keep = keep_dir(tag);
    let log_file = std::fs::File::create(&log)?;
    let mut child = Command::new(&observer)
        .arg("run")
        .arg("--manifest")
        .arg(&manifest)
        .arg("-o")
        .arg(&report)
        .arg("--")
        .arg(&loader)
        .arg(&library)
        .args(["25", "both"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(log_file)
        .die_with_parent()
        .spawn()
        .context("spawning the observer")?;
    let mut stdin = child.stdin.take().context("observer stdin")?;
    let stdout = child.stdout.take().context("observer stdout")?;
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let lines = RunLines(receiver);
    let mut gate = |byte: u8| -> Result<()> {
        stdin.write_all(&[byte])?;
        stdin.flush()?;
        Ok(())
    };
    let result = (|| -> Result<(serde_json::Value, String)> {
        let loader_line = parse_fields(&lines.expect("LOADER ")?);
        let pid: u32 = loader_line.get("pid").context("loader pid")?.parse()?;
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
        ensure!(
            !maps.contains(&library.display().to_string()),
            "the provider object is mapped before the dlopen"
        );
        let baseline = getter_hook_probes(&child, &library, &getter_offsets)?.unwrap_or_default();
        gate(b'L')?;
        let ready = parse_fields(&lines.expect("READY ")?);
        let getters: Vec<u64> = ["C_GetFunctionList", "C_GetInterface", "C_GetInterfaceList"]
            .iter()
            .map(|name| {
                let value = ready
                    .get(&format!("getter_{name}"))
                    .with_context(|| format!("ready getter {name}"))?;
                Ok(u64::from_str_radix(value.trim_start_matches("0x"), 16)?)
            })
            .collect::<Result<_>>()?;
        // The loader hit's rescan attaches the getters in the newly
        // mapped object before the program calls one.
        wait_for_breakpoints(pid, &getters, &mut child, &log)?;
        // No link count: `run` holds the child until the hooks are attached.
        wait_for_getter_hooks_since(
            &mut child,
            &library,
            &getter_offsets,
            &baseline,
            None,
            &log,
        )?;
        gate(b'G')?;
        let published = parse_fields(&lines.expect("PUBLISHED ")?);
        let addresses: Vec<u64> = published
            .iter()
            .filter(|(key, _)| key.starts_with("C_"))
            .map(|(_, value)| u64::from_str_radix(value.trim_start_matches("0x"), 16))
            .collect::<Result<_, _>>()?;
        wait_for_breakpoints(pid, &addresses, &mut child, &log)?;
        gate(b'C')?;
        let done = lines.expect("DONE ")?;
        println!("GETTER_CELL {tag} ledger {done}");
        settle();
        gate(b'X')?;
        let deadline = Instant::now() + STEP * 3;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            ensure!(
                Instant::now() < deadline,
                "the observer never stopped: {}",
                tail(&log)
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        println!("GETTER_CELL {tag} observer {status}");
        ensure!(status.success(), "run exited {status}: {}", tail(&log));
        let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&report)?)?;
        let judged = JudgedCell {
            tag,
            report: &report,
            done: &done,
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        check_counts(&judged, |_| (true, false))?;
        Ok((report, done))
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        println!("GETTER_CELL {tag} observer log:\n{}", tail(&log));
    }
    let (report, done) = result?;
    let judged = JudgedCell {
        tag,
        report: &report,
        done: &done,
        manifest: &manifest,
        log: &log,
        keep_dir: &keep,
    };
    check_evidence(&judged, &[], &[])
}

#[test]
fn run_child_staging_uses_the_runner_target_tmpdir_only() {
    let lookup = |name: &str| match name {
        "CARGO_TARGET_TMPDIR" => Some(std::ffi::OsString::from("/owned/target/tmp")),
        "TMPDIR" => Some(std::ffi::OsString::from("/root-only")),
        _ => None,
    };
    assert_eq!(
        run_child_staging_dir_from(lookup),
        Some(PathBuf::from("/owned/target/tmp")),
        "the fixture must stage in the owned-child-writable target tmpdir, not TMPDIR"
    );
    let no_target_tmpdir = |name: &str| match name {
        "TMPDIR" => Some(std::ffi::OsString::from("/root-only")),
        _ => None,
    };
    assert_eq!(
        run_child_staging_dir_from(no_target_tmpdir),
        None,
        "without CARGO_TARGET_TMPDIR there is no TMPDIR fallback"
    );
}

#[test]
fn run_child_staging_copies_and_chmods_the_fixture() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let source = tempfile::tempdir()?;
    let library = source.path().join("libembedded_getter.so");
    let loader = source.path().join("dlopen_loader");
    std::fs::write(&library, b"library-bytes")?;
    std::fs::write(&loader, b"loader-bytes")?;
    // Restrictive sources: a plain copy would keep 0600 and stay
    // unreadable to the dropped child, so the chmod must be explicit.
    for path in [&library, &loader] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    let staging = tempfile::tempdir()?;
    let (staged_library, staged_loader) =
        stage_run_child_fixture(staging.path(), &library, &loader)?;
    assert_eq!(staged_library.file_name(), library.file_name());
    assert_eq!(staged_loader.file_name(), loader.file_name());
    assert_eq!(std::fs::read(&staged_library)?, b"library-bytes");
    assert_eq!(std::fs::read(&staged_loader)?, b"loader-bytes");
    for staged in [&staged_library, &staged_loader] {
        let mode = std::fs::metadata(staged)?.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o755,
            "staged {} must be world-readable and executable",
            staged.display()
        );
    }
    Ok(())
}

#[test]
fn attach_receipt_needle_terminates_at_the_offset() {
    // Product lines as `note_dynamic_export_attached` formats them
    // (`src/discovery/engine.rs`): the offset is followed by ` abi=`.
    let own = "p11scope: dynamic export attached file_offset=0x2ce abi=FunctionList";
    let longer = "p11scope: dynamic export attached file_offset=0x2ce0 abi=FunctionList";
    // Control: the unterminated needle cannot tell a hex-prefix offset
    // from the longer offset's line, so the delimiter must do it.
    let short = "dynamic export attached file_offset=0x2ce";
    assert!(
        longer.contains(short),
        "the prefix collision the delimiter guards against is gone: {longer:?}"
    );
    let needle = attach_receipt_needle(0x2ce);
    assert!(
        own.contains(&needle),
        "the terminated needle must accept its own line: {needle:?}"
    );
    assert!(
        !longer.contains(&needle),
        "the terminated needle must reject the hex-prefix collision: {needle:?}"
    );
}

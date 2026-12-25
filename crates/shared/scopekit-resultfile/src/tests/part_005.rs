
/// Streaming failover: a fill failure on the first root falls
/// through to the second with a real staging: the second root's
/// staging finishes into the complete document and the first root
/// keeps no partial file behind. Without fall-through the export
/// is lost with a staging error.
#[test]
fn staging_fill_failure_falls_through_to_the_next_root() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let document = b"{\"kind\":\"footer\"}\n";
    let dest = Path::new("diagnostics.jsonl");
    let _fault = hold_staging_fail_next_write(libc::ENOSPC);
    let mut fill = |staging: &mut RecoveryStaging| {
        std::io::Write::write_all(staging, document).map_err(|error| error.to_string())
    };
    let staging = create_staging_over_chain(&chain, dest, &|| false, &mut fill)
        .expect("the second root fills")
        .expect("not cancelled");
    let saved = staging.finish().expect("the second root finishes");
    assert!(saved.starts_with(second.path()), "{saved:?}");
    assert_eq!(std::fs::read(&saved).unwrap(), document);
    assert!(
        std::fs::read_dir(&chain[0].0).unwrap().next().is_none(),
        "the failed root keeps no partial file"
    );
}

/// Streaming create: a staging-create failure on the first root
/// falls through to the second before any fill runs there: only
/// the second root's fill runs, and its staging finishes into the
/// complete document.
#[test]
fn staging_create_failure_falls_through_before_any_fill() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let fills = std::cell::RefCell::new(0u32);
    let document = b"{\"kind\":\"footer\"}\n";
    let dest = Path::new("diagnostics.jsonl");
    let _fault = hold_staging_fail_next_create(libc::ENOSPC);
    let mut fill = |staging: &mut RecoveryStaging| {
        *fills.borrow_mut() += 1;
        std::io::Write::write_all(staging, document).map_err(|error| error.to_string())
    };
    let staging = create_staging_over_chain(&chain, dest, &|| false, &mut fill)
        .expect("the second root fills")
        .expect("not cancelled");
    assert_eq!(*fills.borrow(), 1, "only the second root's fill runs");
    let saved = staging.finish().expect("the second root finishes");
    assert!(saved.starts_with(second.path()), "{saved:?}");
    assert_eq!(std::fs::read(&saved).unwrap(), document);
}

/// Streaming migration: a staging fills on the first root,
/// that root goes unwritable, and the confirmed journal plus the
/// in-flight record stream to the next writable root. The
/// recovered file holds prefix plus record byte-exact; the dead
/// root is named in order, never retried forever. The one-shot
/// fault (not permissions) kills the first root after the fill,
/// so the twin runs identically as root.
#[test]
fn staging_migration_uses_the_next_writable_root_after_early_roots_fail() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let prefix = b"{\"kind\":\"prefix\"}\n";
    let record = b"{\"kind\":\"record\"}\n";
    let dest = Path::new("diagnostics.jsonl");
    // The initial fill lands on the first root while healthy;
    // the journal stays open for the migration replay.
    let mut journal = RecoveryStaging::create_exact(dest, &chain[0].0).unwrap();
    std::io::Write::write_all(&mut journal, prefix).unwrap();
    // Then the first root goes unwritable for new files.
    let _fault = hold_staging_fail_next_create(libc::ENOSPC);
    let watermark = prefix.len() as u64;
    let staging =
        migrate_staging_over_chain(&chain, dest, &|| false, &mut journal, watermark, record)
            .expect("the second root accepts the migration")
            .expect("not cancelled");
    drop(journal);
    let saved = staging.finish().expect("the migrated staging finishes");
    assert!(saved.starts_with(second.path()), "{saved:?}");
    let mut expected = prefix.to_vec();
    expected.extend_from_slice(record);
    assert_eq!(
        std::fs::read(&saved).unwrap(),
        expected,
        "prefix plus in-flight record, byte-exact"
    );
}

/// Streaming finish retry: a complete staging whose finish fails
/// replays its bytes across the chain instead of declaring loss.
/// Here the first root dies after the export completes, so the
/// second root receives the complete export byte-exact.
#[test]
fn streaming_finish_failure_recovers_the_complete_export_on_the_next_root() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let document = b"{\"kind\":\"export\"}\n";
    let dest = Path::new("diagnostics.jsonl");
    let mut staging = RecoveryStaging::create_exact(dest, &chain[0].0).unwrap();
    std::io::Write::write_all(&mut staging, document).unwrap();
    // The first finish attempt fails, then the first root fails
    // the fresh attempt too: the retry must land whole on the
    // second root. One-shot faults (not permissions), so the
    // twin runs identically as root.
    let _sync_fault = hold_staging_fail_next_sync(libc::EIO);
    let _create_fault = hold_staging_fail_next_create(libc::ENOSPC);
    let saved = finish_staging_over_chain(&chain, staging, dest)
        .expect("the second root finishes the replay");
    assert!(saved.starts_with(second.path()), "{saved:?}");
    assert_eq!(
        std::fs::read(&saved).unwrap(),
        document,
        "the complete staged export, byte-exact"
    );
}

/// The chunked copy reads a large journal in bounded passes:
/// a metering reader proves no single read exceeds one 8 KiB
/// scratch no matter how large the journal is (a whole-buffer
/// `read_to_end` issues ever-larger reads and goes red here),
/// while the copied bytes stay exact.
#[test]
fn journal_copy_reads_a_large_journal_in_bounded_passes() {
    struct Metered<R> {
        inner: R,
        max_read: usize,
    }
    impl<R: std::io::Read> std::io::Read for Metered<R> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(out)?;
            self.max_read = self.max_read.max(n);
            Ok(n)
        }
    }
    let journal: Vec<u8> = (0u32..).take(1 << 20).map(|i| (i % 251) as u8).collect();
    let mut metered = Metered {
        inner: &journal[..],
        max_read: 0,
    };
    let mut sink = Vec::new();
    let copied = copy_journal_chunked(&mut metered, &mut sink, journal.len() as u64, &|| false)
        .expect("a healthy copy succeeds");
    assert_eq!(copied as usize, journal.len());
    assert_eq!(sink, journal, "every journaled byte lands in order");
    assert_eq!(
        metered.max_read,
        8 * 1024,
        "no read exceeds one fixed scratch"
    );
}

/// The chunked copy honors cancellation between passes: a flag
/// that fires mid-copy aborts the copy instead of running to the
/// watermark.
#[test]
fn journal_copy_aborts_when_cancelled_between_passes() {
    let journal = vec![0xA5u8; 1 << 16];
    let cancel_at = std::cell::Cell::new(2u32);
    let passes = std::cell::Cell::new(0u32);
    let mut sink = Vec::new();
    let mut src: &[u8] = &journal;
    let error = copy_journal_chunked(&mut src, &mut sink, journal.len() as u64, &|| {
        let pass = passes.get() + 1;
        passes.set(pass);
        pass > cancel_at.get()
    })
    .expect_err("cancellation aborts the copy");
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    assert!(
        sink.len() < journal.len(),
        "the copy stops early instead of running to the watermark"
    );
}

/// A journal shorter than its watermark refuses with the
/// short-read text (not a silent truncation): the caller asked
/// for more confirmed bytes than the journal holds.
#[test]
fn journal_migration_refuses_a_short_journal_with_its_own_cause() {
    let dir = private_tempdir();
    let root = dir.path().join("base");
    let chain = vec![(root, "the recovery parent")];
    let dest = Path::new("diagnostics.jsonl");
    let mut journal = RecoveryStaging::create_exact(dest, &chain[0].0).unwrap();
    std::io::Write::write_all(&mut journal, b"0123").unwrap();
    let error = migrate_staging_over_chain(&chain, dest, &|| false, &mut journal, 100, b"r")
        .expect_err("a short journal must refuse the migration");
    assert!(
        error.message().contains("short read"),
        "the cause names the short read: {error}"
    );
    assert!(
        error.message().contains("4 of 100"),
        "the cause counts replayed vs confirmed: {error}"
    );
}

/// A journal read error keeps its own cause (never the
/// short-read text): an unreadable journal reports the I/O
/// failure that actually happened.
#[test]
fn journal_migration_reports_a_read_error_with_its_own_cause() {
    let dir = private_tempdir();
    let root = dir.path().join("base");
    let chain = vec![(root, "the recovery parent")];
    let dest = Path::new("diagnostics.jsonl");
    let mut journal = RecoveryStaging::create_exact(dest, &chain[0].0).unwrap();
    std::io::Write::write_all(&mut journal, b"0123456789").unwrap();
    let probe = CString::new(dir.path().as_os_str().as_bytes()).unwrap();
    let probe_fd = unsafe { libc::open(probe.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    assert!(probe_fd >= 0, "an O_PATH probe must open");
    journal.file = unsafe { std::fs::File::from_raw_fd(probe_fd) };
    let error = migrate_staging_over_chain(&chain, dest, &|| false, &mut journal, 10, b"r")
        .expect_err("an unreadable journal must refuse the migration");
    let attempted = std::io::Error::from_raw_os_error(libc::EBADF).to_string();
    assert!(
        error.message().contains(&attempted),
        "the cause is the I/O error, not a short read: {error}"
    );
    assert!(
        !error.message().contains("short read"),
        "no short-read text for an I/O error: {error}"
    );
}

/// A serialized save on a single root reports its root's raw
/// error exactly (no chain wrapping): a create failure names
/// the fixed fault file in the held base.
#[test]
fn serialized_save_single_root_failure_reports_the_raw_error() {
    let dir = private_tempdir();
    let base = dir.path().join("probe-tool-recovered");
    let _override = hold_recovered_override(&base);
    let dest = Path::new("observed.json");
    let doc = serde_json::json!({"schema": "probe-tool/observed-profile/v3"});
    let _fault = hold_staging_fail_next_create(libc::ENOSPC);
    let error = save_serialized_report(dest, &doc).unwrap_err();
    assert_eq!(error.attempted(), base);
    let cause = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    assert_eq!(
        error.message(),
        format!(
            "creating recovery file probe-tool-test-create-fault.json in {} failed: {cause}",
            base.display()
        )
    );
}

/// The watermark caps the migration source read: a journal
/// holding confirmed prefix plus unconfirmed torn tail migrates
/// exactly prefix plus record, tail excluded. Dropping the cap
/// over-copies and trips the short-refusal instead.
#[test]
fn journal_migration_excludes_the_torn_tail_past_the_watermark() {
    let dir = private_tempdir();
    let root = dir.path().join("base");
    let chain = vec![(root, "the recovery parent")];
    let dest = Path::new("diagnostics.jsonl");
    let prefix = b"CONFIRMED";
    let record = b"{\"kind\":\"record\"}\n";
    let mut journal = RecoveryStaging::create_exact(dest, &chain[0].0).unwrap();
    std::io::Write::write_all(&mut journal, prefix).unwrap();
    std::io::Write::write_all(&mut journal, b"tail").unwrap();
    let staging = migrate_staging_over_chain(
        &chain,
        dest,
        &|| false,
        &mut journal,
        prefix.len() as u64,
        record,
    )
    .expect("the watermarked migration succeeds")
    .expect("not cancelled");
    drop(journal);
    let saved = staging.finish().expect("the migrated staging finishes");
    let mut expected = prefix.to_vec();
    expected.extend_from_slice(record);
    assert_eq!(
        std::fs::read(&saved).unwrap(),
        expected,
        "torn tail past the watermark is excluded"
    );
}

/// A large journal migrates end to end: a 1 MiB staged prefix
/// streams to the next writable root byte-exact with its record.
/// The one-shot fault (not permissions) kills the first root, so
/// the twin runs identically as root.
#[test]
fn journal_migration_streams_a_large_journal_byte_exact() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let prefix: Vec<u8> = (0u32..).take(1 << 20).map(|i| (i % 251) as u8).collect();
    let record = b"{\"kind\":\"record\"}\n";
    let dest = Path::new("diagnostics.jsonl");
    let mut journal = RecoveryStaging::create_exact(dest, &chain[0].0).unwrap();
    std::io::Write::write_all(&mut journal, &prefix).unwrap();
    let _fault = hold_staging_fail_next_create(libc::ENOSPC);
    let watermark = prefix.len() as u64;
    let staging =
        migrate_staging_over_chain(&chain, dest, &|| false, &mut journal, watermark, record)
            .expect("the second root accepts the migration")
            .expect("not cancelled");
    drop(journal);
    let saved = staging.finish().expect("the migrated staging finishes");
    assert!(saved.starts_with(second.path()), "{saved:?}");
    let mut expected = prefix;
    expected.extend_from_slice(record);
    assert_eq!(
        std::fs::read(&saved).unwrap(),
        expected,
        "large prefix plus record, byte-exact"
    );
}

/// The single-root fast path reports its root's raw error
/// exactly as before (no chain wrapping): deleting the fast
/// path wraps this line and goes red here. Substring twins
/// cannot pin this (wrapping preserves every substring), so
/// the equality is exact.
#[test]
fn single_root_save_reports_the_raw_error_unwrapped() {
    let dir = private_tempdir();
    let root = dir.path().join("absent/base");
    let chain = vec![(root.clone(), "the recovery parent")];
    let document = b"{\"ok\":true}";
    let dest = Path::new("observed.json");
    let mut attempt = |candidate: &Path| {
        let mut src: &[u8] = document;
        save_stream_at(&mut src, dest, candidate)
    };
    let error = save_over_chain(&chain, &mut attempt).unwrap_err();
    assert_eq!(error.attempted(), root);
    let parent = root.parent().unwrap().display().to_string();
    let cause = std::io::Error::from_raw_os_error(libc::ENOENT).to_string();
    let raw = format!("opening recovery parent {parent} failed: {cause}");
    assert_eq!(
        error.message(),
        format!("{raw}; recovery fallback also failed: {raw}")
    );
}

/// The single-root staging path creates its root directly with
/// the raw error (no chain wrapping): deleting the fast path
/// wraps this line and goes red here. The fill never runs: a
/// create failure short-circuits before it.
#[test]
fn single_root_staging_reports_the_raw_error_unwrapped() {
    let dir = private_tempdir();
    let root = dir.path().join("absent/base");
    let chain = vec![(root.clone(), "the recovery parent")];
    let fills = std::cell::RefCell::new(0u32);
    let dest = Path::new("diagnostics.jsonl");
    let mut fill = |_: &mut RecoveryStaging| {
        *fills.borrow_mut() += 1;
        Ok::<(), String>(())
    };
    let error = match create_staging_over_chain(&chain, dest, &|| false, &mut fill) {
        Err(error) => error,
        Ok(_) => panic!("creation on an absent parent must fail"),
    };
    assert_eq!(*fills.borrow(), 0, "no fill runs when creation fails");
    assert_eq!(error.attempted(), root);
    let parent = root.parent().unwrap().display().to_string();
    let cause = std::io::Error::from_raw_os_error(libc::ENOENT).to_string();
    let raw = format!("opening recovery parent {parent} failed: {cause}");
    assert_eq!(
        error.message(),
        format!("{raw}; recovery fallback also failed: {raw}")
    );
}

/// A cancelled staging chain stops before the first root: no
/// fill runs, no recovery dir is created anywhere, and the
/// caller reports cancellation rather than retrying.
#[test]
fn staging_chain_stops_before_the_first_root_when_cancelled() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let fills = std::cell::RefCell::new(0u32);
    let dest = Path::new("diagnostics.jsonl");
    let mut fill = |_: &mut RecoveryStaging| {
        *fills.borrow_mut() += 1;
        Ok(())
    };
    let staging = create_staging_over_chain(&chain, dest, &|| true, &mut fill)
        .expect("cancellation is not an error");
    assert!(staging.is_none(), "cancelled, no staging kept");
    assert_eq!(*fills.borrow(), 0, "no fill runs when cancelled");
    for (root, _) in &chain {
        assert!(
            !root.exists(),
            "nothing is created under {}",
            root.display()
        );
    }
}

/// Item 4 twin: the parent preflight names an absent parent and an
/// unwritable one; either verdict is what moves recovery to the next
/// chain root instead of reporting an unexplained mkdir failure.
#[test]
fn recovery_parent_preflight_names_absent_and_unwritable_parents() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = private_tempdir();
    let absent = recovery_parent_unusable(&dir.path().join("absent/probe-tool-recovered-test"))
        .expect("an absent parent is unavailable");
    assert!(absent.contains("opening recovery parent"), "{absent}");
    assert!(absent.contains("failed"), "{absent}");
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let closed = dir.path().join("closed");
    std::fs::create_dir(&closed).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o555)).unwrap();
    let unwritable = recovery_parent_unusable(&closed.join("probe-tool-recovered-test"))
        .expect("a mode-0555 parent is unavailable to an unprivileged caller");
    assert!(unwritable.contains("is not writable"), "{unwritable}");
}

/// Without the test override the recovery base is the production
/// per-euid name (under the override lock, so no concurrent twin
/// can set the variable mid-check).
#[test]
fn recovered_base_dir_defaults_to_the_per_euid_production_name() {
    let _lock = RECOVERED_OVERRIDE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert!(std::env::var_os("P11SCOPE_TEST_RECOVERED_DIR").is_none());
    let euid = unsafe { libc::geteuid() } as u32;
    assert_eq!(
        recovered_base_dir(),
        recovered_production_base(euid),
        "the default base names this uid"
    );
}

/// A recovery base occupied by a foreign object (a file, a
/// symlink, a permissive dir here — all refused by the base
/// checks) falls back to a fresh unique sibling: the save
/// succeeds, the saved path names the sibling, the sibling is
/// `0700` owner-only, and the planted base is untouched. A
/// truly foreign-owned dir joins the set when root runs this.
#[test]
fn foreign_recovery_base_falls_back_to_a_fresh_sibling() {
    use std::os::unix::fs::MetadataExt as _;
    // Serialize the recovery-override env read below against
    // concurrent override holders; without the lock the `set_var`
    // safety comment would not hold for this reader.
    let _lock = RECOVERED_OVERRIDE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let plant = private_tempdir();
    let file_base = plant.path().join("probe-tool-recovered-file");
    std::fs::write(&file_base, b"not a directory").unwrap();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link_base = plant.path().join("probe-tool-recovered-link");
    std::os::unix::fs::symlink(&target, &link_base).unwrap();
    let loose_base = plant.path().join("probe-tool-recovered-loose");
    std::fs::create_dir(&loose_base).unwrap();
    std::fs::set_permissions(&loose_base, std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut bases = vec![file_base, link_base, loose_base];
    if unsafe { libc::geteuid() } == 0 {
        let foreign_base = plant.path().join("probe-tool-recovered-foreign");
        std::fs::create_dir(&foreign_base).unwrap();
        std::fs::set_permissions(&foreign_base, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let foreign_c =
            CString::new(foreign_base.as_os_str().as_bytes()).expect("no NUL in temp path");
        assert_eq!(
            unsafe { libc::chown(foreign_c.as_ptr(), 65534, 65534) },
            0,
            "root plants a foreign-owned base"
        );
        bases.push(foreign_base);
    } else {
        stderr_line(
            "foreign-owned leg skipped: needs root (file, symlink and permissive legs run)",
        );
    }
    for base in &bases {
        let saved = save_recovered_bytes(b"{\"ok\":true}", Path::new("observed.json"), base)
            .expect("a refused base falls back");
        let sibling = saved.parent().expect("the save names its dir");
        assert_ne!(sibling, base, "the save leaves the refused base");
        assert!(
            sibling.starts_with(plant.path()),
            "the sibling stays beside the base: {}",
            sibling.display()
        );
        let stem = format!(
            "{}.",
            base.file_name()
                .expect("the base has a name")
                .to_string_lossy()
        );
        assert!(
            sibling
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(&stem)),
            "the sibling keeps the base name stem: {}",
            saved.display()
        );
        assert_eq!(std::fs::read(&saved).unwrap(), b"{\"ok\":true}");
        let metadata = std::fs::metadata(sibling).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        let file_metadata = std::fs::metadata(&saved).unwrap();
        assert_eq!(file_metadata.permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(
        std::fs::read(plant.path().join("probe-tool-recovered-file")).unwrap(),
        b"not a directory",
        "the planted file base is untouched"
    );
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused symlink"
    );
    std::fs::set_permissions(
        plant.path().join("probe-tool-recovered-loose"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
}

/// When the base and the fresh-dir fallback both fail (a
/// read-only parent here), the error carries both failures with
/// the base path, so the operator sees the refused base and the
/// failed fallback instead of a bare refusal.
#[test]
fn recovery_fallback_failure_reports_both_errors() {
    // Serialize the recovery-override env read below against
    // concurrent override holders (see the sibling fallback test).
    let _lock = RECOVERED_OVERRIDE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let plant = private_tempdir();
    let base = plant.path().join("probe-tool-recovered");
    std::fs::set_permissions(plant.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let error =
        save_recovered_bytes(b"{\"ok\":true}", Path::new("observed.json"), &base).unwrap_err();
    std::fs::set_permissions(plant.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        error.contains(&base.display().to_string()),
        "the error names the base, got: {error}"
    );
    assert!(
        error.contains("fallback"),
        "the error names the failed fallback, got: {error}"
    );
}

/// A valid 255-byte destination basename with a 253-byte extension
/// still recovers: the recovery name uses a bounded suffix, so it
/// stays within `NAME_MAX` instead of failing with `ENAMETOOLONG`.
#[test]
fn recovery_long_suffix_saves_with_a_bounded_name() {
    let _lock = RECOVERED_OVERRIDE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let plant = private_tempdir();
    let base = plant.path().join("probe-tool-recovered");
    // `r.` + 253 `x`: a 255-byte basename, valid on disk.
    let long_dest = plant.path().join(format!("r.{}", "x".repeat(253)));
    assert_eq!(
        long_dest
            .file_name()
            .expect("the long dest has a name")
            .len(),
        255
    );
    let saved = save_recovered_bytes(b"{\"ok\":true}", &long_dest, &base)
        .expect("a long suffix recovers");
    let name = saved
        .file_name()
        .expect("the saved path has a name")
        .to_string_lossy()
        .into_owned();
    assert!(
        name.len() <= 255,
        "the recovery name stays within NAME_MAX: {name} ({} bytes)",
        name.len()
    );
    assert_eq!(std::fs::read(&saved).unwrap(), b"{\"ok\":true}");
}

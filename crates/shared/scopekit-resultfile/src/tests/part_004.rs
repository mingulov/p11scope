
/// A failed `-o` document write with a refused recovery dir (a
/// planted symlink here) reports a typed `RecoveryFailed`: no
/// saved path, the message carries both errors with `capture
/// lost`, and nothing is created through the refused base.
#[test]
fn write_failure_with_refused_recovery_reports_lost() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = plant.path().join("probe-tool-recovered");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    a.set_fail_write_with(libc::ENOSPC);
    let error = a.write_document(b"{\"ok\":true}").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    let _override = hold_recovered_override(&link);
    let failure = a.fail_write_with_recovery(
        b"{\"ok\":true}",
        format!("writing inventory report failed: {error}"),
    );
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    assert!(
        failure.saved_to_recovery().is_none(),
        "a double failure saves nothing"
    );
    let message = failure.into_message();
    assert!(message.contains("capture lost"), "got: {message}");
    assert!(
        message.contains("also failed"),
        "the message names the fallback failure, got: {message}"
    );
    assert!(!path.exists(), "the requested -o does not exist");
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused symlink"
    );
}

/// A streaming double failure with an unreadable journal (the
/// `-o` write failed, then the recovery staging's finish failed
/// and its bytes cannot be replayed) names the retried root:
/// the finish retry walks the production chain, and the replay
/// read fails there too. Exact text: the whole message, with the
/// retried base in the `saving to` slot.
#[test]
fn streaming_double_failure_with_unreadable_journal_names_the_retried_root() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let base = dir.path().join("probe-tool-recovered");
    let _override = hold_recovered_override(&base);
    let mut staging = RecoveryStaging::create_exact(&path, &base).unwrap();
    // A deterministic journal failure: an O_PATH handle, whose
    // rewind and reads fail EBADF. Proved before the call, so
    // the double-failure below cannot be vacuous.
    let probe = CString::new(dir.path().as_os_str().as_bytes()).unwrap();
    let probe_fd = unsafe { libc::open(probe.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    assert!(probe_fd >= 0, "an O_PATH probe must open");
    staging.file = unsafe { std::fs::File::from_raw_fd(probe_fd) };
    assert_eq!(
        staging.file.sync_all().unwrap_err().raw_os_error(),
        Some(libc::EBADF),
        "the O_PATH swap must fail the staging sync with EBADF"
    );
    let sink = AtomicFile::create(&path).unwrap();
    let write_error = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let failure = sink.fail_streaming_write_with_recovery(staging, write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    assert!(
        failure.saved_to_recovery().is_none(),
        "a double failure saves nothing"
    );
    let attempted = std::io::Error::from_raw_os_error(libc::EBADF).to_string();
    let second = format!("reading staged export for recovery failed: {attempted}");
    let expected = format!(
        "writing {} failed: {write_error}; saving to {} also failed: {second}; capture lost",
        path.display(),
        base.display()
    );
    assert_eq!(failure.into_message(), expected);
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A streaming double failure on a squatted base names the
/// random fallback sibling actually attempted: the base is
/// refused, the staging falls back to a fresh sibling, and when
/// the finish retry also fails there, the loss line names that
/// sibling dir rather than the recomputed base.
#[test]
fn streaming_double_failure_on_a_squatted_base_names_the_fallback_sibling() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let squatted = plant.path().join("probe-tool-recovered");
    std::os::unix::fs::symlink(&target, &squatted).unwrap();
    let _override = hold_recovered_override(&squatted);
    let _fallback = hold_recovery_fallback();
    let mut staging = RecoveryStaging::create_exact(&path, &squatted).unwrap();
    let actual = staging.actual().to_path_buf();
    assert_ne!(
        actual, squatted,
        "the staging must sit on a fallback sibling, not the squatted base"
    );
    std::io::Write::write_all(&mut staging, b"{\"ok\":true}").unwrap();
    // The first finish fails, and the retry's fresh staging
    // fails its first write on the same dead root: the loss
    // names the sibling actually attempted.
    let _sync_fault = hold_staging_fail_next_sync(libc::EIO);
    let _write_fault = hold_staging_fail_next_write(libc::ENOSPC);
    let sink = AtomicFile::create(&path).unwrap();
    let write_error = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let failure = sink.fail_streaming_write_with_recovery(staging, write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    assert!(
        failure.saved_to_recovery().is_none(),
        "a double failure saves nothing"
    );
    let message = failure.into_message();
    let sibling_shape = format!("in {}/probe-tool-recovered.", plant.path().display());
    assert!(
        message.contains(&sibling_shape),
        "the loss names the random sibling actually attempted: {message}"
    );
    assert!(
        message.contains("No space left on device"),
        "the loss carries the fresh write cause: {message}"
    );
    assert!(message.contains("capture lost"), "{message}");
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused symlink"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A buffered double failure with a pinned refused base names
/// the base: no staging was ever held. The whole message, exact;
/// `/` keeps the inner refusal deterministic.
#[test]
fn buffered_double_failure_with_pinned_base_names_the_base() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let base = PathBuf::from("/");
    let mut a = AtomicFile::create(&path).unwrap();
    a.set_fail_write_with(libc::ENOSPC);
    let error = a.write_document(b"{\"ok\":true}").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    let _override = hold_recovered_override(&base);
    let write_error = error.to_string();
    let failure = a.fail_write_with_recovery(b"{\"ok\":true}", write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    assert!(
        failure.saved_to_recovery().is_none(),
        "a double failure saves nothing"
    );
    let expected = format!(
        "writing {} failed: {write_error}; saving to {} also failed: recovery directory {} has no file name; capture lost",
        path.display(),
        base.display(),
        base.display(),
    );
    assert_eq!(failure.into_message(), expected);
    assert!(!path.exists(), "the requested -o does not exist");
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A buffered double failure with a recovery-file creation
/// failure (EDQUOT) in a fallback sibling names the sibling: the
/// file creation was attempted there. The whole message, exact.
#[test]
fn buffered_double_failure_with_failed_file_creation_names_the_sibling() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let refused = plant.path().join("probe-tool-recovered");
    std::os::unix::fs::symlink(&target, &refused).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    a.set_fail_write_with(libc::ENOSPC);
    let error = a.write_document(b"{\"ok\":true}").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    let _override = hold_recovered_override(&refused);
    let _fallback = hold_recovery_fallback();
    let _create_fail = hold_staging_fail_create(libc::EDQUOT);
    let write_error = error.to_string();
    let failure = a.fail_write_with_recovery(b"{\"ok\":true}", write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    let mut siblings: Vec<PathBuf> = std::fs::read_dir(plant.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|entry| entry != &target && entry != &refused)
        .collect();
    siblings.sort();
    assert_eq!(siblings.len(), 1, "one fallback sibling: {siblings:?}");
    let actual = &siblings[0];
    assert_ne!(
        actual, &refused,
        "the staging dir must differ from the requested base"
    );
    let cause = std::io::Error::from_raw_os_error(libc::EDQUOT).to_string();
    let expected = format!(
        "writing {} failed: {write_error}; saving to {} also failed: creating recovery file probe-tool-test-create-fault.json in {} failed: {cause}; capture lost",
        path.display(),
        actual.display(),
        actual.display(),
    );
    assert_eq!(failure.into_message(), expected);
    assert_eq!(
        recovered_files(actual),
        Vec::<String>::new(),
        "no file is created when creation fails"
    );
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused symlink"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A buffered double failure with a failed recovery copy (EDQUOT)
/// in a fallback sibling names the sibling: the copy was
/// attempted there. The whole message, exact; the sibling holds
/// no partial file afterwards.
#[test]
fn buffered_double_failure_with_failed_copy_names_the_sibling() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let refused = plant.path().join("probe-tool-recovered");
    std::os::unix::fs::symlink(&target, &refused).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    a.set_fail_write_with(libc::ENOSPC);
    let error = a.write_document(b"{\"ok\":true}").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    let _override = hold_recovered_override(&refused);
    let _fallback = hold_recovery_fallback();
    let _fixed_name = hold_staging_fixed_name();
    let _staging_fail = hold_staging_fail_write(libc::EDQUOT);
    let write_error = error.to_string();
    let failure = a.fail_write_with_recovery(b"{\"ok\":true}", write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    let mut siblings: Vec<PathBuf> = std::fs::read_dir(plant.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|entry| entry != &target && entry != &refused)
        .collect();
    siblings.sort();
    assert_eq!(siblings.len(), 1, "one fallback sibling: {siblings:?}");
    let actual = &siblings[0];
    assert_ne!(
        actual, &refused,
        "the staging dir must differ from the requested base"
    );
    let cause = std::io::Error::from_raw_os_error(libc::EDQUOT).to_string();
    let expected = format!(
        "writing {} failed: {write_error}; saving to {} also failed: writing recovery file probe-tool-test-staging.json in {} failed: {cause}; capture lost",
        path.display(),
        actual.display(),
        actual.display(),
    );
    assert_eq!(failure.into_message(), expected);
    assert_eq!(
        recovered_files(actual),
        Vec::<String>::new(),
        "no partial fallback file remains in the sibling"
    );
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused symlink"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A buffered double failure with a failed staging-file `fsync`
/// in a fallback sibling names the sibling: the finish was
/// attempted there. The whole message, exact; the sibling holds
/// no partial file afterwards.
#[test]
fn buffered_double_failure_with_failed_file_sync_names_the_sibling() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let refused = plant.path().join("probe-tool-recovered");
    std::os::unix::fs::symlink(&target, &refused).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    a.set_fail_write_with(libc::ENOSPC);
    let error = a.write_document(b"{\"ok\":true}").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    let _override = hold_recovered_override(&refused);
    let _fallback = hold_recovery_fallback();
    let _fixed_name = hold_staging_fixed_name();
    let _sync_fail = hold_staging_fail_sync(StagingSyncFault::File);
    let write_error = error.to_string();
    let failure = a.fail_write_with_recovery(b"{\"ok\":true}", write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    let mut siblings: Vec<PathBuf> = std::fs::read_dir(plant.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|entry| entry != &target && entry != &refused)
        .collect();
    siblings.sort();
    assert_eq!(siblings.len(), 1, "one fallback sibling: {siblings:?}");
    let actual = &siblings[0];
    assert_ne!(
        actual, &refused,
        "the staging dir must differ from the requested base"
    );
    let cause = std::io::Error::from_raw_os_error(libc::EBADF).to_string();
    let expected = format!(
        "writing {} failed: {write_error}; saving to {} also failed: syncing recovery file probe-tool-test-staging.json in {} failed: {cause}; capture lost",
        path.display(),
        actual.display(),
        actual.display(),
    );
    assert_eq!(failure.into_message(), expected);
    assert_eq!(
        recovered_files(actual),
        Vec::<String>::new(),
        "no partial fallback file remains in the sibling"
    );
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused symlink"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A buffered double failure with a failed staging-file `fsync`
/// in the held base names the base: no fallback engaged. The
/// whole message, exact.
#[test]
fn buffered_double_failure_with_failed_file_sync_names_the_base() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let base = dir.path().join("probe-tool-recovered");
    let mut a = AtomicFile::create(&path).unwrap();
    a.set_fail_write_with(libc::ENOSPC);
    let error = a.write_document(b"{\"ok\":true}").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    let _override = hold_recovered_override(&base);
    let _fixed_name = hold_staging_fixed_name();
    let _sync_fail = hold_staging_fail_sync(StagingSyncFault::File);
    let write_error = error.to_string();
    let failure = a.fail_write_with_recovery(b"{\"ok\":true}", write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    let cause = std::io::Error::from_raw_os_error(libc::EBADF).to_string();
    let expected = format!(
        "writing {} failed: {write_error}; saving to {} also failed: syncing recovery file probe-tool-test-staging.json in {} failed: {cause}; capture lost",
        path.display(),
        base.display(),
        base.display(),
    );
    assert_eq!(failure.into_message(), expected);
    assert_eq!(
        recovered_files(&base),
        Vec::<String>::new(),
        "no partial fallback file remains in the base"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A buffered double failure with a failed recovery-dir `fsync`
/// in a fallback sibling names the sibling. The whole message,
/// exact; cleanup still unlinks the partial file.
#[test]
fn buffered_double_failure_with_failed_dir_sync_names_the_sibling() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let refused = plant.path().join("probe-tool-recovered");
    std::os::unix::fs::symlink(&target, &refused).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    a.set_fail_write_with(libc::ENOSPC);
    let error = a.write_document(b"{\"ok\":true}").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    let _override = hold_recovered_override(&refused);
    let _fallback = hold_recovery_fallback();
    let _fixed_name = hold_staging_fixed_name();
    let _sync_fail = hold_staging_fail_sync(StagingSyncFault::Dir);
    let write_error = error.to_string();
    let failure = a.fail_write_with_recovery(b"{\"ok\":true}", write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    let mut siblings: Vec<PathBuf> = std::fs::read_dir(plant.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|entry| entry != &target && entry != &refused)
        .collect();
    siblings.sort();
    assert_eq!(siblings.len(), 1, "one fallback sibling: {siblings:?}");
    let actual = &siblings[0];
    assert_ne!(
        actual, &refused,
        "the staging dir must differ from the requested base"
    );
    let cause = std::io::Error::from_raw_os_error(libc::EBADF).to_string();
    let expected = format!(
        "writing {} failed: {write_error}; saving to {} also failed: syncing recovery directory {} failed: {cause}; capture lost",
        path.display(),
        actual.display(),
        actual.display(),
    );
    assert_eq!(failure.into_message(), expected);
    assert_eq!(
        recovered_files(actual),
        Vec::<String>::new(),
        "no partial fallback file remains in the sibling"
    );
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused symlink"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A buffered double failure with a failed recovery-dir `fsync`
/// in the held base names the base: no fallback engaged. The
/// whole message, exact.
#[test]
fn buffered_double_failure_with_failed_dir_sync_names_the_base() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let base = dir.path().join("probe-tool-recovered");
    let mut a = AtomicFile::create(&path).unwrap();
    a.set_fail_write_with(libc::ENOSPC);
    let error = a.write_document(b"{\"ok\":true}").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    let _override = hold_recovered_override(&base);
    let _fixed_name = hold_staging_fixed_name();
    let _sync_fail = hold_staging_fail_sync(StagingSyncFault::Dir);
    let write_error = error.to_string();
    let failure = a.fail_write_with_recovery(b"{\"ok\":true}", write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    let cause = std::io::Error::from_raw_os_error(libc::EBADF).to_string();
    let expected = format!(
        "writing {} failed: {write_error}; saving to {} also failed: syncing recovery directory {} failed: {cause}; capture lost",
        path.display(),
        base.display(),
        base.display(),
    );
    assert_eq!(failure.into_message(), expected);
    assert_eq!(
        recovered_files(&base),
        Vec::<String>::new(),
        "no partial fallback file remains in the base"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A commit double failure with a pinned refused base names the
/// base: no staging was ever held. The whole message, exact.
#[test]
fn commit_double_failure_with_pinned_base_names_the_base() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let base = PathBuf::from("/");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(&base);
    let error = a.commit().unwrap_err();
    let sync = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    let first = format!(
        "syncing temporary output beside {} failed: {sync}",
        path.display()
    );
    let expected = format!(
        "writing {} failed: {first}; saving to {} also failed: recovery directory {} has no file name; capture lost",
        path.display(),
        base.display(),
        base.display(),
    );
    assert_eq!(error, expected);
    assert!(!path.exists(), "the requested -o does not exist");
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A commit double failure with a recovery-file creation failure
/// (EDQUOT) in a fallback sibling names the sibling. The whole
/// message, exact.
#[test]
fn commit_double_failure_with_failed_file_creation_names_the_sibling() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let refused = plant.path().join("probe-tool-recovered");
    std::os::unix::fs::symlink(&target, &refused).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(&refused);
    let _fallback = hold_recovery_fallback();
    let _create_fail = hold_staging_fail_create(libc::EDQUOT);
    let error = a.commit().unwrap_err();
    let mut siblings: Vec<PathBuf> = std::fs::read_dir(plant.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|entry| entry != &target && entry != &refused)
        .collect();
    siblings.sort();
    assert_eq!(siblings.len(), 1, "one fallback sibling: {siblings:?}");
    let actual = &siblings[0];
    assert_ne!(
        actual, &refused,
        "the staging dir must differ from the requested base"
    );
    let sync = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    let first = format!(
        "syncing temporary output beside {} failed: {sync}",
        path.display()
    );
    let cause = std::io::Error::from_raw_os_error(libc::EDQUOT).to_string();
    let expected = format!(
        "writing {} failed: {first}; saving to {} also failed: creating recovery file probe-tool-test-create-fault.json in {} failed: {cause}; capture lost",
        path.display(),
        actual.display(),
        actual.display(),
    );
    assert_eq!(error, expected);
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused symlink"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A streaming double failure on a root that died after the
/// export names the fresh refusal: the first finish fails, the
/// single-root retry re-attempts the same root, and its refusal
/// (not the first error) is the reported cause. Exact text: the
/// whole message, with the base in the `saving to` slot.
#[test]
fn streaming_double_failure_on_an_unwritable_root_reports_the_fresh_cause() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let base = dir.path().join("probe-tool-recovered");
    let _override = hold_recovered_override(&base);
    let mut staging = RecoveryStaging::create_exact(&path, &base).unwrap();
    std::io::Write::write_all(&mut staging, b"{\"ok\":true}").unwrap();
    // The root dies after the export completes, and the first
    // finish attempt fails: the single-root retry reports its
    // fresh refusal, not the first attempt's error.
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o555)).unwrap();
    let _fault = hold_staging_fail_next_sync(libc::EIO);
    let sink = AtomicFile::create(&path).unwrap();
    let write_error = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let failure = sink.fail_streaming_write_with_recovery(staging, write_error.clone());
    assert_eq!(failure.kind(), CommitFailureKind::RecoveryFailed);
    assert!(
        failure.saved_to_recovery().is_none(),
        "a double failure saves nothing"
    );
    let second = format!(
        "recovery directory {} has mode 0555 (group/other bits); refusing it",
        base.display()
    );
    let expected = format!(
        "writing {} failed: {write_error}; saving to {} also failed: {second}; capture lost",
        path.display(),
        base.display()
    );
    assert_eq!(failure.into_message(), expected);
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// The production recovery dir carries the caller's uid, so one
/// user's fallback never blocks another's: root and unprivileged
/// callers recover into different directories.
#[test]
fn recovered_production_base_carries_the_euid() {
    assert_eq!(
        recovered_production_base(0),
        PathBuf::from("/var/tmp/probe-tool-recovered-0")
    );
    assert_eq!(
        recovered_production_base(1000),
        PathBuf::from("/var/tmp/probe-tool-recovered-1000")
    );
    assert_eq!(
        recovered_production_base(65534),
        PathBuf::from("/var/tmp/probe-tool-recovered-65534")
    );
}

/// Item 4 twin: production tries the fixed `/var/tmp` base first,
/// then the same per-euid leaf under an absolute `$TMPDIR`, then
/// `/tmp`; duplicate roots collapse and a relative TMPDIR is never
/// a cwd-dependent recovery location.
#[test]
fn recovery_parent_chain_orders_and_deduplicates_roots() {
    let euid = unsafe { libc::geteuid() } as u32;
    let base = recovered_production_base(euid);
    let leaf = base
        .file_name()
        .expect("the production base has a leaf")
        .to_os_string();
    let chain =
        recovery_base_chain_with_tmpdir(&base, Some(OsStr::new("/var/tmp/probe-tool-test-tmp")));
    assert_eq!(
        chain,
        vec![
            (base.clone(), "/var/tmp"),
            (
                Path::new("/var/tmp/probe-tool-test-tmp").join(&leaf),
                "$TMPDIR"
            ),
            (Path::new("/tmp").join(&leaf), "/tmp"),
        ]
    );
    let deduped = recovery_base_chain_with_tmpdir(&base, Some(OsStr::new("/tmp")));
    assert_eq!(
        deduped,
        vec![
            (base.clone(), "/var/tmp"),
            (Path::new("/tmp").join(&leaf), "$TMPDIR")
        ]
    );
    let relative = recovery_base_chain_with_tmpdir(&base, Some(OsStr::new("relative-tmp")));
    assert_eq!(
        relative,
        vec![
            (base.clone(), "/var/tmp"),
            (Path::new("/tmp").join(&leaf), "/tmp")
        ]
    );
}

/// A failed whole-save attempt on a writable parent (a full
/// recovery volume) falls through to the next chain root instead
/// of ending the chain: the first root is attempted, then the
/// second root's saved path is returned.
#[test]
fn chain_advances_past_a_failed_root_with_a_named_reason() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let attempts = std::cell::RefCell::new(Vec::new());
    let sentinel = second.path().join("sentinel");
    std::fs::write(&sentinel, b"recovered").unwrap();
    let mut attempt = |candidate: &Path| {
        attempts.borrow_mut().push(candidate.to_path_buf());
        if candidate.starts_with(first.path()) {
            return Err(RecoveryAttemptError::new(
                candidate.to_path_buf(),
                "No space left on device (os error 28)".to_string(),
            ));
        }
        Ok(sentinel.clone())
    };
    let saved = save_over_chain(&chain, &mut attempt).expect("the second root succeeds");
    assert_eq!(saved, sentinel);
    assert_eq!(
        *attempts.borrow(),
        vec![chain[0].0.clone(), chain[1].0.clone()]
    );
}

/// When every chain root fails, the error names each root and its
/// own reason instead of reporting only the last attempt.
#[test]
fn chain_failure_names_every_failed_root() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let mut attempt = |candidate: &Path| {
        Err::<PathBuf, RecoveryAttemptError>(RecoveryAttemptError::new(
            candidate.to_path_buf(),
            format!("No space left on device ({})", candidate.display()),
        ))
    };
    let error = save_over_chain(&chain, &mut attempt).unwrap_err();
    assert_eq!(error.attempted(), chain[0].0);
    assert!(
        error.starts_with("no writable recovery destination: "),
        "{error}"
    );
    assert!(error.contains("/var/tmp failed ("), "{error}");
    assert!(error.contains("$TMPDIR failed ("), "{error}");
    assert!(error.contains("No space left on device"), "{error}");
}

/// Create step: the recovery dir opens fine on the first root but
/// the file creation fails there (ENOSPC on a full volume, after
/// a successful dir open — the exact case the dir-only chain
/// missed), and the save falls through to the second root whole.
/// Without fall-through the create error ends the save.
#[test]
fn whole_save_create_failure_falls_through_to_the_next_root() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let document = b"{\"ok\":true}";
    let dest = Path::new("observed.json");
    let _fault = hold_staging_fail_next_create(libc::ENOSPC);
    let mut attempt = |candidate: &Path| {
        let mut src: &[u8] = document;
        save_stream_at(&mut src, dest, candidate)
    };
    let saved = save_over_chain(&chain, &mut attempt).expect("the second root saves");
    assert!(saved.starts_with(second.path()), "{saved:?}");
    assert_eq!(std::fs::read(&saved).unwrap(), document);
    assert!(
        chain[0].0.is_dir(),
        "the first root's dir opened (only the file create failed)"
    );
    assert!(
        std::fs::read_dir(&chain[0].0).unwrap().next().is_none(),
        "the failed root keeps no partial file"
    );
}

/// Write step: a write failure on the first root falls through to
/// the second with the real save (not a mock attempt): the second
/// root holds the complete document and the first root keeps no
/// partial file behind. Without fall-through the write error ends
/// the save.
#[test]
fn whole_save_write_failure_falls_through_to_the_next_root() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let document = b"{\"ok\":true}";
    let dest = Path::new("observed.json");
    let _fault = hold_staging_fail_next_write(libc::ENOSPC);
    let mut attempt = |candidate: &Path| {
        let mut src: &[u8] = document;
        save_stream_at(&mut src, dest, candidate)
    };
    let saved = save_over_chain(&chain, &mut attempt).expect("the second root saves");
    assert!(saved.starts_with(second.path()), "{saved:?}");
    assert_eq!(std::fs::read(&saved).unwrap(), document);
    assert!(
        std::fs::read_dir(&chain[0].0).unwrap().next().is_none(),
        "the failed root keeps no partial file"
    );
}

/// Sync step: a sync failure on the first root falls through to
/// the second: the second root holds the complete document
/// (rewritten whole, not resumed) and the first root keeps no
/// partial file behind. Without fall-through the sync error ends
/// the save.
#[test]
fn whole_save_sync_failure_falls_through_to_the_next_root() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let document = b"{\"ok\":true}";
    let dest = Path::new("observed.json");
    let _fault = hold_staging_fail_next_sync(libc::EIO);
    let mut attempt = |candidate: &Path| {
        let mut src: &[u8] = document;
        save_stream_at(&mut src, dest, candidate)
    };
    let saved = save_over_chain(&chain, &mut attempt).expect("the second root saves");
    assert!(saved.starts_with(second.path()), "{saved:?}");
    assert_eq!(std::fs::read(&saved).unwrap(), document);
    assert!(
        std::fs::read_dir(&chain[0].0).unwrap().next().is_none(),
        "the failed root keeps no partial file"
    );
}

/// Open step: a root under an absent parent is skipped by the
/// preflight (never attempted, its parent never created) and the
/// save lands on the second root whole.
#[test]
fn whole_save_skips_an_absent_parent_without_touching_it() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("absent/base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let attempts = std::cell::RefCell::new(Vec::new());
    let document = b"{\"ok\":true}";
    let dest = Path::new("observed.json");
    let mut attempt = |candidate: &Path| {
        attempts.borrow_mut().push(candidate.to_path_buf());
        let mut src: &[u8] = document;
        save_stream_at(&mut src, dest, candidate)
    };
    let saved = save_over_chain(&chain, &mut attempt).expect("the second root saves");
    assert_eq!(*attempts.borrow(), vec![chain[1].0.clone()]);
    assert!(saved.starts_with(second.path()), "{saved:?}");
    assert_eq!(std::fs::read(&saved).unwrap(), document);
    assert!(
        !first.path().join("absent").exists(),
        "the preflight creates nothing under the absent parent"
    );
}

/// Capture re-read: a fall-through re-reads the finished capture
/// from the start for the next root (a fresh clone re-seeked to 0
/// per attempt), so the second root holds the full document.
/// Resuming the first attempt's partial offset instead would
/// truncate the rescued file here.
#[test]
fn capture_retry_rereads_the_full_document_from_the_start() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let document = b"{\"ok\":true}";
    let dir = private_tempdir();
    let temp_path = dir.path().join("capture.tmp");
    std::fs::write(&temp_path, document).unwrap();
    let temp = std::fs::File::open(&temp_path).unwrap();
    let dest = Path::new("observed.json");
    let _fault = hold_staging_fail_next_write(libc::ENOSPC);
    let mut attempt = |candidate: &Path| save_capture_at(&temp, dest, candidate);
    let saved = save_over_chain(&chain, &mut attempt).expect("the second root saves");
    assert!(saved.starts_with(second.path()), "{saved:?}");
    assert_eq!(std::fs::read(&saved).unwrap(), document);
    assert_eq!(
        std::fs::read(&temp_path).unwrap(),
        document,
        "recovery only reads the temp, like the operator's fresh open"
    );
}

/// Every step exhausted: when the real save fails on every root,
/// the error names each root and its own reason, and no root
/// keeps a partial file behind.
#[test]
fn real_save_failure_on_every_root_names_each_root_and_leaves_no_partial() {
    let first = private_tempdir();
    let second = private_tempdir();
    let chain = vec![
        (first.path().join("base"), "/var/tmp"),
        (second.path().join("base"), "$TMPDIR"),
    ];
    let document = b"{\"ok\":true}";
    let dest = Path::new("observed.json");
    let _fault = hold_staging_fail_write(libc::ENOSPC);
    let mut attempt = |candidate: &Path| {
        let mut src: &[u8] = document;
        save_stream_at(&mut src, dest, candidate)
    };
    let error = save_over_chain(&chain, &mut attempt).unwrap_err();
    assert_eq!(error.attempted(), chain[0].0);
    assert!(
        error.starts_with("no writable recovery destination: "),
        "{error}"
    );
    assert!(error.contains("/var/tmp failed ("), "{error}");
    assert!(error.contains("$TMPDIR failed ("), "{error}");
    assert!(error.contains("No space left on device"), "{error}");
    for (root, _) in &chain {
        assert!(
            std::fs::read_dir(root).unwrap().next().is_none(),
            "{} keeps no partial file",
            root.display()
        );
    }
}

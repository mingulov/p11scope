
/// A primary write failure (ENOSPC) plus a failed recovery write
/// (EDQUOT) in a fallback sibling names the sibling actually
/// attempted, not the refused requested base: the whole message,
/// exact. The sibling holds no partial file afterwards, the
/// destination keeps its old bytes, and nothing is written
/// through the refused link.
#[test]
fn diagnostics_double_failure_with_fallback_sibling_names_the_staging_dir() {
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    std::fs::write(&path, b"old diagnostics").unwrap();
    let plant = private_directory();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let refused = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &refused).unwrap();
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&refused);
    let _fallback = crate::output::hold_recovery_fallback();
    let _staging_fail = crate::output::hold_staging_fail_write(libc::EDQUOT);
    let error = destination
        .deliver(finished(CaptureOutcome::Completed), &NoLabels, || false)
        .unwrap_err();
    // The dir actually attempted: exactly one fresh sibling
    // beside the refused base, distinct from it.
    let mut siblings: Vec<std::path::PathBuf> = std::fs::read_dir(plant.path())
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
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let recovery = std::io::Error::from_raw_os_error(libc::EDQUOT).to_string();
    let expected = format!(
        "writing diagnostics {} failed: {}; saving to {} also failed: {recovery}; capture lost",
        path.display(),
        primary,
        actual.display(),
    );
    assert_eq!(error, expected);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"old diagnostics",
        "the destination keeps its old bytes"
    );
    let leftover: Vec<std::path::PathBuf> = std::fs::read_dir(actual)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(
        leftover.is_empty(),
        "no partial fallback file remains in the sibling: {leftover:?}"
    );
    let target_files: Vec<std::path::PathBuf> = std::fs::read_dir(&target)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(
        target_files.is_empty(),
        "nothing is written through the refused link: {target_files:?}"
    );
    assert_no_temporary_files(directory.path());
}

/// The shared double-failure line names the given attempted dir:
/// the whole message, exact, against a literal. Both deliver
/// arms format through this helper, so this pins the defensive
/// success-without-staging arm's text too (that arm is
/// unreachable end to end: every staging failure aborts the
/// export with an I/O error, so success implies a staging).
#[test]
fn diagnostics_double_failure_message_names_the_attempted_dir() {
    let message = diagnostics_double_failure_message(
        Path::new("/tmp/x/diagnostics.jsonl"),
        "No space left on device (os error 28)",
        "Disk quota exceeded (os error 122)",
        Path::new("/var/tmp/p11scope-recovered-1000.0123456789abcdef"),
    );
    assert_eq!(
        message,
        "writing diagnostics /tmp/x/diagnostics.jsonl failed: No space left on device (os error 28); \
             saving to /var/tmp/p11scope-recovered-1000.0123456789abcdef also failed: Disk quota exceeded (os error 122); capture lost"
    );
}

/// A primary write failure (ENOSPC) plus a pinned refused base
/// names the base: no staging was ever held, so the base is the
/// attempted dir. The whole message, exact; `/` keeps the inner
/// refusal deterministic (no errno, no filesystem touch).
#[test]
fn diagnostics_double_failure_with_pinned_base_names_the_base() {
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    std::fs::write(&path, b"old diagnostics").unwrap();
    let base = PathBuf::from("/");
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&base);
    let error = destination
        .deliver(finished(CaptureOutcome::Completed), &NoLabels, || false)
        .unwrap_err();
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let expected = format!(
        "writing diagnostics {} failed: {}; saving to {} also failed: recovery directory {} has no file name; capture lost",
        path.display(),
        primary,
        base.display(),
        base.display(),
    );
    assert_eq!(error, expected);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"old diagnostics",
        "the destination keeps its old bytes"
    );
    assert_no_temporary_files(directory.path());
}

/// A primary write failure (ENOSPC) plus a recovery-file creation
/// failure (EDQUOT) in a fallback sibling names the sibling: the
/// file creation was attempted there, not at the refused base.
/// The whole message, exact.
#[test]
fn diagnostics_double_failure_with_failed_file_creation_names_the_sibling() {
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    std::fs::write(&path, b"old diagnostics").unwrap();
    let plant = private_directory();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let refused = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &refused).unwrap();
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&refused);
    let _fallback = crate::output::hold_recovery_fallback();
    let _create_fail = crate::output::hold_staging_fail_create(libc::EDQUOT);
    let error = destination
        .deliver(finished(CaptureOutcome::Completed), &NoLabels, || false)
        .unwrap_err();
    let mut siblings: Vec<std::path::PathBuf> = std::fs::read_dir(plant.path())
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
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let cause = std::io::Error::from_raw_os_error(libc::EDQUOT).to_string();
    let expected = format!(
        "writing diagnostics {} failed: {}; saving to {} also failed: creating recovery file p11scope-test-create-fault.jsonl in {} failed: {cause}; capture lost",
        path.display(),
        primary,
        actual.display(),
        actual.display(),
    );
    assert_eq!(error, expected);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"old diagnostics",
        "the destination keeps its old bytes"
    );
    assert_no_temporary_files(directory.path());
}

/// A primary write failure (ENOSPC) plus recovery-name exhaustion
/// in a fallback sibling names the sibling: the allocation was
/// attempted there. The whole message, exact.
#[test]
fn diagnostics_double_failure_with_name_exhaustion_names_the_sibling() {
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    std::fs::write(&path, b"old diagnostics").unwrap();
    let plant = private_directory();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let refused = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &refused).unwrap();
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&refused);
    let _fallback = crate::output::hold_recovery_fallback();
    let _create_fail = crate::output::hold_staging_fail_create(libc::EEXIST);
    let error = destination
        .deliver(finished(CaptureOutcome::Completed), &NoLabels, || false)
        .unwrap_err();
    let mut siblings: Vec<std::path::PathBuf> = std::fs::read_dir(plant.path())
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
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let expected = format!(
        "writing diagnostics {} failed: {}; saving to {} also failed: cannot allocate a unique recovery file in {}; capture lost",
        path.display(),
        primary,
        actual.display(),
        actual.display(),
    );
    assert_eq!(error, expected);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"old diagnostics",
        "the destination keeps its old bytes"
    );
    assert_no_temporary_files(directory.path());
}

/// A primary write failure (ENOSPC) plus a recovery-file creation
/// failure (EDQUOT) in the held base names the base: no fallback
/// engaged, so the base is the attempted dir. The whole message,
/// exact; the base holds no file afterwards.
#[test]
fn diagnostics_double_failure_with_failed_file_creation_names_the_base() {
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    std::fs::write(&path, b"old diagnostics").unwrap();
    let base = directory.path().join("p11scope-recovered");
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&base);
    let _create_fail = crate::output::hold_staging_fail_create(libc::EDQUOT);
    let error = destination
        .deliver(finished(CaptureOutcome::Completed), &NoLabels, || false)
        .unwrap_err();
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let cause = std::io::Error::from_raw_os_error(libc::EDQUOT).to_string();
    let expected = format!(
        "writing diagnostics {} failed: {}; saving to {} also failed: creating recovery file p11scope-test-create-fault.jsonl in {} failed: {cause}; capture lost",
        path.display(),
        primary,
        base.display(),
        base.display(),
    );
    assert_eq!(error, expected);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"old diagnostics",
        "the destination keeps its old bytes"
    );
    let leftover: Vec<std::path::PathBuf> = std::fs::read_dir(&base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(
        leftover.is_empty(),
        "no file is created when creation fails: {leftover:?}"
    );
    assert_no_temporary_files(directory.path());
}

/// A primary write failure (ENOSPC) plus a failed recovery write
/// (EDQUOT) in the held base names the base: no fallback engaged.
/// The whole message, exact.
#[test]
fn diagnostics_double_failure_with_failed_write_names_the_base() {
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    std::fs::write(&path, b"old diagnostics").unwrap();
    let base = directory.path().join("p11scope-recovered");
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&base);
    let _staging_fail = crate::output::hold_staging_fail_write(libc::EDQUOT);
    let error = destination
        .deliver(finished(CaptureOutcome::Completed), &NoLabels, || false)
        .unwrap_err();
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let recovery = std::io::Error::from_raw_os_error(libc::EDQUOT).to_string();
    let expected = format!(
        "writing diagnostics {} failed: {}; saving to {} also failed: {recovery}; capture lost",
        path.display(),
        primary,
        base.display(),
    );
    assert_eq!(error, expected);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"old diagnostics",
        "the destination keeps its old bytes"
    );
    assert_no_temporary_files(directory.path());
}

/// A primary write failure (ENOSPC) plus a failed fallback-dir
/// creation names the base: neither the base nor a sibling was
/// ever held. The whole message, exact; nothing is created under
/// the missing parent.
#[test]
fn diagnostics_double_failure_with_failed_fallback_names_the_base() {
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    std::fs::write(&path, b"old diagnostics").unwrap();
    let plant = private_directory();
    let parent = plant.path().join("no-such-parent");
    let base = parent.join("p11scope-recovered");
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&base);
    let _fallback = crate::output::hold_recovery_fallback();
    let error = destination
        .deliver(finished(CaptureOutcome::Completed), &NoLabels, || false)
        .unwrap_err();
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    let missing = std::io::Error::from_raw_os_error(libc::ENOENT).to_string();
    let first = format!(
        "opening recovery parent {} failed: {missing}",
        parent.display()
    );
    let expected = format!(
        "writing diagnostics {} failed: {}; saving to {} also failed: {first}; recovery fallback also failed: {first}; capture lost",
        path.display(),
        primary,
        base.display(),
    );
    assert_eq!(error, expected);
    assert!(
        !parent.exists(),
        "nothing is created under the missing parent"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"old diagnostics",
        "the destination keeps its old bytes"
    );
    assert_no_temporary_files(directory.path());
}

/// A primary write failure plus a persistently failing recovery
/// sync reports both errors with `capture lost`: the staging was
/// completely written but its sync failed on every attempt, so
/// the export is lost honestly and no unsynced file remains. A
/// one-shot sync failure instead retries across the chain (see
/// the finish-retry twin).
#[test]
fn diagnostics_recovery_sync_failure_reports_capture_lost() {
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    std::fs::write(&path, b"old diagnostics").unwrap();
    let recovered_base = directory.path().join("p11scope-recovered");
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let _sync_fault = crate::output::hold_staging_fail_sync(crate::output::StagingSyncFault::File);
    let error = destination
        .deliver(finished(CaptureOutcome::Completed), &NoLabels, || false)
        .unwrap_err();
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    assert!(
        error.contains(&primary),
        "the error carries the primary cause, got: {error}"
    );
    assert!(
        error.contains("Bad file descriptor"),
        "the error carries the recovery cause, got: {error}"
    );
    assert!(
        error.contains("also failed"),
        "the error names the recovery failure, got: {error}"
    );
    assert!(error.contains("capture lost"), "got: {error}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"old diagnostics",
        "the destination keeps its old bytes"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default();
    assert!(
        saved.is_empty(),
        "no unsynced fallback file remains: {saved:?}"
    );
    assert_no_temporary_files(directory.path());
}

/// A one-shot staging write failure after a successful failover
/// migrates the confirmed journal prefix plus the in-flight
/// record and continues the export there: the write succeeds and
/// the surviving staging holds the complete bytes. The empty
/// first write is the deterministic trigger: the primary still
/// fails on it (the fault fires regardless of length), the
/// failover fill writes nothing (no confirmed prefix, an empty
/// record), and the one-shot write fault survives for the tail
/// write.
#[test]
fn staging_tail_failure_migrates_and_continues_with_complete_bytes() {
    use std::io::Write as _;
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    let recovered_base = directory.path().join("p11scope-recovered");
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let _fault = crate::output::hold_staging_fail_next_write(libc::ENOSPC);
    let mut no_cancel = || false;
    let cancel: RefCell<&mut dyn FnMut() -> bool> = RefCell::new(&mut no_cancel);
    let mut writer = LazyRecoveryWriter {
        output: &mut destination.output,
        dest: path.clone(),
        base: recovered_base.clone(),
        confirmed: 0,
        primary_failed: false,
        primary_error: None,
        staging: None,
        staged_confirmed: 0,
        attempted_dir: recovered_base.clone(),
        staging_error: None,
        cancel: &cancel,
    };
    let written = writer
        .write(b"")
        .expect("the failover fill writes nothing and succeeds");
    assert_eq!(written, 0, "an empty write reports zero bytes");
    assert!(
        writer.staging.is_some(),
        "the failover keeps its staging for the tail"
    );
    let written = writer
        .write(b"tail record")
        .expect("the one-shot tail failure migrates and continues");
    assert_eq!(written, 11, "the migrated write reports full length");
    assert!(
        writer.staging.is_some(),
        "the migration keeps its staging for the tail"
    );
    assert_eq!(
        writer.staged_confirmed, 11,
        "the watermark covers the migrated record"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default();
    assert_eq!(saved.len(), 1, "one staging holds the migrated bytes");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        b"tail record",
        "prefix plus in-flight record, byte-exact"
    );
    // A later successful tail write advances the watermark past
    // the migration, so a second failure replays from the right
    // boundary.
    let written = writer.write(b"more").expect("the tail continues");
    assert_eq!(written, 4);
    assert_eq!(
        writer.staged_confirmed, 15,
        "the watermark covers both migrated records"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default();
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        b"tail recordmore",
        "journal order is preserved across the migration"
    );
}

/// A tail failure after a nonempty journal migrates the confirmed
/// prefix plus the in-flight record: the surviving staging holds
/// the complete bytes in order. The journaled prefix is re-read
/// from the failed staging itself, not reconstructed.
#[test]
fn staging_tail_migration_replays_a_nonempty_confirmed_journal() {
    use std::io::Write as _;
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    let recovered_base = directory.path().join("p11scope-recovered");
    let mut destination = fixture_destination(&path, None, None);
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut no_cancel = || false;
    let cancel: RefCell<&mut dyn FnMut() -> bool> = RefCell::new(&mut no_cancel);
    let mut writer = LazyRecoveryWriter {
        output: &mut destination.output,
        dest: path.clone(),
        base: recovered_base.clone(),
        confirmed: 0,
        primary_failed: false,
        primary_error: None,
        staging: None,
        staged_confirmed: 0,
        attempted_dir: recovered_base.clone(),
        staging_error: None,
        cancel: &cancel,
    };
    // A healthy primary write confirms the journal prefix.
    let written = writer.write(b"record-0001").expect("the primary writes");
    assert_eq!(written, 11);
    assert_eq!(writer.confirmed, 11);
    // Then the primary fails and the failover journals the
    // prefix; a later staging failure migrates prefix plus the
    // in-flight record.
    writer.output.set_fail_write_with(libc::ENOSPC);
    let written = writer.write(b"").expect("the failover journals the prefix");
    assert_eq!(written, 0, "an empty write reports zero bytes");
    assert_eq!(writer.staged_confirmed, 11);
    writer
        .staging
        .as_mut()
        .unwrap()
        .set_fail_write_with(libc::ENOSPC);
    let written = writer
        .write(b"tail record")
        .expect("the tail failure migrates and continues");
    assert_eq!(written, 11);
    assert_eq!(
        writer.staged_confirmed, 22,
        "the watermark covers journal plus record"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default();
    assert_eq!(saved.len(), 1, "one staging holds the migrated bytes");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        b"record-0001tail record",
        "journal prefix plus in-flight record, byte-exact"
    );
}

/// A persistently failing staging write after a successful
/// failover aborts the export with the primary cause and drops
/// every staging (unlinked, no retry left): the tail records are
/// lost with the honest double-failure line at the delivery
/// boundary.
#[test]
fn staging_tail_failure_with_no_writable_root_aborts_with_the_primary_cause() {
    use std::io::Write as _;
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    let recovered_base = directory.path().join("p11scope-recovered");
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let _fault = crate::output::hold_staging_fail_write(libc::ENOSPC);
    let mut no_cancel = || false;
    let cancel: RefCell<&mut dyn FnMut() -> bool> = RefCell::new(&mut no_cancel);
    let mut writer = LazyRecoveryWriter {
        output: &mut destination.output,
        dest: path.clone(),
        base: recovered_base.clone(),
        confirmed: 0,
        primary_failed: false,
        primary_error: None,
        staging: None,
        staged_confirmed: 0,
        attempted_dir: recovered_base.clone(),
        staging_error: None,
        cancel: &cancel,
    };
    let written = writer
        .write(b"")
        .expect("the failover fill writes nothing and succeeds");
    assert_eq!(written, 0, "an empty write reports zero bytes");
    assert!(
        writer.staging.is_some(),
        "the failover keeps its staging for the tail"
    );
    let error = writer
        .write(b"tail record")
        .expect_err("no writable root aborts the tail write");
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    assert!(
        error.to_string().contains(&primary),
        "the tail failure aborts with the primary cause, got: {error}"
    );
    assert!(
        writer.staging.is_none(),
        "the failed migration keeps no staging"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default();
    assert!(
        saved.is_empty(),
        "no partial fallback file remains: {saved:?}"
    );
}

/// Failover checks cancellation before creating any staging: a
/// pre-cancelled export reports the primary error with no
/// staging kept and no recovery dir created anywhere.
#[test]
fn failover_checks_cancellation_before_creating_any_staging() {
    use std::io::Write as _;
    let directory = private_directory();
    let path = directory.path().join("diagnostics.jsonl");
    let recovered_base = directory.path().join("p11scope-recovered");
    let mut destination = fixture_destination(&path, None, None);
    destination.output.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut cancelled = || true;
    let cancel: RefCell<&mut dyn FnMut() -> bool> = RefCell::new(&mut cancelled);
    let mut writer = LazyRecoveryWriter {
        output: &mut destination.output,
        dest: path.clone(),
        base: recovered_base.clone(),
        confirmed: 0,
        primary_failed: false,
        primary_error: None,
        staging: None,
        staged_confirmed: 0,
        attempted_dir: recovered_base.clone(),
        staging_error: None,
        cancel: &cancel,
    };
    let error = writer
        .write(b"record")
        .expect_err("a cancelled failover reports the primary error");
    let primary = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
    assert!(error.to_string().contains(&primary), "got: {error}");
    assert!(
        writer.staging.is_none() && writer.staging_error.is_none(),
        "cancelled, no staging kept and no recovery cause recorded"
    );
    assert!(
        !recovered_base.exists(),
        "no recovery dir is created when cancelled"
    );
}

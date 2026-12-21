
/// Create-time probe failure twin: handing the throwaway to a
/// foreign uid fails unprivileged, so the probe reports the handover
/// error before any capture — and leaves no probe file behind.
#[test]
fn handover_probe_failure_aborts_before_capture_without_litter() {
    if unsafe { libc::geteuid() } == 0 {
        let _ =
            crate::sink::try_stderr_line("skipped: needs a non-root caller (fchown must fail)");
        return;
    }
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let directory = std::fs::File::open(dir.path()).unwrap();
    // A uid that is never the caller; fchown needs no passwd entry.
    let foreign = if unsafe { libc::geteuid() } == 65534 {
        65533
    } else {
        65534
    };
    let error = probe_handover(&directory, (foreign, foreign), &path).unwrap_err();
    assert!(
        error.contains("handing output"),
        "the probe reports the handover refusal, got: {error}"
    );
    assert!(
        error.contains(&path.display().to_string()),
        "the probe error names the report path, got: {error}"
    );
    assert!(!path.exists(), "no final on probe failure");
    assert_eq!(
        temp_litter(dir.path()),
        Vec::<String>::new(),
        "no probe leftover on probe failure"
    );
}

/// Healthy twin: handing the throwaway to the caller's own uid/gid
/// succeeds unprivileged, and the probe removes its file.
#[test]
fn handover_probe_to_self_succeeds_and_removes_its_file() {
    if unsafe { libc::geteuid() } == 0 {
        let _ = crate::sink::try_stderr_line(
            "skipped: needs a non-root caller (root hands over for real)",
        );
        return;
    }
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let directory = std::fs::File::open(dir.path()).unwrap();
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    probe_handover(&directory, (uid, gid), &path).unwrap();
    assert!(!path.exists(), "the probe creates no final");
    assert_eq!(
        temp_litter(dir.path()),
        Vec::<String>::new(),
        "the probe removes its throwaway"
    );
}

/// The create-time probe, pinned structurally: `AtomicFile::create`
/// proves the handover on a throwaway sibling (fchown + unlink, same
/// directory) before the real temp exists, so a refusal aborts before
/// any capture — while the live temp itself is still never handed
/// over until commit (see `handover_happens_at_commit_not_at_create`).
#[test]
fn create_probes_the_handover_on_a_throwaway_before_the_temp_exists() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    let create = production
        .split_once("pub fn create(path: &Path) -> Result<AtomicFile, String>")
        .unwrap()
        .1
        .split_once("pub fn file(")
        .unwrap()
        .0;
    let probe = create
        .find("probe_handover")
        .expect("create must probe the handover on a throwaway sibling");
    let temp = create
        .find("openat_profile")
        .expect("create opens the real temp beside the final name");
    assert!(
        probe < temp,
        "the probe runs before the real temp exists, so a refusal aborts before any capture"
    );
    let helper = production
        .split_once("fn probe_handover(")
        .expect("the probe helper exists")
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    assert!(
        helper.contains("handover_new_file"),
        "the probe hands its throwaway over with the same helper as commit"
    );
    assert!(
        helper.contains("unlinkat"),
        "the probe removes its throwaway on both paths"
    );
}

/// A publish failure keeps the finished temp for the operator with a
/// warning naming it, never deleting the capture. Arranged by
/// replacing the final with a directory after create, so the
/// commit-time final check fails while the directory stays writable
/// (Drop could unlink, but must not).
#[test]
fn commit_publish_failure_keeps_the_temp_naming_it() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    std::fs::write(&path, b"old").unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let error = a.commit().unwrap_err();
    assert!(
        error.contains("kept"),
        "the publish error says the temp was kept, got: {error}"
    );
    let litter = temp_litter(dir.path());
    assert_eq!(litter.len(), 1, "the finished temp is kept, not deleted");
    let kept = dir.path().join(&litter[0]);
    assert_eq!(
        std::fs::read(&kept).unwrap(),
        b"{\"ok\":true}",
        "the kept temp holds the finished capture"
    );
    assert!(
        error.contains(&litter[0]),
        "the error names the kept temp file, got: {error}"
    );
    std::fs::remove_file(&kept).unwrap();
    std::fs::remove_dir(&path).unwrap();
}

/// A handover refusal (with a publish failure waiting behind it)
/// saves the finished capture to the recovery dir and fails — the
/// error states the handover refusal and the fallback path. Runs
/// unprivileged: handing to a foreign uid fails EPERM without root
/// (the fixture sets the handover directly, past the create-time
/// probe), and the final-is-directory swap would fail publish next.
#[test]
fn commit_handover_and_publish_failures_fall_back_to_recovered_dir() {
    if unsafe { libc::geteuid() } == 0 {
        let _ =
            crate::sink::try_stderr_line("skipped: needs a non-root caller (fchown must fail)");
        return;
    }
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    std::fs::write(&path, b"old").unwrap();
    let mut a = atomic_file_test_fixture(&path);
    let foreign = if unsafe { libc::geteuid() } == 65534 {
        65533
    } else {
        65534
    };
    a.handover = Some((foreign, foreign));
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let _override = hold_recovered_override(&recovered_base);
    let error = a.commit().unwrap_err();
    assert!(
        error.contains("capture saved to"),
        "the error names the fallback, got: {error}"
    );
    assert!(
        error.contains("handing output"),
        "the error keeps the handover refusal, got: {error}"
    );
    assert!(!path.is_file(), "the requested -o does not exist");
    let files = recovered_files(&recovered_base);
    assert_eq!(files.len(), 1, "one fallback file: {files:?}");
    assert_eq!(
        std::fs::read(recovered_base.join(&files[0])).unwrap(),
        b"{\"ok\":true}"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
    std::fs::remove_dir(&path).unwrap();
}

/// The whole commit-time handover sequence fails the commit (to
/// the recovery dir), not just the fchown: post-fchown chmod/sync
/// failures return an error instead of publishing, so the finished
/// capture is saved to the recovery dir rather than published
/// unhanded or unlinked.
#[test]
fn hand_over_at_commit_fails_on_chmod_and_sync_failures() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    let handover = production
        .split_once("fn hand_over_at_commit(")
        .unwrap()
        .1
        .split_once("fn verify_temp_identity(")
        .unwrap()
        .0;
    assert!(
        !handover.contains("Ok(Some"),
        "no handover-sequence failure falls back to publishing"
    );
    assert!(
        handover.matches("Err(").count() >= 3,
        "fchown, chmod and sync failures each return an error to the recovery path"
    );
}

/// The create-time probe reports its throwaway-cleanup failure
/// instead of swallowing it — no `let _`-ignored unlink, both the
/// refusal and success paths name the probe removal.
#[test]
fn probe_handover_reports_its_cleanup_failure() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    let helper = production
        .split_once("fn probe_handover(")
        .expect("the probe helper exists")
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    assert!(
        !helper.contains("let _"),
        "the probe must report its unlink failure, never `let _`-ignore it"
    );
    assert_eq!(
        helper.matches("removing handover probe").count(),
        2,
        "both the refusal and success paths report a probe-removal failure"
    );
}

// RB-1/HIGH-3 supersede SYSPLAN residual F-48's "never stat the final
// name": the final name is checked, but only through the retained
// trusted directory with AT_SYMLINK_NOFOLLOW (`metadata_at`), never by a
// path lookup that could follow a symlinked ancestor.
#[test]
fn final_name_is_only_stated_through_the_retained_directory() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    // The one exemption: `check_link_source` resolves the procfs
    // descriptor link `linkat_unnamed` will use (DR-RETRO-C6-2). That is
    // this process's own fd, never the output name or its directory.
    let (before, exempt) = production.split_once("fn check_link_source(").unwrap();
    let after = exempt.split_once("\n}\n").unwrap().1;
    assert_eq!(exempt.matches("fs::metadata(source)").count(), 1);
    let production = format!("{before}{after}");
    for path_lookup in [
        "fs::metadata(",
        "fs::symlink_metadata(",
        ".exists()",
        ".is_dir()",
    ] {
        assert!(
            !production.contains(path_lookup),
            "a path-based stat ({path_lookup}) crept into output.rs"
        );
    }
    let mut calls = 0;
    for line in production.lines() {
        if line.trim_start().starts_with("fn metadata_at") {
            continue;
        }
        if line.contains("metadata_at(") {
            calls += 1;
            assert!(
                line.contains("temp_name") || line.contains("final_name"),
                "a stat names something other than the temp or final name: {line:?}"
            );
        }
    }
    assert_eq!(
        calls, 5,
        "expected verify + Drop temp stats, the final check, retained destination identity and the unbegun-stream Drop"
    );
}

/// The at-create handover window, pinned structurally: the live
/// temp stays creator-owned for the whole capture, and the handover
/// to the recipient happens at commit, on the fd, just before
/// publication. `AtomicFile::create` must therefore never call the
/// fchown helper, while `commit` must hand the file over. (Streams
/// keep their at-create handover: they have no commit point.)
#[test]
fn handover_happens_at_commit_not_at_create() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    let create = production
        .split_once("pub fn create(path: &Path) -> Result<AtomicFile, String>")
        .unwrap()
        .1
        .split_once("pub fn file(")
        .unwrap()
        .0;
    assert!(
        !create.contains("handover_new_file")
            && !create.contains("fchown")
            && !create.contains("chown"),
        "AtomicFile::create must not hand the live temp over: it stays creator-owned until commit"
    );
    let commit = production
        .split_once("pub fn commit(self)")
        .unwrap()
        .1
        .split_once("fn publish(")
        .unwrap()
        .0;
    assert!(
        commit.contains("hand_over_at_commit"),
        "AtomicFile::commit must hand the finished report over before publishing it"
    );
}

/// Lists entries in the recovery dir (names only); empty when the
/// dir does not exist yet.
fn recovered_files(dir: &Path) -> Vec<String> {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// A fallback name is `p11scope-<yyyymmddThhmmssZ>-<pid>[.<seq>].<ext>`.
fn assert_recovered_name(name: &str, ext: &str) {
    assert!(
        name.starts_with("p11scope-"),
        "fallback name prefix: {name}"
    );
    assert!(
        name.ends_with(&format!(".{ext}")),
        "fallback name ext: {name}"
    );
    let rest = &name["p11scope-".len()..name.len() - ext.len() - 1];
    let (timestamp, pid_part) = rest.split_once('-').expect("fallback name has a pid part");
    assert_eq!(timestamp.len(), 16, "fallback timestamp length: {name}");
    assert!(
        timestamp.as_bytes()[8] == b'T' && timestamp.ends_with('Z'),
        "fallback timestamp shape: {name}"
    );
    assert!(
        timestamp[..8].bytes().all(|b| b.is_ascii_digit()),
        "fallback date digits: {name}"
    );
    assert!(
        timestamp[9..15].bytes().all(|b| b.is_ascii_digit()),
        "fallback time digits: {name}"
    );
    let pid = pid_part.split('.').next().unwrap();
    assert_eq!(pid, &std::process::id().to_string(), "fallback pid: {name}");
}

/// A pre-handover `sync_all` refusal (EIO here) retries once, then
/// saves the finished capture to the recovery dir instead of
/// deleting it, and fails the commit (exit 1: the requested `-o`
/// does not exist).
#[test]
fn commit_sync_failure_falls_back_to_recovered_dir() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(&recovered_base);
    let error = a.commit().unwrap_err();
    assert!(
        error.contains("capture saved to"),
        "the error names the fallback, got: {error}"
    );
    assert!(!path.exists(), "the requested -o does not exist");
    let files = recovered_files(&recovered_base);
    assert_eq!(files.len(), 1, "one fallback file: {files:?}");
    assert_recovered_name(&files[0], "json");
    let saved = recovered_base.join(&files[0]);
    assert!(
        error.contains(&saved.display().to_string()),
        "the error names the fallback path, got: {error}"
    );
    assert_eq!(std::fs::read(&saved).unwrap(), b"{\"ok\":true}");
    let metadata = std::fs::metadata(&saved).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// The saved-fallback line names the actual owner truthfully: root
/// keeps `(root-only, mode 0600)`; anyone else gets `(mode 0600,
/// readable only by <user>)` with their login name (or `uid <euid>`
/// without a passwd entry) — never `root-only` for a file root
/// does not own.
#[test]
fn commit_saved_line_names_the_actual_owner() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(&recovered_base);
    let error = a.commit().unwrap_err();
    assert!(
        error.contains("capture saved to"),
        "the error names the fallback, got: {error}"
    );
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        assert!(
            error.contains("(root-only, mode 0600)"),
            "a root-owned fallback keeps root-only, got: {error}"
        );
    } else {
        assert!(
            error.contains("(mode 0600, readable only by "),
            "a user-owned fallback names its reader, got: {error}"
        );
        assert!(
            !error.contains("root-only"),
            "root-only must not print for a file root does not own, got: {error}"
        );
    }
    assert!(!path.exists(), "the requested -o does not exist");
    let files = recovered_files(&recovered_base);
    assert_eq!(files.len(), 1, "one fallback file: {files:?}");
}

/// `commit_with_outcome` reports a recovery-dir save as a typed
/// `SavedToRecovery` failure: the message names the fallback, the
/// saved path holds the finished bytes, and the requested `-o`
/// does not exist (exit 1).
#[test]
fn commit_with_outcome_reports_a_saved_fallback() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(&recovered_base);
    let failure = a.commit_with_outcome().unwrap_err();
    assert_eq!(failure.kind(), CommitFailureKind::SavedToRecovery);
    let saved = failure
        .saved_to_recovery()
        .expect("a saved fallback names its path")
        .to_path_buf();
    assert!(
        failure.message().contains("capture saved to"),
        "the message names the fallback, got: {}",
        failure.message()
    );
    assert!(
        failure.message().contains(&saved.display().to_string()),
        "the message names the fallback path, got: {}",
        failure.message()
    );
    assert!(!path.exists(), "the requested -o does not exist");
    assert_eq!(std::fs::read(&saved).unwrap(), b"{\"ok\":true}");
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// Redirects process stderr to `path` until dropped (restores even
/// on panic). Other test threads may interleave; the capture
/// asserts the absence of unique values, so interleaving is
/// harmless. Mirrors the prearm witness capture.
struct StderrCapture {
    saved: std::os::fd::OwnedFd,
}

impl StderrCapture {
    fn start(path: &std::path::Path) -> Self {
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
        let file = std::fs::File::create(path).expect("stderr capture file");
        // SAFETY: dup of the stderr fd; checked return.
        let saved_raw = unsafe { libc::dup(2) };
        assert!(saved_raw >= 0, "dup stderr");
        // SAFETY: owned dup from the checked call above.
        let saved = unsafe { std::os::fd::OwnedFd::from_raw_fd(saved_raw) };
        // SAFETY: flush C streams before swapping the fd.
        unsafe {
            libc::fflush(std::ptr::null_mut());
        }
        // SAFETY: stderr (fd 2) redirected to the capture file; checked.
        let redirected = unsafe { libc::dup2(file.as_raw_fd(), 2) };
        assert_eq!(redirected, 2, "redirect stderr");
        Self { saved }
    }
}

impl Drop for StderrCapture {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: restore stderr from the saved dup; best effort.
        unsafe {
            libc::fflush(std::ptr::null_mut());
            libc::dup2(self.saved.as_raw_fd(), 2);
        }
    }
}

/// The typed stderr capture for the commit path: a commit that
/// falls back to the recovery dir returns the typed failure, and
/// the output layer itself writes no recovery line to stderr —
/// callers print the returned message exactly once. The capture
/// asserts the absence of this run's unique `-o` and saved paths.
#[test]
fn commit_with_outcome_prints_no_recovery_line_itself() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(&recovered_base);
    let capture_path = dir.path().join("stderr-capture.log");
    let capture = StderrCapture::start(&capture_path);
    let failure = a.commit_with_outcome().unwrap_err();
    drop(capture);
    assert_eq!(failure.kind(), CommitFailureKind::SavedToRecovery);
    let saved = failure
        .saved_to_recovery()
        .expect("a saved fallback names its path")
        .to_path_buf();
    assert_eq!(std::fs::read(&saved).unwrap(), b"{\"ok\":true}");
    let captured = std::fs::read_to_string(&capture_path).unwrap();
    for unique in [path.display().to_string(), saved.display().to_string()] {
        assert!(
            !captured.contains(&unique),
            "the output layer printed its own recovery line: {unique:?} in {captured:?}"
        );
    }
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A refused recovery dir (a planted symlink here) reports a typed
/// `RecoveryFailed` failure: no saved path, the message carries
/// both errors with `capture lost`, and nothing is created through
/// the refused base.
#[test]
fn commit_with_outcome_reports_a_double_failure_as_lost() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(&link);
    let failure = a.commit_with_outcome().unwrap_err();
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

/// The saved-line ownership note is true for its owner in every
/// direction: root keeps `root-only`; a named user is named; an
/// unknown uid prints numerically. A pure-function pin, so the
/// root branch holds without privilege.
#[test]
fn recovery_saved_note_is_true_for_its_owner() {
    assert_eq!(
        recovery_saved_note(0, Some("root")),
        "(root-only, mode 0600)"
    );
    assert_eq!(recovery_saved_note(0, None), "(root-only, mode 0600)");
    assert_eq!(
        recovery_saved_note(1000, Some("alice")),
        "(mode 0600, readable only by alice)"
    );
    assert_eq!(
        recovery_saved_note(1000, None),
        "(mode 0600, readable only by uid 1000)"
    );
}

/// ENOSPC surfacing at the pre-handover sync saves the capture to
/// the recovery dir with the errno text, and fails (exit 1).
#[test]
fn commit_enospc_at_write_falls_back_to_recovered_dir() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::ENOSPC);
    let _override = hold_recovered_override(&recovered_base);
    let error = a.commit().unwrap_err();
    assert!(
        error.contains("No space left on device"),
        "the error carries the ENOSPC text, got: {error}"
    );
    assert!(
        error.contains("capture saved to"),
        "the error names the fallback, got: {error}"
    );
    assert!(!path.exists(), "the requested -o does not exist");
    let files = recovered_files(&recovered_base);
    assert_eq!(files.len(), 1, "one fallback file: {files:?}");
    assert_eq!(
        std::fs::read(recovered_base.join(&files[0])).unwrap(),
        b"{\"ok\":true}"
    );
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// A publish rename refused with EACCES (read-only destination
/// dir) retries once, then saves to the recovery dir and fails.
/// The read-only dir also blocks the temp unlink, so the temp may
/// remain beside the destination; the capture itself is safe in
/// the fallback.
#[test]
fn commit_publish_io_failure_falls_back_to_recovered_dir() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let _override = hold_recovered_override(&recovered_base);
    let error = a.commit().unwrap_err();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        error.contains("capture saved to"),
        "the error names the fallback, got: {error}"
    );
    assert!(!path.exists(), "the requested -o does not exist");
    let files = recovered_files(&recovered_base);
    assert_eq!(files.len(), 1, "one fallback file: {files:?}");
    assert_eq!(
        std::fs::read(recovered_base.join(&files[0])).unwrap(),
        b"{\"ok\":true}"
    );
}

/// A recovery base pre-planted as a symlink is refused: no file is
/// created through it, and the commit reports both errors with
/// `capture lost` (exit 1).
#[test]
fn recovered_dir_refuses_a_symlink() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(&link);
    let error = a.commit().unwrap_err();
    assert!(error.contains("capture lost"), "got: {error}");
    assert!(
        error.contains("also failed"),
        "the error names the fallback failure, got: {error}"
    );
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused symlink"
    );
    assert!(!path.exists(), "the requested -o does not exist");
}

/// A recovery base owned by another user (here the root-owned
/// `/usr`, mode and owner both untrusted) is refused with
/// `capture lost`; nothing is created inside it.
#[test]
fn recovered_dir_refuses_a_foreign_owned_dir() {
    if unsafe { libc::geteuid() } == 0 {
        let _ = crate::sink::try_stderr_line(
            "skipped: needs a non-root caller (the base must be foreign)",
        );
        return;
    }
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(Path::new("/usr"));
    let error = a.commit().unwrap_err();
    assert!(error.contains("capture lost"), "got: {error}");
    assert!(
        error.contains("also failed"),
        "the error names the fallback failure, got: {error}"
    );
    assert!(!path.exists(), "the requested -o does not exist");
}

/// A recovery base with group/other bits (0777 here) is refused
/// with `capture lost`; no fallback file appears in it.
#[test]
fn recovered_dir_refuses_a_permissive_dir() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let base = plant.path().join("p11scope-recovered");
    std::fs::create_dir(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::EIO);
    let _override = hold_recovered_override(&base);
    let error = a.commit().unwrap_err();
    assert!(error.contains("capture lost"), "got: {error}");
    assert!(
        error.contains("also failed"),
        "the error names the fallback failure, got: {error}"
    );
    assert_eq!(
        recovered_files(&base),
        Vec::<String>::new(),
        "no fallback file in the refused dir"
    );
    assert!(!path.exists(), "the requested -o does not exist");
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Both the `-o` commit and the recovery save fail: the error
/// carries both failures with `capture lost` (exit 1), nothing is
/// written to stdout by the commit, and no report exists at `-o`.
#[test]
fn commit_both_fail_reports_both_errors_and_loses_capture() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let plant = private_tempdir();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.fail_sync_with = Some(libc::ENOSPC);
    let _override = hold_recovered_override(&link);
    let error = a.commit().unwrap_err();
    assert!(
        error.contains("No space left on device"),
        "the error carries the -o failure, got: {error}"
    );
    assert!(
        error.contains("also failed"),
        "the error carries the fallback failure, got: {error}"
    );
    assert!(error.contains("capture lost"), "got: {error}");
    assert!(!path.exists(), "the requested -o does not exist");
    assert_eq!(
        recovered_files(&target),
        Vec::<String>::new(),
        "nothing is written through the refused link"
    );
}

/// The pre-capture preflight warns (one advisory stderr line, never
/// a refusal) when the destination filesystem is short on free
/// space. Structural: free space cannot be arranged unprivileged,
/// so the check and its `may not fit` wording are pinned on the
/// source; `create` still returns `Ok` on this path by construction
/// (the warning is printed, not returned).
#[test]
fn create_warns_when_the_destination_may_not_fit() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    let create = production
        .split_once("pub fn create(path: &Path) -> Result<AtomicFile, String>")
        .unwrap()
        .1
        .split_once("pub fn file(")
        .unwrap()
        .0;
    assert!(
        create.contains("fstatvfs") || create.contains("statvfs"),
        "create must check destination free space before the capture"
    );
    assert!(
        create.contains("may not fit"),
        "the advisory warning must say the report may not fit"
    );
}

/// After the capture, no failure path unlinks the temp before a
/// fallback has been tried: the commit routes sync/handover/rename
/// I/O failures to the recovery dir, and names both the fallback
/// save and the terminal loss. Structural companion to the
/// behavioral twins above.
#[test]
fn commit_routes_io_failures_to_the_recovery_dir() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    assert!(
        production.contains("p11scope-recovered"),
        "the commit fallback must target the recovery dir"
    );
    assert!(
        production.contains("capture saved to"),
        "a saved fallback must be announced"
    );
    assert!(
        production.contains("capture lost"),
        "a double failure must say the capture is lost"
    );
    let commit = production
        .split_once("pub fn commit(self)")
        .unwrap()
        .1
        .split_once("fn publish(")
        .unwrap()
        .0;
    assert!(
        !commit.contains("self.temp_file.sync_all().map_err"),
        "the pre-handover sync must not `?`-fail and delete the capture"
    );
}

/// A failed `-o` document write saves the caller's complete bytes
/// to the recovery dir (the temp holds at most a partial write,
/// so the fallback never reads it): typed `SavedToRecovery`, the
/// message names the fallback path, the saved file is `0600`
/// owner-only with the exact bytes, and the partial temp is gone.
#[test]
fn write_failure_saves_bytes_to_recovered_dir() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut a = AtomicFile::create(&path).unwrap();
    a.set_fail_write_with(libc::ENOSPC);
    let error = a.write_document(b"{\"ok\":true}").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    let _override = hold_recovered_override(&recovered_base);
    let failure = a.fail_write_with_recovery(
        b"{\"ok\":true}",
        format!("writing inventory report failed: {error}"),
    );
    assert_eq!(failure.kind(), CommitFailureKind::SavedToRecovery);
    let saved = failure
        .saved_to_recovery()
        .expect("a saved fallback names its path")
        .to_path_buf();
    assert!(
        failure.message().contains("capture saved to"),
        "the message names the fallback, got: {}",
        failure.message()
    );
    assert!(
        failure.message().contains(&saved.display().to_string()),
        "the message names the fallback path, got: {}",
        failure.message()
    );
    assert!(!path.exists(), "the requested -o does not exist");
    assert_eq!(std::fs::read(&saved).unwrap(), b"{\"ok\":true}");
    let metadata = std::fs::metadata(&saved).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}


/// The N2 precondition report names every twin candidate with its
/// in-process probe outcome beside the trusted child's verdict: a fake
/// child that always reports EOPNOTSUPP walks the whole chain, and the
/// loud failure must still show that the probes passed (the hosted
/// divergence shape: probe ok, child refused). The fake binary exits 0
/// so the run reaches the classifier exactly like a real child the
/// filesystem refused, and it uses its own caller tag so its fallback
/// dirs never collide with the concurrently running N2 twins.
#[test]
fn setflags_precondition_names_probe_and_child_outcomes() {
    use std::os::unix::fs::PermissionsExt as _;
    const TAG: &str = "neg-table";
    let dir = scratch("isolation-setflags-neg-table");
    let fake = dir.join("fake-discover-95.sh");
    std::fs::write(
        &fake,
        "#!/bin/sh\necho 'ISOLATION_SETFLAGS=denied(errno=95)' >&2\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let provider = build_isolation_probe(&dir);
    let message =
        match std::panic::catch_unwind(|| qualify_setflags_twins(&fake, &dir, TAG, &provider)) {
            Ok(_) => panic!("a child that always reports EOPNOTSUPP must exhaust the chain"),
            Err(payload) => match payload.downcast_ref::<String>() {
                Some(message) => message.clone(),
                None => panic!("the precondition failure must carry a message"),
            },
        };
    for pinned in [
        "SETFLAGS_TWIN_PRECONDITION_FAILED",
        "probe ok",
        "trusted child",
        "errno=95",
    ] {
        assert!(
            message.contains(pinned),
            "the report must name {pinned}: {message}"
        );
    }
}

/// The trusted-child SETFLAGS classifier: `allowed` runs the fence
/// assertions, a filesystem EOPNOTSUPP advances the twin chain, and a
/// fenced trusted child (EACCES), an unknown marker or a missing marker
/// fails loud. The EOPNOTSUPP marker is the hosted-runner observation;
/// the `allowed` and EACCES shapes are pinned against real children by
/// the N2 test itself every run.
#[test]
fn trusted_setflags_classifier_pins_its_three_outcomes() {
    assert!(matches!(
        classify_trusted_setflags("ISOLATION_SETFLAGS=allowed\n"),
        TrustedSetflags::Allowed
    ));
    assert!(matches!(
        classify_trusted_setflags("ISOLATION_SETFLAGS=denied(errno=95)\n"),
        TrustedSetflags::FsUnsupported
    ));
    assert_eq!(libc::EOPNOTSUPP, 95, "the pinned marker must be EOPNOTSUPP");
    // A fenced trusted child is a real failure, never a fallback.
    assert!(matches!(
        classify_trusted_setflags("ISOLATION_SETFLAGS=denied(errno=13)\n"),
        TrustedSetflags::HardError
    ));
    assert!(matches!(
        classify_trusted_setflags("ISOLATION_SETFLAGS=unknown(no target)\n"),
        TrustedSetflags::HardError
    ));
    assert!(matches!(
        classify_trusted_setflags("ISOLATION_SOCKET=allowed\n"),
        TrustedSetflags::HardError
    ));
}

/// The twin chain advances past a child-rejected candidate in fallback
/// order and terminates: each step resolves a distinct existing dir,
/// and past the last candidate it is None. A path that is not on the
/// chain ends it too (negative control: no revisit, no invention).
#[test]
fn setflags_chain_advances_past_rejected_candidates() {
    let dir = scratch("isolation-setflags-chain");
    let mut attempts = Vec::new();
    // Negative control first: a path off the chain ends it.
    assert!(
        setflags_next_twin_dir(&dir.join("no-such-dir"), &dir, "pin-chain", &mut attempts)
            .is_none(),
        "advancing past an off-chain path must end the chain"
    );
    let mut seen: Vec<std::path::PathBuf> = Vec::new();
    let mut current = dir.clone();
    while let Some(next) = setflags_next_twin_dir(&current, &dir, "pin-chain", &mut attempts) {
        assert!(
            next.path().is_dir(),
            "the next candidate must exist: {}",
            next.path().display()
        );
        assert!(
            !seen.contains(&next.path().to_path_buf()),
            "candidates must not repeat: {}",
            next.path().display()
        );
        seen.push(next.path().to_path_buf());
        current = next.path().to_path_buf();
        // `next` drops here, removing each rejected fallback promptly.
    }
    let tmp = std::env::temp_dir();
    if Path::new("/dev/shm").is_dir() && tmp.is_dir() {
        let shm = scratch_in_path(Path::new("/dev/shm"), "setflags-fallback-pin-chain");
        let tmproot = scratch_in_path(&tmp, "setflags-fallback-pin-chain");
        if shm != tmproot {
            assert_eq!(
                seen,
                vec![shm, tmproot],
                "fallback order must be /dev/shm then the temp dir"
            );
        }
    }
}

/// The N2 twins run where the flag applies: an unusable primary (a path
/// that cannot hold files) selects a working fallback instead of
/// failing, and the fallback really takes the flag.
#[test]
fn setflags_twins_fall_back_when_the_primary_is_unusable() {
    let dir = scratch("isolation-setflags-fallback");
    let missing = dir.join("no-such-dir");
    // Negative control: the setup must genuinely present an unusable
    // primary, or a pass below would be vacuous.
    assert!(
        setflags_probe(&missing).is_err(),
        "the missing primary must fail the probe"
    );
    let twins = setflags_twin_dir(&missing, SELECTION_SETFLAGS_TAG);
    assert_ne!(
        twins.path(),
        missing.as_path(),
        "an unusable primary must select a fallback"
    );
    assert!(
        setflags_probe(twins.path()).is_ok(),
        "the fallback must take the flag: {}",
        twins.path().display()
    );
    let probe_attempts = twins.probe_attempts();
    assert!(
        !probe_attempts.is_empty(),
        "selecting a fallback must record the probe history"
    );
    assert!(
        probe_attempts.iter().any(|row| row.contains("probe ok")),
        "the selected fallback must have passed the probe: {probe_attempts:?}"
    );
    let missing_text = missing.to_string_lossy();
    assert!(
        probe_attempts
            .iter()
            .any(|row| row.contains(missing_text.as_ref())),
        "the history must name the rejected primary: {probe_attempts:?}"
    );
    std::fs::remove_dir_all(twins.path()).unwrap();
}

/// The two `setflags_twin_dir` callers must resolve to distinct fallback
/// dirs, or they race on shared twin files. The tag assert pins the two
/// production tags apart; the live half proves distinct tags actually
/// select distinct dirs (dedicated pin tags, disjoint from both
/// production callers, so this never shares a dir with them).
#[test]
fn setflags_fallback_dirs_are_unique_per_caller() {
    assert_ne!(
        N2_SETFLAGS_TAG, SELECTION_SETFLAGS_TAG,
        "N2 and the selection test must use distinct fallback tags"
    );
    let dir = scratch("isolation-setflags-uniqueness");
    let first = setflags_twin_dir(&dir.join("no-such-first"), "pin-first");
    let second = setflags_twin_dir(&dir.join("no-such-second"), "pin-second");
    assert_ne!(
        first.path(),
        second.path(),
        "distinct tags must select distinct fallback dirs"
    );
    std::fs::remove_dir_all(first.path()).unwrap();
    std::fs::remove_dir_all(second.path()).unwrap();
}

/// A fallback dir is removed when its guard drops, so a panic still cleans
/// the shared dir (Drop runs on panic as well as on normal exit).
#[test]
fn setflags_fallback_dir_is_removed_on_drop() {
    let dir = scratch("isolation-setflags-drop");
    let twins = setflags_twin_dir(&dir.join("no-such-dir"), "pin-drop");
    let path = twins.path().to_path_buf();
    assert!(path.is_dir(), "the fallback must exist before drop");
    drop(twins);
    assert!(!path.exists(), "Drop must remove the fallback dir");
}

/// Whether `dir` lives on btrfs (statfs magic), for the fs-gated cell.
fn dir_is_btrfs(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: statfs writes the whole struct on success.
    let rc = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
    assert_eq!(rc, 0, "statfs {} failed", dir.display());
    // SAFETY: success above initialized it.
    let stat = unsafe { stat.assume_init() };
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    {
        stat.f_type as u64 == BTRFS_SUPER_MAGIC
    }
}

/// The btrfs gate itself: `/proc` and `/sys` are never btrfs, so the
/// detector must say so (portable negative control; the positive side
/// is the subvolume twin running instead of NOT_RUN on btrfs hosts).
#[test]
fn btrfs_gate_rejects_non_btrfs_filesystems() {
    assert!(!dir_is_btrfs(Path::new("/proc")));
    assert!(!dir_is_btrfs(Path::new("/sys")));
}

/// The btrfs subvolume hole: BTRFS_IOC_SUBVOL_CREATE bypasses the
/// Landlock path hooks, so only the seccomp type-byte rule stops it.
/// Trusted creates the subvolume outside -o; isolated fails with EACCES
/// and creates nothing. Ignored by default: it needs scratch on btrfs
/// (via `$P11SCOPE_DISCOVER_BTRFS_SCRATCH` or a btrfs cargo scratch),
/// and elsewhere it reports NOT_RUN instead of passing.
#[test]
#[ignore = "needs btrfs scratch; run by exact selector"]
fn isolation_btrfs_subvolume_outside_the_output_is_denied() {
    let dir = scratch_in(&btrfs_scratch_root(), "isolation-subvol");
    assert!(
        dir_is_btrfs(&dir),
        "NOT_RUN: needs scratch on btrfs for the subvolume twin ({} is not btrfs); \
         set P11SCOPE_DISCOVER_BTRFS_SCRATCH to a btrfs directory or run where \
         CARGO_TARGET_TMPDIR is on btrfs",
        dir.display()
    );
    let provider = build_isolation_probe(&dir);
    let trusted_target = dir.join("sv-trusted");
    let trusted = Command::new(BIN)
        .args(["--module"])
        .arg(&provider)
        .env("ISOLATION_SUBVOL_PATH", &trusted_target)
        .output()
        .unwrap();
    assert_eq!(trusted.status.code(), Some(0), "{trusted:?}");
    let stderr = String::from_utf8_lossy(&trusted.stderr);
    assert!(
        stderr.contains("ISOLATION_SUBVOL=allowed"),
        "trusted must create the subvolume: {stderr}"
    );
    assert!(
        trusted_target.is_dir(),
        "the trusted probe must leave the subvolume behind"
    );
    // Empty subvolumes remove with rmdir; no privilege needed.
    std::fs::remove_dir(&trusted_target).unwrap();
    assert!(
        !trusted_target.exists(),
        "trusted cleanup must remove the subvolume"
    );
    let isolated_target = dir.join("sv-isolated");
    let isolated = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .env("ISOLATION_SUBVOL_PATH", &isolated_target)
        .output()
        .unwrap();
    assert_eq!(isolated.status.code(), Some(0), "{isolated:?}");
    let stderr = String::from_utf8_lossy(&isolated.stderr);
    assert!(
        stderr.contains("ISOLATION_SUBVOL=denied(errno=13)"),
        "subvolume creation was not fenced: {stderr}"
    );
    assert!(
        !isolated_target.exists(),
        "the fenced probe must create nothing"
    );
}

/// N4: prlimit64 on another pid is denied. Reading the parent's
/// RLIMIT_NOFILE succeeds when trusted (the twin proves the call
/// applies) and fails with EACCES under the fence.
#[test]
fn isolation_prlimit_on_the_parent_is_denied() {
    let dir = scratch("isolation-prlimit");
    let provider = build_isolation_probe(&dir);
    let trusted = Command::new(BIN)
        .args(["--module"])
        .arg(&provider)
        .output()
        .unwrap();
    assert_eq!(trusted.status.code(), Some(0), "{trusted:?}");
    let stderr = String::from_utf8_lossy(&trusted.stderr);
    assert!(
        stderr.contains("ISOLATION_PRLIMIT=allowed"),
        "trusted must read the parent's limits: {stderr}"
    );
    let isolated = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .output()
        .unwrap();
    assert_eq!(isolated.status.code(), Some(0), "{isolated:?}");
    let stderr = String::from_utf8_lossy(&isolated.stderr);
    assert!(
        stderr.contains("ISOLATION_PRLIMIT=denied(errno=13)"),
        "prlimit on another pid was not fenced: {stderr}"
    );
}

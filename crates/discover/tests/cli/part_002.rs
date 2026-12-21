
/// An unusable `-o` parent refuses with the contract §3 step-1 shape
/// `isolated profile: output directory <dir> is unusable: <reason>`,
/// before provider load.
#[test]
fn isolation_missing_output_directory_uses_contract_wording() {
    let dir = scratch("isolation-missing-wording");
    let provider = build_isolation_probe(&dir);
    let missing = dir.join("no-such-dir").join("manifest.json");
    let out = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .args(["-o"])
        .arg(&missing)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let parent = missing.parent().unwrap();
    assert!(
        stderr.contains(&format!(
            "isolated profile: output directory {} is unusable:",
            parent.display()
        )),
        "{stderr}"
    );
    assert!(
        !stderr.contains("ISOLATION_"),
        "provider ran before the output refusal: {stderr}"
    );
    assert!(!missing.exists());
}

/// Overwriting an existing file outside the `-o` directory is denied
/// (`WRITE_FILE`), not just creation (`MAKE_REG`). Trusted opens the
/// scratch sibling; the fence denies it with `EACCES` and leaves it
/// untouched.
#[test]
fn isolation_overwrite_of_existing_file_is_denied() {
    let dir = scratch("isolation-overwrite");
    let provider = build_isolation_probe(&dir);
    let sibling = dir.join("isolation-overwrite.tmp");
    std::fs::write(&sibling, b"overwrite probe").unwrap();
    let trusted = Command::new(BIN)
        .args(["--module"])
        .arg(&provider)
        .output()
        .unwrap();
    assert_eq!(trusted.status.code(), Some(0), "{trusted:?}");
    let stderr = String::from_utf8_lossy(&trusted.stderr);
    assert!(
        stderr.contains("ISOLATION_OVERWRITE=allowed"),
        "trusted must open the scratch sibling: {stderr}"
    );
    let isolated = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .output()
        .unwrap();
    assert_eq!(isolated.status.code(), Some(0), "{isolated:?}");
    let stderr = String::from_utf8_lossy(&isolated.stderr);
    assert!(
        stderr.contains("ISOLATION_OVERWRITE=denied(errno=13)"),
        "overwrite was not fenced: {stderr}"
    );
    assert_eq!(
        std::fs::read(&sibling).unwrap(),
        b"overwrite probe",
        "the probe must not modify the scratch sibling"
    );
    std::fs::remove_file(&sibling).unwrap();
}

/// io_uring socket/connect syscalls never hit the seccomp network checks,
/// so the ring setup itself must be denied: the constructor's probe fails
/// with `EACCES` under the fence. Trusted proves the probe exercises a
/// working `io_uring_setup` on this host.
#[test]
fn isolation_io_uring_setup_is_denied() {
    let dir = scratch("isolation-uring");
    let provider = build_isolation_probe(&dir);
    let trusted = Command::new(BIN)
        .args(["--module"])
        .arg(&provider)
        .output()
        .unwrap();
    assert_eq!(trusted.status.code(), Some(0), "{trusted:?}");
    let stderr = String::from_utf8_lossy(&trusted.stderr);
    assert!(
        stderr.contains("ISOLATION_URING_SETUP=allowed"),
        "the probe must exercise a working io_uring_setup: {stderr}"
    );
    let isolated = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .output()
        .unwrap();
    assert_eq!(isolated.status.code(), Some(0), "{isolated:?}");
    let stderr = String::from_utf8_lossy(&isolated.stderr);
    assert!(
        stderr.contains("ISOLATION_URING_SETUP=denied(errno=13)"),
        "io_uring_setup was not fenced: {stderr}"
    );
}

/// Landlock cannot restrict chmod, so the seccomp denylist must: the
/// constructor's chmod of a test-owned file outside the output fails with
/// `EACCES` under the fence and the mode is untouched. Trusted proves the
/// probe changes the mode when unfenced.
#[test]
fn isolation_chmod_outside_the_output_is_denied() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = scratch("isolation-chmod");
    let provider = build_isolation_probe(&dir);
    let trusted_target = dir.join("chmod-trusted.tmp");
    let isolated_target = dir.join("chmod-isolated.tmp");
    std::fs::write(&trusted_target, b"chmod probe").unwrap();
    std::fs::write(&isolated_target, b"chmod probe").unwrap();
    std::fs::set_permissions(&trusted_target, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&isolated_target, std::fs::Permissions::from_mode(0o600)).unwrap();
    let trusted = Command::new(BIN)
        .args(["--module"])
        .arg(&provider)
        .env("ISOLATION_CHMOD_PATH", &trusted_target)
        .output()
        .unwrap();
    assert_eq!(trusted.status.code(), Some(0), "{trusted:?}");
    let stderr = String::from_utf8_lossy(&trusted.stderr);
    assert!(
        stderr.contains("ISOLATION_CHMOD=allowed"),
        "trusted must chmod the scratch file: {stderr}"
    );
    assert_eq!(
        std::fs::metadata(&trusted_target)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o666,
        "the trusted probe must change the mode"
    );
    let isolated = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .env("ISOLATION_CHMOD_PATH", &isolated_target)
        .output()
        .unwrap();
    assert_eq!(isolated.status.code(), Some(0), "{isolated:?}");
    let stderr = String::from_utf8_lossy(&isolated.stderr);
    assert!(
        stderr.contains("ISOLATION_CHMOD=denied(errno=13)"),
        "chmod was not fenced: {stderr}"
    );
    assert_eq!(
        std::fs::metadata(&isolated_target)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "the fenced probe must not change the mode"
    );
    assert_eq!(
        std::fs::read(&isolated_target).unwrap(),
        b"chmod probe",
        "the fenced probe must not modify the scratch file"
    );
}

/// AF_UNIX creation stays allowed for the loader, but connecting to a
/// live test listener and `execve` of /bin/true in a child are both
/// denied with `EACCES` under the fence. Trusted proves both probes
/// succeed when unfenced.
#[test]
fn isolation_unix_connect_and_execve_are_denied() {
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = scratch("isolation-unixexec");
    let provider = build_isolation_probe(&dir);
    // The listener lives directly under TMPDIR: the cargo scratch nesting
    // blows past SUN_LEN (108 bytes).
    let socket = std::env::temp_dir().join(format!("p11scope-iso-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    // The listener stays open for both runs; the acceptor drains any
    // unexpected allowed connect so it never blocks the suite.
    let done = Arc::new(AtomicBool::new(false));
    let acceptor = std::thread::spawn({
        let done = done.clone();
        move || {
            while !done.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((connection, _)) => drop(connection),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        }
    });
    let run = |extra: &[&str]| {
        let mut args: Vec<&std::ffi::OsStr> = extra.iter().map(std::ffi::OsStr::new).collect();
        args.push(std::ffi::OsStr::new("--module"));
        args.push(provider.as_os_str());
        Command::new(BIN)
            .args(&args)
            .env("ISOLATION_UNIX_PATH", &socket)
            .output()
            .unwrap()
    };
    let trusted = run(&[]);
    assert_eq!(trusted.status.code(), Some(0), "{trusted:?}");
    let stderr = String::from_utf8_lossy(&trusted.stderr);
    assert!(
        stderr.contains("ISOLATION_UNIX_CONNECT=allowed"),
        "trusted must connect to the listener: {stderr}"
    );
    assert!(
        stderr.contains("ISOLATION_EXECVE=allowed"),
        "trusted must exec /bin/true in the child: {stderr}"
    );
    let isolated = run(&["--isolation", "isolated"]);
    assert_eq!(isolated.status.code(), Some(0), "{isolated:?}");
    let stderr = String::from_utf8_lossy(&isolated.stderr);
    assert!(
        stderr.contains("ISOLATION_UNIX_CONNECT=denied(errno=13)"),
        "AF_UNIX connect was not fenced: {stderr}"
    );
    assert!(
        stderr.contains("ISOLATION_EXECVE=denied(errno=13)"),
        "execve was not fenced: {stderr}"
    );
    done.store(true, Ordering::Relaxed);
    acceptor.join().unwrap();
    std::fs::remove_file(&socket).unwrap();
}

/// Landlock path rules grant a whole subtree, so a `-o` parent that is
/// not empty (or holding only the target name) refuses before provider
/// load: no constructor marker may appear and the planted victim beneath
/// the directory keeps its bytes.
#[test]
fn isolation_nonempty_output_directory_is_refused_before_provider_load() {
    let dir = scratch("isolation-nonempty");
    let provider = build_isolation_probe(&dir);
    let out = dir.join("out");
    let sub = out.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let victim = sub.join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    let outfile = out.join("manifest.json");
    let refused = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .args(["-o"])
        .arg(&outfile)
        .env("ISOLATION_SUBTREE_PATH", &victim)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("not empty; use a dedicated directory"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("ISOLATION_"),
        "provider ran before the output refusal: {stderr}"
    );
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"keep",
        "a refusal must not let the provider near the victim"
    );
    assert!(!outfile.exists(), "a refusal must not create a manifest");
}

/// Terminal-input-injection ioctls are denied under the fence: on the
/// non-terminal probe fd the calls reach the kernel as `ENOTTY` when
/// trusted, while the fence denies them with `EACCES` first.
#[test]
fn isolation_terminal_injection_ioctls_are_denied() {
    let dir = scratch("isolation-tioc");
    let provider = build_isolation_probe(&dir);
    let trusted = Command::new(BIN)
        .args(["--module"])
        .arg(&provider)
        .output()
        .unwrap();
    assert_eq!(trusted.status.code(), Some(0), "{trusted:?}");
    let stderr = String::from_utf8_lossy(&trusted.stderr);
    assert!(
        stderr.contains("ISOLATION_TIOCSTI=denied(errno=25)"),
        "trusted must reach the kernel as ENOTTY: {stderr}"
    );
    assert!(
        stderr.contains("ISOLATION_TIOCLINUX=denied(errno=25)"),
        "trusted must reach the kernel as ENOTTY: {stderr}"
    );
    let isolated = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .output()
        .unwrap();
    assert_eq!(isolated.status.code(), Some(0), "{isolated:?}");
    let stderr = String::from_utf8_lossy(&isolated.stderr);
    assert!(
        stderr.contains("ISOLATION_TIOCSTI=denied(errno=13)"),
        "TIOCSTI was not fenced: {stderr}"
    );
    assert!(
        stderr.contains("ISOLATION_TIOCLINUX=denied(errno=13)"),
        "TIOCLINUX was not fenced: {stderr}"
    );
}

/// `--help` names the isolated profile's residuals beside the fence:
/// the provider still runs as the operator's uid with the operator's
/// environment and readable files.
#[test]
fn help_names_the_isolated_residuals() {
    let out = Command::new(BIN).arg("--help").output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let fenced = stdout
        .split("\n\n")
        .find(|p| p.contains("additionally fences"))
        .expect("one isolated paragraph");
    for word in ["uid", "environment", "readable"] {
        assert!(
            fenced.contains(word),
            "the isolated paragraph must name the {word} residual: {fenced:?}"
        );
    }
}

/// The dedicated-directory rule keeps the rename-over case working: a
/// `-o` parent holding only the target name is accepted and the stale
/// file is replaced with a private manifest.
#[test]
fn isolation_output_directory_holding_only_the_target_is_accepted() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = scratch("isolation-only-target");
    let provider = build_isolation_probe(&dir);
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let outfile = out.join("manifest.json");
    std::fs::write(&outfile, b"stale").unwrap();
    std::fs::set_permissions(&outfile, std::fs::Permissions::from_mode(0o644)).unwrap();
    let run = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .args(["-o"])
        .arg(&outfile)
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    let m: p11scope_discover::manifest::Manifest =
        serde_json::from_slice(&std::fs::read(&outfile).unwrap()).unwrap();
    assert_eq!(m.schema, "p11scope-manifest/5");
    assert_eq!(
        std::fs::metadata(&outfile).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(litter(&out), Vec::<String>::new());
}

/// N1: the target-name exception holds only for a single-link regular
/// file. A directory at the target name refuses before provider load:
/// no constructor marker, the victim beneath it keeps its bytes, and no
/// manifest or planted file appears.
#[test]
fn isolation_target_name_holding_a_directory_is_refused() {
    let dir = scratch("isolation-target-dir");
    let provider = build_isolation_probe(&dir);
    let out = dir.join("out");
    let target = out.join("manifest.json");
    std::fs::create_dir_all(&target).unwrap();
    let victim = target.join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    let refused = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .args(["-o"])
        .arg(&target)
        .env("ISOLATION_SUBTREE_PATH", &victim)
        .env("ISOLATION_NOTRUNC_PATH", &victim)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("not empty; use a dedicated directory"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("ISOLATION_"),
        "provider ran before the output refusal: {stderr}"
    );
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"keep",
        "a refusal must not let the provider near the victim"
    );
    assert!(
        std::fs::read_dir(&target).unwrap().count() == 1,
        "a refusal must plant nothing beneath the target"
    );
}

/// N1: a hard link at the target name refuses before provider load: the
/// outside inode keeps its bytes (the fence would otherwise grant the
/// shared inode through the writable subtree).
#[test]
fn isolation_target_name_holding_a_hard_link_is_refused() {
    let dir = scratch("isolation-target-nlink");
    let provider = build_isolation_probe(&dir);
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let outside = dir.join("outside.txt");
    std::fs::write(&outside, b"outside-keep").unwrap();
    let target = out.join("manifest.json");
    std::fs::hard_link(&outside, &target).unwrap();
    let refused = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .args(["-o"])
        .arg(&target)
        .env("ISOLATION_SUBTREE_PATH", &target)
        .env("ISOLATION_NOTRUNC_PATH", &target)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("not empty; use a dedicated directory"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("ISOLATION_"),
        "provider ran before the output refusal: {stderr}"
    );
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        b"outside-keep",
        "a refusal must not let the provider near the linked inode"
    );
}

/// Read the inode flags of a test-owned file via FS_IOC_GETFLAGS.
fn inode_flags(path: &Path) -> i32 {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    // `libc::Ioctl` is the request parameter's own type (c_int on musl,
    // c_ulong on glibc); the `as` cast keeps the identical bit pattern.
    const FS_IOC_GETFLAGS: libc::Ioctl = 0x8008_6601_u32 as libc::Ioctl;
    let raw = CString::new(path.as_os_str().as_bytes()).unwrap();
    let fd = unsafe { libc::open(raw.as_ptr(), libc::O_RDONLY) };
    assert!(fd >= 0, "cannot open {} for flags", path.display());
    let mut flags: i32 = 0;
    let ret = unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS, &mut flags) };
    unsafe { libc::close(fd) };
    assert_eq!(ret, 0, "FS_IOC_GETFLAGS failed on {}", path.display());
    flags
}

/// Probe whether `dir` can host the N2 twins: a fresh file there must
/// take FS_NODUMP_FL via FS_IOC_SETFLAGS and show it back via
/// FS_IOC_GETFLAGS. Returns the reason (write/open/ioctl errno) when it
/// cannot, so the caller can try the next candidate instead of failing.
fn setflags_probe(dir: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    // `libc::Ioctl` is the request parameter's own type (c_int on musl,
    // c_ulong on glibc); the `as` cast keeps the identical bit pattern.
    const FS_IOC_GETFLAGS: libc::Ioctl = 0x8008_6601_u32 as libc::Ioctl;
    const FS_IOC_SETFLAGS: libc::Ioctl = 0x4008_6602_u32 as libc::Ioctl;
    const FS_NODUMP_FL: i32 = 0x40;
    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }
    static PROBE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let probe = dir.join(format!(
        "setflags-probe-{}-{}.tmp",
        std::process::id(),
        PROBE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    if let Err(error) = std::fs::write(&probe, b"setflags probe") {
        return Err(format!("cannot write the probe file: {error}"));
    }
    let raw = CString::new(probe.as_os_str().as_bytes()).unwrap();
    // SAFETY: the fd is open from here until the close below; both ioctls
    // take a pointer to an int-sized flag word.
    let outcome = unsafe {
        let fd = libc::open(raw.as_ptr(), libc::O_RDONLY);
        if fd < 0 {
            Err(format!("probe open failed with errno={}", errno()))
        } else {
            let mut flags: i32 = 0;
            let result = if libc::ioctl(fd, FS_IOC_GETFLAGS, &mut flags) != 0 {
                Err(format!("GETFLAGS failed with errno={}", errno()))
            } else if flags & FS_NODUMP_FL != 0 {
                Err("a fresh probe file already has NODUMP".to_string())
            } else {
                let set: i32 = FS_NODUMP_FL;
                if libc::ioctl(fd, FS_IOC_SETFLAGS, &set) != 0 {
                    Err(format!("SETFLAGS failed with errno={}", errno()))
                } else {
                    let mut back: i32 = 0;
                    if libc::ioctl(fd, FS_IOC_GETFLAGS, &mut back) != 0 {
                        Err(format!("flag reread failed with errno={}", errno()))
                    } else if back & FS_NODUMP_FL == 0 {
                        Err("SETFLAGS succeeded but NODUMP is missing".to_string())
                    } else {
                        Ok(())
                    }
                }
            };
            libc::close(fd);
            result
        }
    };
    let _ = std::fs::remove_file(&probe);
    outcome
}

/// Filesystem identity of `dir` for the loud N2 precondition failure: a
/// short name for the known scratch filesystems, else the statfs magic
/// in hex (unambiguous, with no table to keep complete).
fn dir_fstype_name(dir: &Path) -> String {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: statfs writes the whole struct on success.
    if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return format!(
            "statfs errno={}",
            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        );
    }
    // SAFETY: success above initialized it.
    let stat = unsafe { stat.assume_init() };
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    let magic = stat.f_type as u64;
    let name = match magic {
        0xef53 => "ext2/3/4",
        0x0102_1994 => "tmpfs",
        0x9123_683e => "btrfs",
        0x794c_7630 => "overlayfs",
        0x5846_5342 => "xfs",
        _ => return format!("statfs magic 0x{magic:x}"),
    };
    name.to_string()
}

/// Caller tags for [`setflags_twin_dir`]: each caller needs its own tag
/// so concurrent fallbacks land in distinct pid-tagged dirs instead of
/// racing on one shared `setflags-fallback` dir.
const N2_SETFLAGS_TAG: &str = "n2";
const SELECTION_SETFLAGS_TAG: &str = "selection";

/// Owned N2 twin directory: a fallback dir is removed on drop, so a panic
/// still cleans the shared dir; the test's own scratch dir is borrowed
/// and left in place.
struct SetflagsTwinDir {
    path: std::path::PathBuf,
    fallback: bool,
    /// In-process probe outcome per twin candidate tried while selecting
    /// this dir (rejected candidates with their reason, then the winner
    /// with its `probe ok` row), so a later trusted-child failure can
    /// report what the probes saw beside what the child saw. Guards
    /// created while advancing past a child-rejected candidate carry no
    /// rows; the caller keeps the seeded rows for the whole chain.
    probe_attempts: Vec<String>,
}

impl SetflagsTwinDir {
    fn path(&self) -> &Path {
        &self.path
    }

    fn is_fallback(&self) -> bool {
        self.fallback
    }

    fn probe_attempts(&self) -> &[String] {
        &self.probe_attempts
    }
}

impl Drop for SetflagsTwinDir {
    fn drop(&mut self) {
        if self.fallback {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Directory that holds the N2 twin files: the test's own scratch
/// directory when its filesystem applies FS_IOC_SETFLAGS, else a fresh
/// pid-tagged directory on a tmpfs fallback (`/dev/shm`, then the
/// process temp directory), named per caller `tag` so concurrent callers
/// never share one dir. Some hosted runners return EOPNOTSUPP for
/// SETFLAGS on the cargo scratch disk; the fence assertions do not
/// depend on the directory (the isolated run carries no `-o` at all),
/// so the twins move while the positive stays a positive. Panics with
/// the named reason SETFLAGS_TWIN_PRECONDITION_FAILED, listing every
/// candidate with its filesystem and probe error, when no candidate
/// applies the flag. The returned guard removes a fallback dir on drop
/// (panic-safe); the scratch dir is borrowed and left in place. The
/// guard also carries every probe row (rejected candidates with their
/// reason, then the winner with its `probe ok` row) so a later
/// trusted-child failure reports probe and child outcomes together.
fn setflags_twin_dir(scratch: &Path, tag: &str) -> SetflagsTwinDir {
    let mut attempts = Vec::new();
    if let Err(reason) = setflags_probe(scratch) {
        attempts.push(format!(
            "{} [{}]: probe {reason}",
            scratch.display(),
            dir_fstype_name(scratch)
        ));
        for root in [Path::new("/dev/shm"), &std::env::temp_dir()] {
            if !root.is_dir() {
                attempts.push(format!("{}: not a usable directory", root.display()));
                continue;
            }
            let dir = scratch_in(root, &format!("setflags-fallback-{tag}"));
            match setflags_probe(&dir) {
                Ok(()) => {
                    attempts.push(format!(
                        "{} [{}]: probe ok",
                        dir.display(),
                        dir_fstype_name(&dir)
                    ));
                    return SetflagsTwinDir {
                        path: dir,
                        fallback: true,
                        probe_attempts: attempts,
                    };
                }
                Err(reason) => {
                    attempts.push(format!(
                        "{} [{}]: probe {reason}",
                        dir.display(),
                        dir_fstype_name(&dir)
                    ));
                    let _ = std::fs::remove_dir_all(&dir);
                }
            }
        }
        panic!(
            "SETFLAGS_TWIN_PRECONDITION_FAILED: no twin directory applies FS_IOC_SETFLAGS: {}",
            attempts.join("; ")
        );
    }
    attempts.push(format!(
        "{} [{}]: probe ok",
        scratch.display(),
        dir_fstype_name(scratch)
    ));
    SetflagsTwinDir {
        path: scratch.to_path_buf(),
        fallback: false,
        probe_attempts: attempts,
    }
}

/// Trusted-child SETFLAGS verdict for one twin dir: the flag applied
/// (run the fence assertions there), the filesystem cannot take the
/// flag for the child (EOPNOTSUPP: try the next twin candidate), or
/// anything else (a real error that fails loud, never falls back).
enum TrustedSetflags {
    Allowed,
    FsUnsupported,
    HardError,
}

/// Classify the trusted child's SETFLAGS marker. Only a filesystem
/// EOPNOTSUPP advances the twin chain: a fenced trusted child
/// (EACCES), an unknown marker or a missing marker is a hard failure.
/// The EOPNOTSUPP shape is the hosted-runner observation (the child
/// reports the numeric errno, as the fence pins prove for EACCES).
fn classify_trusted_setflags(stderr: &str) -> TrustedSetflags {
    if stderr.contains("ISOLATION_SETFLAGS=allowed") {
        TrustedSetflags::Allowed
    } else if stderr.contains(&format!(
        "ISOLATION_SETFLAGS=denied(errno={})",
        libc::EOPNOTSUPP
    )) {
        TrustedSetflags::FsUnsupported
    } else {
        TrustedSetflags::HardError
    }
}

/// The twin candidate after `current` in N2 fallback order (the test's
/// own scratch dir, then a fresh pid-tagged dir under `/dev/shm`, then
/// under the process temp dir): `None` when `current` is the last
/// candidate. Fallback dirs are created on demand with the same
/// `setflags-fallback-{tag}` naming as [`setflags_twin_dir`]; the
/// returned guard removes a fallback dir on drop. Roots that are not
/// usable directories are skipped with a recorded attempt. There is no
/// in-process flag probe here: the trusted child qualifies each
/// candidate on its own twin file, so the probe and the asserted child
/// run observe the identical file location and kind.
fn setflags_next_twin_dir(
    current: &Path,
    scratch: &Path,
    tag: &str,
    attempts: &mut Vec<String>,
) -> Option<SetflagsTwinDir> {
    let tmp = std::env::temp_dir();
    // Each entry is the candidate dir plus its fallback root (none for
    // the borrowed scratch dir).
    let mut chain: Vec<(std::path::PathBuf, Option<std::path::PathBuf>)> =
        vec![(scratch.to_path_buf(), None)];
    for root in [Path::new("/dev/shm"), tmp.as_path()] {
        if !root.is_dir() {
            attempts.push(format!("{}: not a usable directory", root.display()));
            continue;
        }
        chain.push((
            scratch_in_path(root, &format!("setflags-fallback-{tag}")),
            Some(root.to_path_buf()),
        ));
    }
    // Advance past every position holding `current` (two roots can
    // resolve to the same dir); the next distinct dir wins.
    let mut seen_current = false;
    for (dir, root) in chain {
        if dir.as_path() == current {
            seen_current = true;
            continue;
        }
        if !seen_current {
            continue;
        }
        match root {
            Some(root) => {
                let made = scratch_in(&root, &format!("setflags-fallback-{tag}"));
                debug_assert_eq!(made, dir);
                return Some(SetflagsTwinDir {
                    path: made,
                    fallback: true,
                    probe_attempts: Vec::new(),
                });
            }
            None => {
                return Some(SetflagsTwinDir {
                    path: dir,
                    fallback: false,
                    probe_attempts: Vec::new(),
                });
            }
        }
    }
    None
}

/// Trusted-child qualification of the N2 twin directory: the twin
/// files live on the first candidate whose in-process probe passed,
/// and the trusted child must set the flag there before the fence
/// assertions run. A child EOPNOTSUPP advances to the next twin
/// candidate; any other child outcome fails loud. `bin` is the helper
/// under test as a path so the precondition-table test can drive the
/// chain with a fake child without touching the real helper. `provider`
/// is the isolation probe fixture every trusted child loads. Returns
/// the selected twin dir guard with the trusted and isolated paths.
fn qualify_setflags_twins(
    bin: &Path,
    dir: &Path,
    tag: &str,
    provider: &Path,
) -> (SetflagsTwinDir, std::path::PathBuf, std::path::PathBuf) {
    const FS_NODUMP_FL: i32 = 0x40;
    let mut twins = setflags_twin_dir(dir, tag);
    // Seed the loud failure with what the in-process probes saw, so a
    // child that disagrees with its probe still reports both sides.
    let mut attempts: Vec<String> = twins.probe_attempts().to_vec();
    loop {
        let trusted_target = twins.path().join("setflags-trusted.tmp");
        let isolated_target = twins.path().join("setflags-isolated.tmp");
        std::fs::write(&trusted_target, b"setflags probe").unwrap();
        std::fs::write(&isolated_target, b"setflags probe").unwrap();
        assert_eq!(
            inode_flags(&trusted_target) & FS_NODUMP_FL,
            0,
            "fresh files must start without NODUMP"
        );
        let trusted = Command::new(bin)
            .args(["--module"])
            .arg(provider)
            .env("ISOLATION_SETFLAGS_PATH", &trusted_target)
            .output()
            .unwrap();
        assert_eq!(trusted.status.code(), Some(0), "{trusted:?}");
        let stderr = String::from_utf8_lossy(&trusted.stderr);
        match classify_trusted_setflags(&stderr) {
            TrustedSetflags::Allowed => break (twins, trusted_target, isolated_target),
            TrustedSetflags::FsUnsupported => {
                attempts.push(format!(
                    "{} [{}]: trusted child ISOLATION_SETFLAGS=denied(errno={})",
                    twins.path().display(),
                    dir_fstype_name(twins.path()),
                    libc::EOPNOTSUPP
                ));
                match setflags_next_twin_dir(twins.path(), dir, tag, &mut attempts) {
                    Some(next) => {
                        twins = next;
                    }
                    None => panic!(
                        "SETFLAGS_TWIN_PRECONDITION_FAILED: no twin directory takes FS_IOC_SETFLAGS for the child: {}",
                        attempts.join("; ")
                    ),
                }
            }
            TrustedSetflags::HardError => {
                panic!("trusted must set the flag: {stderr}");
            }
        }
    }
}

/// N2: inode-attribute change outside -o is denied. The constructor's
/// FS_IOC_SETFLAGS from an O_RDONLY fd sets FS_NODUMP_FL when trusted
/// (twin proves the probe applies) and fails with EACCES under the fence
/// with the flags and bytes untouched. The twin files live on the first
/// candidate that takes the flag for the child (cargo scratch, then a
/// tmpfs fallback), since some hosted runners return EOPNOTSUPP on the
/// scratch disk; a candidate whose in-process probe passed but whose
/// trusted child still reports EOPNOTSUPP is skipped the same way.
/// Anything but `allowed` or a filesystem EOPNOTSUPP from the trusted
/// child fails loud: a fenced trusted child is never a fallback.
#[test]
fn isolation_setflags_outside_the_output_is_denied() {
    const FS_NODUMP_FL: i32 = 0x40;
    let dir = scratch("isolation-setflags");
    let provider = build_isolation_probe(&dir);
    let (twins, trusted_target, isolated_target) =
        qualify_setflags_twins(Path::new(BIN), &dir, N2_SETFLAGS_TAG, &provider);
    assert_ne!(
        inode_flags(&trusted_target) & FS_NODUMP_FL,
        0,
        "the trusted probe must apply FS_NODUMP_FL"
    );
    let isolated = Command::new(BIN)
        .args(["--isolation", "isolated", "--module"])
        .arg(&provider)
        .env("ISOLATION_SETFLAGS_PATH", &isolated_target)
        .output()
        .unwrap();
    assert_eq!(isolated.status.code(), Some(0), "{isolated:?}");
    let stderr = String::from_utf8_lossy(&isolated.stderr);
    assert!(
        stderr.contains("ISOLATION_SETFLAGS=denied(errno=13)"),
        "SETFLAGS was not fenced: {stderr}"
    );
    assert_eq!(
        inode_flags(&isolated_target) & FS_NODUMP_FL,
        0,
        "the fenced probe must not change the flags"
    );
    assert_eq!(
        std::fs::read(&isolated_target).unwrap(),
        b"setflags probe",
        "the fenced probe must not modify the scratch file"
    );
    if twins.is_fallback() {
        std::fs::remove_dir_all(twins.path()).unwrap();
    }
}

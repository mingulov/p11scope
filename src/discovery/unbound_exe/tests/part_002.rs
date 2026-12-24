
/// Device-mapper twin: the maps `fd:01` pair decodes to the raw
/// kernel `s_dev` word, not the userspace `makedev` layout.
#[test]
fn maps_parser_decodes_dm_device_like_the_kernel() {
    let maps = "00400000-00401000 r--p 00000000 fd:01 99 /bin/x\n";
    assert_eq!(
        maps_identity_at(maps.as_bytes(), 0x0040_0000),
        Some(((0xfdu64 << 20) | 1, 99))
    );
}

/// Overlay twin: a big minor (`00:14d`) decodes to the raw kernel
/// `s_dev` word, not the userspace `makedev` layout.
#[test]
fn maps_parser_decodes_big_overlay_minor_like_the_kernel() {
    let maps = "00400000-00401000 r--p 00000000 00:14d 99 /bin/x\n";
    assert_eq!(maps_identity_at(maps.as_bytes(), 0x0040_0000), Some((0x14d, 99)));
}

/// Another mapped file whose path is not UTF-8 does not stop the lookup
/// of our own page.
#[test]
fn maps_parser_reads_past_a_path_that_is_not_utf8() {
    let maps = b"00300000-00301000 r--p 00000000 08:01 7 /opt/\xff\n\
                 00400000-00401000 r--p 00000000 fd:01 99 /bin/x\n";
    assert_eq!(
        maps_identity_at(maps, 0x0040_0000),
        Some(((0xfdu64 << 20) | 1, 99))
    );
}

/// The probe never follows a final-component symlink: a link to a
/// regular file is refused, so a link swapped in under a
/// user-writable dir can never redirect the probe at another file.
#[test]
fn maps_probe_refuses_symlinks_without_following() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("tool");
    std::fs::write(&target, b"tool").unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(real_maps_identity(link.to_str().unwrap()), None);
}

/// The probe never opens the device behind a symlink: a link to
/// `/dev/zero` fails closed without touching the device.
#[test]
fn maps_probe_refuses_a_symlink_to_a_device() {
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("device");
    std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
    assert_eq!(real_maps_identity(link.to_str().unwrap()), None);
}

/// The probe never blocks on a FIFO: a writerless FIFO fails
/// closed instead of hanging the root observer forever.
#[test]
fn maps_probe_never_blocks_on_a_fifo() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo");
    let raw = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: a fresh private path, mode 0600.
    assert_eq!(
        unsafe { libc::mkfifo(raw.as_ptr(), 0o600) },
        0,
        "the fifo stages"
    );
    let path = fifo.to_str().unwrap().to_string();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(real_maps_identity(&path));
    });
    let answer = done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the probe must not block on a fifo");
    assert_eq!(answer, None);
}

/// Source (a): opening `/proc/<pid>/exe` itself names the same
/// identity as probing the resolved target.
#[test]
fn proc_exe_link_agrees_with_the_resolved_target() {
    let pid = std::process::id();
    let proc_exe = format!("/proc/{pid}/exe");
    let link = std::fs::read_link(&proc_exe).unwrap();
    let link_text = link.to_string_lossy().into_owned();
    let via_link = real_maps_identity_proc_exe_link(&proc_exe).expect("our own exe opens");
    let via_target = real_maps_identity(&link_text).expect("our own exe maps");
    assert_eq!(via_link, via_target);
}

/// Source (a): only `/proc/<digits>/exe` resolves here — every
/// other shape, however mappable, is refused.
#[test]
fn proc_exe_link_refuses_non_proc_paths() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, b"tool").unwrap();
    let path_text = path.to_string_lossy().into_owned();
    assert!(
        real_maps_identity(&path_text).is_some(),
        "the staged tool maps"
    );
    assert_eq!(real_maps_identity_proc_exe_link(&path_text), None);
    assert_eq!(real_maps_identity_proc_exe_link("/proc/self/exe"), None);
    assert_eq!(real_maps_identity_proc_exe_link("/proc//exe"), None);
}

/// Create one btrfs subvolume under `parent` through the raw
/// ioctl (no `btrfs` CLI at runtime), like the D4 cells.
fn create_btrfs_subvolume(parent: &Path, name: &str) {
    use std::os::fd::AsRawFd as _;
    #[repr(C)]
    struct VolArgs {
        fd: i64,
        name: [u8; 4088],
    }
    // musl `ioctl` takes a c_int request, glibc a c_ulong one; the
    // number fits both.
    #[cfg(target_env = "musl")]
    const BTRFS_IOC_SUBVOL_CREATE: libc::c_int = 0x5000_940e;
    #[cfg(not(target_env = "musl"))]
    const BTRFS_IOC_SUBVOL_CREATE: libc::c_ulong = 0x5000_940e;
    let dir = std::fs::File::open(parent).unwrap();
    let mut args = VolArgs {
        fd: 0,
        name: [0; 4088],
    };
    args.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: a valid directory fd and a NUL-terminated name in a
    // correctly sized btrfs_ioctl_vol_args.
    let rc = unsafe { libc::ioctl(dir.as_raw_fd(), BTRFS_IOC_SUBVOL_CREATE, &args) };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
}

/// Live subvolume twins on btrfs: the same payload written to two
/// fresh subvolumes shares the kernel `(s_dev, ino)` pair while
/// stat reports two subvolume devices (the file-identity audit
/// shape). Two teacher spellings for that pair resolve to a
/// shown path that stays marked ambiguous with both candidates.
/// Root lane with TMPDIR on btrfs (the runner provisions a loop
/// mount for the group); the fixture subvolumes live and die on
/// that disposable mount.
#[test]
#[ignore = "privileged: btrfs subvolume twins resolve ambiguous (root, btrfs TMPDIR)"]
fn privileged_btrfs_subvolume_collision_resolves_ambiguous() {
    // SAFETY: reading the effective uid has no preconditions.
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run as root in the btrfs campaign lane"
    );
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_parent = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path and writable statfs buffer, read only on success.
    assert_eq!(
        unsafe { libc::statfs(c_parent.as_ptr(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: initialized by the successful statfs above.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    let magic = unsafe { stat.assume_init().f_type } as u64 & 0xffff_ffff;
    assert_eq!(magic, 0x9123_683e, "actual fixture TMPDIR must be Btrfs");
    create_btrfs_subvolume(parent, "a");
    create_btrfs_subvolume(parent, "b");
    let a_path = parent.join("a/tool");
    let b_path = parent.join("b/tool");
    std::fs::write(&a_path, vec![0x7fu8; 4096]).unwrap();
    std::fs::write(&b_path, vec![0x7fu8; 4096]).unwrap();
    let a_text = a_path.to_string_lossy().into_owned();
    let b_text = b_path.to_string_lossy().into_owned();
    let pair_a = real_maps_identity(&a_text).expect("twin A maps");
    let pair_b = real_maps_identity(&b_text).expect("twin B maps");
    assert_eq!(pair_a, pair_b, "subvolume twins share the kernel pair");
    let meta_a = std::fs::metadata(&a_path).unwrap();
    let meta_b = std::fs::metadata(&b_path).unwrap();
    assert_eq!(meta_a.ino(), meta_b.ino(), "twins share the inode number");
    assert_ne!(
        meta_a.dev(),
        meta_b.dev(),
        "twins live on two subvolume devices"
    );
    let mut by_identity = HashMap::new();
    by_identity.insert(pair_a, a_text.clone());
    let mut all = HashMap::new();
    all.insert(pair_a, vec![a_text.clone(), b_text.clone()]);
    let scan = ScanLearned {
        by_identity: &by_identity,
        verify: Box::new(real_maps_identity),
        all_by_identity: Some(&all),
    };
    let mut resolver = ExeResolver::new();
    resolver.set_index_dirs(Vec::new());
    let proc = ScriptedProc::dead();
    let exe = resolver.resolve(
        7,
        pair_a.0,
        pair_a.1,
        2_000_000_000,
        &proc.reads(true, Some(3_000_000_000), Some(3_000_000_000)),
        &scan,
    );
    assert_eq!(exe.resolution, ExeResolution::ScanLearned);
    assert!(
        exe.path.as_deref() == Some(a_text.as_str())
            || exe.path.as_deref() == Some(b_text.as_str()),
        "the collision keeps a shown path: {exe:?}"
    );
    assert!(
        exe.identity_ambiguous(),
        "the collision reads ambiguous: {exe:?}"
    );
    let mut candidates = exe.identity_candidates.clone();
    candidates.sort();
    assert_eq!(candidates, vec![a_text, b_text], "both twins list: {exe:?}");
}

/// The user question "which program called?" over one short-lived
/// run: `inventory --system --capture native` while `pkcs11-tool
/// --module <private SoftHSM> -O` runs once must NAME the tool in
/// `modules[].unbound_use.executables` (its EXEC-joined pair
/// resolved to the exact tool path with a resolved verdict) and on
/// the concise `unidentified executables` line — not just its pid.
/// The oracle matches the tool's own mapped-domain pair, so a
/// pid-only or path-unknown record fails; attempts where the run
/// binds to a caller edge (or its calls are missed) retry with a
/// fresh capture, since only an unidentified image exercises the
/// EXEC join. A holder keeps the SoftHSM module mapped for the
/// whole cell: discovery attaches mapped modules, and the
/// short-lived tool alone maps it too briefly. Root BPF lane, run
/// serially through `scripts/run-privileged-lib-tests.sh`; the
/// fixed test PIN travels only in this cell's own argv, which the
/// observer never reads.
#[test]
#[ignore = "privileged: one pkcs11-tool run under inventory --system names its executable (root, BPF, SoftHSM, pkcs11-tool)"]
fn privileged_shortlived_tool_run_names_its_executable() {
    // SAFETY: reading the effective uid has no preconditions.
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run as root via scripts/run-privileged-lib-tests.sh"
    );
    const TOOL_CANDIDATES: &[&str] = &["/usr/bin/pkcs11-tool", "/usr/local/bin/pkcs11-tool"];
    let tool = TOOL_CANDIDATES
        .iter()
        .copied()
        .find(|path| std::path::Path::new(path).is_file())
        .expect("a pkcs11-tool binary must be installed for the cell");
    const SOFTHSM_CANDIDATES: &[&str] = &[
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ];
    let module = SOFTHSM_CANDIDATES
        .iter()
        .copied()
        .find(|path| std::path::Path::new(path).is_file())
        .expect("a SoftHSM2 provider must be installed for the cell");
    let (kdev, ino) = real_maps_identity(tool).expect("the tool maps");
    let device = scopekit_identity::dev::KernelDev::from_word(kdev).decode().into();
    let dir = tempfile::tempdir().expect("cell dir");
    let tokens = dir.path().join("tokens");
    std::fs::create_dir_all(&tokens).expect("token dir");
    let conf = dir.path().join("softhsm2.conf");
    std::fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            tokens.display()
        ),
    )
    .expect("token conf");
    let output = std::process::Command::new("/usr/bin/softhsm2-util")
        .env("SOFTHSM2_CONF", &conf)
        .args([
            "--init-token",
            "--free",
            "--label",
            "exename",
            "--so-pin",
            "5678",
            "--pin",
            "1234",
        ])
        .output()
        .expect("spawn softhsm2-util");
    assert!(
        output.status.success(),
        "token init: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let _holder = MappedHolder::spawn(module, &conf);
    let observer = exename_observer_binary();
    let mut last = String::from("no attempt ran");
    for attempt in 1..=3 {
        let out = dir.path().join(format!("attempt{attempt}.json"));
        let log = dir.path().join(format!("attempt{attempt}.log"));
        let err = dir.path().join(format!("attempt{attempt}.err"));
        let log_file = std::fs::File::create(&log).expect("attempt log");
        let err_file = std::fs::File::create(&err).expect("attempt err");
        let mut child = std::process::Command::new(&observer)
            .env("SOFTHSM2_CONF", &conf)
            .args([
                "inventory",
                "--system",
                "--capture",
                "native",
                "--module",
                module,
                "--duration",
                "60",
                "-o",
            ])
            .arg(&out)
            .stdin(std::process::Stdio::null())
            .stdout(log_file)
            .stderr(err_file)
            .spawn()
            .expect("spawn the observer");
        std::thread::sleep(std::time::Duration::from_secs(20));
        if let Some(status) = child.try_wait().expect("poll the observer") {
            let stderr = std::fs::read_to_string(&err).unwrap_or_default();
            panic!("the observer exited {status} before the workload: {stderr}");
        }
        let run = std::process::Command::new(tool)
            .env("SOFTHSM2_CONF", &conf)
            .args(["--module", module, "-O", "--login", "--pin", "1234"])
            .output()
            .expect("spawn pkcs11-tool");
        assert!(
            run.status.success(),
            "pkcs11-tool: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        let status = exename_wait(&mut child, 180).expect("the observer exits");
        assert_eq!(status.code(), Some(0), "inventory exits 0");
        let document: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).expect("report exists"))
                .expect("the report parses");
        match exename_oracle(&document, tool, device, ino) {
            ExenameVerdict::Pass => {
                let text = std::fs::read_to_string(&log).expect("attempt log");
                let line = text
                    .split("unidentified executables:")
                    .nth(1)
                    .and_then(|tail| tail.lines().next())
                    .unwrap_or_default();
                assert!(
                    line.contains("pkcs11-tool"),
                    "the concise line names the tool: {line}"
                );
                return;
            }
            ExenameVerdict::Retry(detail) => last = detail,
            ExenameVerdict::Fail(detail) => {
                panic!("attempt {attempt}: our pair is unnamed: {detail}")
            }
        }
    }
    panic!("no passing attempt ({last})");
}

/// A child reaped on every exit path: the runner kills the cell on
/// timeout, and Drop still reaps a live child on panic paths.
struct ExenameChild(std::process::Child);

impl Drop for ExenameChild {
    fn drop(&mut self) {
        if self.0.try_wait().is_ok_and(|waiting| waiting.is_none()) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

/// The SoftHSM holder: a python process with the provider dlopened,
/// kept mapped until the cell ends so discovery attaches the module.
struct MappedHolder {
    _child: ExenameChild,
}

impl MappedHolder {
    fn spawn(module: &str, conf: &std::path::Path) -> Self {
        let child = std::process::Command::new("/usr/bin/python3")
            .env("SOFTHSM2_CONF", conf)
            .args([
                "-I",
                "-c",
                "import ctypes, sys, time; ctypes.CDLL(sys.argv[1]); time.sleep(600)",
                module,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the SoftHSM holder");
        let pid = child.id();
        let mut holder = Self {
            _child: ExenameChild(child),
        };
        for _ in 0..100 {
            if holder
                ._child
                .0
                .try_wait()
                .expect("poll the holder")
                .is_some()
            {
                panic!("the holder exited before mapping the provider");
            }
            let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
            if maps.contains("libsofthsm2.so") {
                return holder;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("the holder never mapped libsofthsm2.so");
    }
}

/// The observer under test: an explicit `P11SCOPE_E2E_OBSERVER`
/// binary or the `p11scope` sibling of this test binary's directory
/// (a local `cargo build` layout).
fn exename_observer_binary() -> std::path::PathBuf {
    if let Ok(path) = std::env::var("P11SCOPE_E2E_OBSERVER") {
        let path = std::path::PathBuf::from(path);
        assert!(path.exists(), "P11SCOPE_E2E_OBSERVER is missing");
        return path;
    }
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent()?.parent().map(|dir| dir.join("p11scope")));
    if let Some(sibling) = sibling.filter(|path| path.exists()) {
        return sibling;
    }
    panic!(
        "no observer binary: set P11SCOPE_E2E_OBSERVER or build the p11scope binary beside this test binary"
    );
}

/// Bounded wait: poll the observer, then kill it instead of hanging
/// the campaign lane forever.
fn exename_wait(child: &mut std::process::Child, seconds: u64) -> Option<std::process::ExitStatus> {
    for _ in 0..seconds * 10 {
        if let Some(status) = child.try_wait().expect("poll the observer") {
            return Some(status);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

enum ExenameVerdict {
    Pass,
    Retry(String),
    Fail(String),
}

/// The cell oracle: PASS names our pair at the exact tool path with
/// a resolved verdict, RETRY missed it (bound to a caller edge or
/// its calls were missed), FAIL leaves it unnamed or misnamed.
fn exename_oracle(
    document: &serde_json::Value,
    tool: &str,
    device: Device,
    ino: u64,
) -> ExenameVerdict {
    let Some(modules) = document.get("modules").and_then(|m| m.as_array()) else {
        return ExenameVerdict::Fail("document has no modules[]".to_string());
    };
    let mut seen = Vec::new();
    for module in modules {
        let executables = module
            .get("unbound_use")
            .and_then(|use_| use_.get("executables"));
        let Some(executables) = executables else {
            continue;
        };
        let Some(executables) = executables.as_array() else {
            return ExenameVerdict::Fail("executables is not a list".to_string());
        };
        for record in executables {
            let pair = record.get("dev").and_then(|dev| {
                Some((
                    dev.get("major")?.as_u64()?,
                    dev.get("minor")?.as_u64()?,
                    record.get("ino")?.as_u64()?,
                ))
            });
            let Some(pair) = pair else {
                return ExenameVerdict::Fail(format!(
                    "executables[] record lacks dev{{ major, minor }}/ino: {record}"
                ));
            };
            if pair == (device.major, device.minor, ino) {
                seen.push(record);
            }
        }
    }
    if seen.is_empty() {
        return ExenameVerdict::Retry(
            "our (dev, ino) left no unidentified image (bound or missed)".to_string(),
        );
    }
    let unnamed: Vec<_> = seen
        .iter()
        .filter(|record| {
            record
                .get("exe")
                .and_then(|exe| exe.as_str())
                .is_none_or(|exe| exe.is_empty())
                || !matches!(
                    record.get("resolution").and_then(|r| r.as_str()),
                    Some("proc_alive" | "scan_learned" | "system_index")
                )
        })
        .collect();
    if !unnamed.is_empty() {
        return ExenameVerdict::Fail(format!("our pair is unnamed: {unnamed:?}"));
    }
    let mut names: Vec<_> = seen
        .iter()
        .filter_map(|record| record.get("exe").and_then(|exe| exe.as_str()))
        .collect();
    names.sort_unstable();
    names.dedup();
    if names != [tool] {
        return ExenameVerdict::Fail(format!("our pair named the wrong path: {names:?}"));
    }
    ExenameVerdict::Pass
}

fn mount_at(source: &Path, target: &Path, kind: &str, flags: libc::c_ulong, data: &str) {
    let text = |path: &Path| std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let (source, target) = (text(source), text(target));
    let (kind, data) = (std::ffi::CString::new(kind).unwrap(), std::ffi::CString::new(data).unwrap());
    // SAFETY: five valid C strings that outlive the call.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
}

/// The index holds the inode that runs where a directory lists another one:
/// a file mounted over a name, and a file copied up on an overlay whose
/// layers sit on different file systems.
#[test]
#[ignore = "privileged: mounts in a private mount namespace (root, no BPF)"]
fn privileged_index_holds_the_inode_that_runs_under_mounts_and_overlays() {
    use std::os::unix::fs::DirEntryExt as _;

    fn runs(path: &Path) -> (u64, u64) {
        real_maps_identity(path.to_str().unwrap()).unwrap()
    }
    fn listed(dir: &Path, name: &str) -> u64 {
        std::fs::read_dir(dir)
            .unwrap()
            .map(Result::unwrap)
            .find(|entry| entry.file_name() == name)
            .unwrap()
            .ino()
    }

    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    // The mounts live in this thread's own namespace and end with it.
    std::thread::spawn(move || {
        // SAFETY: affects this thread's file-system context only.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNS) }, 0, "needs root");
        let private = libc::MS_REC | libc::MS_PRIVATE;
        mount_at(Path::new("none"), Path::new("/"), "none", private, "");
        for dir in ["bin", "low", "merged", "upper"] {
            std::fs::create_dir(base.join(dir)).unwrap();
        }
        mount_at(Path::new("t"), &base.join("upper"), "tmpfs", 0, "");
        for dir in ["upper/up", "upper/work"] {
            std::fs::create_dir(base.join(dir)).unwrap();
        }
        for file in ["bin/tool", "source", "low/tool"] {
            std::fs::write(base.join(file), vec![0u8; 4096]).unwrap();
        }
        let (bin, merged) = (base.join("bin"), base.join("merged"));
        for dir in [&bin, &merged] {
            let old = SystemTime::now() - Duration::from_secs(3_600);
            std::fs::File::open(dir).unwrap().set_modified(old).unwrap();
        }
        let mut resolver = ExeResolver::new();
        resolver.set_index_dirs(vec![bin.clone(), merged.clone()]);
        resolver.set_now(1_000_000_000);
        resolver.refresh_index_if_stale();
        resolver.set_now(1_000_000_000 + INDEX_REFRESH_WINDOW_NS);
        resolver.refresh_index_if_stale();
        assert_eq!(resolver.index_builds(), 1, "nothing changed yet");

        // A mount made after the first walk, which leaves the directory's
        // own change time alone.
        mount_at(&base.join("source"), &bin.join("tool"), "none", libc::MS_BIND, "");
        resolver.set_now(1_000_000_000 + 2 * INDEX_REFRESH_WINDOW_NS);
        resolver.refresh_index_if_stale();
        assert_eq!(resolver.index_builds(), 2, "the mount is a change");
        let layers = format!(
            "xino=off,lowerdir={0}/low,upperdir={0}/upper/up,workdir={0}/upper/work",
            base.display()
        );
        mount_at(Path::new("o"), &merged, "overlay", 0, &layers);
        std::fs::OpenOptions::new()
            .append(true)
            .open(merged.join("tool"))
            .and_then(|mut file| std::io::Write::write_all(&mut file, b"copied up"))
            .unwrap();
        let (_, under_mount) = runs(&bin.join("tool"));
        assert_ne!(listed(&bin, "tool"), under_mount, "the mount hides a file");
        // Older kernels map a copied-up file under the listed inode, newer
        // ones under its own.
        let own = std::fs::metadata(merged.join("tool")).unwrap().ino();
        assert_ne!(listed(&merged, "tool"), own, "the overlay shows two inodes");

        resolver.set_now(1_000_000_000 + 4 * INDEX_REFRESH_WINDOW_NS);
        for dir in [&bin, &merged] {
            let path = dir.join("tool");
            let (dev, ino) = runs(&path);
            assert_eq!(
                resolver.system_index_hits(dev, ino),
                [path.to_str().unwrap().to_owned()]
            );
        }
    })
    .join()
    .unwrap();
}

/// An overlay without `index=on` breaks a hard link on copy-up: the changed
/// file shows one inode number to `stat` and keeps the one the kernel records,
/// which its old sibling still has. Neither may take the other's name.
#[test]
#[ignore = "privileged: hard links broken by overlay copy-up (root, private mount namespace)"]
fn privileged_broken_overlay_hard_link_takes_no_other_name() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    std::thread::spawn(move || {
        // SAFETY: affects this thread's file-system context only.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNS) }, 0, "needs root");
        let private = libc::MS_REC | libc::MS_PRIVATE;
        mount_at(Path::new("none"), Path::new("/"), "none", private, "");
        mount_at(Path::new("t"), &base, "tmpfs", 0, "");
        for dir in ["low", "upper", "work", "merged"] {
            std::fs::create_dir(base.join(dir)).unwrap();
        }
        let low = base.join("low");
        std::fs::copy("/bin/true", low.join("lone")).unwrap();
        for name in ["written", "renamed"] {
            std::fs::copy("/bin/true", low.join(name)).unwrap();
            std::fs::hard_link(low.join(name), low.join(format!("{name}-sibling"))).unwrap();
        }
        let layers = format!(
            "index=off,xino=off,lowerdir={0}/low,upperdir={0}/upper,workdir={0}/work",
            base.display()
        );
        let merged = base.join("merged");
        mount_at(Path::new("o"), &merged, "overlay", 0, &layers);

        // What the kernel's EXEC record holds, and what `stat` shows.
        let overlay = std::fs::metadata(&merged).unwrap().dev();
        let overlay = scopekit_identity::dev::MapsDev::from(Device {
            major: u64::from(libc::major(overlay)),
            minor: u64::from(libc::minor(overlay)),
        })
        .to_kernel()
        .word();
        let kernel_ino = |path: &Path| {
            use std::os::fd::AsRawFd as _;
            let file = std::fs::File::open(path).unwrap();
            let info =
                std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).unwrap();
            let line = info.lines().find_map(|line| line.strip_prefix("ino:"));
            line.expect("fdinfo names the inode")
                .trim()
                .parse::<u64>()
                .unwrap()
        };
        let stat_ino = |path: &Path| std::fs::metadata(path).unwrap().ino();
        let named = |path: &Path| real_maps_identity(path.to_str().unwrap()).unwrap();
        // Before Linux 6.8 the maps name the layer's file.
        let mapped = |path: &Path| {
            use std::os::fd::AsRawFd as _;
            let file = std::fs::File::open(path).unwrap();
            // SAFETY: one page of an open file, only looked up in our maps.
            let addr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    file.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(addr, libc::MAP_FAILED);
            let maps = std::fs::read("/proc/self/maps").unwrap();
            let pair = maps_identity_at(&maps, addr as u64).unwrap();
            // SAFETY: the exact pair of the mmap above.
            unsafe { libc::munmap(addr, 4096) };
            pair
        };

        let written = merged.join("written");
        let renamed = merged.join("renamed.real");
        // Looked up before the change, so the overlay keeps their inodes.
        let _ = (stat_ino(&written), stat_ino(&merged.join("renamed")));
        std::fs::write(&written, std::fs::read("/bin/sh").unwrap()).unwrap();
        std::fs::rename(merged.join("renamed"), &renamed).unwrap();

        let lone = merged.join("lone");
        assert_eq!(named(&lone), (overlay, stat_ino(&lone)), "the sole link");
        for broken in [&written, &renamed] {
            assert_ne!(stat_ino(broken), kernel_ino(broken), "the case");
        }
        for path in [
            &written,
            &renamed,
            &merged.join("written-sibling"),
            &merged.join("renamed-sibling"),
        ] {
            assert_eq!(named(path), mapped(path), "{}", path.display());
        }

        // The process itself is the one that ran: its record names it.
        // A shell waiting on its input: `sleep` may be one program of many
        // names, which would not run under this one.
        let mut child = std::process::Command::new(&written)
            .args(["-c", "read line"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let link = real_maps_identity_proc_exe_link(&format!("/proc/{}/exe", child.id()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(link, Some((overlay, kernel_ino(&written))), "running");
    })
    .join()
    .unwrap();
}

/// Before 6.8 the maps of an overlay file name the layer's file, while the
/// kernel records the overlay's inode. The opened file proves that pair only
/// where `fstat` gives the overlay's own device.
#[test]
fn an_overlay_file_is_named_by_the_pair_the_kernel_records_only_when_proven() {
    let word = |major, minor| {
        scopekit_identity::dev::MapsDev::from(Device { major, minor })
            .to_kernel()
            .word()
    };
    let kernel = (word(0, 42), 149_700);
    let mapped = (word(0, 22), 149_700);
    let sole = |stat_dev, mount_dev| OverlayFile {
        stat_dev,
        mount_dev,
        stat_ino: 149_700,
        kernel_ino: Some(149_700),
        links: 1,
    };
    let own = || sole((0, 42), (0, 42));
    let pair = |file, by_path| exec_pair(mapped, Some(file), by_path);

    assert_eq!(pair(own(), true), kernel);
    assert_eq!(pair(own(), false), kernel);
    // Another file of that number: on another overlay, on a plain file
    // system, and on a second layer of an overlay that cannot tell them apart.
    assert_ne!(pair(sole((0, 51), (0, 51)), true), kernel);
    assert_eq!(exec_pair(mapped, None, true), mapped);
    assert_eq!(pair(sole((0, 44), (0, 42)), false), mapped);
    // No `ino:` line proves no number.
    let unread = OverlayFile {
        kernel_ino: None,
        ..own()
    };
    assert_eq!(pair(unread, false), mapped);
    // A path with a second name, or a changed hard link, may share its
    // number with another file; the process's own file is the kernel's.
    let linked = OverlayFile { links: 2, ..own() };
    assert_eq!(pair(linked, true), mapped);
    let broken = || OverlayFile {
        stat_ino: 149_701,
        ..own()
    };
    assert_eq!(pair(broken(), true), mapped);
    assert_eq!(pair(broken(), false), kernel);
    // From 6.8 the maps name the overlay's inode and stand, whatever `stat`
    // says of the file.
    for file in [broken(), sole((0, 44), (0, 42))] {
        assert_eq!(exec_pair(kernel, Some(file), true), kernel);
    }
}

/// The table of a traced process is as long as that process makes it, and one
/// pass reads it once.
#[test]
fn a_mount_table_is_read_within_its_bound_and_once_per_pass() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mountinfo");
    let shown = path.to_str().unwrap();
    let row = "22 1 0:42 / / rw - overlay overlay rw\n";
    let read = || {
        // A loaded host may miss the deadline once.
        (0..5).find_map(|_| {
            begin_probe_pass();
            pass_tables::table(shown)
        })
    };

    std::fs::write(&path, row).unwrap();
    assert_eq!(read().as_deref(), Some(row));
    std::fs::write(&path, "").unwrap();
    assert_eq!(pass_tables::table(shown).as_deref(), Some(row), "same pass");
    assert_eq!(read().as_deref(), Some(""));

    // The row that would prove the name is there, but the table is too long.
    std::fs::write(&path, row.repeat((9 << 20) / row.len())).unwrap();
    begin_probe_pass();
    assert_eq!(pass_tables::table(shown), None);
    std::fs::write(&path, row).unwrap();
    assert_eq!(pass_tables::table(shown), None, "not tried again this pass");

    // Reads that fail spend the pass's bytes too.
    std::fs::write(&path, row.repeat((9 << 20) / row.len())).unwrap();
    let small = dir.path().join("small");
    std::fs::write(&small, row).unwrap();
    begin_probe_pass();
    for n in 0..4 {
        let long = dir.path().join(format!("long{n}"));
        std::fs::hard_link(&path, &long).unwrap();
        assert_eq!(pass_tables::table(long.to_str().unwrap()), None);
    }
    assert_eq!(pass_tables::table(small.to_str().unwrap()), None, "spent");
}


#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
impl Drop for D4RawCloneGuard {
    fn drop(&mut self) {
        if self.worker_tid > 0 && !self.joined {
            // A normal-parent failure must not unwind/free memory a raw
            // worker could still use. Terminate this OWNED helper process;
            // the outer D4ThreadChild guard reaps it. The child never uses
            // this path, and its normal exit above is strictly thread-only.
            unsafe { libc::_exit(104) };
        }
        if !self.stack.is_null() {
            // SAFETY: no worker was created, or kernel join already completed.
            unsafe {
                libc::munmap(self.stack, self.stack_len);
            }
        }
        // SAFETY: the fatal branch prevents reclamation with a live raw
        // child. Each allocation was published once and is reclaimed once;
        // the newborn never changes the owned CString's bytes or length.
        unsafe {
            drop(Box::from_raw(self.args));
            drop(std::ffi::CString::from_raw(self.path));
            drop(Box::from_raw(self.child_tid));
        }
    }
}

/// Private re-exec entrypoint. Missing owned configuration fails, never skips.
#[test]
#[ignore = "private D4 literal-clone fixture entrypoint; requires its owning parity test socket/configuration"]
fn d4_clone_without_files_mapping_helper() {
    #[cfg(not(all(target_arch = "x86_64", target_pointer_width = "64")))]
    panic!("the actual literal-clone fixture requires the x86-64 LP64 syscall ABI");
    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    {
        use std::io::Read as _;
        use std::os::fd::{FromRawFd as _, OwnedFd};
        let path = std::env::var_os("P11SCOPE_D4_CLONE_PATH").expect("owned literal-clone source");
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let token = std::env::var("P11SCOPE_D4_CLONE_TOKEN").expect("owning literal-clone token");
        assert!(!token.is_empty());
        // SAFETY: only this fresh-exec normal parent's supplied stdin socket.
        let raw = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
        assert!(raw >= 0);
        // SAFETY: the fresh duplicate is adopted exactly once.
        let mut socket = std::os::unix::net::UnixStream::from(unsafe { OwnedFd::from_raw_fd(raw) });
        socket
            .peer_addr()
            .expect("owning fixture must supply its connected Unix socket");
        let (mut worker, birth) = D4RawCloneGuard::spawn(path);
        let ready = worker.ready(&token);
        d4_write_thread_ready(&mut socket, &ready)
            .expect("relay actual raw-worker FD/VMA identity");
        d4_write_clone_birth(&mut socket, birth)
            .expect("report actual clone return and parent-written TID");
        let mut command = [0];
        socket
            .read_exact(&mut command)
            .expect("owning fixture must release its raw worker");
        assert_eq!(command, *b"Q");
        worker.finish();
    }
}

/// A literal CLONE_THREAD birth omits CLONE_FILES, rather than detaching
/// files after std-thread birth. The actual live TGID must attribute A,
/// and refuse physically different B despite its identical Btrfs maps key.
/// Zombie leaders, active capture and native calls remain separate gates;
/// the current zombie refusal does not satisfy that selected D4 population.
#[test]
#[ignore = "root x86-64 LP64 Btrfs disk TMPDIR, literal private-files clone and eligible BTF/task_vma identity; actual backend parity"]
fn privileged_d4_btrfs_clone_without_files_backend_parity() {
    use crate::discovery::identity::{
        PinnedObjects, map_files_identity, test_fixture::real_scan_pin,
    };
    use crate::discovery::kernel_identity::IdentitySession;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};

    const {
        assert!(
            cfg!(all(target_arch = "x86_64", target_pointer_width = "64")),
            "the required actual raw worker uses the x86-64 LP64 syscall ABI"
        );
    }
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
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
    create_subvolume(parent, "a");
    create_subvolume(parent, "b");
    let a_path = parent.join("a/libclone.so");
    let b_path = parent.join("b/libclone.so");
    let bytes = vec![0xa5u8; 8192];
    std::fs::write(&a_path, &bytes).unwrap();
    std::fs::copy(&a_path, &b_path).unwrap();
    let a_file = std::fs::File::open(&a_path).unwrap();
    let b_file = std::fs::File::open(&b_path).unwrap();
    let identity = |file: &std::fs::File| {
        let metadata = file.metadata().unwrap();
        FileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    };
    let a = identity(&a_file);
    let b = identity(&b_file);
    assert_eq!(
        a.ino, b.ino,
        "fresh subvolume files must share an inode number"
    );
    assert_ne!(
        a, b,
        "the equal-byte collision must name different physical files"
    );
    for file in [&a_file, &b_file] {
        let mut held_bytes = vec![0; bytes.len()];
        file.read_exact_at(&mut held_bytes, 0).unwrap();
        assert_eq!(
            held_bytes, bytes,
            "each actual held input has the same bytes"
        );
    }

    let (caller, caller_ready, caller_birth) =
        D4ThreadChild::spawn_clone_without_files(&a_path, "owned-clone-a");
    let (wrong, wrong_ready, wrong_birth) =
        D4ThreadChild::spawn_clone_without_files(&b_path, "owned-clone-b");
    let children = [&caller, &wrong];
    let ready = [&caller_ready, &wrong_ready];
    let birth = [caller_birth, wrong_birth];
    let expected_files = [a, b];
    let paths = [&a_path, &b_path];
    let mut start_times = Vec::new();
    for (position, child) in children.iter().enumerate() {
        let report = ready[position];
        assert_eq!(birth[position].flags, D4_CLONE_WITHOUT_FILES_FLAGS as u32);
        assert_eq!(birth[position].returned_tid, report.tid);
        assert_eq!(birth[position].parent_tid, report.tid);
        start_times.push(child.verify_worker(report, expected_files[position], true));
        eprintln!(
            "D4_CLONE_WORKER caller={} tid={} clone_return={} parent_tid={} flags={:#x} fd={} range={:x}-{:x} file={}:{}",
            report.tgid,
            report.tid,
            birth[position].returned_tid,
            birth[position].parent_tid,
            birth[position].flags,
            report.fd,
            report.start,
            report.end,
            report.dev,
            report.ino
        );
    }
    let snapshots = [caller.maps(), wrong.maps()];
    let mut fixture_lines = Vec::new();
    for (position, snapshot) in snapshots.iter().enumerate() {
        let report = ready[position];
        let line = snapshot
            .iter()
            .find(|entry| (entry.start, entry.end) == (report.start, report.end))
            .expect("the actual literal-clone worker's exact VMA");
        assert_eq!(line.permissions, *b"r-xp");
        assert_eq!(line.file_offset, 0);
        assert_eq!(
            line.raw_path.as_deref(),
            Some(paths[position].as_os_str().as_encoded_bytes())
        );
        assert!(
            is_caller_range(line),
            "both actual workers require executable proof"
        );
        assert_eq!(
            map_files_identity(report.tgid, line.start, line.end)
                .expect("independent actual vm_file identity"),
            expected_files[position]
        );
        fixture_lines.push(line.clone());
    }
    let key = ObjectKey::of(&fixture_lines[0]);
    assert_eq!(
        ObjectKey::of(&fixture_lines[1]),
        key,
        "actual Btrfs maps-key collision"
    );
    let digest = p11scope_manifest::identity::hex(&Sha256::digest(&bytes));
    let pins: PinnedObjects = real_scan_pin(&a_path, Some(key), 0, &digest);
    let object = pins.pinned().next().expect("actual held A pin").id;
    assert_eq!(identity(pins.file_for(object).unwrap()), a);
    let (index, refused) = KnownKeyIndex::build(
        [(key, Some(object))],
        &BTreeMap::from([(key, object)]),
        [],
        &pins,
    );
    assert!(refused.is_empty(), "{refused:?}");
    let proof_keys = index.map_files_keys();
    assert!(proof_keys.contains(&key));
    for (position, snapshot) in snapshots.iter().enumerate() {
        assert_eq!(
            proof_ranges(snapshot, &proof_keys),
            [(ready[position].start, ready[position].end)],
            "one exact real worker VMA must require identity proof"
        );
        assert_eq!(
            snapshot
                .iter()
                .filter(|entry| ObjectKey::of(entry) == key)
                .cloned()
                .collect::<Vec<_>>(),
            [fixture_lines[position].clone()],
            "the entire fixture-key population is known"
        );
    }
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session = IdentitySession::probe_and_load(&btf, probe_dir.path())
        .expect("actual strict-loaded kernel session; no refused/fallback positive");
    for (position, child) in children.iter().enumerate() {
        let pid = child.child.id();
        let userspace = attribute_pid(pid, snapshots[position].clone(), &index);
        let kernel = d4_kernel_attribution_for_pid(
            pid,
            snapshots[position].clone(),
            &pins,
            object,
            key,
            &mut session,
            position as u64 + 1,
        );
        for (backend, out) in [("userspace", &userspace), ("kernel", &kernel)] {
            assert_eq!(out.probed, 1, "{backend}: actual executable proof demand");
            assert_eq!(out.unavailable, 0);
            assert!(
                out.exited.is_empty(),
                "{backend}: the owned TGID and worker remain live"
            );
            if position == 0 {
                assert_eq!(
                    out.members
                        .iter()
                        .map(|member| member.pid)
                        .collect::<Vec<_>>(),
                    [pid],
                    "{backend}: exact live TGID owns the raw worker's mapping"
                );
                assert_eq!(out.members[0].start_time, start_times[position]);
                assert_eq!(
                    out.members[0]
                        .objects
                        .iter()
                        .map(|matched| (matched.key, matched.object, matched.path.as_str()))
                        .collect::<Vec<_>>(),
                    [(key, object, a_path.to_str().unwrap())],
                    "{backend}: exact held-A edge"
                );
                assert!(out.losses.is_empty(), "{backend}: {:?}", out.member_losses);
            } else {
                assert!(
                    out.members.is_empty(),
                    "{backend}: equal bytes and maps key cannot make B into A"
                );
                assert_eq!(
                    out.losses,
                    BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)]),
                    "{backend}: actual different-file negative"
                );
                assert_eq!(
                    out.member_losses.get(&pid).map(|(loss, _)| *loss),
                    Some(AttributionLoss::IdentityMismatch)
                );
            }
        }
        assert_eq!(
            userspace.members, kernel.members,
            "independently checked backend edges"
        );
        assert_eq!(userspace.losses, kernel.losses);
        assert_eq!(
            child.verify_worker(ready[position], expected_files[position], true),
            start_times[position]
        );
        assert_eq!(
            child
                .maps()
                .into_iter()
                .filter(|entry| ObjectKey::of(entry) == key)
                .collect::<Vec<_>>(),
            [fixture_lines[position].clone()],
            "actual raw-worker VMA remains held through both proofs"
        );
    }
    assert!(
        pins.object_unchanged(object)
            .expect("recheck the real held A anchor")
    );
    for (file, expected) in [(&a_file, a), (&b_file, b)] {
        assert_eq!(identity(file), expected);
        assert_eq!(file.metadata().unwrap().len(), bytes.len() as u64);
        let mut held_bytes = vec![0; bytes.len()];
        file.read_exact_at(&mut held_bytes, 0).unwrap();
        assert_eq!(
            held_bytes, bytes,
            "both held physical files remain unchanged"
        );
    }
    let pids = [caller.child.id(), wrong.child.id()];
    let tids = [caller_ready.tid, wrong_ready.tid];
    drop((session, pins));
    caller.finish();
    wrong.finish();
    for (pid, tid) in pids.into_iter().zip(tids) {
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "owned helper is reaped"
        );
        assert!(
            !std::path::Path::new(&format!("/proc/{tid}")).exists(),
            "owned raw thread is gone"
        );
    }
    eprintln!(
        "D4_BTRFS_CLONE callers={}/{} workers={}/{} userspace=1/0 kernel=1/0 files_private_at_birth=true generations=1/2 fallback=none joined_and_reaped=true",
        pids[0], pids[1], tids[0], tids[1]
    );
    drop((a_file, b_file));
    std::fs::remove_file(&a_path).unwrap();
    std::fs::remove_file(&b_path).unwrap();
    std::fs::remove_dir(parent.join("a")).unwrap();
    std::fs::remove_dir(parent.join("b")).unwrap();
    probe_dir
        .close()
        .expect("remove owned kernel probe directory");
    dir.close()
        .expect("remove owned Btrfs literal-clone fixture directory");
}

const D4_ZOMBIE_MAGIC: u64 = 0xd401_0001;
const D4_ZOMBIE_REPLY_LEN: usize = 11 * 8;

#[derive(Debug, Clone, PartialEq, Eq)]
struct D4ZombieReady {
    mapping: D4ThreadReady,
    creator: u32,
    returned_tid: u32,
    parent_tid: u32,
}

fn d4_zombie_reply(bytes: &[u8], pid: u32) -> Result<D4ZombieReady, &'static str> {
    if bytes.len() != D4_ZOMBIE_REPLY_LEN {
        return Err("fixture: wrong zombie READY length");
    }
    let words: [u64; 11] = std::array::from_fn(|index| {
        u64::from_ne_bytes(bytes[index * 8..(index + 1) * 8].try_into().unwrap())
    });
    if words[0] != D4_ZOMBIE_MAGIC || words[1] != u64::from(pid) {
        return Err("fixture: foreign zombie helper");
    }
    let tid = u32::try_from(words[2]).map_err(|_| "fixture: worker TID overflow")?;
    let mapping = D4ThreadReady {
        token: "owned-zombie".into(),
        tgid: pid,
        tid,
        fd: i32::try_from(words[3]).map_err(|_| "fixture: FD overflow")?,
        start: words[4],
        end: words[5],
        dev: words[6],
        ino: words[7],
    };
    d4_validate_thread_ready(&mapping, pid, "owned-zombie")?;
    let ready = D4ZombieReady {
        mapping,
        creator: u32::try_from(words[8]).map_err(|_| "fixture: creator overflow")?,
        returned_tid: u32::try_from(words[9]).map_err(|_| "fixture: clone return overflow")?,
        parent_tid: u32::try_from(words[10]).map_err(|_| "fixture: parent TID overflow")?,
    };
    if ready.creator == 0
        || ready.creator == pid
        || ready.creator == tid
        || ready.returned_tid != tid
        || ready.parent_tid != tid
    {
        return Err("fixture: actual creator/clone/parent/worker TIDs disagree");
    }
    Ok(ready)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct D4ZombieTask {
    tid: u32,
    state: u8,
    birth: u64,
}

fn d4_zombie_stat(text: &str) -> Result<D4ZombieTask, &'static str> {
    let end = text.rfind(')').ok_or("fixture: malformed task comm")?;
    let tid = text
        .split_whitespace()
        .next()
        .ok_or("fixture: missing TID")?
        .parse::<u32>()
        .map_err(|_| "fixture: invalid TID")?;
    let fields: Vec<_> = text[end + 1..].split_whitespace().collect();
    let state = fields
        .first()
        .filter(|value| value.len() == 1)
        .ok_or("fixture: missing task state")?
        .as_bytes()[0];
    let birth = fields
        .get(19)
        .ok_or("fixture: missing task birth")?
        .parse::<u64>()
        .map_err(|_| "fixture: invalid task birth")?;
    if tid == 0 || birth == 0 {
        return Err("fixture: zero task identity");
    }
    Ok(D4ZombieTask { tid, state, birth })
}

fn d4_zombie_task_set(
    tasks: &[D4ZombieTask],
    ready: &D4ZombieReady,
    zombie: bool,
) -> Result<(), &'static str> {
    let live = |state| matches!(state, b'R' | b'S' | b'D');
    let mut expected = BTreeSet::from([ready.mapping.tgid, ready.mapping.tid]);
    if !zombie {
        expected.insert(ready.creator);
    }
    let actual: BTreeSet<_> = tasks.iter().map(|task| task.tid).collect();
    if actual != expected || actual.len() != tasks.len() {
        return Err("fixture: extra, missing or duplicate helper task");
    }
    for task in tasks {
        if zombie && task.tid == ready.mapping.tgid {
            if task.state != b'Z' {
                return Err("fixture: leader is not a zombie");
            }
        } else if !live(task.state) {
            return Err("fixture: expected live worker/controller");
        }
    }
    Ok(())
}

#[test]
fn d4_zombie_single_survivor_protocol_rejects_extra_members() {
    let words = [
        D4_ZOMBIE_MAGIC,
        101,
        103,
        4,
        0x1000,
        0x2000,
        37,
        123,
        102,
        103,
        103,
    ];
    let encode = |words: &[u64]| {
        words
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect::<Vec<_>>()
    };
    let bytes = encode(&words);
    let ready = d4_zombie_reply(&bytes, 101).unwrap();
    let before = [
        D4ZombieTask {
            tid: 101,
            state: b'S',
            birth: 1,
        },
        D4ZombieTask {
            tid: 102,
            state: b'S',
            birth: 2,
        },
        D4ZombieTask {
            tid: 103,
            state: b'S',
            birth: 3,
        },
    ];
    let after = [
        D4ZombieTask {
            state: b'Z',
            ..before[0]
        },
        before[2],
    ];
    assert_eq!(d4_zombie_task_set(&before, &ready, false), Ok(()));
    assert_eq!(d4_zombie_task_set(&after, &ready, true), Ok(()));
    for bad in [
        vec![after[0]],
        vec![after[0], after[1], before[1]],
        vec![after[0], after[1], after[1]],
        vec![before[0], after[1]],
        vec![
            after[0],
            D4ZombieTask {
                state: b'Z',
                ..after[1]
            },
        ],
    ] {
        assert!(d4_zombie_task_set(&bad, &ready, true).is_err());
        assert_eq!(d4_zombie_task_set(&after, &ready, true), Ok(()));
    }
    assert!(d4_zombie_reply(&bytes[..bytes.len() - 1], 101).is_err());
    for (index, value) in [
        (0, 0),
        (1, 104),
        (8, 101),
        (8, 103),
        (9, 104),
        (10, 104),
        (5, 0x2001),
    ] {
        let mut bad = words;
        bad[index] = value;
        assert!(d4_zombie_reply(&encode(&bad), 101).is_err());
        assert_eq!(d4_zombie_reply(&bytes, 101), Ok(ready.clone()));
    }
    let stat = "103 (owned worker) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 3";
    assert_eq!(d4_zombie_stat(stat), Ok(before[2]));
    assert!(d4_zombie_stat("103 (bad) S").is_err());
}

struct D4ZombieChild {
    owned: D4ThreadChild,
}

impl D4ZombieChild {
    fn spawn(path: &std::path::Path) -> (Self, D4ZombieReady) {
        use std::io::Read as _;
        use std::os::fd::OwnedFd;
        use std::process::{Command, Stdio};
        let (channel, helper) = std::os::unix::net::UnixStream::pair().unwrap();
        for socket in [&channel, &helper] {
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            socket
                .set_write_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
        }
        helper
            .set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "discovery::sweep_attribution::tests::d4_zombie_single_survivor_mapping_helper",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env_clear_keep_coverage()
            .env("P11SCOPE_D4_ZOMBIE_PATH", path)
            .stdin(Stdio::from(OwnedFd::from(helper)))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .die_with_parent()
            .spawn()
            .expect("fixture: matching zombie helper re-exec");
        let mut owned = Self {
            owned: D4ThreadChild {
                child,
                channel,
                reaped: false,
            },
        };
        let mut bytes = [0; D4_ZOMBIE_REPLY_LEN];
        owned
            .owned
            .channel
            .read_exact(&mut bytes)
            .expect("fixture: actual raw zombie READY");
        let ready = d4_zombie_reply(&bytes, owned.owned.child.id())
            .expect("fixture: owned raw worker identity");
        (owned, ready)
    }

    fn zombify(&mut self) {
        use std::io::{Read as _, Write as _};
        self.owned
            .channel
            .write_all(b"Z")
            .expect("fixture: retire leader/controller");
        let mut ack = [0];
        self.owned
            .channel
            .read_exact(&mut ack)
            .expect("fixture: raw retirement ACK");
        assert_eq!(ack, *b"Z", "fixture: retirement protocol");
    }

    fn finish(mut self) -> Result<(), String> {
        use std::io::{Read as _, Write as _};
        self.owned
            .channel
            .write_all(b"Q")
            .map_err(|e| format!("fixture: release failed: {e}"))?;
        let mut ack = [0];
        self.owned
            .channel
            .read_exact(&mut ack)
            .map_err(|e| format!("fixture: cleanup ACK: {e}"))?;
        if ack != *b"D" {
            return Err("fixture: wrong cleanup ACK".into());
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match self.owned.child.try_wait() {
                Ok(Some(status)) => {
                    self.owned.reaped = true;
                    return if status.success() {
                        Ok(())
                    } else {
                        Err(format!("fixture: helper exit {status}"))
                    };
                }
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(2))
                }
                Ok(None) => return Err("fixture: normal whole-group reap timed out".into()),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("fixture: reap failed: {e}")),
            }
        }
    }
}

fn d4_zombie_open_at(
    directory: &std::os::fd::OwnedFd,
    name: &std::ffi::CStr,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    // SAFETY: held fixture directory and internally selected relative name.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        // SAFETY: new descriptor, adopted once.
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
    }
}

/// Test observation only: no production member authority or selector is minted.
/// All post-exit reads are relative to directories opened while the leader lives.
struct D4ZombieObservation {
    original: std::sync::Arc<crate::process::PidPin>,
    leader: std::os::fd::OwnedFd,
    tasks: std::os::fd::OwnedFd,
    member: std::os::fd::OwnedFd,
    member_birth: u64,
    full_member: Option<std::os::fd::OwnedFd>,
}

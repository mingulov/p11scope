
impl SwapChild {
    /// One executable mapping of `path`, as a loaded library's text.
    fn spawn(path: &std::path::Path) -> Self {
        Self::spawn_with(&[(path, true)])
    }

    /// One page of each `(path, executable)`, in order.
    fn spawn_with(mappings: &[(&std::path::Path, bool)]) -> Self {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        assert!(!mappings.is_empty());
        let plan: Vec<(std::ffi::CString, libc::c_int)> = mappings
            .iter()
            .map(|(path, exec)| {
                let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
                let prot = if *exec {
                    libc::PROT_READ | libc::PROT_EXEC
                } else {
                    libc::PROT_READ
                };
                (c_path, prot)
            })
            .collect();
        let (mut down, mut up) = ([0; 2], [0; 2]);
        // SAFETY: two valid two-element arrays for pipe2.
        assert_eq!(
            unsafe { libc::pipe2(down.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        assert_eq!(unsafe { libc::pipe2(up.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: the child only makes raw syscalls on preallocated
        // buffers and leaves through `_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: raw syscalls on valid fds and the preallocated paths.
            unsafe {
                let map =
                    |at: *mut libc::c_void,
                     flags,
                     (c_path, prot): &(std::ffi::CString, libc::c_int)| {
                        let fd = libc::open(c_path.as_ptr(), libc::O_RDONLY);
                        let base = libc::mmap(at, 4096, *prot, libc::MAP_PRIVATE | flags, fd, 0);
                        libc::close(fd);
                        base
                    };
                let mut first = std::ptr::null_mut();
                for (index, request) in plan.iter().enumerate() {
                    let base = map(std::ptr::null_mut(), 0, request);
                    if index == 0 {
                        first = base;
                    }
                    let address = (base as u64).to_ne_bytes();
                    libc::write(up[1], address.as_ptr().cast(), 8);
                }
                let mut byte = 0u8;
                while libc::read(down[0], (&raw mut byte).cast(), 1) == 1 && byte == b's' {
                    libc::munmap(first, 4096);
                    let again = map(first, libc::MAP_FIXED_NOREPLACE, &plan[0]);
                    let ok = [u8::from(again == first)];
                    libc::write(up[1], ok.as_ptr().cast(), 1);
                }
                libc::_exit(0);
            }
        }
        // SAFETY: the parent owns its pipe ends; the child's are closed.
        let (command, reply) = unsafe {
            libc::close(down[0]);
            libc::close(up[1]);
            (OwnedFd::from_raw_fd(down[1]), OwnedFd::from_raw_fd(up[0]))
        };
        let addresses: Vec<u64> = (0..plan.len())
            .map(|_| {
                let mut address = [0u8; 8];
                // SAFETY: reading 8 bytes into a valid buffer.
                assert_eq!(
                    unsafe { libc::read(reply.as_raw_fd(), address.as_mut_ptr().cast(), 8) },
                    8
                );
                let address = u64::from_ne_bytes(address);
                assert_ne!(address, libc::MAP_FAILED as u64, "the child's mmap failed");
                address
            })
            .collect();
        Self {
            pid,
            command,
            reply,
            address: addresses[0],
            addresses,
        }
    }

    /// One child-private bind mount and mapping. The parent never enters the
    /// namespace or mounts anything. Setup errors are returned, never a skip.
    fn spawn_private_bind(
        source: &std::path::Path,
        held_source: &std::fs::File,
        alias: &std::path::Path,
        executable: bool,
    ) -> Result<(Self, StatFileId), BindSetupError> {
        use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
        use std::os::unix::fs::MetadataExt as _;
        let path = |path: &std::path::Path| {
            std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
                BindSetupError {
                    stage: "path",
                    errno: libc::EINVAL,
                }
            })
        };
        let source = path(source)?;
        let alias = path(alias)?;
        let parent_namespace =
            std::fs::metadata("/proc/self/ns/mnt").map_err(|error| BindSetupError {
                stage: "stat-parent-namespace",
                errno: error.raw_os_error().unwrap_or(libc::EIO),
            })?;
        let parent_namespace = (parent_namespace.dev(), parent_namespace.ino());
        let pipe = || -> Result<(OwnedFd, OwnedFd), BindSetupError> {
            let mut fds = [0; 2];
            // SAFETY: pipe2 initializes two new owned descriptors on success.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(BindSetupError {
                    stage: "pipe",
                    errno: std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO),
                });
            }
            // SAFETY: successful pipe2 returned two new, independently owned fds.
            Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
        };
        let (down_read, down_write) = pipe()?;
        let (up_read, up_write) = pipe()?;
        let protection = libc::PROT_READ | if executable { libc::PROT_EXEC } else { 0 };
        // SAFETY: child uses only raw syscalls, fixed stack buffers and paths
        // allocated before fork; it never returns into the Rust test harness.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(BindSetupError {
                stage: "fork",
                errno: std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO),
            });
        }
        if pid == 0 {
            // SAFETY: syscall arguments refer to inherited live fds/paths or
            // initialized stack buffers. Every error reports and calls _exit.
            unsafe {
                libc::close(down_write.as_raw_fd());
                libc::close(up_read.as_raw_fd());
                let report = |words: [u64; 5]| {
                    let mut sent = 0;
                    while sent < 40 {
                        let got = libc::write(
                            up_write.as_raw_fd(),
                            words.as_ptr().cast::<u8>().add(sent).cast(),
                            40 - sent,
                        );
                        if got < 0 && *libc::__errno_location() == libc::EINTR {
                            continue;
                        }
                        if got <= 0 {
                            libc::_exit(99);
                        }
                        sent += got as usize;
                    }
                };
                let fail = |stage: u64, errno: i32| -> ! {
                    report([stage, errno as u64, 0, 0, 0]);
                    libc::_exit(100 + stage as i32);
                };
                if libc::syscall(libc::SYS_unshare, libc::CLONE_NEWNS) != 0 {
                    fail(1, *libc::__errno_location());
                }
                let mut namespace = std::mem::MaybeUninit::<libc::stat>::uninit();
                if libc::stat(c"/proc/self/ns/mnt".as_ptr(), namespace.as_mut_ptr()) != 0 {
                    fail(9, *libc::__errno_location());
                }
                let namespace = namespace.assume_init();
                if (namespace.st_dev, namespace.st_ino) == parent_namespace {
                    fail(10, libc::EXDEV);
                }
                if libc::syscall(
                    libc::SYS_mount,
                    std::ptr::null::<libc::c_char>(),
                    c"/".as_ptr(),
                    std::ptr::null::<libc::c_char>(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null::<libc::c_void>(),
                ) != 0
                {
                    fail(2, *libc::__errno_location());
                }
                // Resolve this owned source in the new namespace. An inherited
                // /proc/self/fd source still belongs to the parent's mount tree.
                if libc::syscall(
                    libc::SYS_mount,
                    source.as_ptr(),
                    alias.as_ptr(),
                    std::ptr::null::<libc::c_char>(),
                    libc::MS_BIND,
                    std::ptr::null::<libc::c_void>(),
                ) != 0
                {
                    fail(3, *libc::__errno_location());
                }
                let fd = libc::open(
                    alias.as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                );
                if fd < 0 {
                    fail(4, *libc::__errno_location());
                }
                let mut mapped = std::mem::MaybeUninit::<libc::stat>::uninit();
                let mut held = std::mem::MaybeUninit::<libc::stat>::uninit();
                if libc::fstat(fd, mapped.as_mut_ptr()) != 0 {
                    fail(5, *libc::__errno_location());
                }
                if libc::fstat(held_source.as_raw_fd(), held.as_mut_ptr()) != 0 {
                    fail(6, *libc::__errno_location());
                }
                let (mapped, held) = (mapped.assume_init(), held.assume_init());
                if (mapped.st_dev, mapped.st_ino) != (held.st_dev, held.st_ino) {
                    fail(7, libc::EXDEV);
                }
                let first = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    protection,
                    libc::MAP_PRIVATE,
                    fd,
                    0,
                );
                let map_errno = *libc::__errno_location();
                libc::close(fd);
                if first == libc::MAP_FAILED {
                    fail(8, map_errno);
                }
                report([0, 0, first as u64, mapped.st_dev, mapped.st_ino]);
                let mut command = 0u8;
                loop {
                    let got = libc::read(down_read.as_raw_fd(), (&raw mut command).cast(), 1);
                    if got < 0 && *libc::__errno_location() == libc::EINTR {
                        continue;
                    }
                    if got != 1 || command != b's' {
                        break;
                    }
                    libc::munmap(first, 4096);
                    let fd = libc::open(alias.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                    let again = libc::mmap(
                        first,
                        4096,
                        protection,
                        libc::MAP_PRIVATE | libc::MAP_FIXED_NOREPLACE,
                        fd,
                        0,
                    );
                    libc::close(fd);
                    let ok = u8::from(again == first);
                    if libc::write(up_write.as_raw_fd(), (&raw const ok).cast(), 1) != 1 {
                        break;
                    }
                }
                libc::_exit(0);
            }
        }
        let mut pending = PendingBindChild(Some(pid));
        drop((down_read, up_write));
        let (address, identity) = read_bind_ready(up_read.as_fd())?;
        let child = Self {
            pid,
            command: down_write,
            reply: up_read,
            address,
            addresses: vec![address],
        };
        pending.0 = None;
        Ok((child, identity))
    }

    fn remap(&self) {
        use std::os::fd::AsRawFd as _;
        let mut ok = 0u8;
        // SAFETY: one-byte writes and reads on owned pipe ends.
        unsafe {
            assert_eq!(
                libc::write(self.command.as_raw_fd(), b"s".as_ptr().cast(), 1),
                1
            );
            assert_eq!(
                libc::read(self.reply.as_raw_fd(), (&raw mut ok).cast(), 1),
                1
            );
        }
        assert_eq!(ok, 1, "the child mapped the page again at the same address");
    }

    fn maps(&self) -> Vec<MapEntry> {
        let file = std::fs::File::open(format!("/proc/{}/maps", self.pid)).unwrap();
        scopekit_procfs::maps_read::read_maps_or_refuse(
            file,
            &mut CaptureWorkBudget::default(),
            crate::attach::monotonic_ns,
        )
        .unwrap()
    }
}

impl Drop for SwapChild {
    fn drop(&mut self) {
        reap_owned_swap_child(self.pid);
    }
}

#[test]
fn d4_bind_startup_reply_requires_success_and_a_valid_mapping() {
    let healthy = [0, 0, 0x1000, 37, 123];
    let expected = (0x1000, StatFileId::from_word(37, 123, None));
    assert_eq!(decode_bind_ready(healthy), Ok(expected));
    assert_eq!(
        decode_bind_ready([1, libc::EPERM as u64, 0, 0, 0]),
        Err(BindSetupError {
            stage: "unshare",
            errno: libc::EPERM
        })
    );
    assert_eq!(
        decode_bind_ready([3, libc::EACCES as u64, 0, 0, 0]),
        Err(BindSetupError {
            stage: "bind",
            errno: libc::EACCES
        })
    );
    assert_eq!(
        decode_bind_ready([7, libc::EXDEV as u64, 0, 0, 0]),
        Err(BindSetupError {
            stage: "source-identity",
            errno: libc::EXDEV
        })
    );
    for invalid in [
        [0, 1, 0x1000, 37, 123],
        [0, 0, 0, 37, 123],
        [0, 0, u64::MAX, 37, 123],
        [0, 0, 0x1000, 37, 0],
        [11, 1, 0, 0, 0],
    ] {
        assert!(decode_bind_ready(invalid).is_err());
        assert_eq!(decode_bind_ready(healthy), Ok(expected));
    }
}

#[test]
fn d4_bind_startup_eof_reaps_the_owned_child() {
    use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
    let mut fds = [0; 2];
    // SAFETY: pipe2 writes two newly owned descriptors into the live array.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: successful pipe2 returned both fds, each adopted once.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: the child only closes raw fds and exits without entering Rust.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        // SAFETY: only inherited descriptors and _exit in the fork child.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
            libc::_exit(0);
        }
    }
    let pending = PendingBindChild(Some(pid));
    drop(write);
    assert_eq!(
        read_bind_ready(read.as_fd()),
        Err(BindSetupError {
            stage: "ready-read",
            errno: libc::EPIPE
        })
    );
    drop(pending);
    // SAFETY: querying only this test's PID; the guard must already have reaped it.
    assert_eq!(
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

fn d4_private_bind_mount(mountinfo: &str, alias: &std::path::Path) -> Result<(), &'static str> {
    let escaped = alias
        .to_str()
        .ok_or("non-UTF8 fixture path")?
        .replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012");
    let mut found = false;
    for line in mountinfo.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.get(4) != Some(&escaped.as_str()) {
            continue;
        }
        if found {
            return Err("duplicate alias mount");
        }
        let separator = fields
            .iter()
            .position(|field| *field == "-")
            .ok_or("malformed alias mount")?;
        if separator < 6 || fields.get(separator + 1) != Some(&"btrfs") {
            return Err("alias is not a Btrfs mount");
        }
        if fields[6..separator].iter().any(|field| {
            field.starts_with("shared:")
                || field.starts_with("master:")
                || field.starts_with("propagate_from:")
        }) {
            return Err("alias mount propagates");
        }
        found = true;
    }
    if found { Ok(()) } else { Err("no alias mount") }
}

#[test]
fn d4_bind_mountinfo_requires_one_private_btrfs_alias() {
    let alias = std::path::Path::new("/owned/libalias.so");
    let healthy =
        "72 25 0:47 /owned/liboriginal.so /owned/libalias.so rw - btrfs /dev/fixture rw\n";
    assert_eq!(d4_private_bind_mount(healthy, alias), Ok(()));
    for bad in [
        healthy.replace(" rw -", " rw shared:1 -"),
        healthy.replace(" rw -", " rw master:1 -"),
        healthy.replace("btrfs", "tmpfs"),
        healthy.replace("/owned/libalias.so", "/other/libalias.so"),
        format!("{healthy}{healthy}"),
    ] {
        assert!(d4_private_bind_mount(&bad, alias).is_err());
        assert_eq!(d4_private_bind_mount(healthy, alias), Ok(()));
    }
}

/// A synthetic index binding the child's mapping key `key` to `OBJECT`,
/// as a deep scan that pinned a file under that key would: `identity` is
/// the pinned file's self-mapped identity; `magic` its filesystem.
fn index_binding(key: ObjectKey, identity: StatFileId, magic: Option<u64>) -> KnownKeyIndex {
    let checks = Checks {
        identities: BTreeMap::from([(OBJECT, Ok(identity))]),
        fs_magic: magic
            .map(|magic| BTreeMap::from([(OBJECT, Some(magic))]))
            .unwrap_or_default(),
        ..Checks::default()
    };
    KnownKeyIndex::build(
        [(key, Some(OBJECT))],
        &BTreeMap::from([(key, OBJECT)]),
        [],
        &checks,
    )
    .0
}

fn attribute_child(
    child: &SwapChild,
    snapshot: Vec<MapEntry>,
    index: &KnownKeyIndex,
) -> SweepAttribution {
    attribute_pid(child.pid as u32, snapshot, index)
}

fn attribute_pid(pid: u32, snapshot: Vec<MapEntry>, index: &KnownKeyIndex) -> SweepAttribution {
    attribute_unselected(
        &[(pid, snapshot)],
        &BTreeSet::new(),
        &BTreeSet::new(),
        index,
        &mut OsMemberProbe::default(),
        &mut CaptureWorkBudget::default(),
    )
}

/// Root on a btrfs TMPDIR, through the production probe: a process's
/// page is swapped (munmap, then mmap at the same address) for another
/// subvolume's file reached through the same path. Its maps render byte
/// for byte the same, so only a fresh `map_files` proof can tell: the
/// edge it had before the swap becomes an identity mismatch after it.
/// Guards against any proof ever being reused across an identical line.
#[test]
#[ignore = "root (map_files) on a btrfs TMPDIR: creates two subvolumes there"]
fn privileged_a_file_swapped_behind_an_identical_line_is_proved_as_the_new_file() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_parent = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path and buffer, read only on success.
    assert_eq!(
        unsafe { libc::statfs(c_parent.as_ptr(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: initialized by the successful statfs.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    let magic = (unsafe { stat.assume_init().f_type }) as u64 & 0xffff_ffff;
    assert_eq!(magic, 0x9123_683e, "TMPDIR must be on btrfs");
    create_subvolume(parent, "s");
    create_subvolume(parent, "t");
    let path = parent.join("s/libswap.so");
    std::fs::write(&path, vec![0xa5u8; 8192]).unwrap();
    std::fs::write(parent.join("t/libswap.so"), vec![0x5au8; 8192]).unwrap();
    let (a, b) = (
        std::fs::metadata(&path).unwrap(),
        std::fs::metadata(parent.join("t/libswap.so")).unwrap(),
    );
    assert_eq!(a.ino(), b.ino(), "fresh subvolumes repeat inode numbers");
    assert_ne!(a.dev(), b.dev());
    let held_a =
        crate::discovery::identity::self_mapped_file(&std::fs::File::open(&path).unwrap()).map(|mapped| mapped.identity)
            .expect("map_files is readable as root");

    let child = SwapChild::spawn(&path);
    let range = (child.address, child.address + 4096);
    let before = child.maps();
    let line = before
        .iter()
        .find(|entry| (entry.start, entry.end) == range)
        .expect("the child's mapping")
        .clone();
    let index = index_binding(ObjectKey::of(&line), held_a, None);
    let first = attribute_child(&child, before.clone(), &index);
    let pids: Vec<u32> = first.members.iter().map(|member| member.pid).collect();
    assert_eq!(pids, vec![child.pid as u32], "{:?}", first.member_losses);

    std::fs::rename(parent.join("s"), parent.join("s.old")).unwrap();
    std::fs::rename(parent.join("t"), parent.join("s")).unwrap();
    child.remap();
    let after = child.maps();
    assert_eq!(after, before, "the swapped mapping renders the same maps");
    let second = attribute_child(&child, after, &index);
    assert!(second.members.is_empty(), "{:?}", second.members);
    assert_eq!(
        second.losses.get(&AttributionLoss::IdentityMismatch),
        Some(&1),
        "{:?}",
        second.member_losses
    );
    drop(child);
    std::fs::remove_file(parent.join("s/libswap.so")).unwrap();
    std::fs::remove_file(parent.join("s.old/libswap.so")).unwrap();
    std::fs::remove_dir(parent.join("s")).unwrap();
    std::fs::remove_dir(parent.join("s.old")).unwrap();
}

/// Root on a btrfs TMPDIR, through the production cache-key constructor:
/// two equal-pin twins in two fresh subvolumes (one maps key and pin,
/// different bytes) never share an inspection, while each twin reuses
/// its own entry. The retry bound (200) covers the host-measured
/// 39-of-40 equal-ctime rate.
#[test]
#[ignore = "root on a btrfs TMPDIR: creates subvolume pairs until an equal-pin twin is found"]
fn privileged_btrfs_equal_pin_twins_use_their_own_inspections() {
    use scopekit_identity::file::change::pin_of;
    use crate::discovery::scan::{
        CaptureWorkBudget, InspectedFileKey, InventoryDiscoveryLimits, InventoryRetainedLimits,
        InventoryWindowLimits, WindowId,
    };
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use std::os::unix::fs::MetadataExt as _;

    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_parent = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path and buffer, read only on success.
    assert_eq!(
        unsafe { libc::statfs(c_parent.as_ptr(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: initialized by the successful statfs.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    let magic = (unsafe { stat.assume_init().f_type }) as u64 & 0xffff_ffff;
    assert_eq!(magic, 0x9123_683e, "TMPDIR must be on btrfs");

    // Two equal-size, different-byte valid ELFs: trailing bytes change the
    // digest without affecting the parse.
    let base = std::fs::read("/bin/true").unwrap();
    let bytes_a = [base.as_slice(), &[0xAAu8; 64]].concat();
    let bytes_b = [base.as_slice(), &[0xBBu8; 64]].concat();

    let mut pair = None;
    for i in 0..200u32 {
        let sub_a = format!("twin_a{i}");
        let sub_b = format!("twin_b{i}");
        create_subvolume(parent, &sub_a);
        create_subvolume(parent, &sub_b);
        let path_a = parent.join(format!("{sub_a}/lib.so"));
        let path_b = parent.join(format!("{sub_b}/lib.so"));
        // Back-to-back writes, like the host reproducer: the pair shares
        // its change time in 39 of 40 tries.
        std::fs::write(&path_a, &bytes_a).unwrap();
        std::fs::write(&path_b, &bytes_b).unwrap();
        let (a, b) = (
            std::fs::metadata(&path_a).unwrap(),
            std::fs::metadata(&path_b).unwrap(),
        );
        let pin_eq = (a.ino(), a.len(), (a.ctime(), a.ctime_nsec()))
            == (b.ino(), b.len(), (b.ctime(), b.ctime_nsec()));
        if pin_eq && a.dev() != b.dev() {
            pair = Some((path_a, path_b));
            break;
        }
        std::fs::remove_file(&path_a).unwrap();
        std::fs::remove_file(&path_b).unwrap();
        std::fs::remove_dir(parent.join(&sub_a)).unwrap();
        std::fs::remove_dir(parent.join(&sub_b)).unwrap();
    }
    let (path_a, path_b) = pair.expect("an equal-pin twin pair within 200 tries");

    let file_a = std::fs::File::open(&path_a).unwrap();
    let file_b = std::fs::File::open(&path_b).unwrap();
    // Positive controls: the fixture really collides on maps key and pin.
    let map_a = mapping_file_key(&file_a).unwrap();
    let map_b = mapping_file_key(&file_b).unwrap();
    assert_eq!(
        (map_a.device_major, map_a.device_minor, map_a.inode),
        (map_b.device_major, map_b.device_minor, map_b.inode),
        "twins share the maps key"
    );
    let pin_a = pin_of(&file_a).unwrap();
    assert_eq!(pin_a, pin_of(&file_b).unwrap(), "twins share the whole pin");
    let inspected_a = inspect_file(&file_a).unwrap();
    let inspected_b = inspect_file(&file_b).unwrap();
    assert_ne!(
        inspected_a.identity.sha256, inspected_b.identity.sha256,
        "twins have different bytes"
    );
    // The production keys differ by the held fd's device, so the budget
    // never hands one twin's inspection to the other.
    let key_a = InspectedFileKey::for_open_file(
        &file_a,
        Device {
            major: map_a.device_major,
            minor: map_a.device_minor,
        },
        map_a.inode,
        pin_a,
    )
    .unwrap();
    let key_b = InspectedFileKey::for_open_file(
        &file_b,
        Device {
            major: map_b.device_major,
            minor: map_b.device_minor,
        },
        map_b.inode,
        pin_a,
    )
    .unwrap();
    assert_ne!(key_a, key_b, "the subvolume device separates the twins");

    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(2, 1, 1, 1, 1, u64::MAX).unwrap();
    let limits = InventoryDiscoveryLimits::new(1024, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(budget.note_inspected_file(key_a, inspected_a.clone()));
    assert_eq!(
        budget.inspected_file(&key_b),
        None,
        "twin B must not reuse twin A's inspection"
    );
    assert_eq!(
        budget.inspected_file(&key_a).unwrap().identity.sha256,
        inspected_a.identity.sha256,
        "twin A reuses its own inspection"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();

    std::fs::remove_file(&path_a).unwrap();
    std::fs::remove_file(&path_b).unwrap();
    std::fs::remove_dir(path_a.parent().unwrap()).unwrap();
    std::fs::remove_dir(path_b.parent().unwrap()).unwrap();
}

/// A read-write snapshot of subvolume `source` as `dest`, both under
/// `parent` (`btrfs subvolume snapshot`, writable so cleanup removes the
/// files and rmdirs the snapshot). The snapshot keeps inode numbers,
/// sizes, change times and content; only the subvolume device differs.
fn snapshot_subvolume(parent: &std::path::Path, source: &str, dest: &str) {
    let status = std::process::Command::new("btrfs")
        .args(["subvolume", "snapshot"])
        .arg(parent.join(source))
        .arg(parent.join(dest))
        .status()
        .unwrap_or_else(|error| panic!("btrfs is required: {error}"));
    assert!(
        status.success(),
        "btrfs subvolume snapshot {source} {dest}: {status}"
    );
}

/// Pin one real file through the production scan-pinning path, as if a deep
/// scan had named it: the module carries the file's own maps key, so the
/// pin exercises the real open/identity/hash path.
fn pin_file_via_self_view(
    path: &std::path::Path,
    budget: &mut crate::discovery::scan::CaptureWorkBudget,
) -> (
    crate::discovery::identity::PinnedObjects,
    Vec<crate::discovery::scan::Skipped>,
) {
    use crate::discovery::identity::pin_scanned_view_objects;
    use crate::discovery::scan::ScannedModule;
    use crate::process::{ProcessView, ProcessViewId};
    use p11scope_manifest::identity::mapping_file_key;

    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let file = std::fs::File::open(path).unwrap();
    let mapping = mapping_file_key(&file).unwrap();
    let key = scopekit_procfs::maps::ObjectKey {
        device: Device {
            major: mapping.device_major,
            minor: mapping.device_minor,
        },
        inode: mapping.inode,
    };
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path: path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
    };
    pin_scanned_view_objects(&view, &[module], budget).unwrap()
}

/// Root on a btrfs TMPDIR, through the production scan-pinning path: a
/// subvolume snapshot keeps the maps key, pin and digest, so the original
/// and the snapshot collide on every pre-fix join; they must still not
/// merge (different subvolume devices), while the same file pinned twice
/// merges.
#[test]
#[ignore = "root on a btrfs TMPDIR: snapshots one subvolume and pins both copies"]
fn privileged_btrfs_snapshot_twins_do_not_merge() {
    use crate::discovery::scan::CaptureWorkBudget;
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use std::os::unix::fs::MetadataExt as _;

    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_parent = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path and buffer, read only on success.
    assert_eq!(
        unsafe { libc::statfs(c_parent.as_ptr(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: initialized by the successful statfs.
    #[allow(clippy::unnecessary_cast)]
    let magic = (unsafe { stat.assume_init().f_type }) as u64 & 0xffff_ffff;
    assert_eq!(magic, 0x9123_683e, "TMPDIR must be on btrfs");

    create_subvolume(parent, "snap_a");
    let path_a = parent.join("snap_a/lib.so");
    let bytes = std::fs::read("/bin/true").unwrap();
    std::fs::write(&path_a, &bytes).unwrap();
    snapshot_subvolume(parent, "snap_a", "snap_s");
    let path_s = parent.join("snap_s/lib.so");

    let file_a = std::fs::File::open(&path_a).unwrap();
    let file_s = std::fs::File::open(&path_s).unwrap();
    // Positive controls: the snapshot really collides on maps key and pin.
    let map_a = mapping_file_key(&file_a).unwrap();
    let map_s = mapping_file_key(&file_s).unwrap();
    assert_eq!(
        (
            map_a.mount_id,
            map_a.device_major,
            map_a.device_minor,
            map_a.inode
        ),
        (
            map_s.mount_id,
            map_s.device_major,
            map_s.device_minor,
            map_s.inode
        ),
        "twins share the whole mapping key"
    );
    let meta_a = file_a.metadata().unwrap();
    let meta_s = file_s.metadata().unwrap();
    assert_eq!(
        (
            meta_a.ino(),
            meta_a.len(),
            (meta_a.ctime(), meta_a.ctime_nsec())
        ),
        (
            meta_s.ino(),
            meta_s.len(),
            (meta_s.ctime(), meta_s.ctime_nsec())
        ),
        "twins share the whole pin"
    );
    assert_ne!(
        meta_a.dev(),
        meta_s.dev(),
        "twins differ only in the subvolume device"
    );
    let sha_a = inspect_file(&file_a).unwrap().identity.sha256.unwrap();
    let sha_s = inspect_file(&file_s).unwrap().identity.sha256.unwrap();
    assert_eq!(sha_a, sha_s, "twins share the content digest");

    let mut budget = CaptureWorkBudget::default();
    let (pins_a, skipped_a) = pin_file_via_self_view(&path_a, &mut budget);
    assert!(skipped_a.is_empty(), "{skipped_a:?}");
    let (pins_s, skipped_s) = pin_file_via_self_view(&path_s, &mut budget);
    assert!(skipped_s.is_empty(), "{skipped_s:?}");
    for (pins, sha, name) in [(&pins_a, &sha_a, "A"), (&pins_s, &sha_s, "S")] {
        let summaries: Vec<_> = pins.pinned().collect();
        assert_eq!(summaries.len(), 1, "twin {name} pins once");
        assert_eq!(
            summaries[0].sha256, *sha,
            "twin {name}'s entry names its own file"
        );
    }
    let mut combined = pins_a;
    let skipped = combined.absorb(pins_s);
    assert_eq!(combined.pinned().count(), 0, "twins must not merge");
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(
        skipped[0].reason.contains("physical identity is ambiguous"),
        "{skipped:?}"
    );

    // Healthy twin: the same file pinned twice still merges.
    let mut budget = CaptureWorkBudget::default();
    let (mut first, skipped) = pin_file_via_self_view(&path_a, &mut budget);
    assert!(skipped.is_empty(), "{skipped:?}");
    let (second, skipped) = pin_file_via_self_view(&path_a, &mut budget);
    assert!(skipped.is_empty(), "{skipped:?}");
    let skipped = first.absorb(second);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(first.pinned().count(), 1);

    std::fs::remove_file(&path_a).unwrap();
    std::fs::remove_file(&path_s).unwrap();
    std::fs::remove_dir(parent.join("snap_a")).unwrap();
    std::fs::remove_dir(parent.join("snap_s")).unwrap();
}

/// A private tmpfs mount with the given options, unmounted on drop.
struct TmpfsMount {
    _dir: tempfile::TempDir,
    mount: std::path::PathBuf,
}

impl TmpfsMount {
    fn with_options(options: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().join("mnt");
        std::fs::create_dir(&mount).unwrap();
        let status = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "-o", options, "tmpfs"])
            .arg(&mount)
            .status()
            .unwrap_or_else(|error| panic!("mount is required: {error}"));
        assert!(
            status.success(),
            "mount -t tmpfs -o {options}: {status} (this cell needs a kernel with \
             CONFIG_TMPFS_INODE64 for the inode32/inode64 options)"
        );
        Self { _dir: dir, mount }
    }

    /// The same file system at a second place.
    fn mounted_again(&self) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().join("mnt");
        std::fs::create_dir(&mount).unwrap();
        let status = std::process::Command::new("mount")
            .arg("--bind")
            .args([&self.mount, &mount])
            .status()
            .unwrap();
        assert!(status.success(), "mount --bind: {status}");
        Self { _dir: dir, mount }
    }
}

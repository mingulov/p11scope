
/// The zombie group image is independent of sibling tests: a temp
/// provider mapping alive in this process at spawn time, then unmapped
/// and deleted between the two maps reads (exactly what a concurrent
/// test's tempdir teardown does in the shared lib-test process), must
/// not disturb the strict like-for-like equality — the group image
/// never inherits sibling mappings. A sibling churn thread maps and
/// deletes temp providers across the fixture window for the concurrent
/// shape. Both reads must also positively exclude the sibling temp
/// image (not merely agree with each other).
#[test]
fn zombie_group_maps_independent_of_sibling_temp_unmap() {
    // A sibling temp provider, mapped in this process before the spawn.
    let dir = tempfile::tempdir().expect("sibling tempdir creates");
    let so_path = dir.path().join("provider.so");
    std::fs::write(&so_path, vec![0x7fu8; 4096]).expect("sibling provider writes");
    let needle: Vec<u8> = std::fs::canonicalize(&so_path)
        .expect("sibling provider canonicalizes")
        .into_os_string()
        .into_encoded_bytes();
    let file = std::fs::File::open(&so_path).expect("sibling provider opens");
    // SAFETY: a private read-only mapping of the held sibling bytes.
    let at = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(at, libc::MAP_FAILED, "sibling provider maps");
    // Concurrent shape: a sibling thread mapping and deleting temp
    // providers across the fixture window (bounded and infallible, so a
    // failure here breaks the loop instead of hanging the join).
    let churn_dir = tempfile::tempdir().expect("churn tempdir creates");
    let churn = std::thread::spawn(move || {
        for round in 0..2000u32 {
            let path = churn_dir.path().join(format!("churn-{round}.so"));
            if std::fs::write(&path, [0x5cu8; 4096]).is_err() {
                break;
            }
            let Ok(churn_file) = std::fs::File::open(&path) else {
                break;
            };
            // SAFETY: a private read-only mapping of the held churn bytes.
            let mapped = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    churn_file.as_raw_fd(),
                    0,
                )
            };
            if mapped == libc::MAP_FAILED {
                break;
            }
            // SAFETY: exactly the mapping above.
            if unsafe { libc::munmap(mapped, 4096) } != 0 {
                break;
            }
            drop(churn_file);
            if std::fs::remove_file(&path).is_err() {
                break;
            }
        }
    });
    // The same strict comparison as the custody twin.
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    let mut io = OsConfirmIo::default();
    let mut budget = CaptureWorkBudget::default();
    let prepared = prepare_confirmation(&mut io, group.tgid, &BTreeSet::new(), &mut budget, None)
        .expect("a zombie group with a live survivor prepares");
    assert!(
        !prepared.entries.is_empty(),
        "survivor maps, not empty leader maps"
    );
    // Sibling teardown between the two reads: unmap and delete the temp
    // provider, exactly like a concurrent test dropping its tempdir.
    // SAFETY: exactly the sibling mapping above.
    assert_eq!(
        unsafe { libc::munmap(at, 4096) },
        0,
        "sibling provider unmaps"
    );
    drop(file);
    std::fs::remove_file(&so_path).expect("sibling provider deletes");
    let maps_file =
        std::fs::File::open(format!("/proc/{}/task/{}/maps", group.tgid, group.survivor))
            .expect("survivor maps open");
    let mut reread_budget = CaptureWorkBudget::default();
    let expect = crate::discovery::scan::read_maps_or_refuse(
        maps_file,
        &mut reread_budget,
        crate::attach::monotonic_ns,
    )
    .expect("survivor maps read");
    churn.join().expect("churn thread joins");
    // Strict equality — never weakened — and the positive pin: the
    // sibling temp image appears in NEITHER read.
    assert_eq!(prepared.entries, expect);
    for (side, entries) in [("prepared", &prepared.entries), ("reread", &expect)] {
        assert!(
            !entries.iter().any(|entry| entry
                .raw_path
                .as_ref()
                .is_some_and(|path| path.windows(needle.len()).any(|window| window == needle))),
            "sibling temp image leaks into the {side} read"
        );
    }
}

/// The member's original is the confirm pin's own pidfd (duplicated),
/// never a fresh numeric reopen: both fds name the same open file
/// description (`kcmp KCMP_FILE`). A numeric reopen would name the same
/// process through a different description — and the wrong process
/// after a pid recycle.
#[test]
fn member_original_is_the_confirm_pin_not_a_numeric_reopen() {
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    let mut io = OsConfirmIo::default();
    let mut budget = CaptureWorkBudget::default();
    let prepared = prepare_confirmation(&mut io, group.tgid, &BTreeSet::new(), &mut budget, None)
        .expect("a zombie group with a live survivor prepares");
    assert!(
        prepared.member.is_some(),
        "prepare carries the survivor member"
    );
    let minter = io.minter.as_ref().expect("mint stashes its original");
    let confirm = prepared.pin.pin.pidfd().expect("confirm pin has a pidfd");
    let original = minter.pin.pidfd().expect("original has a pidfd");
    assert!(
        same_open_file_description(confirm, original),
        "the member original is the confirm pin's own pidfd, not a numeric reopen"
    );
}

/// Whether two fds of this process name the same open file description.
/// `kcmp` has no libc wrapper on Linux, so this issues the raw syscall
/// (`KCMP_FILE`); same-process comparison needs no privilege. A broken
/// probe fails the twin rather than passing vacuously.
fn same_open_file_description(first: BorrowedFd<'_>, second: BorrowedFd<'_>) -> bool {
    const KCMP_FILE: libc::c_long = 0;
    let pid = std::process::id() as libc::c_long;
    // SAFETY: a pure comparison of two owned fds; sends nothing.
    let compared = unsafe {
        libc::syscall(
            libc::SYS_kcmp,
            pid,
            pid,
            KCMP_FILE,
            first.as_raw_fd() as libc::c_long,
            second.as_raw_fd() as libc::c_long,
        )
    };
    if compared != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        assert_eq!(errno, 0, "the kcmp probe itself failed");
        return false;
    }
    true
}

#[test]
fn zombie_group_with_two_live_survivors_stays_exited_at_sweep_seam() {
    let group = ZombieLeaderGroup::spawn_two();
    wait_leader_zombie(group.tgid);
    assert_two_survivors(&group);
    let mut io = OsConfirmIo::default();
    let mut budget = CaptureWorkBudget::default();
    let out = prepare_confirmation(&mut io, group.tgid, &BTreeSet::new(), &mut budget, None);
    assert!(
        matches!(out, Err(Confirmation::Exited)),
        "a zombie group with two live survivors mints no member and stays exited at the seam"
    );
}

#[test]
fn member_confirm_leaves_shared_census_quiescent() {
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    let policy = SegmentPolicy::from_headroom(6, 1, 1);
    let owner = ReservationOwner::new(policy);
    let resources = owner.batch();
    let mut io = OsConfirmIo::default();
    let mut budget = CaptureWorkBudget::default();
    let prepared = prepare_confirmation(
        &mut io,
        group.tgid,
        &BTreeSet::new(),
        &mut budget,
        Some(&resources),
    )
    .expect("member confirm prepares");
    assert!(
        prepared.member.is_some(),
        "shared-owner confirm carries the member"
    );
    // The census boundary refuses while the confirm holds its pin.
    assert!(
        owner.reconcile(policy).is_err(),
        "a live confirm blocks the census"
    );
    drop(prepared);
    assert_eq!(
        owner.snapshot().used,
        [0; 4],
        "a dropped member leaves no shared lease"
    );
    // ... and passes once the member dropped before the boundary.
    owner
        .reconcile(policy)
        .expect("census passes after the member dropped");
}

/// A zombie-leader group whose shared mm holds one mapping of `path` (at
/// a child-chosen address): the forked child re-execs this test binary
/// in helper mode, and the helper opens and maps the file, reports the
/// address, raw-clones a survivor, then exits its leader thread. Only
/// async-signal-safe calls run post-fork. Killed and reaped on drop.
struct ZombieMapperGroup {
    tgid: u32,
    survivor: u32,
    address: u64,
}

impl ZombieMapperGroup {
    fn spawn(path: &std::path::Path, exec: bool) -> Self {
        // Eight address bytes from the child, then four tid bytes from the
        // survivor (whose write end stays open, so read exactly this many).
        let (mut pipes, mut report) = ([0; 2], [0u8; 12]);
        // SAFETY: two valid two-element arrays for pipe2.
        assert_eq!(
            unsafe { libc::pipe2(pipes.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: pipe2 just returned these owned fds; owned from creation
        // so a report-read panic cannot strand the read end.
        let read_fd = unsafe { OwnedFd::from_raw_fd(pipes[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(pipes[1]) };
        // The survivor's parent-death owner, stored before the fork it
        // inherits (see `SURVIVOR_OWNER_PID`) and carried explicitly
        // across the exec (the exec wipes the store, so the helper must
        // never sample `getppid`).
        let owner = std::process::id();
        crate::fixture_guard::SURVIVOR_OWNER_PID.store(owner, std::sync::atomic::Ordering::Release);
        let mut path_var = b"P11SCOPE_D4Z_PATH=".to_vec();
        path_var.extend_from_slice(path.as_os_str().as_encoded_bytes());
        let bundle = HelperExec::with_vars(&[
            b"P11SCOPE_D4Z_MODE=mapper".to_vec(),
            format!("P11SCOPE_D4Z_WFD={}", write_fd.as_raw_fd()).into_bytes(),
            path_var,
            format!("P11SCOPE_D4Z_EXEC={}", u8::from(exec)).into_bytes(),
            format!("P11SCOPE_D4Z_OWNER={owner}").into_bytes(),
        ]);
        // SAFETY: the child only arms parent death, closes pipe ends,
        // clears CLOEXEC on its inherited copies, and execs the helper
        // bundle; no allocator, no pthread, no locks.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // SAFETY: post-fork child state for `exec_child`.
            unsafe {
                bundle.exec_child(owner, &[write_fd.as_raw_fd()], &[read_fd.as_raw_fd()]);
            }
        }
        let mut guard = D4ChildGuard { pid, armed: true };
        // The parent keeps the read end and closes its write copy.
        drop(write_fd);
        let mut done = 0;
        while done < report.len() {
            // SAFETY: reading into a valid stack buffer.
            let got = unsafe {
                libc::read(
                    read_fd.as_raw_fd(),
                    report.as_mut_ptr().add(done).cast(),
                    report.len() - done,
                )
            };
            assert!(got > 0, "mapper child never reported address+tid");
            done += got as usize;
        }
        drop(read_fd);
        guard.armed = false;
        let address = u64::from_ne_bytes(report[0..8].try_into().expect("address bytes"));
        let survivor = u32::from_ne_bytes(report[8..12].try_into().expect("tid bytes"));
        assert_ne!(address, 0, "mapped address is real");
        assert_ne!(survivor, 0, "survivor tid is real");
        Self {
            tgid: pid as u32,
            survivor,
            address,
        }
    }

    /// Live task IDs of the group, sorted.
    fn tasks(&self) -> Vec<u32> {
        let mut tasks: Vec<u32> = std::fs::read_dir(format!("/proc/{}/task", self.tgid))
            .expect("task lists")
            .map(|entry| {
                entry
                    .expect("entry reads")
                    .file_name()
                    .to_string_lossy()
                    .parse()
                    .expect("numeric task id")
            })
            .collect();
        tasks.sort();
        tasks
    }

    /// The survivor's maps through the production maps reader.
    fn maps(&self) -> Vec<MapEntry> {
        let file = std::fs::File::open(format!("/proc/{}/task/{}/maps", self.tgid, self.survivor))
            .expect("survivor maps open");
        crate::discovery::scan::read_maps_or_refuse(
            file,
            &mut CaptureWorkBudget::default(),
            crate::attach::monotonic_ns,
        )
        .expect("survivor maps read")
    }
}

impl Drop for ZombieMapperGroup {
    fn drop(&mut self) {
        unsafe {
            // SIGKILL to the TGID stops the survivor; the leader is dead.
            libc::kill(self.tgid as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            while libc::waitpid(self.tgid as libc::pid_t, &mut status, 0) < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ECHILD) {
                    break;
                }
                assert_eq!(err, Some(libc::EINTR));
            }
        }
    }
}

fn assert_mapper_lone_survivor(group: &ZombieMapperGroup) {
    assert_ne!(group.survivor, group.tgid, "survivor is a nonleader");
    let tasks = group.tasks();
    assert!(
        tasks.contains(&group.survivor),
        "survivor {} listed in {tasks:?}",
        group.survivor
    );
    for task in &tasks {
        assert!(
            *task == group.survivor || *task == group.tgid,
            "unexpected task {task} in {tasks:?}"
        );
    }
}

/// Userspace attribution of one zombie TGID through the production
/// probe. Mirrors `attribute_child` for pids without a `SwapChild`.
fn d4_zombie_attribute_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    index: &KnownKeyIndex,
) -> SweepAttribution {
    attribute_unselected(
        &[(pid, snapshot)],
        &BTreeSet::new(),
        &BTreeSet::new(),
        index,
        &mut OsMemberProbe::default(),
        &mut CaptureWorkBudget::default(),
    )
}

/// Kernel attribution of one zombie TGID: a fresh generation with
/// validated slots, zero fallback and zero userspace reads. Mirrors
/// `d4_kernel_collision_attribution`, which is bound to `SwapChild`.
#[allow(clippy::too_many_arguments)]
fn d4_zombie_kernel_attribution_for_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    pins: &crate::discovery::identity::PinnedObjects,
    object: PinnedObjectId,
    key: ObjectKey,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
) -> SweepAttribution {
    use crate::discovery::kernel_identity::{AnchorPass, ExaminedCustody, KernelMemberProbe};
    use std::sync::{Arc, Mutex};

    let (mut index, refused) = KnownKeyIndex::build(
        [(key, Some(object))],
        &BTreeMap::from([(key, object)]),
        [],
        pins,
    );
    assert!(refused.is_empty(), "{refused:?}");
    assert!(
        index.map_files_keys().contains(&key),
        "Btrfs collision must require actual per-range proof"
    );
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0);
    let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
    custody
        .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
        .expect("shared physical reservation owner");
    let pass = AnchorPass::prepare(pins, [(key, object)], custody);
    assert!(pass.fallback.is_empty(), "{:?}", pass.fallback);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut installed = session
        .install_anchors(pass, generation, deadline)
        .expect("install actual held-file anchors");
    let trace = Arc::new(Mutex::new(ProofTrace::default()));
    let out = {
        let mut probe = KernelMemberProbe::new(
            &mut installed,
            OsConfirmIo::with_pool(None).observing(trace.clone()),
            deadline,
        );
        probe
            .install_expectations(&mut index)
            .expect("actual validated anchor expectations");
        assert!(
            index
                .match_slots
                .get(&key)
                .is_some_and(|slots| !slots.is_empty()),
            "the held provider has no validated actual kernel slot"
        );
        let mut budget = CaptureWorkBudget::default();
        assert!(
            !budget.has_collection_work(),
            "exercise actual kernel proof, not scoped fallback"
        );
        attribute_unselected(
            &[(pid, snapshot)],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index,
            &mut probe,
            &mut budget,
        )
    };
    drop(installed);
    let fallback = session.fallback_totals();
    assert_eq!(fallback.passes, 0, "{fallback:?}");
    assert_eq!(fallback.pids, 0, "{fallback:?}");
    assert_eq!(fallback.keys, 0, "{fallback:?}");
    assert!(fallback.first_reason.is_none(), "{fallback:?}");
    assert!(
        trace.lock().unwrap().reads.is_empty(),
        "the required kernel leg performed userspace range-proof reads"
    );
    out
}

/// Zombie-leader collision parity plus the data-only twin: three
/// leader-zombie groups (one mapping the held file executably, one
/// mapping the distinct equal-byte colliding file executably, one
/// mapping the held file data-only), each with exactly one live
/// survivor. Both backends must agree: edge / named mismatch / unsettled
/// data with zero proof demand, on fresh generations without fallback.
#[test]
#[ignore = "root Btrfs disk TMPDIR plus eligible BTF/task_vma identity; zombie survivor collision parity"]
fn privileged_d4_btrfs_zombie_leader_collision_and_dataonly_twins() {
    use crate::discovery::identity::{PinnedObjects, test_fixture::real_scan_pin};
    use crate::discovery::kernel_identity::IdentitySession;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt as _;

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
    let a_path = parent.join("a/libzombie.so");
    let b_path = parent.join("b/libzombie.so");
    std::fs::write(&a_path, vec![0x5cu8; 8192]).unwrap();
    std::fs::copy(&a_path, &b_path).unwrap();
    let a_file = std::fs::File::open(&a_path).unwrap();
    let b_file = std::fs::File::open(&b_path).unwrap();
    let a = a_file.metadata().unwrap();
    let b = b_file.metadata().unwrap();
    assert_eq!(
        std::fs::read(&a_path).unwrap(),
        std::fs::read(&b_path).unwrap()
    );
    assert_eq!(
        a.ino(),
        b.ino(),
        "fresh subvolume files share the inode number"
    );
    assert_ne!(
        (a.dev(), a.ino()),
        (b.dev(), b.ino()),
        "full physical IDs must differ"
    );

    let group_a = ZombieMapperGroup::spawn(&a_path, true);
    let group_b = ZombieMapperGroup::spawn(&b_path, true);
    let group_data = ZombieMapperGroup::spawn(&a_path, false);
    for group in [&group_a, &group_b, &group_data] {
        wait_leader_zombie(group.tgid);
        assert_mapper_lone_survivor(group);
    }
    let snapshots = [group_a.maps(), group_b.maps(), group_data.maps()];
    fn line_at(snapshot: &[MapEntry], address: u64) -> &MapEntry {
        snapshot
            .iter()
            .find(|entry| entry.start == address)
            .expect("independent live mapping")
    }
    let a_text = line_at(&snapshots[0], group_a.address);
    let b_text = line_at(&snapshots[1], group_b.address);
    let a_data = line_at(&snapshots[2], group_data.address);
    assert_eq!(a_text.permissions, *b"r-xp");
    assert_eq!(b_text.permissions, *b"r-xp");
    assert_eq!(a_data.permissions, *b"r--p");
    let key = ObjectKey::of(a_text);
    for entry in [b_text, a_data] {
        assert_eq!(
            ObjectKey::of(entry),
            key,
            "actual lexical collision, not scripted keys"
        );
    }
    let digest = p11scope_manifest::identity::hex(&Sha256::digest(std::fs::read(&a_path).unwrap()));
    let pins: PinnedObjects = real_scan_pin(&a_path, Some(key), 0, &digest);
    let object = pins.pinned().next().expect("actual held-file pin").id;
    let (userspace_index, refused) = KnownKeyIndex::build(
        [(key, Some(object))],
        &BTreeMap::from([(key, object)]),
        [],
        &pins,
    );
    assert!(refused.is_empty(), "{refused:?}");
    assert!(userspace_index.map_files_keys().contains(&key));
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session = IdentitySession::probe_and_load(&btf, probe_dir.path())
        .expect("actual strict-loaded kernel session; no refused/fallback positive");
    for (position, group) in [&group_a, &group_b, &group_data].into_iter().enumerate() {
        let userspace =
            d4_zombie_attribute_pid(group.tgid, snapshots[position].clone(), &userspace_index);
        let kernel = d4_zombie_kernel_attribution_for_pid(
            group.tgid,
            snapshots[position].clone(),
            &pins,
            object,
            key,
            &mut session,
            position as u64 + 1,
        );
        assert_eq!(
            userspace.members, kernel.members,
            "exact same-population backend members"
        );
        assert_eq!(
            userspace.losses, kernel.losses,
            "same actual loss classifications"
        );
        for (backend, out) in [("userspace", userspace), ("kernel", kernel)] {
            let members: Vec<_> = out.members.iter().map(|member| member.pid).collect();
            match position {
                0 => {
                    assert_eq!(members, [group.tgid], "{backend} exact zombie caller");
                    assert_eq!(
                        out.members[0]
                            .objects
                            .iter()
                            .map(|matched| (matched.key, matched.object))
                            .collect::<Vec<_>>(),
                        [(key, object)],
                        "{backend} exact held original-provider edge"
                    );
                    assert!(out.losses.is_empty(), "{backend}: {:?}", out.member_losses);
                    assert_eq!(out.probed, 1, "{backend} nonempty executable proof demand");
                }
                1 => {
                    assert!(
                        members.is_empty(),
                        "{backend} attributed the distinct equal-byte file"
                    );
                    assert_eq!(
                        out.losses,
                        BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)])
                    );
                    assert_eq!(out.probed, 1, "{backend} real negative proof demand");
                }
                2 => {
                    assert!(
                        members.is_empty(),
                        "{backend} attributed a data-only mapping"
                    );
                    assert!(out.losses.is_empty(), "{backend}: {:?}", out.member_losses);
                    assert_eq!(
                        out.probed, 0,
                        "{backend} data-only input costs no executable proof"
                    );
                }
                _ => unreachable!(),
            }
        }
        assert_mapper_lone_survivor(group);
    }
    eprintln!(
        "D4_ZOMBIE_COLLISION groups={}/{}/{} userspace=1/0/0 kernel=1/0/0 \
         equal_bytes=true lexical_collision=true fallback=none",
        group_a.tgid, group_b.tgid, group_data.tgid
    );
    drop((group_a, group_b, group_data));
    drop((session, pins, a_file, b_file));
    std::fs::remove_file(&a_path).unwrap();
    std::fs::remove_file(&b_path).unwrap();
    std::fs::remove_dir(parent.join("a")).unwrap();
    std::fs::remove_dir(parent.join("b")).unwrap();
}

/// ESRCH text the real kernel returns for a zombie-leader `map_files`
/// stat (privileged open succeeds, `fstatat` fails ESRCH); see
/// `evidence/r4/zombie2-userspace.strace`.
fn zombie_leader_esrch() -> String {
    std::io::Error::from_raw_os_error(libc::ESRCH).to_string()
}

/// The fixture confirm pin: the real open result, so the mint derives
/// its original from the confirm pin like production (never a numeric
/// reopen). `open` stays infallible; the mint propagates a stored error.
struct ZombieProofPin {
    pin: Result<std::sync::Arc<crate::process::PidPin>, String>,
}

/// `ConfirmIo` whose leader-path range reads fail exactly like the real
/// kernel for a zombie leader (ESRCH) and whose member-path reads
/// succeed with the canned per-inode identity. Mint acquires the real
/// survivor, so routing (stash vs leader) is what the tests pin.
struct ZombieProofIo {
    entries: Vec<MapEntry>,
    survivor: u32,
    member_owner: ReservationOwner,
    stashed: Option<crate::discovery::retained_member::RetainedGroupMember>,
    minter: Option<ReservedPin<std::sync::Arc<crate::process::PidPin>>>,
    member_reads: std::rc::Rc<std::cell::RefCell<Vec<(u64, u64)>>>,
    leader_reads: std::rc::Rc<std::cell::RefCell<Vec<(u64, u64)>>>,
}

impl ZombieProofIo {
    fn canned(
        entries: Vec<MapEntry>,
        survivor: u32,
        member_reads: std::rc::Rc<std::cell::RefCell<Vec<(u64, u64)>>>,
        leader_reads: std::rc::Rc<std::cell::RefCell<Vec<(u64, u64)>>>,
    ) -> Self {
        Self {
            entries,
            survivor,
            // Two retained slots, like the production member owner: the
            // member directory plus the dup'd original pidfd.
            member_owner: ReservationOwner::new(SegmentPolicy::from_headroom(64, 1, 2)),
            stashed: None,
            minter: None,
            member_reads,
            leader_reads,
        }
    }

    fn identity_for(&self, start: u64, end: u64) -> FileIdentity {
        self.entries
            .iter()
            .find(|entry| (entry.start, entry.end) == (start, end))
            .map(|entry| super::vm_file(entry.inode))
            .unwrap_or_else(|| super::vm_file(super::PROVIDER))
    }
}

impl ConfirmIo for ZombieProofIo {
    type Pin = ZombieProofPin;

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        Ok(ZombieProofPin {
            pin: crate::process::PidPin::open(pid).map(std::sync::Arc::new),
        })
    }

    fn start_time(&self, _: &Self::Pin) -> Option<u64> {
        Some(4_242)
    }

    fn still_the_same(&self, _: &Self::Pin) -> bool {
        true
    }

    fn exe(&self, _: u32) -> Option<ExeIdentity> {
        if let Some(member) = &self.stashed {
            return member.read_exe_identity();
        }
        Some(super::exe())
    }

    fn maps(&mut self, _: u32, _: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        Ok(self.entries.clone())
    }

    fn gone(&self, pid: u32) -> bool {
        if self
            .stashed
            .as_ref()
            .is_some_and(|member| member.selector().is_ok())
        {
            return false;
        }
        crate::process::process_is_zombie(pid)
    }

    fn mapped_file(&mut self, _: u32, start: u64, end: u64) -> Result<FileIdentity, String> {
        if self.stashed.is_some() {
            self.member_reads.borrow_mut().push((start, end));
            Ok(self.identity_for(start, end))
        } else {
            self.leader_reads.borrow_mut().push((start, end));
            Err(zombie_leader_esrch())
        }
    }

    fn mint_member(
        &mut self,
        pid: u32,
        pin: &Self::Pin,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), Confirmation> {
        use crate::discovery::retained_member::RetainedGroupMember;
        self.stashed = None;
        self.minter = None;
        if !crate::process::process_is_zombie(pid) {
            return Ok(());
        }
        // The original derives from the confirm pin (duplicated), never
        // a numeric reopen; its lease is reserved before the dup, like
        // production.
        let held = pin
            .pin
            .clone()
            .map_err(|error| Confirmation::Lost(AttributionLoss::MapFilesUnavailable, error))?;
        let lease = self
            .member_owner
            .batch()
            .pin()
            .map_err(|error| {
                Confirmation::Lost(
                    AttributionLoss::MapFilesUnavailable,
                    crate::discovery::sweep_attribution::lease_refusal(error),
                )
            })?;
        let original =
            std::sync::Arc::new(held.try_clone().map_err(|error| {
                Confirmation::Lost(AttributionLoss::MapFilesUnavailable, error)
            })?);
        let deadline = Instant::now() + Duration::from_secs(10);
        match RetainedGroupMember::acquire(
            &original,
            self.survivor,
            &self.member_owner,
            budget,
            deadline,
        ) {
            Ok(member) => {
                self.stashed = Some(member);
                self.minter = Some(ReservedPin {
                    pin: original,
                    _lease: Some(lease),
                });
                Ok(())
            }
            Err(_) => Ok(()),
        }
    }

    fn take_member(&mut self) -> Option<crate::discovery::retained_member::RetainedGroupMember> {
        self.stashed.take()
    }

    fn return_member(
        &mut self,
        _pid: u32,
        member: Option<crate::discovery::retained_member::RetainedGroupMember>,
    ) {
        self.stashed = member;
    }
}

struct ZombieProofProbe {
    entries: Vec<MapEntry>,
    survivor: u32,
    member_reads: std::rc::Rc<std::cell::RefCell<Vec<(u64, u64)>>>,
    leader_reads: std::rc::Rc<std::cell::RefCell<Vec<(u64, u64)>>>,
}

impl MemberProbe for ZombieProofProbe {
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        let mut io = ZombieProofIo::canned(
            self.entries.clone(),
            self.survivor,
            self.member_reads.clone(),
            self.leader_reads.clone(),
        );
        confirm_with_resources(&mut io, pid, prove, budget, None)
    }

    fn stat_ranges(
        &mut self,
        _: u32,
        _: &[(u64, u64)],
        _: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        MappedIdentities::new()
    }
}

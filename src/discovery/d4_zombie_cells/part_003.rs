
#[test]
fn zombie_survivor_confirm_routes_range_proofs_through_member() {
    // Custody first: prepare must carry the survivor, so a later
    // attribution failure pins routing, not minting.
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    let member_reads = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let leader_reads = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut io = ZombieProofIo::canned(
        super::provider_caller(),
        group.survivor,
        member_reads.clone(),
        leader_reads.clone(),
    );
    let mut budget = CaptureWorkBudget::default();
    let prepared = prepare_confirmation(
        &mut io,
        group.tgid,
        &BTreeSet::from([super::key(super::PROVIDER)]),
        &mut budget,
        None,
    )
    .expect("member confirm prepares");
    let selector = prepared
        .member
        .as_ref()
        .expect("prepare carries the survivor")
        .selector()
        .expect("carried member selects");
    assert_eq!(selector.tgid(), group.tgid);
    assert_eq!(selector.tid(), group.survivor);
    drop(prepared);
    drop(io);
    // Then attribution: leader-path reads fail ESRCH like the real
    // kernel, member-path reads succeed, so the group attributes with
    // its held object only when proofs route through the member.
    let checks = super::Checks::default();
    let index = super::provider_index(&checks);
    let member_reads = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let leader_reads = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut probe = ZombieProofProbe {
        entries: super::provider_caller(),
        survivor: group.survivor,
        member_reads: member_reads.clone(),
        leader_reads: leader_reads.clone(),
    };
    let mut budget = CaptureWorkBudget::default();
    let out = attribute_unselected(
        &[(group.tgid, super::provider_caller())],
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index,
        &mut probe,
        &mut budget,
    );
    assert_eq!(
        out.members.len(),
        1,
        "zombie survivor attributes through member proofs: {out:?}"
    );
    assert_eq!(out.members[0].pid, group.tgid);
    assert_eq!(out.members[0].objects.len(), 1);
    assert_eq!(out.members[0].objects[0].key, super::key(super::PROVIDER));
    assert_eq!(out.members[0].objects[0].object, super::OBJECT);
    assert!(out.losses.is_empty(), "{:?}", out.member_losses);
    assert_eq!(out.probed, 1);
    assert!(
        !member_reads.borrow().is_empty(),
        "member reads served the proofs"
    );
    assert!(
        leader_reads.borrow().is_empty(),
        "no leader-path range reads: {:?}",
        leader_reads.borrow()
    );
}

struct ZombieUserspaceHook;

impl crate::discovery::confirm_shards::SegmentProof for ZombieUserspaceHook {
    fn prove<'r>(
        &'r mut self,
        _batch: &crate::discovery::confirm_shards::AcceptedBatch<'_>,
        _budget: &mut CaptureWorkBudget,
        _resources: &IoResources,
    ) -> crate::discovery::kernel_identity::ProofDecision<'r> {
        crate::discovery::kernel_identity::ProofDecision::Userspace(
            crate::discovery::kernel_identity::RunFailure::AttachOrRead,
        )
    }
}

#[test]
fn zombie_survivor_segment_fallback_routes_range_proofs_through_member() {
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    let member_reads = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let leader_reads = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut io = ZombieProofIo::canned(
        super::provider_caller(),
        group.survivor,
        member_reads.clone(),
        leader_reads.clone(),
    );
    let policy = SegmentPolicy::from_headroom(16, 1, 1);
    let owner = ReservationOwner::new(policy);
    let resources = owner.batch();
    let mut budget = CaptureWorkBudget::default();
    let prove = BTreeSet::from([super::key(super::PROVIDER)]);
    let prepared = prepare_confirmation(&mut io, group.tgid, &prove, &mut budget, Some(&resources))
        .expect("member confirm prepares");
    assert!(
        prepared.member.is_some(),
        "segment fallback carries the survivor"
    );
    let mut hook = ZombieUserspaceHook;
    let confirmation = crate::discovery::confirm_shards::prove_and_finish_prepared(
        &mut io,
        group.tgid,
        prepared,
        &mut hook,
        &resources,
        &mut budget,
    );
    let read = match confirmation {
        Confirmation::Confirmed(read) => read,
        other => panic!("segment fallback confirms through member proofs: {other:?}"),
    };
    for entry in super::provider_caller()
        .iter()
        .filter(|entry| is_caller_range(entry))
    {
        if ObjectKey::of(entry) != super::key(super::PROVIDER) {
            continue;
        }
        assert_eq!(
            read.mapped.get(&(entry.start, entry.end)),
            Some(&RangeProof::MapFiles(super::vm_file(super::PROVIDER))),
            "provider text proves through the member: {:?}",
            read.mapped
        );
    }
    assert!(
        !member_reads.borrow().is_empty(),
        "member reads served the fallback"
    );
    assert!(
        leader_reads.borrow().is_empty(),
        "no leader-path range reads: {:?}",
        leader_reads.borrow()
    );
    drop(io);
    assert_eq!(
        owner.snapshot().used,
        [0; 4],
        "member fallback leaves no shared lease"
    );
    owner
        .reconcile(policy)
        .expect("census passes after member fallback");
}

/// A fresh caller adapter on the production process source, for the
/// cold-admission twins below.
fn cold_caller_adapter() -> crate::discovery::caller_registry::CallerAdapter<
    crate::discovery::caller_registry::OsProcessSource,
> {
    use crate::discovery::caller_registry::{
        CallerAdapter, CallerRegistry, OsProcessSource, RegistryLimits,
    };
    CallerAdapter::new(
        OsProcessSource,
        CallerRegistry::new(RegistryLimits::default_limits()).semantic_storage_reserver(),
    )
}

/// A zombie-leader group parented by a helper child, never by the test:
/// the helper forks the group (one survivor), reports (tgid, survivor)
/// over a pipe, then parks in `pause()`. Killed and reaped on drop; the
/// zombie reparents away once the helper dies.
struct HelperHeldZombie {
    helper: u32,
    tgid: u32,
    survivor: u32,
}

impl HelperHeldZombie {
    fn spawn() -> Self {
        let (mut outer, mut inner, mut report) = ([0; 2], [0; 2], [0u8; 8]);
        // SAFETY: valid two-element arrays for pipe2.
        assert_eq!(
            unsafe { libc::pipe2(outer.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        assert_eq!(
            unsafe { libc::pipe2(inner.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: pipe2 just returned these owned fds; owned from creation
        // so a fork failure or report-read panic cannot strand them.
        let outer_read = unsafe { OwnedFd::from_raw_fd(outer[0]) };
        let outer_write = unsafe { OwnedFd::from_raw_fd(outer[1]) };
        let inner_read = unsafe { OwnedFd::from_raw_fd(inner[0]) };
        let inner_write = unsafe { OwnedFd::from_raw_fd(inner[1]) };
        // The inner leader bundle is fully built before the outer fork:
        // the outer child must not allocate after forking the
        // multi-threaded harness (its allocator may hold another
        // thread's lock), so it only patches the placeholder owner,
        // forks the inner child, forwards the TID report with raw
        // syscalls, and parks.
        let bundle = HelperExec::with_vars(&[
            b"P11SCOPE_D4Z_MODE=leader".to_vec(),
            format!("P11SCOPE_D4Z_WFD={}", inner_write.as_raw_fd()).into_bytes(),
            b"P11SCOPE_D4Z_COUNT=1".to_vec(),
            format!("P11SCOPE_D4Z_OWNER={:010}", 0).into_bytes(),
        ]);
        let owner_value_ptr = {
            let prefix = b"P11SCOPE_D4Z_OWNER=".len();
            // SAFETY: the bundle just built the placeholder owner var at index 3.
            unsafe { bundle.env[3].as_ptr().add(prefix) as *mut u8 }
        };
        let owner_outer = std::process::id();
        let outer_read_fd = outer_read.as_raw_fd();
        let outer_write_fd = outer_write.as_raw_fd();
        let inner_read_fd = inner_read.as_raw_fd();
        let inner_write_fd = inner_write.as_raw_fd();
        // SAFETY: the outer child below only uses async-signal-safe calls
        // (getpid, prctl, getppid, close, fork, read, write, kill,
        // waitpid, pause, exec, _exit) on the copied fd numbers and the
        // pre-built bundle; it never allocates, never panics, never returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "helper fork failed");
        if pid == 0 {
            unsafe {
                // Our own pid becomes the inner group's carried owner.
                let me = libc::getpid() as u32;
                let mut digits = [b'0'; 10];
                let mut value = me;
                for slot in digits.iter_mut().rev() {
                    *slot = b'0' + (value % 10) as u8;
                    value /= 10;
                }
                core::ptr::copy_nonoverlapping(digits.as_ptr(), owner_value_ptr, 10);
                let holder = me;
                // Parent-death guard (same body as
                // `crate::fixture_guard::DieWithParent`): the helper
                // parks in `pause()` below, and a spawner already gone
                // exits before spawning the inner group.
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                    libc::_exit(127);
                }
                if libc::getppid() != owner_outer as libc::pid_t {
                    libc::_exit(127);
                }
                libc::close(outer_read_fd);
                let inner_pid = libc::fork();
                if inner_pid < 0 {
                    libc::close(outer_write_fd);
                    libc::close(inner_read_fd);
                    libc::close(inner_write_fd);
                    libc::_exit(90);
                }
                if inner_pid == 0 {
                    let keep = [inner_write_fd];
                    let drop_ends = [inner_read_fd];
                    bundle.exec_child(holder, &keep, &drop_ends);
                }
                // Parent side of the inner spawn: close the write copy so
                // a dead inner reads as EOF, then forward its TID.
                libc::close(inner_write_fd);
                let mut tid = [0u8; 4];
                let mut done = 0;
                while done < tid.len() {
                    let got = libc::read(
                        inner_read_fd,
                        tid.as_mut_ptr().add(done).cast(),
                        tid.len() - done,
                    );
                    if got <= 0 {
                        // Inner startup failed (an exec failure reads as
                        // EOF): reap it so no child strands, then exit
                        // before parking anything.
                        libc::kill(inner_pid, libc::SIGKILL);
                        let mut status = 0;
                        loop {
                            if libc::waitpid(inner_pid, &mut status, 0) >= 0 {
                                break;
                            }
                            if *libc::__errno_location() != libc::EINTR {
                                break;
                            }
                        }
                        libc::close(inner_read_fd);
                        libc::close(outer_write_fd);
                        libc::_exit(127);
                    }
                    done += got as usize;
                }
                libc::close(inner_read_fd);
                let mut out = [0u8; 8];
                let tgid_bytes = (inner_pid as u32).to_ne_bytes();
                core::ptr::copy_nonoverlapping(tgid_bytes.as_ptr(), out.as_mut_ptr(), 4);
                core::ptr::copy_nonoverlapping(tid.as_ptr(), out.as_mut_ptr().add(4), 4);
                let mut written = 0;
                while written < out.len() {
                    let done = libc::write(
                        outer_write_fd,
                        out.as_ptr().add(written).cast(),
                        out.len() - written,
                    );
                    if done <= 0 {
                        // The test parent is gone: kill and reap the
                        // inner group so no survivor parks, then exit.
                        libc::kill(inner_pid, libc::SIGKILL);
                        let mut status = 0;
                        loop {
                            if libc::waitpid(inner_pid, &mut status, 0) >= 0 {
                                break;
                            }
                            if *libc::__errno_location() != libc::EINTR {
                                break;
                            }
                        }
                        libc::close(outer_write_fd);
                        libc::_exit(92);
                    }
                    written += done as usize;
                }
                loop {
                    libc::pause();
                }
            }
        }
        // The test parent owns neither inner end: drop both so only the
        // helper holds them.
        drop(inner_read);
        drop(inner_write);
        let mut guard = D4ChildGuard { pid, armed: true };
        // The parent keeps the read end and closes its write copy so
        // a dead helper reads as EOF instead of hanging the read below.
        drop(outer_write);
        let mut done = 0;
        while done < report.len() {
            // SAFETY: reading into a valid stack buffer.
            let got = unsafe {
                libc::read(
                    outer_read.as_raw_fd(),
                    report.as_mut_ptr().add(done).cast(),
                    report.len() - done,
                )
            };
            assert!(got > 0, "helper never reported its group");
            done += got as usize;
        }
        drop(outer_read);
        guard.armed = false;
        Self {
            helper: pid as u32,
            tgid: u32::from_ne_bytes(report[0..4].try_into().expect("tgid bytes")),
            survivor: u32::from_ne_bytes(report[4..8].try_into().expect("tid bytes")),
        }
    }
}

impl Drop for HelperHeldZombie {
    fn drop(&mut self) {
        unsafe {
            // SIGKILL to the TGID stops the survivor; the leader is dead.
            libc::kill(self.tgid as libc::pid_t, libc::SIGKILL);
            libc::kill(self.helper as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            while libc::waitpid(self.helper as libc::pid_t, &mut status, 0) < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ECHILD) {
                    break;
                }
                assert_eq!(err, Some(libc::EINTR));
            }
        }
        // Bounded hygiene: the reparented zombie is reaped elsewhere.
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::fs::metadata(format!("/proc/{}", self.tgid)).is_ok() {
            assert!(
                Instant::now() < deadline,
                "reparented zombie {} never reaped",
                self.tgid
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Cold admission mints group ownership only through the TGID's own task
/// listing plus the birth bracket — never by opening /proc/<TID>
/// directly and never by parentage alone. Admitting the bare survivor
/// TID mints no caller for the group, while the TGID itself cold-admits
/// with the survivor-served image — including a group the observer
/// never parented, which parentage alone could never reach.
#[test]
fn cold_admission_refuses_direct_proc_tid_lookup() {
    use crate::discovery::caller_registry::ImageAuthority;
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    // The shortcut: admit the bare survivor TID. Whatever it concludes
    // about the TID itself, it must never mint the GROUP.
    let mut tid_adapter = cold_caller_adapter();
    let _ = tid_adapter.admit(group.survivor, ImageAuthority::ScanPinned, 10);
    assert!(
        tid_adapter.live_id(group.tgid).is_none(),
        "a direct /proc/<TID> lookup minted group ownership for {}",
        group.tgid
    );
    // The TGID itself cold-admits with no pre-exit custody: the record
    // names the leader generation with the survivor-served image (the
    // fixture never execs, so it equals this process's own image).
    let mut cold = cold_caller_adapter();
    let id = cold
        .admit(group.tgid, ImageAuthority::ScanPinned, 20)
        .expect("the lone-survivor TGID cold-admits");
    let record = cold.record(id).expect("the cold record is retained");
    assert_eq!(record.pid, group.tgid);
    assert_eq!(
        record.start_time,
        crate::process::process_start_time(group.tgid).ok(),
        "the cold record binds the leader birth"
    );
    assert_eq!(
        record.exe,
        crate::discovery::caller_registry::read_exe_identity(std::process::id()),
        "the cold record carries the survivor-served image"
    );
    assert!(record.exec_observed, "the cold image was observed");
    // No parentage: a helper-held group — never our child — admits
    // through the same TGID proof, which consults no parentage.
    let foreign = HelperHeldZombie::spawn();
    wait_leader_zombie(foreign.tgid);
    assert_ne!(
        foreign.survivor, foreign.tgid,
        "the foreign survivor is a nonleader"
    );
    let foreign_tasks: Vec<u32> = std::fs::read_dir(format!("/proc/{}/task", foreign.tgid))
        .expect("the foreign task list reads")
        .map(|entry| {
            entry
                .expect("entry reads")
                .file_name()
                .to_string_lossy()
                .parse()
                .expect("numeric task id")
        })
        .collect();
    assert!(
        foreign_tasks.contains(&foreign.survivor),
        "the foreign survivor {} is listed in {foreign_tasks:?}",
        foreign.survivor
    );
    let mut foreign_adapter = cold_caller_adapter();
    let foreign_id = foreign_adapter
        .admit(foreign.tgid, ImageAuthority::ScanPinned, 30)
        .expect("cold admission needs no parentage");
    assert_eq!(
        foreign_adapter
            .record(foreign_id)
            .expect("the foreign record is retained")
            .pid,
        foreign.tgid
    );
}

/// Per-lane cold-admission capability (unprivileged): the observer's own
/// forked zombie child exposes the whole cold route — /proc/<tgid>/task
/// lists the survivor while the leader is Z, pidfd_open works post-exit
/// with the pidfd non-ready while threads live, the birth bracket reads —
/// and cold admission consumes it. Fails wherever the route is unavailable.
#[test]
fn cold_admission_task_enumeration_capability() {
    use crate::discovery::caller_registry::ImageAuthority;
    use crate::process::{PidPin, main_thread_finished, process_start_time};
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert!(
        main_thread_finished(group.tgid),
        "the leader reads Z while the survivor lives"
    );
    assert_lone_survivor(&group);
    let pin = PidPin::open(group.tgid).expect("pidfd_open works on the zombie leader");
    assert!(
        pin.pidfd().is_ok(),
        "the cold pin holds a pidfd, not a proc-only fallback"
    );
    assert!(
        pin.still_the_same(),
        "the pidfd stays non-ready while threads live"
    );
    let birth = process_start_time(group.tgid).expect("the leader birth reads post-exit");
    assert_eq!(pin.start_time(), Some(birth));
    let mut adapter = cold_caller_adapter();
    let id = adapter
        .admit(group.tgid, ImageAuthority::ScanPinned, 10)
        .expect("cold admission consumes the enumerated survivor");
    let record = adapter.record(id).expect("the cold record is retained");
    assert_eq!(record.pid, group.tgid);
    assert_eq!(record.start_time, Some(birth));
}

/// Cold-admission backend parity on Btrfs: the observer holds NO custody
/// before the leader is Z (the first touch of the TGID is the admission
/// itself); after admission both backends show the TGID/held-A positive,
/// exactly like the warm leg — same members, same losses, same proof
/// demand (warm-vs-cold population equivalence). The cold record keeps
/// the leader birth (first-birth selection; the confirm receipt agrees),
/// stays live with no tombstone across reconcile (link loss, not death),
/// and stays out of native revalidation (unproven, never bound on a
/// zombie read). Custody serializes: after both attributions the pin
/// still holds and a fresh prepare still mints.
#[test]
#[ignore = "root Btrfs disk TMPDIR plus eligible BTF/task_vma identity; cold zombie admission parity"]
fn privileged_d4_btrfs_zombie_cold_admission_backend_parity() {
    use crate::discovery::caller_registry::ImageAuthority;
    use crate::discovery::identity::{PinnedObjects, test_fixture::real_scan_pin};
    use crate::discovery::kernel_identity::IdentitySession;
    use sha2::{Digest, Sha256};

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
    #[allow(clippy::unnecessary_cast)]
    let magic = unsafe { stat.assume_init().f_type } as u64 & 0xffff_ffff;
    assert_eq!(magic, 0x9123_683e, "actual fixture TMPDIR must be Btrfs");
    let held_path = parent.join("libzombie-cold.so");
    std::fs::write(&held_path, vec![0x5cu8; 8192]).unwrap();

    // Twin mapper groups, each a leader-zombie with one live survivor
    // executably mapping the held file. No custody before leader-Z: the
    // first touch of the cold TGID below is the admission itself.
    let warm = ZombieMapperGroup::spawn(&held_path, true);
    let cold_group = ZombieMapperGroup::spawn(&held_path, true);
    for group in [&warm, &cold_group] {
        wait_leader_zombie(group.tgid);
        assert_mapper_lone_survivor(group);
    }
    let warm_snapshot = warm.maps();
    let cold_snapshot = cold_group.maps();
    for (snapshot, address) in [
        (&warm_snapshot, warm.address),
        (&cold_snapshot, cold_group.address),
    ] {
        let text = snapshot
            .iter()
            .find(|entry| entry.start == address)
            .expect("independent live mapping");
        assert_eq!(text.permissions, *b"r-xp");
    }
    let key = ObjectKey::of(
        warm_snapshot
            .iter()
            .find(|entry| entry.start == warm.address)
            .expect("warm mapping"),
    );
    assert_eq!(
        ObjectKey::of(
            cold_snapshot
                .iter()
                .find(|entry| entry.start == cold_group.address)
                .expect("cold mapping")
        ),
        key,
        "twins map the same held file"
    );

    // Cold admission: the first touch of the TGID. Pre-route this is the
    // failure point (no live process); post-route the record binds the
    // leader birth with the survivor-served image.
    let leader_birth =
        crate::process::process_start_time(cold_group.tgid).expect("the cold leader birth reads");
    let mut adapter = cold_caller_adapter();
    let cold_id = adapter
        .admit(cold_group.tgid, ImageAuthority::ScanPinned, 10)
        .expect("the cold TGID admits with no prior custody");
    let record = adapter
        .record(cold_id)
        .expect("the cold record is retained");
    assert_eq!(record.pid, cold_group.tgid);
    assert_eq!(record.start_time, Some(leader_birth));
    assert_eq!(
        record.exe,
        crate::discovery::caller_registry::read_exe_identity(std::process::id()),
        "the cold record carries the survivor-served image"
    );
    assert_eq!(
        record.lifecycle,
        crate::discovery::caller_registry::CallerLifecycle::Mapped
    );
    // Link loss, not death: reconcile with the TGID observed retires
    // nothing and raises no exit.
    let events = adapter.reconcile(
        &BTreeSet::from([cold_group.tgid]),
        &mut |_| ImageAuthority::ScanPinned,
        20,
    );
    assert!(
        events.is_empty(),
        "the cold record stays live with no tombstone: {events:?}"
    );
    // Proven for native binding too: with one other thread left, the program
    // is read through it, so the calls of such a daemon are counted like
    // those of the live control in the same adapter.
    let mut live = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("sleep spawns");
    let live_id = adapter
        .admit(live.id(), ImageAuthority::ScanPinned, 20)
        .expect("the live control admits");
    let revalidated = adapter.revalidate_admitted_before(1_000);
    assert!(
        revalidated.contains(&live_id),
        "the live control revalidates"
    );
    assert!(
        revalidated.contains(&cold_id),
        "the cold caller is proven through its other thread"
    );
    // The confirm receipt selects the leader birth too.
    let mut io = OsConfirmIo::default();
    let mut budget = CaptureWorkBudget::default();
    let prepared = prepare_confirmation(
        &mut io,
        cold_group.tgid,
        &BTreeSet::new(),
        &mut budget,
        None,
    )
    .expect("the cold TGID prepares through its member");
    let selector = prepared
        .member
        .as_ref()
        .expect("prepare carries the survivor")
        .selector()
        .expect("carried member selects");
    assert_eq!(selector.tid(), cold_group.survivor);
    let receipt = match finish_confirmation(
        &io,
        cold_group.tgid,
        prepared,
        MappedIdentities::new(),
        None,
        &mut budget,
    ) {
        Confirmation::Confirmed(read) => read,
        other => panic!("the cold confirm seals on member proofs: {other:?}"),
    };
    assert_eq!(receipt.start_time, leader_birth);

    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let digest =
        scopekit_heldfile::hex(&Sha256::digest(std::fs::read(&held_path).unwrap()));
    let pins: PinnedObjects = real_scan_pin(&held_path, Some(key), 0, &digest);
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
    // Warm leg first (no admission anywhere near it), then the cold leg:
    // both backends must show the TGID/held-A positive on both.
    let mut legs = Vec::new();
    for (position, (group, snapshot)) in [(&warm, warm_snapshot), (&cold_group, cold_snapshot)]
        .into_iter()
        .enumerate()
    {
        let userspace = d4_zombie_attribute_pid(group.tgid, snapshot.clone(), &userspace_index);
        let kernel = d4_zombie_kernel_attribution_for_pid(
            group.tgid,
            snapshot,
            &pins,
            object,
            key,
            &mut session,
            position as u64 + 1,
        );
        for (backend, out) in [("userspace", &userspace), ("kernel", &kernel)] {
            let members: Vec<_> = out.members.iter().map(|member| member.pid).collect();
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
        assert_eq!(
            userspace.members, kernel.members,
            "exact same-population backend members"
        );
        assert_eq!(
            userspace.losses, kernel.losses,
            "same actual loss classifications"
        );
        legs.push((userspace, kernel));
        assert_mapper_lone_survivor(group);
    }
    // Warm-vs-cold population equivalence: the same edge count,
    // losses and demand on each backend, modulo the TGID itself.
    for (backend, warm_leg, cold_leg) in [
        ("userspace", &legs[0].0, &legs[1].0),
        ("kernel", &legs[0].1, &legs[1].1),
    ] {
        assert_eq!(
            (
                warm_leg.members.len(),
                warm_leg.losses.clone(),
                warm_leg.probed
            ),
            (
                cold_leg.members.len(),
                cold_leg.losses.clone(),
                cold_leg.probed
            ),
            "{backend} warm-vs-cold population equivalence"
        );
    }
    // Custody serializes past both attributions: the pin holds and a
    // fresh prepare still mints (no stuck slot, no leaked lease).
    assert!(
        adapter
            .live_pin(cold_group.tgid)
            .is_some_and(|(_, pin)| pin.still_the_same()),
        "the cold pin holds past both attributions"
    );
    let mut io = OsConfirmIo::default();
    let mut budget = CaptureWorkBudget::default();
    let prepared = prepare_confirmation(
        &mut io,
        cold_group.tgid,
        &BTreeSet::new(),
        &mut budget,
        None,
    )
    .expect("a fresh prepare still mints after both attributions");
    assert!(
        prepared.member.is_some(),
        "no stuck member slot past both attributions"
    );
    drop(prepared);
    drop(io);
    eprintln!(
        "D4_ZOMBIE_COLD groups={}/{} userspace=1/1 kernel=1/1 fallback=none",
        warm.tgid, cold_group.tgid
    );
    live.kill().expect("live control dies");
    let _ = live.wait();
    drop((warm, cold_group));
    drop(session);
    drop(pins);
    std::fs::remove_file(&held_path).unwrap();
}

/// Two live survivors refuse cold admission by name — never a pick.
/// Control first: a whole-group-dead zombie refuses with the generic
/// gone message, never the ambiguity name, so the named assertion
/// below discriminates.
#[test]
fn cold_admission_two_survivors_refuses_ambiguity() {
    use crate::discovery::caller_registry::ImageAuthority;
    let mut dead = std::process::Command::new("true")
        .spawn()
        .expect("true spawns");
    let dead_pid = dead.id();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !crate::process::main_thread_finished(dead_pid) {
        assert!(
            Instant::now() < deadline,
            "spawned `true` never showed zombie"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut dead_adapter = cold_caller_adapter();
    let dead_error = dead_adapter
        .admit(dead_pid, ImageAuthority::ScanPinned, 10)
        .unwrap_err();
    let dead_message = format!("{dead_error:#}");
    assert!(
        dead_message.contains("no live process"),
        "dead groups keep the generic gone refusal: {dead_message}"
    );
    assert!(
        !dead_message.contains("more than one live survivor"),
        "dead groups never read ambiguous: {dead_message}"
    );
    assert!(dead_adapter.live_id(dead_pid).is_none());
    dead.wait().expect("the dead control reaps");
    // Then the ambiguous group: two live survivors, one named refusal.
    let group = ZombieLeaderGroup::spawn_two();
    wait_leader_zombie(group.tgid);
    assert_two_survivors(&group);
    let mut adapter = cold_caller_adapter();
    let error = adapter
        .admit(group.tgid, ImageAuthority::ScanPinned, 20)
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("more than one live survivor"),
        "named ambiguity refusal, got {message}"
    );
    assert!(
        adapter.live_id(group.tgid).is_none(),
        "ambiguity never picks a survivor"
    );
}

/// A survivor appearing between the first task listing and the
/// post-mint re-list refuses by the ambiguity name — never a pick of
/// the earlier set. The re-list is scripted (a seam, not timing): the
/// first listing reads the real lone survivor, the mint succeeds on
/// it, and only the second listing shows two. Control: a stable
/// re-list still admits, proving the refused mint released its slot.
#[test]
fn cold_admission_relist_refuses_survivor_appearing_after_mint() {
    use crate::discovery::caller_registry::{ColdRefusal, cold_admit_member_with_relist};
    use crate::process::PidPin;
    use std::sync::Arc;
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    let pin = Arc::new(PidPin::open(group.tgid).expect("cold pin opens"));
    // A second TID that is neither the survivor nor the leader: the
    // re-list never mints it, it only compares sets.
    let mut other = group.survivor.wrapping_add(1);
    if other == group.tgid {
        other = other.wrapping_add(1);
    }
    assert_ne!(other, group.survivor);
    let mut work = CaptureWorkBudget::default();
    match cold_admit_member_with_relist(&pin, &mut work, &mut |_| Ok(vec![group.survivor, other])) {
        Err(ColdRefusal::Ambiguous(message)) => assert!(
            message.contains("more than one live survivor"),
            "grown sets refuse by the ambiguity name, got {message}"
        ),
        Err(other) => panic!("a grown task set refuses ambiguous, got {other:?}"),
        Ok(_) => panic!("a grown task set never admits"),
    }
    // Control: a stable re-list still admits (and the refused mint
    // above released its slot, or this mint would refuse).
    let mut work = CaptureWorkBudget::default();
    let minted = cold_admit_member_with_relist(&pin, &mut work, &mut |_| Ok(vec![group.survivor]))
        .expect("a stable re-list still admits");
    let selector = minted
        .member
        .selector()
        .expect("the admitted member selects");
    assert_eq!(selector.tgid(), group.tgid);
    assert_eq!(selector.tid(), group.survivor);
}

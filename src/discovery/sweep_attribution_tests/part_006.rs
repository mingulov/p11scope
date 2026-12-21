
/// One child remaps an equal-byte, physically different Btrfs file at the
/// same address and path, leaving its full maps bytes unchanged. Both actual
/// backends must discard the old provider's edge and accept a fresh pin of
/// the current provider. Each kernel leg installs a fresh real generation
/// and validated slots; no fallback or userspace range proof may qualify.
/// This is scan identity parity, not native calls or whole-row D4 readiness.
#[test]
#[ignore = "root Btrfs disk TMPDIR plus eligible BTF/task_vma identity; actual same-line remap parity"]
fn privileged_d4_btrfs_same_line_remap_backend_parity() {
    use crate::discovery::identity::{
        PinnedObjects, map_files_identity, test_fixture::real_scan_pin,
    };
    use crate::discovery::kernel_identity::IdentitySession;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};

    fn file_identity(file: &std::fs::File) -> FileIdentity {
        let metadata = file.metadata().unwrap();
        FileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }

    fn assert_pair(
        phase: &str,
        child: &SwapChild,
        expected: Option<(ObjectKey, PinnedObjectId)>,
        userspace: SweepAttribution,
        kernel: SweepAttribution,
    ) {
        for (backend, out) in [("userspace", &userspace), ("kernel", &kernel)] {
            assert_eq!(out.probed, 1, "{phase} {backend}: actual executable demand");
            if let Some(edge) = expected {
                assert_eq!(
                    out.members
                        .iter()
                        .map(|member| member.pid)
                        .collect::<Vec<_>>(),
                    [child.pid as u32],
                    "{phase} {backend}: {:?}",
                    out.member_losses
                );
                assert_eq!(
                    out.members[0]
                        .objects
                        .iter()
                        .map(|matched| (matched.key, matched.object))
                        .collect::<Vec<_>>(),
                    [edge],
                    "{phase} {backend}: exact held-provider edge"
                );
                assert!(
                    out.losses.is_empty(),
                    "{phase} {backend}: {:?}",
                    out.member_losses
                );
            } else {
                assert!(
                    out.members.is_empty(),
                    "{phase} {backend}: {:?}",
                    out.members
                );
                assert_eq!(
                    out.losses,
                    BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)]),
                    "{phase} {backend}: {:?}",
                    out.member_losses
                );
            }
        }
        assert_eq!(
            userspace.members, kernel.members,
            "{phase}: exact backend members"
        );
        assert_eq!(
            userspace.losses, kernel.losses,
            "{phase}: actual loss classifications"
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
    let path = parent.join("a/libswap.so");
    let replacement_path = parent.join("b/libswap.so");
    let bytes = vec![0xa5u8; 8192];
    std::fs::write(&path, &bytes).unwrap();
    std::fs::copy(&path, &replacement_path).unwrap();
    let a_file = std::fs::File::open(&path).unwrap();
    let b_file = std::fs::File::open(&replacement_path).unwrap();
    let a_identity = file_identity(&a_file);
    let b_identity = file_identity(&b_file);
    assert_eq!(
        a_identity.ino, b_identity.ino,
        "fresh subvolumes repeat inode numbers"
    );
    assert_ne!(
        a_identity, b_identity,
        "the held physical files must differ"
    );
    for file in [&a_file, &b_file] {
        let mut held_bytes = vec![0; bytes.len()];
        file.read_exact_at(&mut held_bytes, 0).unwrap();
        assert_eq!(
            held_bytes, bytes,
            "equal bytes verified through each held FD"
        );
    }

    let child = SwapChild::spawn(&path);
    let range = (child.address, child.address + 4096);
    let maps_path = format!("/proc/{}/maps", child.pid);
    let before_bytes = std::fs::read(&maps_path).unwrap();
    let before = child.maps();
    let line = before
        .iter()
        .find(|entry| (entry.start, entry.end) == range)
        .expect("the child's actual executable mapping");
    assert_eq!(line.permissions, *b"r-xp");
    let key = ObjectKey::of(line);
    // Independent fixture truth, outside the required kernel leg: these
    // identities come from file metadata, never the lexical maps device.
    let before_identity = map_files_identity(child.pid as u32, range.0, range.1).unwrap();
    assert_eq!(before_identity, a_identity);
    let digest = p11scope_manifest::identity::hex(&Sha256::digest(&bytes));
    let a_pins: PinnedObjects = real_scan_pin(&path, Some(key), 0, &digest);
    let a_object = a_pins.pinned().next().expect("actual old-provider pin").id;
    assert_eq!(
        file_identity(a_pins.file_for(a_object).unwrap()),
        a_identity
    );
    let (a_index, refused) = KnownKeyIndex::build(
        [(key, Some(a_object))],
        &BTreeMap::from([(key, a_object)]),
        [],
        &a_pins,
    );
    assert!(refused.is_empty(), "{refused:?}");
    assert!(a_index.map_files_keys().contains(&key));
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session = IdentitySession::probe_and_load(&btf, probe_dir.path())
        .expect("actual strict-loaded kernel session; no refused/fallback positive");
    assert_pair(
        "before: held A",
        &child,
        Some((key, a_object)),
        attribute_child(&child, before.clone(), &a_index),
        d4_kernel_collision_attribution(
            &child,
            before.clone(),
            &a_pins,
            a_object,
            key,
            &mut session,
            1,
        ),
    );

    std::fs::rename(parent.join("a"), parent.join("a.old")).unwrap();
    std::fs::rename(parent.join("b"), parent.join("a")).unwrap();
    child.remap();
    let after = child.maps();
    assert_eq!(
        std::fs::read(&maps_path).unwrap(),
        before_bytes,
        "full maps bytes stay identical"
    );
    assert_eq!(
        after, before,
        "same ranges, offsets, permissions, keys and paths"
    );
    let after_identity = map_files_identity(child.pid as u32, range.0, range.1).unwrap();
    assert_eq!(after_identity, b_identity, "the live mapping now holds B");
    assert_ne!(
        after_identity, before_identity,
        "the physical file actually changed"
    );
    assert_pair(
        "after: held A must mismatch",
        &child,
        None,
        attribute_child(&child, after.clone(), &a_index),
        d4_kernel_collision_attribution(
            &child,
            after.clone(),
            &a_pins,
            a_object,
            key,
            &mut session,
            2,
        ),
    );

    let b_pins: PinnedObjects = real_scan_pin(&path, Some(key), 0, &digest);
    let b_object = b_pins
        .pinned()
        .next()
        .expect("actual current-provider pin")
        .id;
    assert_eq!(
        file_identity(b_pins.file_for(b_object).unwrap()),
        b_identity
    );
    let (b_index, refused) = KnownKeyIndex::build(
        [(key, Some(b_object))],
        &BTreeMap::from([(key, b_object)]),
        [],
        &b_pins,
    );
    assert!(refused.is_empty(), "{refused:?}");
    assert!(b_index.map_files_keys().contains(&key));
    assert_pair(
        "after: fresh held B",
        &child,
        Some((key, b_object)),
        attribute_child(&child, after.clone(), &b_index),
        d4_kernel_collision_attribution(&child, after, &b_pins, b_object, key, &mut session, 3),
    );
    for (file, expected) in [(&a_file, a_identity), (&b_file, b_identity)] {
        assert_eq!(
            file_identity(file),
            expected,
            "held physical files remain unchanged"
        );
        assert_eq!(file.metadata().unwrap().len(), bytes.len() as u64);
        let mut held_bytes = vec![0; bytes.len()];
        file.read_exact_at(&mut held_bytes, 0).unwrap();
        assert_eq!(held_bytes, bytes);
    }
    eprintln!(
        "D4_BTRFS_SAME_LINE caller={} userspace=1/0/1 kernel=1/0/1 \
         equal_bytes=true identical_maps=true changed_file=true generations=1/2/3 fallback=none",
        child.pid
    );
    drop(child);
    drop((session, a_pins, b_pins, a_file, b_file));
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(parent.join("a.old/libswap.so")).unwrap();
    std::fs::remove_dir(parent.join("a")).unwrap();
    std::fs::remove_dir(parent.join("a.old")).unwrap();
}

/// A real executable mapping survives unlink with the held file's identity
/// and bytes intact. Both actual backends first prove its edge, then the
/// production deleted-path filter must name DeletedMapping without another
/// confirmation or executable proof. Keep the validated pre-unlink anchor
/// pass alive: unlink may change ctime, so this does not invent a current pin
/// or bypass an unchanged-file guard. Whole D4 rows remain separate gates.
#[test]
#[ignore = "root Btrfs disk TMPDIR plus eligible BTF/task_vma identity; actual deleted-mapping parity"]
fn privileged_d4_btrfs_deleted_mapping_backend_parity() {
    use crate::discovery::identity::{PinnedObjects, test_fixture::real_scan_pin};
    use crate::discovery::kernel_identity::{
        AnchorPass, ExaminedCustody, IdentitySession, KernelMemberProbe,
    };
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};
    use std::sync::{Arc, Mutex};

    // The production OsMemberProbe's delegation, retaining an observable
    // actual OsConfirmIo so zero post-unlink proof reads are checkable.
    struct UserspaceProbe<'p>(OsConfirmIo<'p>);

    impl MemberProbe for UserspaceProbe<'_> {
        fn confirm(
            &mut self,
            pid: u32,
            prove: &BTreeSet<ObjectKey>,
            budget: &mut CaptureWorkBudget,
        ) -> Confirmation {
            confirm_with(&mut self.0, pid, prove, budget)
        }

        fn stat_ranges(
            &mut self,
            pid: u32,
            ranges: &[(u64, u64)],
            budget: &mut CaptureWorkBudget,
        ) -> MappedIdentities {
            stat_unpinned(&mut self.0, pid, ranges, budget)
        }
    }

    fn attribute(
        child: &SwapChild,
        snapshot: Vec<MapEntry>,
        index: &KnownKeyIndex,
        probe: &mut dyn MemberProbe,
    ) -> (SweepAttribution, u64) {
        let mut budget = CaptureWorkBudget::default();
        assert!(
            !budget.has_collection_work(),
            "actual kernel path, no scoped fallback"
        );
        let out = attribute_unselected(
            &[(child.pid as u32, snapshot)],
            &BTreeSet::new(),
            &BTreeSet::new(),
            index,
            probe,
            &mut budget,
        );
        (out, budget.work_units_count())
    }

    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let dir = tempfile::tempdir().unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_parent = std::ffi::CString::new(dir.path().as_os_str().as_encoded_bytes()).unwrap();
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
    let path = dir.path().join("libdeleted.so");
    let bytes = vec![0x5au8; 8192];
    std::fs::write(&path, &bytes).unwrap();
    let held_file = std::fs::File::open(&path).unwrap();
    let held = held_file.metadata().unwrap();
    let physical_id = (held.dev(), held.ino());
    let mut held_bytes = vec![0; bytes.len()];
    held_file.read_exact_at(&mut held_bytes, 0).unwrap();
    assert_eq!(held_bytes, bytes);

    let child = SwapChild::spawn(&path);
    let range = (child.address, child.address + 4096);
    let before = child.maps();
    let position = before
        .iter()
        .position(|entry| (entry.start, entry.end) == range)
        .expect("the child's actual executable mapping");
    assert_eq!(before[position].permissions, *b"r-xp");
    let key = ObjectKey::of(&before[position]);
    let digest = p11scope_manifest::identity::hex(&Sha256::digest(&bytes));
    let pins: PinnedObjects = real_scan_pin(&path, Some(key), 0, &digest);
    let object = pins
        .pinned()
        .next()
        .expect("actual pre-unlink held-file pin")
        .id;
    let pinned = pins.file_for(object).unwrap().metadata().unwrap();
    assert_eq!((pinned.dev(), pinned.ino()), physical_id);
    let (userspace_index, refused) = KnownKeyIndex::build(
        [(key, Some(object))],
        &BTreeMap::from([(key, object)]),
        [],
        &pins,
    );
    assert!(refused.is_empty(), "{refused:?}");
    assert!(userspace_index.map_files_keys().contains(&key));
    let mut kernel_index = userspace_index.clone();
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session = IdentitySession::probe_and_load(&btf, probe_dir.path())
        .expect("actual strict-loaded kernel session; no refused/fallback positive");
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0);
    let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
    custody
        .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
        .expect("shared physical reservation owner");
    let pass = AnchorPass::prepare(&pins, [(key, object)], custody);
    assert!(pass.fallback.is_empty(), "{:?}", pass.fallback);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut installed = session
        .install_anchors(pass, 1, deadline)
        .expect("install actual pre-unlink held-file anchors");
    let userspace_trace = Arc::new(Mutex::new(ProofTrace::default()));
    let kernel_trace = Arc::new(Mutex::new(ProofTrace::default()));
    let mut userspace_probe =
        UserspaceProbe(OsConfirmIo::with_pool(None).observing(userspace_trace.clone()));
    let mut kernel_probe = KernelMemberProbe::new(
        &mut installed,
        OsConfirmIo::with_pool(None).observing(kernel_trace.clone()),
        deadline,
    );
    kernel_probe
        .install_expectations(&mut kernel_index)
        .expect("actual validated pre-unlink anchor expectations");
    assert!(
        kernel_index
            .match_slots
            .get(&key)
            .is_some_and(|slots| !slots.is_empty()),
        "the held provider has no validated actual kernel slot"
    );
    let (userspace_before, _) = attribute(
        &child,
        before.clone(),
        &userspace_index,
        &mut userspace_probe,
    );
    let (kernel_before, _) = attribute(&child, before.clone(), &kernel_index, &mut kernel_probe);
    for (backend, out) in [("userspace", &userspace_before), ("kernel", &kernel_before)] {
        assert_eq!(
            out.members
                .iter()
                .map(|member| member.pid)
                .collect::<Vec<_>>(),
            [child.pid as u32],
            "{backend}: {:?}",
            out.member_losses
        );
        assert_eq!(
            out.members[0]
                .objects
                .iter()
                .map(|matched| (matched.key, matched.object))
                .collect::<Vec<_>>(),
            [(key, object)],
            "{backend}: exact pre-unlink provider edge"
        );
        assert!(out.losses.is_empty(), "{backend}: {:?}", out.member_losses);
        assert_eq!(
            out.probed, 1,
            "{backend}: nonempty pre-unlink executable demand"
        );
    }
    assert_eq!(userspace_before.members, kernel_before.members);
    {
        let mut trace = userspace_trace.lock().unwrap();
        assert_eq!(
            trace.reads.len(),
            1,
            "positive twin observes an actual userspace proof read"
        );
        let (pid, start, end, _, _) = &trace.reads[0];
        assert_eq!((*pid, *start, *end), (child.pid as u32, range.0, range.1));
        trace.reads.clear();
    }
    assert!(
        kernel_trace.lock().unwrap().reads.is_empty(),
        "required kernel positive used userspace proof reads"
    );

    // Preserve the same live VMA and validated installation across unlink;
    // only the production path-eligibility fact changes for this observation.
    std::fs::remove_file(&path).unwrap();
    assert!(!path.exists(), "the owned pathname really was unlinked");
    let after = child.maps();
    let mut expected = before;
    expected[position]
        .raw_path
        .as_mut()
        .expect("the mapped pathname")
        .extend_from_slice(b" (deleted)");
    assert_eq!(
        after, expected,
        "same live mapping except the actual deleted-path flag"
    );
    assert!(
        is_caller_range(&after[position]),
        "the executable caller population is nonempty"
    );
    let held_after = held_file.metadata().unwrap();
    assert_eq!((held_after.dev(), held_after.ino()), physical_id);
    assert_eq!(
        held_after.nlink(),
        0,
        "the live held file has no remaining pathname"
    );
    assert_eq!(held_after.len(), bytes.len() as u64);
    held_file.read_exact_at(&mut held_bytes, 0).unwrap();
    assert_eq!(
        held_bytes, bytes,
        "unlink preserved the independently held file's bytes"
    );

    let (userspace_after, userspace_work) = attribute(
        &child,
        after.clone(),
        &userspace_index,
        &mut userspace_probe,
    );
    let (kernel_after, kernel_work) = attribute(&child, after, &kernel_index, &mut kernel_probe);
    for (backend, out, work) in [
        ("userspace", &userspace_after, userspace_work),
        ("kernel", &kernel_after, kernel_work),
    ] {
        assert!(out.members.is_empty(), "{backend}: {:?}", out.members);
        assert_eq!(
            out.losses,
            BTreeMap::from([(AttributionLoss::DeletedMapping, 1)]),
            "{backend}: {:?}",
            out.member_losses
        );
        assert_eq!(
            out.member_losses
                .get(&(child.pid as u32))
                .map(|(loss, _)| *loss),
            Some(AttributionLoss::DeletedMapping)
        );
        assert_eq!(
            out.probed, 0,
            "{backend}: deleted mapping needs no confirmation"
        );
        assert_eq!(
            work, 0,
            "{backend}: deleted mapping needs no executable proof work"
        );
        assert_eq!(out.unavailable, 0);
        assert!(
            out.exited.is_empty(),
            "{backend}: the mapped child is still alive"
        );
    }
    assert_eq!(userspace_after.losses, kernel_after.losses);
    assert!(
        userspace_trace.lock().unwrap().reads.is_empty(),
        "deleted userspace leg read a map_files proof"
    );
    assert!(
        kernel_trace.lock().unwrap().reads.is_empty(),
        "deleted kernel leg read a userspace proof"
    );
    drop((userspace_probe, kernel_probe));
    drop(installed);
    let fallback = session.fallback_totals();
    assert_eq!(fallback.passes, 0, "{fallback:?}");
    assert_eq!(fallback.pids, 0, "{fallback:?}");
    assert_eq!(fallback.keys, 0, "{fallback:?}");
    assert!(fallback.first_reason.is_none(), "{fallback:?}");
    eprintln!(
        "D4_BTRFS_DELETED caller={} userspace=1/0 kernel=1/0 deleted_mapping=1/1 \
         after_probed=0/0 after_proof_reads=0/0 held_file_stable=true generation=1 fallback=none",
        child.pid
    );
    drop(child);
    drop((session, pins, held_file));
    probe_dir
        .close()
        .expect("remove owned kernel probe directory");
    dir.close()
        .expect("remove owned unlinked-file fixture directory");
}

/// A hardlink's executable mapping attributes to a pin opened through the
/// original name, using both actual backends over the same live population.
/// An equal-byte copy has its own unexamined key, and an alias mapped only
/// as data has no executable proof demand. Create all names before pinning
/// so the hardlink's ctime change is not confused with identity rejection.
/// This qualifies alias attribution only; whole D4 rows remain separate.
#[test]
#[ignore = "root Btrfs disk TMPDIR plus eligible BTF/task_vma identity; actual hardlink alias parity"]
fn privileged_d4_btrfs_hardlink_alias_backend_parity() {
    use crate::discovery::identity::{PinnedObjects, test_fixture::real_scan_pin};
    use crate::discovery::kernel_identity::IdentitySession;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};

    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let dir = tempfile::tempdir().unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_parent = std::ffi::CString::new(dir.path().as_os_str().as_encoded_bytes()).unwrap();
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
    let original_path = dir.path().join("liboriginal.so");
    let alias_path = dir.path().join("libalias.so");
    let copy_path = dir.path().join("libcopy.so");
    let bytes = vec![0xa5u8; 8192];
    std::fs::write(&original_path, &bytes).unwrap();
    std::fs::hard_link(&original_path, &alias_path).unwrap();
    std::fs::copy(&original_path, &copy_path).unwrap();
    let original_file = std::fs::File::open(&original_path).unwrap();
    let alias_file = std::fs::File::open(&alias_path).unwrap();
    let copy_file = std::fs::File::open(&copy_path).unwrap();
    let original = original_file.metadata().unwrap();
    let alias = alias_file.metadata().unwrap();
    let copy = copy_file.metadata().unwrap();
    let original_id = (original.dev(), original.ino());
    let alias_id = (alias.dev(), alias.ino());
    let copy_id = (copy.dev(), copy.ino());
    assert_eq!(alias_id, original_id, "actual hardlink physical identity");
    assert_eq!(original.nlink(), 2);
    assert_eq!(alias.nlink(), 2);
    assert_ne!(
        copy_id, original_id,
        "the equal-byte copy is a different held file"
    );
    for file in [&original_file, &alias_file, &copy_file] {
        let mut held_bytes = vec![0; bytes.len()];
        file.read_exact_at(&mut held_bytes, 0).unwrap();
        assert_eq!(held_bytes, bytes, "contents checked through each held FD");
    }

    let caller = SwapChild::spawn(&alias_path);
    let copied = SwapChild::spawn(&copy_path);
    let reader = SwapChild::spawn_with(&[(&alias_path, false)]);
    let snapshots = [caller.maps(), copied.maps(), reader.maps()];
    let line_at = |position: usize, child: &SwapChild| {
        snapshots[position]
            .iter()
            .find(|entry| (entry.start, entry.end) == (child.address, child.address + 4096))
            .expect("independent actual mapping")
    };
    let alias_text = line_at(0, &caller);
    let copy_text = line_at(1, &copied);
    let alias_data = line_at(2, &reader);
    assert_eq!(alias_text.permissions, *b"r-xp");
    assert_eq!(copy_text.permissions, *b"r-xp");
    assert_eq!(alias_data.permissions, *b"r--p");
    for entry in [alias_text, alias_data] {
        assert_eq!(
            entry.raw_path.as_deref(),
            Some(alias_path.as_os_str().as_encoded_bytes())
        );
    }
    assert_eq!(
        copy_text.raw_path.as_deref(),
        Some(copy_path.as_os_str().as_encoded_bytes())
    );
    let key = ObjectKey::of(alias_text);
    let copy_key = ObjectKey::of(copy_text);
    assert_eq!(ObjectKey::of(alias_data), key);
    assert_ne!(
        copy_key, key,
        "the actual copy has its own lexical maps key"
    );
    let digest = p11scope_manifest::identity::hex(&Sha256::digest(&bytes));
    let pins: PinnedObjects = real_scan_pin(&original_path, Some(key), 0, &digest);
    let pin = pins
        .pinned()
        .next()
        .expect("actual pin opened through the original name");
    let object = pin.id;
    assert_eq!(pin.path, original_path.to_str().unwrap());
    let pinned = pins.file_for(object).unwrap().metadata().unwrap();
    assert_eq!((pinned.dev(), pinned.ino()), original_id);
    let (userspace_index, refused) = KnownKeyIndex::build(
        [(key, Some(object))],
        &BTreeMap::from([(key, object)]),
        [],
        &pins,
    );
    assert!(refused.is_empty(), "{refused:?}");
    let proof_keys = userspace_index.map_files_keys();
    assert!(proof_keys.contains(&key));
    assert_eq!(userspace_index.classify(copy_key), KeyClass::Unexamined);
    assert_eq!(
        proof_ranges(&snapshots[0], &proof_keys),
        [(caller.address, caller.address + 4096)]
    );
    for snapshot in &snapshots[1..] {
        assert!(
            proof_ranges(snapshot, &proof_keys).is_empty(),
            "copy and data-only mappings have no provider proof demand"
        );
    }
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session = IdentitySession::probe_and_load(&btf, probe_dir.path())
        .expect("actual strict-loaded kernel session; no refused/fallback positive");
    for (position, child) in [&caller, &copied, &reader].into_iter().enumerate() {
        let userspace = attribute_child(child, snapshots[position].clone(), &userspace_index);
        let kernel = d4_kernel_collision_attribution(
            child,
            snapshots[position].clone(),
            &pins,
            object,
            key,
            &mut session,
            position as u64 + 1,
        );
        for (backend, out) in [("userspace", &userspace), ("kernel", &kernel)] {
            assert!(out.losses.is_empty(), "{backend}: {:?}", out.member_losses);
            assert_eq!(out.unavailable, 0);
            assert!(out.exited.is_empty(), "{backend}: an owned child exited");
            if position == 0 {
                assert_eq!(
                    out.members
                        .iter()
                        .map(|member| member.pid)
                        .collect::<Vec<_>>(),
                    [caller.pid as u32],
                    "{backend}: exact alias caller"
                );
                assert_eq!(
                    out.members[0]
                        .objects
                        .iter()
                        .map(|matched| (matched.key, matched.object, matched.path.as_str()))
                        .collect::<Vec<_>>(),
                    [(key, object, alias_path.to_str().unwrap())],
                    "{backend}: the original pin is reached through the real alias path"
                );
                assert_eq!(
                    out.probed, 1,
                    "{backend}: nonempty alias executable proof demand"
                );
            } else {
                assert!(out.members.is_empty(), "{backend}: {:?}", out.members);
                assert_eq!(
                    out.probed, 0,
                    "{backend}: no executable proof for a copy's unknown key or a data-only alias"
                );
                if position == 1 {
                    assert!(
                        out.unexamined_objects.contains(&copy_key),
                        "{backend}: the copy remains honestly unexamined"
                    );
                    assert!(
                        out.unexamined
                            .get(&(copied.pid as u32))
                            .is_some_and(|count| *count > 0)
                    );
                } else {
                    assert!(
                        !out.unexamined_objects.contains(&key),
                        "{backend}: data-only alias is not an unexamined caller"
                    );
                }
            }
        }
        assert_eq!(
            userspace.members, kernel.members,
            "exact independently checked backend members"
        );
        assert_eq!(userspace.losses, kernel.losses);
        assert_eq!(userspace.unexamined_objects, kernel.unexamined_objects);
        assert_eq!(userspace.unexamined, kernel.unexamined);
    }
    assert!(
        pins.object_unchanged(object)
            .expect("recheck the actual pin"),
        "all hardlinks were created before pinning"
    );
    for (file, expected) in [
        (&original_file, original_id),
        (&alias_file, alias_id),
        (&copy_file, copy_id),
    ] {
        let metadata = file.metadata().unwrap();
        assert_eq!((metadata.dev(), metadata.ino()), expected);
        assert_eq!(metadata.len(), bytes.len() as u64);
        let mut held_bytes = vec![0; bytes.len()];
        file.read_exact_at(&mut held_bytes, 0).unwrap();
        assert_eq!(held_bytes, bytes, "held physical files remain unchanged");
    }
    eprintln!(
        "D4_BTRFS_HARDLINK callers={}/{}/{} userspace=1/0/0 kernel=1/0/0 \
         same_file_alias=true equal_bytes_copy=true copy=unexamined generations=1/2/3 fallback=none",
        caller.pid, copied.pid, reader.pid
    );
    drop((caller, copied, reader));
    drop((session, pins, original_file, alias_file, copy_file));
    probe_dir
        .close()
        .expect("remove owned kernel probe directory");
    dir.close()
        .expect("remove owned hardlink fixture directory and files");
}

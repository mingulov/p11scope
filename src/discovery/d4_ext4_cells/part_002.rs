
/// Kernel leg for the live holder: the identity key draws an empty
/// proof scope, and the edge arrives through the AnchorNotInstalled
/// userspace fallback with zero reads — never kernel parity.
#[allow(clippy::too_many_arguments)]
fn d4_ext4_kernel_live_holder_for_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    pins: &crate::discovery::identity::PinnedObjects,
    object: crate::discovery::identity::PinnedObjectId,
    key: ObjectKey,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
) -> (SweepAttribution, Ext4LegEvidence) {
    use crate::discovery::kernel_identity::{AnchorPass, ExaminedCustody, KernelMemberProbe};
    use std::sync::{Arc, Mutex};
    let mut index = ext4_index(key, object, pins);
    assert!(
        !index.map_files_keys().contains(&key),
        "ext4 identity key takes no per-range proof"
    );
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0);
    let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
    custody
        .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
        .expect("shared physical reservation owner");
    let pass = AnchorPass::prepare(pins, [(key, object)], custody);
    assert!(pass.fallback.is_empty(), "{:?}", pass.fallback);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut installed = session
        .install_anchors(pass, generation, deadline)
        .expect("install actual held-file anchors");
    let trace = Arc::new(Mutex::new(ProofTrace::default()));
    // Zero-target measurement: every attempted run creates its link +
    // iterator through the instrumented wrapper (counted before
    // dispatch, failures too), and nothing else in this window does —
    // so a zero delta is zero target runs. Exactness needs the
    // single-test privileged process, like the 5.15 denial cell.
    let bpf_before = crate::attach::identity_iter::test_bpf_call_count();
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
            "anchors install for the arena-mapped file on any filesystem"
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
    let bpf_after = crate::attach::identity_iter::test_bpf_call_count();
    let bpf_delta = bpf_after - bpf_before;
    assert_eq!(
        bpf_delta, 0,
        "live-holder leg issued {bpf_delta} bpf() calls: a target ran"
    );
    drop(installed);
    let fallback = session.fallback_totals();
    assert_eq!(
        fallback.first_reason,
        Some(crate::discovery::kernel_identity::KernelFallbackReason::AnchorNotInstalled),
        "identity-key edge classifies AnchorNotInstalled: {fallback:?}"
    );
    let reads = trace.lock().unwrap().reads.len();
    assert_eq!(
        reads, 0,
        "the identity-key fallback reads nothing: the prove set is empty"
    );
    let evidence = Ext4LegEvidence {
        fallback,
        userspace_reads: reads,
        bpf_calls: bpf_delta,
        per_range_key: false,
        no_proof_classification: Some("no kernel proof (identity key)"),
    };
    (out, evidence)
}

/// Step 1a: the ext4 identity key takes no per-range proof (the
/// empty-scope premise, straight from production classification), so
/// the kernel leg runs zero targets and the evaluator classifies the
/// no-proof evidence — while kernel-proof evidence is rejected.
#[test]
fn ext4_reuse_kernel_leg_runs_zero_targets() {
    use p11scope_manifest::maps::Device;
    let key = ObjectKey {
        device: Device { major: 7, minor: 2 },
        inode: 13,
    };
    let identity = FileIdentity {
        dev: libc::makedev(7, 2),
        ino: 13,
    };
    let index = index_binding(key, identity, Some(0xef53));
    assert!(
        index.map_files_keys().is_empty(),
        "an ext4 identity key takes no per-range proof"
    );
    // The evaluator classifies the zero-run evidence for the recycled
    // live pair — and rejects kernel-proof evidence for it.
    let pid = 4343u32;
    let live = |size: u64, mtime: i64| Ext4Stat {
        dev: libc::makedev(7, 2),
        ino: 13,
        size,
        mtime_secs: mtime,
        mtime_nanos: 0,
    };
    let target = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so".into(),
        map_files: live(8192, 100),
        path_stat: live(8192, 100),
        statfs_magic: 0xef53,
    };
    let anchor = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so".into(),
        map_files: live(4096, 200),
        path_stat: live(4096, 200),
        statfs_magic: 0xef53,
    };
    let exited = synthetic_exited(pid);
    assert_ext4_outcome(
        pid,
        &target,
        &anchor,
        &exited,
        &exited,
        &synthetic_no_run_identity_evidence(),
        Ext4Expect::RecycledRefused,
    )
    .expect("the recycled live pair classifies zero-run no-proof");
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &anchor,
            &exited,
            &exited,
            &synthetic_quad_evidence(),
            Ext4Expect::RecycledRefused,
        )
        .is_err(),
        "zero targets means no kernel-proof evidence"
    );
    // A leg that issued bpf() calls ran a target (one run needs at
    // least link + iterator creation): zero targets means a zero
    // instrumented delta.
    let called = Ext4LegEvidence {
        bpf_calls: 2,
        ..synthetic_no_run_identity_evidence()
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &anchor,
            &exited,
            &exited,
            &called,
            Ext4Expect::RecycledRefused,
        )
        .is_err(),
        "zero targets means zero bpf() calls"
    );
}

/// The recycled replacement deletes before it creates: the between-hook
/// observes the path missing exactly once, the old identity is recorded
/// and the new bytes land. (A temp+rename mutant keeps the path present
/// under the hook and fails this test.)
#[test]
fn ext4_recycled_replacement_deletes_before_it_creates() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lib.so");
    std::fs::write(&path, vec![0xE4u8; 8]).unwrap();
    let before_stat = std::fs::metadata(&path).unwrap();
    let before_id = (before_stat.dev(), before_stat.ino());
    let mut visits = 0;
    let mut saw_missing = false;
    let (before, _after) = replace_by_delete_create(&path, vec![0xE5u8; 8], || {
        visits += 1;
        saw_missing |= std::fs::metadata(&path).is_err();
    })
    .expect("delete-then-create replaces");
    assert_eq!(visits, 1, "the between-hook runs once");
    assert!(saw_missing, "the path is missing between delete and create");
    assert_eq!(
        before, before_id,
        "the recorded old identity is the deleted file's"
    );
    assert_eq!(std::fs::read(&path).unwrap(), vec![0xE5u8; 8]);
}

/// The recycled evaluator refuses the stale sweep: two live truths under
/// the recycled key with an exited-holder oracle on both backends — while
/// an edge, a deleted line or differing keys fail.
#[test]
fn ext4_recycled_evaluator_refuses_the_stale_sweep() {
    let pid = 4345u32;
    let live = |size: u64, mtime: i64| Ext4Stat {
        dev: libc::makedev(7, 2),
        ino: 13,
        size,
        mtime_secs: mtime,
        mtime_nanos: 0,
    };
    // Position 0: the recorded live line of the exited holder against
    // the new holder's live line — same recycled key, both coherent.
    let target = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so".into(),
        map_files: live(8192, 100),
        path_stat: live(8192, 100),
        statfs_magic: 0xef53,
    };
    let anchor = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so".into(),
        map_files: live(4096, 200),
        path_stat: live(4096, 200),
        statfs_magic: 0xef53,
    };
    assert!(target.maps_key() == anchor.maps_key(), "recycled key");
    let exited = synthetic_exited(pid);
    assert_ext4_outcome(
        pid,
        &target,
        &anchor,
        &exited,
        &exited,
        &synthetic_no_run_identity_evidence(),
        Ext4Expect::RecycledRefused,
    )
    .expect("the stale sweep of the exited holder refuses");
    // An edge for the recycled key joins and must fail.
    let edged = synthetic_edged(pid, target.maps_key());
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &anchor,
            &edged,
            &edged,
            &synthetic_no_run_identity_evidence(),
            Ext4Expect::RecycledRefused,
        )
        .is_err(),
        "the recycled identity must never join"
    );
    // A deleted line is the deleted-mapping row, not this one.
    let deleted = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so (deleted)".into(),
        map_files: live(8192, 100),
        path_stat: live(4096, 200),
        statfs_magic: 0xef53,
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &deleted,
            &anchor,
            &exited,
            &exited,
            &synthetic_no_run_identity_evidence(),
            Ext4Expect::RecycledRefused,
        )
        .is_err(),
        "refusal needs two live lines"
    );
    // Differing keys are the wrong-file row, not this one.
    let other = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 14 /lib.so".into(),
        map_files: Ext4Stat {
            dev: libc::makedev(7, 2),
            ino: 14,
            size: 4096,
            mtime_secs: 200,
            mtime_nanos: 0,
        },
        path_stat: Ext4Stat {
            dev: libc::makedev(7, 2),
            ino: 14,
            size: 4096,
            mtime_secs: 200,
            mtime_nanos: 0,
        },
        statfs_magic: 0xef53,
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &other,
            &exited,
            &exited,
            &synthetic_no_run_identity_evidence(),
            Ext4Expect::RecycledRefused,
        )
        .is_err(),
        "refusal needs the recycled key"
    );
}

/// The live-copy evaluator refuses despite identical bytes: a live pair
/// under DIFFERING keys (the copy is a different inode) with the same
/// size on both sides (byte-identical content) and no candidate on
/// either backend — while an edge or equal keys fail.
#[test]
fn ext4_live_copy_evaluator_refuses_despite_identical_bytes() {
    let pid = 4349u32;
    let stat = |ino: u64| Ext4Stat {
        dev: libc::makedev(7, 2),
        ino,
        size: 8192,
        mtime_secs: 100,
        mtime_nanos: 0,
    };
    // Position 0: the copy's live line (fresh inode) against the held
    // file's live line — same size (identical bytes), differing keys.
    let target = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 14 /copy.so".into(),
        map_files: stat(14),
        path_stat: stat(14),
        statfs_magic: 0xef53,
    };
    let anchor = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so".into(),
        map_files: stat(13),
        path_stat: stat(13),
        statfs_magic: 0xef53,
    };
    assert!(target.maps_key() != anchor.maps_key(), "a different inode");
    assert_eq!(
        target.map_files.size, anchor.map_files.size,
        "identical bytes, equal size"
    );
    let none = SweepAttribution::default();
    assert_ext4_outcome(
        pid,
        &target,
        &anchor,
        &none,
        &none,
        &synthetic_no_run_identity_evidence(),
        Ext4Expect::LiveCopyNone,
    )
    .expect("the live copy refuses on both backends");
    // An edge for the copy's key joins and must fail.
    let edged = synthetic_edged(pid, target.maps_key());
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &anchor,
            &edged,
            &edged,
            &synthetic_no_run_identity_evidence(),
            Ext4Expect::LiveCopyNone,
        )
        .is_err(),
        "the byte-identical copy must never join"
    );
    // Equal keys are the live-holder row, not this one.
    let same = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so".into(),
        map_files: stat(13),
        path_stat: stat(13),
        statfs_magic: 0xef53,
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &same,
            &anchor,
            &none,
            &none,
            &synthetic_no_run_identity_evidence(),
            Ext4Expect::LiveCopyNone,
        )
        .is_err(),
        "refusal needs differing keys"
    );
}

/// The per-row proof precondition, pinned without root: each privileged
/// row's (key, pinned identity, filesystem) shape classifies in production
/// exactly as its kernel driver asserts. Only the deleted-mapping row binds
/// a replacement file under a stale key, so only its key needs per-range
/// proof.
#[test]
fn ext4_row_proof_classification_matches_index_shape() {
    use p11scope_manifest::maps::Device;
    let key = ObjectKey {
        device: Device { major: 7, minor: 2 },
        inode: 13,
    };
    let identity = |ino: u64| FileIdentity {
        dev: libc::makedev(7, 2),
        ino,
    };
    // (row, expectation, pinned inode): the recycled shape covers both the
    // recycled and the equal-bytes rows (one shared setup).
    let rows = [
        ("recycled", Ext4Expect::RecycledRefused, 13),
        ("deleted-mapping", Ext4Expect::DeletedMappingStaleKey, 14),
        ("wrong-file", Ext4Expect::WrongFileNone, 13),
        ("data-only", Ext4Expect::DataOnlyNone, 13),
        ("equal-bytes", Ext4Expect::RecycledRefused, 13),
        ("live-copy", Ext4Expect::LiveCopyNone, 13),
        ("live-holder", Ext4Expect::LiveHolderEdge, 13),
    ];
    for (row, expected, pinned_ino) in rows {
        let index = index_binding(key, identity(pinned_ino), Some(0xef53));
        let takes_proof = ext4_row_takes_per_range_proof(expected);
        assert_eq!(
            index.map_files_keys().contains(&key),
            takes_proof,
            "ext4 {row}: the row's proof precondition must match its index shape"
        );
    }
}

/// The stale-key evaluator refuses the unusable line before proof: a deleted
/// target line against a live anchor line under a FRESH number, with the
/// per-range no-run evidence — while identity evidence (the uniform
/// assumption), an edge, recycled numbers or live lines fail.
#[test]
fn ext4_stale_key_evaluator_refuses_before_proof() {
    let pid = 4348u32;
    let stat = |ino: u64, size: u64, mtime: i64| Ext4Stat {
        dev: libc::makedev(7, 2),
        ino,
        size,
        mtime_secs: mtime,
        mtime_nanos: 0,
    };
    // Position 0: the live holder's deleted line (old number) against
    // the current file's live line (fresh number from temp+rename).
    let target = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so (deleted)".into(),
        map_files: stat(13, 8192, 100),
        path_stat: stat(14, 4096, 200),
        statfs_magic: 0xef53,
    };
    let anchor = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 14 /lib.so".into(),
        map_files: stat(14, 4096, 200),
        path_stat: stat(14, 4096, 200),
        statfs_magic: 0xef53,
    };
    assert!(target.maps_key() != anchor.maps_key(), "a fresh number");
    let refused = synthetic_deleted();
    assert_ext4_outcome(
        pid,
        &target,
        &anchor,
        &refused,
        &refused,
        &synthetic_no_run_stale_evidence(),
        Ext4Expect::DeletedMappingStaleKey,
    )
    .expect("the stale key refuses before proof with its named loss");
    // Identity evidence misrecords the stale key: it stays per-range.
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &anchor,
            &refused,
            &refused,
            &synthetic_no_run_identity_evidence(),
            Ext4Expect::DeletedMappingStaleKey,
        )
        .is_err(),
        "the stale key stays a per-range key"
    );
    // Stale classification with a misrecorded key shape: the per-range
    // half refuses on its own.
    let misrecorded = Ext4LegEvidence {
        per_range_key: false,
        ..synthetic_no_run_stale_evidence()
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &anchor,
            &refused,
            &refused,
            &misrecorded,
            Ext4Expect::DeletedMappingStaleKey,
        )
        .is_err(),
        "a stale classification with per_range_key=false must fail"
    );
    // The stale leg runs zero targets too: a nonzero instrumented
    // delta (one run needs at least link + iterator creation) fails.
    let called = Ext4LegEvidence {
        bpf_calls: 2,
        ..synthetic_no_run_stale_evidence()
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &anchor,
            &refused,
            &refused,
            &called,
            Ext4Expect::DeletedMappingStaleKey,
        )
        .is_err(),
        "the stale leg runs zero targets: zero bpf() calls"
    );
    // An edge for the stale key joins and must fail.
    let edged = synthetic_edged(pid, target.maps_key());
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &anchor,
            &edged,
            &edged,
            &synthetic_no_run_stale_evidence(),
            Ext4Expect::DeletedMappingStaleKey,
        )
        .is_err(),
        "the stale identity must never join"
    );
    // Recycled numbers under a deleted line are not this row: a live
    // deleted-mapping holder and a recycled number cannot coexist.
    let recycled_anchor = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so".into(),
        map_files: stat(13, 4096, 200),
        path_stat: stat(13, 4096, 200),
        statfs_magic: 0xef53,
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &target,
            &recycled_anchor,
            &refused,
            &refused,
            &synthetic_no_run_stale_evidence(),
            Ext4Expect::DeletedMappingStaleKey,
        )
        .is_err(),
        "temp+rename takes a fresh number"
    );
    // Two live lines are not a deleted mapping.
    let live_target = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so".into(),
        map_files: stat(13, 8192, 100),
        path_stat: stat(13, 8192, 100),
        statfs_magic: 0xef53,
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &live_target,
            &anchor,
            &refused,
            &refused,
            &synthetic_no_run_stale_evidence(),
            Ext4Expect::DeletedMappingStaleKey,
        )
        .is_err(),
        "refusal needs the deleted line"
    );
}

/// The live-holder evaluator edges without per-range proof: a live pair
/// under one key with an edge on both backends, the kernel leg through
/// its AnchorNotInstalled fallback with zero reads — while a refusal, a
/// reading fallback or a deleted line fail.
#[test]
fn ext4_live_evaluator_edges_without_per_range_proof() {
    let pid = 4347u32;
    let live = |size: u64, mtime: i64| Ext4Stat {
        dev: libc::makedev(7, 2),
        ino: 13,
        size,
        mtime_secs: mtime,
        mtime_nanos: 0,
    };
    let truth = Ext4Truth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /lib.so".into(),
        map_files: live(8192, 100),
        path_stat: live(8192, 100),
        statfs_magic: 0xef53,
    };
    let edged = synthetic_edged(pid, truth.maps_key());
    assert_ext4_outcome(
        pid,
        &truth,
        &truth,
        &edged,
        &edged,
        &synthetic_live_identity_evidence(),
        Ext4Expect::LiveHolderEdge,
    )
    .expect("the live holder edges on both backends");
    // The identity-key fallback reads nothing: the prove set is empty.
    let reading = Ext4LegEvidence {
        userspace_reads: 1,
        ..synthetic_live_identity_evidence()
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &truth,
            &truth,
            &edged,
            &edged,
            &reading,
            Ext4Expect::LiveHolderEdge,
        )
        .is_err(),
        "the identity-key fallback reads nothing"
    );
    // The identity-key fallback reaches its edge without a target run:
    // a nonzero instrumented delta fails.
    let called = Ext4LegEvidence {
        bpf_calls: 2,
        ..synthetic_live_identity_evidence()
    };
    assert!(
        assert_ext4_outcome(
            pid,
            &truth,
            &truth,
            &edged,
            &edged,
            &called,
            Ext4Expect::LiveHolderEdge,
        )
        .is_err(),
        "the live edge without proof runs zero targets"
    );
    // A refusal is not a live edge.
    let refused = synthetic_deleted();
    assert!(
        assert_ext4_outcome(
            pid,
            &truth,
            &truth,
            &refused,
            &refused,
            &synthetic_live_identity_evidence(),
            Ext4Expect::LiveHolderEdge,
        )
        .is_err(),
        "the live holder edges"
    );
}

fn synthetic_exited(pid: u32) -> SweepAttribution {
    SweepAttribution {
        probed: 1,
        exited: BTreeSet::from([pid]),
        ..SweepAttribution::default()
    }
}

fn synthetic_live_identity_evidence() -> Ext4LegEvidence {
    Ext4LegEvidence {
        fallback: crate::discovery::kernel_identity::KernelFallbackTotals {
            passes: 1,
            pids: 1,
            keys: 0,
            first_reason: Some(
                crate::discovery::kernel_identity::KernelFallbackReason::AnchorNotInstalled,
            ),
        },
        userspace_reads: 0,
        bpf_calls: 0,
        per_range_key: false,
        no_proof_classification: Some("no kernel proof (identity key)"),
    }
}

fn synthetic_edged(pid: u32, key: ObjectKey) -> SweepAttribution {
    SweepAttribution {
        members: vec![SweptMember {
            pid,
            start_time: 1,
            exe: crate::discovery::caller_registry::ExeIdentity {
                dev: 1,
                ino: 2,
                mtime_secs: 0,
                mtime_nanos: 0,
                path: Some("synthetic".into()),
            },
            objects: vec![MatchedObject {
                key,
                object: crate::discovery::identity::PinnedObjectId(0),
                path: "/lib.so".into(),
                double_loaded: false,
            }],
            unexamined: 0,
        }],
        probed: 1,
        ..SweepAttribution::default()
    }
}

fn synthetic_deleted() -> SweepAttribution {
    SweepAttribution {
        losses: BTreeMap::from([(AttributionLoss::DeletedMapping, 1)]),
        ..SweepAttribution::default()
    }
}

fn synthetic_quad_evidence() -> Ext4LegEvidence {
    Ext4LegEvidence {
        fallback: crate::discovery::kernel_identity::KernelFallbackTotals {
            passes: 0,
            pids: 0,
            keys: 0,
            first_reason: None,
        },
        userspace_reads: 0,
        bpf_calls: 0,
        per_range_key: true,
        no_proof_classification: None,
    }
}

fn synthetic_no_run_identity_evidence() -> Ext4LegEvidence {
    Ext4LegEvidence {
        fallback: crate::discovery::kernel_identity::KernelFallbackTotals {
            passes: 0,
            pids: 0,
            keys: 0,
            first_reason: None,
        },
        userspace_reads: 0,
        bpf_calls: 0,
        per_range_key: false,
        no_proof_classification: Some("no kernel proof (identity key)"),
    }
}

fn synthetic_no_run_stale_evidence() -> Ext4LegEvidence {
    Ext4LegEvidence {
        fallback: crate::discovery::kernel_identity::KernelFallbackTotals {
            passes: 0,
            pids: 0,
            keys: 0,
            first_reason: None,
        },
        userspace_reads: 0,
        bpf_calls: 0,
        per_range_key: true,
        no_proof_classification: Some("no kernel proof (unusable line)"),
    }
}

/// ext4 inode-reuse confirmation parity: delete-then-create recycles
/// the inode number after the holder exits, so the stale sweep names a
/// live recycled key — and both legs refuse it while a live holder
/// still edges. The deleted-mapping row pins the live ` (deleted)`
/// refusal separately (temp+rename takes a fresh number). Every kernel
/// leg classifies its no-proof evidence with zero target runs (never
/// kernel parity): identity rows "no kernel proof (identity key)", the
/// deleted-mapping row "no kernel proof (unusable line)"; every row
/// records its BRSV and fails closed when the rendering changes. Where
/// the BTF gate refuses (5.15 included) the cell fails closed at that
/// check; the denial path below only runs if BTF passes but the probe
/// fails, with userspace-only legs plus BRSVs.
#[test]
#[ignore = "root: loop ext4 mounts plus eligible BTF/task_vma identity (fails closed without it, including 5.15)"]
fn privileged_d4_ext4_inode_reuse_confirmation_parity() {
    ext4_preflight().expect("ext4 preconditions hold");
    let pre_6 = ext4_pre_6().expect("kernel release parses");
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let probe_dir = tempfile::tempdir().unwrap();
    // Capability-driven: a loaded session runs the full cell; a denial
    // runs the shutdown leg only on pre-6 (else it cannot qualify).
    let mut session = match crate::discovery::kernel_identity::IdentitySession::probe_and_load(
        &btf,
        probe_dir.path(),
    ) {
        Ok(session) => Some(session),
        Err(denial) => {
            if !pre_6 {
                panic!("kernel session refused on a qualifying lane: {denial}");
            }
            eprintln!("D4_EXT4_SHUTDOWN denial={denial} verdict=5.15-denial-asserted");
            None
        }
    };
    let shutdown = session.is_none();
    let mut rows = Ext4Rows {
        session: session.as_mut(),
        generation: 0,
        shutdown,
    };
    let work = tempfile::tempdir().unwrap();
    rows.run_all(work.path()).expect("ext4 inode-reuse rows");
    eprintln!("D4_EXT4 shutdown={} verdict=table", rows.shutdown,);
}

/// One ignored run's shared kernel session (None only on the pre-6
/// denial path), generation counter and shutdown flag.
struct Ext4Rows<'s> {
    session: Option<&'s mut crate::discovery::kernel_identity::IdentitySession>,
    generation: u64,
    shutdown: bool,
}

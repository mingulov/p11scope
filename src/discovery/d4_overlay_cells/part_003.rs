
/// The N4 identity-key branch: backing rendering on ext4 layers makes
/// the key its own identity, so userspace decides alone and the kernel
/// leg classifies "no kernel proof (identity key)" — never parity.
#[test]
fn overlay_backing_render_is_identity_key_no_proof() {
    let pid = 4243u32;
    let backing = |line: &str| OverlayTruth {
        maps_line: line.into(),
        map_files_dev: libc::makedev(7, 2),
        map_files_ino: 13,
        statfs_magic: 0xef53,
        held_fstat: (42, 7),
        xino_effective: true,
        xino_auto: "N".into(),
        map_files_backing: true,
        xino_off_copy_up_stable: None,
    };
    let target = backing("7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so");
    let anchor = backing("7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so");
    let edged = synthetic_edged(pid, target.maps_key());
    // The measured identity-key mechanism: anchors install for the
    // arena-mapped file on any filesystem (slots nonempty) and the
    // AnchorNotInstalled fallback reads nothing (the prove set is
    // empty) — never kernel parity.
    let evidence = KernelLegEvidence {
        fallback: crate::discovery::kernel_identity::KernelFallbackTotals {
            passes: 1,
            pids: 1,
            keys: 1,
            first_reason: Some(
                crate::discovery::kernel_identity::KernelFallbackReason::AnchorNotInstalled,
            ),
        },
        userspace_reads: 0,
        slots_nonempty: true,
        per_range_key: false,
        no_proof_classification: Some("no kernel proof (identity key)"),
    };
    assert_overlay_outcome(
        pid,
        &target,
        &anchor,
        &edged,
        &edged,
        &evidence,
        OverlayExpect::IdentityKeyNoProof,
    )
    .expect("backing rendering classifies as identity-key no-proof");
    // Fail-closed: the branch refuses evidence that misrecords the
    // mechanism — empty slots, or reads the empty prove set never
    // performs.
    let misrecorded = |reads: usize, slots: bool| KernelLegEvidence {
        fallback: evidence.fallback.clone(),
        userspace_reads: reads,
        slots_nonempty: slots,
        per_range_key: evidence.per_range_key,
        no_proof_classification: evidence.no_proof_classification,
    };
    assert!(
        assert_overlay_outcome(
            pid,
            &target,
            &anchor,
            &edged,
            &edged,
            &misrecorded(0, false),
            OverlayExpect::IdentityKeyNoProof,
        )
        .is_err(),
        "the branch refuses empty slots: anchors install on any filesystem"
    );
    assert!(
        assert_overlay_outcome(
            pid,
            &target,
            &anchor,
            &edged,
            &edged,
            &misrecorded(1, true),
            OverlayExpect::IdentityKeyNoProof,
        )
        .is_err(),
        "the branch refuses phantom reads: the prove set is empty"
    );
    // A real kernel proof is not an identity-key no-proof.
    assert!(
        assert_overlay_outcome(
            pid,
            &target,
            &anchor,
            &edged,
            &edged,
            &synthetic_quad_evidence(),
            OverlayExpect::IdentityKeyNoProof,
        )
        .is_err(),
        "the branch must not accept kernel-proof evidence"
    );
    // And backing rendering never takes the parity-edge shape.
    assert!(
        assert_overlay_outcome(
            pid,
            &target,
            &anchor,
            &edged,
            &edged,
            &evidence,
            OverlayExpect::Parity(true),
        )
        .is_err(),
        "backing rendering must not take the parity-edge shape"
    );
    // But a backing no-run row (differing keys, nothing confirms)
    // takes parity none with the matching no-proof evidence shape.
    let upper = OverlayTruth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:03 21 /merged/lib.so".into(),
        map_files_dev: libc::makedev(7, 3),
        map_files_ino: 21,
        statfs_magic: 0xef53,
        held_fstat: (42, 7),
        xino_effective: true,
        xino_auto: "N".into(),
        map_files_backing: true,
        xino_off_copy_up_stable: None,
    };
    let no_run_backing = KernelLegEvidence {
        fallback: crate::discovery::kernel_identity::KernelFallbackTotals {
            passes: 0,
            pids: 0,
            keys: 0,
            first_reason: None,
        },
        userspace_reads: 0,
        slots_nonempty: true,
        per_range_key: false,
        no_proof_classification: Some("no kernel proof (identity key)"),
    };
    assert_overlay_outcome(
        pid,
        &upper,
        &anchor,
        &synthetic_none(),
        &synthetic_none(),
        &no_run_backing,
        OverlayExpect::Parity(false),
    )
    .expect("a backing no-run row takes parity none");
    // With kernel-proof evidence instead, the same row is rejected.
    assert!(
        assert_overlay_outcome(
            pid,
            &upper,
            &anchor,
            &synthetic_none(),
            &synthetic_none(),
            &synthetic_quad_evidence(),
            OverlayExpect::Parity(false),
        )
        .is_err(),
        "parity none must match evidence to rendering"
    );
    // And slots stay installed when backing: empty slots fail closed.
    let no_run_empty_slots = KernelLegEvidence {
        fallback: crate::discovery::kernel_identity::KernelFallbackTotals {
            passes: 0,
            pids: 0,
            keys: 0,
            first_reason: None,
        },
        userspace_reads: 0,
        slots_nonempty: false,
        per_range_key: false,
        no_proof_classification: Some("no kernel proof (identity key)"),
    };
    assert!(
        assert_overlay_outcome(
            pid,
            &upper,
            &anchor,
            &synthetic_none(),
            &synthetic_none(),
            &no_run_empty_slots,
            OverlayExpect::Parity(false),
        )
        .is_err(),
        "a backing no-run row refuses empty slots"
    );
}

/// The N4 tripwire: a row whose truths render backing on either side
/// takes the identity-key branch (never the parity shape), and once any
/// row has taken it the top-level gate fails the cell named — a ready
/// pair can never qualify silently. All six branch-taking rows trip the
/// flag on lane A (row_lower, row_upper, row_two_mounts, row_collision,
/// row_wrong_file, row_data_only); lane B refuses backing outright at
/// every row.
#[test]
fn overlay_n4_branch_tripwire_fails_the_cell() {
    let truth = |line: &str, backing: bool| OverlayTruth {
        maps_line: line.into(),
        map_files_dev: 42,
        map_files_ino: 7,
        statfs_magic: scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC,
        held_fstat: (42, 7),
        xino_effective: true,
        xino_auto: "N".into(),
        map_files_backing: backing,
        xino_off_copy_up_stable: None,
    };
    let line = "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so";
    let backing = truth(line, true);
    let overlay = truth(line, false);
    assert!(
        takes_identity_key_branch(&backing, &backing),
        "backing on both sides takes the branch"
    );
    assert!(
        takes_identity_key_branch(&backing, &overlay),
        "backing on the target side alone takes the branch"
    );
    assert!(
        takes_identity_key_branch(&overlay, &backing),
        "backing on the anchor side alone takes the branch"
    );
    assert!(
        !takes_identity_key_branch(&overlay, &overlay),
        "overlay rendering on both sides stays on the parity shape"
    );
    assert_eq!(
        n4_gate(false),
        Ok(()),
        "a dormant branch leaves the table verdict"
    );
    assert_eq!(
        n4_gate(true),
        Err("N4 active: lane cannot qualify as kernel parity".to_string()),
        "an active branch fails the cell named"
    );
}

/// The N4 tripwire per no-run row shape: when `row_lower` renders
/// overlay while a later no-run row renders backing on either side, the
/// evaluator alone would still accept the row's no-run shape, so the
/// row must take the identity-key branch and the top-level gate must
/// fail the cell named. One case per row shape that feeds backing into
/// `d4_overlay_kernel_no_run_for_pid`: upper, collision and wrong-file
/// (parity none) plus data-only (zero demand).
#[test]
fn overlay_n4_tripwire_trips_when_a_later_row_renders_backing() {
    let pid = 4244u32;
    let truth = |line: &str, backing: bool| OverlayTruth {
        maps_line: line.into(),
        map_files_dev: 42,
        map_files_ino: 7,
        statfs_magic: scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC,
        held_fstat: (42, 7),
        xino_effective: true,
        xino_auto: "N".into(),
        map_files_backing: backing,
        xino_off_copy_up_stable: None,
    };
    // row_lower renders overlay on both sides: it takes no branch.
    let line = "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so";
    let lower = truth(line, false);
    assert!(
        !takes_identity_key_branch(&lower, &lower),
        "row_lower on overlay rendering takes no branch"
    );
    // The no-run driver shape under backing: no per-range key, the
    // no-proof classification, installed slots, zero fallback and reads.
    let evidence = KernelLegEvidence {
        fallback: crate::discovery::kernel_identity::KernelFallbackTotals {
            passes: 0,
            pids: 0,
            keys: 0,
            first_reason: None,
        },
        userspace_reads: 0,
        slots_nonempty: true,
        per_range_key: false,
        no_proof_classification: Some("no kernel proof (identity key)"),
    };
    let none = synthetic_none();
    // (row, target line, anchor line, target backing, anchor backing,
    // expected shape).
    let cases = [
        (
            "upper",
            "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:03 21 /merged/lib.so",
            "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so",
            true,
            false,
            OverlayExpect::Parity(false),
        ),
        (
            "collision",
            "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:03 12 /merged/f2.so",
            "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 12 /merged/f1.so",
            false,
            true,
            OverlayExpect::Parity(false),
        ),
        (
            "wrong-file",
            "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 44 /merged/other.so",
            "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so",
            true,
            true,
            OverlayExpect::Parity(false),
        ),
        (
            "data-only",
            "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so",
            "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so",
            true,
            false,
            OverlayExpect::DataOnly,
        ),
    ];
    for (row, target_line, anchor_line, target_backing, anchor_backing, expected) in cases {
        let target = truth(target_line, target_backing);
        let anchor = truth(anchor_line, anchor_backing);
        assert_overlay_outcome(pid, &target, &anchor, &none, &none, &evidence, expected)
            .unwrap_or_else(|error| {
                panic!("{row}: the evaluator alone accepts backing rendering: {error}")
            });
        assert!(
            takes_identity_key_branch(&target, &anchor),
            "{row}: backing rendering takes the identity-key branch"
        );
        let mut n4_active = false;
        if takes_identity_key_branch(&target, &anchor) {
            n4_active = true;
        }
        assert_eq!(
            n4_gate(n4_active),
            Err("N4 active: lane cannot qualify as kernel parity".to_string()),
            "{row}: the tripped row fails the cell named"
        );
    }
}

/// Every preflight miss fails with its named reason; nothing skips.
/// Unprivileged this observes the root gate; privileged it observes
/// the pass (or a later named probe).
#[test]
fn overlay_preflight_fails_named_never_skips() {
    match overlay_preflight() {
        Ok(()) => {
            assert_eq!(
                unsafe { libc::geteuid() },
                0,
                "preflight passes only with privilege"
            );
        }
        Err(reason) => {
            assert!(
                reason.starts_with("OVERLAY-PREFLIGHT "),
                "named reason, never a skip: {reason}"
            );
        }
    }
}

/// The lane rule is pure over the release string: below 6.8 is A
/// (backing inode in maps), 6.8+ is B; pre-6 and garbage refuse.
#[test]
fn overlay_lane_follows_the_user_inode_boundary() {
    assert_eq!(OverlayLane::of_release("6.1.188"), Ok(OverlayLane::A));
    assert_eq!(OverlayLane::of_release("6.6.157"), Ok(OverlayLane::A));
    assert_eq!(
        OverlayLane::of_release("6.8.0-142-generic"),
        Ok(OverlayLane::B)
    );
    assert_eq!(OverlayLane::of_release("6.12.111"), Ok(OverlayLane::B));
    assert_eq!(OverlayLane::of_release("7.0.14"), Ok(OverlayLane::B));
    assert!(OverlayLane::of_release("5.15.0-142-generic").is_err());
    assert!(OverlayLane::of_release("not-a-release").is_err());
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
                path: "/merged/lib.so".into(),
                double_loaded: false,
            }],
            unexamined: 0,
        }],
        probed: 1,
        ..SweepAttribution::default()
    }
}

fn synthetic_mismatch() -> SweepAttribution {
    SweepAttribution {
        probed: 1,
        losses: BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)]),
        ..SweepAttribution::default()
    }
}

fn synthetic_k2_loss() -> SweepAttribution {
    SweepAttribution {
        probed: 1,
        losses: BTreeMap::from([(AttributionLoss::OverlayKernelUnavailable, 1)]),
        ..SweepAttribution::default()
    }
}

fn synthetic_none() -> SweepAttribution {
    SweepAttribution::default()
}

/// The E3 prototype: the strongest copy-up guard expressible from
/// already-crossed fields — exact identity, the current join rule.
fn prototype_copy_up_guard(expected: FileIdentity, mapped: FileIdentity) -> bool {
    expected == mapped
}

/// E3 prototype verdict against the Task-5 vectors: the proof boundary
/// carries (dev, ino) per side; the pin's (size, ctime) never crosses
/// into FileIdentity or RangeProof; nothing else is captured. The
/// pre-copy-up lower vector (must allow) and the post-copy-up upper
/// vector (must refuse) render identically through the real accessors,
/// so refusing breaks the lower edge and allowing keeps the re-edge:
/// no pure guard separates them. Any staleness check needs new fields
/// on the proof boundary plus a ConfirmIo change — outside E3's land
/// criteria. RED remains, disclosure final.
#[test]
fn overlay_copy_up_prototype_guard_cannot_separate() {
    let vector = |line: &str| OverlayTruth {
        maps_line: line.into(),
        map_files_dev: 42,
        map_files_ino: 7,
        statfs_magic: scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC,
        held_fstat: (42, 7),
        xino_effective: true,
        xino_auto: "N".into(),
        map_files_backing: false,
        xino_off_copy_up_stable: None,
    };
    // Pre-copy-up lower (must allow) and post-copy-up upper (must
    // refuse): the stable overlay inode renders identically on both.
    let lower = vector("7f2b4c000000-7f2b4c001000 r-xp 00000000 00:2a 7 /merged/lib.so");
    let upper = vector("7f2b4c000000-7f2b4c001000 r-xp 00000000 00:2a 7 /merged/lib.so");
    let lower_inputs = (lower.maps_key(), lower.map_files_identity());
    let upper_inputs = (upper.maps_key(), upper.map_files_identity());
    assert_eq!(
        lower_inputs, upper_inputs,
        "stability: the guard sees identical inputs"
    );
    assert!(
        prototype_copy_up_guard(lower.map_files_identity(), lower.map_files_identity()),
        "the lower edge must stay allowed"
    );
    assert!(
        prototype_copy_up_guard(upper.map_files_identity(), upper.map_files_identity()),
        "and so the re-edge stays allowed too: separation impossible"
    );
}

fn synthetic_quad_evidence() -> KernelLegEvidence {
    KernelLegEvidence {
        fallback: crate::discovery::kernel_identity::KernelFallbackTotals {
            passes: 0,
            pids: 0,
            keys: 0,
            first_reason: None,
        },
        userspace_reads: 0,
        slots_nonempty: true,
        per_range_key: true,
        no_proof_classification: None,
    }
}

/// Overlay xino backend parity across the corrected lane table: three
/// modes (xino on, xino off, same-fs) over real loop-ext4 layers, every
/// kernel leg through the attested driver (a vacuous kernel leg cannot
/// pass), every row through the outcome evaluator. Preflight misses,
/// lane surprises and rendering contradictions fail named; nothing
/// skips. Guest lanes stage this binary plus the work dir on the same
/// vng --rwdir path and run with TMPDIR on the rwdir disk (vng hides
/// /var/tmp), so loop images never sit on tmpfs or 9p.
#[test]
#[ignore = "root: loop overlay mounts (mkfs.ext4, mount, umount) plus eligible BTF/task_vma identity"]
fn privileged_d4_overlay_xino_backend_parity() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session =
        crate::discovery::kernel_identity::IdentitySession::probe_and_load(&btf, probe_dir.path())
            .expect("strict-loaded kernel session; no refused/fallback positive");
    let mut rows = OverlayRows {
        session: &mut session,
        generation: 0,
        lane,
        mode: XinoMode::On,
        n4_active: false,
    };
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        rows.mode = mode;
        let work = tempfile::tempdir().unwrap();
        rows.run_all(work.path())
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    // N4: backing rendering on any row means overlay keys are identity
    // keys — the lane never qualifies as kernel parity, even if every
    // row passed. Fail named instead of printing the table verdict.
    if let Err(message) = n4_gate(rows.n4_active) {
        eprintln!("D4_OVERLAY lane={lane:?} modes=on,off,same-fs {message}");
        panic!("{message}");
    }
    eprintln!("D4_OVERLAY lane={lane:?} modes=on,off,same-fs verdict=table");
}

/// Task 6 copy-up reproducer (lanes B only): the upper mapper after
/// copy-up must NOT re-edge to the stale lower anchor on the userspace
/// leg. The sweep-side no-fallback rule refuses with the named loss where
/// D-C7-3's stable overlay inode used to join; the lower control proves
/// the fixture still edges on the kernel leg. Lane A fails outright (keys
/// differ there, so absence would pass vacuously).
#[test]
#[ignore = "root: loop overlay mounts plus eligible BTF/task_vma identity (lanes B only)"]
fn overlay_copy_up_userspace_edge_absent() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    if lane != OverlayLane::B {
        panic!(
            "OVERLAY-COPY-UP lane: lanes B only (lane-A keys differ, absence would pass vacuously)"
        );
    }
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session =
        crate::discovery::kernel_identity::IdentitySession::probe_and_load(&btf, probe_dir.path())
            .expect("strict-loaded kernel session; no refused/fallback positive");
    let work = tempfile::tempdir().unwrap();
    let fixture = OverlayFixture::mount(work.path(), XinoMode::On).expect("overlay mount");
    std::fs::write(fixture.lower_path("lib.so"), vec![0xF6u8; 8192]).unwrap();
    let xino = fixture.xino_verdict("lib.so").expect("xino on effective");
    let merged = fixture.merged_path("lib.so");
    // Lower control first: pre-copy-up, the userspace leg refuses with the
    // named no-fallback loss while the kernel leg edges on a real proof.
    let control = SwapChild::spawn(&merged);
    let c_snap = control.maps();
    let c_range = (control.address, control.address + 4096);
    let c_line = find_line(&c_snap, c_range, *b"r-xp").expect("control line");
    let key = ObjectKey::of(&c_line);
    let (pins, object) = overlay_pin(&merged, key).expect("pin");
    let index = overlay_index(key, object, &pins);
    let userspace = d4_overlay_attribute_pid(control.pid as u32, c_snap.clone(), &index);
    assert!(
        userspace.members.is_empty(),
        "lower control joined by userspace: {userspace:?}"
    );
    assert_eq!(
        userspace.losses,
        BTreeMap::from([(AttributionLoss::OverlayKernelUnavailable, 1)]),
        "lower control refuses named: {userspace:?}"
    );
    let (kernel, _) = d4_overlay_kernel_attribution_for_pid(
        control.pid as u32,
        c_snap,
        &pins,
        object,
        key,
        &mut session,
        1,
    );
    let members: Vec<u32> = kernel.members.iter().map(|member| member.pid).collect();
    assert_eq!(
        members,
        [control.pid as u32],
        "lower control edges on the kernel leg: {kernel:?}"
    );
    // Copy up, then map the upper file through the same merged path.
    trigger_copy_up(
        &merged,
        &fixture.upper_path("lib.so"),
        &fixture.lower_path("lib.so"),
    )
    .expect("copy-up");
    let upper = SwapChild::spawn(&merged);
    let u_snap = upper.maps();
    let u_range = (upper.address, upper.address + 4096);
    let u_line = find_line(&u_snap, u_range, *b"r-xp").expect("upper line");
    // Same key (stable overlay inode): the join under test.
    assert_eq!(ObjectKey::of(&u_line), key, "post-copy-up key stability");
    let held = std::fs::File::open(&merged).unwrap();
    let truth = record_truth(
        upper.pid as u32,
        u_range,
        &held,
        &fixture.upper_path("lib.so"),
        xino,
        None,
    )
    .expect("truth");
    eprintln!(
        "D4_OVERLAY_COPY_UP lane={lane:?} target-{}",
        truth_verdict(&truth)
    );
    let userspace = d4_overlay_attribute_pid(upper.pid as u32, u_snap, &index);
    let members: Vec<u32> = userspace.members.iter().map(|member| member.pid).collect();
    assert!(
        members.is_empty(),
        "upper mapper re-edged to the stale anchor: {userspace:?}"
    );
    assert_eq!(
        userspace.losses,
        BTreeMap::from([(AttributionLoss::OverlayKernelUnavailable, 1)]),
        "upper mapper refuses named: {userspace:?}"
    );
}

/// Whether this row's recorded truths take the N4 identity-key
/// branch: map_files renders the backing file on either side (lane A
/// only — lane B refuses backing outright at every row).
fn takes_identity_key_branch(target: &OverlayTruth, anchor: &OverlayTruth) -> bool {
    target.map_files_backing || anchor.map_files_backing
}

/// The N4 top-level gate: once any row has taken the identity-key
/// branch, overlay keys on ext4 layers are identity keys and the lane
/// can never qualify as kernel parity — the cell fails named instead
/// of printing its table verdict.
fn n4_gate(n4_active: bool) -> Result<(), String> {
    if n4_active {
        Err("N4 active: lane cannot qualify as kernel parity".into())
    } else {
        Ok(())
    }
}

/// One ignored run's shared kernel session, generation counter, lane,
/// mode and N4 trip flag. Every row mounts a fresh fixture (row
/// isolation: copy-ups and upper files never leak across rows).
struct OverlayRows<'s> {
    session: &'s mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
    lane: OverlayLane,
    mode: XinoMode,
    n4_active: bool,
}

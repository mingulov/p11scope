
/// Assert one overlay row: the maps-key premise from both sides'
/// recorded lines first (a violated premise fails the row, never
/// passes by luck), then the per-backend members/losses/demand, then
/// the kernel-leg evidence (a claimed kernel edge needs a real kernel
/// proof; the identity-key branch needs its classification).
#[allow(clippy::too_many_arguments)]
fn assert_overlay_outcome(
    pid: u32,
    target: &OverlayTruth,
    anchor: &OverlayTruth,
    userspace: &SweepAttribution,
    kernel: &SweepAttribution,
    evidence: &KernelLegEvidence,
    expected: OverlayExpect,
) -> Result<(), String> {
    fn edge(pid: u32, key: ObjectKey, out: &SweepAttribution, side: &str) -> Result<(), String> {
        let members: Vec<u32> = out.members.iter().map(|member| member.pid).collect();
        if members != [pid] {
            return Err(format!(
                "overlay {side}: expected edge for {pid}, members {members:?} losses {:?} probed {}",
                out.losses, out.probed
            ));
        }
        if !out.losses.is_empty() {
            return Err(format!("overlay {side}: edge with losses {:?}", out.losses));
        }
        if out.probed != 1 {
            return Err(format!("overlay {side}: edge with probed {}", out.probed));
        }
        let keys: Vec<ObjectKey> = out.members[0].objects.iter().map(|o| o.key).collect();
        if keys != [key] {
            return Err(format!(
                "overlay {side}: edge for {keys:?}, row key is {key:?}"
            ));
        }
        Ok(())
    }
    fn no_candidate(out: &SweepAttribution, side: &str) -> Result<(), String> {
        if !out.members.is_empty() || out.probed != 0 || !out.losses.is_empty() {
            return Err(format!(
                "overlay {side}: expected no candidate, members {:?} losses {:?} probed {}",
                out.members.iter().map(|m| m.pid).collect::<Vec<_>>(),
                out.losses,
                out.probed
            ));
        }
        Ok(())
    }
    fn mismatch(out: &SweepAttribution, side: &str) -> Result<(), String> {
        if !out.members.is_empty()
            || out.losses != BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)])
            || out.probed != 1
        {
            return Err(format!(
                "overlay {side}: expected named mismatch, members {:?} losses {:?} probed {}",
                out.members.iter().map(|m| m.pid).collect::<Vec<_>>(),
                out.losses,
                out.probed
            ));
        }
        Ok(())
    }
    fn k2_loss(out: &SweepAttribution, side: &str) -> Result<(), String> {
        if !out.members.is_empty()
            || out.losses != BTreeMap::from([(AttributionLoss::OverlayKernelUnavailable, 1)])
            || out.probed != 1
        {
            return Err(format!(
                "overlay {side}: expected no-fallback loss, members {:?} losses {:?} probed {}",
                out.members.iter().map(|m| m.pid).collect::<Vec<_>>(),
                out.losses,
                out.probed
            ));
        }
        Ok(())
    }
    let keys_equal = target.maps_key() == anchor.maps_key();
    let row_key = target.maps_key();
    let backing = target.map_files_backing || anchor.map_files_backing;
    let kernel_proof = || -> Result<(), String> {
        if !evidence.per_range_key {
            return Err("overlay kernel: leg ran without a per-range key".into());
        }
        if !evidence.slots_nonempty {
            return Err("overlay kernel: leg ran with no validated slots".into());
        }
        let fallback = &evidence.fallback;
        if fallback.passes != 0 || fallback.pids != 0 || fallback.keys != 0 {
            return Err(format!(
                "overlay kernel: leg fell back (passes {} pids {} keys {} first {:?})",
                fallback.passes, fallback.pids, fallback.keys, fallback.first_reason
            ));
        }
        if fallback.first_reason.is_some() {
            return Err(format!(
                "overlay kernel: leg has a fallback reason {:?}",
                fallback.first_reason
            ));
        }
        if evidence.userspace_reads != 0 {
            return Err(format!(
                "overlay kernel: leg performed {} userspace reads",
                evidence.userspace_reads
            ));
        }
        Ok(())
    };
    match expected {
        OverlayExpect::Parity(want_edge) => {
            if want_edge {
                if backing {
                    return Err(
                        "overlay parity edge needs overlay rendering; backing rendering is the identity-key branch"
                            .into(),
                    );
                }
                if !keys_equal {
                    return Err("overlay parity edge needs equal maps keys".into());
                }
                edge(pid, row_key, userspace, "userspace")?;
                edge(pid, row_key, kernel, "kernel")?;
                kernel_proof()?;
            } else {
                if keys_equal {
                    return Err("overlay parity none needs differing maps keys".into());
                }
                no_candidate(userspace, "userspace")?;
                no_candidate(kernel, "kernel")?;
                // Nothing ran, so rendering cannot matter; it only has
                // to agree with the evidence shape (per-range proof
                // exactly when not backing).
                check_no_run_evidence(evidence, backing)?;
            }
            Ok(())
        }
        OverlayExpect::DivergenceC72(want_userspace_edge, want_kernel_edge) => {
            if backing {
                return Err(
                    "overlay D-C7-2 needs overlay rendering; backing rendering is the identity-key branch"
                        .into(),
                );
            }
            if !keys_equal {
                return Err(
                    "overlay D-C7-2 needs equal maps keys (same lower through two mounts)".into(),
                );
            }
            if want_userspace_edge {
                edge(pid, row_key, userspace, "userspace")?;
            } else {
                mismatch(userspace, "userspace")?;
            }
            if want_kernel_edge {
                edge(pid, row_key, kernel, "kernel")?;
                kernel_proof()?;
            } else {
                mismatch(kernel, "kernel")?;
                // A kernel mismatch still answers (Unmatched), never
                // falls back: the proof ran clean.
                kernel_proof()?;
            }
            Ok(())
        }
        OverlayExpect::DivergenceC73 => {
            if backing {
                return Err(
                    "overlay D-C7-3 needs overlay rendering; backing rendering is the identity-key branch"
                        .into(),
                );
            }
            if !keys_equal {
                return Err(
                    "overlay D-C7-3 needs equal maps keys (stable overlay inode across copy-up)"
                        .into(),
                );
            }
            // Userspace follows recorded truth on xino-off ×
            // post-copy-up (non-persistent st_ino); otherwise it refuses
            // with the named no-fallback loss while the kernel says other.
            let want_edge = target.xino_off_copy_up_stable.unwrap_or(true);
            if want_edge {
                k2_loss(userspace, "userspace")?;
            } else {
                mismatch(userspace, "userspace")?;
            }
            mismatch(kernel, "kernel")?;
            kernel_proof()?;
            Ok(())
        }
        OverlayExpect::DivergenceK2 => {
            if backing {
                return Err(
                    "overlay K2 needs overlay rendering; backing rendering is the identity-key branch"
                        .into(),
                );
            }
            if !keys_equal {
                return Err("overlay K2 needs equal maps keys".into());
            }
            k2_loss(userspace, "userspace")?;
            edge(pid, row_key, kernel, "kernel")?;
            kernel_proof()?;
            Ok(())
        }
        OverlayExpect::Negative => {
            if backing {
                return Err(
                    "overlay negative needs overlay rendering; backing rendering is the identity-key branch"
                        .into(),
                );
            }
            if !keys_equal {
                return Err(
                    "overlay named-mismatch negative needs equal maps keys (xino-off collision)"
                        .into(),
                );
            }
            mismatch(userspace, "userspace")?;
            mismatch(kernel, "kernel")?;
            kernel_proof()?;
            Ok(())
        }
        OverlayExpect::DataOnly => {
            // Nothing runs, so rendering cannot matter; it only has to
            // agree with the evidence shape (per-range proof exactly
            // when not backing).
            if !keys_equal {
                return Err("overlay data-only needs equal maps keys (same file)".into());
            }
            no_candidate(userspace, "userspace")?;
            no_candidate(kernel, "kernel")?;
            check_no_run_evidence(evidence, backing)?;
            Ok(())
        }
        OverlayExpect::IdentityKeyNoProof => {
            if !(target.map_files_backing && anchor.map_files_backing) {
                return Err(
                    "overlay identity-key branch needs backing rendering on both sides".into(),
                );
            }
            // Userspace decides alone through the identity path; the
            // kernel leg reaches the same edge through its
            // AnchorNotInstalled userspace fallback, proving nothing
            // and reading nothing: the prove set is empty.
            edge(pid, row_key, userspace, "userspace")?;
            edge(pid, row_key, kernel, "kernel")?;
            if evidence.no_proof_classification != Some("no kernel proof (identity key)") {
                return Err("overlay identity-key branch needs its no-proof classification".into());
            }
            if evidence.fallback.first_reason
                != Some(crate::discovery::kernel_identity::KernelFallbackReason::AnchorNotInstalled)
            {
                return Err(format!(
                    "overlay identity-key branch needs AnchorNotInstalled, got {:?}",
                    evidence.fallback.first_reason
                ));
            }
            if evidence.userspace_reads != 0 {
                return Err("overlay identity-key fallback reads nothing".into());
            }
            if evidence.per_range_key {
                return Err("overlay identity key takes no per-range proof".into());
            }
            if !evidence.slots_nonempty {
                return Err("overlay identity key still installs its anchor slots".into());
            }
            Ok(())
        }
    }
}

/// The no-run evidence shape follows the rendering: a per-range key
/// exactly when not backing, the no-proof classification exactly when
/// backing, installed slots either way (anchors install for
/// arena-mapped files on any filesystem), and zero fallback plus zero
/// reads either way (nothing ran to fall back or read).
fn check_no_run_evidence(evidence: &KernelLegEvidence, backing: bool) -> Result<(), String> {
    if evidence.per_range_key == backing {
        return Err("overlay no-run: per-range key must match non-backing rendering".into());
    }
    if !evidence.slots_nonempty {
        return Err("overlay no-run: anchors install on any filesystem".into());
    }
    if backing && evidence.no_proof_classification != Some("no kernel proof (identity key)") {
        return Err("overlay no-run: backing rendering needs the no-proof classification".into());
    }
    if !backing && evidence.no_proof_classification.is_some() {
        return Err("overlay no-run: overlay rendering takes no classification".into());
    }
    let fallback = &evidence.fallback;
    if fallback.passes != 0
        || fallback.pids != 0
        || fallback.keys != 0
        || fallback.first_reason.is_some()
    {
        return Err(format!(
            "overlay no-run: nothing ran, yet fallback is {fallback:?}"
        ));
    }
    if evidence.userspace_reads != 0 {
        return Err("overlay no-run: nothing ran, yet userspace read".into());
    }
    Ok(())
}

/// Userspace attribution of one overlay mapper through the production
/// probe.
fn d4_overlay_attribute_pid(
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

/// Kernel attribution of one overlay mapper: a fresh generation with a
/// per-range key, validated slots, zero fallback and zero userspace
/// reads — so a vacuous kernel leg cannot pass. Returns the evidence
/// alongside for the outcome evaluator.
#[allow(clippy::too_many_arguments)]
fn d4_overlay_kernel_attribution_for_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    pins: &crate::discovery::identity::PinnedObjects,
    object: crate::discovery::identity::PinnedObjectId,
    key: ObjectKey,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
) -> (SweepAttribution, KernelLegEvidence) {
    use crate::discovery::kernel_identity::{AnchorPass, ExaminedCustody, KernelMemberProbe};
    use std::sync::{Arc, Mutex};
    let mut index = overlay_index(key, object, pins);
    assert!(
        index.map_files_keys().contains(&key),
        "overlay key must require actual per-range proof"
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
            "overlay key holds validated slots"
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
    let reads = trace.lock().unwrap().reads.len();
    assert_eq!(
        reads, 0,
        "the required kernel leg performed userspace range-proof reads"
    );
    let evidence = KernelLegEvidence {
        fallback,
        userspace_reads: reads,
        slots_nonempty: true,
        per_range_key: true,
        no_proof_classification: None,
    };
    (out, evidence)
}

/// Kernel leg on the N4 identity-key branch (backing rendering on ext4
/// layers): the key takes no per-range proof, so the leg classifies "no
/// kernel proof (identity key)" — AnchorNotInstalled with the edge, if
/// any, from the userspace fallback, which reads nothing since the
/// prove set is empty; anchors still install. Never kernel parity.
#[allow(clippy::too_many_arguments)]
fn d4_overlay_kernel_identity_key_for_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    pins: &crate::discovery::identity::PinnedObjects,
    object: crate::discovery::identity::PinnedObjectId,
    key: ObjectKey,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
) -> (SweepAttribution, KernelLegEvidence) {
    use crate::discovery::kernel_identity::{AnchorPass, ExaminedCustody, KernelMemberProbe};
    use std::sync::{Arc, Mutex};
    let mut index = overlay_index(key, object, pins);
    assert!(
        !index.map_files_keys().contains(&key),
        "identity-key branch needs no per-range proof"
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
    drop(installed);
    let fallback = session.fallback_totals();
    assert_eq!(
        fallback.first_reason,
        Some(crate::discovery::kernel_identity::KernelFallbackReason::AnchorNotInstalled),
        "identity-key branch classifies AnchorNotInstalled: {fallback:?}"
    );
    let reads = trace.lock().unwrap().reads.len();
    assert_eq!(
        reads, 0,
        "the identity-key fallback reads nothing: the prove set is empty"
    );
    let evidence = KernelLegEvidence {
        fallback,
        userspace_reads: reads,
        slots_nonempty: true,
        per_range_key: false,
        no_proof_classification: Some("no kernel proof (identity key)"),
    };
    (out, evidence)
}

/// Kernel side for a row no confirm can run on (keys differ, or a
/// data-only mapping): the setup asserts follow the rendering (a
/// per-range key exactly when not backing; slots install either way),
/// then the empty outcome with zero fallback and zero reads.
#[allow(clippy::too_many_arguments)]
fn d4_overlay_kernel_no_run_for_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    pins: &crate::discovery::identity::PinnedObjects,
    object: crate::discovery::identity::PinnedObjectId,
    key: ObjectKey,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
    backing: bool,
) -> (SweepAttribution, KernelLegEvidence) {
    use crate::discovery::kernel_identity::{AnchorPass, ExaminedCustody, KernelMemberProbe};
    use std::sync::{Arc, Mutex};
    let mut index = overlay_index(key, object, pins);
    assert_eq!(
        index.map_files_keys().contains(&key),
        !backing,
        "no-run setup follows the rendering"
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
    assert!(out.members.is_empty(), "no candidate confirms: {out:?}");
    assert_eq!(out.probed, 0, "no candidate confirms: {out:?}");
    drop(installed);
    let fallback = session.fallback_totals();
    assert_eq!(fallback.passes, 0, "no-run leg falls back nowhere");
    assert_eq!(fallback.pids, 0, "no-run leg falls back nowhere");
    assert_eq!(fallback.keys, 0, "no-run leg falls back nowhere");
    assert_eq!(fallback.first_reason, None, "no-run leg falls back nowhere");
    let reads = trace.lock().unwrap().reads.len();
    assert_eq!(reads, 0, "no-run leg reads nothing");
    let evidence = KernelLegEvidence {
        fallback,
        userspace_reads: reads,
        slots_nonempty: true,
        per_range_key: !backing,
        no_proof_classification: backing.then_some("no kernel proof (identity key)"),
    };
    (out, evidence)
}

/// Step 1: the truth recording names the maps identity apart from the
/// map_files identity — pre-6.8 vectors carry the backing inode on the
/// maps line and the overlay inode in map_files; 6.8+ vectors carry
/// the overlay inode on both. A backing-render vector sets the N4
/// branch input instead of the plan-default rendering.
#[test]
fn overlay_truth_recording_names_maps_and_map_files() {
    use scopekit_procfs::maps::Device;
    // Pre-6.8: maps line carries the backing inode (loop 7:2, ino 13);
    // map_files stat carries the overlay inode (s_dev 0:42, ino 7).
    let pre = OverlayTruth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so".into(),
        map_files_dev: 42,
        map_files_ino: 7,
        statfs_magic: scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC,
        held_fstat: (42, 7),
        xino_effective: true,
        xino_auto: "N".into(),
        map_files_backing: false,
        xino_off_copy_up_stable: None,
    };
    assert_eq!(
        pre.maps_key(),
        ObjectKey {
            device: Device { major: 7, minor: 2 },
            inode: 13,
        }
    );
    assert_eq!(pre.map_files_identity(), StatFileId::from_word(42, 7, None));
    assert!(
        !pre.map_files_backing,
        "plan-default rendering: map_files shows the overlay inode"
    );
    assert_eq!(
        pre.statfs_magic,
        scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC
    );
    assert_eq!(pre.held_fstat, (42, 7));
    assert!(pre.xino_effective);
    assert_eq!(pre.xino_auto, "N");
    // 6.8+: maps line carries the overlay inode too.
    let post = OverlayTruth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 00:2a 7 /merged/lib.so".into(),
        map_files_dev: 42,
        map_files_ino: 7,
        statfs_magic: scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC,
        held_fstat: (42, 7),
        xino_effective: true,
        xino_auto: "N".into(),
        map_files_backing: false,
        xino_off_copy_up_stable: None,
    };
    assert_eq!(
        post.maps_key(),
        ObjectKey {
            device: Device {
                major: 0,
                minor: 42
            },
            inode: 7,
        }
    );
    assert_eq!(post.maps_key().inode, post.map_files_ino);
    // N4 input shape: map_files stat IS the backing file (ext4).
    let backing = OverlayTruth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 13 /merged/lib.so".into(),
        map_files_dev: libc::makedev(7, 2),
        map_files_ino: 13,
        statfs_magic: 0xef53,
        held_fstat: (42, 7),
        xino_effective: true,
        xino_auto: "N".into(),
        map_files_backing: true,
        xino_off_copy_up_stable: None,
    };
    assert!(
        backing.map_files_backing,
        "the N4 branch input is recorded, not derived"
    );
    assert_ne!(
        backing.map_files_identity(),
        StatFileId::from_word(42, 7, None),
        "backing rendering differs from the overlay fstat"
    );
    assert_eq!(backing.statfs_magic, 0xef53, "backing file on ext4");
    assert_eq!(backing.held_fstat, (42, 7));
    assert!(backing.xino_effective);
    assert_eq!(backing.xino_auto, "N");
}

/// Step 2: the xino-off collision rejects the join on both lanes. Lane
/// A keeps each layer's own real device in the maps key, so the equal
/// real-inode pair is no candidate (parity none); lane B shows the
/// overlay s_dev plus the real inode, so the pair IS a candidate with
/// a userspace named mismatch and a kernel other (negative).
#[test]
fn overlay_xino_off_collision_rejects_join() {
    let pid = 4242u32;
    let key = |line: &str| OverlayTruth {
        maps_line: line.into(),
        map_files_dev: 42,
        map_files_ino: 101,
        statfs_magic: scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC,
        held_fstat: (42, 101),
        xino_effective: false,
        xino_auto: "N".into(),
        map_files_backing: false,
        xino_off_copy_up_stable: None,
    };
    // Lane A: (7:2, 12) vs (7:3, 12) differ — no candidate.
    let a_target = key("7f2b4c000000-7f2b4c001000 r-xp 00000000 07:02 12 /merged/f2.so");
    let a_anchor = key("7f2b4c000000-7f2b4c001000 r-xp 00000000 07:03 12 /merged/f1.so");
    let none = synthetic_none();
    let evidence = synthetic_quad_evidence();
    assert_overlay_outcome(
        pid,
        &a_target,
        &a_anchor,
        &none,
        &none,
        &evidence,
        OverlayExpect::Parity(false),
    )
    .expect("lane-A xino-off pair is no candidate");
    // And the evaluator rejects joining it as an edge.
    let edged = synthetic_edged(pid, a_target.maps_key());
    assert!(
        assert_overlay_outcome(
            pid,
            &a_target,
            &a_anchor,
            &edged,
            &edged,
            &evidence,
            OverlayExpect::Parity(true),
        )
        .is_err(),
        "the lane-A pair must not join as an edge"
    );
    // Lane B: (0:42, 12) on both sides — a candidate with a named
    // mismatch on userspace and a kernel other.
    let b_target = key("7f2b4c000000-7f2b4c001000 r-xp 00000000 00:2a 12 /merged/f2.so");
    let b_anchor = key("7f2b4c000000-7f2b4c001000 r-xp 00000000 00:2a 12 /merged/f1.so");
    let mismatch = synthetic_mismatch();
    assert_overlay_outcome(
        pid,
        &b_target,
        &b_anchor,
        &mismatch,
        &mismatch,
        &evidence,
        OverlayExpect::Negative,
    )
    .expect("lane-B xino-off pair is a named-mismatch negative");
    assert!(
        assert_overlay_outcome(
            pid,
            &b_target,
            &b_anchor,
            &edged,
            &edged,
            &evidence,
            OverlayExpect::Parity(true),
        )
        .is_err(),
        "the lane-B pair must not join as an edge"
    );
}

/// The K2 evaluator shape: a same-file overlay pair takes a kernel edge
/// with the userspace named loss — and the evaluator rejects a userspace
/// edge, a kernel mismatch, differing keys, or backing rendering for it.
#[test]
fn overlay_k2_divergence_needs_kernel_edge_and_userspace_loss() {
    let pid = 4242u32;
    let target = OverlayTruth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 00:2a 12 /merged/lib.so".into(),
        map_files_dev: 42,
        map_files_ino: 12,
        statfs_magic: scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC,
        held_fstat: (42, 12),
        xino_effective: true,
        xino_auto: "Y".into(),
        map_files_backing: false,
        xino_off_copy_up_stable: None,
    };
    let anchor = target.clone();
    let evidence = synthetic_quad_evidence();
    assert_overlay_outcome(
        pid,
        &target,
        &anchor,
        &synthetic_k2_loss(),
        &synthetic_edged(pid, target.maps_key()),
        &evidence,
        OverlayExpect::DivergenceK2,
    )
    .expect("same-file overlay pair takes kernel edge with userspace loss");
    let edged = synthetic_edged(pid, target.maps_key());
    assert!(
        assert_overlay_outcome(
            pid,
            &target,
            &anchor,
            &edged,
            &edged,
            &evidence,
            OverlayExpect::DivergenceK2,
        )
        .is_err(),
        "K2 must not accept a userspace edge"
    );
    assert!(
        assert_overlay_outcome(
            pid,
            &target,
            &anchor,
            &synthetic_k2_loss(),
            &synthetic_mismatch(),
            &evidence,
            OverlayExpect::DivergenceK2,
        )
        .is_err(),
        "K2 must not accept a kernel mismatch"
    );
    let other = OverlayTruth {
        maps_line: "7f2b4c000000-7f2b4c001000 r-xp 00000000 00:2a 13 /merged/other.so".into(),
        ..target.clone()
    };
    assert!(
        assert_overlay_outcome(
            pid,
            &target,
            &other,
            &synthetic_k2_loss(),
            &edged,
            &evidence,
            OverlayExpect::DivergenceK2,
        )
        .is_err(),
        "K2 needs equal maps keys"
    );
    let backing = OverlayTruth {
        map_files_backing: true,
        ..target.clone()
    };
    assert!(
        assert_overlay_outcome(
            pid,
            &target,
            &backing,
            &synthetic_k2_loss(),
            &edged,
            &evidence,
            OverlayExpect::DivergenceK2,
        )
        .is_err(),
        "backing rendering is the identity-key branch, not K2"
    );
}

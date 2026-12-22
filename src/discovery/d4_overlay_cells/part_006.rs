
/// One install-and-sweep round over the witnessed fixture: admit the held
/// key plus the unwatched anchor, exclude the held file, install, and
/// drive the sweep with (or, for the RED run, without) the production
/// witness. Returns the attribution and the witness query count.
#[allow(clippy::too_many_arguments)]
fn k1_witness_round(
    pins: &crate::discovery::identity::PinnedObjects,
    object: crate::discovery::identity::PinnedObjectId,
    object2: crate::discovery::identity::PinnedObjectId,
    key: ObjectKey,
    key2: ObjectKey,
    pid: u32,
    snapshot: Vec<MapEntry>,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: &mut u64,
    with_witness: bool,
) -> Result<(SweepAttribution, u32), String> {
    use crate::discovery::kernel_identity::{
        AnchorPass, ExaminedCustody, KernelAnchorExclusions, KernelMemberProbe,
    };
    let (mut index, refused) = KnownKeyIndex::build(
        [(key, Some(object)), (key2, Some(object2))],
        &BTreeMap::from([(key, object), (key2, object2)]),
        [],
        pins,
    );
    if !refused.is_empty() {
        return Err(format!("k1 witness index admission refuses: {refused:?}"));
    }
    let watched_target = pins
        .retain_inventory_target(object)
        .map_err(|error| format!("k1 witness retain watched: {error}"))?;
    let exclusions = KernelAnchorExclusions::from_targets([&watched_target]);
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0);
    let mut custody = ExaminedCustody::new(owner.clone(), BTreeMap::new());
    custody
        .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
        .map_err(|error| format!("k1 witness reconcile: {error}"))?;
    // The sweep driver below reuses this same owner: the segment hook
    // refuses with `FdHeadroom` unless its batch resources share the
    // anchor pass's owner (production shares one owner the same way).
    let sweep_owner = owner.clone();
    let pass =
        AnchorPass::prepare_excluding(pins, [(key, object), (key2, object2)], custody, &exclusions);
    if pass.fallback.get(&key)
        != Some(&crate::discovery::kernel_identity::AnchorDeny::CaptureWatched)
    {
        return Err(format!(
            "k1 witness premise broken: held anchor not capture-watched: {:?}",
            pass.fallback
        ));
    }
    if pass.fallback.contains_key(&key2) {
        return Err(format!(
            "k1 witness premise broken: unwatched anchor refused: {:?}",
            pass.fallback
        ));
    }
    *generation += 1;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut installed = session
        .install_anchors(pass, *generation, deadline)
        .map_err(|error| format!("k1 witness install: {error}"))?;
    let mut probe = KernelMemberProbe::new(&mut installed, OsConfirmIo::with_pool(None), deadline);
    probe
        .install_expectations(&mut index)
        .map_err(|error| format!("k1 witness expectations: {error}"))?;
    if index
        .match_slots
        .get(&key)
        .is_some_and(|slots| !slots.is_empty())
    {
        return Err("k1 witness premise broken: held key holds sweep slots".into());
    }
    if !index
        .match_slots
        .get(&key2)
        .is_some_and(|slots| !slots.is_empty())
    {
        return Err("k1 witness premise broken: unwatched anchor holds no slots".into());
    }
    let mut budget = CaptureWorkBudget::default();
    if budget.has_collection_work() {
        return Err("k1 witness premise broken: scoped collection fallback".into());
    }
    let policy = SegmentPolicy::from_headroom(16, 1, 1);
    let sweep = vec![(pid, snapshot)];
    let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::new();
    let out = match with_witness {
        true => {
            crate::discovery::confirm_shards::attribute_unselected_with_segment_proof_with_witness(
                &sweep,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &index,
                &mut budget,
                policy,
                &sweep_owner,
                1,
                &|| OsConfirmIo::with_pool(None),
                probe.segment_proof(),
                pins,
                &mut witness,
                0,
                0,
            )
            .0
        }
        false => crate::discovery::confirm_shards::attribute_unselected_with_segment_proof(
            &sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index,
            &mut budget,
            policy,
            &sweep_owner,
            1,
            &|| OsConfirmIo::with_pool(None),
            probe.segment_proof(),
        ),
    };
    drop(probe);
    drop(installed);
    Ok((out, witness.used()))
}

/// One fresh-upper sweep row through the production witness: the watched
/// overlay key has no sweep route, the private session proves the mapping
/// is the held file, and the row joins; the RED run without the witness
/// keeps the named loss. With only the excluded anchor the install fails
/// (every anchor watched) and userspace keeps the loss with no witness.
#[allow(clippy::too_many_lines)]
fn k1_sweep_witness_fresh_row(
    work: &std::path::Path,
    mode: XinoMode,
    lane: OverlayLane,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: &mut u64,
) -> Result<(), String> {
    eprintln!("K1_SWEEP_WITNESS start mode={mode:?} row=fresh-upper lane={lane:?}");
    let fixture = OverlayFixture::mount(work, mode)?;
    std::fs::write(fixture.lower_path("lib.so"), vec![0xE2u8; 8192])
        .map_err(|error| format!("k1 fresh lower write: {error}"))?;
    std::fs::write(fixture.lower_path("lib2.so"), vec![0xE3u8; 8192])
        .map_err(|error| format!("k1 fresh lib2 write: {error}"))?;
    let xino = fixture.xino_verdict("lib.so")?;
    let merged = fixture.merged_path("lib.so");
    let merged2 = fixture.merged_path("lib2.so");
    trigger_copy_up(
        &merged,
        &fixture.upper_path("lib.so"),
        &fixture.lower_path("lib.so"),
    )?;
    let anchor = SwapChild::spawn(&merged);
    let target = SwapChild::spawn(&merged);
    let anchor2 = SwapChild::spawn(&merged2);
    let a_line = find_line(&anchor.maps(), anchor_range(&anchor), *b"r-xp")?;
    let t_line = find_line(&target.maps(), target_range(&target), *b"r-xp")?;
    let key = ObjectKey::of(&a_line);
    if ObjectKey::of(&t_line) != key {
        return Err("k1 fresh premise broken: target key differs from the anchor key".into());
    }
    let line2 = find_line(&anchor2.maps(), target_range(&anchor2), *b"r-xp")?;
    let key2 = ObjectKey::of(&line2);
    if key2 == key {
        return Err("k1 fresh premise broken: unwatched key collides with the held key".into());
    }
    let held_file =
        std::fs::File::open(&merged).map_err(|error| format!("k1 fresh held open: {error}"))?;
    let held = crate::discovery::identity::self_mapped_file(&held_file)
        .map_err(|error| format!("k1 fresh held identity: {error}"))?;
    if held.fs_magic != Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC) {
        return Err(format!("k1 fresh held file is not on overlayfs: {held:?}"));
    }
    let (mut pins, object) = overlay_pin(&merged, key)?;
    {
        use sha2::{Digest, Sha256};
        let bytes =
            std::fs::read(&merged2).map_err(|error| format!("k1 fresh lib2 read: {error}"))?;
        let digest = scopekit_heldfile::hex(&Sha256::digest(&bytes));
        let skipped = pins.absorb(crate::discovery::identity::test_fixture::real_scan_pin(
            &merged2,
            Some(key2),
            0,
            &digest,
        ));
        if !skipped.is_empty() {
            return Err(format!("k1 fresh lib2 pin skipped: {skipped:?}"));
        }
    }
    let object2 = pins
        .pinned()
        .find(|summary| summary.key == key2)
        .map(|summary| summary.id)
        .ok_or_else(|| "k1 fresh premise broken: unwatched pin missing".to_string())?;
    if object2 == object {
        return Err("k1 fresh premise broken: pins share one object".into());
    }
    let pid = target.pid as u32;
    let t_range = target_range(&target);
    let stable = if mode == XinoMode::Off {
        Some(map_files_stable(pid, t_range)?)
    } else {
        None
    };
    let backing = fixture.upper_path("lib.so");
    let a_truth = record_truth(
        anchor.pid as u32,
        anchor_range(&anchor),
        &held_file,
        &backing,
        xino.clone(),
        None,
    )?;
    let t_truth = record_truth(pid, t_range, &held_file, &backing, xino, stable)?;
    if held.identity != a_truth.map_files_identity() {
        return Err(format!(
            "k1 fresh held file is not the current upper file: held {:?} vs upper {:?}",
            held.identity,
            a_truth.map_files_identity()
        ));
    }
    let branch = takes_identity_key_branch(&t_truth, &a_truth);
    let n4 = lane == OverlayLane::A && branch;
    if lane == OverlayLane::B && branch {
        return Err("unexpected backing rendering on lane B".into());
    }
    let (scratch, _) = KnownKeyIndex::build(
        [(key, Some(object)), (key2, Some(object2))],
        &BTreeMap::from([(key, object), (key2, object2)]),
        [],
        &pins,
    );
    if n4 && scratch.map_files_keys().contains(&key) {
        return Err("k1 fresh N4 premise broken: identity key needs no per-range proof".into());
    }
    if !n4 && !scratch.map_files_keys().contains(&key) {
        return Err("k1 fresh premise broken: overlay key needs per-range proof".into());
    }
    // GREEN: the private witness proves the fresh mapping and the row joins.
    let (out, used) = k1_witness_round(
        &pins,
        object,
        object2,
        key,
        key2,
        pid,
        target.maps(),
        session,
        generation,
        true,
    )?;
    if n4 {
        k2_assert_edge(&out, pid, key, "fresh witnessed (N4)")?;
        if used != 0 {
            return Err(format!("k1 fresh N4 ran {used} witness queries, want 0"));
        }
    } else {
        k2_assert_edge(&out, pid, key, "fresh witnessed")?;
        if used != 1 {
            return Err(format!("k1 fresh witnessed ran {used} queries, want 1"));
        }
    }
    // RED: the same install shape without the witness keeps the loss.
    let (red, red_used) = k1_witness_round(
        &pins,
        object,
        object2,
        key,
        key2,
        pid,
        target.maps(),
        session,
        generation,
        false,
    )?;
    if red_used != 0 {
        return Err(format!(
            "k1 fresh RED ran {red_used} witness queries, want 0"
        ));
    }
    if n4 {
        k2_assert_edge(&red, pid, key, "fresh RED (N4)")?;
    } else {
        k2_assert_loss(&red, pid, "fresh RED")?;
    }
    // Only the excluded anchor: the install fails (every anchor watched)
    // and the same production witness route proves the shape: the fresh
    // row joins with one query, while the same shape without the witness
    // keeps the loss.
    {
        use crate::discovery::kernel_identity::{
            AnchorPass, ExaminedCustody, KernelAnchorExclusions,
        };
        let (index, _) = KnownKeyIndex::build(
            [(key, Some(object))],
            &BTreeMap::from([(key, object)]),
            [],
            &pins,
        );
        let watched_target = pins
            .retain_inventory_target(object)
            .map_err(|error| format!("k1 only-excluded retain watched: {error}"))?;
        let exclusions = KernelAnchorExclusions::from_targets([&watched_target]);
        let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0);
        let sweep_owner = owner.clone();
        let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
        custody
            .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
            .map_err(|error| format!("k1 only-excluded reconcile: {error}"))?;
        let pass = AnchorPass::prepare_excluding(&pins, [(key, object)], custody, &exclusions);
        if !pass.only_capture_excluded() {
            return Err(format!(
                "k1 only-excluded premise broken: {:?}",
                pass.fallback
            ));
        }
        *generation += 1;
        let deadline = Instant::now() + Duration::from_secs(10);
        if session.install_anchors(pass, *generation, deadline).is_ok() {
            return Err(
                "k1 only-excluded premise broken: install succeeded with no anchors".into(),
            );
        }
        let policy = SegmentPolicy::from_headroom(16, 1, 1);
        let sweep = vec![(pid, target.maps())];
        // GREEN: the production witness route joins the fresh row.
        let mut budget = CaptureWorkBudget::default();
        let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::new();
        let (out, _) =
            crate::discovery::confirm_shards::attribute_unselected_capture_excluded_with_witness(
                &sweep,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &index,
                &mut budget,
                policy,
                &sweep_owner,
                1,
                &|| OsConfirmIo::with_pool(None),
                &pins,
                &mut witness,
                0,
                0,
            );
        let used = witness.used();
        if n4 {
            k2_assert_edge(&out, pid, key, "fresh only-excluded (N4)")?;
            if used != 0 {
                return Err(format!(
                    "k1 fresh only-excluded N4 ran {used} witness queries, want 0"
                ));
            }
        } else {
            k2_assert_edge(&out, pid, key, "fresh only-excluded")?;
            if used != 1 {
                return Err(format!(
                    "k1 fresh only-excluded ran {used} witness queries, want 1"
                ));
            }
        }
        // RED: the same refused shape without the witness keeps the loss.
        let mut red_budget = CaptureWorkBudget::default();
        let mut hook = crate::discovery::kernel_identity::AnchorRefusedHook::new(&index);
        let red = crate::discovery::confirm_shards::attribute_unselected_with_segment_proof(
            &sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index,
            &mut red_budget,
            policy,
            &sweep_owner,
            1,
            &|| OsConfirmIo::with_pool(None),
            &mut hook,
        );
        if n4 {
            k2_assert_edge(&red, pid, key, "fresh only-excluded RED (N4)")?;
        } else {
            k2_assert_loss(&red, pid, "fresh only-excluded RED")?;
        }
    }
    eprintln!(
        "K1_SWEEP_WITNESS mode={mode:?} row=fresh-upper lane={lane:?} verdict={} target-{}",
        if n4 { "N4-edge" } else { "join" },
        truth_verdict(&t_truth)
    );
    Ok(())
}

/// One stale-lower sweep row through the production witness: the target
/// maps before the copy-up and keeps running the lower file while the
/// observer holds the fresh upper file, so the private session proves
/// another file and the row keeps the named loss (lane B), or the stale
/// key never matches (lane A).
#[allow(clippy::too_many_lines)]
fn k1_sweep_witness_stale_row(
    work: &std::path::Path,
    mode: XinoMode,
    lane: OverlayLane,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: &mut u64,
) -> Result<(), String> {
    eprintln!("K1_SWEEP_WITNESS start mode={mode:?} row=stale-lower lane={lane:?}");
    let fixture = OverlayFixture::mount(work, mode)?;
    std::fs::write(fixture.lower_path("lib.so"), vec![0xE1u8; 8192])
        .map_err(|error| format!("k1 stale lower write: {error}"))?;
    std::fs::write(fixture.lower_path("lib2.so"), vec![0xE3u8; 8192])
        .map_err(|error| format!("k1 stale lib2 write: {error}"))?;
    let xino = fixture.xino_verdict("lib.so")?;
    let merged = fixture.merged_path("lib.so");
    let merged2 = fixture.merged_path("lib2.so");
    let stale = SwapChild::spawn(&merged);
    let t_line = find_line(&stale.maps(), target_range(&stale), *b"r-xp")?;
    let stale_key = ObjectKey::of(&t_line);
    trigger_copy_up(
        &merged,
        &fixture.upper_path("lib.so"),
        &fixture.lower_path("lib.so"),
    )?;
    let held_file =
        std::fs::File::open(&merged).map_err(|error| format!("k1 stale held open: {error}"))?;
    let held = crate::discovery::identity::self_mapped_file(&held_file)
        .map_err(|error| format!("k1 stale held identity: {error}"))?;
    if held.fs_magic != Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC) {
        return Err(format!("k1 stale held file is not on overlayfs: {held:?}"));
    }
    let anchor = SwapChild::spawn(&merged);
    let anchor2 = SwapChild::spawn(&merged2);
    let a_line = find_line(&anchor.maps(), anchor_range(&anchor), *b"r-xp")?;
    let key = ObjectKey::of(&a_line);
    match lane {
        OverlayLane::B if key != stale_key => {
            return Err("k1 stale lane-B premise broken: anchor key moved across copy-up".into());
        }
        OverlayLane::A if key == stale_key => {
            return Err("k1 stale lane-A premise broken: anchor key equals the stale key".into());
        }
        _ => {}
    }
    let line2 = find_line(&anchor2.maps(), target_range(&anchor2), *b"r-xp")?;
    let key2 = ObjectKey::of(&line2);
    if key2 == key {
        return Err("k1 stale premise broken: unwatched key collides with the held key".into());
    }
    let (mut pins, object) = overlay_pin(&merged, key)?;
    {
        use sha2::{Digest, Sha256};
        let bytes =
            std::fs::read(&merged2).map_err(|error| format!("k1 stale lib2 read: {error}"))?;
        let digest = scopekit_heldfile::hex(&Sha256::digest(&bytes));
        let skipped = pins.absorb(crate::discovery::identity::test_fixture::real_scan_pin(
            &merged2,
            Some(key2),
            0,
            &digest,
        ));
        if !skipped.is_empty() {
            return Err(format!("k1 stale lib2 pin skipped: {skipped:?}"));
        }
    }
    let object2 = pins
        .pinned()
        .find(|summary| summary.key == key2)
        .map(|summary| summary.id)
        .ok_or_else(|| "k1 stale premise broken: unwatched pin missing".to_string())?;
    if object2 == object {
        return Err("k1 stale premise broken: pins share one object".into());
    }
    let pid = stale.pid as u32;
    let t_range = target_range(&stale);
    let stable = if mode == XinoMode::Off {
        Some(map_files_stable(pid, t_range)?)
    } else {
        None
    };
    let t_truth = record_truth(
        pid,
        t_range,
        &held_file,
        &fixture.lower_path("lib.so"),
        xino.clone(),
        stable,
    )?;
    let a_truth = record_truth(
        anchor.pid as u32,
        anchor_range(&anchor),
        &held_file,
        &fixture.upper_path("lib.so"),
        xino,
        None,
    )?;
    if held.identity != a_truth.map_files_identity() {
        return Err(format!(
            "k1 stale held file is not the current upper file: held {:?} vs upper {:?}",
            held.identity,
            a_truth.map_files_identity()
        ));
    }
    let branch = takes_identity_key_branch(&t_truth, &a_truth);
    if lane == OverlayLane::B && branch {
        return Err("unexpected backing rendering on lane B".into());
    }
    if lane == OverlayLane::B
        && stable != Some(false)
        && held.identity != t_truth.map_files_identity()
    {
        return Err(format!(
            "k1 stale premise broken: expected agreeing userspace identity: {:?} vs {:?}",
            held.identity,
            t_truth.map_files_identity()
        ));
    }
    let (out, used) = k1_witness_round(
        &pins,
        object,
        object2,
        key,
        key2,
        pid,
        stale.maps(),
        session,
        generation,
        true,
    )?;
    match lane {
        OverlayLane::B => {
            k2_assert_loss(&out, pid, "stale witnessed")?;
            if used != 1 {
                return Err(format!("k1 stale witnessed ran {used} queries, want 1"));
            }
        }
        OverlayLane::A => {
            k2_assert_no_candidate(&out, "stale witnessed")?;
            if used != 0 {
                return Err(format!(
                    "k1 stale lane-A ran {used} witness queries, want 0"
                ));
            }
        }
    }
    // Only the excluded anchor: the install fails (every anchor watched)
    // and the same production witness route proves the shape: the stale
    // row keeps the named loss on lane B with one query, while lane A
    // never admits the stale key.
    {
        use crate::discovery::kernel_identity::{
            AnchorPass, ExaminedCustody, KernelAnchorExclusions,
        };
        let (index, _) = KnownKeyIndex::build(
            [(key, Some(object))],
            &BTreeMap::from([(key, object)]),
            [],
            &pins,
        );
        let watched_target = pins
            .retain_inventory_target(object)
            .map_err(|error| format!("k1 only-excluded retain watched: {error}"))?;
        let exclusions = KernelAnchorExclusions::from_targets([&watched_target]);
        let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0);
        let sweep_owner = owner.clone();
        let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
        custody
            .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
            .map_err(|error| format!("k1 only-excluded reconcile: {error}"))?;
        let pass = AnchorPass::prepare_excluding(&pins, [(key, object)], custody, &exclusions);
        if !pass.only_capture_excluded() {
            return Err(format!(
                "k1 only-excluded premise broken: {:?}",
                pass.fallback
            ));
        }
        *generation += 1;
        let deadline = Instant::now() + Duration::from_secs(10);
        if session.install_anchors(pass, *generation, deadline).is_ok() {
            return Err(
                "k1 only-excluded premise broken: install succeeded with no anchors".into(),
            );
        }
        let policy = SegmentPolicy::from_headroom(16, 1, 1);
        let sweep = vec![(pid, stale.maps())];
        let mut budget = CaptureWorkBudget::default();
        let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::new();
        let (out, _) =
            crate::discovery::confirm_shards::attribute_unselected_capture_excluded_with_witness(
                &sweep,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &index,
                &mut budget,
                policy,
                &sweep_owner,
                1,
                &|| OsConfirmIo::with_pool(None),
                &pins,
                &mut witness,
                0,
                0,
            );
        let used = witness.used();
        match lane {
            OverlayLane::B => {
                k2_assert_loss(&out, pid, "stale only-excluded")?;
                if used != 1 {
                    return Err(format!("k1 stale only-excluded ran {used} queries, want 1"));
                }
            }
            OverlayLane::A => {
                k2_assert_no_candidate(&out, "stale only-excluded")?;
                if used != 0 {
                    return Err(format!(
                        "k1 stale only-excluded lane-A ran {used} witness queries, want 0"
                    ));
                }
            }
        }
    }
    eprintln!(
        "K1_SWEEP_WITNESS mode={mode:?} row=stale-lower lane={lane:?} verdict=refuse target-{}",
        truth_verdict(&t_truth)
    );
    Ok(())
}

/// One stale-lower sweep row over a fresh fixture: the target maps before
/// the copy-up and keeps running the lower file while the observer holds
/// the fresh upper file under the fresh key.
#[allow(clippy::too_many_lines)]
fn k2_sweep_stale_row(
    work: &std::path::Path,
    mode: XinoMode,
    lane: OverlayLane,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: &mut u64,
) -> Result<(), String> {
    eprintln!("K2_SWEEP start mode={mode:?} row=stale-lower lane={lane:?}");
    let fixture = OverlayFixture::mount(work, mode)?;
    std::fs::write(fixture.lower_path("lib.so"), vec![0xE1u8; 8192])
        .map_err(|error| format!("k2 stale lower write: {error}"))?;
    let xino = fixture.xino_verdict("lib.so")?;
    let merged = fixture.merged_path("lib.so");
    let stale = SwapChild::spawn(&merged);
    let t_line = find_line(&stale.maps(), target_range(&stale), *b"r-xp")?;
    let stale_key = ObjectKey::of(&t_line);
    trigger_copy_up(
        &merged,
        &fixture.upper_path("lib.so"),
        &fixture.lower_path("lib.so"),
    )?;
    let held_file =
        std::fs::File::open(&merged).map_err(|error| format!("k2 stale held open: {error}"))?;
    let held = crate::discovery::identity::self_mapped_file(&held_file)
        .map_err(|error| format!("k2 stale held identity: {error}"))?;
    if held.fs_magic != Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC) {
        return Err(format!("k2 stale held file is not on overlayfs: {held:?}"));
    }
    let anchor = SwapChild::spawn(&merged);
    let a_line = find_line(&anchor.maps(), anchor_range(&anchor), *b"r-xp")?;
    // The index models the pinned fresh file under the fresh key.
    let key = ObjectKey::of(&a_line);
    match lane {
        OverlayLane::B if key != stale_key => {
            return Err("k2 stale lane-B premise broken: anchor key moved across copy-up".into());
        }
        OverlayLane::A if key == stale_key => {
            return Err("k2 stale lane-A premise broken: anchor key equals the stale key".into());
        }
        _ => {}
    }
    let (pins, object) = overlay_pin(&merged, key)?;
    let index = overlay_index(key, object, &pins);
    let pid = stale.pid as u32;
    let t_range = target_range(&stale);
    let stable = if mode == XinoMode::Off {
        Some(map_files_stable(pid, t_range)?)
    } else {
        None
    };
    let t_truth = record_truth(
        pid,
        t_range,
        &held_file,
        &fixture.lower_path("lib.so"),
        xino.clone(),
        stable,
    )?;
    let a_truth = record_truth(
        anchor.pid as u32,
        anchor_range(&anchor),
        &held_file,
        &fixture.upper_path("lib.so"),
        xino,
        None,
    )?;
    if held.identity != a_truth.map_files_identity() {
        return Err(format!(
            "k2 stale held file is not the current upper file: held {:?} vs upper {:?}",
            held.identity,
            a_truth.map_files_identity()
        ));
    }
    let branch = takes_identity_key_branch(&t_truth, &a_truth);
    let userspace = d4_overlay_attribute_pid(pid, stale.maps(), &index);
    match lane {
        OverlayLane::B => {
            if branch {
                return Err("unexpected backing rendering on lane B".into());
            }
            // Non-vacuous: the named loss is asserted only where userspace
            // identity agrees (else the honest outcome is a mismatch).
            if stable != Some(false) && held.identity != t_truth.map_files_identity() {
                return Err(format!(
                    "k2 stale premise broken: expected agreeing userspace identity: {:?} vs {:?}",
                    held.identity,
                    t_truth.map_files_identity()
                ));
            }
            if stable == Some(false) {
                k2_assert_mismatch(&userspace, "stale userspace (unstable)")?;
            } else {
                k2_assert_loss(&userspace, pid, "stale userspace")?;
            }
            *generation += 1;
            let (kernel, _) = d4_overlay_kernel_attribution_for_pid(
                pid,
                stale.maps(),
                &pins,
                object,
                key,
                session,
                *generation,
            );
            k2_assert_mismatch(&kernel, "stale kernel")?;
        }
        OverlayLane::A => {
            k2_assert_no_candidate(&userspace, "stale userspace")?;
            *generation += 1;
            let (kernel, _) = d4_overlay_kernel_no_run_for_pid(
                pid,
                stale.maps(),
                &pins,
                object,
                key,
                session,
                *generation,
                branch,
            );
            k2_assert_no_candidate(&kernel, "stale kernel")?;
        }
    }
    eprintln!(
        "K2_SWEEP mode={mode:?} row=stale-lower lane={lane:?} verdict=refuse target-{}",
        truth_verdict(&t_truth)
    );
    Ok(())
}

/// One fresh-upper sweep row over a fresh fixture: the target maps the
/// current upper file after the copy-up; the observer holds the same file.
#[allow(clippy::too_many_lines)]
fn k2_sweep_fresh_row(
    work: &std::path::Path,
    mode: XinoMode,
    lane: OverlayLane,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: &mut u64,
) -> Result<(), String> {
    eprintln!("K2_SWEEP start mode={mode:?} row=fresh-upper lane={lane:?}");
    let fixture = OverlayFixture::mount(work, mode)?;
    std::fs::write(fixture.lower_path("lib.so"), vec![0xE2u8; 8192])
        .map_err(|error| format!("k2 fresh lower write: {error}"))?;
    let xino = fixture.xino_verdict("lib.so")?;
    let merged = fixture.merged_path("lib.so");
    trigger_copy_up(
        &merged,
        &fixture.upper_path("lib.so"),
        &fixture.lower_path("lib.so"),
    )?;
    let anchor = SwapChild::spawn(&merged);
    let target = SwapChild::spawn(&merged);
    let a_line = find_line(&anchor.maps(), anchor_range(&anchor), *b"r-xp")?;
    let t_line = find_line(&target.maps(), target_range(&target), *b"r-xp")?;
    let key = ObjectKey::of(&a_line);
    if ObjectKey::of(&t_line) != key {
        return Err("k2 fresh premise broken: target key differs from the anchor key".into());
    }
    let held_file =
        std::fs::File::open(&merged).map_err(|error| format!("k2 fresh held open: {error}"))?;
    let held = crate::discovery::identity::self_mapped_file(&held_file)
        .map_err(|error| format!("k2 fresh held identity: {error}"))?;
    if held.fs_magic != Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC) {
        return Err(format!("k2 fresh held file is not on overlayfs: {held:?}"));
    }
    let (pins, object) = overlay_pin(&merged, key)?;
    let index = overlay_index(key, object, &pins);
    let pid = target.pid as u32;
    let t_range = target_range(&target);
    let stable = if mode == XinoMode::Off {
        Some(map_files_stable(pid, t_range)?)
    } else {
        None
    };
    let backing = fixture.upper_path("lib.so");
    let a_truth = record_truth(
        anchor.pid as u32,
        anchor_range(&anchor),
        &held_file,
        &backing,
        xino.clone(),
        None,
    )?;
    let t_truth = record_truth(pid, t_range, &held_file, &backing, xino, stable)?;
    if held.identity != a_truth.map_files_identity() {
        return Err(format!(
            "k2 fresh held file is not the current upper file: held {:?} vs upper {:?}",
            held.identity,
            a_truth.map_files_identity()
        ));
    }
    let branch = takes_identity_key_branch(&t_truth, &a_truth);
    // N4: backing rendering on lane A makes the key its file's identity,
    // so both legs edge without proof (K2 does not apply to the ext4 key).
    let n4 = lane == OverlayLane::A && branch;
    if lane == OverlayLane::B && branch {
        return Err("unexpected backing rendering on lane B".into());
    }
    let userspace = d4_overlay_attribute_pid(pid, target.maps(), &index);
    if n4 {
        if index.map_files_keys().contains(&key) {
            return Err("k2 fresh N4 premise broken: identity key needs no per-range proof".into());
        }
        k2_assert_edge(&userspace, pid, key, "fresh userspace (N4)")?;
        *generation += 1;
        let (kernel, _) = d4_overlay_kernel_identity_key_for_pid(
            pid,
            target.maps(),
            &pins,
            object,
            key,
            session,
            *generation,
        );
        k2_assert_edge(&kernel, pid, key, "fresh kernel (N4)")?;
    } else {
        if !index.map_files_keys().contains(&key) {
            return Err("k2 fresh premise broken: overlay key needs per-range proof".into());
        }
        if stable != Some(false) && held.identity != t_truth.map_files_identity() {
            return Err(format!(
                "k2 fresh premise broken: expected agreeing userspace identity: {:?} vs {:?}",
                held.identity,
                t_truth.map_files_identity()
            ));
        }
        if stable == Some(false) {
            k2_assert_mismatch(&userspace, "fresh userspace (unstable)")?;
        } else {
            k2_assert_loss(&userspace, pid, "fresh userspace")?;
        }
        *generation += 1;
        let (kernel, _) = d4_overlay_kernel_attribution_for_pid(
            pid,
            target.maps(),
            &pins,
            object,
            key,
            session,
            *generation,
        );
        k2_assert_edge(&kernel, pid, key, "fresh kernel")?;
    }
    eprintln!(
        "K2_SWEEP mode={mode:?} row=fresh-upper lane={lane:?} verdict={} target-{}",
        if n4 { "N4-edge" } else { "join" },
        truth_verdict(&t_truth)
    );
    Ok(())
}

/// Copy-up old-file feasibility: after an overlayfs copy-up the observer
/// holds the fresh upper file while a pre-copy-up mapper still runs the
/// lower file. The deep-scan witness proves the stale range is another
/// file (the K1 stale twin pins the refusal); the cells below prove the
/// same kernel primitive can also positively identify the lower file, so
/// each mapper can later be attributed to its real file without guessing.
/// The lower path is read back from the live mount table (never from the
/// construction call) and then proved — the open alone never joins.
///
/// One setup serves both twins: a stale child maps before the copy-up,
/// a fresh child maps after, and the held file opens after (the B16
/// direction).
struct CopyUpOldFile {
    fixture: OverlayFixture,
    stale: SwapChild,
    fresh: SwapChild,
    merged: std::path::PathBuf,
}

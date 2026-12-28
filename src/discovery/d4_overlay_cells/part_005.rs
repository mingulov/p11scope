
/// One stale-lower row over a fresh fixture.
fn k1_stale_row(work: &std::path::Path, mode: XinoMode, lane: OverlayLane) -> Result<(), String> {
    use crate::discovery::overlay_witness::GAP_WITNESS_REFUSED;
    use scopekit_identity::file::guard::original_file_witness_required;
    eprintln!("K1_DEEP_SCAN start mode={mode:?} row=stale-lower lane={lane:?}");
    let fixture = OverlayFixture::mount(work, mode)?;
    std::fs::write(fixture.lower_path("lib.so"), vec![0xE1u8; 8192])
        .map_err(|error| format!("k1 stale lower write: {error}"))?;
    let xino = fixture.xino_verdict("lib.so")?;
    let merged = fixture.merged_path("lib.so");
    // B16 direction: the target maps BEFORE the copy-up and keeps running
    // the lower file.
    let stale = SwapChild::spawn(&merged);
    let key = ObjectKey::of(&find_line(&stale.maps(), target_range(&stale), *b"r-xp")?);
    trigger_copy_up(
        &merged,
        &fixture.upper_path("lib.so"),
        &fixture.lower_path("lib.so"),
    )?;
    // The observer-held file is the CURRENT one, opened after the copy-up.
    let held_file =
        std::fs::File::open(&merged).map_err(|error| format!("k1 stale held open: {error}"))?;
    let held = crate::discovery::identity::self_mapped_file(&held_file)
        .map_err(|error| format!("k1 stale held identity: {error}"))?;
    if held.fs_magic != Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC) {
        return Err(format!("k1 stale held file is not on overlayfs: {held:?}"));
    }
    // Anchor stand-in: a fresh upper mapping provides the anchor maps
    // key and truth.
    let anchor = SwapChild::spawn(&merged);
    let a_line = find_line(&anchor.maps(), anchor_range(&anchor), *b"r-xp")?;
    match lane {
        OverlayLane::B if ObjectKey::of(&a_line) != key => {
            return Err("k1 stale lane-B premise broken: anchor key moved across copy-up".into());
        }
        OverlayLane::A if ObjectKey::of(&a_line) == key => {
            return Err("k1 stale lane-A premise broken: anchor key equals the stale key".into());
        }
        _ => {}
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
    // Anchor currency: the held file is the current upper file, not the
    // lower one.
    if held.identity != a_truth.map_files_identity() {
        return Err(format!(
            "k1 stale held file is not the current upper file: held {:?} vs upper {:?}",
            held.identity,
            a_truth.map_files_identity()
        ));
    }
    let branch = takes_identity_key_branch(&t_truth, &a_truth);
    let required = original_file_witness_required(&held, &t_truth.map_files_identity());
    // The predicate must agree with the truth record: the witness shape
    // is required exactly when the stale mapping does not render the
    // backing file. Lane B takes the witness shape strictly.
    if branch == required {
        return Err(format!(
            "k1 stale predicate disagrees with the rendering: branch={branch} required={required}"
        ));
    }
    if lane == OverlayLane::B && !required {
        return Err(format!(
            "k1 stale fixture misses the witness-requiring shape: {held:?} vs {:?}",
            t_truth.map_files_identity()
        ));
    }
    let started = Instant::now();
    if required {
        // The witness refusal: each attempt spends exactly one query and
        // the settled outcome proves another file. A join here, or a
        // fallback edge, would fail the cell.
        let (result, queries, attempts) =
            k1_production_guard_retry("k1 stale", pid, &merged, key, &|| stale.maps())?;
        match result {
            Err(reason) if reason == GAP_WITNESS_REFUSED => {}
            other => return Err(format!("k1 stale: guard refused to refuse: {other:?}")),
        }
        eprintln!(
            "K1_DEEP_SCAN mode={mode:?} row=stale-lower lane={lane:?} verdict=refuse wall_ms={} queries={queries} attempts={attempts} target-{}",
            started.elapsed().as_millis(),
            truth_verdict(&t_truth)
        );
    } else {
        // The legacy refusal: the stale mapping already separates by
        // `(dev, ino)` and no witness work is spent.
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let mut io = crate::discovery::scan::ProcScanIo::new();
        let (result, queries) =
            k1_production_guard(pid, &merged, key, &stale.maps(), &mut budget, &mut io)?;
        match result {
            Err(reason) if reason.contains("names more than one file") => {}
            other => {
                return Err(format!(
                    "k1 stale legacy shape must keep the legacy refusal: {other:?}"
                ));
            }
        }
        if io.witness_used() != 0 || queries != 0 {
            return Err(format!(
                "k1 stale legacy shape spent witness work: used {} queries {queries}",
                io.witness_used()
            ));
        }
        eprintln!(
            "K1_DEEP_SCAN mode={mode:?} row=stale-lower lane={lane:?} verdict=refuse wall_ms={} queries={queries} used={} target-{}",
            started.elapsed().as_millis(),
            io.witness_used(),
            truth_verdict(&t_truth)
        );
    }
    Ok(())
}

/// Fresh-positive twin (privileged): the target maps the current upper
/// file after the copy-up; the production guard must join. Refusing here
/// would fail acceptance. The join runs the kernel proof on both lanes
/// (a fallback edge can never join: the witness IO refuses it); where
/// the kernel proof cannot run at all, the row asserts the exact
/// unavailable gap instead — a refusal either way, never silence.
#[test]
#[ignore = "root: loop overlay mounts drive the production original-file witness"]
fn privileged_k1_deep_scan_fresh_upper_joins() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        k1_fresh_row(work.path(), mode, lane)
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    eprintln!("K1_DEEP_SCAN direction=fresh-upper lane={lane:?} modes=on,off,same-fs verdict=join");
}

/// One fresh-upper row over a fresh fixture.
fn k1_fresh_row(work: &std::path::Path, mode: XinoMode, lane: OverlayLane) -> Result<(), String> {
    use crate::discovery::overlay_witness::UnprovenFile;
    use scopekit_identity::file::guard::original_file_witness_required;
    eprintln!("K1_DEEP_SCAN start mode={mode:?} row=fresh-upper lane={lane:?}");
    let fixture = OverlayFixture::mount(work, mode)?;
    std::fs::write(fixture.lower_path("lib.so"), vec![0xE2u8; 8192])
        .map_err(|error| format!("k1 fresh lower write: {error}"))?;
    let xino = fixture.xino_verdict("lib.so")?;
    let merged = fixture.merged_path("lib.so");
    trigger_copy_up(
        &merged,
        &fixture.upper_path("lib.so"),
        &fixture.lower_path("lib.so"),
    )?;
    // Fresh-positive: the target maps the current upper file.
    let anchor = SwapChild::spawn(&merged);
    let target = SwapChild::spawn(&merged);
    let a_line = find_line(&anchor.maps(), anchor_range(&anchor), *b"r-xp")?;
    let t_line = find_line(&target.maps(), target_range(&target), *b"r-xp")?;
    let key = ObjectKey::of(&a_line);
    if ObjectKey::of(&t_line) != key {
        return Err("k1 fresh premise broken: target key differs from the anchor key".into());
    }
    let held_file =
        std::fs::File::open(&merged).map_err(|error| format!("k1 fresh held open: {error}"))?;
    let held = crate::discovery::identity::self_mapped_file(&held_file)
        .map_err(|error| format!("k1 fresh held identity: {error}"))?;
    if held.fs_magic != Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC) {
        return Err(format!("k1 fresh held file is not on overlayfs: {held:?}"));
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
    if lane == OverlayLane::B && takes_identity_key_branch(&t_truth, &a_truth) {
        return Err("k1 fresh: unexpected backing rendering on lane B".into());
    }
    if held.identity != a_truth.map_files_identity() {
        return Err(format!(
            "k1 fresh held file is not the current upper file: held {:?} vs upper {:?}",
            held.identity,
            a_truth.map_files_identity()
        ));
    }
    // The witness path is required on these live inputs on both lanes
    // (else the cell would prove the legacy path, not the join
    // question): target and held are the same file, so both renderings
    // agree.
    if !original_file_witness_required(&held, &t_truth.map_files_identity()) {
        return Err(format!(
            "k1 fresh fixture misses the witness-requiring shape: {held:?} vs {:?}",
            t_truth.map_files_identity()
        ));
    }
    let capable = k1_witness_capable();
    if lane == OverlayLane::B && !capable {
        return Err(
            "k1 fresh lane B requires the kernel identity capability (BTF/task_vma)".into(),
        );
    }
    let started = Instant::now();
    let (result, queries, attempts) =
        k1_production_guard_retry("k1 fresh", pid, &merged, key, &|| target.maps())?;
    match (capable, result) {
        (true, Ok(())) => {}
        (true, Err(reason)) => {
            return Err(format!(
                "k1 fresh: guard refused the fresh upper: {reason:?}"
            ));
        }
        (false, Err(reason)) if UnprovenFile::told_by(&reason) == Some(UnprovenFile::NoAnswer) => {}
        (false, other) => {
            return Err(format!(
                "k1 fresh without the kernel proof must refuse unavailable: {other:?}"
            ));
        }
    }
    eprintln!(
        "K1_DEEP_SCAN mode={mode:?} row=fresh-upper lane={lane:?} verdict={} wall_ms={} queries={queries} attempts={attempts} target-{}",
        if capable {
            "join"
        } else {
            "refuse-unavailable"
        },
        started.elapsed().as_millis(),
        truth_verdict(&t_truth)
    );
    Ok(())
}

/// Budget-exhaustion twin (privileged): a fresh-upper caller driven with
/// a spent witness budget refuses with the exact exhaustion gap and
/// runs zero queries, on both lanes.
#[test]
#[ignore = "root: loop overlay mounts drive the production original-file witness"]
fn privileged_k1_witness_budget_exhaustion_refuses() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        k1_budget_row(work.path(), mode, lane)
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    eprintln!(
        "K1_DEEP_SCAN direction=budget-exhausted lane={lane:?} modes=on,off,same-fs verdict=refuse"
    );
}

/// One budget-exhaustion row over a fresh fixture.
fn k1_budget_row(work: &std::path::Path, mode: XinoMode, lane: OverlayLane) -> Result<(), String> {
    use crate::discovery::overlay_witness::{GAP_BUDGET_EXHAUSTED, OVERLAY_WITNESS_QUERIES_PER_SCAN};
    use scopekit_identity::file::guard::original_file_witness_required;
    eprintln!("K1_DEEP_SCAN start mode={mode:?} row=budget-exhausted lane={lane:?}");
    let fixture = OverlayFixture::mount(work, mode)?;
    std::fs::write(fixture.lower_path("lib.so"), vec![0xE3u8; 8192])
        .map_err(|error| format!("k1 budget lower write: {error}"))?;
    let xino = fixture.xino_verdict("lib.so")?;
    let merged = fixture.merged_path("lib.so");
    trigger_copy_up(
        &merged,
        &fixture.upper_path("lib.so"),
        &fixture.lower_path("lib.so"),
    )?;
    let target = SwapChild::spawn(&merged);
    let t_line = find_line(&target.maps(), target_range(&target), *b"r-xp")?;
    let key = ObjectKey::of(&t_line);
    let held_file =
        std::fs::File::open(&merged).map_err(|error| format!("k1 budget held open: {error}"))?;
    let held = crate::discovery::identity::self_mapped_file(&held_file)
        .map_err(|error| format!("k1 budget held identity: {error}"))?;
    if held.fs_magic != Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC) {
        return Err(format!("k1 budget held file is not on overlayfs: {held:?}"));
    }
    let pid = target.pid as u32;
    let t_range = target_range(&target);
    let stable = if mode == XinoMode::Off {
        Some(map_files_stable(pid, t_range)?)
    } else {
        None
    };
    let t_truth = record_truth(
        pid,
        t_range,
        &held_file,
        &fixture.upper_path("lib.so"),
        xino,
        stable,
    )?;
    // The spent budget must be the only reason for the refusal: the
    // fixture takes the witness-requiring shape on both lanes.
    if !original_file_witness_required(&held, &t_truth.map_files_identity()) {
        return Err(format!(
            "k1 budget fixture misses the witness-requiring shape: {held:?} vs {:?}",
            t_truth.map_files_identity()
        ));
    }
    let started = Instant::now();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let mut io =
        crate::discovery::scan::ProcScanIo::with_witness_used(OVERLAY_WITNESS_QUERIES_PER_SCAN);
    let (result, queries) =
        k1_production_guard(pid, &merged, key, &target.maps(), &mut budget, &mut io)?;
    match result {
        Err(reason) if reason == GAP_BUDGET_EXHAUSTED => {}
        other => {
            return Err(format!(
                "k1 budget: exhaustion must refuse with the exact gap: {other:?}"
            ));
        }
    }
    if io.witness_used() != OVERLAY_WITNESS_QUERIES_PER_SCAN {
        return Err(format!(
            "k1 budget: spent budget moved to {}",
            io.witness_used()
        ));
    }
    if queries != 0 {
        return Err(format!("k1 budget: exhaustion ran {queries} queries"));
    }
    eprintln!(
        "K1_DEEP_SCAN mode={mode:?} row=budget-exhausted lane={lane:?} verdict=refuse wall_ms={} queries=0 target-{}",
        started.elapsed().as_millis(),
        truth_verdict(&t_truth)
    );
    Ok(())
}

/// Same-key-twice twin (privileged): the D1 shape — two scans of the same
/// provider key in one observer process (two passes, or two mappers of the
/// same lower file). The process-wide session serves every query, so the
/// second install must succeed exactly like the first; both joins prove.
#[test]
#[ignore = "root: loop overlay mounts drive the production original-file witness"]
fn privileged_k1_same_key_twice_proves() {
    overlay_preflight().expect("overlay preconditions hold");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        k1_same_key_twice_row(work.path(), mode)
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    eprintln!("K1_DEEP_SCAN direction=same-key-twice modes=on,off,same-fs verdict=join");
}

/// One same-key-twice row over a fresh fixture: two production prove
/// steps over the same key, each with the fresh scan state a later
/// pass would carry.
fn k1_same_key_twice_row(work: &std::path::Path, mode: XinoMode) -> Result<(), String> {
    use crate::discovery::overlay_witness::UnprovenFile;
    eprintln!("K1_DEEP_SCAN start mode={mode:?} row=same-key-twice");
    let fixture = OverlayFixture::mount(work, mode)?;
    std::fs::write(fixture.lower_path("lib.so"), vec![0xE2u8; 8192])
        .map_err(|error| format!("k1 twice lower write: {error}"))?;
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
        return Err("k1 twice premise broken: target key differs from the anchor key".into());
    }
    let pids = [anchor.pid as u32, target.pid as u32];
    let capable = k1_witness_capable();
    let mut attempts_total = 0u32;
    for (pass, pid) in pids.into_iter().enumerate() {
        let pass = pass + 1;
        let maps = || {
            if pid == anchor.pid as u32 {
                anchor.maps()
            } else {
                target.maps()
            }
        };
        let (result, queries, attempts) =
            k1_production_guard_retry("k1 twice", pid, &merged, key, &maps)?;
        attempts_total += attempts;
        if queries != attempts as u64 {
            return Err(format!(
                "k1 twice pass {pass}: ran {queries} queries in {attempts} attempts, not one per attempt"
            ));
        }
        match (capable, result) {
            (true, Ok(())) => {}
            (true, Err(reason)) => {
                return Err(format!(
                    "k1 twice pass {pass}: guard refused the fresh upper: {reason:?}"
                ));
            }
            (false, Err(reason)) if UnprovenFile::told_by(&reason) == Some(UnprovenFile::NoAnswer) => {}
            (false, other) => {
                return Err(format!(
                    "k1 twice pass {pass} without the kernel proof must refuse unavailable: {other:?}"
                ));
            }
        }
    }
    eprintln!(
        "K1_DEEP_SCAN mode={mode:?} row=same-key-twice verdict=join passes=2 attempts={attempts_total}"
    );
    Ok(())
}

/// The K2 named loss label, asserted as a string so the RED run compiles
/// before the production label exists.
const K2_LOSS_LABEL: &str = "overlay_kernel_unavailable";

/// The exact K2 shape: no userspace-identity edge, one confirmation, the
/// named loss on this pid and nothing else.
fn k2_assert_loss(out: &SweepAttribution, pid: u32, what: &str) -> Result<(), String> {
    if !out.members.is_empty() {
        return Err(format!(
            "k2 {what}: userspace identity joined: {:?}",
            out.members
        ));
    }
    if out.probed != 1 {
        return Err(format!("k2 {what}: probed {} not 1", out.probed));
    }
    let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
    if labels != [K2_LOSS_LABEL] {
        return Err(format!(
            "k2 {what}: losses {labels:?} member {:?}",
            out.member_losses
        ));
    }
    if !out.member_losses.contains_key(&pid) {
        return Err(format!(
            "k2 {what}: the loss names no pid {pid}: {:?}",
            out.member_losses
        ));
    }
    Ok(())
}

/// The exact named-mismatch shape (unstable xino-off rendering): no edge,
/// one confirmation, `identity_mismatch` and nothing else.
fn k2_assert_mismatch(out: &SweepAttribution, what: &str) -> Result<(), String> {
    if !out.members.is_empty()
        || out.losses != BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)])
        || out.probed != 1
    {
        return Err(format!(
            "k2 {what}: expected named mismatch, members {:?} losses {:?} probed {}",
            out.members.iter().map(|m| m.pid).collect::<Vec<_>>(),
            out.losses,
            out.probed
        ));
    }
    Ok(())
}

/// The exact edge shape: this pid attributed to the row key, no losses.
fn k2_assert_edge(
    out: &SweepAttribution,
    pid: u32,
    key: ObjectKey,
    what: &str,
) -> Result<(), String> {
    let members: Vec<u32> = out.members.iter().map(|member| member.pid).collect();
    if members != [pid] {
        return Err(format!(
            "k2 {what}: expected edge for {pid}, members {members:?} losses {:?} probed {}",
            out.losses, out.probed
        ));
    }
    if !out.losses.is_empty() {
        return Err(format!("k2 {what}: edge with losses {:?}", out.losses));
    }
    if out.probed != 1 {
        return Err(format!("k2 {what}: edge with probed {}", out.probed));
    }
    let keys: Vec<ObjectKey> = out.members[0].objects.iter().map(|o| o.key).collect();
    if keys != [key] {
        return Err(format!("k2 {what}: edge for {keys:?}, row key is {key:?}"));
    }
    Ok(())
}

/// The exact no-candidate shape: the key never appears, so nothing
/// confirms and nothing is lost.
fn k2_assert_no_candidate(out: &SweepAttribution, what: &str) -> Result<(), String> {
    if !out.members.is_empty() || out.probed != 0 || !out.losses.is_empty() {
        return Err(format!(
            "k2 {what}: expected no candidate, members {:?} losses {:?} probed {}",
            out.members.iter().map(|m| m.pid).collect::<Vec<_>>(),
            out.losses,
            out.probed
        ));
    }
    Ok(())
}

/// K2 sweep-side no-fallback (privileged): over real loop-overlay
/// fixtures, the sweep never joins on userspace identity for the overlay
/// key. Stale-lower row: the userspace leg yields the exact named loss
/// (lane B) or finds no candidate (lane A, where the stale key already
/// differs); the kernel leg reports the stale mapping as another file
/// (lane B) or does not run (lane A). Fresh-upper row: the kernel leg
/// edges exactly on both lanes; the userspace leg yields the exact named
/// loss wherever the key renders overlay (lane B always; lane A only off
/// the N4 backing branch, where the key is its file's identity and both
/// legs edge without proof). A userspace-identity edge for an overlay key
/// anywhere, or a refused fresh kernel edge, fails the cell.
#[test]
#[ignore = "root: loop overlay mounts drive the sweep-side overlay no-fallback"]
fn privileged_k2_sweep_overlay_no_fallback() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session =
        crate::discovery::kernel_identity::IdentitySession::probe_and_load(&btf, probe_dir.path())
            .expect("strict-loaded kernel session; no refused/fallback positive");
    let mut generation = 0u64;
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        k2_sweep_stale_row(work.path(), mode, lane, &mut session, &mut generation)
            .unwrap_or_else(|error| panic!("mode {mode:?} stale: {error}"));
        k2_sweep_fresh_row(work.path(), mode, lane, &mut session, &mut generation)
            .unwrap_or_else(|error| panic!("mode {mode:?} fresh: {error}"));
    }
    eprintln!("K2_SWEEP lane={lane:?} modes=on,off,same-fs verdict=no-fallback");
}

/// K1 sweep-side private-witness cell (privileged): over real loop-overlay
/// fixtures with the capture watching the held provider file (attach-set
/// exclusion), the sweep kernel run refuses the watched overlay key with
/// no sweep route, and the production `KernelSweepWitness` proves it
/// through its private session: the fresh-upper row joins, the stale-lower
/// row keeps the named `overlay_kernel_unavailable` loss, and the
/// no-witness RED run keeps the loss on the fresh row (the edge needs the
/// witness). With only the excluded anchor admitted, the install fails
/// and the same witness route proves the shape: the fresh row joins,
/// the stale row keeps the loss, and the no-witness run keeps the loss.
#[test]
#[ignore = "root: loop overlay mounts drive the sweep-side witness cell"]
fn privileged_k1_sweep_witness_fresh_joins_stale_refuses() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session =
        crate::discovery::kernel_identity::IdentitySession::probe_and_load(&btf, probe_dir.path())
            .expect("strict-loaded kernel session; no refused/fallback positive");
    let mut generation = 0u64;
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        k1_sweep_witness_fresh_row(work.path(), mode, lane, &mut session, &mut generation)
            .unwrap_or_else(|error| panic!("mode {mode:?} fresh: {error}"));
        k1_sweep_witness_stale_row(work.path(), mode, lane, &mut session, &mut generation)
            .unwrap_or_else(|error| panic!("mode {mode:?} stale: {error}"));
    }
    eprintln!(
        "K1_SWEEP_WITNESS lane={lane:?} modes=on,off,same-fs verdict=join-fresh-refuse-stale"
    );
}

/// R1 no-route collect cell (privileged): over real loop-overlay
/// fixtures with SoftHSM as the provider, `collect_system_with_identity`
/// (Auto + scripted no-kernel checks) runs twice plus one single-shot
/// `collect()`. The fresh-upper child joins, the stale-lower child
/// refuses, and the shared witness window advances by the spent sweep
/// queries. Lane B asserts the sweep witness ran (spent>0); lane A
/// takes the legacy stale refusal without one.
#[test]
#[ignore = "root: loop overlay mounts drive the no-route collect cell"]
fn privileged_k1_no_route_collect_system_witness() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        k1_no_route_collect_row(work.path(), mode, lane)
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    eprintln!(
        "K1_NO_ROUTE_COLLECT lane={lane:?} modes=on,off,same-fs verdict=join-fresh-refuse-stale"
    );
}

/// One no-route collect row over a fresh fixture.
fn k1_no_route_collect_row(
    work: &std::path::Path,
    mode: XinoMode,
    lane: OverlayLane,
) -> Result<(), String> {
    use crate::discovery::overlay_witness::witness_stats_for_test;
    eprintln!("K1_NO_ROUTE_COLLECT start mode={mode:?} lane={lane:?}");
    let fixture = OverlayFixture::mount(work, mode)?;
    let provider = k1_no_route_provider_path()?;
    std::fs::copy(&provider, fixture.lower_path("lib.so"))
        .map_err(|error| format!("k1 no-route provider copy: {error}"))?;
    let _xino = fixture.xino_verdict("lib.so")?;
    let merged = fixture.merged_path("lib.so");
    // Stale maps before the copy-up and keeps running the lower file.
    let stale = SwapChild::spawn(&merged);
    let stale_pid = stale.pid as u32;
    k1_no_route_copy_up_append(&merged, &fixture.upper_path("lib.so"))?;
    // Fresh maps the current upper file after the copy-up.
    let fresh = SwapChild::spawn(&merged);
    let fresh_pid = fresh.pid as u32;
    // Auto with scripted no-kernel checks: cheap numbering refusal, so
    // every pass with proof demand takes the no-route witness path and
    // never attempts a session load.
    let checks = crate::inspect_system::ScriptedIdentityChecks::refuse(
        crate::inspect_system::IdentityUnavailable::NumberingMismatch,
    );
    let shared = std::sync::Arc::new(std::sync::Mutex::new(
        crate::inspect_system::IdentityRunShared::new(
            crate::cli::IdentityBackendSelection::Auto,
            Box::new(checks),
        ),
    ));
    let policy = crate::plan::AdmissionPolicy::inventory(
        crate::capacity::InventoryBudget::new(4096, 4096 * 8)
            .map_err(|error| format!("k1 no-route inventory budget: {error:?}"))?,
    );
    let hooks = crate::discovery::hooks::HookRegistry::builtin();
    // Fresh-first selection with every pid except fresh already
    // scanned: the fixture group (holding the only never-scanned pid)
    // is picked first, and its representative is fresh (stale counts
    // as scanned). Fresh deep-scans (pinning the provider), stale
    // sweeps (needing the witness on lane B). Rebuilt per pass from a
    // live enumeration so pid churn cannot strand the selection.
    let scanned_for_fresh = || {
        let (pids, _) = crate::discovery::engine::scope_pids(&crate::attach::Scope::System);
        pids.into_iter().filter(|pid| *pid != fresh_pid).collect()
    };
    let window_of = || {
        shared
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .witness_window_for_test()
    };
    assert_eq!(window_of(), (0, 0));
    let catalog_of = |pid: u32, catalog: &crate::inspect_system::Catalog| {
        catalog
            .processes
            .iter()
            .find(|process| process.pid == pid)
            .map(|process| (process.objects.len(), format!("{:?}", process.status)))
    };
    for pass in [1, 2] {
        let (queries_before, _) = witness_stats_for_test();
        let scanned = crate::discovery::scan_pass::MemberTiers {
            examined: scanned_for_fresh(),
            ..Default::default()
        };
        let catalog = crate::inspect_system::collect_system_with_identity(
            &[],
            &hooks,
            Some(1),
            policy,
            shared.clone(),
            crate::discovery::scan::CaptureWorkBudget::default(),
            &scanned,
            &[],
            0,
            0,
            &crate::inspect_system::ScanPriors::empty(),
        )
        .map_err(|error| format!("k1 no-route collect_system pass {pass}: {error:#}"))?;
        let (queries_after, _) = witness_stats_for_test();
        let (fresh_objects, fresh_status) = catalog_of(fresh_pid, &catalog)
            .ok_or_else(|| format!("k1 no-route pass {pass}: fresh pid missing"))?;
        let (stale_objects, stale_status) = catalog_of(stale_pid, &catalog)
            .ok_or_else(|| format!("k1 no-route pass {pass}: stale pid missing"))?;
        if fresh_objects == 0 {
            return Err(format!(
                "k1 no-route pass {pass}: fresh-upper must join, got {fresh_status}"
            ));
        }
        if stale_objects != 0 {
            return Err(format!(
                "k1 no-route pass {pass}: stale-lower must refuse, got {stale_status}"
            ));
        }
        if lane == OverlayLane::B {
            if queries_after <= queries_before {
                return Err(format!(
                    "k1 no-route pass {pass}: witness must run on lane B"
                ));
            }
            let (start, denominator) = window_of();
            if start != pass as u64 || denominator != 1 {
                return Err(format!(
                    "k1 no-route pass {pass}: window must advance by spent, got ({start}, {denominator})"
                ));
            }
        }
        eprintln!(
            "K1_NO_ROUTE_COLLECT mode={mode:?} pass={pass} fresh-objects={fresh_objects} \
             stale-objects={stale_objects} queries={} window={:?}",
            queries_after - queries_before,
            window_of(),
        );
    }
    // Single-shot collect() proves its sweep overlays through the same
    // no-route witness budget.
    let (single_before, _) = witness_stats_for_test();
    let single_scanned = crate::discovery::scan_pass::MemberTiers {
        examined: scanned_for_fresh(),
        ..Default::default()
    };
    let single =
        crate::inspect_system::collect(&[], &[], &hooks, Some(1), policy, &single_scanned, false)
            .map_err(|error| format!("k1 no-route single-shot collect: {error:#}"))?;
    let (single_after, _) = witness_stats_for_test();
    let (fresh_objects, fresh_status) =
        catalog_of(fresh_pid, &single).ok_or("k1 no-route single-shot: fresh pid missing")?;
    let (stale_objects, stale_status) =
        catalog_of(stale_pid, &single).ok_or("k1 no-route single-shot: stale pid missing")?;
    if fresh_objects == 0 {
        return Err(format!(
            "k1 no-route single-shot: fresh-upper must join, got {fresh_status}"
        ));
    }
    if stale_objects != 0 {
        return Err(format!(
            "k1 no-route single-shot: stale-lower must refuse, got {stale_status}"
        ));
    }
    if lane == OverlayLane::B && single_after - single_before < 2 {
        return Err(
            "k1 no-route single-shot: deep-scan and sweep witnesses must run on lane B".into(),
        );
    }
    eprintln!(
        "K1_NO_ROUTE_COLLECT mode={mode:?} single-shot fresh-objects={fresh_objects} \
         stale-objects={stale_objects} queries={}",
        single_after - single_before,
    );
    Ok(())
}

/// SoftHSM provider bytes for the no-route collect fixture, probed
/// across distributions (never hard-coded to one path).
fn k1_no_route_provider_path() -> Result<String, String> {
    for candidate in [
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ] {
        if std::path::Path::new(candidate).exists() {
            return Ok(candidate.to_string());
        }
    }
    Err("k1 no-route: SoftHSM2 provider is missing (tried Debian, Ubuntu and Fedora paths)".into())
}

/// Trigger a copy-up by appending one byte to the merged file. The
/// provider stays a valid ELF (trailing bytes are ignored), unlike an
/// in-place overwrite of the header.
fn k1_no_route_copy_up_append(
    merged: &std::path::Path,
    upper: &std::path::Path,
) -> Result<(), String> {
    use std::io::Write as _;
    let before =
        std::fs::read(merged).map_err(|error| format!("k1 no-route copy-up read: {error}"))?;
    {
        let mut writer = std::fs::OpenOptions::new()
            .append(true)
            .open(merged)
            .map_err(|error| format!("k1 no-route copy-up open: {error}"))?;
        writer
            .write_all(b"X")
            .map_err(|error| format!("k1 no-route copy-up write: {error}"))?;
    }
    if !upper.exists() {
        return Err(format!(
            "k1 no-route copy-up did not materialize {}",
            upper.display()
        ));
    }
    let after =
        std::fs::read(merged).map_err(|error| format!("k1 no-route copy-up reread: {error}"))?;
    if after.len() != before.len() + 1 || after[..before.len()] != before[..] {
        return Err("k1 no-route copy-up did not append exactly one byte".into());
    }
    Ok(())
}

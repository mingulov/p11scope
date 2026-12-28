
/// Mount one overlay merge with a provider-shaped lower file, map it
/// from the stale child, copy it up, then map it from the fresh child.
/// The stale and fresh keys pin the lane's rendering premise: on lane B
/// (except xino-off, whose file numbers are non-persistent) both keys
/// are equal — the userspace indistinguishability — while on lane A the
/// copy-up moves the key.
fn copyup_old_file_setup(
    work: &std::path::Path,
    mode: XinoMode,
    lane: OverlayLane,
) -> Result<CopyUpOldFile, String> {
    copyup_old_file_setup_with(work, mode, lane, "")
}

/// [`copyup_old_file_setup`] with one extra overlay mount option (for
/// example `,metacopy=on`).
fn copyup_old_file_setup_with(
    work: &std::path::Path,
    mode: XinoMode,
    lane: OverlayLane,
    extra: &str,
) -> Result<CopyUpOldFile, String> {
    let fixture = OverlayFixture::mount_with_extra(work, mode, extra)?;
    std::fs::write(fixture.lower_path("lib.so"), vec![0xE4u8; 8192])
        .map_err(|error| format!("copyup old-file lower write: {error}"))?;
    fixture.xino_verdict("lib.so")?;
    let merged = fixture.merged_path("lib.so");
    let stale = SwapChild::spawn(&merged);
    trigger_copy_up(
        &merged,
        &fixture.upper_path("lib.so"),
        &fixture.lower_path("lib.so"),
    )?;
    let fresh = SwapChild::spawn(&merged);
    let stale_key = ObjectKey::of(&find_line(&stale.maps(), target_range(&stale), *b"r-xp")?);
    let fresh_key = ObjectKey::of(&find_line(&fresh.maps(), target_range(&fresh), *b"r-xp")?);
    match lane {
        OverlayLane::B if mode != XinoMode::Off && stale_key != fresh_key => {
            return Err(
                "copyup old-file lane-B premise broken: stale key moved across copy-up".into(),
            );
        }
        OverlayLane::A if stale_key == fresh_key => {
            return Err(
                "copyup old-file lane-A premise broken: stale key equals the fresh key".into(),
            );
        }
        _ => {}
    }
    Ok(CopyUpOldFile {
        fixture,
        stale,
        fresh,
        merged,
    })
}

/// One diagnosed original-file query against an explicitly opened file
/// (held upper or a lower candidate), with the global query spend delta.
/// The caller picks the anchor; the verdict names which file the range
/// maps.
#[allow(clippy::type_complexity)]
fn copyup_old_file_prove(
    pid: u32,
    file: &std::fs::File,
    held: &scopekit_identity::file::mapped::MappedFile,
    key: ObjectKey,
    ranges: &[(u64, u64)],
) -> Result<
    (
        crate::discovery::overlay_witness::WitnessVerdict,
        Option<crate::discovery::overlay_witness::WitnessDiagnosis>,
        u64,
    ),
    String,
> {
    use crate::discovery::overlay_witness::{
        prove_original_file_diagnosed, witness_stats_for_test,
    };
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let (before, _) = witness_stats_for_test();
    let outcome = prove_original_file_diagnosed(pid, file, held, key, ranges, &mut budget);
    let (after, _) = witness_stats_for_test();
    Ok((
        outcome.verdict,
        outcome.diagnosis,
        after.saturating_sub(before),
    ))
}

/// Retry a direct prove across transient witness-infrastructure loss:
/// only the unavailable verdict retries (at most three attempts, each
/// spending exactly one query), mirroring the K1 guard retry. A
/// systematic refusal returns on the third strike.
#[allow(clippy::type_complexity)]
fn copyup_old_file_prove_retry(
    label: &str,
    pid: u32,
    file: &std::fs::File,
    held: &scopekit_identity::file::mapped::MappedFile,
    key: ObjectKey,
    ranges: &[(u64, u64)],
) -> Result<
    (
        crate::discovery::overlay_witness::WitnessVerdict,
        Option<crate::discovery::overlay_witness::WitnessDiagnosis>,
        u64,
        u32,
    ),
    String,
> {
    use crate::discovery::overlay_witness::{WitnessFailure, WitnessVerdict};
    let mut total = 0u64;
    for attempt in 1..=3u32 {
        let (verdict, diagnosis, queries) = copyup_old_file_prove(pid, file, held, key, ranges)?;
        total += queries;
        if queries != 1 {
            return Err(format!(
                "{label}: attempt {attempt} spent {queries} queries, not one"
            ));
        }
        let retry =
            matches!(verdict, WitnessVerdict::Failed(WitnessFailure::Unavailable)) && attempt < 3;
        if retry {
            eprintln!("COPYUP_OLD_FILE {label} attempt {attempt}: transient unavailable, retrying");
            continue;
        }
        return Ok((verdict, diagnosis, total, attempt));
    }
    unreachable!("copyup old-file {label}: retry loop returns on attempt 3");
}

/// Old-file positive twin (privileged): the stale range proves same-file
/// against the lower file opened through the mount-table read-back. The
/// kernel primitive positively identifies the old file — the witness an
/// old-vs-fresh attribution needs exists.
#[test]
#[ignore = "root: loop overlay mounts drive the production original-file witness against the lower file"]
fn privileged_copyup_lower_anchor_proves_stale_mapping() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        copyup_lower_row(work.path(), mode, lane, true)
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    eprintln!(
        "COPYUP_OLD_FILE direction=stale-lower lane={lane:?} modes=on,off,same-fs verdict=same-file"
    );
}

/// Old-file negative twin (privileged): the fresh range proves
/// another-file against the lower file — the lower anchor refuses
/// exactly the mapper it must refuse.
#[test]
#[ignore = "root: loop overlay mounts drive the production original-file witness against the lower file"]
fn privileged_copyup_lower_anchor_refuses_fresh_mapping() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        copyup_lower_row(work.path(), mode, lane, false)
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    eprintln!(
        "COPYUP_OLD_FILE direction=fresh-upper lane={lane:?} modes=on,off,same-fs verdict=other-file"
    );
}

/// One old-file row over a fresh fixture: discover the lower file from
/// the live mount table, prove the chosen side's range against it, and
/// require the verdict the side needs. Where the kernel proof cannot run
/// at all the row asserts the exact unavailable shape instead — still a
/// refusal, never silence.
fn copyup_lower_row(
    work: &std::path::Path,
    mode: XinoMode,
    lane: OverlayLane,
    stale_side: bool,
) -> Result<(), String> {
    use crate::discovery::overlay_witness::{WitnessFailure, WitnessVerdict};
    let side = if stale_side {
        "stale-lower"
    } else {
        "fresh-upper"
    };
    eprintln!("COPYUP_OLD_FILE start mode={mode:?} row={side} lane={lane:?}");
    let setup = copyup_old_file_setup(work, mode, lane)?;
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|error| format!("copyup old-file mountinfo: {error}"))?;
    let candidates = lower_candidates_from_mountinfo(&mountinfo, &setup.merged);
    let candidate = candidates.first().ok_or_else(|| {
        "copyup old-file: mount table names no lowerdir for the merge".to_string()
    })?;
    let lower_file = std::fs::File::open(candidate).map_err(|error| {
        format!(
            "copyup old-file lower open {}: {error}",
            candidate.display()
        )
    })?;
    {
        use std::os::unix::fs::MetadataExt as _;
        let got = lower_file
            .metadata()
            .map_err(|error| format!("copyup old-file candidate fstat: {error}"))?;
        let want = std::fs::metadata(setup.fixture.lower_path("lib.so"))
            .map_err(|error| format!("copyup old-file lower fstat: {error}"))?;
        if (got.dev(), got.ino()) != (want.dev(), want.ino()) {
            return Err(format!(
                "copyup old-file premise broken: {} is not the lower file (candidate {:?} vs lower {:?})",
                candidate.display(),
                (got.dev(), got.ino()),
                (want.dev(), want.ino())
            ));
        }
    }
    let lower_held = crate::discovery::identity::self_mapped_file(&lower_file)
        .map_err(|error| format!("copyup old-file lower identity: {error}"))?;
    let child = if stale_side {
        &setup.stale
    } else {
        &setup.fresh
    };
    let pid = child.pid as u32;
    let range = target_range(child);
    let key = ObjectKey::of(&find_line(&child.maps(), range, *b"r-xp")?);
    if !k1_witness_capable() {
        let (verdict, diagnosis, queries) =
            copyup_old_file_prove(pid, &lower_file, &lower_held, key, &[range])?;
        match verdict {
            WitnessVerdict::Failed(WitnessFailure::Unavailable) => {
                eprintln!(
                    "COPYUP_OLD_FILE mode={mode:?} row={side} lane={lane:?} verdict=unavailable queries={queries} diagnosis={diagnosis:?}"
                );
                return Ok(());
            }
            other => {
                return Err(format!(
                    "copyup old-file {side}: expected unavailable without kernel proof, got {other:?}"
                ));
            }
        }
    }
    let (verdict, diagnosis, queries, attempts) =
        copyup_old_file_prove_retry(side, pid, &lower_file, &lower_held, key, &[range])?;
    let want = if stale_side {
        WitnessVerdict::SameFile
    } else {
        WitnessVerdict::OtherFile
    };
    if verdict != want {
        return Err(format!(
            "copyup old-file {side}: expected {want:?}, got {verdict:?} diagnosis={diagnosis:?} queries={queries} attempts={attempts}"
        ));
    }
    eprintln!(
        "COPYUP_OLD_FILE mode={mode:?} row={side} lane={lane:?} verdict={verdict:?} queries={queries} attempts={attempts}"
    );
    Ok(())
}

#[test]
fn lower_candidates_single_layer_joins_the_remainder() {
    let table = "31 23 0:27 / /var/tmp/x/merged1 rw,relatime - overlay overlay rw,lowerdir=/var/tmp/x/lower,upperdir=/var/tmp/x/upper1,workdir=/var/tmp/x/work1\n";
    let got =
        lower_candidates_from_mountinfo(table, std::path::Path::new("/var/tmp/x/merged1/lib.so"));
    assert_eq!(
        got,
        vec![std::path::PathBuf::from("/var/tmp/x/lower/lib.so")]
    );
}

#[test]
fn lower_candidates_stack_keeps_kernel_order() {
    let table = "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l1:/l2:/l3,upperdir=/u,workdir=/w\n";
    let got = lower_candidates_from_mountinfo(table, std::path::Path::new("/mnt/r/a/b.so"));
    assert_eq!(
        got,
        vec![
            std::path::PathBuf::from("/l1/a/b.so"),
            std::path::PathBuf::from("/l2/a/b.so"),
            std::path::PathBuf::from("/l3/a/b.so"),
        ]
    );
}

#[test]
fn lower_candidates_longest_overlay_prefix_wins() {
    let table = concat!(
        "20 1 0:17 / / rw,relatime - overlay overlay rw,lowerdir=/base/rootfs,upperdir=/base/upper,workdir=/base/work\n",
        "31 23 0:27 / /var/tmp/x/merged1 rw,relatime - overlay overlay rw,lowerdir=/var/tmp/x/lower,upperdir=/var/tmp/x/upper1,workdir=/var/tmp/x/work1\n",
    );
    let got =
        lower_candidates_from_mountinfo(table, std::path::Path::new("/var/tmp/x/merged1/lib.so"));
    assert_eq!(
        got,
        vec![std::path::PathBuf::from("/var/tmp/x/lower/lib.so")]
    );
}

#[test]
fn lower_candidates_later_row_wins_on_over_mount() {
    // An over-mount at the same mountpoint appears later in mountinfo
    // and is the visible one: equal mountpoint lengths resolve to the
    // later row, never the first.
    let table = concat!(
        "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/old,upperdir=/u,workdir=/w\n",
        "32 23 0:28 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/new,upperdir=/u2,workdir=/w2\n",
    );
    assert_eq!(
        lower_candidates_from_mountinfo(table, std::path::Path::new("/mnt/r/a.so")),
        vec![std::path::PathBuf::from("/new/a.so")]
    );
}

#[test]
fn lower_candidates_root_mount_serves_container_paths() {
    // D1-extended live failure: every container root is mountpoint "/",
    // where the prefix consumes the only separator. The remainder is
    // already relative; only the root falls through (a mid-path prefix
    // like /var/tmp/x against /var/tmp/xbin still refuses).
    let table = "9433 9341 0:104 / / rw,relatime - overlay overlay rw,lowerdir=/snap/1/fs:/snap/2/fs,upperdir=/snap/3/fs,workdir=/snap/3/work,nouserxattr\\n";
    let got = lower_candidates_from_mountinfo(
        table,
        std::path::Path::new("/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"),
    );
    assert_eq!(
        got,
        vec![
            std::path::PathBuf::from("/snap/1/fs/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"),
            std::path::PathBuf::from("/snap/2/fs/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"),
        ]
    );
    let sibling = "31 23 0:27 / /var/tmp/x rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\\n";
    assert!(
        lower_candidates_from_mountinfo(sibling, std::path::Path::new("/var/tmp/xbin/lib.so"))
            .is_empty()
    );
}

#[test]
fn lower_candidates_skips_non_overlay_and_prefix_siblings() {
    let table = concat!(
        "10 1 8:1 / /var/tmp/x rw,relatime - ext4 /dev/sda3 rw\n",
        "31 23 0:27 / /var/tmp/x/merged1 rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n",
    );
    assert!(
        lower_candidates_from_mountinfo(table, std::path::Path::new("/var/tmp/x/plain.so"))
            .is_empty()
    );
    assert!(
        lower_candidates_from_mountinfo(table, std::path::Path::new("/var/tmp/x/merged10/lib.so"))
            .is_empty()
    );
}

#[test]
fn lower_candidates_decodes_mountinfo_escapes() {
    let table = "31 23 0:27 / /var/tmp/my\\040x/merged1 rw,relatime - overlay overlay rw,lowerdir=/var/tmp/my\\040x/lower,upperdir=/u,workdir=/w\n";
    let got = lower_candidates_from_mountinfo(
        table,
        std::path::Path::new("/var/tmp/my x/merged1/lib.so"),
    );
    assert_eq!(
        got,
        vec![std::path::PathBuf::from("/var/tmp/my x/lower/lib.so")]
    );
}

#[test]
fn lower_candidates_refuses_escapes_and_missing_lowerdir() {
    let table =
        "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n";
    assert!(
        lower_candidates_from_mountinfo(table, std::path::Path::new("/mnt/r/../evil.so"))
            .is_empty()
    );
    let no_lower = "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,upperdir=/u,workdir=/w\n";
    assert!(
        lower_candidates_from_mountinfo(no_lower, std::path::Path::new("/mnt/r/a.so")).is_empty()
    );
    assert!(lower_candidates_from_mountinfo("", std::path::Path::new("/mnt/r/a.so")).is_empty());
}

#[test]
fn upper_candidate_serves_the_upper_remainder() {
    use scopekit_procfs::mountinfo::upper_candidate_from_mountinfo;
    let table = "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l1:/l2,upperdir=/u,workdir=/w\n";
    assert_eq!(
        upper_candidate_from_mountinfo(table, std::path::Path::new("/mnt/r/a.so")),
        Some(std::path::PathBuf::from("/u/a.so"))
    );
    // The lower stack never leaks into the upper answer.
    let lowers = lower_candidates_from_mountinfo(table, std::path::Path::new("/mnt/r/a.so"));
    assert_eq!(
        lowers,
        vec![
            std::path::PathBuf::from("/l1/a.so"),
            std::path::PathBuf::from("/l2/a.so"),
        ]
    );
}

#[test]
fn upper_candidate_prefers_the_longest_covering_prefix() {
    use scopekit_procfs::mountinfo::upper_candidate_from_mountinfo;
    let table = concat!(
        "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n",
        "32 23 0:28 / /mnt/r/sub rw,relatime - overlay overlay rw,lowerdir=/l2,upperdir=/u2,workdir=/w2\n",
    );
    assert_eq!(
        upper_candidate_from_mountinfo(table, std::path::Path::new("/mnt/r/sub/a.so")),
        Some(std::path::PathBuf::from("/u2/a.so"))
    );
    assert_eq!(
        upper_candidate_from_mountinfo(table, std::path::Path::new("/mnt/r/a.so")),
        Some(std::path::PathBuf::from("/u/a.so"))
    );
}

#[test]
fn upper_candidate_decodes_mountinfo_escapes() {
    use scopekit_procfs::mountinfo::upper_candidate_from_mountinfo;
    let table = "31 23 0:27 / /var/tmp/my\\040x/merged1 rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/var/tmp/my\\040x/upper,workdir=/w\n";
    assert_eq!(
        upper_candidate_from_mountinfo(table, std::path::Path::new("/var/tmp/my x/merged1/lib.so"),),
        Some(std::path::PathBuf::from("/var/tmp/my x/upper/lib.so"))
    );
}

#[test]
fn upper_candidate_refuses_missing_upperdir_escapes_and_siblings() {
    use scopekit_procfs::mountinfo::upper_candidate_from_mountinfo;
    let no_upper = "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l,workdir=/w\n";
    assert_eq!(
        upper_candidate_from_mountinfo(no_upper, std::path::Path::new("/mnt/r/a.so")),
        None
    );
    let table =
        "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n";
    assert_eq!(
        upper_candidate_from_mountinfo(table, std::path::Path::new("/mnt/r/../evil.so")),
        None
    );
    assert_eq!(
        upper_candidate_from_mountinfo(table, std::path::Path::new("/mnt/rbin/a.so")),
        None
    );
    assert_eq!(
        upper_candidate_from_mountinfo("", std::path::Path::new("/mnt/r/a.so")),
        None
    );
    // An empty upperdir names no layer, even beside a valid stack.
    let empty_upper =
        "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=,workdir=/w\n";
    assert_eq!(
        upper_candidate_from_mountinfo(empty_upper, std::path::Path::new("/mnt/r/a.so")),
        None
    );
}

#[test]
fn upper_candidate_ignores_outer_upperdir_under_nested_lower_only_mount() {
    use scopekit_procfs::mountinfo::upper_candidate_from_mountinfo;
    // A lower-only overlay nested inside an overlay that has an
    // upperdir: the covering row is the inner one, which names no
    // upperdir — the outer upper must not leak into the answer.
    let table = concat!(
        "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n",
        "32 23 0:28 / /mnt/r/sub rw,relatime - overlay overlay rw,lowerdir=/l2\n",
    );
    assert_eq!(
        upper_candidate_from_mountinfo(table, std::path::Path::new("/mnt/r/sub/a.so")),
        None
    );
    assert_eq!(
        lower_candidates_from_mountinfo(table, std::path::Path::new("/mnt/r/sub/a.so")),
        vec![std::path::PathBuf::from("/l2/a.so")]
    );
}

#[test]
fn lower_candidates_ignore_outer_lowerdir_under_nested_upper_only_mount() {
    use scopekit_procfs::mountinfo::upper_candidate_from_mountinfo;
    // The mirror: an upper-only overlay nested inside an overlay with
    // a lower stack. The covering row is the inner one: no lowers,
    // and the upper comes from the inner row.
    let table = concat!(
        "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n",
        "32 23 0:28 / /mnt/r/sub rw,relatime - overlay overlay rw,upperdir=/u2,workdir=/w2\n",
    );
    assert!(
        lower_candidates_from_mountinfo(table, std::path::Path::new("/mnt/r/sub/a.so")).is_empty()
    );
    assert_eq!(
        upper_candidate_from_mountinfo(table, std::path::Path::new("/mnt/r/sub/a.so")),
        Some(std::path::PathBuf::from("/u2/a.so"))
    );
}

#[test]
fn lower_candidates_parse_ordered_lowerdir_plus_entries() {
    // fsconfig mounts print one lowerdir+= per layer, in kernel order:
    // each entry is one layer, not a colon stack.
    let table = "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir+=/l1,lowerdir+=/l2,upperdir=/u,workdir=/w\n";
    assert_eq!(
        lower_candidates_from_mountinfo(table, std::path::Path::new("/mnt/r/a.so")),
        vec![
            std::path::PathBuf::from("/l1/a.so"),
            std::path::PathBuf::from("/l2/a.so"),
        ]
    );
}

#[test]
fn lower_candidates_refuse_datadir_mounts() {
    // A data-only lower layer the reader cannot resolve: the candidate
    // list would be incomplete, so the row refuses instead of serving
    // a partial stack.
    let table = "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l,datadir+=/d1,upperdir=/u,workdir=/w\n";
    assert!(lower_candidates_from_mountinfo(table, std::path::Path::new("/mnt/r/a.so")).is_empty());
}

#[test]
fn lower_candidates_refuse_legacy_data_only_separator() {
    // The legacy data-only separator (`lowerdir=/l1::/l2`): the kernel
    // prints the user's colon string verbatim, and an empty element
    // between non-empty ones names a layer this reader cannot resolve —
    // the row refuses like `datadir`. Leading/trailing colons stay
    // tolerated (no layer between).
    let table = "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l1::/l2,upperdir=/u,workdir=/w\n";
    assert!(lower_candidates_from_mountinfo(table, std::path::Path::new("/mnt/r/a.so")).is_empty());
    let trailing = "31 23 0:27 / /mnt/r rw,relatime - overlay overlay rw,lowerdir=/l1:,upperdir=/u,workdir=/w\n";
    assert_eq!(
        lower_candidates_from_mountinfo(trailing, std::path::Path::new("/mnt/r/a.so")),
        vec![std::path::PathBuf::from("/l1/a.so")]
    );
}

/// What the copy-up join mirror concluded over live inputs: the guard
/// refused before any witness work (the legacy shape), the join proved
/// (held or proven lower), or the join refused with the gap reason.
enum CopyUpProductionOutcome {
    LegacyRefused(String),
    Joined(crate::discovery::scan::CopyUpJoin),
    Refused(String),
}

/// Mirror the production provider branch over live inputs: open the
/// held file, group the target's live maps like production, and run the
/// real guard plus the copy-up join step. Returns the outcome and the
/// global witness-query delta across the call.
fn copyup_production_join(
    pid: u32,
    merged: &std::path::Path,
    key: ObjectKey,
    maps: &[MapEntry],
    budget: &mut crate::discovery::scan::CaptureWorkBudget,
    io: &mut crate::discovery::scan::ProcScanIo,
) -> Result<(CopyUpProductionOutcome, u64), String> {
    use crate::discovery::overlay_witness::witness_stats_for_test;
    use crate::discovery::scan::{ScanIo, candidate_groups, mapped_file_guard, witness_join_with_copyup};
    use scopekit_identity::file::guard::GuardOutcome;
    use crate::process::{ProcessView, ProcessViewId};
    let view = ProcessView::open(ProcessViewId::for_test(pid), pid)
        .map_err(|error| format!("copyup join production view {pid}: {error}"))?;
    let file = std::fs::File::open(merged).map_err(|error| {
        format!(
            "copyup join production held open {}: {error}",
            merged.display()
        )
    })?;
    let held = budget
        .retained_mapped_identity(&file)
        .or_else(|| io.held_identity(&file));
    let groups = candidate_groups(maps);
    let group = groups
        .get(&key)
        .ok_or_else(|| format!("copyup join production: key {key:?} has no candidate group"))?;
    let (before, _) = witness_stats_for_test();
    let guarded = mapped_file_guard(io, &view, held, key, group, budget);
    let outcome = match guarded {
        Err(reason) => CopyUpProductionOutcome::LegacyRefused(reason),
        Ok(GuardOutcome::Proven) => {
            return Err(
                "copyup join production: the stale shape proved without the witness".into(),
            );
        }
        Ok(GuardOutcome::UnprovenOverlay { range }) => match held {
            Some(held) => {
                match witness_join_with_copyup(io, &view, &file, &held, key, range, merged, budget)
                {
                    Ok(join) => CopyUpProductionOutcome::Joined(join),
                    Err(reason) => CopyUpProductionOutcome::Refused(reason),
                }
            }
            None => return Err("copyup join production: unproven join without a held file".into()),
        },
    };
    let (after, _) = witness_stats_for_test();
    Ok((outcome, after.saturating_sub(before)))
}

/// Retry the copy-up join mirror across transient
/// witness-infrastructure loss, mirroring the K1 guard retry: each
/// attempt carries a fresh scan budget and re-reads the child's maps;
/// only the unavailable gap retries, at most three attempts. Returns
/// the settled outcome, the spend of the settling attempt, and the
/// attempts used.
fn copyup_production_join_retry(
    label: &str,
    pid: u32,
    merged: &std::path::Path,
    key: ObjectKey,
    maps: &dyn Fn() -> Vec<MapEntry>,
) -> Result<(CopyUpProductionOutcome, u64, u32), String> {
    use crate::discovery::overlay_witness::UnprovenFile;
    for attempt in 1..=3u32 {
        let live = maps();
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let mut io = crate::discovery::scan::ProcScanIo::new();
        let (outcome, queries) =
            copyup_production_join(pid, merged, key, &live, &mut budget, &mut io)?;
        if io.witness_used() as u64 != queries || queries > 2 {
            return Err(format!(
                "{label}: attempt {attempt} spent {} queries and ran {queries}, not one held plus one lower",
                io.witness_used()
            ));
        }
        let retry = matches!(&outcome, CopyUpProductionOutcome::Refused(reason) if UnprovenFile::told_by(reason) == Some(UnprovenFile::NoAnswer))
            && attempt < 3;
        if retry {
            eprintln!("COPYUP_JOIN {label} attempt {attempt}: transient unavailable, retrying");
            continue;
        }
        return Ok((outcome, queries, attempt));
    }
    unreachable!("copyup join {label}: retry loop returns on attempt 3");
}

/// Copy-up join acceptance (privileged): the stale mapper's ranges
/// attribute after the copy-up through the production provider branch.
/// On the witness-requiring shape the join proves the pre-copy-up lower
/// file (exactly two queries: held plus lower); where the stale mapping
/// already separates, the legacy refusal stands with no witness spent;
/// where the kernel proof cannot run at all, the row asserts the exact
/// unavailable gap instead — still a refusal, never silence.
#[test]
#[ignore = "root: loop overlay mounts drive the production copy-up join"]
fn privileged_copyup_stale_mapper_joins_proven_lower_file() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        copyup_join_row(work.path(), mode, lane, "", "stale-lower")
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    eprintln!(
        "COPYUP_JOIN direction=stale-lower lane={lane:?} modes=on,off,same-fs verdict=join-lower"
    );
}

/// One copy-up join row over a fresh fixture.
fn copyup_join_row(
    work: &std::path::Path,
    mode: XinoMode,
    lane: OverlayLane,
    extra: &str,
    row: &str,
) -> Result<(), String> {
    use crate::discovery::overlay_witness::UnprovenFile;
    use crate::discovery::scan::CopyUpJoin;
    eprintln!("COPYUP_JOIN start mode={mode:?} row={row} lane={lane:?}");
    let setup = copyup_old_file_setup_with(work, mode, lane, extra)?;
    let stale_maps = setup.stale.maps();
    let key = ObjectKey::of(&find_line(
        &stale_maps,
        target_range(&setup.stale),
        *b"r-xp",
    )?);
    let pid = setup.stale.pid as u32;
    if !k1_witness_capable() {
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let mut io = crate::discovery::scan::ProcScanIo::new();
        let (outcome, queries) =
            copyup_production_join(pid, &setup.merged, key, &stale_maps, &mut budget, &mut io)?;
        match outcome {
            CopyUpProductionOutcome::LegacyRefused(reason)
                if reason.contains("names more than one file") =>
            {
                eprintln!(
                    "COPYUP_JOIN mode={mode:?} row={row} lane={lane:?} verdict=legacy queries={queries}"
                );
                return Ok(());
            }
            CopyUpProductionOutcome::Refused(reason) if UnprovenFile::told_by(&reason) == Some(UnprovenFile::NoAnswer) => {
                eprintln!(
                    "COPYUP_JOIN mode={mode:?} row={row} lane={lane:?} verdict=unavailable queries={queries}"
                );
                return Ok(());
            }
            other => {
                return Err(format!(
                    "copyup join: expected the legacy or unavailable refusal without kernel proof, got {}",
                    match other {
                        CopyUpProductionOutcome::LegacyRefused(reason)
                        | CopyUpProductionOutcome::Refused(reason) => reason,
                        CopyUpProductionOutcome::Joined(_) => "a join".to_string(),
                    }
                ));
            }
        }
    }
    let (outcome, queries, attempts) =
        copyup_production_join_retry("copyup join", pid, &setup.merged, key, &|| {
            setup.stale.maps()
        })?;
    match outcome {
        CopyUpProductionOutcome::LegacyRefused(reason)
            if reason.contains("names more than one file") =>
        {
            if queries != 0 {
                return Err(format!(
                    "copyup join legacy shape spent witness work: {queries} queries"
                ));
            }
            eprintln!(
                "COPYUP_JOIN mode={mode:?} row={row} lane={lane:?} verdict=legacy queries={queries} attempts={attempts}"
            );
            Ok(())
        }
        CopyUpProductionOutcome::Joined(CopyUpJoin::LowerProven(proof)) => {
            if queries != 2 {
                return Err(format!(
                    "copyup join proved the lower file with {queries} queries, not one held plus one lower"
                ));
            }
            {
                use std::os::unix::fs::MetadataExt as _;
                let lower = std::fs::File::open(setup.fixture.lower_path("lib.so"))
                    .map_err(|error| format!("copyup join lower open: {error}"))?;
                let metadata = lower
                    .metadata()
                    .map_err(|error| format!("copyup join lower fstat: {error}"))?;
                if (metadata.dev(), metadata.ino())
                    != (proof.mapped.identity.dev.word(), proof.mapped.identity.ino)
                {
                    return Err(format!(
                        "copyup join proof names the wrong file: proof {:?} vs lower {:?}",
                        (proof.mapped.identity.dev.word(), proof.mapped.identity.ino),
                        (metadata.dev(), metadata.ino())
                    ));
                }
                if proof.candidate != 0 {
                    return Err(format!(
                        "copyup join proof selects candidate {}, not the first lower layer",
                        proof.candidate
                    ));
                }
            }
            eprintln!(
                "COPYUP_JOIN mode={mode:?} row={row} lane={lane:?} verdict=join-lower queries={queries} attempts={attempts}"
            );
            Ok(())
        }
        CopyUpProductionOutcome::Joined(CopyUpJoin::Held) => Err(
            "copyup join: the stale mapper joined the held upper file instead of the proven lower file"
                .into(),
        ),
        CopyUpProductionOutcome::Refused(reason) => Err(format!(
            "copyup join: the stale mapper is unattributed after copy-up (queries={queries}): {reason}"
        )),
        CopyUpProductionOutcome::LegacyRefused(reason) => Err(format!(
            "copyup join legacy shape refused without the legacy reason: {reason}"
        )),
    }
}

/// Copy-up join under `metacopy=on` (privileged): the same stale-lower
/// flow over layers mounted with metadata-only copy-up. The data write
/// still copies the file data up; the stale mapper must join the
/// proven lower file with exactly two queries, like the base row.
#[test]
#[ignore = "root: loop overlay mounts with metacopy drive the production copy-up join"]
fn privileged_copyup_metacopy_stale_mapper_joins_lower() {
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        copyup_join_row(
            work.path(),
            mode,
            lane,
            ",metacopy=on",
            "stale-lower-metacopy",
        )
        .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
    }
    eprintln!(
        "COPYUP_JOIN direction=stale-lower-metacopy lane={lane:?} modes=on,off,same-fs verdict=join-lower"
    );
}

/// A two-layer lower stack with the provider only in the second layer:
/// one loop ext4 carries both lowerdirs plus upper/work, and the
/// merged mount stacks them `low0:low1`.
struct MultiLowerFixture {
    merged: MergedMount,
    _fs: Ext4Loop,
    low0: std::path::PathBuf,
    low1: std::path::PathBuf,
    upper: std::path::PathBuf,
}

impl MultiLowerFixture {
    fn mount(root: &std::path::Path, mode: XinoMode) -> Result<Self, String> {
        let fs = Ext4Loop::new();
        let low0 = fs.mount.join("low0");
        let low1 = fs.mount.join("low1");
        let upperdir = fs.mount.join("upper1");
        let workdir = fs.mount.join("work1");
        let mountpoint = root.join("merged1");
        for dir in [&low0, &low1, &upperdir, &workdir, &mountpoint] {
            std::fs::create_dir_all(dir)
                .map_err(|error| format!("overlay mkdir {}: {error}", dir.display()))?;
        }
        let xino = match mode {
            XinoMode::On => ",xino=on",
            XinoMode::Off => ",xino=off",
            XinoMode::SameFs => "",
        };
        let opts = format!(
            "lowerdir={}:{},upperdir={},workdir={}{xino}",
            low0.display(),
            low1.display(),
            upperdir.display(),
            workdir.display(),
        );
        mount_overlay(&opts, &mountpoint)?;
        Ok(Self {
            merged: MergedMount { mountpoint },
            _fs: fs,
            low0,
            low1,
            upper: upperdir,
        })
    }
}


/// Copy-up join across a multi-lower stack (privileged): the provider
/// lives only in the second lower layer, so the production fallback
/// must walk past the missing first candidate and prove index 1. The
/// proof names the second layer's file, never the first.
#[test]
#[ignore = "root: loop overlay mounts with two lower layers drive the production copy-up join"]
fn privileged_copyup_second_lower_candidate_wins() {
    use crate::discovery::scan::CopyUpJoin;
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        eprintln!("COPYUP_JOIN start mode={mode:?} row=second-lower lane={lane:?}");
        let fixture = MultiLowerFixture::mount(work.path(), mode)
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
        std::fs::write(fixture.low1.join("lib.so"), vec![0xE4u8; 8192])
            .unwrap_or_else(|error| panic!("mode {mode:?}: lower write: {error}"));
        assert!(
            !fixture.low0.join("lib.so").exists(),
            "mode {mode:?}: the first layer must not carry the provider"
        );
        let merged = fixture.merged.mountpoint.join("lib.so");
        let stale = SwapChild::spawn(&merged);
        trigger_copy_up(
            &merged,
            &fixture.upper.join("lib.so"),
            &fixture.low1.join("lib.so"),
        )
        .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
        let stale_maps = stale.maps();
        let key = ObjectKey::of(
            &find_line(&stale_maps, target_range(&stale), *b"r-xp")
                .unwrap_or_else(|error| panic!("mode {mode:?}: {error}")),
        );
        let (outcome, queries, attempts) = copyup_production_join_retry(
            "copyup second lower",
            stale.pid as u32,
            &merged,
            key,
            &|| stale.maps(),
        )
        .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
        match outcome {
            CopyUpProductionOutcome::Joined(CopyUpJoin::LowerProven(proof)) => {
                use std::os::unix::fs::MetadataExt as _;
                let metadata = std::fs::metadata(fixture.low1.join("lib.so"))
                    .unwrap_or_else(|error| panic!("mode {mode:?}: lower fstat: {error}"));
                assert_eq!(
                    (proof.mapped.identity.dev.word(), proof.mapped.identity.ino),
                    (metadata.dev(), metadata.ino()),
                    "mode {mode:?}: the proof must name the second layer's file"
                );
                assert_eq!(
                    proof.candidate, 1,
                    "mode {mode:?}: the proof must select candidate 1"
                );
                // Held plus the missing first candidate (skipped without
                // a query) plus the proven second: two queries.
                assert_eq!(
                    queries, 2,
                    "mode {mode:?}: expected one held plus one lower query, spent {queries}"
                );
                eprintln!(
                    "COPYUP_JOIN mode={mode:?} row=second-lower lane={lane:?} verdict=join-lower queries={queries} attempts={attempts}"
                );
            }
            other => panic!(
                "mode {mode:?}: the stale mapper did not join the second lower file: {}",
                match other {
                    CopyUpProductionOutcome::LegacyRefused(reason)
                    | CopyUpProductionOutcome::Refused(reason) => reason,
                    CopyUpProductionOutcome::Joined(_) => "a held join".to_string(),
                }
            ),
        }
    }
    eprintln!(
        "COPYUP_JOIN direction=second-lower lane={lane:?} modes=on,off,same-fs verdict=join-lower"
    );
}

/// In-place upper rewrite after copy-up (privileged): the upper file is
/// rewritten through the upperdir (same inode, new bytes) while the
/// Lower candidates open in the observer's mount namespace (privileged):
/// a container's lowerdir paths are host paths, invisible under the
/// target's `/proc/<pid>/root`. The covered leaf proves the split: its
/// own root lacks the host file, yet the candidate open still succeeds
/// and serves the host file's bytes.
#[test]
#[ignore = "root: mount namespace with a tmpfs cover drives the candidate open"]
fn privileged_copyup_candidate_opens_in_observer_namespace() {
    use crate::discovery::scan::{CaptureWorkBudget, ProcScanIo, ScanIo};
    use crate::process::{ProcessView, ProcessViewId};
    let work = tempfile::tempdir().unwrap();
    let host_file = work.path().join("lower.so");
    std::fs::write(&host_file, vec![0xE4u8; 8192]).unwrap();
    let side = tempfile::tempdir().unwrap();
    let pidfile = side.path().join("leaf.pid");
    // The leaf privatizes its namespace copy (so the cover never
    // propagates to the host), covers the work dir, reports its pid,
    // and sleeps. A failed mount aborts the chain before the cover.
    let leaf = std::process::Command::new("unshare")
        .args([
            "-m",
            "sh",
            "-c",
            &format!(
                "mount --make-rprivate / && mount -t tmpfs tmpfs '{}' && echo $$ > '{}' && exec sleep 600",
                work.path().display(),
                pidfile.display()
            ),
        ])
        .spawn()
        .expect("unshare -m runs the covered leaf");
    let leaf_pid: u32 = {
        let mut pid = None;
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&pidfile)
                && let Ok(number) = text.trim().parse::<u32>()
            {
                pid = Some(number);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        pid.expect("the covered leaf reports its pid")
    };
    struct Reap(u32, std::process::Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            unsafe {
                libc::kill(self.0 as i32, libc::SIGKILL);
            }
            let _ = self.1.wait();
        }
    }
    let _reap = Reap(leaf_pid, leaf);
    // The split is real: the target's own root no longer shows the file.
    let target_path = format!("/proc/{leaf_pid}/root{}", host_file.display());
    assert!(
        std::fs::File::open(&target_path).is_err(),
        "the tmpfs cover must hide the host file from the target, opened {target_path}"
    );
    let view = ProcessView::open(ProcessViewId::for_test(leaf_pid), leaf_pid).expect("the leaf view opens");
    let mut budget = CaptureWorkBudget::default();
    let mut io = ProcScanIo::new();
    let mut file = io
        .open_lower_candidate(&view, &host_file, &mut budget)
        .unwrap_or_else(|error| {
            panic!("the candidate must open in the observer namespace: {error}")
        });
    let mut bytes = [0u8; 8192];
    use std::io::Read as _;
    file.read_exact(&mut bytes).unwrap();
    assert!(
        bytes.iter().all(|byte| *byte == 0xE4),
        "the open must serve the host file's bytes"
    );
}

/// stale mapper still runs the lower file. The stale ranges must still
/// join the proven lower file — upper churn must never capture stale
/// attribution — and a mapper started after the rewrite tracks the
/// live upper file through the K1 held path with one query.
#[test]
#[ignore = "root: loop overlay mounts with an in-place upper rewrite drive the production copy-up join"]
fn privileged_copyup_upper_rewrite_keeps_stale_on_lower() {
    use crate::discovery::scan::CopyUpJoin;
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        eprintln!("COPYUP_JOIN start mode={mode:?} row=upper-rewrite lane={lane:?}");
        let setup = copyup_old_file_setup(work.path(), mode, lane)
            .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
        // Rewrite the upper file in place: same inode, different bytes.
        {
            use std::io::Write as _;
            use std::os::unix::fs::MetadataExt as _;
            let upper = setup.fixture.upper_path("lib.so");
            let before = std::fs::metadata(&upper)
                .unwrap_or_else(|error| panic!("mode {mode:?}: upper stat: {error}"));
            let mut writer = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&upper)
                .unwrap_or_else(|error| panic!("mode {mode:?}: upper open: {error}"));
            writer
                .write_all(&[0x1Fu8; 8192])
                .unwrap_or_else(|error| panic!("mode {mode:?}: upper write: {error}"));
            drop(writer);
            let after = std::fs::metadata(&upper)
                .unwrap_or_else(|error| panic!("mode {mode:?}: upper restat: {error}"));
            assert_eq!(
                (before.dev(), before.ino()),
                (after.dev(), after.ino()),
                "mode {mode:?}: the rewrite must keep the upper inode"
            );
            let lower = std::fs::read(setup.fixture.lower_path("lib.so"))
                .unwrap_or_else(|error| panic!("mode {mode:?}: lower read: {error}"));
            assert!(
                lower.iter().all(|byte| *byte == 0xE4u8),
                "mode {mode:?}: the rewrite must not touch the lower file"
            );
        }
        // The stale mapper still joins the proven lower file.
        let stale_maps = setup.stale.maps();
        let key = ObjectKey::of(
            &find_line(&stale_maps, target_range(&setup.stale), *b"r-xp")
                .unwrap_or_else(|error| panic!("mode {mode:?}: {error}")),
        );
        let (outcome, queries, attempts) = copyup_production_join_retry(
            "copyup upper rewrite",
            setup.stale.pid as u32,
            &setup.merged,
            key,
            &|| setup.stale.maps(),
        )
        .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
        match outcome {
            CopyUpProductionOutcome::Joined(CopyUpJoin::LowerProven(proof)) => {
                use std::os::unix::fs::MetadataExt as _;
                let metadata = std::fs::metadata(setup.fixture.lower_path("lib.so"))
                    .unwrap_or_else(|error| panic!("mode {mode:?}: lower fstat: {error}"));
                assert_eq!(
                    (proof.mapped.identity.dev.word(), proof.mapped.identity.ino),
                    (metadata.dev(), metadata.ino()),
                    "mode {mode:?}: the proof must still name the lower file"
                );
                assert_eq!(proof.candidate, 0, "mode {mode:?}: candidate 0");
                assert_eq!(
                    queries, 2,
                    "mode {mode:?}: expected one held plus one lower query, spent {queries}"
                );
                eprintln!(
                    "COPYUP_JOIN mode={mode:?} row=upper-rewrite lane={lane:?} verdict=join-lower queries={queries} attempts={attempts}"
                );
            }
            other => panic!(
                "mode {mode:?}: the stale mapper left the lower file after the upper rewrite: {}",
                match other {
                    CopyUpProductionOutcome::LegacyRefused(reason)
                    | CopyUpProductionOutcome::Refused(reason) => reason,
                    CopyUpProductionOutcome::Joined(_) => "a held join".to_string(),
                }
            ),
        }
        // A mapper started after the rewrite tracks the live file: its
        // ranges join the held (rewritten) upper through the K1 witness
        // path with exactly one query, never the lower fallback.
        let fresh = SwapChild::spawn(&setup.merged);
        let fresh_maps = fresh.maps();
        let fresh_key = ObjectKey::of(
            &find_line(&fresh_maps, target_range(&fresh), *b"r-xp")
                .unwrap_or_else(|error| panic!("mode {mode:?}: {error}")),
        );
        let (fresh_outcome, fresh_queries, fresh_attempts) = copyup_production_join_retry(
            "copyup upper rewrite fresh",
            fresh.pid as u32,
            &setup.merged,
            fresh_key,
            &|| fresh.maps(),
        )
        .unwrap_or_else(|error| panic!("mode {mode:?}: {error}"));
        match fresh_outcome {
            CopyUpProductionOutcome::Joined(CopyUpJoin::Held) => {}
            other => panic!(
                "mode {mode:?}: the post-rewrite mapper did not join the held upper: {}",
                match other {
                    CopyUpProductionOutcome::LegacyRefused(reason)
                    | CopyUpProductionOutcome::Refused(reason) => reason,
                    CopyUpProductionOutcome::Joined(_) => "a lower join".to_string(),
                }
            ),
        }
        assert_eq!(
            fresh_queries, 1,
            "mode {mode:?}: the fresh mapper must spend one held query, spent {fresh_queries}"
        );
        eprintln!(
            "COPYUP_JOIN mode={mode:?} row=upper-rewrite lane={lane:?} verdict=fresh-held queries={fresh_queries} attempts={fresh_attempts}"
        );
    }
    eprintln!(
        "COPYUP_JOIN direction=upper-rewrite lane={lane:?} modes=on,off,same-fs verdict=join-lower"
    );
}

/// Pre-arm witness calibration over xino overlay files: the BPF slot
/// carries the backing inode while the mapped-range identity carries
/// the overlay (xino) inode. Calibration must accept the lower-layer
/// file (backing vs backing through the lower candidates) as well as
/// the upper and copied-up files (direct equality). Each row starts
/// its own witness so one refusal cannot mask the other rows; all
/// three verdicts print before the assertion. Fails loud without
/// root/loop/overlay/BTF/ftrace — never a skip.
#[test]
#[ignore = "root: loop overlay mounts (xino=on) plus a live witness start (BTF, ftrace_enabled=1)"]
fn privileged_witness_calibration_accepts_xino_overlay_files() {
    overlay_preflight().expect("overlay preconditions hold");
    let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled")
        .expect("witness needs readable ftrace_enabled");
    assert_eq!(
        ftrace.trim(),
        "1",
        "witness needs /proc/sys/kernel/ftrace_enabled = 1"
    );
    assert!(
        matches!(
            crate::pidns::observer(),
            crate::pidns::ObserverPidNs::Initial
        ),
        "witness needs the initial PID namespace"
    );
    let work = tempfile::tempdir().unwrap();
    let fixture = OverlayFixture::mount(work.path(), XinoMode::On).expect("overlay mount xino=on");
    // Lower-only file: the xino split (small backing ino, huge overlay ino).
    std::fs::write(fixture.lower_path("lower.so"), vec![0xB3u8; 8192]).unwrap();
    let (effective, auto) = fixture.xino_verdict("lower.so").expect("xino on effective");
    assert!(
        effective,
        "xino=on must render the merge device (xino_auto={auto})"
    );
    // Upper file: written through the merge, lives in upperdir.
    std::fs::write(fixture.merged_path("upper.so"), vec![0xB4u8; 8192]).unwrap();
    assert!(
        fixture.upper_path("upper.so").exists(),
        "the upper file must materialize in upperdir"
    );
    // Copied-up file: lower content, then a merged write copies it up.
    std::fs::write(fixture.lower_path("cup.so"), vec![0xB5u8; 8192]).unwrap();
    trigger_copy_up(
        &fixture.merged_path("cup.so"),
        &fixture.upper_path("cup.so"),
        &fixture.lower_path("cup.so"),
    )
    .expect("copy-up");
    use std::os::unix::fs::MetadataExt as _;
    let rows = [
        ("lower", fixture.merged_path("lower.so")),
        ("upper", fixture.merged_path("upper.so")),
        ("cup", fixture.merged_path("cup.so")),
    ];
    for (tag, path) in &rows {
        let meta = std::fs::metadata(path).expect("merged stat");
        eprintln!(
            "WITNESS_XINO {tag} merged dev={} ino={}",
            meta.dev(),
            meta.ino()
        );
    }
    let backing = std::fs::metadata(fixture.lower_path("lower.so")).expect("lower direct stat");
    eprintln!(
        "WITNESS_XINO lower backing dev={} ino={}",
        backing.dev(),
        backing.ino()
    );
    let scope = crate::attach::Scope::System;
    let mut witness_budget = CaptureWorkBudget::default();
    let mut refused = Vec::new();
    for (tag, path) in &rows {
        // Each row's expected backing identity, read straight from its
        // layer file: the lower row from the lower layer, the upper
        // and copied-up rows from the upper layer.
        let layer_path = match *tag {
            "lower" => fixture.lower_path("lower.so"),
            "upper" => fixture.upper_path("upper.so"),
            _ => fixture.upper_path("cup.so"),
        };
        let layer = std::fs::metadata(&layer_path).expect("layer direct stat");
        let merged_meta = std::fs::metadata(path).expect("merged stat for the row");
        // The layer file's kernel device: the BPF slot reports the raw
        // `s_dev` (kdev_t: 12-bit major at bits 20-31, 20-bit minor),
        // not the userspace `st_dev` encoding (instance.rs precedent).
        let layer_kdev =
            (u64::from(libc::major(layer.dev())) << 20) | u64::from(libc::minor(layer.dev()));
        // Non-vacuity premise: the layer identity differs from the
        // merged overlay identity on distinct-fs xino layers, so the
        // key asserts below cannot pass on the wrong identity.
        assert_ne!(
            (layer.dev(), layer.ino()),
            (merged_meta.dev(), merged_meta.ino()),
            "{tag}: the twin needs split layer/merged identities"
        );
        match crate::attach::prearm_witness::start(
            std::slice::from_ref(path),
            &scope,
            true,
            &mut witness_budget,
        ) {
            Ok(witness) => {
                assert_eq!(witness.files.len(), 1, "{tag}: one calibrated file");
                let key = &witness.files[0].key;
                eprintln!(
                    "WITNESS_XINO {tag} calibrated key=({},{})",
                    key.s_dev, key.i_ino
                );
                assert_eq!(
                    (key.s_dev, key.i_ino),
                    (layer_kdev, layer.ino()),
                    "{tag}: the calibration key must be the layer file's (kdev, ino)"
                );
                assert_eq!(
                    witness.files[0].stamp.numbers().bare_numbers().1,
                    merged_meta.ino(),
                    "{tag}: the witness fd ino must equal the merged stat ino"
                );
            }
            Err(reason) => {
                eprintln!("WITNESS_XINO {tag} REFUSED: {reason:?}");
                refused.push(*tag);
            }
        }
    }
    assert!(
        refused.is_empty(),
        "the witness refused overlay rows: {refused:?}"
    );
    eprintln!("WITNESS_XINO modes=on rows=lower,upper,cup verdict=calibrated");
}

/// Copy-up between the witness start and the pre-arm pin must refuse the
/// ordering proof: the witness watches the lower backing inode while the
/// pin opens the copied-up file, so condition 4 (witness fd identity vs
/// the pin's held baseline) must not join them. Production order on both
/// overlay kinds: live witness start, then copy-up through the merge,
/// then the production pin. Fails loud without root/loop/overlay/BTF —
/// never a skip.
#[test]
#[ignore = "root: loop overlay mounts (xino=on, same-fs) plus a live witness start (BTF, ftrace_enabled=1)"]
fn privileged_witness_copyup_between_start_and_pin_refuses_proof() {
    overlay_preflight().expect("overlay preconditions hold");
    let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled")
        .expect("witness needs readable ftrace_enabled");
    assert_eq!(
        ftrace.trim(),
        "1",
        "witness needs /proc/sys/kernel/ftrace_enabled = 1"
    );
    assert!(
        matches!(
            crate::pidns::observer(),
            crate::pidns::ObserverPidNs::Initial
        ),
        "witness needs the initial PID namespace"
    );
    use std::os::unix::fs::MetadataExt as _;
    let mut witness_budget = CaptureWorkBudget::default();
    let mut joined = Vec::new();
    for mode in [XinoMode::On, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        let fixture =
            OverlayFixture::mount(work.path(), mode).expect("overlay mount for the race twin");
        std::fs::write(fixture.lower_path("race.so"), vec![0xC1u8; 8192]).unwrap();
        let merged = fixture.merged_path("race.so");
        let pre = std::fs::metadata(&merged).expect("merged stat before copy-up");
        // The witness starts first, on the lower-backed merged file.
        let scope = crate::attach::Scope::System;
        let witness = crate::attach::prearm_witness::start(
            std::slice::from_ref(&merged),
            &scope,
            true,
            &mut witness_budget,
        )
        .expect("the witness starts on the lower-backed file");
        assert_eq!(witness.files.len(), 1, "mode {mode:?}: one calibrated file");
        let (witness_dev, witness_ino) = witness.files[0].stamp.numbers().bare_numbers();
        // The copy-up lands between the witness start and the pre-arm pin.
        trigger_copy_up(
            &merged,
            &fixture.upper_path("race.so"),
            &fixture.lower_path("race.so"),
        )
        .expect("copy-up");
        let post = std::fs::metadata(&merged).expect("merged stat after copy-up");
        // The pre-arm pin opens after the copy-up, like production.
        let bytes = std::fs::read(&merged).expect("merged read for the pin");
        let digest = {
            use sha2::{Digest as _, Sha256};
            scopekit_heldfile::hex(&Sha256::digest(&bytes))
        };
        let pins =
            crate::discovery::identity::test_fixture::real_scan_pin(&merged, None, 0, &digest);
        let object = pins.pinned().next().expect("held-file pin").id;
        let pin_meta = pins
            .file_for(object)
            .expect("pin holds an fd")
            .metadata()
            .expect("fstat the pin fd");
        let matched = crate::discovery::engine::Engine::witness_pin_matches(
            witness.files[0].stamp,
            object,
            &pins,
        );
        eprintln!(
            "WITNESS_RACE mode={mode:?} pre=({},{}) witness=({},{}) post=({},{}) pin=({},{}) matched={matched} witness_pin={:?} baseline={:?}",
            pre.dev(),
            pre.ino(),
            witness_dev,
            witness_ino,
            post.dev(),
            post.ino(),
            pin_meta.dev(),
            pin_meta.ino(),
            witness.files[0].stamp.pin(),
            pins.pin_for(object),
        );
        // The race shape, pinned: the copy-up keeps the overlay
        // identity while rotating the pin by ctime only (size is
        // preserved) — that is why condition 4 must refuse.
        assert_eq!(
            (witness_dev, witness_ino),
            (pin_meta.dev(), pin_meta.ino()),
            "mode {mode:?}: the copy-up keeps the overlay identity"
        );
        let baseline = pins.pin_for(object).expect("pin holds a baseline");
        assert_ne!(
            witness.files[0].stamp.pin(), baseline,
            "mode {mode:?}: the copy-up rotates the pin"
        );
        let (_, witness_size, witness_ctime) = witness.files[0].stamp.pin().parts();
        let (_, baseline_size, baseline_ctime) = baseline.parts();
        assert_eq!(
            witness_size, baseline_size,
            "mode {mode:?}: the copy-up preserves size"
        );
        assert_ne!(
            witness_ctime, baseline_ctime,
            "mode {mode:?}: the copy-up rewrites ctime"
        );
        if matched {
            joined.push(mode);
        }
    }
    assert!(
        joined.is_empty(),
        "condition 4 must refuse across the copy-up, joined on {joined:?}"
    );
    eprintln!("WITNESS_RACE modes=on,same-fs verdict=refused");
}

/// No copy-up between the witness start and the pre-arm pin: condition 4
/// still joins them, so the ordering proof stays available. The guard
/// against over-refusal for the race twin above.
#[test]
#[ignore = "root: loop overlay mounts (xino=on, same-fs) plus a live witness start (BTF, ftrace_enabled=1)"]
fn privileged_witness_pin_without_copyup_keeps_proof() {
    overlay_preflight().expect("overlay preconditions hold");
    let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled")
        .expect("witness needs readable ftrace_enabled");
    assert_eq!(
        ftrace.trim(),
        "1",
        "witness needs /proc/sys/kernel/ftrace_enabled = 1"
    );
    assert!(
        matches!(
            crate::pidns::observer(),
            crate::pidns::ObserverPidNs::Initial
        ),
        "witness needs the initial PID namespace"
    );
    let mut witness_budget = CaptureWorkBudget::default();
    let mut refused = Vec::new();
    for mode in [XinoMode::On, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        let fixture =
            OverlayFixture::mount(work.path(), mode).expect("overlay mount for the steady twin");
        std::fs::write(fixture.lower_path("steady.so"), vec![0xC2u8; 8192]).unwrap();
        let merged = fixture.merged_path("steady.so");
        let scope = crate::attach::Scope::System;
        let witness = crate::attach::prearm_witness::start(
            std::slice::from_ref(&merged),
            &scope,
            true,
            &mut witness_budget,
        )
        .expect("the witness starts on the lower-backed file");
        assert_eq!(witness.files.len(), 1, "mode {mode:?}: one calibrated file");
        let (witness_dev, witness_ino) = witness.files[0].stamp.numbers().bare_numbers();
        // No copy-up: the pre-arm pin opens the same file state.
        let bytes = std::fs::read(&merged).expect("merged read for the pin");
        let digest = {
            use sha2::{Digest as _, Sha256};
            scopekit_heldfile::hex(&Sha256::digest(&bytes))
        };
        let pins =
            crate::discovery::identity::test_fixture::real_scan_pin(&merged, None, 0, &digest);
        let object = pins.pinned().next().expect("held-file pin").id;
        let matched = crate::discovery::engine::Engine::witness_pin_matches(
            witness.files[0].stamp,
            object,
            &pins,
        );
        eprintln!(
            "WITNESS_STEADY mode={mode:?} witness=({witness_dev},{witness_ino}) matched={matched} witness_pin={:?} baseline={:?}",
            witness.files[0].stamp.pin(),
            pins.pin_for(object),
        );
        if !matched {
            refused.push(mode);
        }
    }
    assert!(
        refused.is_empty(),
        "condition 4 must join without a copy-up, refused on {refused:?}"
    );
    eprintln!("WITNESS_STEADY modes=on,same-fs verdict=joined");
}

/// Witness calibration over a metadata-only copy-up: with
/// `metacopy=on` a chmod through the merge copies only metadata up,
/// so the merged file still backs onto the lower file while an upper
/// copy exists. Calibration must accept the lower backing inode
/// through the metacopy rule. Fails loud without
/// root/loop/overlay/BTF/metacopy — never a skip.
#[test]
#[ignore = "root: loop overlay mount (xino=on, metacopy=on) plus a live witness start (BTF, ftrace_enabled=1)"]
fn privileged_witness_calibration_accepts_metacopy_upper() {
    overlay_preflight().expect("overlay preconditions hold");
    let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled")
        .expect("witness needs readable ftrace_enabled");
    assert_eq!(
        ftrace.trim(),
        "1",
        "witness needs /proc/sys/kernel/ftrace_enabled = 1"
    );
    assert!(
        matches!(
            crate::pidns::observer(),
            crate::pidns::ObserverPidNs::Initial
        ),
        "witness needs the initial PID namespace"
    );
    use std::os::unix::fs::MetadataExt as _;
    let work = tempfile::tempdir().unwrap();
    let fixture = OverlayFixture::mount_with_extra(work.path(), XinoMode::On, ",metacopy=on")
        .expect("overlay mount xino=on,metacopy=on");
    let content = vec![0xC3u8; 8192];
    std::fs::write(fixture.lower_path("meta.so"), &content).unwrap();
    let merged = fixture.merged_path("meta.so");
    // A metadata-only change through the merge: the upper copy must be
    // a metacopy (the xattr marker, data still from the lower file).
    let before = std::fs::metadata(&merged)
        .expect("merged stat")
        .permissions();
    use std::os::unix::fs::PermissionsExt as _;
    let flipped = if before.mode() & 0o111 == 0 {
        0o755
    } else {
        0o644
    };
    std::fs::set_permissions(&merged, std::fs::Permissions::from_mode(flipped))
        .expect("chmod through the merge");
    let upper = fixture.upper_path("meta.so");
    assert!(upper.exists(), "the chmod must copy the file up");
    let upper_meta = std::fs::metadata(&upper).expect("upper stat");
    assert_eq!(
        std::fs::read(&merged).expect("merged read"),
        content,
        "merged data still comes from the lower file"
    );
    assert!(
        crate::attach::prearm_witness::upper_is_metacopy(&upper),
        "the upper copy must carry trusted.overlay.metacopy"
    );
    let scope = crate::attach::Scope::System;
    let mut witness_budget = CaptureWorkBudget::default();
    let witness = crate::attach::prearm_witness::start(
        std::slice::from_ref(&merged),
        &scope,
        true,
        &mut witness_budget,
    )
    .expect("the witness calibrates the metacopy-backed file");
    assert_eq!(witness.files.len(), 1, "one calibrated file");
    let lower_meta = std::fs::metadata(fixture.lower_path("meta.so")).expect("lower stat");
    eprintln!(
        "WITNESS_METACOPY key=({},{}) lower=({},{}) upper=({},{})",
        witness.files[0].key.s_dev,
        witness.files[0].key.i_ino,
        lower_meta.dev(),
        lower_meta.ino(),
        upper_meta.dev(),
        upper_meta.ino(),
    );
    assert_eq!(
        witness.files[0].key.i_ino,
        lower_meta.ino(),
        "the calibration key must be the lower backing inode"
    );
    eprintln!("WITNESS_METACOPY modes=on verdict=calibrated");
}

/// Two containers over one image. The first one touches its library, which
/// copies it there, and only then the second one opens the shared file. Whoever
/// had the library before still has the file that the second one opens. The
/// copy is another file under the same number.
#[test]
#[ignore = "root: loop overlay mounts (xino=on, xino=off, same-fs) and a hook of the kernel; runs in the --include-overlay campaign"]
fn privileged_a_library_touched_in_a_container_is_one_file_with_the_shared_one() {
    use std::os::unix::fs::PermissionsExt as _;
    overlay_preflight().expect("overlay preconditions hold");
    for mode in [XinoMode::On, XinoMode::Off, XinoMode::SameFs] {
        let work = tempfile::tempdir().unwrap();
        let fixture = OverlayFixture::mount(work.path(), mode).expect("the first mount");
        let second = fixture.mount_second(work.path(), "2").expect("the second mount");
        std::fs::write(fixture.lower_path("lib.so"), vec![0xC3u8; 8192]).unwrap();
        let own = fixture.merged_path("lib.so");
        let pin = |path: &std::path::Path| {
            crate::discovery::identity::test_fixture::real_scan_pin(path, None, 0, "c3c3c3c3")
        };
        let mut pinned = pin(&own);
        assert_eq!(crate::discovery::identity::fold_newly_opened(&mut pinned), (0, vec![]));
        let kernel_says = |pinned: &crate::discovery::identity::PinnedObjects| {
            let shared = fixture.lower_path("lib.so");
            [&own, &shared].map(|path| pinned.is_file_for_test(&std::fs::File::open(path).unwrap()))
        };
        assert_eq!(kernel_says(&pinned), [Ok(true), Ok(true)], "mode {mode:?}");
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(kernel_says(&pinned), [Ok(false), Ok(true)], "mode {mode:?}");

        // A program that loads the copy is told about, and the old file stays.
        let rows = pinned.absorb(pin(&own));
        let reasons: Vec<_> = rows.iter().map(|row| row.reason.as_str()).collect();
        assert_eq!(reasons, [crate::report_reasons::SECOND_COPY_REASON], "mode {mode:?}");
        assert_eq!(pinned.pinned().count(), 1, "mode {mode:?}");

        assert_eq!(pinned.absorb(pin(&second.mountpoint.join("lib.so"))), vec![]);
        assert_eq!(crate::discovery::identity::fold_newly_opened(&mut pinned), (1, vec![]), "mode {mode:?}");
        assert_eq!(pinned.pinned().count(), 1, "mode {mode:?}");
    }
}

/// Within the work of a pass over a cgroup: after a change in a container the
/// program from before has the file below, the one started later has the copy,
/// though both show the same numbers. The next pass asks about them again in
/// their turn and is told the same.
#[test]
#[ignore = "root: loop overlay mounts drive the original-file witness of a pass over a cgroup"]
fn privileged_a_pass_over_a_cgroup_tells_a_copy_from_the_file_below() {
    use crate::discovery::scan::{
        CaptureWorkBudget, CollectionWork, CopyUpJoin, ProcScanIo, RetainedFileFacts,
    };
    overlay_preflight().expect("overlay preconditions hold");
    let lane = OverlayLane::detect().expect("overlay lane detects");
    if !matches!(lane, OverlayLane::B) || !k1_witness_capable() {
        eprintln!("CGROUP_COPY lane={lane:?}: the kernel cannot answer here");
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let setup = copyup_old_file_setup(work.path(), XinoMode::On, lane).unwrap();
    // An answer is kept when the last change is some seconds old.
    crate::clock::sleep(Duration::from_secs(4));
    let mut facts = RetainedFileFacts::default();
    for pass in 1..=2 {
        let mut budget = CaptureWorkBudget::default().with_retained_file_facts(facts);
        budget.set_collection_work(CollectionWork::new(|_| true));
        for (index, child) in [&setup.stale, &setup.fresh].into_iter().enumerate() {
            let maps = child.maps();
            let line = find_line(&maps, target_range(child), *b"r-xp").unwrap();
            let (outcome, _) = copyup_production_join(
                child.pid as u32,
                &setup.merged,
                ObjectKey::of(&line),
                &maps,
                &mut budget,
                &mut ProcScanIo::new(),
            )
            .unwrap();
            let is_right = match outcome {
                CopyUpProductionOutcome::Joined(CopyUpJoin::LowerProven(_)) => index == 0,
                CopyUpProductionOutcome::Joined(CopyUpJoin::Held) => index == 1,
                CopyUpProductionOutcome::Refused(reason)
                | CopyUpProductionOutcome::LegacyRefused(reason) => panic!("{pass}: {reason}"),
            };
            assert!(is_right, "pass {pass}, program {index} got the wrong file");
        }
        facts = budget.take_retained_file_facts();
    }
}

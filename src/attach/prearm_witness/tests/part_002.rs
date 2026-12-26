
#[test]
fn backing_accepts_symlinked_merged_path_via_canonical_form() {
    // The merged path may reach the mount through a symlink (a
    // symlinked TMPDIR or operator path): canonicalization must
    // still land the remainder under the table mountpoint.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let layer_file = lower.join("lib.so");
    std::fs::write(&layer_file, [0xA7u8; 64]).expect("write");
    // The merged view itself exists (as on a live mount), so the
    // symlinked path canonicalizes instead of falling back.
    std::fs::write(merged_root.join("lib.so"), [0xA7u8; 64]).expect("write");
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&merged_root, &link).expect("symlink");
    let table = overlay_table_for(&merged_root, &upper, &lower);
    assert!(
        super::calibration_backing_accepted(
            &link.join("lib.so"),
            backing_ino_of(&layer_file),
            &table,
        ),
        "a symlinked merged path must resolve to its layers"
    );
}

#[test]
fn backing_refuses_lower_slot_when_upper_copy_exists() {
    // The merged path now backs onto the upper copy: a slot carrying
    // the lower (pre-copy-up) inode is a different backing file under
    // the same overlay ino and must refuse, even though the lower
    // candidate still exists on its layer.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let lower_file = lower.join("lib.so");
    std::fs::write(&lower_file, [0xA8u8; 64]).expect("write");
    let upper_file = upper.join("lib.so");
    std::fs::write(&upper_file, [0xA9u8; 64]).expect("write");
    assert_ne!(
        backing_ino_of(&lower_file),
        backing_ino_of(&upper_file),
        "the twin needs distinct layer inodes"
    );
    let table = overlay_table_for(&merged_root, &upper, &lower);
    assert!(
        !super::calibration_backing_accepted(
            &merged_root.join("lib.so"),
            backing_ino_of(&lower_file),
            &table,
        ),
        "a lower slot under an existing upper copy must refuse"
    );
}

#[test]
fn backing_lower_match_under_existing_upper_needs_metacopy() {
    // Only a metadata-only upper still backs reads from the lower
    // file: the lower slot is accepted with a metacopy upper and
    // refused without one.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let lower_file = lower.join("lib.so");
    std::fs::write(&lower_file, [0xAAu8; 64]).expect("write");
    let upper_file = upper.join("lib.so");
    std::fs::write(&upper_file, [0xABu8; 64]).expect("write");
    let table = overlay_table_for(&merged_root, &upper, &lower);
    let merged = merged_root.join("lib.so");
    let slot = backing_ino_of(&lower_file);
    assert!(
        super::calibration_backing_accepted_with(&merged, slot, &table, |_| true),
        "a lower slot under a metacopy upper must accept"
    );
    assert!(
        !super::calibration_backing_accepted_with(&merged, slot, &table, |_| false),
        "a lower slot under a full upper copy must refuse"
    );
}

#[test]
fn backing_refuses_non_regular_upper_over_lower_file() {
    // The topmost existing entry selects the backing file: an upper
    // symlink (whiteouts and directories read the same way) over a
    // lower file refuses instead of falling through to the lower.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let lower_file = lower.join("lib.so");
    std::fs::write(&lower_file, [0xACu8; 64]).expect("write");
    let upper_link = upper.join("lib.so");
    std::os::unix::fs::symlink(&lower_file, &upper_link).expect("symlink");
    let table = overlay_table_for(&merged_root, &upper, &lower);
    let merged = merged_root.join("lib.so");
    assert!(
        !super::calibration_backing_accepted(&merged, backing_ino_of(&lower_file), &table,),
        "a symlinked upper over a lower file must refuse"
    );
    // A directory upper refuses the same way.
    std::fs::remove_file(&upper_link).expect("remove");
    std::fs::create_dir(&upper_link).expect("dir");
    assert!(
        !super::calibration_backing_accepted(&merged, backing_ino_of(&lower_file), &table,),
        "a directory upper over a lower file must refuse"
    );
}

#[test]
fn backing_refuses_non_regular_higher_lower_over_deeper_file() {
    // A non-regular entry in a higher lower layer refuses instead of
    // being skipped for a deeper lower file.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower1, lower2, upper, merged_root) = (
        root.path().join("lower1"),
        root.path().join("lower2"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower1, &lower2, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let deep_file = lower2.join("lib.so");
    std::fs::write(&deep_file, [0xADu8; 64]).expect("write");
    std::os::unix::fs::symlink(&deep_file, lower1.join("lib.so")).expect("symlink");
    let table = format!(
        "31 23 0:27 / {} rw,relatime - overlay overlay rw,lowerdir={}:{},upperdir={}\n",
        merged_root.display(),
        lower1.display(),
        lower2.display(),
        upper.display(),
    );
    assert!(
        !super::calibration_backing_accepted(
            &merged_root.join("lib.so"),
            backing_ino_of(&deep_file),
            &table,
        ),
        "a symlinked higher lower over a deeper file must refuse"
    );
}

#[test]
fn backing_refuses_upper_under_mode_000_parent() {
    // An upper entry hidden behind an unreadable parent directory
    // refuses instead of falling through to the lower file: a
    // stat failure is not proof of absence. Which claim applies
    // is decided by what this process can actually do (root stats
    // through mode-000 parents): both configurations assert.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, gated, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("gated"),
        root.path().join("gated").join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &gated, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let lower_file = lower.join("lib.so");
    std::fs::write(&lower_file, [0xB0u8; 64]).expect("write");
    let upper_file = upper.join("lib.so");
    std::fs::write(&upper_file, [0xB1u8; 64]).expect("write");
    let (lower_ino, upper_ino) = (backing_ino_of(&lower_file), backing_ino_of(&upper_file));
    assert_ne!(lower_ino, upper_ino, "the twin needs distinct layer inodes");
    let table = overlay_table_for(&merged_root, &upper, &lower);
    let merged = merged_root.join("lib.so");
    // Visible control: the upper file is real and wired.
    assert!(
        super::calibration_backing_accepted(&merged, upper_ino, &table),
        "a visible upper copy must match the slot"
    );
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let denied = std::fs::symlink_metadata(&upper_file).is_err();
    let lower_hidden = super::calibration_backing_accepted(&merged, lower_ino, &table);
    let upper_hidden = super::calibration_backing_accepted(&merged, upper_ino, &table);
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o755)).expect("restore");
    if !denied {
        assert!(
            upper_hidden,
            "a process that stats through still matches the upper copy"
        );
        assert!(
            !lower_hidden,
            "a lower slot under a visible upper copy must refuse"
        );
        return;
    }
    assert!(
        !lower_hidden,
        "an unreadable upper must not fall through to the lower file"
    );
    assert!(
        !upper_hidden,
        "an unreadable upper must not match its own slot either"
    );
}

#[test]
fn backing_refuses_when_layer_root_is_missing() {
    // The table names an upperdir that stats nothing (a layer the
    // observer cannot see): the entry's NotFound proves no absence,
    // so the lower slot refuses instead of being accepted through
    // the invisible upper.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("missing-upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let lower_file = lower.join("lib.so");
    std::fs::write(&lower_file, [0xB2u8; 64]).expect("write");
    let table = overlay_table_for(&merged_root, &upper, &lower);
    assert!(
        !super::calibration_backing_accepted(
            &merged_root.join("lib.so"),
            backing_ino_of(&lower_file),
            &table,
        ),
        "a missing upper layer root must refuse the lower slot"
    );
}

#[test]
fn backing_refuses_when_layer_root_is_not_a_directory() {
    // The table names an upperdir that is a regular file: no layer
    // directory stands behind the entry path, so the lower slot
    // refuses instead of falling through.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper-file"),
        root.path().join("merged"),
    );
    for dir in [&lower, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    std::fs::write(&upper, [0xB3u8; 64]).expect("write");
    let lower_file = lower.join("lib.so");
    std::fs::write(&lower_file, [0xB4u8; 64]).expect("write");
    let table = overlay_table_for(&merged_root, &upper, &lower);
    assert!(
        !super::calibration_backing_accepted(
            &merged_root.join("lib.so"),
            backing_ino_of(&lower_file),
            &table,
        ),
        "a non-directory upper layer root must refuse the lower slot"
    );
}

#[test]
fn backing_refuses_unstatable_entry_under_healthy_layer_root() {
    // The layer root stats as a directory but the entry itself
    // fails with a non-NotFound error (a symlink loop and an
    // unreadable intermediate directory): both refuse instead of
    // reading as "no entry".
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    // Each unstatable upper entry sits over a lower file, so the
    // old fall-through would accept the lower slot (RED) while the
    // fix refuses (GREEN).
    for sub in ["loopy", "gated"] {
        let dir = lower.join(sub);
        std::fs::create_dir(&dir).expect("layer dir");
        std::fs::write(dir.join("lib.so"), [0xB5u8; 64]).expect("write");
    }
    let table = overlay_table_for(&merged_root, &upper, &lower);
    // A symlink loop as the intermediate component: ELOOP.
    let loopy = upper.join("loopy");
    std::os::unix::fs::symlink(&loopy, &loopy).expect("symlink");
    assert!(
        !super::calibration_backing_accepted(
            &merged_root.join("loopy/lib.so"),
            backing_ino_of(&lower.join("loopy/lib.so")),
            &table,
        ),
        "a looping upper entry must refuse"
    );
    // An unreadable intermediate directory: EACCES for a process
    // that cannot stat through (root stats through to the absent
    // entry and falls through to the lower file — both
    // configurations assert, so only PermissionDenied counts as
    // denied).
    let gated = upper.join("gated");
    std::fs::create_dir(&gated).expect("layer dir");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let denied = matches!(
        std::fs::symlink_metadata(gated.join("lib.so")),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied
    );
    let outcome = super::calibration_backing_accepted(
        &merged_root.join("gated/lib.so"),
        backing_ino_of(&lower.join("gated/lib.so")),
        &table,
    );
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o755)).expect("restore");
    if !denied {
        assert!(
            outcome,
            "a process that stats through still falls through to the lower file"
        );
        return;
    }
    assert!(
        !outcome,
        "an unreadable upper entry must not fall through to the lower file"
    );
}

#[test]
fn upper_is_metacopy_false_for_ordinary_files() {
    // The live probe reads `trusted.overlay.metacopy`: ordinary
    // files (and missing paths) report false, fail closed.
    let root = tempfile::tempdir().expect("tempdir");
    let plain = root.path().join("plain.so");
    std::fs::write(&plain, [0xACu8; 64]).expect("write");
    assert!(!super::upper_is_metacopy(&plain));
    assert!(!super::upper_is_metacopy(&root.path().join("absent.so")));
}

#[test]
fn upper_is_metacopy_accepts_any_present_value_size() {
    // The presence probe reports the value size: 0 for the empty
    // marker, 4-plus-digest with verity. Any non-negative size is a
    // metacopy; only a failed probe is not. (A fixed 16-byte value
    // read fails the verity form with ERANGE.)
    let root = tempfile::tempdir().expect("tempdir");
    let upper = root.path().join("upper.so");
    std::fs::write(&upper, [0xAEu8; 64]).expect("write");
    assert!(super::upper_is_metacopy_with(&upper, |_, _| 0));
    assert!(super::upper_is_metacopy_with(&upper, |_, _| 40));
    assert!(!super::upper_is_metacopy_with(&upper, |_, _| -1));
}

#[test]
fn start_does_not_open_what_is_not_a_file() {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pipe.so");
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: an owned path with a user-only mode, then a new inotify
    // descriptor owned here and a watch on that path.
    let mut watcher = unsafe {
        assert_eq!(libc::mkfifo(name.as_ptr(), 0o600), 0);
        let raw = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
        assert!(raw >= 0);
        let watcher = std::fs::File::from_raw_fd(raw);
        assert!(libc::inotify_add_watch(watcher.as_raw_fd(), name.as_ptr(), libc::IN_OPEN) >= 0);
        watcher
    };
    let backend = ScriptBackend::new(calib_for(&path), 1);
    let refused = super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        super::DepartFamily::Pair,
        backend,
        || 7,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    );
    assert_eq!(refused.err().map(|error| error.class()), Some("btf"));
    let opens = std::io::Read::read(&mut watcher, &mut [0; 512]);
    assert!(
        matches!(&opens, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "the FIFO was opened: {opens:?}"
    );
}

#[test]
fn start_requires_departure_calibration_and_watched_keys() {
    let (_dir, path) = temp_prearm_file("liby.so");
    let good = calib_for(&path);
    // No self_departs.
    let backend = ScriptBackend::new(good, 0);
    assert!(
        super::start_with(
            std::slice::from_ref(&path),
            3,
            0,
            0,
            false,
            super::DepartFamily::Pair,
            backend,
            || 100,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .is_err()
    );
    // Insert failure.
    let mut backend = ScriptBackend::new(good, 1);
    backend.insert_err = true;
    assert!(
        super::start_with(
            std::slice::from_ref(&path),
            3,
            0,
            0,
            false,
            super::DepartFamily::Pair,
            backend,
            || 100,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .is_err()
    );
}

#[test]
fn start_refuses_nonregular_and_unopenable_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = ScriptBackend::new(super::PwCalibSlot::default(), 1);
    // Directory (non-regular).
    assert!(
        super::start_with(
            std::slice::from_ref(&dir.path().to_path_buf()),
            3,
            0,
            0,
            false,
            super::DepartFamily::Pair,
            backend,
            || 100,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .is_err()
    );
    // Unopenable.
    let backend = ScriptBackend::new(super::PwCalibSlot::default(), 1);
    assert!(
        super::start_with(
            &[dir.path().join("missing.so")],
            3,
            0,
            0,
            false,
            super::DepartFamily::Pair,
            backend,
            || 100,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .is_err()
    );
}

#[test]
fn start_orders_keys_before_active_and_ns_after_write() {
    let (_dir, path) = temp_prearm_file("libz.so");
    let good = calib_for(&path);
    let backend = ScriptBackend::new(good, 1);
    let witnessed = super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        super::DepartFamily::Pair,
        backend,
        || 12345,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("clean start succeeds");
    assert_eq!(witnessed.active_ns, 12345);
    assert_eq!(witnessed.files.len(), 1);
}

#[test]
fn start_records_key_before_active_order() {
    let (_dir, path) = temp_prearm_file("libw.so");
    let good = calib_for(&path);
    let backend = ScriptBackend::new(good, 1);
    let witnessed = super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        super::DepartFamily::Pair,
        backend,
        || 7,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("clean start succeeds");
    let ops = &witnessed.backend.ops;
    let key_pos = ops.iter().position(|op| op == "key0").expect("key op");
    let active_pos = ops.iter().position(|op| op == "active").expect("active op");
    assert!(key_pos < active_pos, "keys before active: {ops:?}");
}

#[test]
fn start_calibration_mismatch_reports_calibration_class() {
    // A file the witness cannot calibrate (here: nothing backs the
    // slot inode) refuses with the calibration class, not btf.
    let (_dir, path) = temp_prearm_file("libcal.so");
    let good = calib_for(&path);
    let backend = ScriptBackend::new(
        super::PwCalibSlot {
            hits: 1,
            s_dev: good.s_dev,
            i_ino: good.i_ino.wrapping_add(1),
        },
        1,
    );
    let err = match super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        super::DepartFamily::Pair,
        backend,
        || 7,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    ) {
        Ok(_) => panic!("a calibration mismatch must refuse"),
        Err(err) => err,
    };
    assert_eq!(err.class(), "calibration");
}

#[test]
fn start_departure_miss_reports_calibration_class() {
    // A missed departure calibration refuses with the calibration
    // class, not btf.
    let (_dir, path) = temp_prearm_file("libdep.so");
    let backend = ScriptBackend::new(calib_for(&path), 0);
    let err = match super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        super::DepartFamily::Pair,
        backend,
        || 7,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    ) {
        Ok(_) => panic!("a missed departure calibration must refuse"),
        Err(err) => err,
    };
    assert_eq!(err.class(), "calibration");
}

#[test]
fn start_records_open_time_pin_for_condition_4() {
    // Condition 4 joins the witness fd's open-time pin against the
    // pre-arm pin's held baseline: the recorded pin must equal the
    // file's pin at startup.
    let (_dir, path) = temp_prearm_file("libpin.so");
    let backend = ScriptBackend::new(calib_for(&path), 1);
    let witnessed = super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        super::DepartFamily::Pair,
        backend,
        || 7,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("clean start succeeds");
    assert_eq!(witnessed.files.len(), 1);
    let expected = scopekit_identity::file::change::pin_of(&std::fs::File::open(&path).expect("open"))
        .expect("pin");
    assert_eq!(witnessed.files[0].stamp.pin(), expected);
}

#[test]
fn start_refuses_when_file_changes_between_open_and_fstat() {
    // A copy-up landing between open() and the open-time pin must
    // refuse with the calibration class: the calibration mmap maps
    // the pre-copy-up file while the pin would read post-copy-up
    // state. The hook chmods the file in that window (a ctime-only
    // change, like a copy-up).
    let (_dir, path) = temp_prearm_file("libopenrace.so");
    let backend = ScriptBackend::new(calib_for(&path), 1);
    let err = match super::open_race_test::observe(
        |victim| {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            let before = std::fs::metadata(victim).expect("stat the victim");
            let ctime = (before.ctime(), before.ctime_nsec());
            let mode = before.permissions().mode();
            // Before 6.13 ctime has clock-tick granularity: a single
            // chmod usually lands in the file's creation tick, so the
            // pin would not move and the twin would pass vacuously.
            // Toggle the mode until the tick advances (bounded: 1 ms
            // sleeps, ~2 s deadline). The pin still moves by ctime
            // only — mode is not part of it.
            let mut moved = false;
            for i in 0..2000 {
                let next = if i % 2 == 0 { mode ^ 0o100 } else { mode };
                std::fs::set_permissions(victim, std::fs::Permissions::from_mode(next))
                    .expect("chmod the victim");
                std::thread::sleep(std::time::Duration::from_millis(1));
                let now = std::fs::metadata(victim).expect("re-stat the victim");
                if (now.ctime(), now.ctime_nsec()) != ctime {
                    moved = true;
                    break;
                }
            }
            assert!(moved, "the hook must move ctime for the twin to bite");
        },
        || {
            super::start_with(
                std::slice::from_ref(&path),
                3,
                0,
                0,
                false,
                super::DepartFamily::Pair,
                backend,
                || 7,
                &mut crate::discovery::scan::CaptureWorkBudget::default(),
            )
        },
    ) {
        Ok(_) => panic!("a change between open and fstat must refuse"),
        Err(err) => err,
    };
    assert_eq!(err.class(), "calibration");
}

#[test]
fn start_open_failure_reports_calibration_class() {
    // An open failure inside the per-file loop refuses with the
    // calibration class, not btf: no BTF problem is involved. The
    // file stats (pre-open pin) but does not open (mode 000). Which
    // claim applies is decided by what this process can actually do
    // (root opens mode-000 files): both configurations assert.
    let (_dir, path) = temp_prearm_file("libopenfail.so");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let denied = std::fs::File::open(&path).is_err();
    let backend = ScriptBackend::new(calib_for(&path), 1);
    let outcome = super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        super::DepartFamily::Pair,
        backend,
        || 7,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("restore");
    if !denied {
        assert!(outcome.is_ok(), "an openable file starts");
        return;
    }
    let err = match outcome {
        Ok(_) => panic!("an unopenable path must refuse"),
        Err(err) => err,
    };
    assert_eq!(err.class(), "calibration");
}

#[test]
fn start_reads_mountinfo_only_on_calibration_mismatch() {
    // Laziness: a direct-match calibration never touches the mount
    // table, so the budget records no table IO.
    let (_dir, path) = temp_prearm_file("liblazy.so");
    let backend = ScriptBackend::new(calib_for(&path), 1);
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let witnessed = super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        super::DepartFamily::Pair,
        backend,
        || 7,
        &mut budget,
    )
    .expect("clean start succeeds");
    assert_eq!(witnessed.files.len(), 1);
    assert_eq!(
        budget.attempted_io_bytes(),
        0,
        "no table read without a mismatch"
    );
}

#[test]
fn start_fallback_table_read_goes_through_the_budget() {
    // A direct mismatch reads the observer table through the bounded
    // reader: the budget records the table IO (and the non-overlay
    // temp file still refuses, fail closed).
    let (_dir, path) = temp_prearm_file("libcharged.so");
    let good = calib_for(&path);
    let backend = ScriptBackend::new(
        super::PwCalibSlot {
            hits: 1,
            s_dev: good.s_dev,
            i_ino: good.i_ino.wrapping_add(1),
        },
        1,
    );
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let err = match super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        super::DepartFamily::Pair,
        backend,
        || 7,
        &mut budget,
    ) {
        Ok(_) => panic!("an unbacked slot must refuse"),
        Err(err) => err,
    };
    assert_eq!(err.class(), "calibration");
    assert!(
        budget.attempted_io_bytes() > 0,
        "the fallback read charges the budget"
    );
}

fn probe_softhsm_path() -> std::path::PathBuf {
    for candidate in [
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ] {
        let path = std::path::PathBuf::from(candidate);
        if path.is_file() {
            return path;
        }
    }
    // Fallback: first libsofthsm2.so under the known roots.
    for root in [
        "/usr/lib/x86_64-linux-gnu/softhsm",
        "/usr/lib64/pkcs11",
        "/usr/lib/softhsm",
    ] {
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .file_name()
                    .is_some_and(|name| name == "libsofthsm2.so")
                    && path.is_file()
                {
                    return path;
                }
            }
        }
    }
    panic!("SoftHSM not found under the probed provider paths");
}

/// Privileged twin: a live start on the host, then `active` read back.
#[test]
#[ignore = "privileged: live witness start on the host"]
fn privileged_start_activates_on_host() {
    let path = probe_softhsm_path();
    let raw_btf =
        std::fs::read(crate::attach::identity_iter::VMLINUX_BTF_PATH).expect("host BTF bytes");
    let family = super::resolve_depart_family(&raw_btf).expect("depart family");
    super::check_target_protos(&raw_btf, false).expect("target protos");
    let btf = aya::Btf::from_sys_fs().expect("host BTF");
    let depart: &[&'static str] = match family {
        super::DepartFamily::Pair => &[super::PROGRAM_DEPART_EXIT, super::PROGRAM_DEPART_EXEC],
        super::DepartFamily::Single => &[super::PROGRAM_DEPART],
    };
    let loaded = super::load_witness_programs(&btf, depart, false).expect("witness loads");
    let backend = super::LiveBackend::from_loaded(loaded.ebpf);
    let witnessed = super::start_with(
        std::slice::from_ref(&path),
        3,
        0,
        0,
        false,
        family,
        backend,
        || crate::attach::monotonic_ns().expect("monotonic clock"),
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("live start succeeds");
    assert_eq!(witnessed.backend.read_active().expect("read active"), 1);
    assert!(witnessed.active_ns > 0);
    assert_eq!(witnessed.files.len(), 1);
    eprintln!(
        "witness live start ok: active_ns={} key=({},{})",
        witnessed.active_ns, witnessed.files[0].key.s_dev, witnessed.files[0].key.i_ino
    );
}

// P2-5 finalize tests with a scripted backend.
struct ScriptFinalize {
    ops: Vec<String>,
    walks: Vec<super::WalkOutcome>,
    state: super::PwState,
    busy_settles: bool,
    balanced: bool,
    misses: u64,
    settle_max: Option<u32>,
    balance_max: Option<u32>,
    // Scripted close-error inputs (None takes the Ok path).
    misses_err: Option<String>,
    deactivate_err: Option<String>,
    read_err: Option<String>,
}

impl ScriptFinalize {
    fn clean() -> Self {
        let state = super::PwState {
            walk_end: 1,
            pending_in: 2,
            pending_out: 2,
            ..super::PwState::default()
        };
        Self {
            ops: Vec::new(),
            walks: vec![super::WalkOutcome::Done],
            state,
            busy_settles: true,
            balanced: true,
            misses: 0,
            settle_max: None,
            balance_max: None,
            misses_err: None,
            deactivate_err: None,
            read_err: None,
        }
    }
}

impl super::FinalizeBackend for ScriptFinalize {
    type Error = String;
    fn run_walk(&mut self) -> Result<super::WalkOutcome, String> {
        self.ops.push("walk".into());
        Ok(self.walks.remove(0))
    }
    fn read_state(&mut self) -> Result<super::PwState, String> {
        self.ops.push("read".into());
        if let Some(error) = self.read_err.clone() {
            return Err(error);
        }
        Ok(self.state)
    }
    fn deactivate(&mut self) -> Result<(), String> {
        self.ops.push("deactivate".into());
        if let Some(error) = self.deactivate_err.clone() {
            return Err(error);
        }
        Ok(())
    }
    fn settle_busy(&mut self, max: u32) -> Result<bool, String> {
        self.ops.push("settle".into());
        self.settle_max = Some(max);
        Ok(self.busy_settles)
    }
    fn settle_balanced(&mut self, max: u32) -> Result<bool, String> {
        self.ops.push("balance".into());
        self.balance_max = Some(max);
        Ok(self.balanced)
    }
    fn release(&mut self) -> Result<(), String> {
        self.ops.push("release".into());
        Ok(())
    }
    fn recursion_misses(&mut self, program: &str) -> Result<u64, String> {
        self.ops.push(format!("miss:{program}"));
        if let Some(error) = self.misses_err.clone() {
            return Err(error);
        }
        Ok(self.misses)
    }
}

#[test]
fn finalize_clean_empty_clears() {
    let mut backend = ScriptFinalize::clean();
    let verdicts = super::finalize_with(&mut backend, 1, Some("1".into()));
    assert_eq!(verdicts, vec![super::FileVerdict::Clear]);
    // Close ordering: walk, deactivate, settle, read, release.
    let ops = backend.ops.join(",");
    let walk = ops.find("walk").unwrap();
    let deact = ops.find("deactivate").unwrap();
    let settle = ops.find("settle").unwrap();
    let read = ops.find("read").unwrap();
    let release = ops.find("release").unwrap();
    assert!(
        walk < deact && deact < settle && settle < read && read < release,
        "close order: {ops}"
    );
}

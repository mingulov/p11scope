
#[test]
fn unresolved_matches_live_probe_on_both_sides() {
    let (path, file) = probe_tempfile("unresolved");
    let mut budget = UnboundedProbeBudget;
    let mut stub_budget = oracle::CaptureWorkBudget;
    // Equal keys accept without probing.
    let fd = MapsFileKey::from_row(0, 37, 9);
    assert!(unresolved_fd_matches_maps(&file, fd, fd, &mut budget));
    assert!(oracle::unresolved_fd_matches_maps(
        &file,
        to_oracle(fd),
        to_oracle(fd),
        &mut stub_budget
    ));
    // A wrong maps key refuses through the live render, both sides.
    let wrong = MapsFileKey::from_row(9, 9, 9);
    assert!(!unresolved_fd_matches_maps(&file, fd, wrong, &mut budget));
    assert!(!oracle::unresolved_fd_matches_maps(
        &file,
        to_oracle(fd),
        to_oracle(wrong),
        &mut stub_budget
    ));
    // The rendered key accepts: the probe bridges fstat to maps even
    // where the two disagree (btrfs), with no filesystem gate.
    let rendered = kernel_maps_key_for(&file, &mut budget).expect("live render");
    assert!(unresolved_fd_matches_maps(&file, fd, rendered, &mut budget));
    assert!(oracle::unresolved_fd_matches_maps(
        &file,
        to_oracle(fd),
        to_oracle(rendered),
        &mut stub_budget
    ));
    std::fs::remove_file(&path).ok();
}

#[test]
fn check_seams_accept_match_and_name_mismatch() {
    let (path, file) = probe_tempfile("check");
    let fd = MapsFileKey::from_row(0, 41, 100);
    let maps = MapsFileKey::from_row(0, 21, 100);
    // Equal keys: Ok without consulting.
    let probe = FakeProbe::new(false, false, None);
    let mut budget = UnboundedProbeBudget;
    assert_eq!(check_opened_key(&file, fd, fd, &mut budget, &probe), Ok(()));
    assert_eq!(probe.counts(), (0, 0));
    // Rendered match: Ok.
    let probe = FakeProbe::new(true, false, Some(maps));
    assert_eq!(
        check_opened_key(&file, fd, maps, &mut budget, &probe),
        Ok(())
    );
    // Anything else: the exact mismatch text, matching the oracle.
    let probe = FakeProbe::new(true, false, Some(fd));
    let got = check_opened_key(&file, fd, maps, &mut budget, &probe).unwrap_err();
    assert_eq!(
        got,
        oracle::opened_key_mismatch(to_oracle(fd), to_oracle(maps))
    );
    assert_eq!(got, opened_key_mismatch(fd, maps));
    assert_eq!(
        got,
        "opened object identity 0:41 inode 100 does not match mapped object 0:21 inode 100"
    );
    // The unresolved seam: equal accepts, live render decides splits.
    assert_eq!(check_unresolved_key(&file, fd, fd, &mut budget), Ok(()));
    let rendered = kernel_maps_key_for(&file, &mut budget).expect("live render");
    assert_eq!(
        check_unresolved_key(&file, fd, rendered, &mut budget),
        Ok(())
    );
    let wrong = MapsFileKey::from_row(9, 9, 9);
    assert_eq!(
        check_unresolved_key(&file, fd, wrong, &mut budget).unwrap_err(),
        opened_key_mismatch(fd, wrong)
    );
    std::fs::remove_file(&path).ok();
}

#[test]
fn live_manifest_agrees_on_probe_outcomes() {
    let (path, file) = probe_tempfile("live-manifest");
    // The live manifest probe renders this file; the crate agrees.
    let mut live_budget = p11scope_manifest::identity::UnboundedProbeBudget;
    let live = p11scope_manifest::identity::kernel_maps_key_for(&file, &mut live_budget)
        .expect("live render");
    let mut budget = UnboundedProbeBudget;
    let got = kernel_maps_key_for(&file, &mut budget).expect("crate render");
    assert_eq!(
        (got.dev.major, got.dev.minor, got.ino),
        (live.device.major, live.device.minor, live.inode)
    );
    // Equal keys accept on the live matcher too.
    let key = MapsFileKey::from_row(live.device.major, live.device.minor, live.inode);
    let live_key = p11scope_manifest::maps::ObjectKey {
        device: p11scope_manifest::maps::Device {
            major: live.device.major,
            minor: live.device.minor,
        },
        inode: live.inode,
    };
    let mut budget = UnboundedProbeBudget;
    let mut live_budget = p11scope_manifest::identity::UnboundedProbeBudget;
    assert!(unresolved_fd_matches_maps(&file, key, key, &mut budget));
    assert!(p11scope_manifest::identity::opened_file_matches_maps(
        &file,
        live_key,
        live_key,
        &mut live_budget,
        &p11scope_manifest::identity::KernelSelfMappingProbe,
    ));
    std::fs::remove_file(&path).ok();
}

// --- the checked membership methods (v0.8.1 `2dd604d02`) --------------

use scopekit_identity::file::probe::{KernelSelfMappingProbe, SelfMappingProbe, fd_fstatfs_type};

const NEVER_OPEN_FD_CHECKED: i32 = 900_001;

/// A `File` over a descriptor number no one can have open (see the
/// stat-failure test); never dropped, so nothing is closed.
fn never_open_file() -> std::mem::ManuallyDrop<std::fs::File> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: only failing stat calls read it and it is never dropped.
    assert_eq!(
        unsafe { libc::fcntl(NEVER_OPEN_FD_CHECKED, libc::F_GETFD) },
        -1,
        "the chosen fd must not be open"
    );
    std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(NEVER_OPEN_FD_CHECKED) })
}

#[test]
fn checked_defaults_delegate_to_the_plain_answers_and_count_one_consultation() {
    let (path, file) = probe_tempfile("checked-default");
    for (overlay, btrfs) in [(true, false), (false, true), (false, false), (true, true)] {
        let probe = FakeProbe::new(overlay, btrfs, None);
        let oracle_probe = FakeProbe::new(overlay, btrfs, None);
        assert_eq!(probe.fd_is_on_overlayfs_checked(&file), Ok(overlay));
        assert_eq!(probe.fd_is_on_btrfs_checked(&file), Ok(btrfs));
        assert_eq!(
            oracle::SelfMappingProbe::fd_is_on_overlayfs_checked(&oracle_probe, &file),
            Ok(overlay)
        );
        assert_eq!(
            oracle::SelfMappingProbe::fd_is_on_btrfs_checked(&oracle_probe, &file),
            Ok(btrfs)
        );
        // One plain consultation behind each default, both sides.
        assert_eq!(probe.counts(), (2, 0), "crate default consultations");
        assert_eq!(
            oracle_probe.counts(),
            (2, 0),
            "oracle default consultations"
        );
    }
    std::fs::remove_file(&path).ok();
}

#[test]
fn a_scripted_error_is_not_a_scripted_negative_on_both_sides() {
    let (path, file) = probe_tempfile("checked-err");
    // The plain answers are the collapse the fix removed: false.
    assert!(!SelfMappingProbe::fd_is_on_overlayfs(&ErrProbe, &file));
    assert!(!SelfMappingProbe::fd_is_on_btrfs(&ErrProbe, &file));
    // The checked answers keep the error, crate and oracle alike.
    assert_eq!(
        SelfMappingProbe::fd_is_on_overlayfs_checked(&ErrProbe, &file),
        Err("scripted overlay failure".to_string())
    );
    assert_eq!(
        SelfMappingProbe::fd_is_on_btrfs_checked(&ErrProbe, &file),
        Err("scripted btrfs failure".to_string())
    );
    assert_eq!(
        oracle::SelfMappingProbe::fd_is_on_overlayfs_checked(&ErrProbe, &file),
        Err("scripted overlay failure".to_string())
    );
    assert_eq!(
        oracle::SelfMappingProbe::fd_is_on_btrfs_checked(&ErrProbe, &file),
        Err("scripted btrfs failure".to_string())
    );
    std::fs::remove_file(&path).ok();
}

#[test]
fn kernel_checked_answers_are_the_fstatfs_magic_comparisons() {
    use p11scope_manifest::identity::{BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC};
    let (path, file) = probe_tempfile("checked-kernel");
    let magic = fd_fstatfs_type(&file).expect("fstatfs on a real file");
    let live = p11scope_manifest::identity::KernelSelfMappingProbe;
    let overlay = Ok(magic == OVERLAYFS_SUPER_MAGIC);
    let btrfs = Ok(magic & 0xffff_ffff == BTRFS_SUPER_MAGIC);
    // crate kernel probe, oracle kernel probe, live owner probe: one answer.
    assert_eq!(
        KernelSelfMappingProbe.fd_is_on_overlayfs_checked(&file),
        overlay
    );
    assert_eq!(KernelSelfMappingProbe.fd_is_on_btrfs_checked(&file), btrfs);
    assert_eq!(
        oracle::SelfMappingProbe::fd_is_on_overlayfs_checked(
            &oracle::KernelSelfMappingProbe,
            &file
        ),
        overlay
    );
    assert_eq!(
        oracle::SelfMappingProbe::fd_is_on_btrfs_checked(&oracle::KernelSelfMappingProbe, &file),
        btrfs
    );
    assert_eq!(
        p11scope_manifest::identity::SelfMappingProbe::fd_is_on_overlayfs_checked(&live, &file),
        overlay
    );
    assert_eq!(
        p11scope_manifest::identity::SelfMappingProbe::fd_is_on_btrfs_checked(&live, &file),
        btrfs
    );
    // The plain answers agree with the checked ones on a healthy fd.
    assert_eq!(
        KernelSelfMappingProbe.fd_is_on_overlayfs(&file),
        overlay.clone().unwrap()
    );
    assert_eq!(
        KernelSelfMappingProbe.fd_is_on_btrfs(&file),
        btrfs.clone().unwrap()
    );
    std::fs::remove_file(&path).ok();
}

#[test]
fn kernel_checked_answers_propagate_the_fstatfs_error_while_plain_answers_collapse_it() {
    let file = never_open_file();
    let live = p11scope_manifest::identity::KernelSelfMappingProbe;
    let want = fd_fstatfs_type(&file).expect_err("EBADF");
    assert!(want.starts_with("fstatfs failed"), "{want}");
    // Checked: the error, on the crate, oracle and owner probes alike.
    for (side, answer) in [
        (
            "crate overlay",
            KernelSelfMappingProbe.fd_is_on_overlayfs_checked(&file),
        ),
        (
            "crate btrfs",
            KernelSelfMappingProbe.fd_is_on_btrfs_checked(&file),
        ),
        (
            "oracle overlay",
            oracle::SelfMappingProbe::fd_is_on_overlayfs_checked(
                &oracle::KernelSelfMappingProbe,
                &file,
            ),
        ),
        (
            "oracle btrfs",
            oracle::SelfMappingProbe::fd_is_on_btrfs_checked(
                &oracle::KernelSelfMappingProbe,
                &file,
            ),
        ),
        (
            "owner overlay",
            p11scope_manifest::identity::SelfMappingProbe::fd_is_on_overlayfs_checked(&live, &file),
        ),
        (
            "owner btrfs",
            p11scope_manifest::identity::SelfMappingProbe::fd_is_on_btrfs_checked(&live, &file),
        ),
    ] {
        let error = answer.expect_err(side);
        assert!(error.starts_with("fstatfs failed"), "{side}: {error}");
    }
    // Plain: the collapse to a proven negative the checked methods exist to avoid.
    assert!(!KernelSelfMappingProbe.fd_is_on_overlayfs(&file));
    assert!(!KernelSelfMappingProbe.fd_is_on_btrfs(&file));
}

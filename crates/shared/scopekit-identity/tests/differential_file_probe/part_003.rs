
/// Asks the kernel on every file system, also where rows are known to show
/// what `fstat` does.
struct AskAlways;

impl SelfMappingProbe for AskAlways {
    fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
        true
    }
    fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
        false
    }
    fn kernel_maps_key(
        &self,
        file: &std::fs::File,
        budget: &mut dyn scopekit_heldfile::ProbeBudget,
    ) -> Option<ObjectKey> {
        kernel_maps_key_for(file, budget)
    }
}

/// The row the kernel renders for a file means that file, whatever `fstat`
/// calls it, and no other row does.
#[test]
fn the_rendered_row_means_the_file_and_no_other_row_does() {
    let (path, file) = probe_tempfile("rendered");
    let mut budget = UnboundedProbeBudget;
    let rendered = kernel_maps_key_for(&file, &mut budget).expect("live render");
    let hint = row_hint(&file).unwrap();
    let live = &KernelSelfMappingProbe;
    assert!(row_means(rendered, hint, &file, &mut budget, live));
    let wrong = ObjectKey::from_row(9, 9, 9);
    assert!(!row_means(wrong, hint, &file, &mut budget, live));
    let unlike = ObjectKey::from_row(0, 37, 9);
    assert!(row_means(rendered, unlike, &file, &mut budget, &AskAlways));
    assert!(!row_means(wrong, unlike, &file, &mut budget, &AskAlways));
    std::fs::remove_file(&path).ok();
}

#[test]
fn a_refused_row_is_named_with_both_keys() {
    let (path, file) = probe_tempfile("check");
    let fd = ObjectKey::from_row(0, 41, 100);
    let maps = ObjectKey::from_row(0, 21, 100);
    let mut budget = UnboundedProbeBudget;
    let probe = FakeProbe::new(false, false, None);
    assert_eq!(
        check_row_means(fd, fd, &file, &mut budget, &probe),
        Ok(())
    );
    assert_eq!(probe.counts(), (0, 0));
    let probe = FakeProbe::new(true, false, Some(maps));
    assert_eq!(
        check_row_means(maps, fd, &file, &mut budget, &probe),
        Ok(())
    );
    let probe = FakeProbe::new(true, false, Some(fd));
    assert_eq!(
        check_row_means(maps, fd, &file, &mut budget, &probe).unwrap_err(),
        "opened object identity 0:41 inode 100 does not match mapped object 0:21 inode 100"
    );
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
    use scopekit_identity::file::allowlist::{BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC};
    let (path, file) = probe_tempfile("checked-kernel");
    let magic = fd_fstatfs_type(&file).expect("fstatfs on a real file");
    let overlay = Ok(magic == OVERLAYFS_SUPER_MAGIC);
    let btrfs = Ok(magic & 0xffff_ffff == BTRFS_SUPER_MAGIC);
    // crate kernel probe and oracle kernel probe: one answer.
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
    let want = fd_fstatfs_type(&file).expect_err("EBADF");
    assert!(want.starts_with("fstatfs failed"), "{want}");
    // Checked: the error, on the crate and oracle probes alike.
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
    ] {
        let error = answer.expect_err(side);
        assert!(error.starts_with("fstatfs failed"), "{side}: {error}");
    }
    // Plain: the collapse to a proven negative the checked methods exist to avoid.
    assert!(!KernelSelfMappingProbe.fd_is_on_overlayfs(&file));
    assert!(!KernelSelfMappingProbe.fd_is_on_btrfs(&file));
}

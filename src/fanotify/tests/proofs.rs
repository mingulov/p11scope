//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fanotify learn-drain tests (proofs).
use super::*;
use scopekit_procfs::mountinfo::MountIdDev;

/// A positive proved from bytes the file no longer holds sends
/// and caches nothing: the hook rewrites the provider between its
/// proof and the generation bracket, so no Load, no Candidate,
/// and no cached decision — the next open re-proves the new bytes.
#[test]
fn learn_moved_positive_sends_and_caches_nothing() {
    use std::os::unix::io::IntoRawFd as _;
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("vendor.c");
    let so = dir.path().join("libvendor.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success(),
        "the fixture provider must compile"
    );
    let mut live = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let metadata_pid = live.id();
    let (tx, rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let null = std::fs::File::open("/dev/null").unwrap();
    let mut ctx = super::DrainCtx {
        group: std::os::unix::io::AsRawFd::as_raw_fd(&null),
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let event_for = |path: &std::path::Path| {
        let file = std::fs::File::open(path).unwrap();
        super::ParsedFanotifyEvent {
            fd: file.into_raw_fd(),
            pid: metadata_pid as i32,
            pidfd: None,
            overflow: false,
            total_len: 32,
        }
    };
    // Control: the provider that sits still sends Load plus
    // Candidate and caches the positive.
    let still = dir.path().join("libstill.so");
    std::fs::copy(&so, &still).unwrap();
    let entry_still = super::file_generation(&std::fs::File::open(&still).unwrap()).unwrap();
    assert!(
        ctx.process_event(event_for(&still), super::SendWindow::Live),
        "the still provider sends"
    );
    assert!(
        matches!(rx.try_recv(), Ok(super::LearnMsg::Load { .. })),
        "the tally load arrives first"
    );
    assert!(
        matches!(rx.try_recv(), Ok(super::LearnMsg::Candidate(_))),
        "the candidate arrives second"
    );
    assert_eq!(
        ctx.cache.decided_provider(entry_still),
        Some(true),
        "the still positive is cached"
    );
    // The race: the hook rewrites the provider between its proof
    // and the bracket — a longer non-ELF, so the length alone
    // proves the race, no timing involved.
    let entry = super::file_generation(&std::fs::File::open(&so).unwrap()).unwrap();
    let raced = std::cell::Cell::new(false);
    let mut hook = |_file: &std::fs::File| {
        raced.set(true);
        std::fs::write(
            &so,
            b"rewritten mid-proof: no longer a provider, and longer",
        )
        .unwrap();
    };
    assert!(
        ctx.process_event_with_proved_hook(event_for(&so), super::SendWindow::Live, &mut hook),
        "a raced positive still drains"
    );
    live.kill().unwrap();
    live.wait().unwrap();
    assert!(raced.get(), "the race landed between proof and bracket");
    assert!(
        rx.try_recv().is_err(),
        "no Load, no Candidate, no gap for torn bytes"
    );
    assert!(
        ctx.cache.needs_check(entry),
        "a raced positive is never cached"
    );
    assert_eq!(ctx.stats.unreadable, 1);
}
/// A proof that stays unstable surfaces: the first two mid-proof
/// moves retry silently, the third files the churn's one
/// torn-read gap, further churn refiles nothing — and a later
/// settle still proves, clearing the strikes so a new episode
/// counts fresh.
#[test]
fn learn_unstable_proof_files_its_gap_then_still_proves() {
    use std::os::unix::io::IntoRawFd as _;
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("churn.c");
    let so = dir.path().join("libchurn.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success(),
        "the fixture provider must compile"
    );
    let provider = std::fs::read(&so).unwrap();
    let mut live = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let metadata_pid = live.id();
    let (tx, rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let null = std::fs::File::open("/dev/null").unwrap();
    let mut ctx = super::DrainCtx {
        group: std::os::unix::io::AsRawFd::as_raw_fd(&null),
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let event_for = |path: &std::path::Path| {
        let file = std::fs::File::open(path).unwrap();
        super::ParsedFanotifyEvent {
            fd: file.into_raw_fd(),
            pid: metadata_pid as i32,
            pidfd: None,
            overflow: false,
            total_len: 32,
        }
    };
    // Every race lands: the hook rewrites with counter-varying
    // bytes, so each proof's generation differs from its entry.
    let churns = std::cell::Cell::new(0u32);
    let mut hook = |_file: &std::fs::File| {
        let n = churns.get();
        churns.set(n + 1);
        std::fs::write(&so, format!("churn-{n}-{:0<w$}", 0, w = n as usize)).unwrap();
    };
    let raced_open = |ctx: &mut super::DrainCtx<'_>, hook: &mut dyn FnMut(&std::fs::File)| {
        // Each race starts from the provider: the proof runs
        // full-length, then the hook churns under the bracket.
        std::fs::write(&so, &provider).unwrap();
        assert!(
            ctx.process_event_with_proved_hook(event_for(&so), super::SendWindow::Live, hook),
            "a raced proof still drains"
        );
    };
    for _ in 0..2 {
        raced_open(&mut ctx, &mut hook);
        assert!(rx.try_recv().is_err(), "two races retry silently");
    }
    assert_eq!(ctx.stats.unreadable, 2);
    raced_open(&mut ctx, &mut hook);
    match rx.try_recv().expect("the third strike files") {
        super::LearnMsg::ProofGap { reason } => assert_eq!(
            reason,
            p11scope_manifest::identity::ProofGapReason::Refused(
                p11scope_manifest::identity::RefusalCause::Changing
            ),
            "churn files the torn-read gap"
        ),
        _ => panic!("expected the ProofGap message"),
    }
    assert!(rx.try_recv().is_err(), "the strike files exactly one gap");
    raced_open(&mut ctx, &mut hook);
    assert!(rx.try_recv().is_err(), "further churn refiles nothing");
    // The file settles: the next open proves, and the strikes
    // clear, so a fresh episode counts from zero again.
    std::fs::write(&so, &provider).unwrap();
    assert!(
        ctx.process_event(event_for(&so), super::SendWindow::Live),
        "the settled file proves"
    );
    assert!(
        matches!(rx.try_recv(), Ok(super::LearnMsg::Load { .. })),
        "the tally load arrives"
    );
    assert!(
        matches!(rx.try_recv(), Ok(super::LearnMsg::Candidate(_))),
        "the candidate arrives"
    );
    for _ in 0..2 {
        raced_open(&mut ctx, &mut hook);
        assert!(rx.try_recv().is_err(), "a fresh episode retries silently");
    }
    raced_open(&mut ctx, &mut hook);
    assert!(
        matches!(rx.try_recv(), Ok(super::LearnMsg::ProofGap { .. })),
        "the fresh episode files its own gap"
    );
    live.kill().unwrap();
    live.wait().unwrap();
    assert_eq!(churns.get(), 7, "every race landed");
    assert_eq!(ctx.stats.unreadable, 7);
}
/// Kernel-handed fds get CLOEXEC explicitly, not by propagation.
#[test]
fn learn_set_cloexec_sets_the_flag() {
    let file = std::fs::File::open("/dev/null").unwrap();
    let raw = file.as_raw_fd();
    // SAFETY: fcntl on our own live fd.
    let before = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    assert!(before >= 0);
    // SAFETY: same fd; clear first so the helper must do the work.
    unsafe { libc::fcntl(raw, libc::F_SETFD, before & !libc::FD_CLOEXEC) };
    super::set_cloexec(raw);
    // SAFETY: same fd.
    let after = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    assert!(after & libc::FD_CLOEXEC != 0, "FD_CLOEXEC set: {after}");
}
/// Filesystem marks cover real filesystems; pseudo filesystems are
/// never marked; mountinfo escapes are decoded for the mark path.
#[test]
fn learn_mount_marks_skip_pseudo_filesystems() {
    let table = "36 1 0:31 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n\
         37 1 0:32 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n\
         38 1 0:33 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw\n\
         39 1 0:34 / /sys/kernel/debug rw,nosuid,nodev,noexec,relatime - debugfs debugfs rw\n\
         40 1 0:35 / /sys/kernel/tracing rw,nosuid,nodev,noexec,relatime - tracefs tracefs rw\n\
         41 1 0:36 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime - bpf bpf rw\n\
         1 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
         42 1 0:37 / /dev tmpfs rw,nosuid,relatime - tmpfs tmpfs rw\n\
         43 1 0:38 / /mnt/with\\040space rw,relatime - tmpfs tmpfs rw\n\
         99 1 0:99 / /mnt/ovl rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n";
    let mut marks: Vec<String> = super::mounts_for_marks(table)
        .iter()
        .map(|mount| mount.point.to_string_lossy().into_owned())
        .collect();
    marks.sort();
    assert_eq!(marks, vec!["/", "/dev", "/mnt/ovl", "/mnt/with space"]);
}
/// Device nodes are never marked: `devtmpfs` is a pseudo filesystem
/// for the mark pass, so the observer never queues opens of `/dev`
/// entries and never attempts its own open of single-open devices
/// (ALSA PCMs, TPMs, watchdogs) inside the group read.
#[test]
fn learn_mount_marks_skip_devtmpfs() {
    let table = "1 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
         42 1 0:6 / /dev rw,nosuid,relatime - devtmpfs udev rw\n";
    let mut marks: Vec<String> = super::mounts_for_marks(table)
        .iter()
        .map(|mount| mount.point.to_string_lossy().into_owned())
        .collect();
    marks.sort();
    assert_eq!(marks, vec!["/"], "a devtmpfs /dev is skipped, never marked");
}
/// An autofs trigger is never marked (opening it would mount and
/// keep mounted a NAS share every 30 s, and a dead server would hang
/// the pass): the fstype is skipped like other pseudo filesystems.
/// A share already mounted still shows through its own real
/// filesystem entry (nfs/cifs), which is kept.
#[test]
fn learn_mount_marks_skip_autofs_but_cover_mounted_share() {
    let table = "100 1 0:100 / /mnt/nas rw,relatime - autofs systemd-1 rw\n\
         101 1 0:101 / /mnt/nas/share rw,relatime - nfs server:/export rw\n\
         1 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n";
    let mut marks: Vec<String> = super::mounts_for_marks(table)
        .iter()
        .map(|mount| mount.point.to_string_lossy().into_owned())
        .collect();
    marks.sort();
    assert_eq!(
        marks,
        vec!["/", "/mnt/nas/share"],
        "the autofs trigger is skipped but the mounted share is kept"
    );
}
/// An autofs overmount at an already-mounted real path hides the
/// lower mount: overmount replacement wins over the pseudo skip, so
/// the lower locator is removed and never reaches the mark pass
/// (opening it would open the trigger). A real share already
/// mounted at a descendant path stays covered through its own entry.
#[test]
fn learn_mount_marks_autofs_overmount_hides_lower_real_mount() {
    let table = "1 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
         100 1 8:2 / /mnt/nas rw,relatime - ext4 /dev/sda2 rw\n\
         101 1 0:101 / /mnt/nas rw,relatime - autofs systemd-1 rw\n\
         102 101 0:102 / /mnt/nas/share rw,relatime - nfs server:/export rw\n";
    let mut marks: Vec<String> = super::mounts_for_marks(table)
        .iter()
        .map(|mount| mount.point.to_string_lossy().into_owned())
        .collect();
    marks.sort();
    assert_eq!(
        marks,
        vec!["/", "/mnt/nas/share"],
        "the autofs overmount hides the lower /mnt/nas locator; the mounted share stays"
    );
    // A real descendant mounted *before* the overmount is hidden by
    // it too: opening that path would traverse the trigger, so it
    // is dropped as well.
    let table = "1 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
         102 1 0:102 / /mnt/nas/share rw,relatime - nfs server:/export rw\n\
         100 1 8:2 / /mnt/nas rw,relatime - ext4 /dev/sda2 rw\n\
         101 1 0:101 / /mnt/nas rw,relatime - autofs systemd-1 rw\n";
    let mut marks: Vec<String> = super::mounts_for_marks(table)
        .iter()
        .map(|mount| mount.point.to_string_lossy().into_owned())
        .collect();
    marks.sort();
    assert_eq!(
        marks,
        vec!["/"],
        "paths hidden under the trigger are dropped, not marked through it"
    );
}
/// A trigger removal keeps the point index consistent for later
/// overmount updates: after an `autofs` trigger drops a mount and
/// shifts the survivors down, updating a shifted survivor addresses
/// its new slot with its new identity — never out of bounds and
/// never onto a neighbor's slot. Removing the index rebuild fails
/// this twin. (Unprivileged: inline tables, exact vectors.)
#[test]
fn learn_mount_marks_trigger_removal_keeps_index_consistent() {
    // Shape 1: /a at 0, /b at 1, trigger at /a drops /a (/b shifts
    // to 0), then an overmount updates /b. Without the rebuild the
    // stale index 1 addresses past the one-element vector.
    let table = "51 23 8:1 / /a rw,relatime - ext4 /dev/sda1 rw\n\
         68 23 8:2 / /b rw,relatime - ext4 /dev/sda2 rw\n\
         90 23 0:90 / /a rw,relatime - autofs systemd-1 rw\n\
         70 23 8:3 / /b rw,relatime - ext4 /dev/sda3 rw\n";
    assert_eq!(
        super::mounts_for_marks(table),
        vec![visible_mount("/b", 70, 8, 3)],
        "the shifted survivor updates in its new slot"
    );
    // Shape 2: same removal, then a new real mount, then the
    // overmount update. Without the rebuild the stale index 1
    // addresses the newcomer instead of the survivor and corrupts
    // its identity while the survivor keeps its old one.
    let table = "51 23 8:1 / /a rw,relatime - ext4 /dev/sda1 rw\n\
         68 23 8:2 / /b rw,relatime - ext4 /dev/sda2 rw\n\
         90 23 0:90 / /a rw,relatime - autofs systemd-1 rw\n\
         71 23 8:4 / /d rw,relatime - ext4 /dev/sda4 rw\n\
         70 23 8:3 / /b rw,relatime - ext4 /dev/sda3 rw\n";
    assert_eq!(
        super::mounts_for_marks(table),
        vec![visible_mount("/b", 70, 8, 3), visible_mount("/d", 71, 8, 4),],
        "the update credits the survivor, never its neighbor"
    );
}
/// The mark parser carries mount identity (mount id + filesystem
/// device) beside each point, and an overmounted point keeps the
/// topmost (last) mount's identity: the path resolves there.
#[test]
fn learn_mount_marks_carry_mount_identity() {
    let table = "51 1 8:1 / /mnt/provider rw,relatime - ext4 /dev/sda1 rw\n\
         68 1 8:2 / /mnt/provider rw,relatime - ext4 /dev/sda2 rw\n\
         70 1 0:40 / /data rw,relatime - tmpfs tmpfs rw\n";
    let mounts = super::mounts_for_marks(table);
    assert_eq!(mounts.len(), 2, "the overmount shadows the lower mount");
    let provider = mounts
        .iter()
        .find(|mount| mount.point.as_os_str() == "/mnt/provider")
        .expect("provider mount parsed");
    assert_eq!(provider.identity, Some(mnt(68, 8, 2)));
    let data = mounts
        .iter()
        .find(|mount| mount.point.as_os_str() == "/data")
        .expect("data mount parsed");
    assert_eq!(data.identity, Some(mnt(70, 0, 40)));
}
/// The mark fd is a real `O_RDONLY` directory handle, never
/// `O_PATH`: the kernel rejects `FAN_MARK_FILESYSTEM` through an
/// `O_PATH` fd with `EBADF`, so the held descriptor opens
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and still
/// yields the held-object identity. A non-directory and a
/// trailing symlink refuse (a fail-closed named gap, never a
/// mark on the wrong object).
#[test]
fn learn_mark_fd_is_a_readable_directory_handle() {
    let held =
        super::open_mount_for_mark(std::path::Path::new("/")).expect("root opens for marking");
    // SAFETY: fcntl on our own live fd.
    let flags = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "F_GETFL reads the mark fd flags");
    assert_eq!(
        flags & libc::O_ACCMODE,
        libc::O_RDONLY,
        "the mark fd opens O_RDONLY (O_PATH marks fail EBADF): {flags}"
    );
    assert_eq!(
        flags & libc::O_PATH,
        0,
        "the mark fd is never O_PATH: {flags}"
    );
    assert!(
        flags & libc::O_DIRECTORY != 0,
        "the mark fd pins a directory: {flags}"
    );
    assert!(
        flags & libc::O_NOFOLLOW != 0,
        "the mark fd never follows a trailing symlink: {flags}"
    );
    // SAFETY: fcntl on our own live fd.
    let fd_flags = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETFD) };
    assert!(
        fd_flags & libc::FD_CLOEXEC != 0,
        "the mark fd is close-on-exec: {fd_flags}"
    );
    assert!(
        super::mount_identity_of_fd(&held, &[]).is_some(),
        "the held object still yields its mount identity"
    );
    // O_DIRECTORY: a regular file refuses.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("plain");
    std::fs::write(&file, "not a mount point").unwrap();
    assert!(
        super::open_mount_for_mark(&file).is_none(),
        "a non-directory is never a mark fd"
    );
    // O_NOFOLLOW: a trailing symlink refuses instead of marking
    // through to whatever it points at.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink("/", &link).unwrap();
    assert!(
        super::open_mount_for_mark(&link).is_none(),
        "a symlink is never a mark fd"
    );
}
/// A failed re-mark of an already covered filesystem is not a
/// coverage loss: the startup mark survives the capability shed
/// and keeps delivering, so post-shed add failures on retained
/// filesystems file no gap.
#[test]
fn learn_retained_mark_failure_is_not_a_coverage_gap() {
    let covered: std::collections::BTreeSet<MountIdDev> =
        [mnt(51, 8, 1), mnt(52, 8, 2)].into_iter().collect();
    let visible = vec![
        visible_mount("/", 51, 8, 1),
        visible_mount("/data", 52, 8, 2),
    ];
    // Every add fails now (no CAP_SYS_ADMIN after the shed).
    let outcome =
        super::evaluate_mark_coverage(&covered, &visible, |_| unresolved(), &mut || true, None);
    assert_eq!(outcome.uncovered, 0, "retained marks stay covered");
    assert_eq!(outcome.covered, covered);
}
/// A different filesystem mounted at an already covered path does
/// not inherit the old mark: the old mark died with the unmounted
/// superblock, so a failed re-mark of the replacement (new mount
/// id, new device, same path) is uncovered and owes the gap.
#[test]
fn learn_replacement_filesystem_at_covered_path_is_uncovered() {
    let covered: std::collections::BTreeSet<MountIdDev> = [mnt(51, 8, 1)].into_iter().collect();
    let visible = vec![visible_mount("/mnt/provider", 68, 8, 2)];
    let outcome =
        super::evaluate_mark_coverage(&covered, &visible, |_| failed(68, 8, 2), &mut || true, None);
    assert_eq!(
        outcome.uncovered, 1,
        "the replacement filesystem was never marked"
    );
    assert!(
        outcome.covered.is_empty(),
        "the dead mount's coverage is not retained"
    );
}
/// The same device remounted at the same path is a new mount: its
/// predecessor's mark died at unmount, so device equality alone
/// must not inherit coverage either.
#[test]
fn learn_remount_of_same_device_is_uncovered() {
    let covered: std::collections::BTreeSet<MountIdDev> = [mnt(51, 8, 1)].into_iter().collect();
    let visible = vec![visible_mount("/mnt/provider", 68, 8, 1)];
    let outcome =
        super::evaluate_mark_coverage(&covered, &visible, |_| failed(68, 8, 1), &mut || true, None);
    assert_eq!(outcome.uncovered, 1, "a remount is not the marked mount");
    assert!(outcome.covered.is_empty());
}
/// The very same mount (same mount id and device) seen at a new
/// path after a move keeps its retained mark: identity, not the
/// path spelling, is what coverage keys on.
#[test]
fn learn_same_mount_at_new_path_stays_covered() {
    let covered: std::collections::BTreeSet<MountIdDev> = [mnt(51, 8, 1)].into_iter().collect();
    let visible = vec![visible_mount("/moved/provider", 51, 8, 1)];
    let outcome =
        super::evaluate_mark_coverage(&covered, &visible, |_| unresolved(), &mut || true, None);
    assert_eq!(
        outcome.uncovered, 0,
        "the moved mount's mark still delivers"
    );
    assert_eq!(outcome.covered, covered);
}
/// A newly mounted filesystem whose mark fails is uncovered even
/// while older filesystems keep delivering: coverage comes from
/// the retained-mark set, never from traffic elsewhere.
#[test]
fn learn_failed_new_filesystem_mark_is_uncovered() {
    let covered: std::collections::BTreeSet<MountIdDev> = [mnt(51, 8, 1)].into_iter().collect();
    let visible = vec![
        visible_mount("/", 51, 8, 1),
        visible_mount("/mnt/new", 68, 8, 2),
    ];
    let outcome =
        super::evaluate_mark_coverage(&covered, &visible, |_| failed(68, 8, 2), &mut || true, None);
    assert_eq!(outcome.uncovered, 1, "the unmarked new filesystem is a gap");
    assert_eq!(
        outcome.covered, covered,
        "only the retained filesystem is covered"
    );
}
/// A newly mounted filesystem that marks successfully joins the
/// covered set with no gap.
#[test]
fn learn_successful_new_filesystem_mark_covers_it() {
    let covered: std::collections::BTreeSet<MountIdDev> = [mnt(51, 8, 1)].into_iter().collect();
    let visible = vec![
        visible_mount("/", 51, 8, 1),
        visible_mount("/mnt/new", 68, 8, 2),
    ];
    let outcome = super::evaluate_mark_coverage(
        &covered,
        &visible,
        |point| {
            if point.as_os_str() == "/mnt/new" {
                marked(68, 8, 2)
            } else {
                unresolved()
            }
        },
        &mut || true,
        None,
    );
    assert_eq!(outcome.uncovered, 0);
    assert!(outcome.covered.contains(&mnt(68, 8, 2)));
    assert!(outcome.covered.contains(&mnt(51, 8, 1)));
}
/// An overmount landing between the mountinfo snapshot and the
/// mark covers the path through the overmount: the mark callback
/// reports the mount actually marked, and opens at the path hit
/// that marked filesystem, not the unreachable snapshot mount.
/// The retained set keeps the overmount's identity alone, so
/// after the overmount goes away a failed re-mark of the
/// reappeared snapshot mount is uncovered, never inherited.
#[test]
fn learn_overmount_between_snapshot_and_mark_covers_the_path() {
    let covered = std::collections::BTreeSet::new();
    let visible = vec![visible_mount("/mnt/provider", 51, 8, 1)];
    // The syscall marked the racing overmount (68), not the
    // snapshot mount (51).
    let outcome =
        super::evaluate_mark_coverage(&covered, &visible, |_| marked(68, 8, 2), &mut || true, None);
    assert_eq!(outcome.uncovered, 0, "the resolving overmount is marked");
    assert!(
        !outcome.covered.contains(&mnt(51, 8, 1)),
        "the shadowed mount claims no retained coverage: {:?}",
        outcome.covered
    );
    assert!(
        outcome.covered.contains(&mnt(68, 8, 2)),
        "the actually-marked mount is retained: {:?}",
        outcome.covered
    );
    // After the overmount goes away, a failed re-mark of the
    // reappeared snapshot mount is uncovered, not retained.
    let outcome = super::evaluate_mark_coverage(
        &outcome.covered,
        &visible,
        |_| failed(51, 8, 1),
        &mut || true,
        None,
    );
    assert_eq!(outcome.uncovered, 1);
    assert!(outcome.covered.is_empty());
}
/// With nothing retained, every failed mark is uncovered (the
/// startup shape behind the unavailable-learning refusal).
#[test]
fn learn_no_retained_marks_counts_every_failure() {
    let covered = std::collections::BTreeSet::new();
    let visible = vec![
        visible_mount("/", 51, 8, 1),
        visible_mount("/data", 52, 8, 2),
    ];
    let outcome = super::evaluate_mark_coverage(
        &covered,
        &visible,
        |point| {
            if point.as_os_str() == "/" {
                failed(51, 8, 1)
            } else {
                failed(52, 8, 2)
            }
        },
        &mut || true,
        None,
    );
    assert_eq!(outcome.uncovered, 2);
    assert!(outcome.covered.is_empty());
}
/// A mark placed through a shadowing mount covers the path: the
/// open resolved to the overmount (a vng `/usr` overlay hiding
/// `/usr/lib`, a triggered autofs), so opens at the path hit the
/// marked filesystem, not the unreachable snapshot mount. The
/// retained set keeps the mount actually marked, never the
/// shadowed snapshot identity.
#[test]
fn learn_mark_through_shadowing_mount_covers_the_path() {
    let covered = std::collections::BTreeSet::new();
    let visible = vec![visible_mount("/usr/lib", 39, 0, 30)];
    // The syscall marked the resolving overmount (51), not the
    // snapshot mount (39).
    let outcome = super::evaluate_mark_coverage(
        &covered,
        &visible,
        |_| marked(51, 0, 42),
        &mut || true,
        None,
    );
    assert_eq!(outcome.uncovered, 0, "the resolving filesystem is marked");
    assert!(
        outcome.covered.contains(&mnt(51, 0, 42)),
        "the marked mount is retained: {:?}",
        outcome.covered
    );
    assert!(
        !outcome.covered.contains(&mnt(39, 0, 30)),
        "the shadowed snapshot claims no coverage: {:?}",
        outcome.covered
    );
}
/// Transitive coverage never retains the snapshot identity: when
/// the shadowing mount goes away, a failed re-mark of the
/// reappeared snapshot mount is uncovered, not inherited. The
/// first pass covers the path through the overmount; the second
/// pass honestly reports the unmarked reappearance.
#[test]
fn learn_transitive_coverage_does_not_retain_the_snapshot() {
    let covered = std::collections::BTreeSet::new();
    let visible = vec![visible_mount("/mnt/provider", 51, 8, 1)];
    let outcome =
        super::evaluate_mark_coverage(&covered, &visible, |_| marked(68, 8, 2), &mut || true, None);
    assert_eq!(outcome.uncovered, 0, "the overmount's mark covers the path");
    assert_eq!(
        outcome.covered,
        [mnt(68, 8, 2)].into_iter().collect(),
        "only the actually-marked mount is retained"
    );
    // The overmount is gone; the reappeared snapshot mount cannot
    // be marked (post-shed re-mark without CAP_SYS_ADMIN).
    let outcome = super::evaluate_mark_coverage(
        &outcome.covered,
        &visible,
        |_| failed(51, 8, 1),
        &mut || true,
        None,
    );
    assert_eq!(
        outcome.uncovered, 1,
        "the unmarked reappearance owes the gap"
    );
    assert!(
        outcome.covered.is_empty(),
        "the dead overmount is not retained"
    );
}
/// An unchanged shadowed mount stays covered after the capability
/// shed: both passes resolve `/usr/lib` (snapshot 39) to the
/// already-marked `/usr` (51), so the post-shed re-mark failure
/// files no gap. Reproduces the rv2 F1 probe
/// `review_persistent_shadow_after_capability_shed`.
#[test]
fn learn_unchanged_shadow_after_capability_shed_stays_covered() {
    let covered = std::collections::BTreeSet::new();
    let visible = vec![
        visible_mount("/usr", 51, 0, 42),
        visible_mount("/usr/lib", 39, 0, 30),
    ];
    // Startup: both paths resolve to the shadowing mount 51 and
    // both marks succeed.
    let outcome = super::evaluate_mark_coverage(
        &covered,
        &visible,
        |_| marked(51, 0, 42),
        &mut || true,
        None,
    );
    assert_eq!(
        outcome.uncovered, 0,
        "startup marks cover the shadowed path"
    );
    assert_eq!(
        outcome.covered,
        [mnt(51, 0, 42)].into_iter().collect(),
        "only the actually-marked mount is retained"
    );
    // Unchanged topology after the shed: the retained mount's
    // re-mark is skipped, the shadowed mount's re-mark fails,
    // but the path still resolves to the marked 51.
    let outcome = super::evaluate_mark_coverage(
        &outcome.covered,
        &visible,
        |_| failed(51, 0, 42),
        &mut || true,
        None,
    );
    assert_eq!(
        outcome.uncovered, 0,
        "unchanged shadow resolving to a marked mount stays covered"
    );
    assert_eq!(
        outcome.covered,
        [mnt(51, 0, 42)].into_iter().collect(),
        "the marked mount stays retained, never the shadowed entry"
    );
}
/// A mixed pass counts exactly the failed marks: a direct hit, a
/// shadowing-mount hit and a failure leave one gap, and the
/// retained set holds both marked mounts.
#[test]
fn learn_mixed_pass_counts_only_failed_marks() {
    let covered = std::collections::BTreeSet::new();
    let visible = vec![
        visible_mount("/", 51, 8, 1),
        visible_mount("/data", 52, 8, 2),
        visible_mount("/usr/lib", 39, 0, 30),
    ];
    let outcome = super::evaluate_mark_coverage(
        &covered,
        &visible,
        |point| {
            if point.as_os_str() == "/" {
                marked(51, 8, 1)
            } else if point.as_os_str() == "/usr/lib" {
                marked(68, 0, 42)
            } else {
                failed(52, 8, 2)
            }
        },
        &mut || true,
        None,
    );
    assert_eq!(outcome.uncovered, 1, "only the failed mark owes a gap");
    assert!(outcome.covered.contains(&mnt(51, 8, 1)));
    assert!(outcome.covered.contains(&mnt(68, 0, 42)));
    assert_eq!(outcome.covered.len(), 2);
}
/// A mount table over the 1 MiB read cap must never resolve to
/// `/`-only full coverage: the pass marks the parsed prefix and
/// the unseen remainder owes the gap even when every mark
/// succeeds. Every line is exactly 100 bytes, so the 1 MiB cap
/// holds exactly 10485 complete lines; the typed outcome pins
/// that count, the single table-gap unit and the reset rotation.
/// (Unprivileged: the table is a generated fixture.)
#[test]
fn learn_oversized_mount_table_owes_uncovered() {
    // The parsed count is stepwise in the cap, so the value pins
    // within-step drift the behavior cannot see.
    assert_eq!(super::MOUNTINFO_CAP, 1024 * 1024);
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("mountinfo");
    let mut text = String::new();
    for id in 51..10600u64 {
        let mut line = format!("{id} 23 8:1 / /mnt/m{id} rw,relatime - ext4 /dev/sda1 rw");
        assert!(line.len() < 99, "the line fits its 100-byte cell: {line:?}");
        while line.len() < 99 {
            line.push(' ');
        }
        line.push('\n');
        assert_eq!(line.len(), 100);
        text.push_str(&line);
    }
    assert!(
        text.len() > 1024 * 1024,
        "the fixture exceeds the read cap: {} bytes",
        text.len()
    );
    std::fs::write(&table, &text).unwrap();
    let outcome = super::mark_visible_filesystems(
        &table,
        &std::collections::BTreeSet::new(),
        None,
        &mut || true,
        |_, _| marked(51, 8, 1),
    );
    assert_eq!(
        outcome,
        super::MarkPassOutcome {
            covered: [mnt(51, 8, 1)].into_iter().collect(),
            uncovered: 1,
            attempted: 10485,
            spent: false,
            resume_after: None,
            table_gap: true,
        },
        "the parsed prefix marks, the unseen remainder owes exactly the table gap"
    );
}
/// A negative that may hide a provider and whose ignore mark races a
/// rewrite strikes like every other unsettled path: two `Changed` outcomes retry silently, the
/// third files the churn's one torn-read gap, and the generation is
/// never cached decided. Settled outcomes (`Marked`, `Refused`)
/// still cache the negative with no strike.
#[test]
fn learn_negative_mark_race_strikes_then_files_its_gap() {
    let dir = tempfile::tempdir().unwrap();
    let churn = dir.path().join("churn");
    std::fs::write(&churn, b"negative fixture").unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let null = std::fs::File::open("/dev/null").unwrap();
    let mut ctx = super::DrainCtx {
        group: std::os::unix::io::AsRawFd::as_raw_fd(&null),
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let file = std::fs::File::open(&churn).unwrap();
    let generation = super::file_generation(&file).unwrap();
    for strike in 1..=3u64 {
        ctx.note_negative(
            generation,
            &file,
            false,
            super::IgnoreMarkOutcome::Changed,
            super::SendWindow::Live,
        );
        assert_eq!(ctx.stats.unreadable, strike, "every raced negative strikes");
        assert!(
            ctx.cache.needs_check(generation),
            "a raced negative is never cached"
        );
    }
    assert!(
        matches!(
            rx.try_recv(),
            Ok(super::LearnMsg::ProofGap { reason })
                if reason
                    == p11scope_manifest::identity::ProofGapReason::Refused(
                        p11scope_manifest::identity::RefusalCause::Changing
                    )
        ),
        "the third strike files the torn-read gap"
    );
    assert!(
        rx.try_recv().is_err(),
        "the churn files its gap exactly once"
    );
    // Controls: settled outcomes cache the negative and strike nothing.
    let settled = dir.path().join("settled");
    std::fs::write(&settled, b"settled fixture").unwrap();
    let file = std::fs::File::open(&settled).unwrap();
    let generation = super::file_generation(&file).unwrap();
    ctx.note_negative(
        generation,
        &file,
        false,
        super::IgnoreMarkOutcome::Marked,
        super::SendWindow::Live,
    );
    ctx.note_negative(
        generation,
        &file,
        false,
        super::IgnoreMarkOutcome::Refused,
        super::SendWindow::Live,
    );
    assert_eq!(
        ctx.cache.decided_provider(generation),
        Some(false),
        "settled negatives cache the miss"
    );
    assert_eq!(ctx.stats.unreadable, 3, "settled negatives strike nothing");
}

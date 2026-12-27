//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Fanotify learn-drain tests (drain).
use super::*;
use scopekit_procfs::mountinfo::MountIdDev;

/// The drain defers re-mark spawns until a full period elapses: with
/// an hour-long period nothing spawns and nothing is sent during a
/// short run. Spawning unconditionally fails this twin.
/// (Unprivileged: pipe group fd, counting spawner.)
#[test]
fn learn_drain_loop_defers_remark_until_period() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let table = write_task_mountinfo(dir.path(), "mountinfo", 10, 0);
    let calls: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let counter = Arc::clone(&calls);
    let spawner: Box<super::RemarkSpawner> = Box::new(
        move |_: &Arc<Mutex<Option<std::os::unix::io::OwnedFd>>>,
              _: &std::collections::BTreeSet<MountIdDev>,
              _: &mut Option<std::sync::mpsc::Receiver<super::MarkPassOutcome>>,
              _: super::BoxedRemarkJob|
              -> bool {
            *counter.lock().unwrap() += 1;
            true
        },
    );
    let deps = super::DrainDeps {
        spawner,
        mountinfo: table,
        remark_due: Box::new(|since| since >= Duration::from_secs(3600)),
        poll_timeout_ms: 50,
    };
    let (group, _pipe_write) = pipe_group();
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let state = Arc::new(super::LearnShutdownState::default());
    let _stop = StopDrainOnDrop(Arc::clone(&state));
    let remark = super::RemarkState {
        covered: std::collections::BTreeSet::new(),
        cursor: None,
        gap_owed: false,
    };
    let fionread = super::FionreadUnit {
        bytes: 32,
        exact: true,
    };
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let drain_state = Arc::clone(&state);
    let handle = std::thread::Builder::new()
        .name("test-drain-defer".to_string())
        .spawn(move || {
            super::drain_loop(group, tx, drain_state, remark, fionread, deps);
            let _ = done_tx.send(());
        })
        .unwrap();
    // Six 50 ms ticks run with an hour period, so no due tick can
    // occur (the margin is the whole hour); an unconditional spawn
    // would already have fired several times.
    std::thread::sleep(Duration::from_millis(300));
    state
        .shutdown
        .store(true, std::sync::atomic::Ordering::Release);
    done_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("drain exits on shutdown");
    handle.join().unwrap();
    assert_eq!(*calls.lock().unwrap(), 0, "no spawn before the period");
    assert!(rx.try_recv().is_err(), "no gap without any spawn");
    drop(_pipe_write);
}
/// A refused re-mark spawn files the gap exactly once through the
/// loop: with a spawner that always refuses, the first due tick
/// records the failure, sends once, and later ticks send nothing
/// more. Dropping the spawn-failure send fails this twin.
/// (Unprivileged: pipe group fd, refusing spawner.)
#[test]
fn learn_drain_loop_files_gap_when_spawn_refused() {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let table = write_task_mountinfo(dir.path(), "mountinfo", 10, 0);
    let calls: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let counter = Arc::clone(&calls);
    let spawner: Box<super::RemarkSpawner> = Box::new(
        move |_: &Arc<Mutex<Option<std::os::unix::io::OwnedFd>>>,
              _: &std::collections::BTreeSet<MountIdDev>,
              _: &mut Option<std::sync::mpsc::Receiver<super::MarkPassOutcome>>,
              _: super::BoxedRemarkJob|
              -> bool {
            *counter.lock().unwrap() += 1;
            false
        },
    );
    let deps = super::DrainDeps {
        spawner,
        mountinfo: table,
        remark_due: Box::new(|since| since >= Duration::from_millis(100)),
        poll_timeout_ms: 50,
    };
    let (group, _pipe_write) = pipe_group();
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let state = Arc::new(super::LearnShutdownState::default());
    let _stop = StopDrainOnDrop(Arc::clone(&state));
    let remark = super::RemarkState {
        covered: std::collections::BTreeSet::new(),
        cursor: None,
        gap_owed: false,
    };
    let fionread = super::FionreadUnit {
        bytes: 32,
        exact: true,
    };
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let drain_state = Arc::clone(&state);
    let handle = std::thread::Builder::new()
        .name("test-drain-refuse".to_string())
        .spawn(move || {
            super::drain_loop(group, tx, drain_state, remark, fionread, deps);
            let _ = done_tx.send(());
        })
        .unwrap();
    // Two refusals prove the send-once latch: the first refusal
    // sends, the second adds no further send.
    let gate = Instant::now() + Duration::from_secs(30);
    loop {
        if *calls.lock().unwrap() >= 2 {
            break;
        }
        assert!(Instant::now() < gate, "refusals never happen");
        std::thread::sleep(Duration::from_millis(1));
    }
    // Let the second refusal's tick settle (its send, if any, lands
    // microseconds after the observed counter bump on the same tick;
    // 100 ms is pure slack), then stop and join.
    state
        .shutdown
        .store(true, std::sync::atomic::Ordering::Release);
    done_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("drain exits on shutdown");
    handle.join().unwrap();
    let mut sends = 0;
    while rx.try_recv().is_ok() {
        sends += 1;
    }
    assert_eq!(sends, 1, "one refusal gap, sent once");
    drop(_pipe_write);
}
/// The held descriptor's mount identity takes the snapshot
/// device: btrfs reports a per-subvolume anonymous device from
/// fstat while mountinfo carries the shared superblock device,
/// so the fdinfo mount id keys into the pass table and the
/// table's device wins. A mount id absent from the table falls
/// back to the fd's own device (a triggered autofs whose mount
/// postdates the snapshot), never to silence.
#[test]
fn learn_mount_identity_of_fd_prefers_snapshot_device() {
    let text =
        std::fs::read_to_string("/proc/self/mountinfo").expect("the test host has a mount table");
    let mut table = super::mounts_for_marks(&text);
    assert!(!table.is_empty(), "the test host shows mounts");
    // SAFETY: open(2) on / for a held directory descriptor.
    let raw = unsafe { libc::open(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    assert!(raw >= 0, "root opens for the identity probe");
    // SAFETY: `raw` is a fresh owned descriptor from the open above.
    let held: std::os::unix::io::OwnedFd =
        unsafe { std::os::unix::io::FromRawFd::from_raw_fd(raw) };
    let fdinfo = std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        std::os::unix::io::AsRawFd::as_raw_fd(&held)
    ))
    .expect("fdinfo reads");
    let mnt_id: u64 = fdinfo
        .lines()
        .find_map(|line| {
            line.strip_prefix("mnt_id:")
                .and_then(|value| value.trim().parse().ok())
        })
        .expect("fdinfo carries mnt_id");
    // Corrupt the table device for this mount id to a value no
    // fstat can produce: the lookup must return the table's
    // device, proving the fd's own device never leaks through.
    let mut found = false;
    for mount in &mut table {
        if let Some(identity) = mount.identity.as_mut()
            && identity.mount_id == mnt_id
        {
            identity.dev_major = 0xDEAD;
            identity.dev_minor = 0xBEEF;
            found = true;
        }
    }
    assert!(found, "the table shows the held mount id");
    assert_eq!(
        super::mount_identity_of_fd(&held, &table),
        Some(mnt(mnt_id, 0xDEAD, 0xBEEF)),
        "the snapshot device wins over the fd device"
    );
    // Without the mount id in the table, the fd's own device
    // still identifies the marked mount (fail-open toward the
    // mark actually placed, never silent).
    let empty: Vec<super::MountToMark> = Vec::new();
    let fallback = super::mount_identity_of_fd(&held, &empty);
    assert_eq!(
        fallback.map(|identity| identity.mount_id),
        Some(mnt_id),
        "the fallback keeps the fdinfo mount id"
    );
}
/// A file bind mount (vng's `/etc/hosts`, dpkg locks) opens for
/// marking as a real `O_RDONLY` file handle: never `O_PATH` (its
/// marks fail `EBADF`), never `O_DIRECTORY` (files refuse it),
/// `O_NONBLOCK` so a fifo bind cannot hang the pass, and
/// `O_CLOEXEC` like the directory handle. The handle reopens the
/// type-checked probe through its own `/proc/self/fd/N` link, so it
/// carries no `O_NOFOLLOW` (the kernel refuses that flag on the fd
/// link with `ELOOP`) and is bound to the probed identity instead;
/// symlink refusal lives at the `O_PATH` probe. A trailing symlink
/// still refuses.
#[test]
fn learn_file_mark_fd_opens_non_directories_for_marking() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bind-stand-in");
    std::fs::write(&file, "a bound file").unwrap();
    let held = super::open_file_for_mark(&file).expect("a file opens for marking");
    // SAFETY: fcntl on our own live fd.
    let flags = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "F_GETFL reads the file mark fd flags");
    assert_eq!(
        flags & libc::O_ACCMODE,
        libc::O_RDONLY,
        "the file mark fd opens O_RDONLY: {flags}"
    );
    assert_eq!(
        flags & libc::O_PATH,
        0,
        "the file mark fd is never O_PATH: {flags}"
    );
    assert_eq!(
        flags & libc::O_DIRECTORY,
        0,
        "the file mark fd carries no O_DIRECTORY: {flags}"
    );
    assert!(
        flags & libc::O_NONBLOCK != 0,
        "the file mark fd never blocks on a fifo: {flags}"
    );
    // No O_NOFOLLOW on the final handle: it reopens the probed
    // object through its own /proc/self/fd/N link, which leaves no
    // pathname traversal to refuse (and the kernel refuses the flag
    // on that link with ELOOP). The binding is by identity instead:
    // the held fd stats back to the probed file.
    let mut bound: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat on our own live fd.
    assert_eq!(unsafe { libc::fstat(held.as_raw_fd(), &mut bound) }, 0);
    let source = std::fs::metadata(&file).unwrap();
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            (bound.st_dev, bound.st_ino),
            (source.dev(), source.ino()),
            "the file mark fd is the probed object itself"
        );
    }
    // SAFETY: fcntl on our own live fd.
    let fd_flags = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETFD) };
    assert!(
        fd_flags & libc::FD_CLOEXEC != 0,
        "the file mark fd is close-on-exec: {fd_flags}"
    );
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(
        super::open_file_for_mark(&link).is_none(),
        "a symlink is never a mark fd"
    );
}
/// A char-device bind is never opened read-only for marking:
/// opening `/dev/watchdog` arms it, opening a tty can take a
/// controlling terminal. Only regular-file binds mark; any other
/// type is skipped (a fail-closed named gap via the uncovered
/// count, never silent coverage). The readable-open observer proves
/// the refusal happens before the open: removing the pre-open type
/// guard opens `/dev/null` and fails this test. The healthy twin
/// (a regular file) still opens exactly once, as a regular file.
#[test]
fn learn_file_mark_fd_skips_char_devices() {
    let mut device_opens = Vec::new();
    assert!(
        super::open_file_for_mark_with_readable_observer(
            std::path::Path::new("/dev/null"),
            |file_type| device_opens.push(file_type),
        )
        .is_none(),
        "a char-device bind must never open read-only for marking"
    );
    assert!(
        device_opens.is_empty(),
        "a char-device bind must never reach the read-only open: {device_opens:?}"
    );
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bind-stand-in");
    std::fs::write(&file, "a bound file").unwrap();
    let mut regular_opens = Vec::new();
    assert!(
        super::open_file_for_mark_with_readable_observer(&file, |file_type| {
            regular_opens.push(file_type)
        })
        .is_some(),
        "a regular-file bind still marks"
    );
    assert_eq!(
        regular_opens,
        vec![libc::S_IFREG],
        "a regular-file bind opens exactly once, as a regular file: {regular_opens:?}"
    );
}
/// A fifo bind is never opened read-only for marking either: the
/// pre-open type guard refuses it before the open, so no read-only
/// handle is ever created. Removing the guard opens the fifo and
/// fails this test.
#[test]
fn learn_file_mark_fd_skips_fifos() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("bind-fifo");
    let path = std::ffi::CString::new(fifo.to_string_lossy().into_owned()).unwrap();
    // SAFETY: mkfifo on an owned path; mode bits only.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o644) }, 0);
    let mut fifo_opens = Vec::new();
    assert!(
        super::open_file_for_mark_with_readable_observer(&fifo, |file_type| {
            fifo_opens.push(file_type)
        })
        .is_none(),
        "a fifo bind must never open read-only for marking"
    );
    assert!(
        fifo_opens.is_empty(),
        "a fifo bind must never reach the read-only open: {fifo_opens:?}"
    );
}
/// The type-checked descriptor itself is the open path: an ancestor
/// replaced between the probe and the reopen — here renamed away
/// and swapped for a symlink to `/dev`, so the pathname now spells
/// `/dev/null` — must not redirect the handle. The reopen binds to
/// the probed regular file (still returned, same identity): a
/// pathname re-resolution would open the device instead, and its
/// driver side effects would happen before any final fstat refuses it.
/// The readable-open observer proves exactly one regular open happened
/// and no device open did.
#[test]
fn learn_file_mark_fd_survives_ancestor_swap_to_device() {
    use std::os::unix::fs::FileTypeExt as _;
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let ancestor = dir.path().join("real");
    std::fs::create_dir(&ancestor).unwrap();
    // Named so the swapped pathname spells a live device: a
    // pathname re-resolution opens the device here.
    let file = ancestor.join("null");
    std::fs::write(&file, "still the probed file").unwrap();
    let expected = std::fs::metadata(&file).unwrap();
    let moved = dir.path().join("real.moved");
    let mut swap_opens = Vec::new();
    let held = super::open_file_for_mark_with_hooks(
        &file,
        || {
            std::fs::rename(&ancestor, &moved).unwrap();
            std::os::unix::fs::symlink("/dev", &ancestor).unwrap();
        },
        |file_type| swap_opens.push(file_type),
    )
    .expect("the probed file reopens through its own descriptor, not the swapped pathname");
    assert_eq!(
        swap_opens,
        vec![libc::S_IFREG],
        "the swap reopened the probed file once, never the device: {swap_opens:?}"
    );
    assert!(
        std::fs::metadata(&file).is_ok_and(|meta| meta.file_type().is_char_device()),
        "the fixture swapped the pathname onto a live device"
    );
    // SAFETY: fstat on our own held descriptor into a zeroed stat.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::fstat(held.as_raw_fd(), &mut stat) },
        0,
        "fstat reads the held descriptor"
    );
    assert_eq!(
        (stat.st_dev, stat.st_ino),
        (expected.dev(), expected.ino()),
        "the handle is the probed file, not the swapped-in device"
    );
    assert_eq!(
        stat.st_mode & libc::S_IFMT,
        libc::S_IFREG,
        "the handle stayed a regular file across the swap"
    );
}
/// The drain parses the pidfd info record beside the metadata, so the
/// loader is named from a reuse-immune handle, never a bare pid.
#[test]
fn learn_pidfd_info_parses_reuse_immune_handle() {
    let mut buf = vec![0u8; 24 + 8];
    buf[0..4].copy_from_slice(&32u32.to_ne_bytes());
    buf[4] = 3;
    buf[6..8].copy_from_slice(&24u16.to_ne_bytes());
    buf[8..16].copy_from_slice(&0x20u64.to_ne_bytes());
    buf[16..20].copy_from_slice(&7i32.to_ne_bytes());
    buf[20..24].copy_from_slice(&1234i32.to_ne_bytes());
    buf[24] = 4;
    buf[26..28].copy_from_slice(&8u16.to_ne_bytes());
    buf[28..32].copy_from_slice(&9i32.to_ne_bytes());
    let event = super::parse_fanotify_event(&buf).unwrap();
    assert_eq!(event.fd, 7);
    assert_eq!(event.pidfd, Some(9));
    assert!(!event.overflow);
}
/// A drain stuck in a hung mark open (hard NFS, dead FUSE) must not
/// hang the capture end: the join is bounded (~1 s), the thread is
/// detached on timeout, and the loss is reported so the engine
/// files the overflow gap. The hung open is a fake mark opener
/// that never returns, run through the real mark evaluator — the
/// same shape as a drain wedged in its 30 s re-mark. The healthy
/// twin exits promptly with no loss.
#[test]
fn learn_bounded_join_detaches_blocked_drain() {
    super::real_time_limits::ask();
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let visible = vec![visible_mount("/", 51, 8, 1)];
        let _ = super::evaluate_mark_coverage(
            &std::collections::BTreeSet::new(),
            &visible,
            |_| {
                std::thread::sleep(std::time::Duration::from_secs(5));
                unresolved()
            },
            &mut || true,
            None,
        );
        let _ = done_tx.send(());
    });
    let mut learner = super::FileLearner {
        state,
        thread: Some(super::LearnerThread {
            handle,
            done: done_rx,
        }),
        pending: None,
    };
    let start = std::time::Instant::now();
    let lost = learner.shutdown_and_join();
    let elapsed = start.elapsed();
    assert!(lost, "a timed-out join must report loss (overflow gap)");
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "the join must be bounded (~1 s), not wait for the hung thread: {elapsed:?}"
    );
}
/// The healthy twin of the bounded join: a drain that exits on
/// shutdown joins promptly with no loss and no gap.
#[test]
fn learn_bounded_join_healthy_drain_has_no_gap() {
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let worker_state = std::sync::Arc::clone(&state);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        while !worker_state
            .shutdown
            .load(std::sync::atomic::Ordering::Acquire)
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = done_tx.send(());
    });
    let mut learner = super::FileLearner {
        state,
        thread: Some(super::LearnerThread {
            handle,
            done: done_rx,
        }),
        pending: None,
    };
    let start = std::time::Instant::now();
    let lost = learner.shutdown_and_join();
    let elapsed = start.elapsed();
    assert!(!lost, "a healthy join reports no loss");
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "a healthy join is prompt: {elapsed:?}"
    );
}
/// The arming helper is bounded like the end join: blocking work
/// detaches at the bound with `None` (a hung mount cannot wedge
/// the start), quick work returns `Some`. The blocking case would
/// take its full sleep under an unbounded wait, so the elapsed
/// assertion is what proves the bound.
#[test]
fn learn_arming_helper_is_bounded() {
    let bound = std::time::Duration::from_millis(200);
    let start = std::time::Instant::now();
    let blocked: Option<()> = super::run_with_bound("probe-blocked", bound, || {
        std::thread::sleep(std::time::Duration::from_secs(5));
    });
    assert!(blocked.is_none(), "blocking work detaches at the bound");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(3),
        "the arming wait is bounded: {:?}",
        start.elapsed()
    );
    let quick = super::run_with_bound("probe-quick", bound, || 7u32);
    assert_eq!(quick, Some(7), "quick work returns its value");
}
/// A timed-out arming helper is really detached: its native thread
/// must not stay joinable (a forgotten `JoinHandle` leaks the
/// joinable thread resources until process exit). The worker reports
/// its native handle, stays blocked on a release channel past the
/// timeout, and the read-only detach-state probe on the live worker
/// must report detached — never joinable.
#[test]
fn learn_arming_timeout_detaches_the_helper() {
    let (id_tx, id_rx) = std::sync::mpsc::channel::<usize>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let bound = std::time::Duration::from_millis(200);
    let timed_out: Option<()> = super::run_with_bound("probe-detach", bound, move || {
        let _ = id_tx.send(unsafe { libc::pthread_self() as usize });
        let _ = release_rx.recv();
    });
    assert!(timed_out.is_none(), "the blocked helper times out");
    let raw_tid = id_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the worker reports its native handle");
    // SAFETY: the live worker's own id, sent as an integer because a
    // raw `pthread_t` is not `Send` on musl, and cast back only while
    // the worker stays blocked until released below.
    let tid: libc::pthread_t = raw_tid as libc::pthread_t;
    let state = unsafe { detach_state_of(tid) };
    let _ = release_tx.send(());
    assert_eq!(
        state,
        libc::PTHREAD_CREATE_DETACHED,
        "a dropped handle leaves the worker detached (state={state})"
    );
}
/// Live arming-timeout proof (privileged): a mark pass stalled past
/// the worker bound times out, and the timed-out group keeps no
/// filesystem marks — nothing queues behind the detached helper,
/// pins mounts or holds the queue — while the owner's duplicate is
/// closed. The hook marks the scratch filesystem once (proving a
/// mark existed to remove), then stalls; while it is still stalled
/// the owner must already have flushed the mark and closed the
/// duplicate. Run with `sudo -n` (fanotify needs `CAP_SYS_ADMIN`).
#[test]
#[ignore = "needs CAP_SYS_ADMIN fanotify group"]
fn learn_live_arming_timeout_flushes_marks_and_closes_dup() {
    super::real_time_limits::ask();
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let baseline = fanotify_fd_count();
    let group = super::open_learn_group().expect("fanotify group (run as root)");
    let group_fd = group.as_raw_fd();
    let marked = std::sync::Arc::new(AtomicBool::new(false));
    let saw_cancel = std::sync::Arc::new(AtomicBool::new(false));
    let hook_done = std::sync::Arc::new(AtomicBool::new(false));
    let marked_hook = std::sync::Arc::clone(&marked);
    let saw_cancel_hook = std::sync::Arc::clone(&saw_cancel);
    let hook_done_hook = std::sync::Arc::clone(&hook_done);
    let mount = dir.path().to_path_buf();
    let start = std::time::Instant::now();
    let pass = super::arm_with_bound(group, move |group, cancel| {
        let outcome = super::try_mark_filesystem(group, &mount, &[]);
        marked_hook.store(outcome.marked.is_some(), Ordering::Release);
        std::thread::sleep(std::time::Duration::from_secs(5));
        saw_cancel_hook.store(cancel.load(Ordering::Acquire), Ordering::Release);
        hook_done_hook.store(true, Ordering::Release);
        super::MarkPassOutcome {
            covered: std::collections::BTreeSet::new(),
            uncovered: 0,
            attempted: 0,
            spent: false,
            resume_after: None,
            table_gap: false,
        }
    });
    let elapsed = start.elapsed();
    assert!(pass.is_none(), "a stalled arming pass times out");
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "the arming wait stays bounded: {elapsed:?}"
    );
    assert!(
        marked.load(Ordering::Acquire),
        "the hook placed a mark for the timeout to remove"
    );
    assert!(
        !hook_done.load(Ordering::Acquire),
        "the helper is still stalled past the timeout"
    );
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{group_fd}"))
        .expect("fdinfo of the stalled group");
    assert!(
        !fdinfo.lines().any(|line| line.starts_with("fanotify ")
            && (line.contains("sdev:") || line.contains("mnt_id:"))),
        "the timed-out group holds no filesystem marks: {fdinfo}"
    );
    assert_eq!(
        fanotify_fd_count(),
        baseline + 1,
        "only the helper's group stays open while it stalls"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !hook_done.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        hook_done.load(Ordering::Acquire),
        "the stalled helper exits after its sleep"
    );
    assert!(
        saw_cancel.load(Ordering::Acquire),
        "the helper observed the cancel flag"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while fanotify_fd_count() != baseline && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(
        fanotify_fd_count(),
        baseline,
        "the helper's group closes with it: no leaked group"
    );
}
/// The end-join twin: a drain detached at the worker bound is
/// really detached too, not forgotten-but-joinable, while the
/// timeout still reports loss for the overflow gap.
#[test]
fn learn_bounded_join_detaches_the_drain_thread() {
    super::real_time_limits::ask();
    let (id_tx, id_rx) = std::sync::mpsc::channel::<usize>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let _ = id_tx.send(unsafe { libc::pthread_self() as usize });
        let _ = release_rx.recv();
        let _ = done_tx.send(());
    });
    let mut learner = super::FileLearner {
        state,
        thread: Some(super::LearnerThread {
            handle,
            done: done_rx,
        }),
        pending: None,
    };
    let lost = learner.shutdown_and_join();
    assert!(lost, "a timed-out join must report loss (overflow gap)");
    let raw_tid = id_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the drain reports its native handle");
    // SAFETY: the live drain's own id, sent as an integer because a
    // raw `pthread_t` is not `Send` on musl, and cast back only while
    // the drain stays blocked until released below.
    let tid: libc::pthread_t = raw_tid as libc::pthread_t;
    let state = unsafe { detach_state_of(tid) };
    let _ = release_tx.send(());
    assert_eq!(
        state,
        libc::PTHREAD_CREATE_DETACHED,
        "a dropped handle leaves the drain detached (state={state})"
    );
}
/// A send blocked past shutdown gives up but marks the lost tail:
/// the engine files that loss loudly instead of dropping it
/// silently at the boundary.
#[test]
fn learn_blocked_send_marks_lost_tail_at_shutdown() {
    use std::sync::atomic::Ordering;
    super::real_time_limits::ask();
    let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(0);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    // Rendezvous channel with no receiver progress: the first send
    // would block forever, so shut down first and show the send
    // gives up fast with the tail marked.
    state.shutdown.store(true, Ordering::Release);
    let file = std::fs::File::open("/bin/sh").unwrap();
    let ok = super::send_learn(
        &tx,
        &state,
        super::LearnMsg::Candidate(super::LearnedCandidate {
            file,
            stamp: scopekit_identity::Stamp::joined(
                1,
                scopekit_identity::file::change::Pin::from_parts(2, 0, (0, 0)),
            ),
            display_path: "/bin/sh".to_string(),
            changed_copy: false,
            brought_by: None,
            loader_exe: None,
            loader_unknown_reason: Some(super::LOADER_EXE_UNREADABLE_REASON),
            loader_pid: None,
            run_learned: false,
            proving_retained: false,
        }),
    );
    assert!(!ok);
    assert!(state.lost_tail.load(Ordering::Acquire));
}
/// The tail deadline anchors to the recorded stop, not to when the
/// drain notices it: with the stop a second in the past and bytes
/// still queued, the tail gives up at once instead of draining
/// under a fresh bound that would overrun the join. (Unprivileged:
/// a pipe stands in for the group for the queued-bytes snapshot.)
#[test]
fn learn_tail_deadline_anchors_to_the_stop_instant() {
    use std::os::unix::io::FromRawFd;
    super::real_time_limits::ask();
    // SAFETY: libc pipe into a live array; checked before use.
    let fds = crate::test_support::cloexec_pipe();
    // SAFETY: fresh owned fds from the pipe above.
    let reader = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let writer = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    let payload = [7u8; 128];
    // SAFETY: libc write of a live buffer to the pipe.
    let written = unsafe {
        libc::write(
            writer.as_raw_fd(),
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
        )
    };
    assert_eq!(written, payload.len() as libc::ssize_t);
    let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    *state.stop.lock().unwrap() =
        Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
    let mut ctx = super::DrainCtx {
        group: reader.as_raw_fd(),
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
    let mut buf = vec![0u8; 64 * 1024];
    assert!(
        !super::drain_final_tail(reader.as_raw_fd(), &mut ctx, &mut buf),
        "a tail past the stop-anchored deadline gives up without deciding"
    );
    assert_eq!(ctx.stats.events, 0, "nothing is decided past the deadline");
}
/// A tail read error is counted and filed, like a live-loop one:
/// the failed read's head event is unproven, so it counts as
/// unreadable plus the shared read-error loss counter and files
/// the lost tail — and the tail still continues with the rest of
/// the snapshot instead of abandoning it. (Unprivileged: the read
/// is injected; the pipe only provides the snapshot.)
#[test]
fn learn_tail_read_error_is_counted_and_filed() {
    use std::os::unix::io::FromRawFd;
    use std::sync::atomic::Ordering;
    // SAFETY: libc pipe into a live array; checked before use.
    let fds = crate::test_support::cloexec_pipe();
    // SAFETY: fresh owned fds from the pipe above.
    let reader = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let writer = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    // One event owed: the failed head is consumed and accounted, so
    // the tail finishes without needing another read.
    let payload = [7u8; 24];
    // SAFETY: libc write of a live buffer to the pipe.
    let written = unsafe {
        libc::write(
            writer.as_raw_fd(),
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
        )
    };
    assert_eq!(written, payload.len() as libc::ssize_t);
    let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: reader.as_raw_fd(),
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
    let mut buf = vec![0u8; 64 * 1024];
    let mut calls = 0;
    let done = super::drain_final_tail_with(reader.as_raw_fd(), &mut ctx, &mut buf, |_, _| {
        calls += 1;
        // SAFETY: test-only errno for the injected error.
        unsafe {
            *libc::__errno_location() = if calls == 1 { libc::EIO } else { libc::EAGAIN };
        }
        -1
    });
    assert!(done, "the tail continues past a read error");
    assert_eq!(ctx.stats.unreadable, 1, "the error is counted once");
    assert_eq!(
        state.loss_read_error.load(Ordering::Acquire),
        1,
        "the error attributes to the read-error counter"
    );
    assert!(
        state.lost_tail.load(Ordering::Acquire),
        "an unproven head event files the lost tail"
    );
}
/// Group reads mean one thing in the live loop and the tail —
/// both loops classify through the same function: data to decide,
/// an empty queue (`EAGAIN` or zero), an interrupted call to retry,
/// a device-node miss counted as unreadable without filing
/// (`EBUSY`/`ENXIO`/`ENODEV`), or a filed error. (Unprivileged: pure
/// over injected errno.)
#[test]
fn learn_group_read_errors_classify_once_for_both_loops() {
    use super::GroupReadOutcome;
    assert_eq!(super::classify_group_read(32), GroupReadOutcome::Data(32));
    assert_eq!(super::classify_group_read(0), GroupReadOutcome::Empty);
    for (errno, want, why) in [
        (
            libc::EINTR,
            GroupReadOutcome::Interrupted,
            "interrupted retries",
        ),
        (
            libc::EAGAIN,
            GroupReadOutcome::Empty,
            "EAGAIN is an empty queue",
        ),
        (
            libc::EBUSY,
            GroupReadOutcome::Unreadable,
            "a busy single-open device is unreadable, not loss",
        ),
        (
            libc::ENXIO,
            GroupReadOutcome::Unreadable,
            "a vanished device address is unreadable, not loss",
        ),
        (
            libc::ENODEV,
            GroupReadOutcome::Unreadable,
            "a vanished device is unreadable, not loss",
        ),
        (
            libc::EACCES,
            GroupReadOutcome::Failed,
            "permission errors are filed",
        ),
        (
            libc::EMFILE,
            GroupReadOutcome::Failed,
            "fd exhaustion is filed",
        ),
        (
            libc::ENFILE,
            GroupReadOutcome::Failed,
            "system fd exhaustion is filed",
        ),
        (libc::EIO, GroupReadOutcome::Failed, "I/O errors are filed"),
        (libc::EBADF, GroupReadOutcome::Failed, "bad fds are filed"),
    ] {
        // SAFETY: test-only errno for the injected failure.
        unsafe {
            *libc::__errno_location() = errno;
        }
        assert_eq!(super::classify_group_read(-1), want, "{why}");
    }
}
/// An unparseable record in a read buffer counts as `other` and
/// files the lost tail, while the parsed prefix still stands: the
/// drain continues with the rest. (Unprivileged: synthetic bytes,
/// no group.)
#[test]
fn learn_parse_error_is_counted_as_other_and_filed() {
    use std::sync::atomic::Ordering;
    let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: -1,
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
    let mut buf = Vec::from(synthetic_open_record());
    buf.extend_from_slice(b"garbage!");
    let (cont, parsed) = ctx.process_read(&buf, super::SendWindow::Live);
    assert!(cont, "a parse error never abandons the drain");
    assert_eq!(parsed, 1, "the parsed prefix still stands");
    assert_eq!(
        state.loss_other.load(Ordering::Acquire),
        1,
        "the parse error attributes to other"
    );
    assert!(
        state.lost_tail.load(Ordering::Acquire),
        "an unparseable record files the lost tail"
    );
}

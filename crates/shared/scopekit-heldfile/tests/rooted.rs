//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Rooted/host open parity. The in-tree rooted opens are `pub(crate)` in
//! the application crate, so no direct differential call is possible
//! (depending on the app from a shared crate would also be circular).
//! Instead this file checks the port against a recorded corpus: every
//! row quotes the in-tree reason string with its source
//! (`src/process/view_filesystem.rs` at base `85a4fb307`) plus the typed
//! expectation, and every success is additionally verified against
//! kernel ground truth (bytes from `std::fs::read`, identities from
//! `fstat`). The syscall shape is the same `openat2` confinement, so
//! the kernel is the ultimate oracle for the confinement rows.

use scopekit_heldfile as held;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

fn lane_tempdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "scopekit-heldfile-rooted-{}-{name}",
        std::process::id()
    ));
    // Fresh start: a stale same-name dir (pid reuse, previous
    // run) must never poison fixtures or block on a stale FIFO.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct RootTree {
    lane: PathBuf,
    root: PathBuf,
    handle: std::fs::File,
}

/// A fixture root plus a hostile outside: symlinks that try to leave the
/// root, and host markers whose bytes must never come back.
fn root_tree(name: &str) -> RootTree {
    let lane = lane_tempdir(name);
    let outside = lane.join("OUTSIDE.txt");
    std::fs::write(&outside, b"HOST BYTES - MUST NEVER LEAK").unwrap();
    let root = lane.join("root");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("regular.txt"), b"rooted bytes").unwrap();
    std::fs::write(root.join("sub").join("nested.txt"), b"nested").unwrap();
    // Absolute link to a host file that really exists: confinement must
    // refuse it (missing inside the root), never leak its bytes.
    std::os::unix::fs::symlink(&outside, root.join("abslink")).unwrap();
    std::os::unix::fs::symlink("../OUTSIDE.txt", root.join("dotslink")).unwrap();
    std::os::unix::fs::symlink("reloop-b", root.join("reloop-a")).unwrap();
    std::os::unix::fs::symlink("reloop-a", root.join("reloop-b")).unwrap();
    std::os::unix::fs::symlink("selflink", root.join("selflink")).unwrap();
    std::os::unix::fs::symlink("sub", root.join("dirlink")).unwrap();
    let handle = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(&root)
        .unwrap();
    RootTree { lane, root, handle }
}

fn read_via(file: &std::fs::File) -> String {
    let mut file = file;
    let mut body = String::new();
    std::io::Read::read_to_string(&mut file, &mut body).unwrap();
    body
}

fn rooted(error: held::HeldError) -> held::RootedOpenError {
    match error {
        held::HeldError::Rooted(error) => error,
        other => panic!("rooted error expected, got {other:?}"),
    }
}

/// Recorded in-tree target-root reasons (`pin_rooted_regular_detailed`,
/// `view_filesystem.rs:1126-1215`): scenario, quoted reason, typed kind,
/// resolution errno, open errno.
type TargetRecord = (
    &'static str,
    &'static str,
    held::RootedOpenKind,
    Option<i32>,
    Option<i32>,
);

const TARGET_RECORDS: &[TargetRecord] = &[
    (
        "relative",
        "target-root object requires an absolute path without parent traversal",
        held::RootedOpenKind::Precondition,
        None,
        None,
    ),
    (
        "/../outside",
        "target-root object requires an absolute path without parent traversal",
        held::RootedOpenKind::Precondition,
        None,
        None,
    ),
    (
        "/owned/../../outside",
        "target-root object requires an absolute path without parent traversal",
        held::RootedOpenKind::Precondition,
        None,
        None,
    ),
    (
        "/definitely/not/here",
        "opening object within retained target root: No such file or directory (os error 2)",
        held::RootedOpenKind::Resolve,
        Some(libc::ENOENT),
        Some(libc::ENOENT),
    ),
    (
        "/pipe",
        "target-root object is not a regular file",
        held::RootedOpenKind::NotRegular,
        None,
        None,
    ),
    (
        "/sub",
        "target-root object is not a regular file",
        held::RootedOpenKind::NotRegular,
        None,
        None,
    ),
    (
        "/selflink",
        "opening object within retained target root: Too many levels of symbolic links (os error 40)",
        held::RootedOpenKind::Resolve,
        Some(libc::ELOOP),
        Some(libc::ELOOP),
    ),
];

/// Recorded in-tree host reasons (`open_host_regular`,
/// `view_filesystem.rs:1048-1091`).
const HOST_RECORDS: &[(&str, &str, held::RootedOpenKind)] = &[
    (
        "relative",
        "host-root object requires an absolute path without parent traversal",
        held::RootedOpenKind::Precondition,
    ),
    (
        "/../outside",
        "host-root object requires an absolute path without parent traversal",
        held::RootedOpenKind::Precondition,
    ),
];

#[test]
fn recorded_target_reasons_match_in_tree_verbatim() {
    let tree = root_tree("target-records");
    let fifo = tree.root.join("pipe");
    assert_eq!(
        unsafe {
            libc::mkfifo(
                std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
                    .unwrap()
                    .as_ptr(),
                0o600,
            )
        },
        0
    );
    for (path, reason, kind, resolution, errno) in TARGET_RECORDS {
        let error = held::open_rooted(&tree.handle, Path::new(path)).unwrap_err();
        let error = rooted(error);
        assert_eq!(error.reason(), *reason, "reason for {path}");
        assert_eq!(format!("{error}"), *reason, "Display for {path}");
        assert_eq!(error.kind(), *kind, "kind for {path}");
        assert_eq!(
            error.resolution_errno(),
            *resolution,
            "resolution for {path}"
        );
        assert_eq!(error.errno(), *errno, "errno for {path}");
    }
}

#[test]
fn recorded_host_reasons_match_in_tree_verbatim() {
    for (path, reason, kind) in HOST_RECORDS {
        let error = held::open_host_regular(Path::new(path)).unwrap_err();
        let error = rooted(error);
        assert_eq!(error.reason(), *reason, "reason for {path}");
        assert_eq!(error.kind(), *kind, "kind for {path}");
        // Reason-only shape: a host failure never carries errnos.
        assert_eq!(error.resolution_errno(), None);
        assert_eq!(error.errno(), None);
    }
    let missing = Path::new("/private/definitely-missing-scopekit-heldfile-host");
    let error = rooted(held::open_host_regular(missing).unwrap_err());
    assert_eq!(
        error.reason(),
        format!(
            "open failed: {}",
            std::io::Error::from_raw_os_error(libc::ENOENT)
        )
    );
    assert_eq!(error.kind(), held::RootedOpenKind::Resolve);
    assert_eq!(error.resolution_errno(), None);
    assert_eq!(error.errno(), None);
}

#[test]
fn absolute_symlink_resolves_inside_the_root_never_the_host() {
    let tree = root_tree("abslink");
    // The link target exists on the host but not in the root: under
    // RESOLVE_IN_ROOT the absolute target resolves inside the root, so
    // the open misses there instead of leaking host bytes.
    let error = rooted(held::open_rooted(&tree.handle, Path::new("/abslink")).unwrap_err());
    assert_eq!(error.kind(), held::RootedOpenKind::Resolve);
    assert_eq!(error.resolution_errno(), Some(libc::ENOENT));
    // Chroot semantics: the FULL absolute path resolves under the root,
    // so shadowing that same absolute path inside the root serves root
    // bytes while the host file keeps its own.
    let outside = tree.lane.join("OUTSIDE.txt");
    let inner = tree.root.join(outside.strip_prefix("/").unwrap());
    std::fs::create_dir_all(inner.parent().unwrap()).unwrap();
    std::fs::write(&inner, b"ROOT BYTES").unwrap();
    let file = held::open_rooted(&tree.handle, Path::new("/abslink")).unwrap();
    assert_eq!(read_via(&file), "ROOT BYTES");
    assert_eq!(std::fs::read(&inner).unwrap(), b"ROOT BYTES");
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        b"HOST BYTES - MUST NEVER LEAK"
    );
}

#[test]
fn rooted_pin_refuses_magic_links_inside_the_root() {
    // A magic link under a held host root: RESOLVE_NO_MAGICLINKS must
    // refuse with ELOOP instead of following it. Dropping the flag
    // opens the target (see M65), so IN_ROOT alone does not save this.
    let dir = lane_tempdir("magic-root");
    let target = dir.join("target.txt");
    std::fs::write(&target, b"reachable").unwrap();
    let held = std::fs::File::open(&target).unwrap();
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open("/")
        .unwrap();
    let magic = format!("/proc/self/fd/{}", held.as_raw_fd());
    let error = rooted(held::pin_rooted_regular(&root, Path::new(&magic)).unwrap_err());
    assert_eq!(error.kind(), held::RootedOpenKind::Resolve);
    assert_eq!(
        error.reason(),
        format!(
            "opening object within retained target root: {}",
            std::io::Error::from_raw_os_error(libc::ELOOP)
        )
    );
    assert_eq!(error.resolution_errno(), Some(libc::ELOOP));
    assert_eq!(error.errno(), Some(libc::ELOOP));
}

#[test]
fn dotdot_symlink_cannot_escape_the_root() {
    let tree = root_tree("dotslink");
    // `../OUTSIDE.txt` from the root cannot climb above the root: it
    // resolves to <root>/OUTSIDE.txt, which is missing here.
    let error = rooted(held::open_rooted(&tree.handle, Path::new("/dotslink")).unwrap_err());
    assert_eq!(error.resolution_errno(), Some(libc::ENOENT));
    std::fs::write(tree.root.join("OUTSIDE.txt"), b"ROOT BYTES").unwrap();
    let file = held::open_rooted(&tree.handle, Path::new("/dotslink")).unwrap();
    assert_eq!(read_via(&file), "ROOT BYTES");
}

#[test]
fn symlink_loop_refuses_eloop_and_authorizes_the_fallback_gate() {
    let tree = root_tree("eloop");
    for link in ["/reloop-a", "/selflink"] {
        let error = rooted(held::open_rooted(&tree.handle, Path::new(link)).unwrap_err());
        assert_eq!(error.kind(), held::RootedOpenKind::Resolve);
        assert_eq!(error.resolution_errno(), Some(libc::ELOOP));
        assert_eq!(error.errno(), Some(libc::ELOOP));
        assert!(held::is_resolution_errno(error.resolution_errno().unwrap()));
    }
}

#[test]
fn magic_link_is_refused_on_the_host_open_never_followed() {
    let held_null = std::fs::File::open("/dev/null").unwrap();
    let magic = format!("/proc/self/fd/{}", held_null.as_raw_fd());
    let error = rooted(held::open_host_regular(Path::new(&magic)).unwrap_err());
    assert_eq!(error.kind(), held::RootedOpenKind::Resolve);
    assert_eq!(
        error.reason(),
        format!(
            "open failed: {}",
            std::io::Error::from_raw_os_error(libc::ELOOP)
        ),
        "RESOLVE_NO_MAGICLINKS must refuse with ELOOP"
    );
    assert!(
        !error.reason().contains("not a regular file"),
        "the link must not be followed: {}",
        error.reason()
    );
    // The same absolute path under a held root is root-relative, so it
    // misses inside the root instead of reaching the host fd table.
    let tree = root_tree("magic-rooted");
    let error = rooted(held::open_rooted(&tree.handle, Path::new(&magic)).unwrap_err());
    assert_eq!(error.resolution_errno(), Some(libc::ENOENT));
}

#[test]
fn rooted_fifo_is_rejected_without_a_readable_open() {
    let tree = root_tree("fifo-watch");
    let fifo = tree.root.join("pipe");
    let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: internally owned path and ordinary user-only FIFO mode.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    // SAFETY: inotify returns a new owned fd, no target opens occur.
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(fd >= 0);
    let mut watcher = std::fs::File::from(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });
    // SAFETY: live inotify fd, owned path, finite event mask.
    assert!(
        unsafe { libc::inotify_add_watch(watcher.as_raw_fd(), path.as_ptr(), libc::IN_OPEN) } >= 0
    );
    let error = rooted(held::open_rooted(&tree.handle, Path::new("/pipe")).unwrap_err());
    assert_eq!(error.reason(), "target-root object is not a regular file");
    let mut events = [0u8; 512];
    let read = std::io::Read::read(&mut watcher, &mut events);
    assert!(
        matches!(read, Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "O_PATH rejection must not invoke a readable FIFO open: {read:?}"
    );
    // Positive control: a real nonblocking open fires the watch, proving
    // the negative result above comes from the absence of opens.
    let probe = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .unwrap();
    drop(probe);
    let mut events = [0u8; 512];
    let read = std::io::Read::read(&mut watcher, &mut events).unwrap();
    assert!(read > 0, "the watch must fire on a real open");
}

/// A live fd the `/proc/self/fd` reopen deterministically refuses: a
/// socket cannot be reopened by path (ENXIO), so the shared reopen
/// fails without touching any real file.
fn unreopenable_fd() -> std::fs::File {
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "socket() for the unreopenable-fd fixture");
    // SAFETY: socket() returned a newly owned descriptor.
    unsafe { std::fs::File::from_raw_fd(fd) }
}

#[test]
fn host_nul_byte_fails_the_name_before_the_kernel() {
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/bad-\x00-name"));
    let error = rooted(held::open_host_regular(path).unwrap_err());
    assert_eq!(error.kind(), held::RootedOpenKind::InvalidName);
    // The full path (not stripped) puts the NUL at index 5.
    assert_eq!(
        error.reason(),
        "nul byte found in provided data at position: 5"
    );
    assert_eq!(error.resolution_errno(), None);
    assert_eq!(error.errno(), None);
}

#[test]
fn reopen_failure_keeps_each_path_own_reason() {
    let pin = unreopenable_fd();
    let expected = std::io::Error::from_raw_os_error(libc::ENXIO).to_string();
    let error = rooted(held::reopen_pinned_regular(&pin).unwrap_err());
    assert_eq!(error.kind(), held::RootedOpenKind::PinnedReopen);
    assert_eq!(
        error.reason(),
        format!("opening pinned target-root regular file: {expected}")
    );
    assert_eq!(error.errno(), None);
    assert_eq!(error.resolution_errno(), None);
}

#[test]
fn rooted_successes_match_kernel_ground_truth() {
    use std::os::unix::fs::MetadataExt as _;

    let tree = root_tree("ground-truth");
    for (path, expect) in [
        ("/regular.txt", "rooted bytes"),
        ("/sub/nested.txt", "nested"),
    ] {
        let file = held::open_rooted(&tree.handle, Path::new(path)).unwrap();
        let disk = std::fs::read(tree.root.join(path.trim_start_matches('/'))).unwrap();
        let body = read_via(&file);
        assert_eq!(body.as_bytes(), disk.as_slice());
        assert_eq!(body, expect);
        let (actual, truth) = (
            file.metadata().unwrap(),
            std::fs::metadata(tree.root.join(path.trim_start_matches('/'))).unwrap(),
        );
        assert_eq!((actual.dev(), actual.ino()), (truth.dev(), truth.ino()));
    }
    // A symlink to a directory refuses as non-regular (it resolves, then
    // the type check refuses).
    let error = rooted(held::open_rooted(&tree.handle, Path::new("/dirlink")).unwrap_err());
    assert_eq!(error.reason(), "target-root object is not a regular file");
}

#[test]
fn host_open_matches_kernel_ground_truth() {
    let path = "/bin/sh";
    let file = held::open_host_regular(Path::new(path)).unwrap();
    let disk = std::fs::read(path).unwrap();
    let mut body = Vec::new();
    std::io::Read::read_to_end(&mut &file, &mut body).unwrap();
    assert_eq!(body, disk);
    let exe = std::env::current_exe().unwrap();
    let file = held::open_host_regular(&exe).unwrap();
    assert_eq!(
        file.metadata().unwrap().len(),
        std::fs::metadata(&exe).unwrap().len()
    );
}

#[test]
fn rooted_sparse_object_opens_past_any_size_gate() {
    let tree = root_tree("sparse");
    let large = tree.root.join("large-sparse-object");
    std::fs::File::create(&large)
        .unwrap()
        .set_len(600 * 1024 * 1024)
        .unwrap();
    let opened = held::open_rooted(&tree.handle, Path::new("/large-sparse-object")).unwrap();
    assert_eq!(opened.metadata().unwrap().len(), 600 * 1024 * 1024);
}

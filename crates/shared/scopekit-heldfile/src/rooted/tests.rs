//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-heldfile/src/rooted.rs
use super::*;
use crate::HeldError;
use std::os::unix::fs::OpenOptionsExt as _;

fn lane_tempdir(name: &str) -> std::path::PathBuf {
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

/// A held root directory fd over a populated fixture tree.
fn fixture_root(name: &str) -> (std::path::PathBuf, std::fs::File) {
    let dir = lane_tempdir(name);
    std::fs::write(dir.join("regular.txt"), b"rooted bytes").unwrap();
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("nested.txt"), b"nested").unwrap();
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(&dir)
        .unwrap();
    (dir, root)
}

#[test]
fn precondition_needs_absolute_paths_without_parent_traversal() {
    for bad in [
        "relative",
        "sub/file",
        "/../outside",
        "/owned/../../outside",
        "/..",
        "/sub/../escape",
    ] {
        assert!(
            path_needs_absolute_no_traversal(Path::new(bad)),
            "{bad} must be refused"
        );
    }
    for good in ["/", "/file", "/sub/nested", "/with space/x"] {
        assert!(
            !path_needs_absolute_no_traversal(Path::new(good)),
            "{good} must pass the precondition"
        );
    }
}

#[test]
fn resolve_flags_match_the_in_tree_literals() {
    // The in-tree pins spell these as 0x10 | 0x02 and 0x02 with
    // comments; the port uses the libc names for the same values.
    assert_eq!(libc::RESOLVE_IN_ROOT, 0x10);
    assert_eq!(libc::RESOLVE_NO_MAGICLINKS, 0x02);
}

#[test]
fn open_rooted_serves_regular_files_by_root_relative_path() {
    let (_dir, root) = fixture_root("basic");
    let file = open_rooted(&root, Path::new("/regular.txt")).unwrap();
    let mut body = String::new();
    std::io::Read::read_to_string(&mut &file, &mut body).unwrap();
    assert_eq!(body, "rooted bytes");
    let nested = open_rooted(&root, Path::new("/sub/nested.txt")).unwrap();
    let mut body = String::new();
    std::io::Read::read_to_string(&mut &nested, &mut body).unwrap();
    assert_eq!(body, "nested");
}

#[test]
fn open_rooted_precondition_carries_no_resolution_errno() {
    let (_dir, root) = fixture_root("precondition");
    for bad in ["relative", "/../outside", "/owned/../../outside"] {
        let error = open_rooted(&root, Path::new(bad)).unwrap_err();
        let HeldError::Rooted(error) = &error else {
            panic!("rooted kind for {bad}: {error:?}");
        };
        assert_eq!(error.kind(), RootedOpenKind::Precondition);
        assert_eq!(
            error.reason(),
            "target-root object requires an absolute path without parent traversal"
        );
        assert_eq!(error.resolution_errno(), None);
        assert_eq!(error.errno(), None);
    }
}

#[test]
fn open_rooted_missing_path_reports_the_resolution_errno() {
    let (_dir, root) = fixture_root("missing");
    let error = open_rooted(&root, Path::new("/definitely/not/here")).unwrap_err();
    let HeldError::Rooted(error) = &error else {
        panic!("rooted kind: {error:?}");
    };
    assert_eq!(error.kind(), RootedOpenKind::Resolve);
    assert_eq!(
        error.reason(),
        format!(
            "opening object within retained target root: {}",
            std::io::Error::from_raw_os_error(libc::ENOENT)
        )
    );
    assert_eq!(error.resolution_errno(), Some(libc::ENOENT));
    assert_eq!(error.errno(), Some(libc::ENOENT));
}

fn assert_not_regular(error: &crate::HeldError, what: &str) {
    let HeldError::Rooted(error) = error else {
        panic!("rooted kind for {what}: {error:?}");
    };
    assert_eq!(error.kind(), RootedOpenKind::NotRegular);
    assert_eq!(error.reason(), "target-root object is not a regular file");
    assert_eq!(error.resolution_errno(), None);
    assert_eq!(error.errno(), None);
}

/// Split from the directory case below: a flipped type check hangs
/// on the FIFO reopen, so the directory twin carries the fast kill.
#[test]
fn open_rooted_refuses_fifo_without_readable_open_side_effects() {
    let (dir, root) = fixture_root("non-regular-fifo");
    let fifo = dir.join("pipe");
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
    let error = open_rooted(&root, Path::new("/pipe")).unwrap_err();
    assert_not_regular(&error, "fifo");
}

#[test]
fn open_rooted_refuses_directory() {
    let (_dir, root) = fixture_root("non-regular-dir");
    let error = open_rooted(&root, Path::new("/sub")).unwrap_err();
    assert_not_regular(&error, "directory");
}

#[test]
fn rooted_pin_is_cloexec() {
    use std::os::fd::AsRawFd as _;

    // The raw openat2 pin has no std wrapper adding CLOEXEC for it:
    // the flag must be there explicitly.
    let (_dir, root) = fixture_root("pin-flags");
    let pinned = pin_rooted_regular(&root, Path::new("/regular.txt")).unwrap();
    let flags = unsafe { libc::fcntl(pinned.as_raw_fd(), libc::F_GETFD) };
    assert_ne!(flags, -1);
    assert_ne!(
        flags & libc::FD_CLOEXEC,
        0,
        "the pin must stay close-on-exec"
    );
}

#[test]
fn open_rooted_nul_byte_fails_the_name_before_the_kernel() {
    use std::os::unix::ffi::OsStrExt as _;

    let (_dir, root) = fixture_root("nul");
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/bad-\x00-name"));
    let error = open_rooted(&root, path).unwrap_err();
    let HeldError::Rooted(error) = &error else {
        panic!("rooted kind: {error:?}");
    };
    assert_eq!(error.kind(), RootedOpenKind::InvalidName);
    // The std CString error, verbatim (position included since the
    // message change; the stripped name puts the NUL at index 4).
    assert_eq!(
        error.reason(),
        "nul byte found in provided data at position: 4"
    );
}

#[test]
fn pin_then_replace_keeps_the_pinned_inode() {
    use std::os::unix::fs::MetadataExt as _;

    let (dir, root) = fixture_root("replace");
    let regular = dir.join("regular.txt");
    let alias = dir.join("alias.txt");
    // Relative: an absolute target would resolve inside the held
    // root (confinement) instead of at this absolute path.
    std::os::unix::fs::symlink("regular.txt", &alias).unwrap();
    // An ordinary in-root symlink opens through the pin.
    let via_alias = open_rooted(&root, Path::new("/alias.txt")).unwrap();
    assert_eq!(
        via_alias.metadata().unwrap().ino(),
        std::fs::metadata(&regular).unwrap().ino()
    );
    // Pin, then replace the pathname with a FIFO: the held pin still
    // reopens the original inode and its bytes.
    let pinned = pin_rooted_regular(&root, Path::new("/alias.txt")).unwrap();
    let held = pinned.metadata().unwrap();
    std::fs::rename(&regular, dir.join("regular-held.txt")).unwrap();
    assert_eq!(
        unsafe {
            libc::mkfifo(
                std::ffi::CString::new(regular.as_os_str().as_encoded_bytes())
                    .unwrap()
                    .as_ptr(),
                0o600,
            )
        },
        0
    );
    let file = reopen_pinned_regular(&pinned).unwrap();
    let actual = file.metadata().unwrap();
    assert_eq!((actual.dev(), actual.ino()), (held.dev(), held.ino()));
    let mut body = String::new();
    std::io::Read::read_to_string(&mut &file, &mut body).unwrap();
    assert_eq!(body, "rooted bytes");
    // A fresh open after the replacement refuses the FIFO.
    assert_eq!(
        open_rooted(&root, Path::new("/alias.txt"))
            .unwrap_err()
            .reason(),
        "target-root object is not a regular file"
    );
}

#[test]
fn open_host_regular_opens_plain_files_and_refuses_traversal() {
    let exe = std::env::current_exe().unwrap();
    let file = open_host_regular(&exe).expect("an ordinary host file opens");
    // Readable, not a bare pin: an O_PATH fd would fail this read.
    let mut body = Vec::new();
    std::io::Read::read_to_end(&mut &file, &mut body).unwrap();
    assert_eq!(body, std::fs::read(&exe).unwrap());
    open_host_regular(Path::new("/bin/sh")).expect("a small host file opens");
    for bad in ["relative", "/../outside", "/owned/../../outside"] {
        let error = open_host_regular(Path::new(bad)).unwrap_err();
        let HeldError::Rooted(error) = &error else {
            panic!("rooted kind for {bad}: {error:?}");
        };
        assert_eq!(error.kind(), RootedOpenKind::Precondition);
        assert_eq!(
            error.reason(),
            "host-root object requires an absolute path without parent traversal"
        );
        assert_eq!(error.resolution_errno(), None);
        assert_eq!(error.errno(), None);
    }
}

fn assert_host_not_regular(error: &crate::HeldError, what: &str) {
    let HeldError::Rooted(error) = error else {
        panic!("rooted kind for host {what}: {error:?}");
    };
    assert_eq!(error.kind(), RootedOpenKind::NotRegular);
    assert_eq!(error.reason(), "not a regular file");
    assert_eq!(error.resolution_errno(), None);
    assert_eq!(error.errno(), None);
}

/// Split from the directory case below (see the rooted twins): the
/// FIFO twin hangs if the type check is flipped; the directory twin
/// carries the fast kill.
#[test]
fn open_host_regular_refuses_fifo() {
    let dir = lane_tempdir("host-non-regular-fifo");
    let fifo = dir.join("pipe");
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
    let error = open_host_regular(&fifo).unwrap_err();
    assert_host_not_regular(&error, "fifo");
}

#[test]
fn open_host_regular_refuses_directory() {
    let dir = lane_tempdir("host-non-regular-dir");
    let error = open_host_regular(&dir).unwrap_err();
    assert_host_not_regular(&error, "directory");
}

#[test]
fn open_host_regular_failure_is_reason_only_like_in_tree() {
    // The in-tree host open returns a bare String: no errno is
    // preserved and no fallback is ever authorized, even for a
    // resolution-shaped failure. The typed port keeps that shape.
    let missing = Path::new("/private/definitely-missing-scopekit-heldfile-host");
    let error = open_host_regular(missing).unwrap_err();
    let HeldError::Rooted(error) = &error else {
        panic!("rooted kind: {error:?}");
    };
    assert_eq!(error.kind(), RootedOpenKind::Resolve);
    assert_eq!(
        error.reason(),
        format!(
            "open failed: {}",
            std::io::Error::from_raw_os_error(libc::ENOENT)
        )
    );
    assert_eq!(error.resolution_errno(), None);
    assert_eq!(error.errno(), None);
}

#[test]
fn resolution_errno_set_matches_the_in_tree_gate() {
    for errno in [libc::ENOENT, libc::ENOTDIR, libc::EXDEV, libc::ELOOP] {
        assert!(
            is_resolution_errno(errno),
            "errno {errno} must allow the fallback"
        );
    }
    for errno in [
        libc::EACCES,
        libc::EPERM,
        libc::EINVAL,
        libc::ENOMEM,
        libc::EBUSY,
    ] {
        assert!(
            !is_resolution_errno(errno),
            "errno {errno} must never reach the host"
        );
    }
}

#[test]
fn host_fallback_gate_needs_a_foreign_root_in_a_shared_namespace() {
    let home = (1u64, 2u64);
    let away = (3u64, 4u64);
    let ns_a = NamespaceId(5, 6);
    let ns_b = NamespaceId(7, 8);
    assert!(host_fallback_allowed(away, home, ns_a, ns_a));
    assert!(!host_fallback_allowed(home, home, ns_a, ns_a));
    assert!(!host_fallback_allowed(away, home, ns_a, ns_b));
    assert!(!host_fallback_allowed(home, home, ns_a, ns_b));
}

fn gated_fallback_fixture() -> (RootedOpenError, RootedOpenError, RootedOpenError) {
    let resolution = rooted_error(
        RootedOpenKind::Resolve,
        "opening object within retained target root: No such file or directory (os error 2)".into(),
        Some(libc::ENOENT),
        Some(libc::ENOENT),
    );
    let refused = rooted_error(
        RootedOpenKind::NotRegular,
        "target-root object is not a regular file".into(),
        None,
        None,
    );
    let denied = rooted_error(
        RootedOpenKind::Resolve,
        "opening object within retained target root: Permission denied (os error 13)".into(),
        Some(libc::EACCES),
        Some(libc::EACCES),
    );
    (resolution, refused, denied)
}

#[test]
fn fallback_allowed_needs_a_resolution_failure_in_a_gated_view() {
    let home = (1u64, 2u64);
    let away = (3u64, 4u64);
    let ns_a = NamespaceId(5, 6);
    let ns_b = NamespaceId(7, 8);
    let (resolution, refused, denied) = gated_fallback_fixture();
    assert!(fallback_allowed(
        &resolution,
        Some(away),
        Some(home),
        ns_a,
        Some(ns_a)
    ));
    assert!(!fallback_allowed(
        &refused,
        Some(away),
        Some(home),
        ns_a,
        Some(ns_a)
    ));
    assert!(!fallback_allowed(
        &denied,
        Some(away),
        Some(home),
        ns_a,
        Some(ns_a)
    ));
    assert!(!fallback_allowed(
        &resolution,
        Some(home),
        Some(home),
        ns_a,
        Some(ns_a)
    ));
    assert!(!fallback_allowed(
        &resolution,
        Some(away),
        Some(home),
        ns_a,
        Some(ns_b)
    ));
    assert!(!fallback_allowed(
        &resolution,
        None,
        Some(home),
        ns_a,
        Some(ns_a)
    ));
    assert!(!fallback_allowed(
        &resolution,
        Some(away),
        None,
        ns_a,
        Some(ns_a)
    ));
    assert!(!fallback_allowed(
        &resolution,
        Some(away),
        Some(home),
        ns_a,
        None
    ));
}

#[test]
fn transient_probe_errors_cover_pressure_and_signals_only() {
    use std::io::Error;
    for transient in [
        std::io::Error::from(std::io::ErrorKind::WouldBlock),
        Error::from_raw_os_error(libc::EAGAIN),
        std::io::Error::from(std::io::ErrorKind::Interrupted),
        Error::from_raw_os_error(libc::EINTR),
        std::io::Error::from(std::io::ErrorKind::OutOfMemory),
        Error::from_raw_os_error(libc::ENOMEM),
    ] {
        assert!(
            is_transient_probe_error(&transient),
            "{transient:?} must retry"
        );
    }
    for permanent in [
        std::io::Error::from(std::io::ErrorKind::NotFound),
        Error::from_raw_os_error(libc::ENOENT),
        std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        std::io::Error::from(std::io::ErrorKind::IsADirectory),
        std::io::Error::from(std::io::ErrorKind::InvalidData),
    ] {
        assert!(
            !is_transient_probe_error(&permanent),
            "{permanent:?} must report at once"
        );
    }
    assert_eq!(TRANSIENT_PROBE_RETRIES, 64);
}

#[test]
fn transient_open_retries_pressure_and_signals_then_succeeds() {
    use std::io::{Error, ErrorKind};
    let mut scripted = [
        Err::<(), _>(Error::new(ErrorKind::WouldBlock, "EAGAIN")),
        Err(Error::from_raw_os_error(libc::EINTR)),
        Err(Error::from_raw_os_error(libc::ENOMEM)),
    ]
    .into_iter();
    let mut calls = 0;
    let result = retry_transient_open(|| {
        calls += 1;
        match scripted.next() {
            Some(Err(error)) => Err(error),
            _ => Ok(7),
        }
    });
    assert_eq!(result.unwrap(), 7);
    assert_eq!(calls, 4);
}

#[test]
fn transient_open_gives_up_after_the_bound() {
    use std::io::Error;
    let mut calls = 0u32;
    let error = retry_transient_open(|| {
        calls += 1;
        Err::<(), _>(Error::from_raw_os_error(libc::EAGAIN))
    })
    .expect_err("exhausted retries must propagate");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(calls, TRANSIENT_PROBE_RETRIES + 1);
}

#[test]
fn transient_open_fails_fast_on_permanent_errors() {
    use std::io::{Error, ErrorKind};
    for kind in [
        ErrorKind::NotFound,
        ErrorKind::PermissionDenied,
        ErrorKind::IsADirectory,
    ] {
        let mut calls = 0;
        let error = retry_transient_open(|| {
            calls += 1;
            Err::<(), _>(Error::new(kind, "permanent"))
        })
        .expect_err("a permanent failure must propagate");
        assert_eq!(error.kind(), kind);
        assert_eq!(calls, 1, "{kind:?} must not retry");
    }
}

#[test]
fn refusal_constructors_keep_kind_reason_and_errnos() {
    let metadata = RootedOpenError::metadata(std::io::Error::from_raw_os_error(libc::ESTALE));
    assert_eq!(metadata.kind(), RootedOpenKind::Metadata);
    assert_eq!(
        metadata.reason(),
        std::io::Error::from_raw_os_error(libc::ESTALE).to_string()
    );
    assert_eq!(metadata.resolution_errno(), None);
    assert_eq!(metadata.errno(), None);
    let target = RootedOpenError::target_reopen(std::io::Error::from_raw_os_error(libc::ENXIO));
    assert_eq!(target.kind(), RootedOpenKind::PinnedReopen);
    assert_eq!(
        target.reason(),
        format!(
            "opening pinned target-root regular file: {}",
            std::io::Error::from_raw_os_error(libc::ENXIO)
        )
    );
    let host = RootedOpenError::host_reopen(std::io::Error::from_raw_os_error(libc::ENXIO));
    assert_eq!(host.kind(), RootedOpenKind::PinnedReopen);
    assert_eq!(
        host.reason(),
        format!(
            "opening pinned regular file failed: {}",
            std::io::Error::from_raw_os_error(libc::ENXIO)
        )
    );
    assert_eq!(host.resolution_errno(), None);
    assert_eq!(host.errno(), None);
}

#[test]
fn held_error_plumbing_covers_rooted_refusals() {
    // Through HeldError's own methods (no destructuring): the
    // lib-level reason/errno/Display/From arms for Rooted.
    let (_dir, root) = fixture_root("plumbing");
    let error = open_rooted(&root, Path::new("/../outside")).unwrap_err();
    assert_eq!(
        error.reason(),
        "target-root object requires an absolute path without parent traversal"
    );
    assert_eq!(format!("{error}"), error.reason());
    assert_eq!(error.errno(), None);
    let error = open_rooted(&root, Path::new("/missing")).unwrap_err();
    assert_eq!(error.errno(), Some(libc::ENOENT));
    let held = crate::HeldError::from(RootedOpenError::root_handle(
        std::io::Error::from_raw_os_error(libc::ESRCH),
    ));
    assert!(matches!(held, crate::HeldError::Rooted(_)));
    assert_eq!(held.errno(), Some(libc::ESRCH));
}

#[test]
fn root_handle_constructor_shapes_the_error_like_in_tree() {
    let error = RootedOpenError::root_handle(std::io::Error::from_raw_os_error(libc::ESRCH));
    assert_eq!(error.kind(), RootedOpenKind::Resolve);
    assert_eq!(
        error.reason(),
        std::io::Error::from_raw_os_error(libc::ESRCH).to_string()
    );
    assert_eq!(error.resolution_errno(), None);
    assert_eq!(error.errno(), Some(libc::ESRCH));
}

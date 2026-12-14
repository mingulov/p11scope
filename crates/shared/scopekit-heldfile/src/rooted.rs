//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Rooted safe opens: the same pin-then-reopen job as [`crate::open`],
//! confined to a held root directory. Ported from the target-root and
//! host-root opens in `src/process/view_filesystem.rs`:
//!
//! * [`open_rooted`] pins with `openat2` from the held root fd with
//!   `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS` (symlinks — including
//!   absolute ones — resolve inside the root; `/proc/self/fd`-style
//!   magic links are refused), verifies the pinned inode is regular,
//!   then reopens that same inode readably. Transient kernel refusals
//!   retry identically through [`retry_transient_open`].
//! * [`open_host_regular`] is the observer-root side of the mapping
//!   fallback: the same precondition, then an `openat2` pin from the
//!   observer's own root with `RESOLVE_NO_MAGICLINKS`. It never retries
//!   and never authorizes a further fallback, exactly as in-tree.
//! * [`fallback_allowed`] (+ [`host_fallback_allowed`] and
//!   [`is_resolution_errno`]) is the pure host-fallback gate: only a
//!   resolution failure under a chroot-like view (foreign root, shared
//!   mount namespace) retries on the host.
//!
//! What stays out (view-bound or render-coupled, not mechanism):
//! acquiring the root fd itself (the caller passes a held fd: the cold
//! path's retained root or a fresh `O_PATH` open of `/proc/<pid>/root`),
//! the `open_mapped` orchestration, the `MappedOpenError` gap-suffix
//! rule that renderers parse back, and the root/namespace identity reads
//! (namespaces arrive as [`NamespaceId`], which the later identity lane
//! may retype). [`RootedOpenError::root_handle`] is the one
//! narrow constructor the app's root-fd opener needs at the switchover,
//! shaped exactly like the in-tree root-handle failure.

use std::fmt::{Display, Formatter};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::{Component, Path};

/// Where a rooted/host open was refused. The kind plus
/// [`RootedOpenError::resolution_errno`] drives the host-fallback gate;
/// no caller parses reason text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootedOpenKind {
    /// The path is relative or carries parent traversal. Carries no
    /// errno and never authorizes a fallback.
    Precondition,
    /// The path cannot be passed to the kernel (interior NUL today;
    /// the strip arm is unreachable after the precondition and kept for
    /// port fidelity). Carries no errno, never a fallback.
    InvalidName,
    /// The `openat2` resolution failed. Only the target-root resolve
    /// carries `resolution_errno`/`errno`; the host resolve keeps the
    /// in-tree reason-only shape (`None`, `None`) because a host failure
    /// never retries further.
    Resolve,
    /// `fstat` on the pinned descriptor failed. Carries no errno, never
    /// a fallback.
    Metadata,
    /// The pinned inode is not a regular file. A type refusal like the
    /// plain-open one, never a fallback.
    NotRegular,
    /// Reopening the pinned descriptor readably failed. Carries no
    /// errno, never a fallback.
    PinnedReopen,
}

/// A typed rooted/host open refusal: the refusal kind, the historical
/// reason text (byte-identical to the in-tree `RootedOpenFailure`
/// reason, or to the in-tree host `String`, for the same failure), the
/// resolution errno when the failure came from the target `openat2`
/// resolution itself, and the open(2)-family errno for target resolve
/// and root-handle failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootedOpenError {
    kind: RootedOpenKind,
    reason: String,
    resolution_errno: Option<i32>,
    errno: Option<i32>,
}

impl RootedOpenError {
    /// Where the open was refused.
    pub fn kind(&self) -> RootedOpenKind {
        self.kind
    }

    /// The historical reason text, byte-identical to the in-tree reason
    /// for the same failure.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The `openat2` errno when the failure came from the target-root
    /// resolution itself. Only this field can authorize the host
    /// fallback; every other refusal carries `None`.
    pub fn resolution_errno(&self) -> Option<i32> {
        self.resolution_errno
    }

    /// The open(2)-family errno for target resolve and root-handle
    /// failures (so the scan can detect an unreachable target root);
    /// `None` for precondition, name, metadata, type and reopen
    /// refusals, and for every host-open failure.
    pub fn errno(&self) -> Option<i32> {
        self.errno
    }

    /// The root-handle open failure, shaped exactly like the in-tree
    /// one (`view_filesystem.rs:1144-1152`): the raw I/O reason, no
    /// resolution errno (a dead root never falls back), the open errno
    /// kept. The app's root-fd opener builds this at the switchover;
    /// this crate never opens the root itself.
    pub fn root_handle(error: std::io::Error) -> Self {
        rooted_error(
            RootedOpenKind::Resolve,
            error.to_string(),
            None,
            error.raw_os_error(),
        )
    }

    /// The pin `fstat`-failure refusal, shared by the target and host
    /// paths (both surface the raw I/O reason). Unreachable in practice,
    /// so the named constructor keeps the shape killed.
    pub(crate) fn metadata(error: std::io::Error) -> Self {
        rooted_error(RootedOpenKind::Metadata, error.to_string(), None, None)
    }

    /// The target-root pinned-reopen refusal.
    pub(crate) fn target_reopen(error: std::io::Error) -> Self {
        rooted_error(
            RootedOpenKind::PinnedReopen,
            format!("opening pinned target-root regular file: {error}"),
            None,
            None,
        )
    }

    /// The host pinned-reopen refusal.
    pub(crate) fn host_reopen(error: std::io::Error) -> Self {
        rooted_error(
            RootedOpenKind::PinnedReopen,
            format!("opening pinned regular file failed: {error}"),
            None,
            None,
        )
    }
}

impl Display for RootedOpenError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for RootedOpenError {}

/// True when `path` cannot be opened under either root: relative or
/// carrying parent traversal. Both roots enforce the same shape.
pub fn path_needs_absolute_no_traversal(path: &Path) -> bool {
    !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::Prefix(_)))
}

/// Whether an `openat2` errno from the target-root open may retry on
/// the host: only resolution failures (a path missing under a chroot,
/// including symlink and magic-link loops) qualify. Any other errno —
/// permission, memory, busy — fails where it happened.
pub fn is_resolution_errno(errno: i32) -> bool {
    matches!(
        errno,
        x if x == libc::ENOENT || x == libc::ENOTDIR || x == libc::EXDEV || x == libc::ELOOP
    )
}

/// A mount-namespace identity as `(device, inode)`: the fields of the
/// in-tree mount-namespace id, kept distinct from root identities so a
/// transposed argument does not compile. The later identity lane may
/// retype this as its mount-namespace id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceId(pub u64, pub u64);

/// Whether the observer may retry a mapping open in its own root: only
/// a chroot-like view qualifies — the target root differs from the
/// observer's, but both share one mount namespace, so the target's
/// mount table resolves a host fd.
pub fn host_fallback_allowed(
    target_root: (u64, u64),
    observer_root: (u64, u64),
    target_mount_ns: NamespaceId,
    observer_mount_ns: NamespaceId,
) -> bool {
    target_root != observer_root && target_mount_ns == observer_mount_ns
}

/// Whether a target-root open failure may retry on the host: only a
/// resolution failure (a path missing under a chroot) in a chroot-like
/// view (foreign root, shared mount namespace). A precondition, name,
/// size, type or reopen refusal never retries, whatever the view; a
/// foreign mount namespace (containers) never retries, whatever the
/// failure; an unstated identity fails closed.
pub fn fallback_allowed(
    failure: &RootedOpenError,
    target_root: Option<(u64, u64)>,
    observer_root: Option<(u64, u64)>,
    target_mount_ns: NamespaceId,
    observer_mount_ns: Option<NamespaceId>,
) -> bool {
    failure.resolution_errno.is_some_and(is_resolution_errno)
        && match (target_root, observer_root, observer_mount_ns) {
            (Some(target), Some(observer), Some(namespace)) => {
                host_fallback_allowed(target, observer, target_mount_ns, namespace)
            }
            _ => false,
        }
}

/// Bounded retries across transient kernel refusals of a fail-fast
/// probe (a pidfd poll, a rooted open). Shared with the process census,
/// which adopts this owner at the switchover.
pub const TRANSIENT_PROBE_RETRIES: u32 = 64;

/// Whether this probe error is worth one more attempt: transient
/// scheduling or allocation pressure, or signal delivery — never a
/// verdict about the process or file itself.
pub fn is_transient_probe_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::OutOfMemory
    )
}

/// Runs one fail-fast open across transient kernel refusals. A refused
/// `EAGAIN` is the kernel's scoped-lookup escape-race check (a
/// concurrent mount or rename moved a `..` step mid-walk), `EINTR`/`ENOMEM`
/// a signal or transient pressure — never a verdict about the path.
/// The identical confined open repeats; never replace a refusal with an
/// unconfined fallback. The bound keeps a persistently refusing kernel
/// fail-fast and the final error reports exactly as a single attempt
/// would.
pub fn retry_transient_open<R>(
    mut open: impl FnMut() -> Result<R, std::io::Error>,
) -> Result<R, std::io::Error> {
    let mut retries = 0;
    loop {
        match open() {
            Ok(value) => return Ok(value),
            Err(error) if is_transient_probe_error(&error) && retries < TRANSIENT_PROBE_RETRIES => {
                retries += 1;
                std::thread::yield_now();
            }
            Err(error) => return Err(error),
        }
    }
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Pins `path` under the held `root` directory without invoking
/// device/FIFO open semantics and verifies the pinned inode is
/// regular. Absolute symlinks resolve inside the root
/// (`RESOLVE_IN_ROOT`); magic links are refused
/// (`RESOLVE_NO_MAGICLINKS`). Returns the `O_PATH` pin: readable
/// access goes through [`reopen_pinned_regular`], so pathname
/// replacement between pin and reopen cannot invoke special-file open
/// semantics.
///
/// Refusals (reasons byte-identical to the in-tree target-root pin):
/// `Precondition` (absolute/no-`..`), `InvalidName` (interior NUL),
/// `Resolve` (`opening object within retained target root: …`, the
/// only refusal carrying `resolution_errno`/`errno`), `Metadata`,
/// `NotRegular` (`target-root object is not a regular file`).
pub fn pin_rooted_regular(
    root: &std::fs::File,
    path: &Path,
) -> Result<std::fs::File, crate::HeldError> {
    if path_needs_absolute_no_traversal(path) {
        return Err(rooted_error(
            RootedOpenKind::Precondition,
            "target-root object requires an absolute path without parent traversal".into(),
            None,
            None,
        )
        .into());
    }
    let relative = path.strip_prefix("/").map_err(|error| {
        crate::HeldError::from(rooted_error(
            RootedOpenKind::InvalidName,
            error.to_string(),
            None,
            None,
        ))
    })?;
    let name =
        std::ffi::CString::new(relative.as_os_str().as_encoded_bytes()).map_err(|error| {
            crate::HeldError::from(rooted_error(
                RootedOpenKind::InvalidName,
                error.to_string(),
                None,
                None,
            ))
        })?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        // Resolve symlinks within the held target root; magic links
        // cannot redirect an internally scoped target open elsewhere.
        resolve: libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: live root fd, bounded NUL-terminated relative name, and
    // the kernel's fixed open_how layout. Only a gated resolution
    // failure retries on the host.
    // Each attempt re-resolves the same confined path, so a transient
    // refusal retries identically and only the final error reports.
    let result = retry_transient_open(|| {
        let raw = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                name.as_ptr(),
                &how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if raw < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(raw)
        }
    })
    .map_err(|error| {
        crate::HeldError::from(rooted_error(
            RootedOpenKind::Resolve,
            format!("opening object within retained target root: {error}"),
            error.raw_os_error(),
            error.raw_os_error(),
        ))
    })?;
    // SAFETY: successful openat2 returned a newly owned descriptor.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(result as i32) });
    if !file
        .metadata()
        .map_err(RootedOpenError::metadata)?
        .is_file()
    {
        return Err(rooted_error(
            RootedOpenKind::NotRegular,
            "target-root object is not a regular file".into(),
            None,
            None,
        )
        .into());
    }
    Ok(file)
}

/// Reopens a held pin readably through `/proc/self/fd`: the pin proved
/// the inode before any readable open, so pathname replacement cannot
/// invoke special-file open semantics. One shared mechanics
/// implementation serves the plain, rooted and host opens; the reason
/// here is the in-tree target-root one
/// (`opening pinned target-root regular file: …`).
pub fn reopen_pinned_regular(pinned: &std::fs::File) -> Result<std::fs::File, crate::HeldError> {
    crate::open::reopen_pinned(pinned, |error| RootedOpenError::target_reopen(error).into())
}

/// [`pin_rooted_regular`] plus the readable reopen: the full confined
/// open of one regular file under a held root.
pub fn open_rooted(root: &std::fs::File, path: &Path) -> Result<std::fs::File, crate::HeldError> {
    let pinned = pin_rooted_regular(root, path)?;
    reopen_pinned_regular(&pinned)
}

/// The host side of the mapping fallback: the same absolute/no-`..`
/// precondition as the target open, then an `openat2` pin from the
/// observer's own root with `RESOLVE_NO_MAGICLINKS`, so a
/// `/proc/self/fd`-style magic link is refused instead of followed.
/// The pinned inode is verified regular before the readable reopen.
/// No transient retry and no errno carriage: exactly the in-tree
/// reason-only shape, because a host failure never retries further.
pub fn open_host_regular(path: &Path) -> Result<std::fs::File, crate::HeldError> {
    if path_needs_absolute_no_traversal(path) {
        return Err(rooted_error(
            RootedOpenKind::Precondition,
            "host-root object requires an absolute path without parent traversal".into(),
            None,
            None,
        )
        .into());
    }
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|error| {
        crate::HeldError::from(rooted_error(
            RootedOpenKind::InvalidName,
            error.to_string(),
            None,
            None,
        ))
    })?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        // No root scope here (the observer's own `/` is the frame),
        // but magic links still cannot redirect this open elsewhere.
        resolve: libc::RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: `AT_FDCWD` with a bounded NUL-terminated absolute name
    // and the kernel's fixed open_how layout.
    let result = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            name.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if result < 0 {
        let error = std::io::Error::last_os_error();
        return Err(rooted_error(
            RootedOpenKind::Resolve,
            format!("open failed: {error}"),
            None,
            None,
        )
        .into());
    }
    // SAFETY: successful openat2 returned a newly owned descriptor.
    let pinned = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(result as i32) });
    if !pinned
        .metadata()
        .map_err(RootedOpenError::metadata)?
        .is_file()
    {
        return Err(rooted_error(
            RootedOpenKind::NotRegular,
            "not a regular file".into(),
            None,
            None,
        )
        .into());
    }
    crate::open::reopen_pinned(&pinned, |error| RootedOpenError::host_reopen(error).into())
}

fn rooted_error(
    kind: RootedOpenKind,
    reason: String,
    resolution_errno: Option<i32>,
    errno: Option<i32>,
) -> RootedOpenError {
    RootedOpenError {
        kind,
        reason,
        resolution_errno,
        errno,
    }
}

#[cfg(test)]
mod tests {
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
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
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
            "opening object within retained target root: No such file or directory (os error 2)"
                .into(),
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
}

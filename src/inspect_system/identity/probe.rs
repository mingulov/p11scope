//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system/identity.rs

use super::*;

/// Whether a strict-load failure without a verifier log is a permission
/// refusal (EPERM/EACCES on the BPF syscalls) rather than a verifier or
/// object failure. Any non-empty verifier log means verifier rejection
/// (`load_failed`), even when its errno is EACCES.
pub(crate) fn load_error_is_permission(error: &crate::attach::identity_iter::LoadError) -> bool {
    use std::error::Error as _;
    if crate::attach::identity_iter::verifier_log_of(error).is_some_and(|log| !log.is_empty()) {
        return false;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = error.source();
    while let Some(error) = source {
        if let Some(io) = error.downcast_ref::<std::io::Error>()
            && matches!(io.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
        {
            return true;
        }
        source = error.source();
    }
    false
}

pub(in crate::inspect_system) fn map_live_load_error(
    error: crate::attach::identity_iter::LoadError,
) -> IdentityUnavailable {
    if load_error_is_permission(&error) {
        IdentityUnavailable::PermissionDenied
    } else {
        IdentityUnavailable::LoadFailed
    }
}

/// Production session creation: BTF parse, full probe-and-load, with a
/// follow-up strict load only to distinguish a permission refusal from
/// a verifier/object failure when the session load fails.
/// A minimal RAII probe directory (std only: `tempfile` is a
/// dev-dependency): unique per call, removed on drop. Exclusive by
/// construction: atomic 0700 creation (never adopt a pre-existing
/// path), an owned-uid check, and cleanup restricted to the created
/// directory's identity (device + inode).
pub(crate) struct ProbeDir {
    pub(in crate::inspect_system) path: std::path::PathBuf,
    pub(in crate::inspect_system) uid: u32,
    pub(in crate::inspect_system) dev: libc::dev_t,
    pub(in crate::inspect_system) ino: libc::ino_t,
    /// The verified directory fd, held for the value's whole life so
    /// `Drop` unlinks the known fixture names through it (never the
    /// path): a post-check replacement is unreachable by fd.
    pub(in crate::inspect_system) dirfd: std::os::fd::OwnedFd,
}

impl ProbeDir {
    /// A fresh unpredictable 0700 probe dir, named `{prefix}-…`, under
    /// the first exec-capable root: the temp dir, else `/var/tmp`. The
    /// probe child maps its fixtures `PROT_EXEC`, so a noexec root (a
    /// kind node mounts /tmp noexec) is unusable; a root that fails to
    /// create or to exec-map is dropped and the next is tried. The
    /// prefix is one plain segment: anything that could escape the
    /// root fails closed instead of joining.
    pub(crate) fn create(prefix: &str) -> Result<Self, IdentityUnavailable> {
        if prefix.is_empty() || prefix.contains('/') || prefix.contains('\0') {
            return Err(IdentityUnavailable::ProbeFailed);
        }
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let temp = std::env::temp_dir();
        let fallback = std::path::PathBuf::from("/var/tmp");
        let mut roots = vec![temp];
        if roots[0] != fallback {
            roots.push(fallback);
        }
        for root in roots.iter() {
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Unpredictable as well as unique: a local squatter cannot
            // precreate the probe path of a privileged run.
            let seed = std::collections::hash_map::RandomState::new();
            let random = {
                use std::hash::{BuildHasher as _, Hash as _, Hasher as _};
                let mut hasher = seed.build_hasher();
                std::process::id().hash(&mut hasher);
                id.hash(&mut hasher);
                hasher.finish()
            };
            let path = root.join(format!(
                "{prefix}-{pid}-{id}-{random:016x}",
                pid = std::process::id()
            ));
            let dir = match Self::create_at(&path) {
                Ok(dir) => dir,
                Err(_) => continue,
            };
            if dir.supports_exec_map() {
                // CLI-1: informational notes stay silent by default; the
                // `-v` lane resurfaces this fallback ("probe dir fell back
                // to {root} ({temp} is not exec-capable)") in verbose
                // output. A failed fallback still errors below.
                return Ok(dir);
            }
            // Not exec-capable: dropping removes the empty just-created
            // dir (the check unlinked its test file first), then the
            // next root is tried.
        }
        Err(IdentityUnavailable::ProbeFailed)
    }

    /// Whether a fresh file in this dir maps `PROT_EXEC` (the probe
    /// child's fixture shape). False on any failure; the test file is
    /// unlinked on every path so the dir stays empty for `Drop`.
    pub(in crate::inspect_system) fn supports_exec_map(&self) -> bool {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        let name = c"probe-exec-check";
        // SAFETY: `openat` under the held verified directory fd;
        // `O_EXCL` fails on any pre-existing name instead of opening it.
        let raw = unsafe {
            libc::openat(
                self.dirfd.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw < 0 {
            return false;
        }
        // SAFETY: the successful `openat` returned a new owned fd.
        let file = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        // SAFETY: `ftruncate` on a live fd with a plain length.
        let mut ok = unsafe { libc::ftruncate(file.as_raw_fd(), 4096) } == 0;
        if ok {
            // SAFETY: private executable mapping of the 4096-byte file
            // just created; unmapped below.
            let addr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE,
                    file.as_raw_fd(),
                    0,
                )
            };
            ok = addr != libc::MAP_FAILED;
            if ok {
                // SAFETY: the successful `mmap` above returned this range.
                ok = unsafe { libc::munmap(addr, 4096) } == 0;
            }
        }
        drop(file);
        // SAFETY: `unlinkat` of the static name on the live held dirfd;
        // flags 0 never unlinks directories.
        unsafe {
            libc::unlinkat(self.dirfd.as_raw_fd(), name.as_ptr(), 0);
        }
        ok
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub(in crate::inspect_system) fn create_at(
        path: &std::path::Path,
    ) -> Result<Self, IdentityUnavailable> {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::ffi::OsStrExt as _;
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| IdentityUnavailable::ProbeFailed)?;
        // SAFETY: `mkdir` of a NUL-terminated path. Atomic: any
        // pre-existing name (dir, file or symlink) fails instead of
        // being adopted.
        if unsafe { libc::mkdir(cpath.as_ptr(), 0o700) } != 0 {
            return Err(IdentityUnavailable::ProbeFailed);
        }
        // Pin the fresh directory before verifying it: every check and
        // the mode fix below run against the open fd, never the path.
        // SAFETY: `open` of a NUL-terminated path; `O_NOFOLLOW` refuses
        // a swapped-in symlink instead of following it.
        let raw = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            // Best-effort cleanup of the directory mkdir just made.
            // `rmdir` removes empty dirs only, so a swapped-in foreign
            // path loses at most an empty dir — never contents.
            unsafe {
                libc::rmdir(cpath.as_ptr());
            }
            return Err(IdentityUnavailable::ProbeFailed);
        }
        // SAFETY: the successful `open` returned a new owned fd.
        let dirfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        // SAFETY: `fstat` on a live fd with a writable out-param.
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(dirfd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            drop(dirfd);
            // Best-effort cleanup of the directory mkdir just made.
            // `rmdir` removes empty dirs only, so a swapped-in foreign
            // path loses at most an empty dir — never contents.
            unsafe {
                libc::rmdir(cpath.as_ptr());
            }
            return Err(IdentityUnavailable::ProbeFailed);
        }
        // SAFETY: the successful `fstat` initialized `stat`.
        let stat = unsafe { stat.assume_init() };
        // SAFETY: `geteuid` takes no arguments and always succeeds.
        let uid = unsafe { libc::geteuid() };
        let owned = stat.st_mode & libc::S_IFMT == libc::S_IFDIR && stat.st_uid == uid;
        if !owned {
            drop(dirfd);
            // Best-effort cleanup of the directory mkdir just made.
            // `rmdir` removes empty dirs only, so a swapped-in foreign
            // path loses at most an empty dir — never contents.
            unsafe {
                libc::rmdir(cpath.as_ptr());
            }
            return Err(IdentityUnavailable::ProbeFailed);
        }
        // Only the verified-owned fd is modified: the mkdir mode honors
        // umask, so enforce 0700 exactly here.
        if unsafe { libc::fchmod(dirfd.as_raw_fd(), 0o700) } != 0 {
            drop(dirfd);
            // Best-effort cleanup of the directory mkdir just made.
            // `rmdir` removes empty dirs only, so a swapped-in foreign
            // path loses at most an empty dir — never contents.
            unsafe {
                libc::rmdir(cpath.as_ptr());
            }
            return Err(IdentityUnavailable::ProbeFailed);
        }
        let (dev, ino) = (stat.st_dev, stat.st_ino);
        Ok(Self {
            path: path.to_path_buf(),
            uid,
            dev,
            ino,
            dirfd,
        })
    }

    /// Whether `path` is still the directory this value created: the
    /// same device/inode directory owned by the creation uid (a
    /// swapped-in symlink, replacement dir, or foreign path is never
    /// ours).
    pub(in crate::inspect_system) fn owns(
        path: &std::path::Path,
        uid: u32,
        dev: libc::dev_t,
        ino: libc::ino_t,
    ) -> bool {
        use std::os::unix::ffi::OsStrExt as _;
        let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `lstat` as in `create_at`.
        if unsafe { libc::lstat(cpath.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: the successful `lstat` initialized `stat`.
        let stat = unsafe { stat.assume_init() };
        stat.st_mode & libc::S_IFMT == libc::S_IFDIR
            && stat.st_uid == uid
            && stat.st_dev == dev
            && stat.st_ino == ino
    }
}

impl Drop for ProbeDir {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        if !Self::owns(&self.path, self.uid, self.dev, self.ino) {
            return;
        }
        // Bounded cleanup, not a recursive delete: only the four
        // fixture names the probe writes are unlinked, through the
        // held directory fd (never the path), so a replacement
        // swapped in after the check above loses nothing — its
        // unknown names are never touched, and the fd still points
        // at the created directory. Per-name errors are ignored: a
        // partial probe write leaves only a subset behind. The final
        // `rmdir` removes empty dirs only, so a swapped-in non-empty
        // dir survives with its contents intact; worst case a
        // swapped-in EMPTY dir is removed.
        for name in [c"probe-a", c"probe-b", c"probe-a-link", c"probe-a-copy"] {
            // SAFETY: `unlinkat` of a static NUL-terminated name on
            // the live held dirfd; flags 0 never unlinks directories.
            unsafe {
                libc::unlinkat(self.dirfd.as_raw_fd(), name.as_ptr(), 0);
            }
        }
        let _ = std::fs::remove_dir(&self.path);
    }
}

pub(in crate::inspect_system) fn live_create_session()
-> Result<crate::discovery::kernel_identity::IdentitySession, IdentityUnavailable> {
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .map_err(IdentityUnavailable::from_kernel_deny)?;
    let parsed = aya::Btf::from_sys_fs().map_err(|_| IdentityUnavailable::NoBtf)?;
    let dir = ProbeDir::create("p11scope-identity-probe")?;
    match crate::discovery::kernel_identity::IdentitySession::probe_and_load(&parsed, &dir.path) {
        Ok(session) => Ok(session),
        Err("identity functional probe failed") => Err(IdentityUnavailable::ProbeFailed),
        Err(_) => {
            // The session load failed: distinguish permission from
            // verifier/object with one follow-up strict load carrying
            // the full error. A now-successful load means the session
            // failure was transient, still `load_failed`.
            match crate::attach::identity_iter::load_identity_object_strict(&parsed) {
                Ok(_) => Err(IdentityUnavailable::LoadFailed),
                Err(error) => Err(map_live_load_error(error)),
            }
        }
    }
}

/// Forced-kernel preflight (D3d): numbering, BTF, strict load and
/// functional probe, before capture or any sink exists. `Ok` returns the
/// fresh production session; the capture owns it and installs every proof
/// pass on it, so the eligibility probe runs once per capture.
pub(crate) fn preflight_forced_kernel(
    checks: &dyn IdentityChecks,
) -> Result<crate::discovery::kernel_identity::IdentitySession, IdentityUnavailable> {
    match checks.numbering() {
        IdentityNumbering::Agree => {}
        IdentityNumbering::Mismatch => return Err(IdentityUnavailable::NumberingMismatch),
        IdentityNumbering::Unknown => return Err(IdentityUnavailable::NumberingUnknown),
    }
    match checks.btf() {
        IdentityBtf::Ok => {}
        IdentityBtf::FixMissing => return Err(IdentityUnavailable::KernelFixMissing),
        IdentityBtf::NoTaskIterPidfd => return Err(IdentityUnavailable::NoTaskIterPidfd),
        IdentityBtf::NoBtf => return Err(IdentityUnavailable::NoBtf),
    }
    checks.create_session()
}

/// The forced-kernel refusal line: `--identity-backend kernel: kernel
/// identity is unavailable: <reason>`.
pub(crate) fn forced_kernel_refusal(reason: IdentityUnavailable) -> String {
    format!(
        "--identity-backend kernel: kernel identity is unavailable: {}",
        reason.label()
    )
}

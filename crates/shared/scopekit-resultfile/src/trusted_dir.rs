//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: crates/shared/scopekit-resultfile/src/lib.rs

use super::*;

pub fn normalize_output_path(path: PathBuf) -> Result<PathBuf, String> {
    let absolute = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map_err(|error| format!("resolving relative output failed: {error}"))?
            .join(path)
    };
    let mut normalized = PathBuf::from("/");
    for component in absolute.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => normalized.push(name),
            std::path::Component::ParentDir => {
                return Err("output must not contain a .. parent component".into());
            }
            std::path::Component::Prefix(_) => {
                return Err("output uses an unsupported path prefix".into());
            }
        }
    }
    if normalized.file_name().is_none() {
        return Err(format!("output {} has no file name", normalized.display()));
    }
    Ok(normalized)
}

pub(super) fn c_name(name: &OsStr, label: &str) -> Result<CString, String> {
    CString::new(name.as_bytes()).map_err(|_| format!("{label} contains a NUL byte"))
}

pub(super) fn open_output_directory<N: Names>(path: &Path) -> Result<std::fs::File, String> {
    open_output_directory_with::<N, _>(path, openat2_directory)
}

pub(super) fn open_output_directory_with<N: Names, F>(
    path: &Path,
    openat2: F,
) -> Result<std::fs::File, String>
where
    F: FnOnce(&Path) -> std::io::Result<std::fs::File>,
{
    let display = path.display().to_string();
    match openat2(path) {
        Ok(opened) => {
            let walked = open_directory_nofollow_walk::<N>(path)
                .map_err(|error| format!("opening output directory {display} failed: {error}"))?;
            let opened_identity =
                FileIdentity::from_metadata(&opened.metadata().map_err(|error| {
                    format!("checking output directory {display} failed: {error}")
                })?);
            let walked_identity =
                FileIdentity::from_metadata(&walked.metadata().map_err(|error| {
                    format!("checking output directory {display} failed: {error}")
                })?);
            if opened_identity != walked_identity {
                return Err(format!(
                    "opening output directory {display} failed: retained directory identity changed"
                ));
            }
            Ok(opened)
        }
        Err(error) if matches!(error.raw_os_error(), Some(code) if code == libc::ENOSYS || code == libc::EPERM) => {
            open_directory_nofollow_walk::<N>(path)
                .map_err(|error| format!("opening output directory {display} failed: {error}"))
        }
        Err(error) => Err(format!(
            "opening output directory {display} failed: {error}"
        )),
    }
}

/// Opens a directory with `openat2(RESOLVE_NO_SYMLINKS)`. Kernels and
/// seccomp filters that refuse openat2 need [`open_directory_walk`].
#[allow(clippy::disallowed_methods, reason = "openat2 calls, not pidfd ones")]
pub fn openat2_directory(path: &Path) -> std::io::Result<std::fs::File> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    // SAFETY: open_how is a plain kernel input struct; zero initializes all
    // fields not used by this call, including future non-exhaustive fields.
    let mut how = unsafe { std::mem::zeroed::<libc::open_how>() };
    how.flags = (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { std::fs::File::from_raw_fd(fd as _) })
    }
}

pub(super) fn open_directory_nofollow_walk<N: Names>(
    path: &Path,
) -> std::io::Result<std::fs::File> {
    open_directory_walk(
        path,
        "output directory walk",
        validate_trusted_directory::<N>,
    )
}

/// Opens an absolute directory path from `/` one component at a time,
/// following no symlink. `check` sees every directory on the way, `/`
/// included; `walk` names the walk in its refusals.
pub fn open_directory_walk(
    path: &Path,
    walk: &str,
    check: impl Fn(&std::fs::File, &Path) -> std::io::Result<()>,
) -> std::io::Result<std::fs::File> {
    if !path.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{walk} requires an absolute path"),
        ));
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let root = CString::new("/").expect("root has no NUL");
    let fd = unsafe { libc::open(root.as_ptr(), flags) };
    if fd == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let mut directory = unsafe { std::fs::File::from_raw_fd(fd) };
    check(&directory, Path::new("/"))?;
    let mut current = PathBuf::from("/");
    for component in path.components() {
        let std::path::Component::Normal(name) = component else {
            match component {
                std::path::Component::RootDir | std::path::Component::CurDir => continue,
                std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("{walk} rejects parent or prefix components"),
                    ));
                }
                std::path::Component::Normal(_) => unreachable!(),
            }
        };
        let name = CString::new(name.as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path component contains a NUL byte",
            )
        })?;
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd == -1 {
            return Err(std::io::Error::last_os_error());
        }
        let next = unsafe { std::fs::File::from_raw_fd(fd) };
        current.push(OsStr::from_bytes(name.as_bytes()));
        check(&next, &current)?;
        directory = next;
    }
    Ok(directory)
}

pub(super) fn validate_trusted_directory<N: Names>(
    directory: &std::fs::File,
    path: &Path,
) -> std::io::Result<()> {
    let metadata = directory.metadata()?;
    let mode = metadata.mode();
    if mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "output directory ancestor {} is untrusted: not a directory",
                path.display()
            ),
        ));
    }
    if mode & 0o022 != 0 && mode & libc::S_ISVTX == 0 {
        // M-4: say why and how to fix it. Ubuntu's default umask 0002 makes
        // every user directory 0775, which is exactly this case.
        let who = match (mode & 0o020 != 0, mode & 0o002 != 0) {
            (true, true) => "its group and other users",
            (true, false) => "its group",
            _ => "other users",
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "output directory ancestor {0} is untrusted: writable by {who} (mode {1:04o}) \
                 without the sticky bit, so someone else could replace the report before or \
                 after it is written. Write into a directory only its owner can write, for \
                 example after `chmod g-w,o-w {0}`, or choose another {2} directory",
                path.display(),
                mode & 0o7777,
                N::OUTPUT_FLAG
            ),
        ));
    }
    let euid = unsafe { libc::geteuid() } as u32;
    let owner = metadata.uid();
    if !directory_owner_trusted(owner, euid, sudo_uid(), output_owner()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            owner_refusal_message::<N>(path, owner, euid),
        ));
    }
    Ok(())
}

pub(super) fn sudo_uid() -> Option<u32> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let uid = parse_sudo_id(&std::env::var_os("SUDO_UID")?)?;
    if !uid_has_account(uid) {
        return None;
    }
    Some(uid)
}

pub(super) fn uid_has_account(uid: u32) -> bool {
    account_primary_gid(uid).is_some()
}

/// The primary gid of an existing account, `None` for an unknown uid.
pub(super) fn account_primary_gid(uid: u32) -> Option<u32> {
    let mut account = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0; 16 * 1024];
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut account,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status == 0 && !result.is_null() {
        Some(account.pw_gid)
    } else {
        None
    }
}

/// Parses one `SUDO_*` identity value: all digits, non-empty, and a
/// non-root id below `u32::MAX`. Anything else (unset, blank,
/// non-numeric, root, `u32::MAX`) is not an invoker.
pub fn parse_sudo_id(value: &OsStr) -> Option<u32> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let id = value.to_str()?.parse::<u32>().ok()?;
    if id == 0 || id == u32::MAX {
        return None;
    }
    Some(id)
}

/// Whether an output directory owned by `owner` passes the ownership
/// leg: the caller, root, the validated sudo uid (root only), or the
/// explicit named uid (root only, exact match — the gid
/// plays no role in trust). The mode, type and symlink checks are
/// separate and unchanged.
pub(super) fn directory_owner_trusted(
    owner: u32,
    euid: u32,
    sudo_uid: Option<u32>,
    named: Option<(u32, u32)>,
) -> bool {
    owner == euid
        || owner == 0
        || (euid == 0 && sudo_uid == Some(owner))
        || (euid == 0 && named.is_some_and(|(uid, _)| uid == owner))
}

/// The kernel overflow uid (`overflowuid`, nobody): ids the kernel
/// could not map render as this, and handing a report to it fails —
/// so the refusal hint below never suggests it.
pub(super) const OVERFLOW_UID: u32 = 65534;

/// The ownership refusal for one ancestor: the legacy shape, plus —
/// for root only, where the flag can help — the exact fix naming the
/// ancestor's owner. Away from root the text is byte-identical to the
/// legacy shape. The overflow uid is never suggested: it cannot
/// receive the report, so the hint names the real remedy instead.
pub(super) fn owner_refusal_message<N: Names>(path: &Path, owner: u32, euid: u32) -> String {
    let base = format!(
        "output directory ancestor {} is untrusted: owned by uid {}",
        path.display(),
        owner
    );
    if euid != 0 {
        return base;
    }
    if owner == OVERFLOW_UID {
        return format!(
            "{base}. Uid 65534 is the overflow id, so {} cannot hand the report to them; give the directory a real owner first",
            N::OWNER_FLAG
        );
    }
    format!(
        "{base}. To write here as root, repeat with {} {owner} to trust that owner and hand the report to them",
        N::OWNER_FLAG
    )
}

/// The handover target for newly created sink files: the explicit
/// named owner wins over the ambient sudo pair (root only, with
/// no parent-ownership tie — the operator named this handover),
/// otherwise the sudo rule decides.
pub(super) fn handover_target(
    euid: u32,
    invoker: Option<(u32, u32)>,
    parent_owner: u32,
    named: Option<(u32, u32)>,
) -> Option<(u32, u32)> {
    named
        .filter(|_| euid == 0)
        .or_else(|| sudo_output_target(euid, invoker, parent_owner))
}

/// The validated sudo invoker: root only, and `SUDO_UID`/`SUDO_GID`
/// name one existing non-root account. There is no set-id continuity
/// check: a setuid install is unsupported. Anything else hands nothing over.
pub fn sudo_invoker() -> Option<(u32, u32)> {
    let uid = sudo_uid()?;
    let gid = parse_sudo_id(&std::env::var_os("SUDO_GID")?)?;
    if account_primary_gid(uid)? != gid {
        return None;
    }
    Some((uid, gid))
}

/// Whether a newly created output file is handed to the sudo invoker
/// (`fchown` on the open fd, mode stays `0600`): only as root, only
/// when `SUDO_UID`/`SUDO_GID` name the validated invoker, and only
/// when the output path's parent directory is owned by that user.
/// Any missing condition hands nothing over. Never called for a
/// pre-existing file, and never acts when not root.
pub(super) fn sudo_output_target(
    euid: u32,
    invoker: Option<(u32, u32)>,
    parent_owner: u32,
) -> Option<(u32, u32)> {
    if euid != 0 {
        return None;
    }
    let target = invoker?;
    if parent_owner != target.0 {
        return None;
    }
    Some(target)
}

/// The handover target for a sink in `directory`: root plus the
/// explicit named owner (which wins) or a validated sudo pair
/// with a parent the invoker owns. The parent owner comes from the
/// retained directory descriptor, never from a path lookup.
pub(super) fn handover_target_for(
    directory: &std::fs::File,
    final_path: &Path,
) -> Result<Option<(u32, u32)>, String> {
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        return Ok(None);
    }
    let named = output_owner();
    let invoker = sudo_invoker();
    if named.is_none() && invoker.is_none() {
        return Ok(None);
    }
    let parent_owner = directory
        .metadata()
        .map_err(|error| {
            format!(
                "checking output directory for {} failed: {error}",
                final_path.display()
            )
        })?
        .uid();
    Ok(handover_target(euid, invoker, parent_owner, named))
}

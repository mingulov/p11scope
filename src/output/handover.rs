//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/output.rs

use super::*;

/// Hands a sink file to its handover target: `fchown` on the open
/// descriptor, never by path, so no symlink can redirect it. The file
/// mode (`0600`) is unchanged by `fchown`. `None` keeps the caller's
/// ownership. A refused throwaway is unlinked by its caller (the
/// create-time probe, or a stream that just created its file); a
/// refused finished report fails the commit to the recovery dir
/// instead (see `hand_over_at_commit`).
pub(super) fn handover_new_file(
    file: &std::fs::File,
    target: Option<(u32, u32)>,
    final_path: &Path,
) -> Result<(), String> {
    let Some((uid, gid)) = target else {
        return Ok(());
    };
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } == -1 {
        return Err(format!(
            "handing output {} to uid {uid}, gid {gid} failed: {}",
            final_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Proves the handover target can receive a file in this directory
/// before the capture starts: creates a throwaway
/// `.p11scope.<pid>.probe.<seq>.tmp` sibling with the same private
/// create as the real temp, hands it over with the same helper as
/// commit, and unlinks it again. A refusal (a vfat/exfat gid,
/// FUSE/NFS, a quota move) therefore aborts in `create`, before any
/// capture — the real temp never exists, let alone holds hours of
/// work. The probe passing does not promise commit will: the
/// filesystem can still refuse the real file later, and then commit
/// saves the finished capture to the recovery dir instead of unlinking
/// it. A throwaway the probe cannot remove is reported, never left
/// silently.
pub(super) fn probe_handover(
    directory: &std::fs::File,
    target: (u32, u32),
    final_path: &Path,
) -> Result<(), String> {
    for sequence in 0..128u32 {
        let probe_name = CString::new(format!(
            ".p11scope.{}.probe.{}.tmp",
            std::process::id(),
            sequence
        ))
        .expect("generated handover probe name has no NUL");
        match openat_profile(directory, &probe_name) {
            Ok(probe_file) => {
                if let Err(error) = handover_new_file(&probe_file, Some(target), final_path) {
                    unlinkat(directory, &probe_name).map_err(|unlink_error| {
                        format!(
                            "{error}; removing handover probe beside {} failed: {unlink_error}",
                            final_path.display()
                        )
                    })?;
                    return Err(error);
                }
                unlinkat(directory, &probe_name).map_err(|error| {
                    format!(
                        "removing handover probe beside {} failed: {error}",
                        final_path.display()
                    )
                })?;
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "probing handover beside {} failed: {error}",
                    final_path.display()
                ));
            }
        }
    }
    Err(format!(
        "cannot allocate a handover probe beside {}",
        final_path.display()
    ))
}

/// Opens the trace target without truncating it, and says how its file
/// reaches the name: the existing file first; for an absent name an
/// unnamed `O_TMPFILE` file in the directory when `unnamed` and the
/// filesystem supports it, otherwise `O_EXCL` creation at the name —
/// retried a few times if the name comes and goes in between.
pub(super) fn openat_stream(
    directory: &std::fs::File,
    name: &CString,
    unnamed: bool,
) -> std::io::Result<(std::fs::File, StreamOrigin)> {
    // Read-write, like the profile temps: recovery re-reads the live
    // bytes from this held descriptor, which needs read access.
    let flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let mut last = std::io::Error::from_raw_os_error(libc::ENOENT);
    for _ in 0..8 {
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd != -1 {
            return Ok((
                unsafe { std::fs::File::from_raw_fd(fd) },
                StreamOrigin::Existing,
            ));
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOENT) {
            return Err(error);
        }
        if unnamed {
            match openat_tmpfile(directory) {
                Ok(file) => return Ok((file, StreamOrigin::Unnamed)),
                // No O_TMPFILE here: an old kernel reads it as O_DIRECTORY
                // (EISDIR), a filesystem may not support it.
                Err(error)
                    if matches!(error.raw_os_error(), Some(code)
                        if code == libc::EOPNOTSUPP || code == libc::EISDIR || code == libc::EINVAL) =>
                    {}
                Err(error) => return Err(error),
            }
        }
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )
        };
        if fd != -1 {
            return Ok((
                unsafe { std::fs::File::from_raw_fd(fd) },
                StreamOrigin::Created,
            ));
        }
        last = std::io::Error::last_os_error();
        if last.raw_os_error() != Some(libc::EEXIST) {
            return Err(last);
        }
    }
    Err(last)
}

/// An unnamed private (0600) regular file in `directory`.
pub(super) fn openat_tmpfile(directory: &std::fs::File) -> std::io::Result<std::fs::File> {
    let here = CString::new(".").expect("no NUL");
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            here.as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }
}

/// The path `linkat_unnamed` names an unnamed file by.
pub(super) fn unnamed_link_source(file: &std::fs::File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// DR-RETRO-C6-2: an unnamed file is linked at its name only after the
/// capture attached, through `/proc/self/fd`. Under a `/proc` that does not
/// serve this process (`nsenter -m` without `-p`) that path is ENOENT, so
/// prove at preflight, before anything attaches, that it names this very
/// file. Failing here is deliberately preferred to an `AT_EMPTY_PATH`
/// link: that needs `CAP_DAC_READ_SEARCH` on older kernels, and an observer
/// whose `/proc` cannot resolve itself cannot run its other self-checks
/// either, so the capture would fail later, after attaching, anyway.
pub(super) fn check_link_source(
    source: &Path,
    identity: FileIdentity,
    final_path: &Path,
) -> Result<(), String> {
    let resolved = std::fs::metadata(source).map_err(|error| {
        format!(
            "output {}: this observer's /proc cannot name its own files ({}: {error}); \
             trace -o links its file through /proc/self/fd, so mount a procfs of this \
             observer's PID namespace (nsenter: -p with -m) or omit -o",
            final_path.display(),
            source.display()
        )
    })?;
    if FileIdentity::from_metadata(&resolved) != identity {
        return Err(format!(
            "output {}: {} does not name this observer's output file, so this /proc does \
             not serve this process; mount a procfs of this observer's PID namespace \
             (nsenter: -p with -m) or omit -o",
            final_path.display(),
            source.display()
        ));
    }
    Ok(())
}

/// Links an unnamed `O_TMPFILE` file at `name` in `directory`; EEXIST when
/// the name exists. Through `/proc/self/fd`, which needs no
/// `CAP_DAC_READ_SEARCH` (unlike `AT_EMPTY_PATH`); the preflight proved it
/// resolves ([`check_link_source`]).
pub(super) fn linkat_unnamed(
    file: &std::fs::File,
    directory: &std::fs::File,
    name: &CString,
) -> std::io::Result<()> {
    let source = CString::new(unnamed_link_source(file).as_os_str().as_bytes())
        .expect("a descriptor path has no NUL");
    if unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            source.as_ptr(),
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    } == -1
    {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn openat_profile(
    directory: &std::fs::File,
    name: &CString,
) -> std::io::Result<std::fs::File> {
    // O_RDWR (not O_WRONLY): the recovery fallback copies the finished
    // temp's bytes from the held descriptor, which needs read access.
    // The file stays 0600 owner-only; readable only by its creator.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }
}

pub(super) fn metadata_at(
    directory: &std::fs::File,
    name: &CString,
) -> std::io::Result<AtMetadata> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == -1
    {
        return Err(std::io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    Ok(AtMetadata {
        mode: stat.st_mode,
        owner: stat.st_uid,
        identity: FileIdentity {
            device: stat.st_dev,
            inode: stat.st_ino,
        },
    })
}

pub(super) fn renameat(
    old_directory: &std::fs::File,
    old_name: &CString,
    new_directory: &std::fs::File,
    new_name: &CString,
) -> std::io::Result<()> {
    if unsafe {
        libc::renameat(
            old_directory.as_raw_fd(),
            old_name.as_ptr(),
            new_directory.as_raw_fd(),
            new_name.as_ptr(),
        )
    } == -1
    {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `renameat2(..., RENAME_NOREPLACE)` through the raw syscall, so a libc
/// without the wrapper (older musl) still links. EEXIST when the new name
/// exists; EINVAL when the filesystem does not support the flag.
pub(super) fn renameat_noreplace(
    old_directory: &std::fs::File,
    old_name: &CString,
    new_directory: &std::fs::File,
    new_name: &CString,
) -> std::io::Result<()> {
    // SAFETY: both names are NUL-terminated C strings that outlive the call,
    // and both descriptors are open directories this process owns.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            old_directory.as_raw_fd(),
            old_name.as_ptr(),
            new_directory.as_raw_fd(),
            new_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Whether the final name exists as a regular file (`Ok(true)`), is absent
/// (`Ok(false)`), or is something `-o` must never replace (`Err`). Stated
/// through the retained directory with `AT_SYMLINK_NOFOLLOW`, never by path.
pub(super) fn check_final_name(
    directory: &std::fs::File,
    final_name: &CString,
    final_path: &Path,
) -> Result<bool, String> {
    let metadata = match metadata_at(directory, final_name) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!(
                "checking output {} failed: {error}",
                final_path.display()
            ));
        }
    };
    let kind = match metadata.mode & libc::S_IFMT {
        libc::S_IFREG => return Ok(true),
        libc::S_IFDIR => {
            return Err(format!(
                "output {0} is a directory; -o names the report file to write (for example \
                 {0}/observed-profile.json)",
                final_path.display()
            ));
        }
        libc::S_IFCHR => "a character device",
        libc::S_IFBLK => "a block device",
        libc::S_IFIFO => "a FIFO",
        libc::S_IFSOCK => "a socket",
        libc::S_IFLNK => "a symbolic link",
        _ => "not a regular file",
    };
    Err(format!(
        "output {} exists and is {kind}; refusing to replace it (-o publishes the report by \
         renaming a new file over that name). Name a new or regular file, or leave out -o to \
         write no report file",
        final_path.display()
    ))
}

pub(super) fn unlinkat(directory: &std::fs::File, name: &CString) -> std::io::Result<()> {
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

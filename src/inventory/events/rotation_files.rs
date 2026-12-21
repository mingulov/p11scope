//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/events.rs

use super::*;

/// Name a stdout transport failure for the shed accounting: a
/// closed reader reads as broken pipe, never a bare errno.
pub(super) fn describe_write_error(error: &std::io::Error) -> ShedReason {
    if error.kind() == std::io::ErrorKind::BrokenPipe {
        return ShedReason::new("broken_pipe", "broken pipe: the stdout reader closed");
    }
    ShedReason::new("write_error", format!("stdout write failed: {error}"))
}

pub(super) fn rotated_path(live: &Path, seq: u64) -> PathBuf {
    let mut name = live
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "events.jsonl".to_string());
    name.push('.');
    name.push_str(&seq.to_string());
    live.with_file_name(name)
}

/// Continue the rotation sequence past any prior run's files so two
/// runs sharing one directory never collide on a rotated name.
pub(super) fn next_rotation_seq(live: &Path) -> u64 {
    let parent = live.parent().unwrap_or_else(|| Path::new("."));
    let prefix = live
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut max: Option<u64> = None;
    let Ok(entries) = std::fs::read_dir(parent) else {
        return 1;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name.strip_prefix(prefix.as_str()) else {
            continue;
        };
        let Some(number) = suffix.strip_prefix('.') else {
            continue;
        };
        if let Ok(seq) = number.parse::<u64>() {
            max = Some(max.map_or(seq, |best| best.max(seq)));
        }
    }
    max.map_or(1, |best| best.saturating_add(1))
}

/// Open (or truncate) the live event file with the `-o` hardening. See
/// [`EventWriter::create`] for the policy and its one documented
/// difference (immediate truncate).
pub(super) fn open_event_live_file(path: &Path) -> Result<File, String> {
    let stream =
        crate::output::create_private_stream(path).map_err(|error| open_failed(path, error))?;
    stream.begin().map_err(|error| open_failed(path, error))
}

/// The refusal for a failed event-stream open. When the name holds a
/// target the stream must never touch, the kind is named explicitly —
/// a symlink, FIFO, socket, device or directory — instead of surfacing
/// the bare errno (`ELOOP`, `ENXIO`) the hardened open failed with.
/// Advisory only: the open itself is the enforcement, so a name that
/// raced past this check is still refused by `O_NOFOLLOW`/ownership.
pub(super) fn open_failed(path: &Path, error: String) -> String {
    if let Some(kind) = existing_target_kind(path) {
        format!(
            "refusing to open event stream {}: it is {kind}; leaving it as it was ({error})",
            path.display()
        )
    } else {
        format!("opening event stream {} failed: {error}", path.display())
    }
}

/// What the failed open found at the name, when it found a target the
/// stream must never touch. Kind names match `-o`
/// (`output::check_final_name`).
pub(super) fn existing_target_kind(path: &Path) -> Option<&'static str> {
    use std::os::unix::fs::FileTypeExt as _;
    let kind = std::fs::symlink_metadata(path).ok()?.file_type();
    if kind.is_symlink() {
        Some("a symbolic link")
    } else if kind.is_fifo() {
        Some("a FIFO")
    } else if kind.is_socket() {
        Some("a socket")
    } else if kind.is_char_device() {
        Some("a character device")
    } else if kind.is_block_device() {
        Some("a block device")
    } else if kind.is_dir() {
        Some("a directory")
    } else {
        None
    }
}

/// Rename the live file to its rotated name without following or
/// clobbering a planted entry. The sequence is fresh
/// ([`next_rotation_seq`] skips prior files), so anything at the target
/// is a race or an attack: refuse it. The rename itself uses
/// `RENAME_NOREPLACE` so a name that appears between the check and the
/// rename is not replaced either.
pub(super) fn rename_live_to_rotated(live: &Path, rotated: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(rotated) {
        Ok(_) => {
            return Err(format!(
                "rotating event stream {} to {} failed: target exists; refusing to replace it",
                live.display(),
                rotated.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "checking rotation target {} failed: {error}",
                rotated.display()
            ));
        }
    }
    match rename_noreplace(live, rotated) {
        Ok(()) => Ok(()),
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => Err(format!(
            "rotating event stream {} to {} failed: target appeared during rotation; refusing to replace it",
            live.display(),
            rotated.display()
        )),
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
            // Filesystem without RENAME_NOREPLACE: re-check, then plain
            // rename. The remaining check-then-rename window needs write
            // access to a parent the live-file open already trusted.
            match std::fs::symlink_metadata(rotated) {
                Ok(_) => Err(format!(
                    "rotating event stream {} to {} failed: target exists; refusing to replace it",
                    live.display(),
                    rotated.display()
                )),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::rename(live, rotated).map_err(|error| {
                        format!(
                            "rotating event stream {} to {} failed: {error}",
                            live.display(),
                            rotated.display()
                        )
                    })
                }
                Err(error) => Err(format!(
                    "checking rotation target {} failed: {error}",
                    rotated.display()
                )),
            }
        }
        Err(error) => Err(format!(
            "rotating event stream {} to {} failed: {error}",
            live.display(),
            rotated.display()
        )),
    }
}

/// `renameat2(..., RENAME_NOREPLACE)` on paths, so a libc without the
/// wrapper still links. EEXIST when the new name exists; EINVAL when the
/// filesystem does not support the flag.
pub(super) fn rename_noreplace(old: &Path, new: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let old = std::ffi::CString::new(old.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    let new = std::ffi::CString::new(new.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    // SAFETY: both names are NUL-terminated C strings that outlive the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Whether a retained victim owned by `owner` is evicted: the
/// caller's own, or — as root — one this run handed over, to the sudo
/// invoker or to the explicit `--output-owner`. Gids play no role.
pub(super) fn eviction_handover_accepts(
    owner: u32,
    current: u32,
    sudo: Option<u32>,
    named: Option<u32>,
) -> bool {
    owner == current || (current == 0 && (Some(owner) == sudo || Some(owner) == named))
}

/// Remove one retention victim without following a symlink. The victim
/// must be a regular file owned by the caller — anything this run
/// rotated there was — or, after a handover, by the handover target;
/// otherwise it is refused and left as it was. A missing file is
/// already evicted.
pub(super) fn remove_retained_file(victim: &Path) -> Result<(), String> {
    let metadata = match std::fs::symlink_metadata(victim) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "evicting retained event file {} failed: {error}",
                victim.display()
            ));
        }
    };
    if !metadata.is_file() {
        return Err(format!(
            "refusing to evict retained event file {}: not a regular file; refusing to remove it",
            victim.display()
        ));
    }
    {
        use std::os::unix::fs::MetadataExt as _;
        let owner = metadata.uid();
        let current = unsafe { libc::geteuid() } as u32;
        // Rotations this run handed over are evicted like the caller's
        // own; anything else keeps the refusal. Victims are always this
        // run's rotations, whose ownership follows the live file.
        let sudo = crate::output::sudo_invoker().map(|(uid, _)| uid);
        let named = crate::output::output_owner().map(|(uid, _)| uid);
        if !eviction_handover_accepts(owner, current, sudo, named) {
            return Err(format!(
                "refusing to evict retained event file {}: owned by uid {owner}; refusing to remove it",
                victim.display()
            ));
        }
    }
    match std::fs::remove_file(victim) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "evicting retained event file {} failed: {error}",
            victim.display()
        )),
    }
}

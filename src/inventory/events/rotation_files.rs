//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/events.rs

use super::*;
use scopekit_identity::file::allowlist::renumbers;
use scopekit_identity::file::opened::file_system_magic;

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

/// Exact rotation-namespace spelling of [`rotated_path`]:
/// `<live basename>.<canonical decimal u64>`. The report and the diagnostics
/// alias checks both ask here.
pub(crate) fn is_rotation_name(name: &std::ffi::OsStr, prefix: &str) -> bool {
    let Some(number) = name.to_str().and_then(|name| name.strip_prefix(prefix)) else {
        return false;
    };
    number
        .parse::<u64>()
        .is_ok_and(|sequence| sequence.to_string() == number)
}

/// Continue the rotation sequence past any prior run's files so two
/// runs sharing one directory never collide on a rotated name. It reads the
/// directory the live file was opened in: a bare relative name has no parent
/// path to read, and a path may name another directory by now.
pub(super) fn next_rotation_seq(directory: &File, live: &Path) -> u64 {
    let held = format!("/proc/self/fd/{}", directory.as_raw_fd());
    let prefix = live
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut max: Option<u64> = None;
    let Ok(entries) = std::fs::read_dir(held) else {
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
/// difference (immediate truncate). The second file is the directory it was
/// opened in, which rotation renames within.
pub(super) fn open_event_live_file(path: &Path) -> Result<(File, File), String> {
    let stream =
        crate::output::create_private_stream(path).map_err(|error| open_failed(path, error))?;
    let directory = stream
        .held_directory()
        .map_err(|error| open_failed(path, error.to_string()))?;
    let file = stream.begin().map_err(|error| open_failed(path, error))?;
    Ok((file, directory))
}

/// The same for the next live file, in the directory held since the first
/// one: the stream stays there whatever its path names by now.
pub(super) fn reopen_event_live_file(directory: &File, path: &Path) -> Result<File, String> {
    let failed = |error: String| {
        let found = crate::output::entry_at(directory, path).ok().flatten();
        refusal(path, found.and_then(|entry| target_kind(entry.mode)), error)
    };
    let stream = crate::output::create_private_stream_in(directory, path).map_err(failed)?;
    stream.begin().map_err(failed)
}

/// The refusal for a failed event-stream open. When the name holds a
/// target the stream must never touch, the kind is named explicitly —
/// a symlink, FIFO, socket, device or directory — instead of surfacing
/// the bare errno (`ELOOP`, `ENXIO`) the hardened open failed with.
/// Advisory only: the open itself is the enforcement, so a name that
/// raced past this check is still refused by `O_NOFOLLOW`/ownership.
pub(super) fn open_failed(path: &Path, error: String) -> String {
    use std::os::unix::fs::MetadataExt as _;
    let found = std::fs::symlink_metadata(path).ok();
    refusal(
        path,
        found.and_then(|found| target_kind(found.mode())),
        error,
    )
}

fn refusal(path: &Path, kind: Option<&str>, error: String) -> String {
    if let Some(kind) = kind {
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
fn target_kind(mode: u32) -> Option<&'static str> {
    match mode & libc::S_IFMT {
        libc::S_IFLNK => Some("a symbolic link"),
        libc::S_IFIFO => Some("a FIFO"),
        libc::S_IFSOCK => Some("a socket"),
        libc::S_IFCHR => Some("a character device"),
        libc::S_IFBLK => Some("a block device"),
        libc::S_IFDIR => Some("a directory"),
        _ => None,
    }
}

/// Rotation renames whatever is at the live name, and the marker then says it
/// holds this run's lines. Another file there (an editor saves by replacing
/// the file) is not ours to rename; `written` is the file the run writes.
pub(super) fn check_live_name(
    directory: &File,
    live: &Path,
    written: (u64, u64),
) -> Result<(), String> {
    match crate::output::entry_at(directory, live) {
        Ok(Some(found)) if found.identity != written && keeps_inode_numbers(directory) => {
            Err(format!(
                "rotating event stream {} failed: the name holds another file than the one \
                 this run writes; it was left as it is",
                live.display()
            ))
        }
        // A missing name fails the rename itself.
        Ok(_) => Ok(()),
        Err(error) => Err(format!(
            "checking event stream {} before rotation failed: {error}",
            live.display()
        )),
    }
}

/// Rename the live file to its rotated name without following or
/// clobbering a planted entry, inside the directory the live file was
/// opened in. The sequence is fresh ([`next_rotation_seq`] skips prior
/// files), so anything at the target is a race or an attack: refuse it. The
/// rename itself uses `RENAME_NOREPLACE` so a name that appears between the
/// check and the rename is not replaced either.
pub(super) fn rename_live_to_rotated(
    directory: &File,
    live: &Path,
    rotated: &Path,
) -> Result<(), String> {
    let refuse_existing = || match crate::output::entry_at(directory, rotated) {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(format!(
            "rotating event stream {} to {} failed: target exists; refusing to replace it",
            live.display(),
            rotated.display()
        )),
        Err(error) => Err(format!(
            "checking rotation target {} failed: {error}",
            rotated.display()
        )),
    };
    let failed = |error: std::io::Error| {
        format!(
            "rotating event stream {} to {} failed: {error}",
            live.display(),
            rotated.display()
        )
    };
    refuse_existing()?;
    match crate::output::rename_at_no_replace(directory, live, rotated) {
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
            refuse_existing()?;
            crate::output::rename_at(directory, live, rotated).map_err(failed)
        }
        Err(error) => Err(failed(error)),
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

/// Remove one retention victim without following a symlink. Only the file
/// this run rotated there is removed; anything else at the name is left in
/// place. That file must also be owned by the caller or, after a handover,
/// by the handover target; otherwise it is refused and left as it was. A
/// missing file is already evicted.
pub(super) fn remove_retained_file(
    directory: &File,
    victim: &Path,
    rotated: (u64, u64),
) -> Result<Eviction, String> {
    let failed = |error: std::io::Error| {
        format!(
            "evicting retained event file {} failed: {error}",
            victim.display()
        )
    };
    let Some(entry) = crate::output::entry_at(directory, victim).map_err(failed)? else {
        return Ok(Eviction::Done);
    };
    // A rotation is a regular file, so anything else is someone else's
    // whatever the filesystem does with inode numbers.
    if entry.mode & libc::S_IFMT != libc::S_IFREG
        || (entry.identity != rotated && keeps_inode_numbers(directory))
    {
        return Ok(Eviction::LeftAnotherFile);
    }
    let current = unsafe { libc::geteuid() } as u32;
    // Rotations this run handed over are evicted like the caller's own;
    // anything else keeps the refusal. Victims are always this run's
    // rotations, whose ownership follows the live file.
    let sudo = crate::output::sudo_invoker().map(|(uid, _)| uid);
    let named = crate::output::output_owner().map(|(uid, _)| uid);
    if !eviction_handover_accepts(entry.owner, current, sudo, named) {
        return Err(format!(
            "refusing to evict retained event file {}: owned by uid {}; refusing to remove it",
            victim.display(),
            entry.owner
        ));
    }
    // Check and unlink are two steps; in a held directory with the identity
    // just compared that is enough.
    match crate::output::remove_at(directory, victim) {
        Ok(()) => Ok(Eviction::Done),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Eviction::Done),
        Err(error) => Err(failed(error)),
    }
}

/// What retention did with a rotation's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Eviction {
    /// The rotation is gone, by this call or before it.
    Done,
    /// Someone put another file at the name; it is theirs and stays.
    LeftAnotherFile,
}

/// Where a number does not outlive the inode in memory, a changed one is no sign
/// of another file, and leaving such files would let the rotations grow without
/// end.
fn keeps_inode_numbers(directory: &File) -> bool {
    !file_system_magic(directory).is_ok_and(renumbers)
}

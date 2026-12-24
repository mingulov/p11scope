//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Names inside a held directory, for writers that rename later.

use super::*;
use std::ffi::OsStr;

fn name_of(path: &Path) -> std::io::Result<CString> {
    use std::os::unix::ffi::OsStrExt as _;
    CString::new(path.file_name().map_or(&b""[..], OsStr::as_bytes)).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })
}

/// What a name in a held directory is now; a symlink is itself, whatever
/// it points at.
pub(crate) struct HeldEntry {
    pub(crate) mode: u32,
    pub(crate) owner: u32,
    /// Device and inode.
    pub(crate) identity: (u64, u64),
}

/// The entry at the file name of `path` inside `directory`; `None` when
/// there is none.
pub(crate) fn entry_at(
    directory: &std::fs::File,
    path: &Path,
) -> std::io::Result<Option<HeldEntry>> {
    match metadata_at(directory, &name_of(path)?) {
        Ok(found) => Ok(Some(HeldEntry {
            mode: found.mode,
            owner: found.owner,
            identity: (found.identity.device, found.identity.inode),
        })),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Removes the file name of `path` inside `directory`.
pub(crate) fn remove_at(directory: &std::fs::File, path: &Path) -> std::io::Result<()> {
    unlinkat(directory, &name_of(path)?)
}

/// Renames the file name of `from` to that of `to` inside `directory`, never
/// replacing: EEXIST when `to` exists, EINVAL when the filesystem cannot.
pub(crate) fn rename_at_no_replace(
    directory: &std::fs::File,
    from: &Path,
    to: &Path,
) -> std::io::Result<()> {
    renameat_noreplace(directory, &name_of(from)?, directory, &name_of(to)?)
}

/// The same rename where the filesystem cannot refuse to replace.
pub(crate) fn rename_at(directory: &std::fs::File, from: &Path, to: &Path) -> std::io::Result<()> {
    renameat(directory, &name_of(from)?, directory, &name_of(to)?)
}

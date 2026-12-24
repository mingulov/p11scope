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

/// Whether `directory` has anything at the file name of `path`; a symlink
/// counts, whatever it points at.
pub(crate) fn name_exists_at(directory: &std::fs::File, path: &Path) -> std::io::Result<bool> {
    match metadata_at(directory, &name_of(path)?) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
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

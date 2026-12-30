//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Files the BPF linker reads besides the Rust sources (the native bitcode),
//! kept beside the source stages under a path made from their content.
//!
//! The linker takes each file by its full path, and that path is part of the
//! compiler flags cargo records for the object. A path under `OUT_DIR` differs
//! in every checkout, so a copied target folder never counted as built. A path
//! made only from content is the same everywhere, and still differs whenever
//! the bytes, or the linker that reads them, differ.

use super::{
    LOCK_SH, Sha256, StageError, StageLease, euid, hex_digest, lock_digest, open_verified_chain,
    os_error_reason, ownership_refusal,
};
use sha2::Digest as _;
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::{self, Write as _},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

/// Start of the name of an input folder; the rest is the 64-digit digest.
pub const INPUT_PREFIX: &str = "in-";

/// Keep `bytes` as `name` beside the stage and return its path. `salt` is what
/// else decides the result of linking the file, so a change there moves the
/// path too. The lease keeps the file from being pruned while it is held.
pub fn publish_linked_input(
    stage: &StageLease,
    name: &str,
    bytes: &[u8],
    salt: &str,
) -> Result<StageLease, StageError> {
    let root = stage
        .path
        .parent()
        .ok_or_else(|| StageError::PublishFailed {
            path: stage.path.display().to_string(),
            reason: "stage has no parent folder".to_string(),
        })?;
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update([0]);
    hasher.update(bytes);
    let folder_name = format!("{INPUT_PREFIX}{}", hex_digest(&hasher));
    let lock = lock_digest(root, &folder_name, LOCK_SH)?;
    let folder = root.join(&folder_name);
    let failed = |path: &Path, reason: String| StageError::PublishFailed {
        path: path.display().to_string(),
        reason,
    };
    match DirBuilder::new().mode(0o700).create(&folder) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(failed(&folder, os_error_reason(&error))),
    }
    let euid = euid();
    open_verified_chain(root, &folder, euid)?;
    let file = folder.join(name);
    if !holds(&file, bytes, euid) {
        // Another builder may write the same bytes at the same time: each
        // writes its own file and renames it into place.
        let temporary = folder.join(format!(".tmp-{}-{name}", std::process::id()));
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)
            .and_then(|mut handle| handle.write_all(bytes))
            .and_then(|()| std::fs::rename(&temporary, &file))
            .map_err(|error| failed(&file, os_error_reason(&error)))?;
        if !holds(&file, bytes, euid) {
            return Err(failed(&file, "written file does not verify".to_string()));
        }
    }
    // Pruning goes by the folder's age: a folder in use is a young one.
    File::open(&folder)
        .and_then(|handle| handle.set_modified(std::time::SystemTime::now()))
        .map_err(|error| failed(&folder, os_error_reason(&error)))?;
    Ok(StageLease {
        path: file,
        _lock: lock,
    })
}

/// Whether `file` is a plain file of ours with exactly these bytes.
fn holds(file: &Path, bytes: &[u8], euid: u32) -> bool {
    std::fs::symlink_metadata(file).is_ok_and(|metadata| {
        metadata.is_file() && ownership_refusal(metadata.uid(), euid, metadata.mode()).is_none()
    }) && std::fs::read(file).is_ok_and(|held| held == bytes)
}

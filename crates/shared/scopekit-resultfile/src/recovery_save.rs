//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-resultfile/src/lib.rs

use super::*;

/// Saves the finished temp file's bytes to a new `0600` file in the
/// recovery dir: `<program>-<yyyymmddThhmmssZ>-<pid>[.<seq>].<ext>`
/// (the `-o` extension, `json` when absent) via
/// `O_CREAT|O_EXCL|O_NOFOLLOW`, then `fsync` of the file and the dir.
/// A partial file on write/sync failure is unlinked again. Returns the
/// saved path.
/// Each chain root is attempted whole (re-reading the temp from the
/// start per attempt); a partial file on write/sync failure is
/// unlinked before falling through. Returns the saved path.
pub(super) fn save_recovered_capture<N: Names>(
    temp_file: &std::fs::File,
    dest: &Path,
    base: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    let chain = recovery_base_chain::<N>(base);
    save_over_chain::<N>(&chain, &mut |candidate| {
        save_capture_at::<N>(temp_file, dest, candidate)
    })
}

/// The whole-save attempt of a finished capture at one exact chain
/// root: re-reads the full document from the start, then saves it
/// there. The clone is an owned, seekable handle for the shared temp
/// ref (a dup shares the temp's offset, so each attempt re-seeks to
/// 0 first); redone for every root attempted, so a fall-through
/// never resumes a partial stream. Recovery only reads the temp —
/// every kept-temp reader opens its path fresh.
pub(super) fn save_capture_at<N: Names>(
    temp_file: &std::fs::File,
    dest: &Path,
    candidate: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    // An independent offset via a clone, so the temp's own offset is
    // untouched for the operator when the temp is kept. No recovery
    // dir is held yet, so a read failure here attempted this root.
    let mut src = temp_file.try_clone().map_err(|error| {
        RecoveryAttemptError::new(
            candidate.to_path_buf(),
            format!("reading finished capture for recovery failed: {error}"),
        )
    })?;
    use std::io::{Seek as _, SeekFrom};
    src.seek(SeekFrom::Start(0)).map_err(|error| {
        RecoveryAttemptError::new(
            candidate.to_path_buf(),
            format!("reading finished capture for recovery failed: {error}"),
        )
    })?;
    save_stream_at::<N>(&mut src, dest, candidate)
}

/// Saves finished in-memory bytes to a new `0600` file in the recovery
/// dir (same names, `O_EXCL` and `fsync` discipline as
/// [`save_recovered_capture`]), retrying across the recovery chain:
/// after a failed `-o` write the temp holds at most a partial write,
/// so the caller passes its complete document, re-sliced for every
/// root attempted, instead of the temp.
pub(super) fn save_recovered_bytes<N: Names>(
    bytes: &[u8],
    dest: &Path,
    base: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    let chain = recovery_base_chain::<N>(base);
    save_over_chain::<N>(&chain, &mut |candidate| {
        let mut src: &[u8] = bytes;
        save_stream_at::<N>(&mut src, dest, candidate)
    })
}

/// Serializes a report directly into a fresh recovery staging per
/// chain root (bounded writer, no whole-document `Vec`),
/// re-serializing per root attempted and finishing the first root
/// that accepts the complete render. A serialization failure
/// aborts that root's staging and falls through; deterministic
/// render failures exhaust honestly. Same error shapes as
/// [`save_stream_at`].
pub fn save_serialized_report<N: Names, T: ?Sized + serde::Serialize>(
    dest: &Path,
    report: &T,
) -> Result<PathBuf, RecoveryAttemptError> {
    let base = recovered_base_dir::<N>();
    let chain = recovery_base_chain::<N>(&base);
    save_over_chain::<N>(&chain, &mut |candidate| {
        let mut staging = RecoveryStaging::<N>::create_exact(dest, candidate)?;
        let name = staging
            .path
            .file_name()
            .expect("generated recovery path has a name")
            .to_string_lossy()
            .into_owned();
        let actual = staging.actual().to_path_buf();
        if let Err(error) = serde_json::to_writer_pretty(&mut staging, report) {
            drop(staging);
            return Err(RecoveryAttemptError::new(
                actual.clone(),
                format!(
                    "writing recovery file {name} in {} failed: {error}",
                    actual.display()
                ),
            ));
        }
        match staging.finish() {
            Ok(saved) => Ok(saved),
            Err((staging, error)) => {
                drop(staging);
                Err(RecoveryAttemptError::new(actual, error))
            }
        }
    })
}

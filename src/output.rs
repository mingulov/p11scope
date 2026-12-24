//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Atomic output publication: private temp file beside the target, identity
//! re-verified, fsync, rename.

use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod atomic_file;
mod handover;
mod held_names;
mod private_stream;
mod recovered_dir;
mod recovery_save;
mod staging;
mod staging_faults;
mod trace_file;
mod trusted_dir;
pub(crate) use atomic_file::{commit_failure_for_recovery_save, save_report_file_to_recovery};
use handover::{
    check_final_name, check_link_source, handover_new_file, linkat_unnamed, metadata_at,
    openat_profile, openat_stream, probe_handover, unlinkat, unnamed_link_source,
};
pub(crate) use held_names::{entry_at, remove_at, rename_at, rename_at_no_replace};
use private_stream::StreamOrigin;
pub(crate) use private_stream::create_private_stream_in;
pub use private_stream::{PrivateStream, create_private_stream};
#[cfg(test)]
use private_stream::{check_stream_file, create_private_stream_with};
pub(crate) use recovered_dir::{RecoveryAttemptError, recovered_base_dir, recovery_base_chain};
use recovered_dir::{
    account_name, chain_attempted_dir, fallback_timestamp, open_recovered_dir_or_sibling_fallback,
    recovery_parent_unusable, recovery_saved_note, warn_chain_fallback,
};
#[cfg(test)]
use recovered_dir::{recovered_production_base, recovery_base_chain_with_tmpdir};
#[cfg(test)]
use recovery_save::save_capture_at;
pub(crate) use recovery_save::save_serialized_report;
use recovery_save::{save_recovered_bytes, save_recovered_capture};
use scopekit_heldfile::publish::{renameat, renameat_noreplace};
#[cfg(test)]
use staging::copy_journal_chunked;
pub(crate) use staging::{RecoveryStaging, create_staging_over_chain, migrate_staging_over_chain};
use staging::{finish_staging_over_chain, save_over_chain, save_stream_at};
#[cfg(test)]
pub(crate) use staging_faults::{
    StagingSyncFault, hold_recovery_fallback, hold_staging_fail_create,
    hold_staging_fail_next_create, hold_staging_fail_next_sync, hold_staging_fail_next_write,
    hold_staging_fail_sync, hold_staging_fail_write, hold_staging_fixed_name, hold_write_budget,
};
#[cfg(test)]
use staging_faults::{
    TEST_STAGING_FAIL_NEXT_CREATE, TEST_STAGING_FAIL_NEXT_SYNC, TEST_STAGING_FAIL_NEXT_WRITE,
    TEST_STAGING_FAIL_WRITE, test_recovery_fallback_enabled, test_staging_fail_create,
    test_staging_fail_next_create_armed, test_staging_fail_sync, test_staging_fixed_name,
    test_write_budget_consume, test_write_budget_remaining,
};
pub(crate) use trace_file::{FinishReportStream, TraceFileWriter, with_trace_file_sink};
use trusted_dir::{c_name, handover_target_for, open_output_directory, parse_sudo_id};
#[cfg(test)]
use trusted_dir::{
    directory_owner_trusted, handover_target, open_directory_nofollow_walk,
    open_output_directory_with, owner_refusal_message, sudo_output_target, uid_has_account,
    validate_trusted_directory,
};
pub(crate) use trusted_dir::{normalize_output_path, sudo_invoker};

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

struct AtMetadata {
    mode: u32,
    owner: u32,
    identity: FileIdentity,
}

impl AtMetadata {
    fn is_file(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFREG
    }
}

impl FileIdentity {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

/// A private temp file created beside a target path, published to that path
/// with an identity-verified `rename(2)` on `commit`. If never committed the
/// temp file is unlinked by `Drop`; after the capture, no failure path
/// unlinks the temp before a fallback has been tried — a document-write
/// failure saves the caller's complete bytes, and a sync, handover or
/// rename I/O failure retries once, then saves the finished capture, to
/// the per-euid recovery dir (`/var/tmp/p11scope-recovered-<euid>/`, 0700
/// owner-only, file 0600, with a fresh unique sibling when the base is
/// occupied) and fails (exit 1: the requested `-o` does not exist). Only
/// a final-name security refusal keeps the temp beside the destination
/// with a warning naming it, without a fallback.
///
/// Final-name policy (RB-1/HIGH-3, superseding F-48's "never stat the final
/// name"): `rename(2)` atomically replaces any non-directory, so renaming
/// blindly would replace a device node (`sudo ... -o /dev/null`), a FIFO, a
/// socket or a symlink (`-o /dev/stdout`), and would lose the whole capture
/// at the end on a directory. The final name is therefore checked, only
/// through the retained trusted directory and without following a symlink:
/// once in `create` (before the temp file exists, so a bad `-o` fails before
/// any capture) and again in `commit` right before publication. A name that
/// was absent is published with `RENAME_NOREPLACE`, so nothing that appears
/// there during the capture is ever replaced without being checked. The only
/// remaining window — a regular file swapped between the commit check and
/// the rename — needs write access to the trusted directory: in a sticky
/// directory that is the entry's own owner, who can then only lose their own
/// entry. `#[must_use]` makes a silently dropped unpublished file a
/// compile warning instead of a quiet no-op.
#[must_use = "an AtomicFile that is never committed unlinks its temp file on drop; publish it with commit()"]
pub struct AtomicFile {
    directory: std::fs::File,
    temp_file: std::fs::File,
    temp_name: CString,
    final_name: CString,
    final_path: PathBuf,
    identity: FileIdentity,
    /// The temp file's owner: the creator until commit hands it over,
    /// then the handover target. Identity checks compare against this,
    /// never against a fresh `geteuid`.
    owner: u32,
    /// The handover target decided at creation from the retained
    /// directory, applied at commit on the open descriptor.
    handover: Option<(u32, u32)>,
    cleanup: bool,
    /// Test-only sync fault: when `Some(errno)`, the pre-handover
    /// `sync_all` fails with that errno instead of syncing, so the
    /// sync-failure fallback is behaviorally pinned without fault
    /// injection. Production builds have no such field.
    #[cfg(test)]
    fail_sync_with: Option<i32>,
    /// Test-only write fault: when `Some(errno)`, `write_document`
    /// fails with that errno instead of writing, so the write-failure
    /// fallback is behaviorally pinned without fault injection.
    /// Production builds have no such field.
    #[cfg(test)]
    fail_write_with: Option<i32>,
    /// Test-only mid-stream fault: when `fail_write_with` is `Some`
    /// and this is `Some(remaining)`, the next `remaining`
    /// `write_document` calls succeed (writing to the temp) before
    /// failing. `None` fails immediately (the legacy behavior).
    /// Production builds have no such field.
    #[cfg(test)]
    fail_write_after: Option<usize>,
}

/// Why one commit attempt failed: a final-name security refusal keeps
/// the temp beside the destination without a fallback, while a sync,
/// handover or rename I/O error retries once, then falls back to the
/// recovery dir.
enum AttemptFailure {
    Refused(String),
    Failed(String),
}

/// Why an `-o` commit failed: what became of the finished capture. The
/// message is the operator-facing line its caller prints exactly once;
/// the kind tells callers with another delivery whether one is still needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitFailureKind {
    /// The capture was saved to the recovery dir; the message names
    /// the path. It must not be delivered again elsewhere (no stdout
    /// duplicate).
    SavedToRecovery,
    /// Both the `-o` save and the recovery save failed; the message
    /// carries both errors with `capture lost`. Another delivery may
    /// still rescue the capture as a last resort.
    RecoveryFailed,
    /// The temp was kept beside the destination (a final-name security
    /// refusal or a failed tamper check); no fallback was tried.
    KeptTemp,
}

/// A failed `-o` commit: the operator-facing message plus what became
/// of the finished capture. The streamed profile/metrics publisher
/// wraps it typed (via `anyhow::Error::new`) so a `SavedToRecovery`
/// failure suppresses the stdout rescue while the other kinds keep it.
#[derive(Debug, Clone)]
pub struct CommitFailure {
    message: String,
    kind: CommitFailureKind,
    saved: Option<PathBuf>,
}

impl CommitFailure {
    /// The operator-facing line its caller prints.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The operator-facing line, moved out.
    pub fn into_message(self) -> String {
        self.message
    }

    /// What became of the finished capture.
    pub fn kind(&self) -> CommitFailureKind {
        self.kind
    }

    /// The recovery-dir path holding the finished capture, if the
    /// commit saved one there.
    pub fn saved_to_recovery(&self) -> Option<&Path> {
        self.saved.as_deref()
    }
}

impl std::fmt::Display for CommitFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CommitFailure {}

/// Run-scoped `--output-owner` UID:GID, set once at command entry and
/// restored on exit (mirroring `cli::TEXT_VERBOSITY`), so the deep sink
/// code needs no new parameter. `u64::MAX` is unset; otherwise the uid
/// rides the high 32 bits and the gid the low 32. Lock-free like the
/// verbosity cell: `run` forks its child with this armed, and an
/// atomic needs no lock that a fork could strand. Only ids the parser
/// accepts are ever stored, so neither half is `u32::MAX` and no pair
/// collides with the unset value.
static OUTPUT_OWNER: AtomicU64 = AtomicU64::new(u64::MAX);

/// Sets the run-scoped output owner; returns the previous setting.
pub fn set_output_owner(owner: Option<(u32, u32)>) -> Option<(u32, u32)> {
    debug_assert!(!matches!(owner, Some((u32::MAX, _)) | Some((_, u32::MAX))));
    let next = owner.map_or(u64::MAX, |(uid, gid)| {
        (u64::from(uid) << 32) | u64::from(gid)
    });
    match OUTPUT_OWNER.swap(next, Ordering::SeqCst) {
        u64::MAX => None,
        raw => Some(((raw >> 32) as u32, raw as u32)),
    }
}

/// Parses `--output-owner UID[:GID]`: two numeric non-root ids below
/// `u32::MAX`, the GID defaulting to the UID. Unlike the sudo pair,
/// the ids need no passwd entry — a container bind mount's host owner
/// normally has none inside the image.
pub(crate) fn parse_output_owner(value: &str) -> Result<(u32, u32), String> {
    let shape =
        || format!("--output-owner expects UID[:GID] with numeric non-root ids (got {value:?})");
    let (uid, gid) = match value.split_once(':') {
        Some((uid, gid)) => (uid, Some(gid)),
        None => (value, None),
    };
    let uid = parse_sudo_id(OsStr::new(uid)).ok_or_else(shape)?;
    let gid = match gid {
        None => uid,
        Some(gid) => parse_sudo_id(OsStr::new(gid)).ok_or_else(shape)?,
    };
    Ok((uid, gid))
}

/// Refuses `--output-owner` away from root: only root can hand the
/// report to another user. `None` when the flag is absent or the
/// caller is root.
pub fn output_owner_root_refusal(owner: Option<(u32, u32)>) -> Option<String> {
    let (uid, gid) = owner?;
    if unsafe { libc::geteuid() } == 0 {
        return None;
    }
    Some(format!(
        "--output-owner {uid}:{gid} needs root: only root can hand the report to another user. Run as root or omit the flag."
    ))
}

/// The run-scoped `--output-owner` pair, if the command armed one.
pub(crate) fn output_owner() -> Option<(u32, u32)> {
    match OUTPUT_OWNER.load(Ordering::SeqCst) {
        u64::MAX => None,
        raw => Some(((raw >> 32) as u32, raw as u32)),
    }
}

/// Serializes tests that override the recovery directory: the override
/// is a process-global env var, so concurrent tests would race on it.
/// Shared by the output twins and the streamed-publish twins in `run`,
/// so no test writes the production `/var/tmp` path.
#[cfg(test)]
static RECOVERED_OVERRIDE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Holds the override lock and the env var for one fallback test.
/// Unsets the var on drop.
#[cfg(test)]
pub(crate) struct RecoveredOverrideGuard<'a> {
    _lock: std::sync::MutexGuard<'a, ()>,
}

#[cfg(test)]
pub(crate) fn hold_recovered_override(dir: &Path) -> RecoveredOverrideGuard<'_> {
    // A sibling twin that panicked while holding the lock must not
    // cascade into this test: recover the guard and fail (or pass)
    // on this test's own assertions.
    let lock = RECOVERED_OVERRIDE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // SAFETY: under the process-wide override lock, no other test
    // thread touches this variable.
    unsafe {
        std::env::set_var("P11SCOPE_TEST_RECOVERED_DIR", dir);
    }
    RecoveredOverrideGuard { _lock: lock }
}

#[cfg(test)]
impl Drop for RecoveredOverrideGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: still under the override lock; ours is the only writer.
        unsafe {
            std::env::remove_var("P11SCOPE_TEST_RECOVERED_DIR");
        }
    }
}

/// Test-only fault seam for report writes. The streamed arm: when
/// armed, the next report write renders fully (capturing the
/// complete emitted bytes), lands exactly the first N of them in the
/// temp, then fails with `ENOSPC` — a deterministic temp-write
/// failure at a chosen fault point, past setup (`set_len`/seek
/// succeed on the healthy temp). The trace arm trips a chosen write
/// or flush call of the line sink instead. Production builds compile
/// the branches out entirely.
#[cfg(test)]
pub(crate) mod fault_seam;

#[cfg(test)]
pub(crate) use tests::{atomic_file_test_fixture, atomic_file_test_fixture_read_only};

#[cfg(test)]
mod tests;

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

impl AtomicFile {
    /// Opens the parent directory, refuses a final name that exists and is
    /// not a regular file, and creates `.p11scope.<pid>.<seq>.tmp` beside
    /// `path` with `openat(O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW|O_CLOEXEC, 0o600)`,
    /// retrying seq 0..128 on collision. The handover target is decided
    /// here but applied at commit, so the live temp stays creator-owned
    /// 0600 for the whole capture; before the temp exists the target is
    /// proven on a throwaway sibling (fchown + unlink, same directory),
    /// so a refusal aborts before any capture instead of after it.
    pub fn create(path: &Path) -> Result<AtomicFile, String> {
        if path.as_os_str().as_bytes().last() == Some(&b'/') {
            return Err(format!(
                "output {} ends in `/`, so it names a directory; -o names the report file \
                 to write (for example {}observed-profile.json)",
                path.display(),
                path.display()
            ));
        }
        let final_path = normalize_output_path(path.to_path_buf())?;
        let directory_path = final_path
            .parent()
            .ok_or_else(|| format!("output {} has no parent", final_path.display()))?;
        let directory = open_output_directory(directory_path)?;
        let final_name = final_path
            .file_name()
            .ok_or_else(|| format!("output {} has no file name", final_path.display()))?;
        let final_name = c_name(final_name, "output file name")?;
        check_final_name(&directory, &final_name, &final_path)?;
        let handover = handover_target_for(&directory, &final_path)?;
        if let Some(target) = handover {
            probe_handover(&directory, target, &final_path)?;
        }
        for sequence in 0..128u32 {
            let temp_name =
                CString::new(format!(".p11scope.{}.{}.tmp", std::process::id(), sequence))
                    .expect("generated temporary output name has no NUL");
            match openat_profile(&directory, &temp_name) {
                Ok(temp_file) => {
                    let metadata = temp_file.metadata().map_err(|error| {
                        format!(
                            "checking temporary output beside {} failed: {error}",
                            final_path.display()
                        )
                    })?;
                    if !metadata.is_file() {
                        let _ = unlinkat(&directory, &temp_name);
                        return Err(format!(
                            "temporary output beside {} is not a regular file",
                            final_path.display()
                        ));
                    }
                    let identity = FileIdentity::from_metadata(&metadata);
                    let owner = unsafe { libc::geteuid() };
                    // Advisory pre-capture free-space check: one stderr
                    // line when the destination filesystem holds less
                    // than a rough report size class (1 MiB; profiles run
                    // tens of KiB to a few MiB), never a refusal. An
                    // unstatable filesystem just skips it.
                    {
                        const FREE_SPACE_FLOOR: u64 = 1 << 20;
                        let mut statvfs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
                        // SAFETY: fstatvfs writes a plain output struct on
                        // success; on failure the contents are untouched
                        // and the advisory is skipped.
                        if unsafe { libc::fstatvfs(directory.as_raw_fd(), statvfs.as_mut_ptr()) }
                            == 0
                        {
                            let statvfs = unsafe { statvfs.assume_init() };
                            let free = statvfs.f_bavail.saturating_mul(statvfs.f_frsize);
                            if free < FREE_SPACE_FLOOR {
                                let _ = crate::sink::try_stderr_line(
                                    &crate::render::escape_controls(&format!(
                                        "p11scope: warning: only {free} bytes free on the filesystem for {}; the report may not fit",
                                        final_path.display()
                                    )),
                                );
                            }
                        }
                    }
                    return Ok(Self {
                        directory,
                        temp_file,
                        temp_name,
                        final_name,
                        final_path,
                        identity,
                        owner,
                        handover,
                        cleanup: true,
                        #[cfg(test)]
                        fail_sync_with: None,
                        #[cfg(test)]
                        fail_write_with: None,
                        #[cfg(test)]
                        fail_write_after: None,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(format!(
                        "creating temporary output beside {} failed: {error}",
                        final_path.display()
                    ));
                }
            }
        }
        Err(format!(
            "cannot allocate a unique temporary output beside {}",
            final_path.display()
        ))
    }

    pub fn file(&mut self) -> &mut std::fs::File {
        &mut self.temp_file
    }

    /// Test-only: every `write_document` on this sink fails with
    /// `errno` instead of writing, so `-o` write-failure twins pin
    /// the recovery fallback without filling a disk.
    #[cfg(test)]
    pub(crate) fn set_fail_write_with(&mut self, errno: i32) {
        self.fail_write_with = Some(errno);
        self.fail_write_after = None;
    }

    /// Test-only: swaps the temp handle, so streamed-write twins can
    /// fail temp writes deterministically (a `/dev/full` handle) and
    /// drive the recovery dispatch without filling a disk.
    #[cfg(test)]
    pub(crate) fn set_temp_file_for_test(&mut self, temp: std::fs::File) {
        self.temp_file = temp;
    }

    /// Test-only: the next `successes` `write_document` calls succeed,
    /// then every later call fails with `errno`. Pins mid-stream
    /// short writes (a confirmed primary prefix plus a failing tail)
    /// without filling a disk.
    #[cfg(test)]
    pub(crate) fn set_fail_write_after(&mut self, successes: usize, errno: i32) {
        self.fail_write_with = Some(errno);
        self.fail_write_after = Some(successes);
    }

    /// Writes a finished in-memory document to the temp. `-o` call
    /// sites with the whole document in hand write through here (not
    /// `file()`), so a short write routes to
    /// `fail_write_with_recovery` with the complete bytes instead of
    /// dropping the capture.
    pub fn write_document(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(errno) = self.fail_write_with {
            if let Some(remaining) = self.fail_write_after.as_mut() {
                if *remaining > 0 {
                    *remaining -= 1;
                } else {
                    return Err(std::io::Error::from_raw_os_error(errno));
                }
            } else {
                return Err(std::io::Error::from_raw_os_error(errno));
            }
        }
        #[cfg(test)]
        if let Some(remaining) = test_write_budget_remaining() {
            if bytes.len() as u64 > remaining {
                return Err(std::io::Error::from_raw_os_error(libc::ENOSPC));
            }
            test_write_budget_consume(bytes.len() as u64);
        }
        std::io::Write::write_all(&mut self.temp_file, bytes)
    }

    /// Saves a finished in-memory document to the recovery dir after
    /// its `-o` write failed (ENOSPC/EDQUOT at `write_document`): the
    /// temp holds at most a partial write, so the fallback carries
    /// the caller's complete bytes, never the temp. There is no
    /// retry — a full destination stays full — the recovery dir on
    /// its own filesystem is the retry. Consumes the sink; `Drop`
    /// unlinks the partial temp, which stays this run's private file
    /// (a short write changes no identity). Reports the same typed
    /// failure as `commit_with_outcome` with the same operator lines,
    /// so callers treat a saved fallback identically.
    pub fn fail_write_with_recovery(self, bytes: &[u8], write_error: String) -> CommitFailure {
        let base = recovered_base_dir();
        match save_recovered_bytes(bytes, &self.final_path, &base) {
            Ok(saved) => {
                let euid = unsafe { libc::geteuid() } as u32;
                let note = recovery_saved_note(euid, account_name(euid).as_deref());
                CommitFailure {
                    message: format!(
                        "writing {} failed: {write_error}; capture saved to {} {note}",
                        self.final_path.display(),
                        saved.display()
                    ),
                    kind: CommitFailureKind::SavedToRecovery,
                    saved: Some(saved),
                }
            }
            Err(e2) => CommitFailure {
                message: format!(
                    "writing {} failed: {write_error}; saving to {} also failed: {}; capture lost",
                    self.final_path.display(),
                    e2.attempted().display(),
                    e2.message(),
                ),
                kind: CommitFailureKind::RecoveryFailed,
                saved: None,
            },
        }
    }

    /// Saves a finished streaming export (already in `staging`) to
    /// the recovery dir after its `-o` write failed: the temp holds at
    /// most a partial write, so the fallback carries the staging's
    /// complete bytes, never the temp. A failed finish replays those
    /// bytes across the chain before declaring loss. Consumes the
    /// sink and the staging; `Drop` unlinks the partial temp.
    /// Reports through the shared typed constructor. The caller
    /// checks cancellation before calling: a cancelled export aborts
    /// its staging instead of finishing it.
    pub(crate) fn fail_streaming_write_with_recovery(
        self,
        staging: RecoveryStaging,
        write_error: String,
    ) -> CommitFailure {
        let base = recovered_base_dir();
        let chain = recovery_base_chain(&base);
        let saved = finish_staging_over_chain(&chain, staging, &self.final_path);
        commit_failure_for_recovery_save(&self.final_path, write_error, saved)
    }

    /// The final report path, for error and fallback lines naming it.
    pub fn path(&self) -> &Path {
        &self.final_path
    }

    /// Identity of the existing final name in the retained directory. This
    /// remains the actual publication target if its parent pathname moves.
    pub(crate) fn destination_identity(&self) -> Result<Option<(u64, u64)>, String> {
        if !check_final_name(&self.directory, &self.final_name, &self.final_path)? {
            return Ok(None);
        }
        match metadata_at(&self.directory, &self.final_name) {
            Ok(metadata) => Ok(Some((metadata.identity.device, metadata.identity.inode))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!(
                "checking output {} identity failed: {error}",
                self.final_path.display()
            )),
        }
    }

    /// Re-verifies the temp identity (regular file, same dev/ino, owner,
    /// mode & 0o077 == 0), then attempts the publish — pre-handover
    /// `sync_all`, handover to the target decided at creation, re-check
    /// of the final name, rename — twice: the first I/O failure retries
    /// once for transient NFS/FUSE hiccups, and a second failure saves
    /// the finished capture to the per-euid recovery dir
    /// (`/var/tmp/p11scope-recovered-<euid>/`, 0700 owner-only, file 0600
    /// `p11scope-<yyyymmddThhmmssZ>-<pid>.<ext>`) instead of unlinking
    /// it, and fails (exit 1: the requested `-o` does not exist). Only a
    /// final-name security refusal keeps the temp beside the destination
    /// with a warning naming it, without a fallback. A tampered temp
    /// (identity check) fails closed with the temp left in place. After
    /// the capture, no failure path unlinks the temp before a fallback
    /// has been tried (document writes route through
    /// `fail_write_with_recovery`); when both the `-o` save and the
    /// recovery save fail, the error carries both failures with
    /// `capture lost`. `commit_with_outcome` reports the same failure
    /// typed, so callers with another delivery (the profile/metrics
    /// stdout rescue) can tell a recovery-dir save — which must not be
    /// rescued again — from a loss.
    pub fn commit(self) -> Result<(), String> {
        self.commit_with_outcome()
            .map_err(|failure| failure.into_message())
    }

    /// The typed commit: the same publish, retry and recovery-dir
    /// fallback as [`AtomicFile::commit`], but the failure carries
    /// what became of the finished capture. A saved fallback must not
    /// be delivered again elsewhere; a lost or kept capture may still
    /// be rescued as a last resort.
    pub fn commit_with_outcome(mut self) -> Result<(), CommitFailure> {
        if let Err(error) = self.verify_temp_identity() {
            // Fail-closed tamper check: the name is no longer this run's
            // file (or a concurrent chmod/fchown raced the two stats).
            // Never delete, never publish, never fall back — leave
            // whatever stands at the name for inspection.
            self.cleanup = false;
            return Err(CommitFailure {
                message: error,
                kind: CommitFailureKind::KeptTemp,
                saved: None,
            });
        }
        let first = self.try_commit_once();
        if first.is_ok() {
            return Ok(());
        }
        if self.try_commit_once().is_ok() {
            return Ok(());
        }
        match first.expect_err("a failed first attempt carries its error") {
            AttemptFailure::Refused(refusal) => {
                self.cleanup = false;
                let temp_path = self.temp_path();
                Err(CommitFailure {
                    message: format!(
                        "{refusal}; kept {} (report not deleted)",
                        temp_path.display()
                    ),
                    kind: CommitFailureKind::KeptTemp,
                    saved: None,
                })
            }
            AttemptFailure::Failed(e1) => {
                let base = recovered_base_dir();
                match save_recovered_capture(&self.temp_file, &self.final_path, &base) {
                    Ok(saved) => {
                        let euid = unsafe { libc::geteuid() } as u32;
                        let note = recovery_saved_note(euid, account_name(euid).as_deref());
                        Err(CommitFailure {
                            message: format!(
                                "writing {} failed: {e1}; capture saved to {} {note}",
                                self.final_path.display(),
                                saved.display()
                            ),
                            kind: CommitFailureKind::SavedToRecovery,
                            saved: Some(saved),
                        })
                    }
                    Err(e2) => Err(CommitFailure {
                        message: format!(
                            "writing {} failed: {e1}; saving to {} also failed: {}; capture lost",
                            self.final_path.display(),
                            e2.attempted().display(),
                            e2.message(),
                        ),
                        kind: CommitFailureKind::RecoveryFailed,
                        saved: None,
                    }),
                }
                // cleanup stays true: Drop unlinks the temp only while it
                // is still this run's private file.
            }
        }
    }

    /// One publish attempt: pre-handover sync, handover to the target
    /// decided at creation, re-check of the final name, rename. On
    /// success the temp is published and cleanup is disarmed. On failure
    /// the temp is untouched for the retry and the fallback.
    fn try_commit_once(&mut self) -> Result<(), AttemptFailure> {
        #[cfg(test)]
        if let Some(errno) = self.fail_sync_with {
            return Err(AttemptFailure::Failed(format!(
                "syncing temporary output beside {} failed: {}",
                self.final_path.display(),
                std::io::Error::from_raw_os_error(errno)
            )));
        }
        if let Err(error) = self.temp_file.sync_all() {
            return Err(AttemptFailure::Failed(format!(
                "syncing temporary output beside {} failed: {error}",
                self.final_path.display()
            )));
        }
        self.hand_over_at_commit().map_err(AttemptFailure::Failed)?;
        self.publish()?;
        // The report is published at this point; a directory fsync that the
        // filesystem cannot honour must not turn a complete run into a failure.
        let _ = self.directory.sync_all();
        self.cleanup = false;
        Ok(())
    }

    /// The rename itself, fail-closed on the final name: an absent name is
    /// claimed with `RENAME_NOREPLACE`; anything that exists there is checked
    /// to be a regular file first. A filesystem without `RENAME_NOREPLACE`
    /// (EINVAL) falls back to the checked plain rename. A security refusal
    /// (non-regular final name) is `Refused` (keep the temp, no fallback);
    /// a rename errno is `Failed` (retry, then fall back).
    fn publish(&self) -> Result<(), AttemptFailure> {
        let failed = |error: std::io::Error| {
            AttemptFailure::Failed(format!(
                "publishing output {} failed: {error}",
                self.final_path.display()
            ))
        };
        let present = check_final_name(&self.directory, &self.final_name, &self.final_path)
            .map_err(AttemptFailure::Refused)?;
        if !present {
            match renameat_noreplace(
                &self.directory,
                &self.temp_name,
                &self.directory,
                &self.final_name,
            ) {
                Ok(()) => return Ok(()),
                // Something appeared at the name since the check (EEXIST), or
                // the filesystem lacks RENAME_NOREPLACE (EINVAL): check what
                // is there now before the plain rename below.
                Err(error) if matches!(error.raw_os_error(), Some(code) if code == libc::EEXIST || code == libc::EINVAL) =>
                {
                    check_final_name(&self.directory, &self.final_name, &self.final_path)
                        .map_err(AttemptFailure::Refused)?;
                }
                Err(error) => return Err(failed(error)),
            }
        }
        renameat(
            &self.directory,
            &self.temp_name,
            &self.directory,
            &self.final_name,
        )
        .map_err(failed)
    }

    /// The temp sibling's path beside the final name, for the kept-temp
    /// warning when publish fails. The names are generated without NUL and
    /// the final path always has a parent (checked in `create`).
    fn temp_path(&self) -> PathBuf {
        let name = self
            .temp_name
            .to_str()
            .expect("generated temporary output name is UTF-8");
        self.final_path
            .parent()
            .map(|parent| parent.join(name))
            .unwrap_or_else(|| PathBuf::from(name))
    }

    /// Hands the finished report to the handover target decided at
    /// creation: `fchown` plus an explicit `0600` on the open
    /// descriptor, never by path, so no symlink can redirect it, then a
    /// sync of the new owner/mode so a crash cannot persist the later
    /// rename with pre-handover ownership. Without a target this keeps
    /// the creator's ownership. Once the `fchown` succeeds the recorded
    /// owner is the target.
    ///
    /// Any failure in this sequence — the create-time probe passed but
    /// the filesystem refused the real file (`fchown`), or the
    /// post-handover chmod/sync refused — returns the error naming the
    /// path: the caller retries once, then saves the finished capture to
    /// the recovery dir instead of publishing an unhanded report.
    // The fchown site keeps its explicit `return Err` (rather than `?`)
    // so the three failure sites stay parallel and pinnable.
    #[allow(clippy::question_mark)]
    fn hand_over_at_commit(&mut self) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt as _;
        let Some((uid, gid)) = self.handover else {
            return Ok(());
        };
        if let Err(error) = handover_new_file(&self.temp_file, Some((uid, gid)), &self.final_path) {
            return Err(error);
        }
        self.owner = uid;
        if let Err(error) = self
            .temp_file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
        {
            return Err(format!(
                "setting output {} private after handing it to uid {uid}, gid {gid} failed: {error}",
                self.final_path.display()
            ));
        }
        // Persist the new owner/mode before publication: without this
        // sync an OS crash between commit and inode writeback could
        // persist the rename with pre-handover ownership.
        if let Err(error) = self.temp_file.sync_all() {
            return Err(format!(
                "syncing output {} after handing it to uid {uid}, gid {gid} failed: {error}",
                self.final_path.display()
            ));
        }
        Ok(())
    }

    fn verify_temp_identity(&self) -> Result<(), String> {
        let metadata = metadata_at(&self.directory, &self.temp_name).map_err(|error| {
            format!(
                "temporary output identity check for {} failed: {error}",
                self.final_path.display()
            )
        })?;
        // The owner recorded at creation: the creator (the handover
        // target only after commit hands the finished file over).
        if !metadata.is_file()
            || metadata.identity != self.identity
            || metadata.owner != self.owner
            || metadata.mode & 0o077 != 0
        {
            return Err(format!(
                "temporary output identity/owner/mode for {} does not match the retained private regular file",
                self.final_path.display()
            ));
        }
        let held = self.temp_file.metadata().map_err(|error| {
            format!(
                "checking retained temporary output for {} failed: {error}",
                self.final_path.display()
            )
        })?;
        if !held.is_file()
            || FileIdentity::from_metadata(&held) != self.identity
            || held.uid() != self.owner
            || held.mode() & 0o077 != 0
        {
            return Err(format!(
                "retained temporary output identity/owner/mode for {} changed",
                self.final_path.display()
            ));
        }
        Ok(())
    }
}

/// The one typed failure constructor for report-write recovery: every
/// report write that fails with bytes in hand (buffered documents,
/// re-rendered streamed reports, partial trace prefixes) reports
/// through here, so the save line, the loss line, the kind and the
/// saved path stay identical across sites.
pub(crate) fn commit_failure_for_recovery_save(
    dest: &Path,
    write_error: String,
    saved: Result<PathBuf, RecoveryAttemptError>,
) -> CommitFailure {
    match saved {
        Ok(saved) => {
            let euid = unsafe { libc::geteuid() } as u32;
            let note = recovery_saved_note(euid, account_name(euid).as_deref());
            CommitFailure {
                message: format!(
                    "writing {} failed: {write_error}; capture saved to {} {note}",
                    dest.display(),
                    saved.display()
                ),
                kind: CommitFailureKind::SavedToRecovery,
                saved: Some(saved),
            }
        }
        Err(e2) => CommitFailure {
            message: format!(
                "writing {} failed: {write_error}; saving to {} also failed: {}; capture lost",
                dest.display(),
                e2.attempted().display(),
                e2.message(),
            ),
            kind: CommitFailureKind::RecoveryFailed,
            saved: None,
        },
    }
}

/// Saves a live report file's prefix to the recovery dir after its
/// `-o` write failed, for writers without an `AtomicFile` sink (the
/// trace line stream re-saves its partial prefix this way): the
/// on-disk prefix streamed with `pread`-style reads (the shared
/// offset never moves), plus the caller's unflushed tail, plus the
/// in-flight input when the failure was found during a write (empty
/// on flush failures). Re-read per chain root, so arbitrarily large
/// partials stay bounded. Same typed failure as
/// [`AtomicFile::fail_write_with_recovery`].
pub(crate) fn save_report_file_to_recovery(
    source: &std::fs::File,
    buffered: &[u8],
    in_flight: &[u8],
    dest: &Path,
    write_error: String,
) -> CommitFailure {
    use std::io::Read as _;
    struct OffsetReader<'a> {
        file: &'a std::fs::File,
        offset: u64,
    }
    impl std::io::Read for OffsetReader<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            use std::os::unix::fs::FileExt as _;
            loop {
                match self.file.read_at(out, self.offset) {
                    Ok(0) => return Ok(0),
                    Ok(n) => {
                        self.offset += n as u64;
                        return Ok(n);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
        }
    }
    let base = recovered_base_dir();
    let chain = recovery_base_chain(&base);
    let saved = save_over_chain(&chain, &mut |candidate| {
        let reader = OffsetReader {
            file: source,
            offset: 0,
        };
        let mut src = reader.chain(buffered).chain(in_flight);
        save_stream_at(&mut src, dest, candidate)
    });
    commit_failure_for_recovery_save(dest, write_error, saved)
}

impl Drop for AtomicFile {
    /// Unlinks the temp name only while it is still this run's private
    /// file: Drop must not unlink a file it did not create. The check and
    /// the `unlinkat` are two steps (J-02sp#7), and that window is the
    /// trusted-directory boundary, accepted: only a writer the directory
    /// check already admits (its owner, root, or in a sticky directory the
    /// entry's own owner) can swap `.p11scope.<pid>.<seq>.tmp` in between,
    /// and then only loses an entry it could remove itself — `unlinkat`
    /// never follows a symlink and touches nothing but that name.
    fn drop(&mut self) {
        if self.cleanup
            && metadata_at(&self.directory, &self.temp_name).is_ok_and(|metadata| {
                metadata.is_file()
                    && metadata.identity == self.identity
                    && metadata.owner == self.owner
                    && metadata.mode & 0o077 == 0
            })
        {
            let _ = unlinkat(&self.directory, &self.temp_name);
        }
    }
}

/// The trace `-o` sink between its fail-fast preflight and the start of the
/// capture (M-2). Opening it proves the path is usable before discovery and
/// attach, but a capture can still fail after that, so nothing a previous
/// run left at the name is changed until [`PrivateStream::begin`]: the
/// capture has attached and is about to write its first line.
///
/// A name that does not exist yet is not created at preflight: the stream
/// holds an unnamed private `O_TMPFILE` file and links it at the name in
/// `begin` (J-02sp#7), so a stream dropped before it began has no name to
/// unlink and a crash leaves nothing behind. Only on a filesystem without
/// `O_TMPFILE` is the file created at preflight; dropping such a stream
/// unbegun removes it only while it is still that file (the remaining
/// check-then-unlink window needs a writer the trusted-directory check
/// already admits). A file that existed is left byte-for-byte and
/// mode-for-mode as it was.
#[must_use = "a PrivateStream that never begins leaves the previous file untouched; call begin() once the capture starts"]
pub struct PrivateStream {
    directory: std::fs::File,
    file: Option<std::fs::File>,
    final_name: CString,
    final_path: PathBuf,
    identity: FileIdentity,
    origin: StreamOrigin,
    /// The handover decided at preflight from the retained
    /// directory: files this stream created are handed to it, and a
    /// pre-existing file the target owns is accepted like the
    /// caller's own. Never handed to a file the stream did not create.
    handover_target: Option<(u32, u32)>,
}

/// How a trace sink's file reaches its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamOrigin {
    /// A regular file the caller owned was already at the name.
    Existing,
    /// An unnamed `O_TMPFILE` file, linked at the name by `begin`.
    Unnamed,
    /// Created at the name at preflight (no `O_TMPFILE` support).
    Created,
}

impl PrivateStream {
    /// The `-o` path this stream writes, for recovery notes.
    pub(crate) fn final_path(&self) -> &Path {
        &self.final_path
    }

    /// The capture has started: make the file private (0600) and empty, and
    /// hand it to the writer.
    pub fn begin(mut self) -> Result<std::fs::File, String> {
        use std::os::unix::fs::PermissionsExt as _;
        if self.origin == StreamOrigin::Unnamed {
            self.link_unnamed()?;
        }
        let file = self
            .file
            .as_ref()
            .expect("an unbegun PrivateStream holds its file");
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|error| {
                format!(
                    "setting output {} private failed: {error}",
                    self.final_path.display()
                )
            })?;
        file.set_len(0).map_err(|error| {
            format!(
                "truncating output {} failed: {error}",
                self.final_path.display()
            )
        })?;
        Ok(self
            .file
            .take()
            .expect("an unbegun PrivateStream holds its file"))
    }

    /// Gives the unnamed file its name. A name that appeared since the
    /// preflight is opened instead, under the same checks as a file that
    /// existed then, and truncated by `begin` like one.
    fn link_unnamed(&mut self) -> Result<(), String> {
        let file = self
            .file
            .as_ref()
            .expect("an unbegun PrivateStream holds its file");
        match linkat_unnamed(file, &self.directory, &self.final_name) {
            Ok(()) => {
                self.origin = StreamOrigin::Created;
                Ok(())
            }
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                let (file, origin) = openat_stream(&self.directory, &self.final_name, false)
                    .map_err(|error| {
                        format!(
                            "opening output {} failed: {error}",
                            self.final_path.display()
                        )
                    })?;
                handover_stream_file(
                    &self.directory,
                    &self.final_name,
                    &file,
                    origin,
                    self.handover_target,
                    &self.final_path,
                )?;
                let identity = check_stream_file(
                    &file,
                    &self.final_path,
                    self.handover_target.map(|(uid, _)| uid),
                )?;
                self.file = Some(file);
                self.identity = identity;
                self.origin = origin;
                Ok(())
            }
            Err(error) => Err(format!(
                "creating output {} failed: {error}",
                self.final_path.display()
            )),
        }
    }
}

impl std::fmt::Debug for PrivateStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrivateStream")
            .field("final_path", &self.final_path)
            .field("origin", &self.origin)
            .field("begun", &self.file.is_none())
            .finish_non_exhaustive()
    }
}

impl Drop for PrivateStream {
    fn drop(&mut self) {
        let expected = self
            .handover_target
            .map(|(uid, _)| uid)
            .unwrap_or_else(|| unsafe { libc::geteuid() });
        if self.file.is_some()
            && self.origin == StreamOrigin::Created
            && metadata_at(&self.directory, &self.final_name).is_ok_and(|metadata| {
                metadata.is_file()
                    && metadata.identity == self.identity
                    && metadata.owner == expected
            })
        {
            let _ = unlinkat(&self.directory, &self.final_name);
        }
    }
}

/// Opens (creating if absent) a private regular file for an appended line
/// stream — trace `-o`, which streams lines as they arrive and so cannot be
/// published atomically like `AtomicFile`. The parent is retained without
/// following any path symlink, and O_NOFOLLOW protects the final component
/// too. O_NONBLOCK makes a planted FIFO fail instead of blocking, mode 0600.
/// An existing target must be a regular file owned by the caller (or, after
/// a sudo handover, by the invoker); it is only truncated and made private
/// by [`PrivateStream::begin`].
pub fn create_private_stream(path: &Path) -> Result<PrivateStream, String> {
    create_private_stream_with(path, true)
}

/// [`create_private_stream`], with `O_TMPFILE` use selectable so tests
/// cover the fallback a filesystem without it takes.
fn create_private_stream_with(path: &Path, unnamed: bool) -> Result<PrivateStream, String> {
    if path.as_os_str().as_bytes().last() == Some(&b'/') {
        return Err(format!("output {} has no file name", path.display()));
    }
    let final_path = normalize_output_path(path.to_path_buf())?;
    let directory_path = final_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = open_output_directory(directory_path)?;
    let final_name = final_path
        .file_name()
        .ok_or_else(|| format!("output {} has no file name", final_path.display()))?;
    let final_name = c_name(final_name, "output file name")?;
    let handover = handover_target_for(&directory, &final_path)?;
    let (file, origin) = openat_stream(&directory, &final_name, unnamed)
        .map_err(|error| format!("opening output {} failed: {error}", final_path.display()))?;
    handover_stream_file(
        &directory,
        &final_name,
        &file,
        origin,
        handover,
        &final_path,
    )?;
    let identity = check_stream_file(&file, &final_path, handover.map(|(uid, _)| uid))?;
    if origin == StreamOrigin::Unnamed {
        check_link_source(&unnamed_link_source(&file), identity, &final_path)?;
    }
    Ok(PrivateStream {
        directory,
        identity,
        file: Some(file),
        final_name,
        final_path,
        origin,
        handover_target: handover,
    })
}

/// Hands a stream file the sink itself created to the handover target.
///
/// Why at creation, while `AtomicFile` hands over at commit: a stream
/// has no commit point. It publishes incrementally to its final name —
/// truncated at `begin`, appended line by line, rotated mid-run — so
/// there is no later atomic rename to hand over at. Each rotation
/// creates a new file that must be handed over immediately (retention
/// eviction only accepts files the target owns), and the recipient
/// reads the growing file during the capture. The residual window is
/// accepted and narrow: only a file this sink created is ever handed
/// over — a pre-existing file is never handed over, only reused when
/// the target already owns it — and a handover refusal here aborts
/// before any line is written. On failure a file created at the name
/// is unlinked again while it is still ours; an unnamed file has no
/// name to clean up.
fn handover_stream_file(
    directory: &std::fs::File,
    name: &CString,
    file: &std::fs::File,
    origin: StreamOrigin,
    target: Option<(u32, u32)>,
    final_path: &Path,
) -> Result<(), String> {
    if origin == StreamOrigin::Existing {
        return Ok(());
    }
    if let Err(error) = handover_new_file(file, target, final_path) {
        if origin == StreamOrigin::Created {
            let _ = unlinkat(directory, name);
        }
        return Err(error);
    }
    Ok(())
}

/// A trace sink must be a regular file the caller owns — or, after a
/// handover was decided for this directory, a regular file the
/// target owns, so a later run can append to a report an earlier
/// run handed over. Anything else is refused and left as it was.
fn check_stream_file(
    file: &std::fs::File,
    final_path: &Path,
    handover_owner: Option<u32>,
) -> Result<FileIdentity, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("checking output {} failed: {error}", final_path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "output {} is not a regular file",
            final_path.display()
        ));
    }
    let owner = metadata.uid();
    if let Some(target) = handover_owner {
        // A handover is armed: reuse only the target's own file with no
        // aliases. Anything else — a root-owned file the flag would
        // truncate and hand away, or a hard-linked file whose truncation
        // would reach shared bytes — is refused. Zero links is the
        // sink's own unnamed create, not yet linked into place.
        if owner != target {
            return Err(format!(
                "output {} exists and is owned by uid {}, not the handover target uid {}; refusing to overwrite it",
                final_path.display(),
                owner,
                target
            ));
        }
        if metadata.nlink() > 1 {
            return Err(format!(
                "output {} exists with {} hard links; refusing to truncate it",
                final_path.display(),
                metadata.nlink()
            ));
        }
    } else if owner != unsafe { libc::geteuid() } {
        return Err(format!(
            "output {} exists and is owned by uid {}; refusing to overwrite it",
            final_path.display(),
            owner
        ));
    }
    Ok(FileIdentity::from_metadata(&metadata))
}

pub(crate) fn normalize_output_path(path: PathBuf) -> Result<PathBuf, String> {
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

fn c_name(name: &OsStr, label: &str) -> Result<CString, String> {
    CString::new(name.as_bytes()).map_err(|_| format!("{label} contains a NUL byte"))
}

fn open_output_directory(path: &Path) -> Result<std::fs::File, String> {
    open_output_directory_with(path, openat2_directory)
}

fn open_output_directory_with<F>(path: &Path, openat2: F) -> Result<std::fs::File, String>
where
    F: FnOnce(&Path) -> std::io::Result<std::fs::File>,
{
    let display = path.display().to_string();
    match openat2(path) {
        Ok(opened) => {
            let walked = open_directory_nofollow_walk(path)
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
            open_directory_nofollow_walk(path)
                .map_err(|error| format!("opening output directory {display} failed: {error}"))
        }
        Err(error) => Err(format!(
            "opening output directory {display} failed: {error}"
        )),
    }
}

fn openat2_directory(path: &Path) -> std::io::Result<std::fs::File> {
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

fn open_directory_nofollow_walk(path: &Path) -> std::io::Result<std::fs::File> {
    if !path.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "output directory walk requires an absolute path",
        ));
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let root = CString::new("/").expect("root has no NUL");
    let fd = unsafe { libc::open(root.as_ptr(), flags) };
    if fd == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let mut directory = unsafe { std::fs::File::from_raw_fd(fd) };
    validate_trusted_directory(&directory, Path::new("/"))?;
    let mut current = PathBuf::from("/");
    for component in path.components() {
        let std::path::Component::Normal(name) = component else {
            match component {
                std::path::Component::RootDir | std::path::Component::CurDir => continue,
                std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "output directory walk rejects parent or prefix components",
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
        validate_trusted_directory(&next, &current)?;
        directory = next;
    }
    Ok(directory)
}

fn validate_trusted_directory(directory: &std::fs::File, path: &Path) -> std::io::Result<()> {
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
                 example after `chmod g-w,o-w {0}`, or choose another -o directory",
                path.display(),
                mode & 0o7777
            ),
        ));
    }
    let euid = unsafe { libc::geteuid() } as u32;
    let owner = metadata.uid();
    if !directory_owner_trusted(owner, euid, sudo_uid(), output_owner()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            owner_refusal_message(path, owner, euid),
        ));
    }
    Ok(())
}

fn sudo_uid() -> Option<u32> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let uid = parse_sudo_id(&std::env::var_os("SUDO_UID")?)?;
    if !uid_has_account(uid) {
        return None;
    }
    Some(uid)
}

fn uid_has_account(uid: u32) -> bool {
    account_primary_gid(uid).is_some()
}

/// The primary gid of an existing account, `None` for an unknown uid.
fn account_primary_gid(uid: u32) -> Option<u32> {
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
fn parse_sudo_id(value: &OsStr) -> Option<u32> {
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

/// Whether an output directory owned by `owner` passes the ownership
/// leg: the caller, root, the validated sudo uid (root only), or the
/// explicit `--output-owner` uid (root only, exact match — the gid
/// plays no role in trust). The mode, type and symlink checks are
/// separate and unchanged.
fn directory_owner_trusted(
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
const OVERFLOW_UID: u32 = 65534;

/// The ownership refusal for one ancestor: the legacy shape, plus —
/// for root only, where the flag can help — the exact fix naming the
/// ancestor's owner. Away from root the text is byte-identical to the
/// legacy shape. The overflow uid is never suggested: it cannot
/// receive the report, so the hint names the real remedy instead.
fn owner_refusal_message(path: &Path, owner: u32, euid: u32) -> String {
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
            "{base}. Uid 65534 is the overflow id, so --output-owner cannot hand the report to them; give the directory a real owner first"
        );
    }
    format!(
        "{base}. To write here as root, repeat with --output-owner {owner} to trust that owner and hand the report to them"
    )
}

/// The handover target for newly created sink files: the explicit
/// `--output-owner` wins over the ambient sudo pair (root only, with
/// no parent-ownership tie — the operator named this handover),
/// otherwise the sudo rule decides.
fn handover_target(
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
/// name one existing non-root account (the `run` account-pair rule,
/// without `run`'s set-id continuity check — a setuid install is
/// unsupported). Anything else hands nothing over.
pub(crate) fn sudo_invoker() -> Option<(u32, u32)> {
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
fn sudo_output_target(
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
/// explicit `--output-owner` (which wins) or a validated sudo pair
/// with a parent the invoker owns. The parent owner comes from the
/// retained directory descriptor, never from a path lookup.
fn handover_target_for(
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

/// Hands a sink file to its handover target: `fchown` on the open
/// descriptor, never by path, so no symlink can redirect it. The file
/// mode (`0600`) is unchanged by `fchown`. `None` keeps the caller's
/// ownership. A refused throwaway is unlinked by its caller (the
/// create-time probe, or a stream that just created its file); a
/// refused finished report fails the commit to the recovery dir
/// instead (see `hand_over_at_commit`).
fn handover_new_file(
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
fn probe_handover(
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
fn openat_stream(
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
fn openat_tmpfile(directory: &std::fs::File) -> std::io::Result<std::fs::File> {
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
fn unnamed_link_source(file: &std::fs::File) -> PathBuf {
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
fn check_link_source(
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
fn linkat_unnamed(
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

fn openat_profile(directory: &std::fs::File, name: &CString) -> std::io::Result<std::fs::File> {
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

fn metadata_at(directory: &std::fs::File, name: &CString) -> std::io::Result<AtMetadata> {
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

fn renameat(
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
fn renameat_noreplace(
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
fn check_final_name(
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

fn unlinkat(directory: &std::fs::File, name: &CString) -> std::io::Result<()> {
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The recovery dir for finished captures whose `-o` save fails.
/// Tests override it with `P11SCOPE_TEST_RECOVERED_DIR`; production
/// always uses the per-euid `/var/tmp/p11scope-recovered-<euid>`
/// (fixed behaviour, no knob), so one user's fallback never blocks
/// another's.
pub(crate) fn recovered_base_dir() -> PathBuf {
    #[cfg(test)]
    if let Some(dir) = std::env::var_os("P11SCOPE_TEST_RECOVERED_DIR") {
        return PathBuf::from(dir);
    }
    recovered_production_base(unsafe { libc::geteuid() } as u32)
}

/// The production recovery dir for one euid: a per-user name under
/// `/var/tmp`, so an unprivileged run can never own root's fallback
/// dir out from under it (or the reverse).
fn recovered_production_base(euid: u32) -> PathBuf {
    PathBuf::from(format!("/var/tmp/p11scope-recovered-{euid}"))
}

/// The ordered recovery parents production tries for `base`: the fixed
/// `/var/tmp` location, then the same per-euid leaf under an absolute
/// `$TMPDIR`, then `/tmp`. Each label names the parent in diagnostics.
/// A test override or a caller-supplied non-production base stays exact:
/// refusal twins must not gain a fallback the production chain owns.
pub(crate) fn recovery_base_chain(base: &Path) -> Vec<(PathBuf, &'static str)> {
    #[cfg(test)]
    if std::env::var_os("P11SCOPE_TEST_RECOVERED_DIR").is_some_and(|dir| dir == base.as_os_str()) {
        return vec![(base.to_path_buf(), "the test recovery parent")];
    }
    recovery_base_chain_with_tmpdir(base, std::env::var_os("TMPDIR").as_deref())
}

/// The pure chain selection behind [`recovery_base_chain`], split so the
/// order and de-duplication twins need no process-global env mutation.
fn recovery_base_chain_with_tmpdir(
    base: &Path,
    tmpdir: Option<&OsStr>,
) -> Vec<(PathBuf, &'static str)> {
    let production = recovered_production_base(unsafe { libc::geteuid() } as u32);
    if base != production {
        return vec![(base.to_path_buf(), "the recovery parent")];
    }
    let Some(leaf) = base.file_name() else {
        return vec![(base.to_path_buf(), "the /var/tmp recovery parent")];
    };
    let mut chain = vec![(base.to_path_buf(), "/var/tmp")];
    if let Some(tmpdir) = tmpdir {
        let root = PathBuf::from(tmpdir);
        // TMPDIR is meaningful only as an absolute root. A relative one
        // would make recovery depend on the caller's cwd, so production
        // ignores it rather than silently writing an unexpected tree.
        if root.is_absolute() {
            let candidate = root.join(leaf);
            if !chain.iter().any(|(path, _)| *path == candidate) {
                chain.push((candidate, "$TMPDIR"));
            }
        }
    }
    let candidate = Path::new("/tmp").join(leaf);
    if !chain.iter().any(|(path, _)| *path == candidate) {
        chain.push((candidate, "/tmp"));
    }
    chain
}

/// Why a recovery base's parent cannot accept the per-euid directory:
/// either the parent cannot be opened at all, or the effective caller
/// lacks write+search on it. This preflight deliberately precedes the
/// base-name squatter fallback: an absent/unwritable parent selects the
/// next chain root, while a writable parent keeps recovery on its own
/// filesystem even when the exact base name is occupied.
fn recovery_parent_unusable(base: &Path) -> Option<String> {
    let (parent, parent_path) = match open_recovery_parent(base) {
        Ok(opened) => opened,
        Err(error) => return Some(error),
    };
    let dot = CString::new(".").expect("a dot path contains no NUL");
    // SAFETY: the parent fd and NUL-terminated dot outlive the call.
    // AT_EACCESS checks the effective ids, matching the ids mkdirat uses.
    if unsafe {
        libc::faccessat(
            parent.as_raw_fd(),
            dot.as_ptr(),
            libc::W_OK | libc::X_OK,
            libc::AT_EACCESS,
        )
    } == -1
    {
        return Some(format!(
            "recovery parent {} is not writable: {}",
            parent_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    None
}

/// Opens the recovery dir, creating it `0700` when absent, and refuses a
/// planted impostor: the held dir must be a real directory owned by the
/// caller with no group/other bits. All descriptor-relative (`mkdirat` /
/// `openat` on the retained parent, `fstat` on the held dir), never by
/// re-resolved pathname, so a symlink at the base cannot redirect root's
/// write and another user's dir is never reused.
fn open_recovered_dir(base: &Path) -> Result<std::fs::File, String> {
    let name = base
        .file_name()
        .ok_or_else(|| format!("recovery directory {} has no file name", base.display()))?;
    let name = c_name(name, "recovery directory name")?;
    let (parent, _) = open_recovery_parent(base)?;
    // SAFETY: both the dir fd and the NUL-terminated name outlive the call.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } == -1 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!(
                "creating recovery directory {} failed: {error}",
                base.display()
            ));
        }
    }
    // SAFETY: same lifetime as above; O_NOFOLLOW refuses a symlink base.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd == -1 {
        return Err(format!(
            "opening recovery directory {} failed: {}; refusing it",
            base.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: openat succeeded, so the fd is owned.
    let dir = unsafe { std::fs::File::from_raw_fd(fd) };
    verify_recovered_dir(&dir, base)?;
    Ok(dir)
}

/// A recovery-dir or recovery-file step failure carrying the exact
/// directory attempted, so double-failure lines name the attempted
/// dir. Built at the failing step (the base, or the fallback sibling
/// once held); outer messages use only this, never a recomputed base.
/// Derefs to the step's message text, which keeps the existing
/// combined-failure assertions compiling unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoveryAttemptError {
    attempted: PathBuf,
    message: String,
}

impl RecoveryAttemptError {
    fn new(attempted: PathBuf, message: String) -> Self {
        Self { attempted, message }
    }

    /// The directory the failed step attempted. For `saving to` slots.
    pub(crate) fn attempted(&self) -> &Path {
        &self.attempted
    }

    /// The step's full cause text. For `also failed` slots.
    pub(crate) fn message(&self) -> &str {
        &self.message
    }
}

impl std::ops::Deref for RecoveryAttemptError {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

impl std::fmt::Display for RecoveryAttemptError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// Opens the recovery dir, falling back to a fresh unique sibling
/// when the base is occupied by a foreign object (another uid's dir,
/// a file, a symlink, a permissive dir): the returned path is the
/// dir actually held, which the save names. The test override pins
/// the exact dir (no fallback), so refusal twins keep their precise
/// base, unless the twin holds the fallback guard to exercise the
/// production sibling path; production always falls back, so another
/// user can never block this caller's recovery, not even by squatting
/// its per-euid name.
fn open_recovered_dir_or_sibling_fallback(
    base: &Path,
) -> Result<(std::fs::File, PathBuf), RecoveryAttemptError> {
    match open_recovered_dir(base) {
        Ok(dir) => Ok((dir, base.to_path_buf())),
        Err(first) => {
            #[cfg(test)]
            if std::env::var_os("P11SCOPE_TEST_RECOVERED_DIR")
                .is_some_and(|dir| dir == base.as_os_str())
                && !test_recovery_fallback_enabled()
            {
                return Err(RecoveryAttemptError::new(base.to_path_buf(), first));
            }
            let (dir, fallback) = create_fallback_recovered_dir(base).map_err(|second| {
                RecoveryAttemptError::new(
                    base.to_path_buf(),
                    format!("{first}; recovery fallback also failed: {second}"),
                )
            })?;
            let _ = crate::sink::try_stderr_line(&crate::render::escape_controls(&format!(
                "p11scope: warning: {first}; using {} instead",
                fallback.display()
            )));
            Ok((dir, fallback))
        }
    }
}

/// Opens the recovery dir through the production parent chain. An
/// absent or unwritable parent moves to the next root (`$TMPDIR`, then
/// `/tmp`), and so does a failed base/sibling attempt on a writable
/// parent (a full recovery volume falls through to the next root
/// instead of losing the capture); once a root succeeds, the exact
/// per-euid base keeps its squatter-resistant sibling fallback on that
/// same parent. The warning names every parent skipped and its reason
/// before naming the parent actually used. A single-root chain (a
/// caller-supplied or test base, never production) attempts its root
/// directly: with no next root the preflight could only replace the
/// sibling attempt's error — which names the base and the failed
/// fallback — with its own verdict.
/// Names every skipped chain root and its reason before naming the
/// parent actually used. Shared by the whole-save and staging-fill
/// chains so the operator line stays identical.
fn warn_chain_fallback(skipped: &[String], used: &Path) {
    let parent = used.parent().unwrap_or_else(|| Path::new("/")).display();
    let _ = crate::sink::try_stderr_line(&crate::render::escape_controls(&format!(
        "p11scope: warning: {}; using {parent} instead",
        skipped.join("; ")
    )));
}

/// The attempted dir for an exhausted multi-root chain: the primary
/// root, matching the single-root meaning (production chains always
/// start from the requested base); an empty chain (unit tests only)
/// reports no dir.
fn chain_attempted_dir(chain: &[(PathBuf, &'static str)]) -> PathBuf {
    chain
        .first()
        .map(|(candidate, _)| candidate.clone())
        .unwrap_or_default()
}

/// Opens a recovery base's parent held (no symlink traversal), for
/// the base and fallback creators. Returns the held parent and its
/// path (for messages).
fn open_recovery_parent(base: &Path) -> Result<(std::fs::File, PathBuf), String> {
    let mut parent_path = base
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_path_buf();
    if parent_path.as_os_str().is_empty() {
        parent_path = PathBuf::from(".");
    }
    let parent_c = CString::new(parent_path.as_os_str().as_bytes()).map_err(|_| {
        format!(
            "recovery parent {} contains a NUL byte",
            parent_path.display()
        )
    })?;
    // SAFETY: a NUL-terminated path that outlives the call; the returned
    // fd is owned below on success.
    let parent_fd = unsafe {
        libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if parent_fd == -1 {
        return Err(format!(
            "opening recovery parent {} failed: {}",
            parent_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: open succeeded, so the fd is owned.
    Ok((
        unsafe { std::fs::File::from_raw_fd(parent_fd) },
        parent_path,
    ))
}

/// Verifies a held recovery dir: a real directory owned by the
/// caller with no group/other bits. `display` names the dir in
/// refusal lines.
fn verify_recovered_dir(dir: &std::fs::File, display: &Path) -> Result<(), String> {
    let metadata = dir.metadata().map_err(|error| {
        format!(
            "checking recovery directory {} failed: {error}; refusing it",
            display.display()
        )
    })?;
    // NB: mode bits, not the is_dir helper — the retained-directory
    // pin forbids that path-lookup-shaped call in production code.
    if metadata.mode() & libc::S_IFMT != libc::S_IFDIR {
        return Err(format!(
            "recovery directory {} is not a directory; refusing it",
            display.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(format!(
            "recovery directory {} is owned by uid {}, not {euid}; refusing it",
            display.display(),
            metadata.uid()
        ));
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "recovery directory {} has mode {:04o} (group/other bits); refusing it",
            display.display(),
            metadata.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Creates a fresh unique recovery dir beside an unusable base:
/// `<base>.<16 hex from getrandom>`, `0700`, held and verified like
/// the base. Random, never the pid, so another user cannot squat
/// the name in advance; exclusive `mkdirat` retries on collision.
fn create_fallback_recovered_dir(base: &Path) -> Result<(std::fs::File, PathBuf), String> {
    let stem = base
        .file_name()
        .ok_or_else(|| format!("recovery directory {} has no file name", base.display()))?;
    let (parent, _) = open_recovery_parent(base)?;
    for _ in 0..128u32 {
        let mut word = [0u8; 8];
        let mut filled = 0;
        while filled < word.len() {
            // SAFETY: the slice is live and entirely writable;
            // getrandom writes at most the remaining length.
            let got = unsafe {
                libc::getrandom(word[filled..].as_mut_ptr().cast(), word.len() - filled, 0)
            };
            if got < 0 {
                let errno = std::io::Error::last_os_error();
                if errno.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!(
                    "reading recovery fallback randomness failed: {errno}"
                ));
            }
            if got == 0 {
                return Err(
                    "reading recovery fallback randomness failed: getrandom returned no randomness"
                        .to_string(),
                );
            }
            filled += got as usize;
        }
        let text = format!(
            "{}.{:016x}",
            stem.to_string_lossy(),
            u64::from_ne_bytes(word)
        );
        let name = CString::new(text.clone()).map_err(|_| {
            format!(
                "recovery directory {} has no usable file name",
                base.display()
            )
        })?;
        // SAFETY: both the dir fd and the NUL-terminated name outlive
        // the call; mkdirat is exclusive, so a squatter only costs a
        // retry.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } == -1 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EEXIST) {
                continue;
            }
            return Err(format!(
                "creating recovery fallback directory beside {} failed: {error}",
                base.display()
            ));
        }
        // SAFETY: same lifetime as above; O_NOFOLLOW refuses a swapped
        // symlink (a sticky parent admits no swap by another user).
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd == -1 {
            return Err(format!(
                "opening recovery fallback directory beside {} failed: {}",
                base.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: openat succeeded, so the fd is owned.
        let dir = unsafe { std::fs::File::from_raw_fd(fd) };
        let fallback = base.parent().unwrap_or_else(|| Path::new("/")).join(text);
        // No cleanup on failure: a just-created dir always verifies
        // (caller-owned 0700, sticky parent admits no swap), so a failure
        // names a foreign object that must be left alone, never unlinked.
        // (A file `unlinkat` on a dir is a no-op in any case.)
        verify_recovered_dir(&dir, &fallback)?;
        return Ok((dir, fallback));
    }
    Err(format!(
        "cannot allocate a unique recovery fallback directory beside {}",
        base.display()
    ))
}

/// Current UTC time as `yyyymmddThhmmssZ` for recovery names. Civil date
/// from days per Howard Hinnant's `civil_from_days` (same construction
/// as the run report clock, without a date dependency).
fn fallback_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}{month:02}{day:02}T{hour:02}{min:02}{sec:02}Z")
}

/// The ownership note for a saved fallback, true for the actual
/// owner: root keeps `(root-only, mode 0600)`; anyone else names who
/// can read the `0600` file — their login name, or `uid <euid>`
/// without a passwd entry (a container bind mount's host owner
/// normally has none). Pure in its inputs, so both directions pin
/// without privilege.
fn recovery_saved_note(euid: u32, owner_name: Option<&str>) -> String {
    if euid == 0 {
        return "(root-only, mode 0600)".to_string();
    }
    match owner_name {
        Some(name) => format!("(mode 0600, readable only by {name})"),
        None => format!("(mode 0600, readable only by uid {euid})"),
    }
}

/// The login name for `uid`, if the account database knows one.
fn account_name(uid: u32) -> Option<String> {
    let mut account = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0u8; 16 * 1024];
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut account,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() || account.pw_name.is_null() {
        return None;
    }
    // SAFETY: on success `pw_name` is a NUL-terminated string owned by
    // `buffer`, which outlives the copy below.
    let name = unsafe { CStr::from_ptr(account.pw_name) };
    Some(name.to_string_lossy().into_owned())
}

/// Saves the finished temp file's bytes to a new `0600` file in the
/// recovery dir: `p11scope-<yyyymmddThhmmssZ>-<pid>[.<seq>].<ext>`
/// (the `-o` extension, `json` when absent) via
/// `O_CREAT|O_EXCL|O_NOFOLLOW`, then `fsync` of the file and the dir.
/// A partial file on write/sync failure is unlinked again. Returns the
/// saved path.
/// Each chain root is attempted whole (re-reading the temp from the
/// start per attempt); a partial file on write/sync failure is
/// unlinked before falling through. Returns the saved path.
fn save_recovered_capture(
    temp_file: &std::fs::File,
    dest: &Path,
    base: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    let chain = recovery_base_chain(base);
    save_over_chain(&chain, &mut |candidate| {
        save_capture_at(temp_file, dest, candidate)
    })
}

/// The whole-save attempt of a finished capture at one exact chain
/// root: re-reads the full document from the start, then saves it
/// there. The clone is an owned, seekable handle for the shared temp
/// ref (a dup shares the temp's offset, so each attempt re-seeks to
/// 0 first); redone for every root attempted, so a fall-through
/// never resumes a partial stream. Recovery only reads the temp —
/// every kept-temp reader opens its path fresh.
fn save_capture_at(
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
    save_stream_at(&mut src, dest, candidate)
}

/// Saves finished in-memory bytes to a new `0600` file in the recovery
/// dir (same names, `O_EXCL` and `fsync` discipline as
/// [`save_recovered_capture`]), retrying across the recovery chain:
/// after a failed `-o` write the temp holds at most a partial write,
/// so the caller passes its complete document, re-sliced for every
/// root attempted, instead of the temp.
fn save_recovered_bytes(
    bytes: &[u8],
    dest: &Path,
    base: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    let chain = recovery_base_chain(base);
    save_over_chain(&chain, &mut |candidate| {
        let mut src: &[u8] = bytes;
        save_stream_at(&mut src, dest, candidate)
    })
}

/// Serializes a report directly into a fresh recovery staging per
/// chain root (bounded writer, no whole-document `Vec`),
/// re-serializing per root attempted and finishing the first root
/// that accepts the complete render. A serialization failure
/// aborts that root's staging and falls through; deterministic
/// render failures exhaust honestly. Same error shapes as
/// [`save_stream_at`].
pub(crate) fn save_serialized_report<T: ?Sized + serde::Serialize>(
    dest: &Path,
    report: &T,
) -> Result<PathBuf, RecoveryAttemptError> {
    let base = recovered_base_dir();
    let chain = recovery_base_chain(&base);
    save_over_chain(&chain, &mut |candidate| {
        let mut staging = RecoveryStaging::create_exact(dest, candidate)?;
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

/// A streaming recovery file: created up front in the held recovery
/// dir (the base, or the fresh fallback sibling when the base is
/// occupied) with the same names, `O_EXCL` and `0600` discipline as
/// the shared recovery write, written incrementally with bounded
/// memory, then finished (`fsync` of the file and the dir) or
/// aborted (unlinked). Dropping an unfinished staging unlinks it, so
/// a cancelled export leaves no fallback file behind.
#[derive(Debug)]
pub(crate) struct RecoveryStaging {
    dir: std::fs::File,
    file: std::fs::File,
    name: CString,
    path: PathBuf,
    actual: PathBuf,
    finished: bool,
    /// Test-only write fault: when `Some(errno)`, staging writes fail
    /// with that errno instead of writing. Set from the thread-local
    /// staging fault at creation. Production builds have no such field.
    #[cfg(test)]
    fail_write_with: Option<i32>,
}

/// One recovery-file candidate name: timestamped in production; a
/// fixed name under the creation fault (so faulted failure text is
/// deterministic) or the fixed-name hook (so copy/finish failure
/// text is deterministic). The fault takes precedence: it never runs
/// beside the fixed-name hook in one twin.
fn staging_candidate_name(ext: &str, timestamp: &str, pid: u32, seq: u32) -> String {
    #[cfg(test)]
    if test_staging_fail_create().is_some() || test_staging_fail_next_create_armed() {
        return format!("p11scope-test-create-fault.{ext}");
    }
    #[cfg(test)]
    if test_staging_fixed_name() {
        return format!("p11scope-test-staging.{ext}");
    }
    if seq == 0 {
        format!("p11scope-{timestamp}-{pid}.{ext}")
    } else {
        format!("p11scope-{timestamp}-{pid}.{seq}.{ext}")
    }
}

/// Opens one candidate recovery file (`O_RDWR|O_CREAT|O_EXCL|
/// `O_NOFOLLOW`, `0600`). Read-write like every other report
/// stream: the staging doubles as the recovery journal, so a later
/// failure re-reads the confirmed prefix for the next root. A test
/// creation fault skips the syscall and fails with the injected
/// errno instead, so faulted failures execute the same error
/// construction as real ones.
fn open_candidate_file(dir: &std::fs::File, name: &CString) -> std::io::Result<std::fs::File> {
    #[cfg(test)]
    if let Some(errno) = test_staging_fail_create() {
        return Err(std::io::Error::from_raw_os_error(errno));
    }
    // SAFETY: the dir fd and the NUL-terminated name outlive the call;
    // the returned fd is owned below on success.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat succeeded, so the fd is owned.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Opens an `O_PATH` probe of a held recovery dir: a valid fd whose
/// `fsync` fails EBADF, so sync faults execute the production error
/// branches. Test-only.
#[cfg(test)]
fn o_path_probe(path: &Path) -> std::fs::File {
    let probe = CString::new(path.as_os_str().as_bytes()).expect("no NUL in recovery path");
    let fd = unsafe { libc::open(probe.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    assert!(fd >= 0, "an O_PATH probe must open");
    // SAFETY: open succeeded, so the fd is owned.
    unsafe { std::fs::File::from_raw_fd(fd) }
}

impl RecoveryStaging {
    /// Creates an empty private staging file for `dest` (whose
    /// extension names the bounded suffix, `json` when absent) in one
    /// exact chain root: the root's held recovery dir, or the fresh
    /// fallback sibling when the root is occupied. The file is `0600`,
    /// `O_EXCL`, unique over 128 sequence retries. Chain walking
    /// lives in the callers ([`save_over_chain`] and
    /// [`create_staging_over_chain`]); each attempt holds its own dir.
    pub(crate) fn create_exact(
        dest: &Path,
        candidate: &Path,
    ) -> Result<Self, RecoveryAttemptError> {
        let (dir, actual) = open_recovered_dir_or_sibling_fallback(candidate)?;
        Self::create_in(dir, actual, dest)
    }

    /// Creates the `0600`, `O_EXCL` staging file in an already-held
    /// recovery dir, unique over 128 sequence retries.
    fn create_in(
        dir: std::fs::File,
        actual: PathBuf,
        dest: &Path,
    ) -> Result<Self, RecoveryAttemptError> {
        // Bound the suffix to 32 chars: a valid 255-byte destination
        // basename can carry a 253-byte extension, which would push
        // the timestamped recovery name past `NAME_MAX` (`ENAMETOOLONG`).
        // The prefix is at most 38 bytes, so 32 keeps the name safely
        // within 255 on every filesystem.
        let ext = dest
            .extension()
            .and_then(|ext| ext.to_str())
            .filter(|ext| !ext.is_empty() && !ext.contains('/') && !ext.contains('\0'))
            .map(|ext| ext.chars().take(32).collect::<String>())
            .filter(|ext| !ext.is_empty())
            .unwrap_or_else(|| "json".to_string());
        let timestamp = fallback_timestamp();
        let pid = std::process::id();
        for seq in 0..128u32 {
            // Test-only creation fault: an `EEXIST` fault collides on
            // every attempt, pinning the name-exhaustion path without
            // touching the filesystem. Any other faulted errno is
            // injected at the open boundary below, so faulted and
            // real failures share the single error construction.
            #[cfg(test)]
            if test_staging_fail_create() == Some(libc::EEXIST) {
                continue;
            }
            let name = staging_candidate_name(&ext, &timestamp, pid, seq);
            let c_name = CString::new(name.clone()).expect("generated recovery name has no NUL");
            #[cfg(test)]
            if seq == 0 {
                // One-shot create fault, in the exact shape of a real
                // `openat(O_CREAT)` failure (a full volume fails every
                // sequence number the same way, starting here).
                if let Some(errno) = TEST_STAGING_FAIL_NEXT_CREATE.with(|flag| flag.take()) {
                    let error = std::io::Error::from_raw_os_error(errno);
                    return Err(RecoveryAttemptError::new(
                        actual.clone(),
                        format!(
                            "creating recovery file {name} in {} failed: {error}",
                            actual.display()
                        ),
                    ));
                }
            }
            let file = match open_candidate_file(&dir, &c_name) {
                Ok(file) => file,
                Err(error) if error.raw_os_error() == Some(libc::EEXIST) => continue,
                Err(error) => {
                    return Err(RecoveryAttemptError::new(
                        actual.clone(),
                        format!(
                            "creating recovery file {name} in {} failed: {error}",
                            actual.display()
                        ),
                    ));
                }
            };
            let path = actual.join(&name);
            #[cfg(test)]
            let fail_write_with = TEST_STAGING_FAIL_WRITE
                .with(|flag| flag.get())
                .or_else(|| TEST_STAGING_FAIL_NEXT_WRITE.with(|flag| flag.take()));
            return Ok(Self {
                dir,
                file,
                name: c_name,
                path,
                actual,
                finished: false,
                #[cfg(test)]
                fail_write_with,
            });
        }
        Err(RecoveryAttemptError::new(
            actual.clone(),
            format!(
                "cannot allocate a unique recovery file in {}",
                actual.display()
            ),
        ))
    }

    /// The recovery dir actually held (the base or the fresh fallback
    /// sibling), for error lines.
    pub(crate) fn actual(&self) -> &Path {
        &self.actual
    }

    /// Test-only: fails later writes on this already-created staging
    /// with `errno`, so migration twins can fail a tail write after
    /// a healthy failover (creation-time faults cannot arm that
    /// late).
    #[cfg(test)]
    pub(crate) fn set_fail_write_with(&mut self, errno: i32) {
        self.fail_write_with = Some(errno);
    }

    /// Finishes the staging: `fsync` of the file and the dir, then the
    /// saved path. A failure unlinks the partial file again but
    /// returns the staging alongside the cause, so the caller can
    /// replay the complete staged bytes onto the next chain root
    /// (the open handle still reads after the unlink).
    pub(crate) fn finish(mut self) -> Result<PathBuf, (Self, String)> {
        let name = self
            .name
            .to_str()
            .expect("generated recovery name is UTF-8")
            .to_string();
        // Cloned up front: the failure arms below move `self` into
        // the returned pair, so the message cannot borrow it after.
        let actual = self.actual.clone();
        #[cfg(test)]
        if let Some(errno) = TEST_STAGING_FAIL_NEXT_SYNC.with(|flag| flag.take()) {
            // One-shot sync fault, in the exact shape of a real file
            // `fsync` failure, consumed so a fall-through retry on
            // another root syncs normally.
            let error = std::io::Error::from_raw_os_error(errno);
            let _ = unlinkat(&self.dir, &self.name);
            self.finished = true;
            return Err((
                self,
                format!(
                    "syncing recovery file {name} in {} failed: {error}",
                    actual.display()
                ),
            ));
        }
        // Test-only sync fault: swap the targeted fd for an `O_PATH`
        // probe so the real `fsync` below fails (EBADF) through the
        // production error branch. A swapped dir cannot unlink, so a
        // held rescue dup does that cleanup instead.
        #[cfg(test)]
        let rescue_dir = if test_staging_fail_sync() == Some(StagingSyncFault::Dir) {
            let rescue = self
                .dir
                .try_clone()
                .expect("a held recovery dir duplicates");
            self.dir = o_path_probe(&self.actual);
            Some(rescue)
        } else {
            None
        };
        #[cfg(test)]
        if test_staging_fail_sync() == Some(StagingSyncFault::File) {
            self.file = o_path_probe(&self.actual);
        }
        if let Err(error) = self.file.sync_all() {
            let _ = unlinkat(&self.dir, &self.name);
            self.finished = true;
            return Err((
                self,
                format!(
                    "syncing recovery file {name} in {} failed: {error}",
                    actual.display()
                ),
            ));
        }
        if let Err(error) = self.dir.sync_all() {
            #[cfg(test)]
            let unlink_dir = rescue_dir.as_ref().unwrap_or(&self.dir);
            #[cfg(not(test))]
            let unlink_dir = &self.dir;
            let _ = unlinkat(unlink_dir, &self.name);
            self.finished = true;
            return Err((
                self,
                format!(
                    "syncing recovery directory {} failed: {error}",
                    actual.display()
                ),
            ));
        }
        self.finished = true;
        Ok(self.path.clone())
    }

    /// Aborts the staging: unlinks the file, no error.
    pub(crate) fn abort(mut self) {
        let _ = unlinkat(&self.dir, &self.name);
        self.finished = true;
    }
}

impl RecoveryStaging {
    /// Rewinds the staging file so a chain retry replays the
    /// complete staged bytes from the start. Only used after a
    /// failed finish, whose file still reads through the open
    /// handle; fault hooks do not apply to replay reads.
    pub(crate) fn rewind_for_replay(&mut self) -> std::io::Result<()> {
        use std::io::{Seek as _, SeekFrom};
        self.file.seek(SeekFrom::Start(0)).map(|_| ())
    }
}

impl std::io::Read for RecoveryStaging {
    /// Sequential journal reads for chain replays (rewind first).
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(out)
    }
}

impl std::io::Write for RecoveryStaging {
    /// Incremental bounded writes to the staging file. Test builds
    /// honor the thread-local staging fault and the shared write
    /// budget before touching the file; production builds write
    /// directly.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        #[cfg(test)]
        if let Some(errno) = self.fail_write_with {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        #[cfg(test)]
        if let Some(remaining) = test_write_budget_remaining() {
            if bytes.len() as u64 > remaining {
                return Err(std::io::Error::from_raw_os_error(libc::ENOSPC));
            }
            test_write_budget_consume(bytes.len() as u64);
        }
        std::io::Write::write(&mut self.file, bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for RecoveryStaging {
    fn drop(&mut self) {
        if !self.finished {
            let _ = unlinkat(&self.dir, &self.name);
        }
    }
}

/// Saves through the production recovery chain: each root is
/// attempted whole (open the dir with sibling fallback, create the
/// file, write, fsync), and any step's failure falls through to the
/// next root with a named reason instead of losing the capture. A
/// partial file is unlinked before falling through. Single-root
/// chains attempt their root directly, exactly as before.
fn save_over_chain(
    chain: &[(PathBuf, &'static str)],
    attempt: &mut dyn FnMut(&Path) -> Result<PathBuf, RecoveryAttemptError>,
) -> Result<PathBuf, RecoveryAttemptError> {
    if chain.len() == 1 {
        return attempt(&chain[0].0);
    }
    let mut errors = Vec::new();
    for (index, (candidate, label)) in chain.iter().enumerate() {
        if let Some(reason) = recovery_parent_unusable(candidate) {
            errors.push(format!("{label} unavailable ({reason})"));
            continue;
        }
        match attempt(candidate) {
            Ok(saved) => {
                if index != 0 {
                    warn_chain_fallback(&errors, candidate);
                }
                return Ok(saved);
            }
            Err(error) => errors.push(format!("{label} failed ({error})")),
        }
    }
    Err(RecoveryAttemptError::new(
        chain_attempted_dir(chain),
        format!("no writable recovery destination: {}", errors.join("; ")),
    ))
}

/// The whole-save attempt at one exact chain root: a new `0600` file
/// in the held recovery dir (the root, or the fresh fallback sibling
/// when it is occupied), `O_EXCL`, then `fsync` of the file and the
/// dir. A partial file on write/sync failure is unlinked again.
/// Returns the saved path, under the dir actually held.
fn save_stream_at(
    reader: &mut dyn std::io::Read,
    dest: &Path,
    candidate: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    let mut staging = RecoveryStaging::create_exact(dest, candidate)?;
    let name = staging
        .path
        .file_name()
        .expect("generated recovery path has a name")
        .to_string_lossy()
        .into_owned();
    let actual = staging.actual().to_path_buf();
    if let Err(error) = std::io::copy(reader, &mut staging) {
        staging.abort();
        return Err(RecoveryAttemptError::new(
            actual.clone(),
            format!(
                "writing recovery file {name} in {} failed: {error}",
                actual.display()
            ),
        ));
    }
    staging.finish().map_err(|(staging, error)| {
        drop(staging);
        RecoveryAttemptError::new(actual, error)
    })
}

/// Finishes a complete staging, retrying across the chain: the
/// in-place finish first (no copy when healthy), then — on failure —
/// a fresh staging per root fed from the complete staged bytes. The
/// superseded staging unlinks on drop once its bytes land elsewhere
/// (or the chain exhausts).
fn finish_staging_over_chain(
    chain: &[(PathBuf, &'static str)],
    staging: RecoveryStaging,
    dest: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    match staging.finish() {
        Ok(saved) => Ok(saved),
        Err((mut staging, _first)) => {
            let saved = save_over_chain(chain, &mut |candidate| {
                staging.rewind_for_replay().map_err(|error| {
                    RecoveryAttemptError::new(
                        candidate.to_path_buf(),
                        format!("reading staged export for recovery failed: {error}"),
                    )
                })?;
                save_stream_at(&mut staging, dest, candidate)
            });
            drop(staging);
            saved
        }
    }
}

/// Creates a staging on the first chain root that accepts the full
/// fill (the streaming failover: a create plus a re-readable fill,
/// such as the confirmed-prefix replay and the failing record), and
/// falls through to the next root with a named reason when the
/// create or the fill fails there instead of losing the export. A
/// failed fill's partial staging is dropped (unlinked) before the
/// next root is attempted. Cancellation stops the chain with `None`:
/// the flag is checked before every root and after every failed
/// fill, so a cancel observed mid-fill is reported as cancelled
/// rather than retried (the flag is sticky once fired, so a
/// cancellation can only arrive, never clear, between the fill's own
/// checks and the walker's). Single-root chains create and fill
/// their root directly, exactly as before.
pub(crate) fn create_staging_over_chain(
    chain: &[(PathBuf, &'static str)],
    dest: &Path,
    cancelled: &dyn Fn() -> bool,
    fill: &mut dyn FnMut(&mut RecoveryStaging) -> Result<(), String>,
) -> Result<Option<RecoveryStaging>, RecoveryAttemptError> {
    if chain.len() == 1 {
        if cancelled() {
            return Ok(None);
        }
        let mut staging = RecoveryStaging::create_exact(dest, &chain[0].0)?;
        // The staging may have fallen back to a fresh sibling: a
        // fill failure attempted the dir actually held, not the root.
        let actual = staging.actual().to_path_buf();
        fill(&mut staging).map_err(|error| RecoveryAttemptError::new(actual, error))?;
        return Ok(Some(staging));
    }
    let mut errors = Vec::new();
    for (index, (candidate, label)) in chain.iter().enumerate() {
        if cancelled() {
            return Ok(None);
        }
        if let Some(reason) = recovery_parent_unusable(candidate) {
            errors.push(format!("{label} unavailable ({reason})"));
            continue;
        }
        let mut staging = match RecoveryStaging::create_exact(dest, candidate) {
            Ok(staging) => staging,
            Err(error) => {
                errors.push(format!("{label} failed ({error})"));
                continue;
            }
        };
        match fill(&mut staging) {
            Ok(()) => {
                if index != 0 {
                    warn_chain_fallback(&errors, candidate);
                }
                return Ok(Some(staging));
            }
            Err(error) => {
                // Drop (unlink) the partial staging before the next
                // root: a failed fill must leave no fallback file
                // behind on the root it abandons.
                drop(staging);
                if cancelled() {
                    return Ok(None);
                }
                errors.push(format!("{label} failed ({error})"));
            }
        }
    }
    Err(RecoveryAttemptError::new(
        chain_attempted_dir(chain),
        format!("no writable recovery staging: {}", errors.join("; ")),
    ))
}

/// Copies up to `limit` bytes in fixed 8 KiB passes, checking
/// cancellation between passes. Returns the bytes copied; fewer
/// than `limit` means the source ended early (a torn journal, never
/// an error here — the caller compares against its watermark).
/// Bounded heap by construction: the scratch is one fixed array no
/// matter how large the journal is.
fn copy_journal_chunked(
    reader: &mut dyn std::io::Read,
    writer: &mut dyn std::io::Write,
    limit: u64,
    cancelled: &dyn Fn() -> bool,
) -> std::io::Result<u64> {
    let mut scratch = [0u8; 8 * 1024];
    let mut copied = 0u64;
    while copied < limit {
        if cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "recovery journal copy cancelled",
            ));
        }
        let want = (limit - copied).min(scratch.len() as u64) as usize;
        let n = loop {
            match reader.read(&mut scratch[..want]) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                other => break other?,
            }
        };
        if n == 0 {
            break;
        }
        writer.write_all(&scratch[..n])?;
        copied += n as u64;
    }
    Ok(copied)
}

/// Moves a failed staging's confirmed journal plus the in-flight
/// record across the chain: streams the watermarked prefix from the
/// old journal in bounded passes (never materialized) into a fresh
/// staging on the first root that accepts both, falling through
/// with named reasons otherwise. Cancellation stops the chain with
/// `None`, like the initial failover fill.
pub(crate) fn migrate_staging_over_chain(
    chain: &[(PathBuf, &'static str)],
    dest: &Path,
    cancelled: &dyn Fn() -> bool,
    journal: &mut RecoveryStaging,
    watermark: u64,
    record: &[u8],
) -> Result<Option<RecoveryStaging>, RecoveryAttemptError> {
    create_staging_over_chain(chain, dest, cancelled, &mut |staging| {
        journal
            .rewind_for_replay()
            .map_err(|error| format!("replaying staged journal failed: {error}"))?;
        let copied = copy_journal_chunked(journal, staging, watermark, cancelled)
            .map_err(|error| format!("replaying staged journal failed: {error}"))?;
        if copied != watermark {
            return Err(format!(
                "recovery journal short read: replayed {copied} of {watermark} confirmed bytes"
            ));
        }
        std::io::Write::write_all(staging, record).map_err(|error| error.to_string())
    })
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

// Test-only shared write budget (bytes) for the primary temp and the
// recovery staging on this thread. When `Some`, both sinks consume
// from the same budget and fail with ENOSPC once it cannot cover a
// write. Pins the same-filesystem/quota case where an eager second
// file consumes the space the primary needs. Thread-local, so
// concurrent twins do not race; production builds have no such hook.
#[cfg(test)]
thread_local! {
    static TEST_WRITE_BUDGET: std::cell::RefCell<Option<u64>> =
        const { std::cell::RefCell::new(None) };
    static TEST_STAGING_FAIL_WRITE: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    static TEST_STAGING_FAIL_NEXT_WRITE: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    static TEST_STAGING_FAIL_NEXT_SYNC: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    static TEST_STAGING_FAIL_NEXT_CREATE: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    static TEST_RECOVERY_FALLBACK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TEST_STAGING_FAIL_CREATE: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    static TEST_STAGING_FIXED_NAME: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TEST_STAGING_FAIL_SYNC: std::cell::Cell<Option<StagingSyncFault>> =
        const { std::cell::Cell::new(None) };
}

/// Which `fsync` a staging sync fault fails: the staging file's or
/// the recovery dir's. Test-only.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StagingSyncFault {
    File,
    Dir,
}

#[cfg(test)]
fn test_recovery_fallback_enabled() -> bool {
    TEST_RECOVERY_FALLBACK.with(|flag| flag.get())
}

#[cfg(test)]
fn test_staging_fail_create() -> Option<i32> {
    TEST_STAGING_FAIL_CREATE.with(|flag| flag.get())
}

/// Whether a one-shot creation fault is armed (peeked, not consumed):
/// the candidate namer uses the fixed fault name so the failure text
/// is deterministic. The fault itself is consumed at sequence 0.
#[cfg(test)]
fn test_staging_fail_next_create_armed() -> bool {
    TEST_STAGING_FAIL_NEXT_CREATE.with(|flag| flag.get().is_some())
}

#[cfg(test)]
fn test_staging_fixed_name() -> bool {
    TEST_STAGING_FIXED_NAME.with(|flag| flag.get())
}

#[cfg(test)]
fn test_staging_fail_sync() -> Option<StagingSyncFault> {
    TEST_STAGING_FAIL_SYNC.with(|flag| flag.get())
}

#[cfg(test)]
fn test_write_budget_remaining() -> Option<u64> {
    TEST_WRITE_BUDGET.with(|budget| *budget.borrow())
}

#[cfg(test)]
fn test_write_budget_consume(bytes: u64) {
    TEST_WRITE_BUDGET.with(|budget| {
        let mut guard = budget.borrow_mut();
        if let Some(remaining) = guard.as_mut() {
            *remaining = remaining.saturating_sub(bytes);
        }
    });
}

/// Holds a shared write budget for one twin. Clears it on drop.
#[cfg(test)]
pub(crate) struct WriteBudgetGuard;

#[cfg(test)]
pub(crate) fn hold_write_budget(bytes: u64) -> WriteBudgetGuard {
    TEST_WRITE_BUDGET.with(|budget| {
        *budget.borrow_mut() = Some(bytes);
    });
    WriteBudgetGuard
}

#[cfg(test)]
impl Drop for WriteBudgetGuard {
    fn drop(&mut self) {
        TEST_WRITE_BUDGET.with(|budget| {
            *budget.borrow_mut() = None;
        });
    }
}

/// Holds a staging write fault for one twin: every recovery staging
/// created on this thread while the guard lives fails its writes
/// with `errno`. Clears on drop.
#[cfg(test)]
pub(crate) struct StagingFailGuard;

#[cfg(test)]
pub(crate) fn hold_staging_fail_write(errno: i32) -> StagingFailGuard {
    TEST_STAGING_FAIL_WRITE.with(|flag| flag.set(Some(errno)));
    StagingFailGuard
}

#[cfg(test)]
impl Drop for StagingFailGuard {
    fn drop(&mut self) {
        TEST_STAGING_FAIL_WRITE.with(|flag| flag.set(None));
    }
}

/// Which one-shot staging fault a [`StagingFailNextGuard`] clears.
#[cfg(test)]
#[derive(Clone, Copy)]
enum StagingFailNextKind {
    Write,
    Sync,
    Create,
}

/// Holds a one-shot staging write fault for one twin: the next
/// recovery staging created on this thread fails its writes with
/// `errno`, then the fault is consumed so a fall-through retry on
/// another root writes normally. Clears on drop.
#[cfg(test)]
pub(crate) struct StagingFailNextGuard {
    kind: StagingFailNextKind,
}

#[cfg(test)]
pub(crate) fn hold_staging_fail_next_write(errno: i32) -> StagingFailNextGuard {
    TEST_STAGING_FAIL_NEXT_WRITE.with(|flag| flag.set(Some(errno)));
    StagingFailNextGuard {
        kind: StagingFailNextKind::Write,
    }
}

/// Holds a one-shot staging sync fault for one twin: the next
/// recovery staging finished on this thread fails its file sync
/// with `errno`, then the fault is consumed so a fall-through retry
/// on another root syncs normally. Clears on drop.
#[cfg(test)]
pub(crate) fn hold_staging_fail_next_sync(errno: i32) -> StagingFailNextGuard {
    TEST_STAGING_FAIL_NEXT_SYNC.with(|flag| flag.set(Some(errno)));
    StagingFailNextGuard {
        kind: StagingFailNextKind::Sync,
    }
}

/// Holds a one-shot staging create fault for one twin: the next
/// recovery staging file creation on this thread fails with `errno`
/// (as its `openat(O_CREAT)` would on a full volume), then the
/// fault is consumed so a fall-through retry on another root
/// creates normally. Clears on drop.
#[cfg(test)]
pub(crate) fn hold_staging_fail_next_create(errno: i32) -> StagingFailNextGuard {
    TEST_STAGING_FAIL_NEXT_CREATE.with(|flag| flag.set(Some(errno)));
    StagingFailNextGuard {
        kind: StagingFailNextKind::Create,
    }
}

#[cfg(test)]
impl Drop for StagingFailNextGuard {
    fn drop(&mut self) {
        match self.kind {
            StagingFailNextKind::Write => {
                TEST_STAGING_FAIL_NEXT_WRITE.with(|flag| flag.set(None));
            }
            StagingFailNextKind::Sync => {
                TEST_STAGING_FAIL_NEXT_SYNC.with(|flag| flag.set(None));
            }
            StagingFailNextKind::Create => {
                TEST_STAGING_FAIL_NEXT_CREATE.with(|flag| flag.set(None));
            }
        }
    }
}

/// Holds sibling fallback for one twin: a refused recovery base
/// falls back to a fresh sibling even when the base is the pinned
/// test override (which otherwise disables fallback so refusal twins
/// keep their precise base). Thread-local, so concurrent twins do
/// not race; production builds always fall back. Clears on drop.
#[cfg(test)]
pub(crate) struct RecoveryFallbackGuard;

#[cfg(test)]
pub(crate) fn hold_recovery_fallback() -> RecoveryFallbackGuard {
    TEST_RECOVERY_FALLBACK.with(|flag| flag.set(true));
    RecoveryFallbackGuard
}

#[cfg(test)]
impl Drop for RecoveryFallbackGuard {
    fn drop(&mut self) {
        TEST_RECOVERY_FALLBACK.with(|flag| flag.set(false));
    }
}

/// Holds a staging creation fault for one twin: every recovery
/// staging created on this thread while the guard lives fails file
/// creation with `errno` instead of opening (an `EEXIST` fault
/// collides on every attempt, pinning the name-exhaustion path).
/// The faulted candidate name is fixed, so the failure text is
/// deterministic. Clears on drop.
#[cfg(test)]
pub(crate) struct StagingFailCreateGuard;

#[cfg(test)]
pub(crate) fn hold_staging_fail_create(errno: i32) -> StagingFailCreateGuard {
    TEST_STAGING_FAIL_CREATE.with(|flag| flag.set(Some(errno)));
    StagingFailCreateGuard
}

#[cfg(test)]
impl Drop for StagingFailCreateGuard {
    fn drop(&mut self) {
        TEST_STAGING_FAIL_CREATE.with(|flag| flag.set(None));
    }
}

/// Holds a fixed staging file name for one twin: recovery files
/// created on this thread while the guard lives use
/// `p11scope-test-staging.<ext>` instead of a timestamped name, so
/// copy-failure text is deterministic. Clears on drop.
#[cfg(test)]
pub(crate) struct StagingFixedNameGuard;

#[cfg(test)]
pub(crate) fn hold_staging_fixed_name() -> StagingFixedNameGuard {
    TEST_STAGING_FIXED_NAME.with(|flag| flag.set(true));
    StagingFixedNameGuard
}

#[cfg(test)]
impl Drop for StagingFixedNameGuard {
    fn drop(&mut self) {
        TEST_STAGING_FIXED_NAME.with(|flag| flag.set(false));
    }
}

/// Holds a staging sync fault for one twin: finishing a recovery
/// staging on this thread fails the file or dir `fsync` (EBADF via
/// an `O_PATH` swap, so the production error branch executes) while
/// cleanup still unlinks through a held dir. Clears on drop.
#[cfg(test)]
pub(crate) struct StagingFailSyncGuard;

#[cfg(test)]
pub(crate) fn hold_staging_fail_sync(target: StagingSyncFault) -> StagingFailSyncGuard {
    TEST_STAGING_FAIL_SYNC.with(|flag| flag.set(Some(target)));
    StagingFailSyncGuard
}

#[cfg(test)]
impl Drop for StagingFailSyncGuard {
    fn drop(&mut self) {
        TEST_STAGING_FAIL_SYNC.with(|flag| flag.set(None));
    }
}

/// Explicit end-of-stream for a buffered report sink: every `-o`
/// stream ends with a checked `finish` through the same
/// write-or-recover routine as mid-stream writes — drop never does
/// the last write (destructor flush errors are ignored). Buffered
/// sinks also carry a test-build drop guard; the
/// `every_buffered_report_sink_finishes_explicitly` test pins both
/// halves mechanically.
pub(crate) trait FinishReportStream {
    /// Flushes the buffered tail, saving through the shared routine
    /// on failure; marks the stream finished even when it fails (the
    /// error propagates, so only a never-attempted finish trips the
    /// drop guard).
    fn finish(&mut self) -> std::io::Result<()>;
}

/// A trace `-o` line sink that saves the partial report to the
/// recovery dir with the typed note when the file fails, instead of
/// losing it. The first write or flush failure re-saves the on-disk
/// prefix plus the unflushed tail and returns an I/O error of the
/// same kind carrying the standard typed line, so existing `?`
/// propagation prints it once with a nonzero exit and no call site
/// changes shape. Later failures return their own cause (one save,
/// one note). Best-effort prefix: a torn final flush may repeat up
/// to one buffered granule; without this save the whole prefix is
/// lost. Trace has no stdout rescue (stdout already carries every
/// line live), so nothing is suppressed. Every stream ends with an
/// explicit checked [`FinishReportStream::finish`]: drop never does
/// the last write.
pub(crate) struct TraceFileWriter {
    inner: std::io::BufWriter<std::fs::File>,
    dest: PathBuf,
    saved: bool,
    /// Test-build drop-guard latch, set when `finish` is attempted
    /// (even when it fails): a sink dropped without `finish` is a
    /// lost-tail bug and fails the test loudly.
    #[cfg(test)]
    finished: bool,
}

impl TraceFileWriter {
    /// Wraps a begun `-o` file; `dest` names it in the typed note.
    /// The file starts empty in every stream origin, so the save
    /// always holds exactly this run's prefix. Private: production
    /// sinks are constructed only inside [`with_trace_file_sink`],
    /// so every stream ends with its checked finish.
    fn new(inner: std::io::BufWriter<std::fs::File>, dest: PathBuf) -> Self {
        Self {
            inner,
            dest,
            saved: false,
            #[cfg(test)]
            finished: false,
        }
    }

    /// Test-only direct construction for the writer unit table (fault
    /// points below the scope layer). Production uses the scope.
    #[cfg(test)]
    pub(crate) fn new_for_tests(inner: std::io::BufWriter<std::fs::File>, dest: PathBuf) -> Self {
        Self::new(inner, dest)
    }

    /// Saves the partial report once and builds an I/O error of the
    /// same kind carrying the typed line; later failures return their
    /// own cause unchanged. The stage label stays with the caller's
    /// context (generic writers need it too), so the saved cause is
    /// the raw I/O error text. `in_flight` is the rejected input on a
    /// write failure (empty on flush): without it the in-flight line
    /// would be lost although it was handed to the sink.
    fn noted_error(&mut self, in_flight: &[u8], cause: std::io::Error) -> std::io::Error {
        if self.saved {
            return cause;
        }
        self.saved = true;
        let failure = crate::output::save_report_file_to_recovery(
            self.inner.get_ref(),
            self.inner.buffer(),
            in_flight,
            &self.dest,
            cause.to_string(),
        );
        std::io::Error::new(cause.kind(), failure.into_message())
    }
}

impl std::io::Write for TraceFileWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        #[cfg(test)]
        if fault_seam::trace_note_write(bytes) {
            // The seam records every handed byte (the exact oracle)
            // and fails this write before anything lands: nothing
            // reaches the buffer, so the save below must carry the
            // rejected in-flight input itself.
            let error = std::io::Error::new(std::io::ErrorKind::StorageFull, "trace seam write");
            return Err(self.noted_error(bytes, error));
        }
        match self.inner.write(bytes) {
            Ok(n) => Ok(n),
            Err(error) => Err(self.noted_error(bytes, error)),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        #[cfg(test)]
        if fault_seam::trace_note_flush() {
            let error = std::io::Error::new(std::io::ErrorKind::StorageFull, "trace seam flush");
            return Err(self.noted_error(b"", error));
        }
        match self.inner.flush() {
            Ok(()) => Ok(()),
            Err(error) => Err(self.noted_error(b"", error)),
        }
    }
}

impl FinishReportStream for TraceFileWriter {
    /// Ends the stream through the same write-or-recover flush as
    /// every mid-stream flush, so a final failure saves with the
    /// typed note instead of dying silently in the destructor.
    fn finish(&mut self) -> std::io::Result<()> {
        #[cfg(test)]
        {
            self.finished = true;
        }
        std::io::Write::flush(self)
    }
}

#[cfg(test)]
impl Drop for TraceFileWriter {
    /// Test-build pin: a report sink dropped without `finish` is a
    /// lost-tail bug (destructor flush errors are ignored), so the
    /// test fails loudly. Production keeps the silent best-effort
    /// destructor backstop.
    fn drop(&mut self) {
        debug_assert!(
            self.finished,
            "a trace report sink must end with finish(), never drop"
        );
    }
}

impl FinishReportStream for Vec<u8> {
    /// Memory sinks hold every byte already; nothing to flush.
    fn finish(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl FinishReportStream for std::io::Sink {
    /// The discard sink drops by design; finishing is a no-op.
    fn finish(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs a trace `-o` stream's whole lifetime inside one scope: the
/// sink is constructed here (the constructor is private, so no other
/// production code can hold one) and `finish` ALWAYS runs after the
/// body — whatever it returned (`Ok`, `Err`, early return via `?`) —
/// through the same write-or-recover routine as mid-stream writes.
/// Neither outcome masks the other: a body error propagates when the
/// finish lands, a finish failure propagates when the body succeeded,
/// and when both fail the finish joins the body error (the typed
/// note survives in the chain). The exit reflects the worse outcome:
/// `Ok` only when both succeeded.
pub(crate) fn with_trace_file_sink<T>(
    out: Option<(PathBuf, std::io::BufWriter<std::fs::File>)>,
    body: impl FnOnce(&mut Option<TraceFileWriter>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let mut sink = out.map(|(dest, file)| TraceFileWriter::new(file, dest));
    let body = body(&mut sink);
    let finish = sink.as_mut().map(FinishReportStream::finish);
    match (body, finish) {
        (Ok(value), None) | (Ok(value), Some(Ok(()))) => Ok(value),
        (Ok(_), Some(Err(finish))) => {
            Err(anyhow::Error::new(finish).context("finishing trace output file"))
        }
        (Err(error), None) | (Err(error), Some(Ok(()))) => Err(error),
        (Err(error), Some(Err(finish))) => {
            Err(error.context(format!("trace output finish also failed: {finish:#}")))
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

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/output.rs

use super::*;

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
    pub(super) fn try_commit_once(&mut self) -> Result<(), AttemptFailure> {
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
    pub(super) fn publish(&self) -> Result<(), AttemptFailure> {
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
    pub(super) fn temp_path(&self) -> PathBuf {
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
    pub(super) fn hand_over_at_commit(&mut self) -> Result<(), String> {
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

    pub(super) fn verify_temp_identity(&self) -> Result<(), String> {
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

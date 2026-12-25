//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-resultfile/src/lib.rs

use super::*;

/// A streaming recovery file: created up front in the held recovery
/// dir (the base, or the fresh fallback sibling when the base is
/// occupied) with the same names, `O_EXCL` and `0600` discipline as
/// the shared recovery write, written incrementally with bounded
/// memory, then finished (`fsync` of the file and the dir) or
/// aborted (unlinked). Dropping an unfinished staging unlinks it, so
/// a cancelled export leaves no fallback file behind.
#[derive(Debug)]
pub struct RecoveryStaging<N: Names> {
    pub(super) names: PhantomData<N>,
    pub(super) dir: std::fs::File,
    pub(super) file: std::fs::File,
    pub(super) name: CString,
    pub(super) path: PathBuf,
    pub(super) actual: PathBuf,
    pub(super) finished: bool,
    /// Test-only write fault: when `Some(errno)`, staging writes fail
    /// with that errno instead of writing. Set from the thread-local
    /// staging fault at creation. Production builds have no such field.
    #[cfg(any(test, feature = "test-hook"))]
    pub(super) fail_write_with: Option<i32>,
}

/// One recovery-file candidate name: timestamped in production; a
/// fixed name under the creation fault (so faulted failure text is
/// deterministic) or the fixed-name hook (so copy/finish failure
/// text is deterministic). The fault takes precedence: it never runs
/// beside the fixed-name hook in one twin.
pub(super) fn staging_candidate_name<N: Names>(
    ext: &str,
    timestamp: &str,
    pid: u32,
    seq: u32,
) -> String {
    #[cfg(any(test, feature = "test-hook"))]
    if test_staging_fail_create().is_some() || test_staging_fail_next_create_armed() {
        return format!("{}-test-create-fault.{ext}", N::PROGRAM);
    }
    #[cfg(any(test, feature = "test-hook"))]
    if test_staging_fixed_name() {
        return format!("{}-test-staging.{ext}", N::PROGRAM);
    }
    if seq == 0 {
        format!("{}-{timestamp}-{pid}.{ext}", N::PROGRAM)
    } else {
        format!("{}-{timestamp}-{pid}.{seq}.{ext}", N::PROGRAM)
    }
}

/// Opens one candidate recovery file (`O_RDWR|O_CREAT|O_EXCL|
/// `O_NOFOLLOW`, `0600`). Read-write like every other report
/// stream: the staging doubles as the recovery journal, so a later
/// failure re-reads the confirmed prefix for the next root. A test
/// creation fault skips the syscall and fails with the injected
/// errno instead, so faulted failures execute the same error
/// construction as real ones.
pub(super) fn open_candidate_file(
    dir: &std::fs::File,
    name: &CString,
) -> std::io::Result<std::fs::File> {
    #[cfg(any(test, feature = "test-hook"))]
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
#[cfg(any(test, feature = "test-hook"))]
pub(super) fn o_path_probe(path: &Path) -> std::fs::File {
    let probe = CString::new(path.as_os_str().as_bytes()).expect("no NUL in recovery path");
    let fd = unsafe { libc::open(probe.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    assert!(fd >= 0, "an O_PATH probe must open");
    // SAFETY: open succeeded, so the fd is owned.
    unsafe { std::fs::File::from_raw_fd(fd) }
}

impl<N: Names> RecoveryStaging<N> {
    /// Creates an empty private staging file for `dest` (whose
    /// extension names the bounded suffix, `json` when absent) in one
    /// exact chain root: the root's held recovery dir, or the fresh
    /// fallback sibling when the root is occupied. The file is `0600`,
    /// `O_EXCL`, unique over 128 sequence retries. Chain walking
    /// lives in the callers ([`save_over_chain`] and
    /// [`create_staging_over_chain`]); each attempt holds its own dir.
    pub fn create_exact(dest: &Path, candidate: &Path) -> Result<Self, RecoveryAttemptError> {
        let (dir, actual) = open_recovered_dir_or_sibling_fallback::<N>(candidate)?;
        Self::create_in(dir, actual, dest)
    }

    /// Creates the `0600`, `O_EXCL` staging file in an already-held
    /// recovery dir, unique over 128 sequence retries.
    pub(super) fn create_in(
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
            #[cfg(any(test, feature = "test-hook"))]
            if test_staging_fail_create() == Some(libc::EEXIST) {
                continue;
            }
            let name = staging_candidate_name::<N>(&ext, &timestamp, pid, seq);
            let c_name = CString::new(name.clone()).expect("generated recovery name has no NUL");
            #[cfg(any(test, feature = "test-hook"))]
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
            #[cfg(any(test, feature = "test-hook"))]
            let fail_write_with = TEST_STAGING_FAIL_WRITE
                .with(|flag| flag.get())
                .or_else(|| TEST_STAGING_FAIL_NEXT_WRITE.with(|flag| flag.take()));
            return Ok(Self {
                names: PhantomData,
                dir,
                file,
                name: c_name,
                path,
                actual,
                finished: false,
                #[cfg(any(test, feature = "test-hook"))]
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
    pub fn actual(&self) -> &Path {
        &self.actual
    }

    /// Test-only: fails later writes on this already-created staging
    /// with `errno`, so migration twins can fail a tail write after
    /// a healthy failover (creation-time faults cannot arm that
    /// late).
    #[cfg(any(test, feature = "test-hook"))]
    pub fn set_fail_write_with(&mut self, errno: i32) {
        self.fail_write_with = Some(errno);
    }

    /// Finishes the staging: `fsync` of the file and the dir, then the
    /// saved path. A failure unlinks the partial file again but
    /// returns the staging alongside the cause, so the caller can
    /// replay the complete staged bytes onto the next chain root
    /// (the open handle still reads after the unlink).
    pub fn finish(mut self) -> Result<PathBuf, (Self, String)> {
        let name = self
            .name
            .to_str()
            .expect("generated recovery name is UTF-8")
            .to_string();
        // Cloned up front: the failure arms below move `self` into
        // the returned pair, so the message cannot borrow it after.
        let actual = self.actual.clone();
        #[cfg(any(test, feature = "test-hook"))]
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
        #[cfg(any(test, feature = "test-hook"))]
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
        #[cfg(any(test, feature = "test-hook"))]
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
            #[cfg(any(test, feature = "test-hook"))]
            let unlink_dir = rescue_dir.as_ref().unwrap_or(&self.dir);
            #[cfg(not(any(test, feature = "test-hook")))]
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
    pub fn abort(mut self) {
        let _ = unlinkat(&self.dir, &self.name);
        self.finished = true;
    }
}

impl<N: Names> RecoveryStaging<N> {
    /// Rewinds the staging file so a chain retry replays the
    /// complete staged bytes from the start. Only used after a
    /// failed finish, whose file still reads through the open
    /// handle; fault hooks do not apply to replay reads.
    pub fn rewind_for_replay(&mut self) -> std::io::Result<()> {
        use std::io::{Seek as _, SeekFrom};
        self.file.seek(SeekFrom::Start(0)).map(|_| ())
    }
}

impl<N: Names> std::io::Read for RecoveryStaging<N> {
    /// Sequential journal reads for chain replays (rewind first).
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(out)
    }
}

impl<N: Names> std::io::Write for RecoveryStaging<N> {
    /// Incremental bounded writes to the staging file. Test builds
    /// honor the thread-local staging fault and the shared write
    /// budget before touching the file; production builds write
    /// directly.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        #[cfg(any(test, feature = "test-hook"))]
        if let Some(errno) = self.fail_write_with {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        #[cfg(any(test, feature = "test-hook"))]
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

impl<N: Names> Drop for RecoveryStaging<N> {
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
pub(super) fn save_over_chain<N: Names>(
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
                    warn_chain_fallback::<N>(&errors, candidate);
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
pub(super) fn save_stream_at<N: Names>(
    reader: &mut dyn std::io::Read,
    dest: &Path,
    candidate: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    let mut staging = RecoveryStaging::<N>::create_exact(dest, candidate)?;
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
pub(super) fn finish_staging_over_chain<N: Names>(
    chain: &[(PathBuf, &'static str)],
    staging: RecoveryStaging<N>,
    dest: &Path,
) -> Result<PathBuf, RecoveryAttemptError> {
    match staging.finish() {
        Ok(saved) => Ok(saved),
        Err((mut staging, _first)) => {
            let saved = save_over_chain::<N>(chain, &mut |candidate| {
                staging.rewind_for_replay().map_err(|error| {
                    RecoveryAttemptError::new(
                        candidate.to_path_buf(),
                        format!("reading staged export for recovery failed: {error}"),
                    )
                })?;
                save_stream_at::<N>(&mut staging, dest, candidate)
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
pub fn create_staging_over_chain<N: Names>(
    chain: &[(PathBuf, &'static str)],
    dest: &Path,
    cancelled: &dyn Fn() -> bool,
    fill: &mut dyn FnMut(&mut RecoveryStaging<N>) -> Result<(), String>,
) -> Result<Option<RecoveryStaging<N>>, RecoveryAttemptError> {
    if chain.len() == 1 {
        if cancelled() {
            return Ok(None);
        }
        let mut staging = RecoveryStaging::<N>::create_exact(dest, &chain[0].0)?;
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
        let mut staging = match RecoveryStaging::<N>::create_exact(dest, candidate) {
            Ok(staging) => staging,
            Err(error) => {
                errors.push(format!("{label} failed ({error})"));
                continue;
            }
        };
        match fill(&mut staging) {
            Ok(()) => {
                if index != 0 {
                    warn_chain_fallback::<N>(&errors, candidate);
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
pub(super) fn copy_journal_chunked(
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
pub fn migrate_staging_over_chain<N: Names>(
    chain: &[(PathBuf, &'static str)],
    dest: &Path,
    cancelled: &dyn Fn() -> bool,
    journal: &mut RecoveryStaging<N>,
    watermark: u64,
    record: &[u8],
) -> Result<Option<RecoveryStaging<N>>, RecoveryAttemptError> {
    create_staging_over_chain::<N>(chain, dest, cancelled, &mut |staging| {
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

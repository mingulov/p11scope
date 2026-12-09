//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/identity_iter.rs

use super::*;

// ---------------------------------------------------------------------------
// Reader (§5). Drains one iterator fd to EOF.
// ---------------------------------------------------------------------------

/// Iterator read buffer: 64 KiB, above the 32 KiB kernel buffer (F4).
pub const READ_BUF_LEN: usize = 64 * 1024;

/// Why a run could not be read. Any of these fails the run; none is valid
/// output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The deadline passed while retrying `EINTR`/`EAGAIN`.
    Deadline,
    /// The stream passed `max_bytes` without EOF.
    TooLarge,
    /// Any other errno from `read()`.
    Errno(i32),
}

/// One raw read outcome for `drive_read_run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadOutcome {
    /// `n` fresh bytes were written into the chunk.
    Bytes(usize),
    /// End of stream.
    Eof,
    /// Reschedule-and-resume signal; the iterator keeps its state.
    Again,
    /// Interrupted; no bytes, no state change.
    Intr,
    /// Any other errno: the run fails.
    Errno(i32),
}

/// Drain reads to EOF over a scriptable reader. Retries `EINTR` and
/// `EAGAIN` (F4: a 1M-object read with no output keeps the iterator
/// state, so the next `read()` continues the same walk); counts the
/// `EAGAIN` resumptions. Stops after the END record plus the EOF read;
/// the parser then proves the stream held exactly one END. `max_bytes`
/// caps a runaway stream.
///
/// The `deadline` is mandatory (a plain `Instant`, never optional): every
/// kernel run must bound its retries. It is checked before every read and
/// after every read returns, including EOF — a result that arrives after
/// expiry is rejected. This is a COOPERATIVE deadline only: a single
/// blocked `read()` cannot be interrupted, so the wait for one read is
/// unbounded; the guarantee is that overdue RESULTS are never accepted.
///
/// `read` fills `chunk` and reports; on `Bytes(n)` the first `n` chunk
/// bytes are consumed. Returns the bytes and the resumption count.
pub(super) fn drive_read_run(
    chunk: &mut [u8; READ_BUF_LEN],
    read: &mut impl FnMut(&mut [u8]) -> ReadOutcome,
    deadline: Instant,
    max_bytes: usize,
) -> (Result<Vec<u8>, ReadError>, u64) {
    let mut out = Vec::new();
    let mut resumptions = 0u64;
    loop {
        if Instant::now() >= deadline {
            return (Err(ReadError::Deadline), resumptions);
        }
        match read(chunk) {
            ReadOutcome::Again => {
                resumptions += 1;
                continue;
            }
            ReadOutcome::Intr => continue,
            ReadOutcome::Errno(errno) => {
                return (Err(ReadError::Errno(errno)), resumptions);
            }
            ReadOutcome::Eof => {
                // The read itself may have crossed the deadline (a blocked
                // read is uninterruptible): reject overdue results, EOF
                // included.
                if Instant::now() >= deadline {
                    return (Err(ReadError::Deadline), resumptions);
                }
                return (Ok(out), resumptions);
            }
            ReadOutcome::Bytes(got) => {
                // The read itself may have crossed the deadline (a blocked
                // read is uninterruptible): reject overdue results.
                if Instant::now() >= deadline {
                    return (Err(ReadError::Deadline), resumptions);
                }
                let fresh = &chunk[..got];
                if out.len() + fresh.len() > max_bytes {
                    return (Err(ReadError::TooLarge), resumptions);
                }
                out.extend_from_slice(fresh);
            }
        }
    }
}

/// Drain `fd` to EOF: `drive_read_run` over the real `read()`. See the
/// drive for the retry, cap and deadline contract.
pub fn read_run(
    fd: BorrowedFd<'_>,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, ReadError> {
    read_run_counted(fd, deadline, max_bytes).0
}

/// Drain `fd` to EOF like `read_run`, also returning the `EAGAIN`
/// resumption count (WU-13 P-C phase 2 scale measurement).
pub(crate) fn read_run_counted(
    fd: BorrowedFd<'_>,
    deadline: Instant,
    max_bytes: usize,
) -> (Result<Vec<u8>, ReadError>, u64) {
    let mut chunk = [0u8; READ_BUF_LEN];
    drive_read_run(
        &mut chunk,
        &mut |buf| {
            // SAFETY: `read()` writes at most `buf.len()` bytes into `buf`.
            let got = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if got == 0 {
                return ReadOutcome::Eof;
            }
            if got > 0 {
                return ReadOutcome::Bytes(got as usize);
            }
            match io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO)
            {
                errno if errno == libc::EAGAIN => ReadOutcome::Again,
                errno if errno == libc::EINTR => ReadOutcome::Intr,
                errno => ReadOutcome::Errno(errno),
            }
        },
        deadline,
        max_bytes,
    )
}

/// Tracks the words written on one fresh strict-loaded identity object.
/// A failed replacement cannot authorize an iterator run.
#[derive(Default)]
pub(crate) struct ScopeBitmap {
    pub(super) words: BTreeSet<u32>,
    pub(super) ready: bool,
    /// The map currently holds the permissive bitmap (see
    /// [`write_permissive_scope_bitmap`]): a later selective replace
    /// must clear every word first, since the tracked `words` do not
    /// cover it. No production path transitions back (nested installs
    /// skip the selective write and non-nested sessions never go
    /// permissive; numbering is fixed per process), so the full clear
    /// is a correctness backstop only.
    pub(super) permissive: bool,
}

impl ScopeBitmap {
    #[cfg(test)]
    pub(crate) fn fixture_replace_observed(
        &mut self,
        tgids: &[u32],
        mut write: impl FnMut(u32, u64),
    ) -> Result<(), &'static str> {
        // Fixture permissive writes record nothing (there is no map),
        // so a selective replace only resets the flag.
        self.permissive = false;
        self.replace_with(
            tgids,
            |word, bits| {
                write(word, bits);
                Ok(())
            },
            || "invalid fixture scope",
        )
    }

    pub(crate) fn ready(&self) -> bool {
        self.ready
    }

    pub(crate) fn invalidate(&mut self) {
        self.ready = false;
    }

    /// Authorize the install's anchor run without touching the map.
    /// Nested installs only: the anchor program never reads the bitmap
    /// (see `p11_anchor_vma`), and every nested target run
    /// re-establishes the permissive bitmap before reading, so the
    /// skipped selective write can neither widen nor narrow any run.
    /// The `permissive` flag is untouched: a sticky permissive map
    /// stays sticky, and a fresh zero map stays zero until the first
    /// nested target run fills it.
    pub(crate) fn mark_ready_without_write(&mut self) {
        self.ready = true;
    }

    pub(crate) fn replace(
        &mut self,
        ebpf: &mut aya::Ebpf,
        tgids: &[u32],
    ) -> Result<(), ProbeError> {
        self.ready = false;
        // A permissive map is not covered by the tracked words: clear
        // every word before the selective rewrite. No production path
        // takes this transition (nested installs skip the selective
        // write), so the clear is a backstop only.
        if self.permissive {
            write_permissive_cleared(ebpf)?;
            self.permissive = false;
        }
        let map = ebpf.map_mut("scope_bitmap").ok_or_else(|| ProbeError {
            stage: "scope-map",
            detail: "scope_bitmap map missing from the loaded object".into(),
        })?;
        let mut array = aya::maps::Array::<_, u64>::try_from(map).map_err(|error| ProbeError {
            stage: "scope-cast",
            detail: error.to_string(),
        })?;
        self.replace_with(
            tgids,
            |word, bits| {
                array.set(word, bits, 0).map_err(|error| ProbeError {
                    stage: "scope-write",
                    detail: error.to_string(),
                })
            },
            || ProbeError {
                stage: "scope-bit",
                detail: "tgid outside the scope bitmap".into(),
            },
        )
    }

    /// Make the map permissive for nested pidfd-bound runs (see
    /// [`write_permissive_scope_bitmap`]). Sticky: later calls are
    /// no-ops, since the map already permits every representable tgid
    /// and numbering never changes under a running process.
    pub(crate) fn replace_permissive(&mut self, ebpf: &mut aya::Ebpf) -> Result<(), ProbeError> {
        self.ready = false;
        if !self.permissive {
            write_permissive_scope_bitmap(ebpf)?;
            self.words.clear();
            self.permissive = true;
        }
        self.ready = true;
        Ok(())
    }

    /// Fixture twin of [`ScopeBitmap::replace_permissive`]: no map
    /// exists, so only the sticky flag is set.
    #[cfg(test)]
    pub(crate) fn replace_permissive_fixture(&mut self) {
        self.ready = false;
        self.words.clear();
        self.permissive = true;
        self.ready = true;
    }

    pub(super) fn replace_with<E>(
        &mut self,
        tgids: &[u32],
        mut write: impl FnMut(u32, u64) -> Result<(), E>,
        invalid: impl FnOnce() -> E,
    ) -> Result<(), E> {
        self.ready = false;
        let mut words = BTreeMap::new();
        for &tgid in tgids {
            let Some((word, bit)) = scope_word_bit(tgid) else {
                return Err(invalid());
            };
            *words.entry(word as u32).or_insert(0u64) |= bit;
        }
        for &word in &self.words {
            write(word, 0)?;
        }
        self.words.clear();
        for (word, bits) in words {
            // Track attempts too: a writer may have applied the update before
            // reporting failure. A later replacement must clear that cell.
            self.words.insert(word);
            write(word, bits)?;
        }
        self.ready = true;
        Ok(())
    }
}

/// Open a pidfd for `pid`. A descriptor numbered 0 is re-numbered to ≥1
/// (`F_DUPFD_CLOEXEC`, restoring the closed-stdin state): the link
/// encoder rejects fd 0 rather than risk a silent whole-system walk.
pub fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: `pidfd_open(pid, 0)` returns a new owned fd or -1.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the syscall returned a new owned fd.
    let owned = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    if owned.as_raw_fd() != 0 {
        return Ok(owned);
    }
    // SAFETY: `F_DUPFD_CLOEXEC` a live fd to ≥1; `owned` (fd 0) then
    // drops, restoring the closed-stdin state.
    let duped = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 1) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fcntl` returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

/// Attach `prog_fd` (whole-system, or per-pid on `pid_fd`) and drain one
/// run to EOF under `deadline` and `max_bytes`. The link and iter fds
/// close on drop.
pub fn attach_and_read_run(
    prog_fd: BorrowedFd<'_>,
    pid_fd: Option<BorrowedFd<'_>>,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, ProbeError> {
    attach_and_read_run_typed(prog_fd, pid_fd, deadline, max_bytes).map_err(|error| match error {
        OwnedRunError::Attach(error) => error,
        // Only the member path produces this (its typed caller maps it
        // first); pass the encode-stage detail through unchanged.
        OwnedRunError::TargetExited(error) => error,
        OwnedRunError::Read(error) => ProbeError {
            stage: "read",
            detail: format!("{error:?}"),
        },
    })
}

#[derive(Debug)]
pub(crate) enum OwnedRunError {
    Attach(ProbeError),
    Read(ReadError),
    /// The pre-syscall gate refused: the member target exited before
    /// any syscall ran. A dead selector, never an attempted run.
    TargetExited(ProbeError),
}

/// The same owned attach/read/close path, retaining the finite read cause for
/// private backend demotion. Existing probe diagnostics keep their wrapper.
pub(crate) fn attach_and_read_run_typed(
    prog_fd: BorrowedFd<'_>,
    pid_fd: Option<BorrowedFd<'_>>,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, OwnedRunError> {
    let link = link_create_task_vma(prog_fd, pid_fd)
        .map_err(|error| OwnedRunError::Attach(probe_io("link", error)))?;
    let iter = iter_create(link.as_fd())
        .map_err(|error| OwnedRunError::Attach(probe_io("iter", error)))?;
    consume_owned_run(iter, link, deadline, max_bytes).map_err(OwnedRunError::Read)
}

/// Return only completed bytes or failure after both concrete run descriptors
/// close. No reference or callback can detach an iterator from its arena owner.
pub(crate) fn consume_owned_run(
    iter: OwnedFd,
    link: OwnedFd,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, ReadError> {
    let result = read_run(iter.as_fd(), deadline, max_bytes);
    drop(iter);
    drop(link);
    result
}

/// The single executable file range for `path` in a maps text. Exactly
/// one must exist: zero means the mapping is gone (the child died),
/// several means an unexpected merge or split.
pub(super) fn find_exec_range(maps: &str, path: &Path) -> Result<(u64, u64), ProbeError> {
    let want = path.to_string_lossy();
    let mut hits = Vec::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().unwrap_or("");
        let perms = fields.next().unwrap_or("");
        let tail: Vec<&str> = fields.collect();
        if tail.last() == Some(&want.as_ref()) && perms.as_bytes().get(2) == Some(&b'x') {
            let (start, end) = range.split_once('-').ok_or_else(|| ProbeError {
                stage: "join",
                detail: format!("unparsable maps range for {want}"),
            })?;
            let parse = |hex: &str| {
                u64::from_str_radix(hex, 16).map_err(|_| ProbeError {
                    stage: "join",
                    detail: format!("unparsable maps range for {want}"),
                })
            };
            hits.push((parse(start)?, parse(end)?));
        }
    }
    if hits.len() != 1 {
        return Err(ProbeError {
            stage: "join",
            detail: format!(
                "expected exactly one exec VMA for {want}, found {}",
                hits.len()
            ),
        });
    }
    Ok(hits[0])
}

/// The verdicts of a pidfd-bound run's sole emitter, if the run has
/// exactly one. Nested witness runs match this instead of a numbered
/// pid: the pidfd already bound the task, and its initial-namespace
/// tgid is unknowable from a nested namespace. Zero emitters is an
/// unvisited target; more than one is impossible (the parser's
/// single-tgid walk shape rejects it) and fails closed here anyway.
pub(crate) fn sole_target_records(run: &Run) -> Option<&BTreeMap<(u64, u64), TargetVerdict>> {
    if run.by_pid.len() == 1 {
        run.by_pid.values().next()
    } else {
        None
    }
}

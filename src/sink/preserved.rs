//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/sink.rs

use super::*;

/// A saved stdio file plus the identity of the fd it was saved from
/// (`st_dev`/`st_ino`): the dashboard's stderr capture replaces fd 2
/// with its own pipe, so the copy is only valid while the fd still
/// names the same file.
pub(super) struct PreservedFd {
    pub(super) file: std::fs::File,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

/// Private stdout/stderr descriptions preserved before the startup
/// capability shed: under `sudo … | cat` (or a user-owned terminal with
/// old sudo) fds 1 and 2 are pipes the invoking user owns, while the
/// observer shed `CAP_DAC_OVERRIDE` at startup — so a later
/// `/proc/self/fd/N` reopen fails EACCES. Opening the private
/// descriptions once, while the full grant still holds, needs no extra
/// capability for the run. The files stay open for the process's life;
/// every transport clones them instead of reopening, while its fd still
/// names the saved file (see [`preserved_stdio_file`]).
pub(super) struct PreservedStdio {
    pub(super) stdout: Option<PreservedFd>,
    pub(super) stderr: Option<PreservedFd>,
}

pub(super) static PRESERVED_STDIO: OnceLock<PreservedStdio> = OnceLock::new();

/// Opens a private description of `fd` when it is a FIFO or terminal,
/// the same open the transports use (`O_NONBLOCK`, so a readerless
/// FIFO fails instead of blocking the observer here; `O_CLOEXEC`, so
/// the preserved files never reach an owned child across exec).
/// Anything else — not a FIFO/terminal, or an open that fails — is
/// `None`, and the transports keep their reopen fallback.
pub(super) fn private_description(fd: RawFd) -> Option<PreservedFd> {
    // SAFETY: `fstat` only reads the fd's metadata.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut stat) } != 0 {
        return None;
    }
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFIFO | libc::S_IFCHR => {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
                .open(format!("/proc/self/fd/{fd}"))
                .ok()?;
            // SAFETY: `fstat` only reads the saved file's metadata.
            let mut saved: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(file.as_raw_fd(), &raw mut saved) } != 0 {
                return None;
            }
            Some(PreservedFd {
                file,
                dev: saved.st_dev as u64,
                ino: saved.st_ino as u64,
            })
        }
        _ => None,
    }
}

/// Preserves the private stdout/stderr descriptions for the shed run.
/// Call once, before the startup capability drop: afterwards a reopen
/// of an invoker-owned pipe or terminal fails EACCES. Best-effort: a
/// fd that is not a FIFO/terminal, or whose open fails (a readerless
/// FIFO fails ENXIO here as it would at first write), simply has no
/// preserved file, and the transports fall back to their reopen.
pub(crate) fn preserve_stdio_private_descriptions() {
    PRESERVED_STDIO.get_or_init(|| PreservedStdio {
        stdout: private_description(1),
        stderr: private_description(2),
    });
}

/// A preserved private description for `fd` (1 or 2) when one exists
/// **and the fd still names the saved file**: a `try_clone` of the
/// startup file, so no reopen — and no extra capability — is needed
/// to write the observer's own stdio. When the fd was replaced after
/// the save (the dashboard's capture pipe takes over fd 2), there is
/// no preserved file and the transports fall back to their reopen —
/// the replacement is ours, so it needs no capability either.
pub(crate) fn preserved_stdio_file(fd: RawFd) -> Option<std::fs::File> {
    match preserved_stdio_clone(fd) {
        PreservedClone::Cloned(file) => Some(file),
        PreservedClone::Missing | PreservedClone::CloneFailed(_) => None,
    }
}

/// What cloning the preserved description yields: a missing or replaced
/// file is [`PreservedClone::Missing`] (fall back to the reopen); a
/// failed clone keeps its error so exhaustion (`EMFILE`/`ENFILE`) is not
/// masked by a later reopen denial (`EACCES` after the shed).
pub(super) enum PreservedClone {
    Missing,
    Cloned(std::fs::File),
    CloneFailed(io::Error),
}

/// Clones the preserved private description for `fd` (1 or 2) when one
/// exists **and the fd still names the saved file**, keeping a clone
/// failure distinct from a missing/mismatched file. Same identity check
/// as [`preserved_stdio_file`]; no flag change.
pub(super) fn preserved_stdio_clone(fd: RawFd) -> PreservedClone {
    let preserved = match PRESERVED_STDIO.get() {
        Some(preserved) => preserved,
        None => return PreservedClone::Missing,
    };
    let saved = match fd {
        1 => preserved.stdout.as_ref(),
        2 => preserved.stderr.as_ref(),
        _ => return PreservedClone::Missing,
    };
    let saved = match saved {
        Some(saved) => saved,
        None => return PreservedClone::Missing,
    };
    // SAFETY: `fstat` only reads the fd's metadata.
    let mut current: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut current) } != 0 {
        return PreservedClone::Missing;
    }
    if current.st_dev as u64 != saved.dev || current.st_ino as u64 != saved.ino {
        return PreservedClone::Missing;
    }
    match saved.file.try_clone() {
        Ok(file) => PreservedClone::Cloned(file),
        Err(error) => PreservedClone::CloneFailed(error),
    }
}

/// Acquires the unbuffered transport without mutating inherited status flags.
/// A failed private reopen is an error; there is no blocking fallback.
pub(crate) fn stdout_transport_on_fd(fd: RawFd) -> io::Result<StdoutInner> {
    stdout_transport_with_reopen(fd, proc_self_fd_reopen)
}

pub(super) fn stdout_transport_with_reopen(
    fd: RawFd,
    reopen: impl FnOnce(RawFd) -> io::Result<std::fs::File>,
) -> io::Result<StdoutInner> {
    // SAFETY: `fstat` only reads the fd's metadata.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFIFO | libc::S_IFCHR => {
            // A fresh description with its own flags: opening
            // `/proc/self/fd/N` re-opens the pipe or device instead of
            // aliasing the description the way `dup` does.
            // `O_NONBLOCK` at open so a readerless FIFO fails instead of
            // blocking the observer here. After the startup shed a
            // reopen of an invoker-owned pipe or terminal fails
            // EACCES, so prefer the description preserved before the
            // shed (a clone of our own file needs no capability).
            match preserved_stdio_clone(fd) {
                PreservedClone::Cloned(file) => return Ok(StdoutInner::File(file)),
                // Clone exhaustion is the transport's own failure:
                // retain it instead of letting a shed reopen's EACCES
                // mask it and bypass the diagnostic borrow. Other clone
                // errors fall back to the reopen as before.
                PreservedClone::CloneFailed(error) if is_fd_exhaustion(&error) => {
                    return Err(error);
                }
                PreservedClone::Missing | PreservedClone::CloneFailed(_) => {}
            }
            Ok(StdoutInner::File(reopen(fd)?))
        }
        libc::S_IFSOCK => {
            let duped = dup_cloexec(fd)?;
            Ok(StdoutInner::Socket(SocketWriter::new(duped)))
        }
        libc::S_IFREG | libc::S_IFBLK => {
            use std::os::fd::FromRawFd as _;
            let file = unsafe { std::fs::File::from_raw_fd(dup_cloexec(fd)?.into_raw_fd()) };
            Ok(StdoutInner::File(file))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "stdout has unsupported file type {other:#o}; refusing to risk blocking the \
                 capture or changing shared open-file status flags"
            ),
        )),
    }
}

#[cfg(test)]
pub(crate) fn test_transport_with_reopen(
    fd: RawFd,
    reopen: impl FnOnce(RawFd) -> io::Result<std::fs::File>,
) -> io::Result<StdoutInner> {
    stdout_transport_with_reopen(fd, reopen)
}

/// `dup` with `CLOEXEC`: the sink fd must not leak into owned children.
pub(super) fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` returns a fresh owned fd, or -1.
    let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fcntl` returned a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

/// True when the transport failed only because no fresh descriptor could
/// be allocated. Other errors (unsupported type, EACCES, ENXIO, EPIPE at
/// open) keep their existing shed/propagate policy.
pub(super) fn is_fd_exhaustion(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == libc::EMFILE || code == libc::ENFILE
    )
}

/// A diagnostic channel borrowed without allocating a descriptor: the raw
/// fd to write, either the caller's own fd or a preserved private stdio
/// description. The fd is never closed here; stdio fds and the preserved
/// files live for the process's life, and test callers hold their pipe
/// while the borrowed writer is alive.
#[derive(Debug, Clone, Copy)]
pub(super) enum BorrowedDiagnostic {
    File(RawFd),
    Socket(RawFd),
}

/// Selects the borrowed channel for `fd` when no new descriptor can be
/// allocated. Regular files and block devices write through the page
/// cache, so the inherited fd is already non-waiting; sockets send with
/// per-call `MSG_DONTWAIT`, so no flag change is needed. Pipes and
/// terminals borrow the preserved `O_NONBLOCK` description when its
/// identity still matches, else the inherited fd when it is already
/// nonblocking; a blocking pipe with no preserved channel has no safe
/// borrow (writing would park, toggling `O_NONBLOCK` would touch the
/// shared description), so it stays `None` and the diagnostic sheds.
pub(super) fn borrowed_diagnostic_transport(fd: RawFd) -> Option<BorrowedDiagnostic> {
    // SAFETY: `fstat` only reads the fd's metadata.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut stat) } != 0 {
        return None;
    }
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFREG | libc::S_IFBLK => Some(BorrowedDiagnostic::File(fd)),
        libc::S_IFSOCK => Some(BorrowedDiagnostic::Socket(fd)),
        libc::S_IFIFO | libc::S_IFCHR => {
            if let Some(raw) = preserved_stdio_borrowed_fd(fd) {
                return Some(BorrowedDiagnostic::File(raw));
            }
            if fd_is_nonblocking(fd) {
                return Some(BorrowedDiagnostic::File(fd));
            }
            None
        }
        _ => None,
    }
}

/// The preserved private description's own fd, without the clone that
/// [`preserved_stdio_file`] needs a fresh descriptor for. Same identity
/// check: only while the fd still names the saved file.
pub(super) fn preserved_stdio_borrowed_fd(fd: RawFd) -> Option<RawFd> {
    let preserved = PRESERVED_STDIO.get()?;
    let saved = match fd {
        1 => preserved.stdout.as_ref()?,
        2 => preserved.stderr.as_ref()?,
        _ => return None,
    };
    // SAFETY: `fstat` only reads the fd's metadata.
    let mut current: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut current) } != 0 {
        return None;
    }
    if current.st_dev as u64 != saved.dev || current.st_ino as u64 != saved.ino {
        return None;
    }
    Some(saved.file.as_raw_fd())
}

/// Whether `fd` already carries `O_NONBLOCK`, read without changing it.
pub(super) fn fd_is_nonblocking(fd: RawFd) -> bool {
    // SAFETY: `F_GETFL` only reads the fd's flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    flags >= 0 && (flags & libc::O_NONBLOCK) != 0
}

/// Writes one diagnostic through a borrowed channel, with the same
/// immediate head/tail policy as [`SinkWriter::write_diagnostic_bytes`]:
/// the transport takes what it takes now, the unsent tail sheds with
/// the standard counters. Never waits, never touches status flags.
pub(super) fn write_borrowed_diagnostic(
    transport: BorrowedDiagnostic,
    bytes: &[u8],
) -> io::Result<SinkDrops> {
    let mut drops = SinkDrops::default();
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let wrote = match transport {
            BorrowedDiagnostic::File(raw) => {
                // SAFETY: `write` reads `remaining` only; the borrowed fd
                // is open for the whole diagnostic call.
                let wrote = unsafe { libc::write(raw, remaining.as_ptr().cast(), remaining.len()) };
                if wrote < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(wrote as usize)
                }
            }
            BorrowedDiagnostic::Socket(raw) => {
                // SAFETY: `send` reads `remaining` only; the borrowed fd
                // is open for the whole diagnostic call.
                let sent = unsafe {
                    libc::send(
                        raw,
                        remaining.as_ptr().cast(),
                        remaining.len(),
                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    )
                };
                if sent < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(sent as usize)
                }
            }
        };
        match wrote {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "sink wrote zero bytes with a non-empty buffer",
                ));
            }
            Ok(wrote) => {
                remaining = &remaining[wrote..];
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                // No room right now (or a stray signal): shed the tail
                // with counters rather than waiting for room.
                break;
            }
            Err(error) => return Err(error),
        }
    }
    if !remaining.is_empty() {
        drops.timeouts = drops.timeouts.saturating_add(1);
        drops.dropped_bytes = drops.dropped_bytes.saturating_add(remaining.len() as u64);
    }
    Ok(drops)
}

/// A [`bounded_writer_on_fd`] fallback that writes through a borrowed
/// channel without owning a descriptor. Single immediate attempts, like
/// the owned transport: a full pipe fails fast for the caller to drop.
/// Never closes the borrowed fd.
pub(super) struct BorrowedDiagnosticWriter {
    pub(super) fd: RawFd,
    pub(super) socket: bool,
}

impl Write for BorrowedDiagnosticWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.socket {
            // SAFETY: `send` reads `bytes` only; the borrowed fd is open
            // while this short-lived writer is alive.
            let sent = unsafe {
                libc::send(
                    self.fd,
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if sent < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(sent as usize)
            }
        } else {
            // SAFETY: `write` reads `bytes` only; the borrowed fd is open
            // while this short-lived writer is alive.
            let wrote = unsafe { libc::write(self.fd, bytes.as_ptr().cast(), bytes.len()) };
            if wrote < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(wrote as usize)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

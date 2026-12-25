//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The bounded-wait-drop stdout sink: a stalled flush waits at most the
//! per-tick budget, then its pending bytes are dropped with counters,
//! never held unboundedly. The capture continues; the evidence says what
//! left through the sink and what did not.

use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd as _, IntoRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::OnceLock;
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

mod preserved;
#[cfg(test)]
pub(crate) use preserved::test_transport_with_reopen;
use preserved::{
    BorrowedDiagnostic, BorrowedDiagnosticWriter, borrowed_diagnostic_transport, is_fd_exhaustion,
    stdout_transport_with_reopen, write_borrowed_diagnostic,
};
pub(crate) use preserved::{
    preserve_stdio_private_descriptions, preserved_stdio_file, stdout_transport_on_fd,
};

/// Sink buffer size: one 64 KiB batch per tick instead of a syscall per
/// line. Ticks flush, so the first frame and trace lines still land
/// promptly; buffering only coalesces the writes between flushes.
pub(crate) const SINK_BUFFER_BYTES: usize = 65536;

/// Per-tick flush budget shared by every sink write of the tick: a stall
/// past this drops the pending bytes with counters instead of holding
/// the capture loop.
pub(crate) const SINK_TICK_BUDGET: Duration = Duration::from_millis(250);

/// Longest one `poll` wait inside a bounded flush. The tick budget is
/// unchanged — slices of at most this draw from it — but cancellation
/// is consulted on every interruption and between slices, so a pending
/// cancel sheds promptly instead of riding out the whole budget (F4: a
/// single 250ms poll held 232ms past SIGINT by retrying the
/// interruption without consulting cancellation). Sized so one slice
/// plus the loop-exit marker stays well under the 100ms cancel budget
/// even where the wait runs to its slice end.
pub(crate) const SINK_POLL_SLICE: Duration = Duration::from_millis(25);

/// What the bounded-wait-drop window discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SinkDrops {
    pub(crate) timeouts: u64,
    pub(crate) dropped_bytes: u64,
    pub(crate) stall_ms: u64,
    /// Sheds taken because a stop was observed, rather than by budget
    /// expiry: the typed record that distinguishes a cancelled flush.
    pub(crate) cancelled_sheds: u64,
}

/// A `Write` sink with a bounded buffer and a poll-bounded flush: bytes
/// batch up to [`SINK_BUFFER_BYTES`], and every flush waits for
/// writability only within the tick budget opened by [`begin_tick`].
/// A flush that still cannot proceed drops its pending bytes and counts
/// them; only transport errors (broken pipe and friends) propagate.
/// Like `BufWriter`, an errored flush keeps its buffer for the caller to
/// retry or abandon by closing the sink.
///
/// [`begin_tick`]: SinkWriter::begin_tick
pub(crate) struct SinkWriter<W: Write + AsRawFd> {
    inner: W,
    buf: Vec<u8>,
    tick_budget: Duration,
    drops: SinkDrops,
    /// The minted stop token, held opaquely and consulted live on
    /// every flush: a construct-time snapshot of the shared flag is
    /// not expressible, because no bare flag is ever held here.
    cancel: Option<crate::run::StopToken>,
}

/// What `stdout_sink` writes through: unbuffered, so every byte passes
/// through the poll bound. (A buffered inner would park bytes past the
/// poll loop and its EAGAIN would escape as a hard error.)
///
/// Every variant leaves the shared open file description's status flags
/// alone (F-11): the owned child inherits fd 1's description, so a sink
/// that flips `O_NONBLOCK` on it flips the child's writes to EAGAIN
/// under backpressure — and a second `dup` cannot provide isolation,
/// because `dup` aliases the description.
pub(crate) enum StdoutInner {
    /// A pipe or terminal reopened as a private description (whose own
    /// flags the sink may set), or a shared regular file or block device
    /// (whose kernel I/O is not bounded by O_NONBLOCK).
    File(std::fs::File),
    /// A shared socket, written with per-call `MSG_DONTWAIT`, so no flag
    /// change is needed either.
    Socket(SocketWriter),
}

impl Write for StdoutInner {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            StdoutInner::File(file) => file.write(bytes),
            StdoutInner::Socket(socket) => socket.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            StdoutInner::File(file) => file.flush(),
            StdoutInner::Socket(socket) => socket.flush(),
        }
    }
}

impl AsRawFd for StdoutInner {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            StdoutInner::File(file) => file.as_raw_fd(),
            StdoutInner::Socket(socket) => socket.as_raw_fd(),
        }
    }
}

/// A socket stdout that never changes shared status flags: every write
/// is one `send` with `MSG_DONTWAIT`, giving the bounded flush its
/// nonblocking writes without touching the description the owned child
/// shares. `MSG_NOSIGNAL` keeps a dead peer as EPIPE, not SIGPIPE.
pub(crate) struct SocketWriter {
    fd: OwnedFd,
}

impl SocketWriter {
    fn new(fd: OwnedFd) -> Self {
        Self { fd }
    }
}

impl Write for SocketWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        // SAFETY: `send` reads `bytes` only; the fd is owned and open.
        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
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
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AsRawFd for SocketWriter {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Production's stdout sink: [`stdout_sink_from`] on fd 1.
pub(crate) fn stdout_sink() -> io::Result<SinkWriter<StdoutInner>> {
    stdout_sink_from(std::io::stdout().as_raw_fd())
}

/// A capture stdout sink already watching the capture's stop flag:
/// the only way production builds a live capture sink, so a stop
/// sheds slow flushes promptly instead of waiting out budgets.
/// Takes the token (not a bare flag), so only a SignalState-minted
/// flag can reach it. Unit tests cover the unwired primitive directly.
pub(crate) fn watched_stdout_sink(
    stop: crate::run::StopToken,
) -> io::Result<SinkWriter<StdoutInner>> {
    let mut sink = stdout_sink()?;
    sink.watch_stop(stop);
    Ok(sink)
}

/// The same sink over any writer fd (the dashboard passes its stderr):
/// bounded diagnostic lines next to an interactive view, whose terminal
/// may be the stalled one (C5.3).
pub(crate) fn sink_on_fd(fd: RawFd) -> io::Result<SinkWriter<StdoutInner>> {
    stdout_sink_from(fd)
}

/// A closed capture stdout: the degraded sink a capture holds when fd 1
/// is unusable at capture start, so the run continues (other transports
/// still publish) instead of aborting before settlement. Callers start
/// closed and never write through it, but a write is safe: bytes go to
/// `/dev/null`.
fn null_sink() -> io::Result<SinkWriter<StdoutInner>> {
    let null = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
    Ok(SinkWriter::without_flag_change(StdoutInner::File(null)))
}

/// A degraded capture sink already watching the capture's stop flag:
/// the only way production builds a fallback null sink. Bytes still
/// reach `/dev/null`; the flag keeps the invariant total (every
/// capture sink watched, no exceptions).
pub(crate) fn watched_null_sink(
    stop: crate::run::StopToken,
) -> io::Result<SinkWriter<StdoutInner>> {
    let mut sink = null_sink()?;
    sink.watch_stop(stop);
    Ok(sink)
}

/// Best-effort diagnostics: use existing descriptor-safe transports and
/// immediate nonblocking writes. A full pipe/socket must not delay cleanup.
/// Callers must not treat a missing diagnostic as a successful measurement.
#[allow(clippy::disallowed_methods)] // The stderr transport itself.
pub(crate) fn try_stderr_line(line: &str) -> io::Result<SinkDrops> {
    try_diagnostic_line_on_fd(std::io::stderr().as_raw_fd(), line)
}

/// Best-effort diagnostics without the trailing newline (the bounded
/// `eprint!`): the same no-wait delivery as [`try_stderr_line`], bytes
/// verbatim. Retained without current production callers so the shadow
/// stays complete: a future `eprint!` must shed like every other
/// diagnostic, never reintroduce a blocking write.
/// The F3 shape test pins the macro on this helper.
#[allow(dead_code)]
#[allow(clippy::disallowed_methods)] // The stderr transport itself.
pub(crate) fn try_stderr_text(text: &str) -> io::Result<SinkDrops> {
    try_diagnostic_bytes_on_fd(std::io::stderr().as_raw_fd(), text.as_bytes())
}

fn try_diagnostic_line_on_fd(fd: RawFd, line: &str) -> io::Result<SinkDrops> {
    let mut owned = Vec::with_capacity(line.len() + 1);
    owned.extend_from_slice(line.as_bytes());
    owned.push(b'\n');
    try_diagnostic_bytes_on_fd(fd, &owned)
}

/// One diagnostic's bytes on any writer fd, written at once without ever
/// waiting: the transport takes what it takes now and the unsent tail
/// sheds with the standard counters. Only transport errors propagate.
fn try_diagnostic_bytes_on_fd(fd: RawFd, bytes: &[u8]) -> io::Result<SinkDrops> {
    try_diagnostic_bytes_with_reopen(fd, bytes, proc_self_fd_reopen)
}

/// [`try_diagnostic_bytes_on_fd`] with an injectable reopen (tests pass an
/// `EACCES` denial to model the shed boundary; production reopens
/// `/proc/self/fd/N`). The borrow dispatch is production's own.
fn try_diagnostic_bytes_with_reopen(
    fd: RawFd,
    bytes: &[u8],
    reopen: impl FnOnce(RawFd) -> io::Result<std::fs::File>,
) -> io::Result<SinkDrops> {
    match stdout_sink_with_reopen(fd, reopen) {
        Ok(mut sink) => {
            sink.write_diagnostic_bytes(bytes)?;
            Ok(sink.take_drops())
        }
        // No fresh descriptor (EMFILE/ENFILE): borrow a suitable
        // existing transport for the immediate write instead of losing
        // the diagnostic. Unsuitable types (a blocking pipe with no
        // preserved channel) keep the original error, which callers drop.
        Err(error) if is_fd_exhaustion(&error) => match borrowed_diagnostic_transport(fd) {
            Some(borrowed) => write_borrowed_diagnostic(borrowed, bytes),
            None => Err(error),
        },
        Err(error) => Err(error),
    }
}

/// A no-wait stderr `Write` for drivers that own their own text (detach
/// progress, doctor probes): the raw transport takes what it takes now —
/// pipes and sockets never wait, files write through the page cache —
/// and a transport that cannot be opened sheds every line to the sink.
/// Write errors are immediate (a full pipe fails fast); callers drop
/// them, so diagnostics never fail or stall the driver. Unlike
/// [`SinkWriter`], the transport never polls and never holds bytes
/// past the call. In default verbosity the writer also drops the
/// routine instant-completed cleanup receipt (see
/// [`QuietCleanupWriter`], which holds at most one line to judge it
/// whole); `-v` and `P11SCOPE_CAPTURE_DIAGNOSTICS=1` bypass the
/// filter.
#[allow(clippy::disallowed_methods)] // The stderr transport itself.
pub(crate) fn bounded_stderr_writer() -> Box<dyn Write> {
    let writer = bounded_writer_on_fd(std::io::stderr().as_raw_fd());
    if crate::run::capture_diagnostics_on() {
        writer
    } else {
        Box::new(QuietCleanupWriter::new(writer))
    }
}

/// Default-verbosity stderr: drops the routine all-quiet cleanup
/// receipt — an instant `cleanup completed, N/N links released, 0 s`
/// line says nothing the exit status does not — while every other
/// byte passes: progress lines, slow completions, partial or
/// uncertain receipts, other diagnostics, and unterminated tails
/// (never a complete receipt). A receipt following cleanup narrative
/// stays: it completes a visible story. Lines are judged whole,
/// however the writes split them; a tail past [`QUIET_CLEANUP_HOLD_CAP`]
/// flushes through verbatim, so a newline-less writer can never wedge
/// bytes here. Fail-open by construction: only the exact quiet
/// receipt drops, and a drop delivers the held tail best-effort.
struct QuietCleanupWriter {
    inner: Box<dyn Write>,
    pending: Vec<u8>,
    cleanup_narrative_seen: bool,
}

/// Longest held tail: the receipt is under a hundred bytes, so
/// anything past this cannot be one and flushes through instead of
/// growing the hold without limit.
const QUIET_CLEANUP_HOLD_CAP: usize = 4096;

impl QuietCleanupWriter {
    fn new(inner: Box<dyn Write>) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            cleanup_narrative_seen: false,
        }
    }

    /// Emit every complete held line except the quiet receipt, then
    /// flush a past-cap tail through verbatim. A receipt following
    /// cleanup narrative stays: it completes the visible story.
    fn drain_complete_lines(&mut self) -> io::Result<()> {
        while let Some(end) = self.pending.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            if !is_instant_completed_cleanup(&line) {
                if is_cleanup_narrative(&line) {
                    self.cleanup_narrative_seen = true;
                }
                self.inner.write_all(&line)?;
            } else if self.cleanup_narrative_seen {
                self.inner.write_all(&line)?;
            }
        }
        if self.pending.len() > QUIET_CLEANUP_HOLD_CAP {
            let tail: Vec<u8> = std::mem::take(&mut self.pending);
            self.inner.write_all(&tail)?;
        }
        Ok(())
    }
}

impl Drop for QuietCleanupWriter {
    /// Best-effort delivery of the held tail, mirroring `flush`:
    /// every current caller writes whole lines, but a dropped writer
    /// must not silently eat an unterminated tail. Errors ignored: a
    /// drop must never panic.
    fn drop(&mut self) {
        let _ = self.drain_complete_lines();
        if !self.pending.is_empty() {
            let tail: Vec<u8> = std::mem::take(&mut self.pending);
            let _ = self.inner.write_all(&tail);
        }
        let _ = self.inner.flush();
    }
}

impl Write for QuietCleanupWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(bytes);
        self.drain_complete_lines()?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.drain_complete_lines()?;
        if !self.pending.is_empty() {
            let tail: Vec<u8> = std::mem::take(&mut self.pending);
            self.inner.write_all(&tail)?;
        }
        self.inner.flush()
    }
}

/// True for a cleanup-narrative line an instant receipt completes:
/// progress (`cleanup N/M ...`), slow, partial or uncertain
/// completions, and the stop estimate (`closing ... progress
/// follows`). Only the cleanup worker emits these prefixes.
fn is_cleanup_narrative(line: &[u8]) -> bool {
    line.starts_with(b"p11scope: closing ")
        || (line.starts_with(b"p11scope: cleanup ") && !is_instant_completed_cleanup(line))
}

/// True for the exact instant-completed cleanup receipt:
/// `p11scope: cleanup completed, {n}/{n} links released, 0 s` with
/// ASCII-digit counts and released equal to total, whole line
/// consumed. Anything else — progress, slow, partial, uncertain —
/// is a real signal and passes.
fn is_instant_completed_cleanup(line: &[u8]) -> bool {
    const PREFIX: &[u8] = b"p11scope: cleanup completed, ";
    const SUFFIX: &[u8] = b" links released, 0 s\n";
    let Some(rest) = line.strip_prefix(PREFIX) else {
        return false;
    };
    let Some(fraction) = rest.strip_suffix(SUFFIX) else {
        return false;
    };
    let Some(slash) = fraction.iter().position(|&byte| byte == b'/') else {
        return false;
    };
    let (released, total) = fraction.split_at(slash);
    let total = &total[1..];
    !released.is_empty()
        && released.iter().all(|byte| byte.is_ascii_digit())
        && !total.is_empty()
        && total.iter().all(|byte| byte.is_ascii_digit())
        && released == total
}

/// [`bounded_stderr_writer`] over any writer fd (tests pass their pipe).
pub(crate) fn bounded_writer_on_fd(fd: RawFd) -> Box<dyn Write> {
    bounded_writer_with_reopen(fd, proc_self_fd_reopen)
}

/// [`bounded_writer_on_fd`] with an injectable reopen (tests pass an
/// `EACCES` denial; production reopens `/proc/self/fd/N`). The borrow
/// dispatch is production's own.
fn bounded_writer_with_reopen(
    fd: RawFd,
    reopen: impl FnOnce(RawFd) -> io::Result<std::fs::File>,
) -> Box<dyn Write> {
    match stdout_transport_with_reopen(fd, reopen) {
        Ok(writer) => Box::new(writer),
        // Same exhausted-descriptor borrow as the one-shot diagnostic
        // path: a suitable existing transport writes immediately,
        // unsuitable types shed to the sink as before.
        Err(error) if is_fd_exhaustion(&error) => match borrowed_diagnostic_transport(fd) {
            Some(BorrowedDiagnostic::File(raw)) => Box::new(BorrowedDiagnosticWriter {
                fd: raw,
                socket: false,
            }),
            Some(BorrowedDiagnostic::Socket(raw)) => Box::new(BorrowedDiagnosticWriter {
                fd: raw,
                socket: true,
            }),
            None => Box::new(std::io::sink()),
        },
        Err(_) => Box::new(std::io::sink()),
    }
}

/// Builds the stdout sink for any writer fd (production passes fd 1),
/// dispatching on file type so the shared description's status flags
/// are never changed: pipes and terminals are reopened as private
/// descriptions, sockets use per-call nonblocking sends, and regular
/// files are shared without any flag change. Sharing keeps the observer's
/// and child's file offsets advancing together; filesystem and block-device
/// calls can still wait inside the kernel regardless of O_NONBLOCK.
fn stdout_sink_from(fd: RawFd) -> io::Result<SinkWriter<StdoutInner>> {
    Ok(SinkWriter::without_flag_change(stdout_transport_on_fd(fd)?))
}

/// [`stdout_sink_from`] with an injectable reopen (see
/// [`try_diagnostic_bytes_with_reopen`]).
fn stdout_sink_with_reopen(
    fd: RawFd,
    reopen: impl FnOnce(RawFd) -> io::Result<std::fs::File>,
) -> io::Result<SinkWriter<StdoutInner>> {
    Ok(SinkWriter::without_flag_change(
        stdout_transport_with_reopen(fd, reopen)?,
    ))
}

/// The production `/proc/self/fd/N` reopen: a fresh description with its
/// own flags (`O_NONBLOCK`, so a readerless FIFO fails instead of
/// blocking; `O_CLOEXEC`, so it never reaches an owned child).
fn proc_self_fd_reopen(fd: RawFd) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{fd}"))
}

impl<W: Write + AsRawFd> SinkWriter<W> {
    /// Marks the fd nonblocking, so the poll bound actually binds: a
    /// blocking write past a poll-ready notification would trickle an
    /// unbounded stall (E-slow-sink: one flush held the drain thread
    /// 28.7s and bled 13707 ring records). Fails closed: without the
    /// flag the tick budget cannot be honored. The caller grants flag
    /// ownership: never call this on a description whose flags are
    /// shared (F-11) — use [`without_flag_change`](Self::without_flag_change).
    pub(crate) fn new(inner: W) -> io::Result<Self> {
        // SAFETY: fcntl flag reads/writes touch only the fd's own flags.
        let flags = unsafe { libc::fcntl(inner.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: same fd; OR-ing O_NONBLOCK preserves the other flags.
        if unsafe { libc::fcntl(inner.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self::without_flag_change(inner))
    }

    /// Wraps an acquired transport without touching its status flags. Private
    /// descriptions and per-call socket flags bound ordinary backpressure;
    /// regular-file/block-device writes can still wait in the kernel and
    /// ignore O_NONBLOCK, so setting that flag would not add a latency bound.
    pub(crate) fn without_flag_change(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(SINK_BUFFER_BYTES),
            tick_budget: Duration::ZERO,
            drops: SinkDrops::default(),
            cancel: None,
        }
    }

    /// Opens the flush budget for a tick. Every flush of the tick draws
    /// from it, so a slow sink stalls a tick by at most `budget` in
    /// total before bytes start dropping with counters.
    pub(crate) fn begin_tick(&mut self, budget: Duration) {
        self.tick_budget = budget;
    }

    /// Watches the capture's stop token: a flush that sees it stopped
    /// sheds promptly (F4) instead of riding out the tick budget. The
    /// token is held opaquely and consulted live — never unwrapped to
    /// a bare flag — so a later stop always reaches the sink. Unset
    /// (unit-test default), flushes keep the legacy wait-out-the-budget
    /// behavior.
    pub(crate) fn watch_stop(&mut self, stop: crate::run::StopToken) {
        self.cancel = Some(stop);
    }

    fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(|stop| stop.is_stopped())
    }

    #[cfg(test)]
    pub(crate) fn stop_observed(&self) -> bool {
        self.cancelled()
    }

    /// Drains the drop counters accumulated since the last call.
    pub(crate) fn take_drops(&mut self) -> SinkDrops {
        std::mem::take(&mut self.drops)
    }

    /// Drops the pending buffer with counters: the slow-sink policy's
    /// explicit shed, never a silent stall.
    fn drop_pending(&mut self) {
        self.drops.timeouts = self.drops.timeouts.saturating_add(1);
        self.drops.dropped_bytes = self
            .drops
            .dropped_bytes
            .saturating_add(self.buf.len() as u64);
        self.buf.clear();
        self.tick_budget = Duration::ZERO;
    }

    /// One diagnostic's bytes, written at once without ever waiting:
    /// the transport takes what it takes now, and the unsent tail sheds
    /// with the standard counters. Bypasses the tick buffer, whose
    /// zero-budget flush would drop an oversized line's head and deliver
    /// its tail; here the head is delivered and the tail sheds. Called
    /// on a fresh sink only, so the buffer stays empty. Only transport
    /// errors propagate, as in [`abort_wait`](Self::abort_wait).
    fn write_diagnostic_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        debug_assert!(self.buf.is_empty(), "diagnostics bypass the tick buffer");
        let mut remaining = bytes;
        while !remaining.is_empty() {
            match self.inner.write(remaining) {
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
                    // No room right now (or a stray signal): shed the
                    // tail with counters rather than waiting for room.
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        if !remaining.is_empty() {
            self.drops.timeouts = self.drops.timeouts.saturating_add(1);
            self.drops.dropped_bytes = self
                .drops
                .dropped_bytes
                .saturating_add(remaining.len() as u64);
            self.tick_budget = Duration::ZERO;
        }
        Ok(())
    }

    /// Prompt cancel shed: no waiting at all — nonblocking writes take
    /// whatever room the reader already offers, then whatever remains is
    /// dropped with the standard counters. Every pending byte is either
    /// delivered or counted; none is silently held, and the flush
    /// returns without consulting the tick budget. Only transport
    /// errors propagate, as in the bounded path.
    fn abort_wait(&mut self) -> io::Result<()> {
        while !self.buf.is_empty() {
            match self.inner.write(&self.buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sink wrote zero bytes with a non-empty buffer",
                    ));
                }
                Ok(wrote) => {
                    self.buf.drain(..wrote);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    // No room right now (or a stray signal): shed the
                    // rest with counters rather than waiting for room.
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        if !self.buf.is_empty() {
            self.drops.cancelled_sheds = self.drops.cancelled_sheds.saturating_add(1);
            self.drop_pending();
        }
        Ok(())
    }

    fn flush_bounded(&mut self) -> io::Result<()> {
        let start = crate::clock::now();
        while !self.buf.is_empty() {
            if self.cancelled() {
                self.abort_wait()?;
                break;
            }
            let remaining = self
                .tick_budget
                .saturating_sub(crate::clock::elapsed(&start));
            if remaining.is_zero() {
                // Budget spent: a trickling reader would otherwise keep
                // re-arming poll(0) on each freed page, stretching this
                // flush reader-paced instead of budget-paced. Drop.
                self.drop_pending();
                break;
            }
            let mut waiting = libc::pollfd {
                fd: self.inner.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            // Sliced, not one wait: cancellation is consulted between
            // slices (see SINK_POLL_SLICE). Slices draw from the same
            // tick budget, so the drop policy is unchanged.
            let slice = remaining.min(SINK_POLL_SLICE);
            let timeout_ms = slice.as_millis().min(u128::from(i32::MAX as u32)) as i32;
            // SAFETY: `poll` on one valid stack `pollfd` writes only its
            // `revents`; the fd is borrowed, never owned or closed here.
            let ready = unsafe { libc::poll(&mut waiting, 1, timeout_ms) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    // A signal cut the slice short: the top of the loop
                    // consults cancellation before re-polling, so an
                    // interrupting cancel sheds instead of retrying.
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                // One slice spent, not the budget: re-check cancellation
                // and the remaining budget at the top of the loop. Only
                // a spent budget drops.
                continue;
            }
            // Ready, hung up, or errored: attempt the write and propagate
            // its truth, so a dead peer still surfaces as broken pipe.
            match self.inner.write(&self.buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sink wrote zero bytes with a non-empty buffer",
                    ));
                }
                Ok(wrote) => {
                    self.buf.drain(..wrote);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    // Re-poll within the remaining budget.
                }
                Err(error) => return Err(error),
            }
        }
        let stalled = crate::clock::elapsed(&start);
        self.drops.stall_ms = self
            .drops
            .stall_ms
            .saturating_add(stalled.as_millis().min(u128::from(u64::MAX)) as u64);
        self.tick_budget = self.tick_budget.saturating_sub(stalled);
        self.inner.flush()
    }
}

impl<W: Write + AsRawFd> Write for SinkWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.buf.len() >= SINK_BUFFER_BYTES {
            self.flush_bounded()?;
        }
        // Bounded partial write: accept only the free prefix so one large
        // frame never grows the buffer past the ceiling. `write_all`
        // retries the remainder, flushing full buffers in order; a flush
        // that drops or errors preserves its accounting and buffer.
        let free = SINK_BUFFER_BYTES.saturating_sub(self.buf.len());
        if free == 0 {
            // Unreachable with the current flush (success empties the
            // buffer), but never report a 0-write for non-empty input.
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "sink buffer still full after flush",
            ));
        }
        let accepted = free.min(bytes.len());
        self.buf.extend_from_slice(&bytes[..accepted]);
        Ok(accepted)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_bounded()
    }
}

#[cfg(test)]
mod tests;

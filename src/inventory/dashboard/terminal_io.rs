//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard.rs

use super::*;

/// How long one redraw may wait for the terminal to take its frame
/// (C5.3). The wait comes out of a service tick, so it is small: past
/// it the rest of the frame is shed and counted, never blocked on.
pub(crate) const FRAME_WRITE_BUDGET: Duration = Duration::from_millis(10);
/// How long entering or restoring the screen may wait for a terminal
/// that does not read (C5.3): past it the sequence is shed and counted,
/// so a stalled terminal never holds the stop or the report.
pub(crate) const RESTORE_BUDGET: Duration = Duration::from_secs(1);

/// Enter the alternate screen, hide the cursor, home.
pub(super) const ENTER_SCREEN: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[H";
/// Show the cursor and leave the alternate screen, after a CAN that
/// aborts any escape sequence a shed frame cut short.
pub(super) const RESTORE_SCREEN: &[u8] = b"\x18\x1b[?25h\x1b[?1049l";
/// Prefix of the first frame after one was cut short: CAN aborts the
/// cut escape sequence; the full repaint that follows rewrites every
/// row.
pub(super) const REPAIR_FRAME: &[u8] = b"\x18";

/// What the terminal writer shed (C5.3): every frame is either written
/// whole or counted here. A frame is shed when the terminal did not take
/// it within [`FRAME_WRITE_BUDGET`]; `frames_cut` counts those whose
/// head already reached the terminal (the next frame repairs the
/// screen).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TerminalAccount {
    pub frames_written: u64,
    pub frames_shed: u64,
    pub frames_cut: u64,
    pub bytes_shed: u64,
    /// Total time frame writes waited for the terminal.
    pub stall_ms: u64,
    /// The restore sequence reached the terminal whole.
    pub restored: bool,
    /// The first restore was shed and tried once more after the report
    /// ([`TerminalWriter::retry_restore`]).
    pub restore_retried: bool,
}

/// The dashboard's terminal output (C5.3): a private nonblocking
/// description of the terminal behind the reused bounded sink
/// ([`SinkWriter`](crate::sink::SinkWriter)), so a terminal that stops
/// reading costs a redraw at most [`FRAME_WRITE_BUDGET`] and its frames
/// shed with counters. Entering takes over the screen; [`restore`]
/// (also on drop, every path) shows the cursor and leaves the alternate
/// screen within [`RESTORE_BUDGET`]. The shared description of the
/// terminal (the shell's) keeps its flags.
///
/// [`restore`]: TerminalWriter::restore
pub(crate) struct TerminalWriter {
    pub(super) sink: crate::sink::SinkWriter<File>,
    pub(super) fd: std::os::fd::RawFd,
    pub(super) entered: bool,
    /// The last frame was cut short: the next one starts with a repair.
    pub(super) torn: bool,
    /// The last frame reached the terminal whole.
    pub(super) last_written: bool,
    /// The restore was shed: one retry is left.
    pub(super) restore_shed: bool,
    pub(super) account: TerminalAccount,
    /// [`FRAME_WRITE_BUDGET`]; a test whose terminal is read sets more.
    pub(super) frame_budget: Duration,
}

impl TerminalWriter {
    /// Opens the terminal on `fd` as a private description (through
    /// `/proc/self/fd`, `O_NONBLOCK | O_NOCTTY`): `dup` would alias the
    /// shell's description, and nonblocking writes there would leak to
    /// it. After the startup shed a reopen of a user-owned terminal
    /// fails EACCES, so fds 1 and 2 reuse the description preserved
    /// before the shed.
    pub(crate) fn open(fd: std::os::fd::RawFd) -> std::io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let file = match crate::sink::preserved_stdio_file(fd) {
            Some(file) => file,
            None => std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(format!("/proc/self/fd/{fd}"))?,
        };
        let own_fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        Ok(Self {
            sink: crate::sink::SinkWriter::new(file)?,
            fd: own_fd,
            entered: false,
            torn: false,
            last_written: false,
            restore_shed: false,
            account: TerminalAccount::default(),
            frame_budget: FRAME_WRITE_BUDGET,
        })
    }

    /// The terminal's fd (for the window size), owned by the sink.
    pub(crate) fn fd(&self) -> std::os::fd::RawFd {
        self.fd
    }

    /// Takes over the screen (bounded). A terminal that does not take the
    /// sequence still gets the restore at the end.
    pub(crate) fn enter(&mut self) -> std::io::Result<()> {
        self.entered = true;
        self.write_bounded(ENTER_SCREEN, RESTORE_BUDGET).map(|_| ())
    }

    /// Writes one frame within [`FRAME_WRITE_BUDGET`]; what the terminal
    /// did not take is shed and counted. Only a transport error (a hung-up
    /// terminal) is an error.
    pub(crate) fn frame(&mut self, frame: &[u8]) -> std::io::Result<()> {
        let repair = if self.torn { REPAIR_FRAME } else { b"" };
        let mut bytes = Vec::with_capacity(repair.len() + frame.len());
        bytes.extend_from_slice(repair);
        bytes.extend_from_slice(frame);
        let shed = self.write_bounded(&bytes, self.frame_budget)?;
        self.last_written = shed == 0;
        if shed == 0 {
            self.account.frames_written += 1;
            self.torn = false;
        } else {
            self.account.frames_shed += 1;
            self.account.bytes_shed = self.account.bytes_shed.saturating_add(shed);
            if shed < bytes.len() as u64 {
                self.account.frames_cut += 1;
                self.torn = true;
            }
        }
        Ok(())
    }

    /// Shows the cursor and leaves the alternate screen (bounded by
    /// [`RESTORE_BUDGET`]); true when the sequence reached the terminal
    /// whole. Only the first call writes.
    pub(crate) fn restore(&mut self) -> bool {
        if !self.entered {
            return self.account.restored;
        }
        self.entered = false;
        self.account.restored = matches!(self.write_bounded(RESTORE_SCREEN, RESTORE_BUDGET), Ok(0));
        self.restore_shed = !self.account.restored;
        self.account.restored
    }

    /// One more attempt after a shed restore, bounded by `budget` (call it
    /// only once nothing it could hold remains: after the report). The
    /// sequence starts with CAN, which aborts whatever head of the shed one
    /// reached the terminal. True when the terminal is restored.
    pub(crate) fn retry_restore(&mut self, budget: Duration) -> bool {
        if std::mem::take(&mut self.restore_shed) {
            self.account.restore_retried = true;
            self.account.restored = matches!(self.write_bounded(RESTORE_SCREEN, budget), Ok(0));
        }
        self.account.restored
    }

    pub(crate) fn account(&self) -> TerminalAccount {
        self.account
    }

    /// The last frame reached the terminal whole.
    pub(crate) fn last_frame_written(&self) -> bool {
        self.last_written
    }

    /// One bounded write: the bytes shed (0 when all were written).
    pub(super) fn write_bounded(&mut self, bytes: &[u8], budget: Duration) -> std::io::Result<u64> {
        self.sink.begin_tick(budget);
        self.sink.write_all(bytes)?;
        self.sink.flush()?;
        let drops = self.sink.take_drops();
        self.account.stall_ms = self.account.stall_ms.saturating_add(drops.stall_ms);
        Ok(drops.dropped_bytes)
    }
}

impl Drop for TerminalWriter {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Minimal raw-mode guard for dashboard key input: disables
/// canonical mode, echo, and signal-chars on stdin, keeping output
/// processing (so `\n` still renders). Reads never wait (`VMIN` 0,
/// `VTIME` 0): a key poll must not hold a service tick (C5.3).
/// Dropping restores the saved termios on every path. `None` when
/// stdin is not a terminal (the dashboard then runs without keys until
/// `--duration`/signal).
pub(crate) struct RawModeGuard {
    pub(super) fd: std::os::fd::RawFd,
    pub(super) saved: libc::termios,
}

impl RawModeGuard {
    /// Raw mode on any terminal fd (production passes stdin through
    /// [`DashboardIo`]; tests pass a pty slave so the real termios
    /// round-trips without touching the test runner's stdin).
    pub(crate) fn enter_fd(fd: std::os::fd::RawFd) -> std::io::Result<Option<Self>> {
        if unsafe { libc::isatty(fd) } != 1 {
            return Ok(None);
        }
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut raw = saved;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Some(Self { fd, saved }))
    }

    /// The terminal input fd keys are read from.
    pub(crate) fn fd(&self) -> std::os::fd::RawFd {
        self.fd
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
        }
    }
}

/// Dashboard keys: scrolling, detail paging, promotion request and
/// cancel (both inert until the runtime enables the DR37 control, and
/// never requesting from the gaps page), plus quit.
/// Everything else is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    Up,
    Down,
    Detail,
    /// `d`: request Detailed capture for the selected displayed pair
    /// (edge pages only).
    Promote,
    /// `x`: cancel outstanding promotion work (edge pages only).
    CancelPromotion,
    Quit,
}

/// How long an escape sequence's continuation bytes may take to arrive
/// after its ESC (only then does a key poll wait at all).
pub(super) const ESCAPE_CONTINUATION_WAIT: Duration = Duration::from_millis(30);

/// Key poll on the terminal input `fd` that never waits for a first byte
/// (C5.3: it runs inside a service tick). Arrow escape sequences parse
/// as scrolling (their continuation waits at most
/// [`ESCAPE_CONTINUATION_WAIT`]); Tab pages the detail views;
/// `d` requests promotion and `x` cancels (both inert until the
/// runtime enables the control); `q`/`Q`/Ctrl-C/ESC quit.
pub(crate) fn poll_key_fd(fd: std::os::fd::RawFd) -> Option<Key> {
    let mut first = true;
    poll_key_from(&mut |into: &mut [u8]| {
        let wait = if std::mem::take(&mut first) {
            Duration::ZERO
        } else {
            ESCAPE_CONTINUATION_WAIT
        };
        read_key_byte(fd, into, wait)
    })
}

/// Key parsing over an injected byte reader (production reads stdin;
/// tests script byte sequences, including split arrow arrivals).
pub(super) fn poll_key_from(read: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<Key> {
    let mut first = [0u8; 1];
    if !read(&mut first) {
        return None;
    }
    match first[0] {
        b'q' | b'Q' | 0x03 => Some(Key::Quit),
        b'k' => Some(Key::Up),
        b'j' => Some(Key::Down),
        b'\t' => Some(Key::Detail),
        b'd' | b'D' => Some(Key::Promote),
        b'x' | b'X' => Some(Key::CancelPromotion),
        0x1b => {
            // Arrow keys arrive as ESC [ A/B; a lone ESC quits.
            let mut rest = [0u8; 2];
            if !read(&mut rest[0..1]) {
                return Some(Key::Quit);
            }
            if rest[0] != b'[' {
                return Some(Key::Quit);
            }
            if !read(&mut rest[1..2]) {
                return Some(Key::Quit);
            }
            match rest[1] {
                b'A' => Some(Key::Up),
                b'B' => Some(Key::Down),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Reads `into` from `fd` once it is readable within `wait`.
pub(super) fn read_key_byte(fd: std::os::fd::RawFd, into: &mut [u8], wait: Duration) -> bool {
    if into.is_empty() {
        return false;
    }
    let mut ready = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let timeout_ms = wait.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: one valid stack `pollfd`; `poll` writes only its `revents`.
    if unsafe { libc::poll(&mut ready, 1, timeout_ms) } != 1 {
        return false;
    }
    // SAFETY: `into` is a valid writable buffer of `into.len()` bytes.
    let outcome = unsafe {
        libc::read(
            fd,
            into.as_mut_ptr().cast::<libc::c_void>(),
            into.len() as libc::size_t,
        )
    };
    outcome == into.len() as isize
}

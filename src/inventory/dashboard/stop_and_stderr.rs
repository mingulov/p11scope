//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/dashboard.rs

use super::*;

/// True when `fd` names a terminal (the dashboard's honesty gate:
/// interactive frames require a TTY; pipes degrade to snapshots).
pub(crate) fn fd_is_tty(fd: std::os::fd::RawFd) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

/// Where the interactive dashboard draws and reads keys (C5.3).
/// Production: the terminal on stdout, the keys on stdin and the
/// process's stderr on fd 2; tests pass a pty and their own stderr.
pub(crate) struct DashboardIo {
    /// The terminal frames go to (opened as a private nonblocking
    /// description; the fd itself is never changed or closed).
    pub output: std::os::fd::RawFd,
    /// The key input; keys are live only when it is a terminal.
    pub input: Option<std::os::fd::RawFd>,
    /// Receives the display's account when the dashboard ends (tests).
    pub account: Option<std::rc::Rc<std::cell::Cell<Option<DisplayAccount>>>>,
    /// The process's stderr (production fd 2): where the closing lines
    /// go, and what [`StderrRoute::Capture`] redirects.
    pub stderr_fd: std::os::fd::RawFd,
    /// What the dashboard does with that stderr while it owns the screen.
    pub stderr: StderrRoute,
}

impl DashboardIo {
    pub(crate) fn stdio() -> Self {
        Self {
            output: 1,
            input: Some(0),
            account: None,
            stderr_fd: 2,
            stderr: StderrRoute::for_fd(2),
        }
    }
}

/// What the dashboard does with the process's stderr while it owns the
/// screen (C5.3, review M1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum StderrRoute {
    /// Stderr is a terminal (normally the dashboard's own): every writer
    /// would scribble beside the screen and, on a terminal that stopped
    /// reading, block in a blocking write. It is captured
    /// ([`StderrCapture`]) into the log tail, and what it held, with the
    /// pass warnings, is replayed on the real stderr at the restore.
    Capture,
    /// Stderr is a file or a pipe: left alone, so it keeps every line it
    /// kept on the classic path; the log tail's lines are mirrored to it
    /// (bounded, shed and counted when it stops reading).
    Mirror,
    /// Left alone and nothing mirrored (unit tests running beside others).
    #[default]
    Leave,
}

impl StderrRoute {
    /// Capture only a terminal: a file or a pipe neither scribbles on the
    /// screen nor loses what it is given.
    pub(crate) fn for_fd(fd: std::os::fd::RawFd) -> Self {
        if fd_is_tty(fd) {
            Self::Capture
        } else {
            Self::Mirror
        }
    }
}

/// Captured stderr lines kept for the log tail, at most this many between
/// two ticks (older ones are counted, not kept).
pub(super) const CAPTURED_LINES_MAX: usize = 256;

/// What the capture's reader thread holds for the next tick.
#[derive(Default)]
pub(super) struct CapturedLines {
    pub(super) lines: VecDeque<String>,
    pub(super) dropped: u64,
}

/// The process's stderr while the dashboard owns the terminal (C5.3): the
/// stderr fd points at a pipe whose reader thread keeps the lines
/// (bounded) for the log tail. Every stderr writer of a pass (warnings
/// deep in a scan, a helper process) would otherwise scribble beside the
/// screen and, on a terminal that stopped reading, block the loop in a
/// blocking write. The reader drains continuously, so a writer never
/// waits on the terminal. [`finish`](Self::finish) puts the saved stderr
/// back and hands over what the reader still held; a drop only puts it
/// back.
pub(crate) struct StderrCapture {
    pub(super) fd: std::os::fd::RawFd,
    pub(super) saved: Option<std::os::fd::OwnedFd>,
    pub(super) captured: Arc<Mutex<CapturedLines>>,
    /// Signalled by the reader once it reached the pipe's end.
    pub(super) drained: Option<std::sync::mpsc::Receiver<()>>,
    pub(super) progress_was: bool,
}

/// How long the restore waits for the capture's reader to drain the pipe
/// once the stderr is back. The pipe ends when its last write end closes:
/// at once, unless a helper process that inherited it still runs; past
/// the wait the lines read so far are replayed and the rest stay unread.
pub(super) const CAPTURE_DRAIN_WAIT: Duration = Duration::from_millis(250);

/// What a [`StderrCapture`] held when it finished.
pub(crate) struct CaptureEnd {
    pub lines: Vec<String>,
    /// Lines the reader dropped before anyone took them.
    pub dropped: u64,
    /// Putting the saved stderr back failed: the stderr fd still names
    /// the pipe (the closing lines use their own description of the real
    /// stderr, opened before the capture).
    pub restore_error: Option<std::io::Error>,
    /// The reader reached the pipe's end within [`CAPTURE_DRAIN_WAIT`].
    pub drained: bool,
}

impl StderrCapture {
    /// Captures the stderr on `fd` (production: 2).
    pub(crate) fn begin(fd: std::os::fd::RawFd) -> std::io::Result<Self> {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        // SAFETY: `F_DUPFD_CLOEXEC` returns a fresh owned fd, or -1.
        let saved = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if saved < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor this capture owns.
        let saved = unsafe { OwnedFd::from_raw_fd(saved) };
        let mut ends = [0; 2];
        // SAFETY: `pipe2` writes two fresh fds into `ends`.
        if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: both ends are fresh descriptors owned here.
        let (read, write) = unsafe { (File::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        // Room for a burst while the reader is descheduled (best effort).
        // SAFETY: a size request on our own pipe.
        unsafe {
            libc::fcntl(write.as_raw_fd(), libc::F_SETPIPE_SZ, 1 << 20);
        }
        let captured = Arc::new(Mutex::new(CapturedLines::default()));
        let sink = Arc::clone(&captured);
        let (done, drained) = std::sync::mpsc::channel();
        crate::threads::builder()
            .name("p11scope-stderr".into())
            .spawn(move || {
                read_captured(read, &sink);
                let _ = done.send(());
            })?;
        // SAFETY: `dup2` onto the stderr fd; the pipe's write end stays
        // owned by `write` until it drops below (the reader then ends).
        if unsafe { libc::dup2(write.as_raw_fd(), fd) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        drop(write);
        #[cfg(test)]
        let progress_was = crate::inspect_system::set_progress_lines_for_test(false);
        #[cfg(not(test))]
        let progress_was = crate::inspect_system::set_progress_lines(false);
        Ok(Self {
            fd,
            saved: Some(saved),
            captured,
            drained: Some(drained),
            progress_was,
        })
    }

    /// The lines captured since the last call, and how many were dropped.
    pub(crate) fn take(&self) -> (Vec<String>, u64) {
        let mut captured = self
            .captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dropped = std::mem::take(&mut captured.dropped);
        (captured.lines.drain(..).collect(), dropped)
    }

    /// Puts the saved stderr back, waits (bounded) for the reader to
    /// drain the pipe, and hands over every line it still held: nothing
    /// written to stderr while the dashboard ran is lost unannounced.
    pub(crate) fn finish(mut self, wait: Duration) -> CaptureEnd {
        let restore_error = self.end().err();
        // With the stderr still on the pipe its end never comes: no wait.
        let drained = restore_error.is_none()
            && self
                .drained
                .take()
                .is_some_and(|drained| drained.recv_timeout(wait).is_ok());
        let (lines, dropped) = self.take();
        CaptureEnd {
            lines,
            dropped,
            restore_error,
            drained,
        }
    }

    /// Puts the saved stderr back (once).
    pub(super) fn end(&mut self) -> std::io::Result<()> {
        use std::os::fd::AsRawFd as _;
        let Some(saved) = self.saved.take() else {
            return Ok(());
        };
        #[cfg(test)]
        crate::inspect_system::set_progress_lines_for_test(self.progress_was);
        #[cfg(not(test))]
        crate::inspect_system::set_progress_lines(self.progress_was);
        loop {
            // SAFETY: `dup2` of our own saved descriptor onto the stderr
            // fd.
            if unsafe { libc::dup2(saved.as_raw_fd(), self.fd) } >= 0 {
                return Ok(());
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

impl Drop for StderrCapture {
    fn drop(&mut self) {
        let _ = self.end();
    }
}

/// The capture's reader: lines, each capped at [`LOG_LINE_MAX_CHARS`]
/// bytes (the tail truncates further), at most [`CAPTURED_LINES_MAX`]
/// held.
pub(super) fn read_captured(mut pipe: File, captured: &Mutex<CapturedLines>) {
    use std::io::Read as _;
    let mut partial: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let keep = |line: &[u8]| {
        let text = String::from_utf8_lossy(line).into_owned();
        let mut captured = captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        captured.lines.push_back(text);
        while captured.lines.len() > CAPTURED_LINES_MAX {
            captured.lines.pop_front();
            captured.dropped = captured.dropped.saturating_add(1);
        }
    };
    loop {
        let read = match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        for &byte in &chunk[..read] {
            if byte == b'\n' {
                keep(&partial);
                partial.clear();
            } else if partial.len() < LOG_LINE_MAX_CHARS {
                partial.push(byte);
            }
        }
    }
    if !partial.is_empty() {
        keep(&partial);
    }
}

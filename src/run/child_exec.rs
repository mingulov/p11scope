//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildOutcome {
    Exited(i32),
    TimedOutRunning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardAction {
    Forwarded,
    Escalated,
}

#[derive(Debug)]
pub(crate) struct ExecFailure {
    pub(crate) errno: i32,
    pub(crate) exit_code: i32,
}

impl std::fmt::Display for ExecFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The errno in words (`Permission denied`), without std's
        // trailing "(os error N)": the number is already named.
        let os = io::Error::from_raw_os_error(self.errno).to_string();
        let text = os
            .strip_suffix(&format!(" (os error {})", self.errno))
            .unwrap_or(&os);
        write!(
            formatter,
            "exec failed with errno {} ({text}) and exit status {}",
            self.errno, self.exit_code
        )
    }
}

impl std::error::Error for ExecFailure {}

#[derive(Debug)]
pub(crate) enum ExecHandoffError {
    Exec(ExecFailure),
    Cancelled(i32),
    Deadline,
    Io {
        phase: &'static str,
        source: io::Error,
    },
}

impl std::fmt::Display for ExecHandoffError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exec(failure) => failure.fmt(formatter),
            Self::Cancelled(signal) => {
                write!(formatter, "exec handoff cancelled by signal {signal}")
            }
            Self::Deadline => formatter.write_str("exec handoff deadline expired"),
            Self::Io { phase, source } => write!(formatter, "exec handoff {phase}: {source}"),
        }
    }
}

impl std::error::Error for ExecHandoffError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Exec(failure) => Some(failure),
            Self::Io { source, .. } => Some(source),
            Self::Cancelled(_) | Self::Deadline => None,
        }
    }
}

#[derive(Debug)]
pub(super) enum ExecDrain {
    Pending,
    EmptyEof,
    Errno(i32),
}

pub(super) fn drain_exec_with(
    bytes: &mut [u8; std::mem::size_of::<i32>()],
    used: &mut usize,
    mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
) -> Result<ExecDrain, ExecHandoffError> {
    loop {
        match read(&mut bytes[*used..]) {
            Ok(0) if *used == 0 => return Ok(ExecDrain::EmptyEof),
            Ok(0) => {
                return Err(ExecHandoffError::Io {
                    phase: "exec protocol",
                    source: io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("short exec errno frame ({used}/4 bytes)"),
                    ),
                });
            }
            Ok(read) if read <= bytes.len() - *used => {
                *used += read;
                if *used == bytes.len() {
                    return Ok(ExecDrain::Errno(i32::from_ne_bytes(*bytes)));
                }
            }
            Ok(_) => {
                return Err(ExecHandoffError::Io {
                    phase: "exec read",
                    source: io::Error::other("exec reader returned more bytes than requested"),
                });
            }
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => {
                return Ok(ExecDrain::Pending);
            }
            Err(error) if error.raw_os_error() == Some(libc::EAGAIN) => {
                return Ok(ExecDrain::Pending);
            }
            Err(source) => {
                return Err(ExecHandoffError::Io {
                    phase: "exec read",
                    source,
                });
            }
        }
    }
}

pub(super) fn write_release_with(
    deadline: Instant,
    mut cancelled: impl FnMut() -> Option<i32>,
    mut write: impl FnMut() -> io::Result<usize>,
) -> Result<(), ExecHandoffError> {
    loop {
        if let Some(signal) = cancelled() {
            return Err(ExecHandoffError::Cancelled(signal));
        }
        if crate::clock::now() >= deadline {
            return Err(ExecHandoffError::Deadline);
        }
        match write() {
            Ok(1) => return Ok(()),
            Ok(_) => {
                return Err(ExecHandoffError::Io {
                    phase: "release write",
                    source: io::Error::new(io::ErrorKind::WriteZero, "short release write"),
                });
            }
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
            Err(source) => {
                return Err(ExecHandoffError::Io {
                    phase: "release write",
                    source,
                });
            }
        }
    }
}

pub(super) fn poll_handoff_with(
    deadline: Instant,
    mut cancelled: impl FnMut() -> Option<i32>,
    mut poll: impl FnMut(i32) -> io::Result<[i16; 2]>,
) -> Result<[i16; 2], ExecHandoffError> {
    loop {
        if let Some(signal) = cancelled() {
            return Err(ExecHandoffError::Cancelled(signal));
        }
        let remaining = deadline.saturating_duration_since(crate::clock::now());
        if remaining.is_zero() {
            return Err(ExecHandoffError::Deadline);
        }
        let timeout = remaining.min(WAIT_SLICE);
        let timeout_ms = i32::try_from(timeout.as_millis().max(1)).unwrap_or(i32::MAX);
        match poll(timeout_ms) {
            Ok(revents) => return Ok(revents),
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
            Err(source) => {
                return Err(ExecHandoffError::Io {
                    phase: "poll",
                    source,
                });
            }
        }
    }
}

pub(super) fn retry_reap_with(
    deadline: Option<Instant>,
    mut reap: impl FnMut() -> io::Result<Option<i32>>,
) -> io::Result<Option<i32>> {
    loop {
        match reap() {
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => {
                if deadline.is_some_and(|deadline| crate::clock::now() >= deadline) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "reap retry deadline expired after EINTR",
                    ));
                }
            }
            result => return result,
        }
    }
}

pub(super) fn exact_exit_after_error_with(
    error: io::Error,
    deadline: Option<Instant>,
    reap: impl FnMut() -> io::Result<Option<i32>>,
) -> io::Result<i32> {
    match retry_reap_with(deadline, reap) {
        Ok(Some(code)) => Ok(code),
        Ok(None) => Err(error),
        Err(reap) => Err(io::Error::other(format!(
            "{error}; exact original-child reap also failed: {reap}"
        ))),
    }
}

pub(super) fn initial_settlement_probe_with(
    initial: io::Result<Option<i32>>,
    active: Option<io::Result<()>>,
    deadline: Option<Instant>,
    reap: impl FnMut() -> io::Result<Option<i32>>,
) -> io::Result<Option<i32>> {
    match initial? {
        Some(code) => Ok(Some(code)),
        None => match active.expect("an empty initial reap has an active-generation result") {
            Ok(()) => Ok(None),
            Err(error) => exact_exit_after_error_with(error, deadline, reap).map(Some),
        },
    }
}

pub(super) fn initial_signal_forward_with(
    forward: io::Result<ForwardAction>,
    deadline: Option<Instant>,
    reap: impl FnMut() -> io::Result<Option<i32>>,
) -> io::Result<Option<i32>> {
    match forward {
        Ok(_) => Ok(None),
        Err(error) => exact_exit_after_error_with(error, deadline, reap).map(Some),
    }
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Pipes for tests.

use std::os::fd::IntoRawFd as _;
#[cfg(test)]
use std::os::fd::{AsRawFd, OwnedFd};

/// A pipe whose ends close on exec, as raw descriptors the caller owns:
/// read, then write. A program that another test starts meanwhile cannot
/// keep an end open. A child that needs an end after its exec gets it on
/// stdio (`dup2`), or clears the flag itself.
///
/// Use this in tests; a plain pipe is inherited by programs other tests
/// start. Clippy refuses `libc::pipe` in shipped code only.
pub(crate) fn cloexec_pipe() -> [libc::c_int; 2] {
    let (read, write) = std::io::pipe().expect("pipe");
    [read.into_raw_fd(), write.into_raw_fd()]
}

/// Closes the read end of a pipe and returns when the pipe has no reader.
///
/// `drop` alone is not enough: a program that another test starts at that
/// moment holds a copy of the end until its `exec`, and a write meanwhile
/// succeeds. The kernel reports `POLLERR` on the write end when the last
/// copy is gone, so this waits for that event.
#[cfg(test)]
pub(crate) fn close_read_end(reader: impl Into<OwnedFd>, writer: &impl AsRawFd) {
    drop(reader.into());
    let mut gone = libc::pollfd {
        fd: writer.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: one live pollfd. The time limit only stops a hung test.
    let ready = unsafe { libc::poll(&mut gone, 1, 60_000) };
    assert!(
        ready == 1 && gone.revents & libc::POLLERR != 0,
        "the pipe still has a reader"
    );
}

#[cfg(test)]
mod tests {
    use crate::fixture_guard::DieWithParent as _;
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    /// A forked copy of the read end is still there after the drop; the
    /// helper returns only when it is gone too.
    #[test]
    fn close_read_end_waits_for_a_copy_another_process_holds() {
        use std::io::Write as _;
        let (read, mut write) = std::io::pipe().expect("pipe");
        // SAFETY: the child only sleeps and exits, without entering Rust.
        let holder = unsafe { libc::fork() };
        assert!(holder >= 0);
        if holder == 0 {
            // SAFETY: as above.
            unsafe {
                libc::usleep(200_000);
                libc::_exit(0);
            }
        }
        super::close_read_end(read, &write);
        let error = write.write(b"x").expect_err("no reader is left");
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        // SAFETY: this test's own child.
        assert_eq!(
            unsafe { libc::waitpid(holder, std::ptr::null_mut(), 0) },
            holder
        );
    }

    #[test]
    fn a_program_started_while_the_pipe_is_open_holds_no_end_of_it() {
        let [read, write] = super::cloexec_pipe();
        // SAFETY: two fresh descriptors this test owns.
        let mut read = unsafe { std::fs::File::from_raw_fd(read) };
        // SAFETY: as above.
        let write = unsafe { std::fs::File::from_raw_fd(write) };
        let mut sleeper = std::process::Command::new("/bin/sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .expect("start a sleeper");
        drop(write);
        let mut ready = libc::pollfd {
            fd: read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let polled = unsafe { libc::poll(&mut ready, 1, 5_000) };
        let end = (polled == 1).then(|| read.read(&mut [0u8; 1]).expect("read the end"));
        sleeper.kill().expect("stop the sleeper");
        sleeper.wait().expect("reap the sleeper");
        assert_eq!(end, Some(0), "the sleeper holds the write end");
    }
}

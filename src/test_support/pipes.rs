//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pipes for tests.

use std::os::fd::IntoRawFd as _;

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

#[cfg(test)]
mod tests {
    use crate::fixture_guard::DieWithParent as _;
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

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

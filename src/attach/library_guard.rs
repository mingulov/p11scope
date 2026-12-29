//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the user is told about [`p11scope_providers::guard`], for all commands.

use crate::cli::{Command, PausePolicy};
use p11scope_providers::guard;

/// Before the first hook. With `--pause never` nobody waits for p11scope, a
/// program that writes into a library included.
pub fn guard_library_files(command: &Command) {
    let may_wait = !matches!(command, Command::Run(run) if run.pause == PausePolicy::Never);
    guard::set_up(may_wait, |why| {
        let _ = crate::try_stderr_line(&unguarded_line(why));
    });
}

fn unguarded_line(why: &std::io::Error) -> String {
    let why = match why.raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => "this needs CAP_LEASE".to_string(),
        Some(libc::EAGAIN) => "a program has the file open for writing".to_string(),
        Some(libc::EINVAL | libc::ENOLCK) => "the file system cannot do it".to_string(),
        _ => why.to_string(),
    };
    format!(
        "p11scope: some library files cannot be guarded against being written over ({why}); \
         replace a library file instead of writing into it while this runs"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_right_is_named() {
        let line = |code| unguarded_line(&std::io::Error::from_raw_os_error(code));
        assert!(line(libc::EACCES).contains("(this needs CAP_LEASE)"));
        assert!(line(libc::EAGAIN).contains("open for writing"));
        assert!(line(libc::EIO).contains("os error 5"));
    }
}

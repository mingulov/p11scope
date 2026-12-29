//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the user is told about [`p11scope_providers::guard`], for all commands.

use crate::cli::{Command, PausePolicy};
use p11scope_providers::guard::{self, Notice};
use std::path::Path;

/// Before the first hook. With `--pause never` nobody waits for p11scope, a
/// program that writes into a library included.
pub fn guard_library_files(command: &Command) {
    let may_wait = writers_may_wait(command);
    if !may_wait {
        let _ = crate::try_stderr_line(NOT_GUARDED);
    }
    guard::set_up(may_wait, |notice| {
        let line = match notice {
            Notice::NoLease(why) => unguarded_line(why),
            Notice::OpenForWriting(path) => open_line(path),
        };
        let _ = crate::try_stderr_line(&line);
    });
}

fn writers_may_wait(command: &Command) -> bool {
    !matches!(command, Command::Run(run) if run.pause == PausePolicy::Never)
}

const NOT_GUARDED: &str = "p11scope: with --pause never, a program that writes into a library \
     file does not wait for the probes to leave it, and programs that load the file just then can \
     break; replace a library file instead of writing into it while this runs";

fn unguarded_line(why: &std::io::Error) -> String {
    let why = match why.raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => "this needs CAP_LEASE".to_string(),
        Some(libc::EINVAL | libc::ENOLCK) => "the file system cannot do it".to_string(),
        _ => why.to_string(),
    };
    format!(
        "p11scope: some library files cannot be guarded against being written over ({why}); \
         replace a library file instead of writing into it while this runs"
    )
}

fn open_line(path: &Path) -> String {
    let path = path.to_string_lossy();
    let name = match crate::render::path_basename(&path) {
        "" => "a library file",
        name => name,
    };
    format!(
        "p11scope: {} is open for writing; its calls are not counted until it is closed",
        crate::render::escape_controls(name)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_waits_with_pause_never_only() {
        let may = |line: &str| writers_may_wait(&crate::cli::parse(line.split(' ')).unwrap());
        assert!(!may("run --pause never -- true"));
        assert!(may("run --pause always -- true") && may("run -- true"));
        assert!(may("profile --system") && may("inventory --system"));
    }

    #[test]
    fn a_missing_right_is_named() {
        let line = |code| unguarded_line(&std::io::Error::from_raw_os_error(code));
        assert!(line(libc::EACCES).contains("(this needs CAP_LEASE)"));
        assert!(line(libc::EIO).contains("os error 5"));
    }

    #[test]
    fn a_file_that_is_open_for_writing_is_named_without_its_folder() {
        let line = open_line(Path::new("/home/me/lib\nx.so"));
        assert!(line.contains(": lib") && line.contains("x.so is open for writing"));
        assert!(!line.contains("/home") && !line.contains('\n'), "{line}");
        assert!(open_line(Path::new("")).contains("a library file is open"));
    }
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/artifact_contracts.rs
//!
//! Executable-stub writer (ETXTBSY-safe staging). Lives outside the
//! binary's ratchet row; included via `mod`.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

/// Write an executable stub that a test will later exec: stage the bytes to
/// a never-executed sibling, then copy them into place through a waited-for
/// `cp` child, never in-process. An in-process write holds the destination
/// open for writing, and a concurrent fork from another test thread inherits
/// that fd — if the fork-child has not exec'd yet when the test execs the
/// stub, the exec fails with ETXTBSY. The staging file is never executed and
/// carries no mode bit; the waited `cp` owns the stub's write fd privately,
/// so no in-process fork can inherit it, and the wait proves the fd is closed
/// before any exec of the stub. `chmod` stays in-process: it opens no fd.
pub(crate) fn write_executable_stub_via_waited_child(
    path: &std::path::Path,
    content: &[u8],
    mode: u32,
) {
    let mut staging = path.as_os_str().to_owned();
    staging.push(".src");
    let staging = std::path::PathBuf::from(staging);
    fs::write(&staging, content).expect("write executable-stub staging file");
    let status = Command::new("cp")
        .arg(&staging)
        .arg(path)
        .status()
        .expect("copy executable stub through a waited child");
    assert!(
        status.success(),
        "cp {} {}: {status}",
        staging.display(),
        path.display()
    );
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("make stub executable");
    fs::remove_file(&staging).expect("remove executable-stub staging file");
}

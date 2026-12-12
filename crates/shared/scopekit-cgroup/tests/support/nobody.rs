//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rerun-as-nobody for the EACCES cells when the suite runs as root.
//!
//! Permission outcomes (`needs=nonroot` corpus lines) are genuine only for
//! an unprivileged observer. When the suite runs as root, the affected test
//! re-executes itself in a sacrificial child process that drops to `nobody`
//! first (mirroring the in-app `isolation::in_child` probe pattern, but via
//! process re-execution instead of `fork`, so no malloc-while-forked hazard).
//! The child runs without `TMPDIR` so fixtures land in the shared temp dir
//! the unprivileged user can write. No silent skips: both paths assert.

use std::ffi::CString;

/// Drop to `nobody` when re-executed, or re-execute when root.
///
/// Returns true when the caller must return immediately (the child process
/// ran the test); false when the caller runs the test inline.
pub fn rerun_as_nobody_unless(test_name: &str) -> bool {
    // SAFETY: reading the effective uid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    if std::env::var("P11_CGROUP_AS_NOBODY").as_deref() == Ok("1") {
        if root {
            let name = CString::new("nobody").expect("CString");
            // SAFETY: a valid NUL-terminated name; the return is checked.
            let entry = unsafe { libc::getpwnam(name.as_ptr()) };
            assert!(!entry.is_null(), "the nobody user must exist");
            // SAFETY: the entry is valid; only its id fields are read.
            let (uid, gid) = unsafe { ((*entry).pw_uid, (*entry).pw_gid) };
            assert_ne!(uid, 0, "nobody is unprivileged");
            // SAFETY: dropping to an unprivileged user in a sacrificial
            // re-executed test process.
            assert_eq!(unsafe { libc::setgid(gid) }, 0, "setgid(nobody)");
            assert_eq!(unsafe { libc::setuid(uid) }, 0, "setuid(nobody)");
        }
        // SAFETY: reading the effective uid has no preconditions.
        assert_ne!(
            unsafe { libc::geteuid() },
            0,
            "the nobody leg runs unprivileged"
        );
        return false;
    }
    if !root {
        return false;
    }
    let exe = std::env::current_exe().expect("current test executable");
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env("P11_CGROUP_AS_NOBODY", "1")
        .env_remove("TMPDIR")
        .output()
        .expect("re-execute test as nobody");
    assert!(
        output.status.success(),
        "nobody leg of {test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one place that starts clang, shared by `build.rs` and the tests that
//! compile native fixtures (they include this file by path).

use std::{ffi::OsStr, path::Path, process::Command};

/// The pinned compiler, as process spawning finds it on `PATH`.
pub const CLANG: &str = "clang-18";

/// Run `compiler` in `dir`; anything but success stops the caller.
pub fn run<S: AsRef<OsStr>>(compiler: &Path, dir: &Path, args: &[S], what: &str) {
    let status = Command::new(compiler)
        .current_dir(dir)
        .args(args)
        .status()
        .unwrap_or_else(|error| panic!("failed to spawn {CLANG} for {what}: {error}"));
    assert!(status.success(), "building {what} failed: {status}");
}

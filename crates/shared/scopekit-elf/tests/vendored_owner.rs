//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The re-extracted owner under `src/owner/` is the v0.8.1 ELF owner byte
//! for byte (after the declarations in `VENDORED.toml`): the generator's
//! `--check` regenerates every file from the pinned base and from the
//! working-tree owner and requires both to equal the committed copy, and
//! its `--self-test` plants each defect it refuses (hand edit, owner
//! drift, a counted rewrite that misses, a test-module count, a twin, a
//! stray or missing file, and a one-byte change inside a str, raw str,
//! byte str, char and byte-char literal in the copy, the owner, the twin
//! and a copy re-vendored from a drifted owner; a copy that loses or
//! changes an owner SPDX line; a CRLF or non-UTF-8 byte; an edited,
//! missing or unpinned `mod.rs`; a nested stray file, an empty
//! directory, a link or a non-`.rs` payload under `src/owner/`; a source
//! without SPDX lines) and requires the refusal.

use std::path::PathBuf;
use std::process::Command;

fn run(arg: &str) -> (bool, String) {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .ancestors()
        .nth(3)
        .expect("crate sits three levels under the repo root")
        .to_path_buf();
    let script = manifest.join("scripts").join("vendor-owner.py");
    assert!(script.is_file(), "missing {}", script.display());
    let output = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg(arg)
        .current_dir(&root)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the vendor script");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

#[test]
fn vendored_owner_matches_the_pinned_owner() {
    let (ok, text) = run("--check");
    assert!(ok, "vendored owner check failed:\n{text}");
    let line = text
        .lines()
        .find(|line| line.starts_with("vendor-owner: ok "))
        .expect("the check prints its ok verdict");
    let files: usize = line
        .split_whitespace()
        .nth(2)
        .and_then(|word| word.parse().ok())
        .expect("the verdict carries the file count");
    assert_eq!(files, 13, "every vendored file is proven: {line}");
}

#[test]
fn vendor_check_refuses_every_planted_defect() {
    let (ok, text) = run("--self-test");
    assert!(ok, "vendor self-test failed:\n{text}");
    let passes = text
        .lines()
        .filter(|line| line.starts_with("PASS "))
        .count();
    assert_eq!(passes, 88, "every planted defect is refused:\n{text}");
    assert!(text.contains("vendor-owner self-test: green"));
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The privacy allowlist pin, and the one owner rule the compiler does not
//! hold yet.

use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};

#[path = "../src/test_support/test_paths.rs"]
mod test_paths;

/// Pinned sha256 of `docs/privacy/allowlist-v1.md`.
const ALLOWLIST_V1_SHA256: &str =
    "26940546a4962008778650f66550d93e62f6228decc166fe8fba845a70b0df6e";

#[test]
fn allowlist_v1_sha256_pin() {
    let bytes =
        std::fs::read("docs/privacy/allowlist-v1.md").expect("read docs/privacy/allowlist-v1.md");
    let digest = Sha256::digest(&bytes);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        hex, ALLOWLIST_V1_SHA256,
        "docs/privacy/allowlist-v1.md changed: got {hex}, want {ALLOWLIST_V1_SHA256}"
    );
}

/// The shipped files that may make the raw `bpf(2)` call.
const BPF_SYSCALL_OWNERS: &[&str] = &[
    "crates/shared/scopekit-uprobe-multi/src/lib.rs",
    "src/attach/bpf_sys.rs",
];

fn rust_files(root: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(root).expect("read source directory") {
        let path = entry.expect("source entry").path();
        if path.is_dir() {
            // Developer tools built on their own leave generated files behind.
            if path.file_name().is_none_or(|name| name != "target") {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

/// A text search, because nothing else can hold this yet: the call is
/// `libc::syscall` with a constant, so a Clippy `disallowed-methods` entry
/// would have to refuse `libc::syscall` itself and give every other system
/// call in the product an allow. Test-only files are the ones `test_paths`
/// lists; `examples/` is not shipped and not read.
#[test]
fn only_the_bpf_syscall_owners_name_it() {
    let needle = concat!("SYS_", "bpf");
    let mut files = vec![PathBuf::from("build.rs")];
    rust_files(Path::new("src"), &mut files);
    rust_files(Path::new("crates"), &mut files);
    let mut owners_seen = Vec::new();
    let mut violations = Vec::new();
    for file in files {
        let path = file.to_str().expect("utf-8 source path");
        let text = std::fs::read_to_string(&file).expect("read Rust source");
        let lines = text
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim_start().starts_with("//") && line.contains(needle));
        if BPF_SYSCALL_OWNERS.contains(&path) {
            if lines.count() > 0 {
                owners_seen.push(path.to_string());
            }
        } else if !test_paths::is_test_path(path) {
            violations.extend(lines.map(|(index, _)| format!("{path}:{}", index + 1)));
        }
    }
    owners_seen.sort();
    assert_eq!(
        owners_seen, BPF_SYSCALL_OWNERS,
        "an owner no longer makes the call: drop it from the owners"
    );
    assert!(
        violations.is_empty(),
        "raw bpf(2) belongs to src/attach/bpf_sys.rs and scopekit-uprobe-multi:\n{}",
        violations.join("\n")
    );
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Integration tests for `build_support/bpf_watches.rs`.
//!
//! The watch list is what retriggers the BPF build: every effective input
//! must be named, as a file (directory watches rerun in every seeded
//! worktree), and any gap must fail the build rather than watch nothing.
#[path = "../build_support/bpf_watches.rs"]
mod bpf_watches;

use bpf_watches::{ENV_NAMES, WatchError, rerun_if_changed};
use std::path::{Path, PathBuf};

fn write(root: &Path, relative: &str) -> PathBuf {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().expect("file has a parent")).expect("create fixture dir");
    std::fs::write(&path, "fixture").expect("write fixture file");
    path
}

fn fake_manifest(root: &Path) -> PathBuf {
    for relative in [
        "crates/ebpf/Cargo.toml",
        "crates/ebpf/Cargo.lock",
        "crates/ebpf/rust-toolchain.toml",
        "crates/ebpf-common/Cargo.toml",
        "crates/ebpf/src/main.rs",
        "crates/ebpf/src/part.rs",
        "crates/ebpf/src/nested/deep.rs",
        "crates/ebpf/native/unit.c",
        "crates/ebpf/native/unit.h",
        "crates/ebpf-common/src/lib.rs",
        "build_support/kernel_objects.rs",
    ] {
        write(root, relative);
    }
    root.to_path_buf()
}

#[test]
fn lists_every_regular_file_once_sorted() {
    let holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(holder.path());
    let listed = rerun_if_changed(&manifest).expect("watch list");
    let mut expected: Vec<String> = [
        "crates/ebpf/Cargo.toml",
        "crates/ebpf/Cargo.lock",
        "crates/ebpf/rust-toolchain.toml",
        "crates/ebpf-common/Cargo.toml",
        "crates/ebpf/src/main.rs",
        "crates/ebpf/src/part.rs",
        "crates/ebpf/src/nested/deep.rs",
        "crates/ebpf/native/unit.c",
        "crates/ebpf/native/unit.h",
        "crates/ebpf-common/src/lib.rs",
        "build_support/kernel_objects.rs",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    expected.sort();
    assert_eq!(listed, expected);
}

#[test]
fn entries_are_checkout_relative_files() {
    let holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(holder.path());
    let listed = rerun_if_changed(&manifest).expect("watch list");
    assert!(!listed.is_empty());
    for entry in listed {
        let path = Path::new(&entry);
        assert!(
            path.is_relative() && !entry.contains(".."),
            "watch entries stay checkout-relative: {entry}"
        );
        let joined = manifest.join(&entry);
        assert!(
            joined.is_file() && !joined.is_symlink(),
            "watch entries name regular files: {entry}"
        );
    }
}

#[test]
fn target_contents_are_skipped() {
    let holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(holder.path());
    write(&manifest, "crates/ebpf/src/target/junk.rmeta");
    let listed = rerun_if_changed(&manifest).expect("watch list");
    assert!(
        listed.iter().all(|entry| !entry.contains("target")),
        "build outputs are not inputs: {listed:?}"
    );
}

#[test]
fn symlinks_are_skipped_for_staging_to_refuse() {
    let holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(holder.path());
    std::os::unix::fs::symlink("main.rs", manifest.join("crates/ebpf/src/link.rs"))
        .expect("plant link");
    let listed = rerun_if_changed(&manifest).expect("watch list");
    assert!(
        listed.iter().all(|entry| !entry.ends_with("link.rs")),
        "links are not watched: {listed:?}"
    );
}

#[test]
fn missing_roots_and_files_fail_closed() {
    let holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(holder.path());
    for remove in [
        "crates/ebpf/src",
        "crates/ebpf/native",
        "crates/ebpf-common/src",
        "build_support",
    ] {
        let moved = manifest.join("moved");
        std::fs::rename(manifest.join(remove), &moved).expect("move root away");
        assert!(
            matches!(rerun_if_changed(&manifest), Err(WatchError::Missing { .. })),
            "a missing walked root must fail: {remove}"
        );
        std::fs::rename(&moved, manifest.join(remove)).expect("move root back");
    }
    for remove in [
        "crates/ebpf/Cargo.toml",
        "crates/ebpf/Cargo.lock",
        "crates/ebpf/rust-toolchain.toml",
        "crates/ebpf-common/Cargo.toml",
    ] {
        std::fs::remove_file(manifest.join(remove)).expect("remove explicit file");
        assert!(
            matches!(rerun_if_changed(&manifest), Err(WatchError::Missing { .. })),
            "a missing explicit file must fail: {remove}"
        );
        write(&manifest, remove);
    }
    std::fs::remove_file(manifest.join("crates/ebpf/Cargo.toml")).expect("remove file");
    std::os::unix::fs::symlink("Cargo.lock", manifest.join("crates/ebpf/Cargo.toml"))
        .expect("plant link");
    assert!(
        matches!(rerun_if_changed(&manifest), Err(WatchError::Missing { .. })),
        "a swapped-in link must fail, never watch through"
    );
}

#[test]
fn env_names_cover_toolchain_and_content_flags() {
    for name in [
        // The toolchain selectors: a changed BPF compiler rebuilds.
        "P11SCOPE_PREPARED_BPF_CARGO",
        "P11SCOPE_PREPARED_BPF_RUSTC",
        // The content flags: a changed selection rebuilds.
        "CARGO_FEATURE_UNSAFE_UNVALIDATED_METADATA",
        "CARGO_FEATURE_WIDE_DETAILED_2112",
        "CARGO_FEATURE_STUB_OBJECT_ATTRIBUTES",
        "P11SCOPE_BPF_STAGE_ROOT",
    ] {
        assert!(
            ENV_NAMES.contains(&name),
            "the {name} trigger must stay declared"
        );
    }
}

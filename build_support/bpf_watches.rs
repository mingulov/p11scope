//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which BPF inputs cargo watches for a rebuild (fail-closed).
//!
//! Directory watches rerun the build script in every seeded worktree: the
//! seed restamps all directories with the checkout time, and cargo compares
//! directory mtimes. File watches compare file mtimes, which the seed
//! restores, so identical sources stay fresh. Every effective input stays
//! watched: an edit retriggers by mtime; an added file needs its declaring
//! edit (a Rust `mod`/`include!` line, a C unit entry, the object table),
//! which is a watched file or compiled into the build script; a removed file
//! dirties its missing entry. A kind-only swap (file for symlink) does not
//! retrigger, as cargo follows links; the kept objects predate it and never
//! compile the planted bytes, and the next legitimate rerun refuses the tree.

use std::path::Path;

/// Files watched by name, relative to the checkout root.
const EXPLICIT: &[&str] = &[
    "crates/ebpf/Cargo.toml",
    "crates/ebpf/Cargo.lock",
    "crates/ebpf/rust-toolchain.toml",
    "crates/ebpf-common/Cargo.toml",
];

/// Trees watched file by file, relative to the checkout root.
const WALKED: &[&str] = &[
    "crates/ebpf/src",
    "crates/ebpf/native",
    "crates/ebpf-common/src",
    "build_support",
];

/// Environment names watched for a rebuild: the stage root, the prepared
/// toolchain selectors, the homes `PATH` resolution depends on, and the
/// feature flags that select BPF content.
pub const ENV_NAMES: &[&str] = &[
    "P11SCOPE_BPF_STAGE_ROOT",
    "P11SCOPE_PREPARED_BPF_CARGO",
    "P11SCOPE_PREPARED_BPF_RUSTC",
    "CARGO_HOME",
    "HOME",
    "PATH",
    "LD_LIBRARY_PATH",
    "CARGO_FEATURE_UNSAFE_UNVALIDATED_METADATA",
    "CARGO_FEATURE_WIDE_DETAILED_2112",
    "CARGO_FEATURE_STUB_OBJECT_ATTRIBUTES",
];

/// Why the watch list cannot be built. Any gap fails the build rather than
/// silently watching nothing.
#[derive(Debug, PartialEq, Eq)]
pub enum WatchError {
    /// An explicit file or a walked root is absent or not of the expected
    /// kind (a regular file, a real directory).
    Missing { path: String },
    /// A walked entry cannot be listed or stated.
    Unreadable { path: String, reason: String },
    /// A walked path escaped the checkout (cannot happen; fail-closed).
    OutsideTree { path: String },
}

impl std::fmt::Display for WatchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WatchError::Missing { path } => {
                write!(
                    formatter,
                    "BPF watch input {path} is missing or not a regular file"
                )
            }
            WatchError::Unreadable { path, reason } => {
                write!(formatter, "cannot list BPF watch input {path}: {reason}")
            }
            WatchError::OutsideTree { path } => {
                write!(formatter, "BPF watch input {path} escaped the checkout")
            }
        }
    }
}

/// Checkout-relative `rerun-if-changed` paths: the explicit files plus every
/// regular file under the walked trees. `target/` directories are skipped
/// like the staging hash skips them; symlinks are skipped (staging refuses
/// them when a rerun happens). Sorted and deduplicated.
pub fn rerun_if_changed(manifest_dir: &Path) -> Result<Vec<String>, WatchError> {
    let mut out = Vec::new();
    for name in EXPLICIT {
        let path = manifest_dir.join(name);
        let regular = std::fs::symlink_metadata(&path)
            .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink());
        if !regular {
            return Err(WatchError::Missing {
                path: path.display().to_string(),
            });
        }
        out.push(name.to_string());
    }
    for root in WALKED {
        let root_path = manifest_dir.join(root);
        let directory = std::fs::symlink_metadata(&root_path)
            .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink());
        if !directory {
            return Err(WatchError::Missing {
                path: root_path.display().to_string(),
            });
        }
        walk(&root_path, manifest_dir, &mut out)?;
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn walk(dir: &Path, manifest_dir: &Path, out: &mut Vec<String>) -> Result<(), WatchError> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|error| WatchError::Unreadable {
            path: dir.display().to_string(),
            reason: error.to_string(),
        })?
        .collect::<Result<_, _>>()
        .map_err(|error| WatchError::Unreadable {
            path: dir.display().to_string(),
            reason: error.to_string(),
        })?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let file_type = std::fs::symlink_metadata(&path)
            .map_err(|error| WatchError::Unreadable {
                path: path.display().to_string(),
                reason: error.to_string(),
            })?
            .file_type();
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if entry.file_name() == "target" {
                continue;
            }
            walk(&path, manifest_dir, out)?;
        } else if file_type.is_file() {
            let relative =
                path.strip_prefix(manifest_dir)
                    .map_err(|_| WatchError::OutsideTree {
                        path: path.display().to_string(),
                    })?;
            out.push(relative.display().to_string());
        }
    }
    Ok(())
}

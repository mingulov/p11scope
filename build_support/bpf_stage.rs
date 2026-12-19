//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Content-addressed staging for the BPF crate sources.
//!
//! Cargo feeds the absolute path of a path dependency that lives outside
//! its dependent's directory into `-C metadata` (symbol disambiguators)
//! and into an LLVM block-placement decision (the stash/relay 8-byte
//! layout flip). Checkouts at different absolute paths therefore build
//! byte-different BPF objects from identical inputs. Staging both BPF
//! crates at a fixed absolute path derived only from their content
//! removes the checkout path from the build inputs: identical content
//! always builds at the identical path on every host.
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Fixed staging root, identical on every build host. This must not be
/// derived from the checkout, the target dir, or TMPDIR: any of those
/// would reintroduce the checkout path into the staged location.
pub const STAGE_ROOT: &str = "/var/tmp/p11scope-bpf-stage";

const COMPLETE_MARKER: &str = ".complete";

/// BPF workspace crates that the inner build reads, mirrored from
/// `crates/`. Both must be staged: the `ebpf -> ../ebpf-common`
/// dependency edge is the outside-the-directory path edge that makes
/// the build checkout-sensitive.
const STAGED_CRATES: &[&str] = &["ebpf", "ebpf-common"];

/// Copy `crates/ebpf` and `crates/ebpf-common` from `manifest_dir` to
/// the content-addressed stage directory and return the stage root.
/// The stage holds `ebpf/` and `ebpf-common/` side by side, mirroring
/// `crates/`, so the `../ebpf-common` path dependency resolves inside
/// the stage. Repeated calls with identical sources return the same
/// directory without copying again; concurrent builders racing to
/// populate a new stage converge on the winner's copy.
pub fn stage_bpf_sources(manifest_dir: &Path) -> Result<PathBuf, String> {
    let digest = hash_source_trees(manifest_dir)?;
    let stage = PathBuf::from(STAGE_ROOT).join(&digest);
    if stage.join(COMPLETE_MARKER).is_file() {
        return Ok(stage);
    }
    if stage.is_dir() && stage_is_stale(&stage) {
        // A builder killed mid-copy leaves a stage without a completion
        // marker. A live copy finishes in seconds, so a stage this old
        // is abandoned: remove it and populate afresh rather than
        // waiting on a builder that will never finish.
        std::fs::remove_dir_all(&stage)
            .map_err(|error| format!("clearing stale BPF stage {}: {error}", stage.display()))?;
    }
    populate_stage(manifest_dir, &stage)?;
    Ok(stage)
}

/// A stage directory without a completion marker whose newest entry is
/// older than this bound belonged to a dead builder.
const STALE_STAGE_AGE: std::time::Duration = std::time::Duration::from_secs(600);

fn fresh_enough(path: &Path) -> bool {
    let now = std::time::SystemTime::now();
    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.modified().is_ok_and(|modified| {
            now.duration_since(modified)
                .is_ok_and(|age| age < STALE_STAGE_AGE)
        })
    })
}

fn stage_is_stale(stage: &Path) -> bool {
    if fresh_enough(stage) {
        return false;
    }
    let mut stack = vec![stage.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && !path.is_symlink() {
                stack.push(path);
                continue;
            }
            if fresh_enough(&path) {
                return false;
            }
        }
    }
    true
}

fn stage_digest(stage: &Path) -> String {
    stage
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Prefix remaps that keep host-specific absolute paths out of the BPF
/// objects' DWARF without touching codegen. The staged sources remap to
/// the `/p11scope/crates` tree so debug info reads as if built from a
/// checkout at `/p11scope`; the checkout itself, the cargo home
/// (registry sources), and the rustup home (toolchain sources) remap
/// away any residual references.
pub fn remap_prefixes(stage: &Path, manifest_dir: &Path) -> Vec<(String, String)> {
    let mut prefixes = vec![
        (stage.display().to_string(), "/p11scope/crates".to_string()),
        (manifest_dir.display().to_string(), "/p11scope".to_string()),
    ];
    for (env_key, fallback) in [("CARGO_HOME", ".cargo"), ("RUSTUP_HOME", ".rustup")] {
        if let Some(home) = home_dir() {
            let dir = std::env::var_os(env_key)
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(fallback));
            prefixes.push((
                dir.display().to_string(),
                format!("/p11scope/{}", fallback.trim_start_matches('.')),
            ));
        }
    }
    prefixes
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).filter(|home| {
        home.is_absolute()
            && home.as_os_str().len() > 1
            && !home.as_os_str().to_string_lossy().contains('\0')
    })
}

/// Hash the staged trees: sorted relative paths, entry kinds, and file
/// bytes (symlink targets for links). Skips in-source `target`
/// directories, which are build outputs, never inputs.
fn hash_source_trees(manifest_dir: &Path) -> Result<String, String> {
    let mut hasher = Sha256::new();
    for crate_name in STAGED_CRATES {
        let root = manifest_dir.join("crates").join(crate_name);
        if !root.is_dir() {
            return Err(format!("BPF source crate missing: {}", root.display()));
        }
        hasher.update(crate_name.as_bytes());
        hasher.update([0]);
        hash_tree(&mut hasher, &root, &root)?;
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn hash_tree(hasher: &mut Sha256, root: &Path, dir: &Path) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|error| format!("listing {}: {error}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|error| format!("listing {}: {error}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|_| format!("staging escaped {}", root.display()))?;
        if path.is_dir() && !path.is_symlink() {
            if entry.file_name() == "target" {
                continue;
            }
            hasher.update([0x64]);
            hasher.update(rel.display().to_string().as_bytes());
            hasher.update([0]);
            hash_tree(hasher, root, &path)?;
        } else if path.is_symlink() {
            let target: OsString = std::fs::read_link(&path)
                .map_err(|error| format!("reading link {}: {error}", path.display()))?
                .into();
            hasher.update([0x6c]);
            hasher.update(rel.display().to_string().as_bytes());
            hasher.update([0]);
            hasher.update(target.to_string_lossy().as_bytes());
            hasher.update([0]);
        } else if path.is_file() {
            hasher.update([0x66]);
            hasher.update(rel.display().to_string().as_bytes());
            hasher.update([0]);
            let bytes = std::fs::read(&path)
                .map_err(|error| format!("reading {}: {error}", path.display()))?;
            hasher.update(&bytes);
            hasher.update([0]);
        } else {
            return Err(format!("unsupported staging entry: {}", path.display()));
        }
    }
    Ok(())
}

/// Copy both trees into a process-unique temporary directory beside the
/// final stage, then atomically rename it into place. A builder that
/// loses the rename race to a concurrent builder removes its own copy
/// and waits for the winner's completion marker.
fn populate_stage(manifest_dir: &Path, stage: &Path) -> Result<(), String> {
    let parent = stage
        .parent()
        .ok_or_else(|| format!("staging root has no parent: {}", stage.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("creating {}: {error}", parent.display()))?;
    // Opportunistically remove temporary copies abandoned by killed
    // builders. Only entries older than the staleness bound go: a live
    // builder's temporary copy is always fresh.
    if let Ok(entries) = std::fs::read_dir(parent) {
        for entry in entries.flatten() {
            let path = entry.path();
            let abandoned = path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(".tmp-"))
                && !fresh_enough(&path);
            if abandoned {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
    let tmp = parent.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos())
            .unwrap_or(0)
    ));
    let result = (|| {
        for crate_name in STAGED_CRATES {
            copy_tree(
                &manifest_dir.join("crates").join(crate_name),
                &tmp.join(crate_name),
            )?;
        }
        match std::fs::rename(&tmp, stage) {
            Ok(()) => {
                std::fs::write(stage.join(COMPLETE_MARKER), stage_digest(stage)).map_err(
                    |error| {
                        format!(
                            "marking staged BPF sources complete {}: {error}",
                            stage.display()
                        )
                    },
                )?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                std::fs::remove_dir_all(&tmp).map_err(|error| {
                    format!("removing losing stage copy {}: {error}", tmp.display())
                })?;
                wait_for_complete(stage)?;
            }
            Err(error) => {
                return Err(format!(
                    "publishing staged BPF sources {}: {error}",
                    stage.display()
                ));
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&tmp);
    }
    result
}

/// Wait for the winning builder's completion marker, then verify the
/// staged trees are present. `rename` publishes atomically, so the
/// marker only trails by the write itself.
fn wait_for_complete(stage: &Path) -> Result<(), String> {
    let marker = stage.join(COMPLETE_MARKER);
    // The builder that won the rename writes the marker; a builder that
    // lost the race lands here after the winner's rename but possibly
    // before its marker write.
    for _ in 0..500 {
        if marker.is_file() {
            return Ok(());
        }
        if !stage.is_dir() {
            return Err(format!("staged BPF sources vanished: {}", stage.display()));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(format!(
        "timed out waiting for staged BPF sources {}",
        stage.display()
    ))
}

fn copy_tree(source: &Path, dest: &Path) -> Result<(), String> {
    // Stage into a fresh directory: any leftover temporary copy from a
    // killed builder is removed first so stale files can never survive.
    if dest.is_dir() {
        std::fs::remove_dir_all(dest)
            .map_err(|error| format!("clearing {}: {error}", dest.display()))?;
    }
    let mut stack = vec![(source.to_path_buf(), dest.to_path_buf())];
    while let Some((from, to)) = stack.pop() {
        let file_type = std::fs::symlink_metadata(&from)
            .map_err(|error| format!("stating {}: {error}", from.display()))?
            .file_type();
        if file_type.is_symlink() {
            let target = std::fs::read_link(&from)
                .map_err(|error| format!("reading link {}: {error}", from.display()))?;
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| format!("creating {}: {error}", parent.display()))?;
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &to)
                .map_err(|error| format!("staging link {}: {error}", to.display()))?;
            #[cfg(not(unix))]
            return Err(format!(
                "refusing to stage link on non-Unix: {}",
                from.display()
            ));
        } else if file_type.is_dir() {
            if from != *source && from.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            std::fs::create_dir_all(&to)
                .map_err(|error| format!("creating {}: {error}", to.display()))?;
            let mut entries: Vec<_> = std::fs::read_dir(&from)
                .map_err(|error| format!("listing {}: {error}", from.display()))?
                .collect::<Result<_, _>>()
                .map_err(|error| format!("listing {}: {error}", from.display()))?;
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                stack.push((entry.path(), to.join(entry.file_name())));
            }
        } else if file_type.is_file() {
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| format!("creating {}: {error}", parent.display()))?;
            }
            std::fs::copy(&from, &to)
                .map_err(|error| format!("staging {}: {error}", from.display()))?;
        } else {
            return Err(format!("unsupported staging entry: {}", from.display()));
        }
    }
    Ok(())
}

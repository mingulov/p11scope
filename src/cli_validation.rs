//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/lib.rs
//!
//! Startup validation for provider-selection flags: `--exclude-module`
//! existence and include/exclude conflicts for `--module`,
//! `--prearm-module`, `--forwarding-module`, `--manifest` and
//! `--module-only`, plus the `--module-only` beside-refusals. Every
//! refusal is a named usage error (exit 2 at the command entry).

use std::path::{Path, PathBuf};

/// Validate `--exclude-module` inputs at startup (after parsing, before
/// discovery, so usage errors exit 2 with the command's hint).
/// - A full path (contains `/`) must exist (follow symlinks, like `--module`);
///   otherwise a named usage error. Bare names need no existence: they match
///   every copy by file name or ELF soname, including container and snap copies
///   the observer never opens directly.
/// - `--module X` with a matching `--exclude-module` is refused with a named
///   error (exact string, same file identity, or bare-name basename match).
///   Bare-name soname conflicts surface during discovery where the target file
///   is open and its soname is read.
pub fn validate_excludes(modules: &[PathBuf], excludes: &[PathBuf]) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt as _;
    let is_path = |p: &PathBuf| p.as_os_str().as_bytes().contains(&b'/');
    for exclude in excludes {
        if is_path(exclude) {
            std::fs::metadata(exclude).map_err(|error| {
                format!(
                    "--exclude-module {} does not exist: {error}",
                    exclude.display()
                )
            })?;
        }
    }
    for module in modules {
        for exclude in excludes {
            if let Some(reason) = include_exclude_conflict("--module", module, exclude) {
                return Err(reason);
            }
        }
    }
    Ok(())
}

/// Which startup exclusion rule an included path trips against an
/// `--exclude-module` input, if any. Shared by `--module`,
/// `--prearm-module` and manifest-attested paths; only the message subject
/// differs.
enum ExcludeConflict {
    SameInput,
    SameFile { dev: u64, ino: u64 },
    FileName,
}

/// The three startup conflict rules: exact string, same file identity,
/// bare-name basename match. Bare-name soname conflicts surface during
/// discovery where the target file is open and its soname is read.
fn exclude_conflict(include: &Path, exclude: &Path) -> Option<ExcludeConflict> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    let is_path = |p: &Path| p.as_os_str().as_bytes().contains(&b'/');
    if include == exclude {
        return Some(ExcludeConflict::SameInput);
    }
    if is_path(include)
        && is_path(exclude)
        && let (Ok(left), Ok(right)) = (std::fs::metadata(include), std::fs::metadata(exclude))
        && (left.dev(), left.ino()) == (right.dev(), right.ino())
    {
        return Some(ExcludeConflict::SameFile {
            dev: left.dev(),
            ino: left.ino(),
        });
    }
    if !is_path(exclude)
        && let Some(base) = include.file_name()
        && base == exclude.as_os_str()
    {
        return Some(ExcludeConflict::FileName);
    }
    None
}

/// The named-error shape for an include flag (`--module`, `--prearm-module`)
/// matching an exclusion.
fn include_exclude_conflict(flag: &str, include: &Path, exclude: &Path) -> Option<String> {
    match exclude_conflict(include, exclude)? {
        ExcludeConflict::SameInput => Some(format!(
            "{flag} {} and --exclude-module {} name the same input; refusing a module that is both included and excluded",
            include.display(),
            exclude.display()
        )),
        ExcludeConflict::SameFile { dev, ino } => Some(format!(
            "{flag} {} and --exclude-module {} are the same file (device {dev} inode {ino}); refusing a module that is both included and excluded",
            include.display(),
            exclude.display()
        )),
        ExcludeConflict::FileName => Some(format!(
            "{flag} {} is matched by --exclude-module {} (file name); refusing a module that is both included and excluded",
            include.display(),
            exclude.display()
        )),
    }
}

/// Validate `--prearm-module` inputs against `--exclude-module` at startup
/// (same exit-2 usage-error shape as [`validate_excludes`]): a pre-armed
/// provider matching an exclusion is refused, never silently coexisting
/// with it. PA-5 I3: opens each prearm path and reuses
/// [`crate::discovery::scan::startup_exclude_conflict`] (identity, resolved
/// basename, soname) in addition to the three string rules below, so
/// `--prearm-module …/p11-kit-proxy.so --exclude-module libp11-kit.so.0`
/// (a symlink whose soname matches) is refused here.
pub fn validate_prearm_excludes(prearm: &[PathBuf], excludes: &[PathBuf]) -> Result<(), String> {
    for input in prearm {
        for exclude in excludes {
            if let Some(reason) = include_exclude_conflict("--prearm-module", input, exclude) {
                return Err(reason);
            }
        }
        if let Some(matched) = crate::discovery::scan::startup_exclude_conflict(input, excludes) {
            return Err(format!(
                "--prearm-module {} is matched by --exclude-module {} (opened file); refusing a module that is both included and excluded",
                input.display(),
                matched.display()
            ));
        }
    }
    Ok(())
}

/// Validate `--forwarding-module` inputs at startup (same exit-2
/// usage-error shape as [`validate_excludes`]): a full path (contains
/// `/`) must exist, and a declared layer matching an exclusion is
/// refused — an excluded file gets no probes, so there is nothing to
/// split. Bare names need no existence: they match by basename at
/// evidence assembly.
pub fn validate_forwarding(forwarding: &[PathBuf], excludes: &[PathBuf]) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt as _;
    for input in forwarding {
        // A declaration that contradicts an exclusion is refused first: it
        // names the operator's intent conflict, not a typo.
        for exclude in excludes {
            if let Some(reason) = include_exclude_conflict("--forwarding-module", input, exclude) {
                return Err(reason);
            }
        }
        if let Some(matched) = crate::discovery::scan::startup_exclude_conflict(input, excludes) {
            return Err(format!(
                "--forwarding-module {} is matched by --exclude-module {} (opened file); refusing a module that is both included and excluded",
                input.display(),
                matched.display()
            ));
        }
        // A full path must resolve: a typo'd declaration must fail here,
        // not surface later as an unmatched declaration.
        if input.as_os_str().as_bytes().contains(&b'/') && std::fs::metadata(input).is_err() {
            return Err(format!(
                "--forwarding-module {} does not exist",
                input.display()
            ));
        }
    }
    Ok(())
}

/// Validate `--manifest` inputs against `--exclude-module` at startup (same
/// exit-2 usage-error shape as [`validate_excludes`]): a manifest attesting
/// a provider that matches an exclusion is refused. Attested paths are the
/// manifest's `module_path` plus every attested object path, compared by
/// the same three rules plus PA-5 I3's opened-file check (identity, resolved
/// basename, soname). Best-effort: an unreadable or unparsable manifest, or
/// an unattested path that cannot be opened, is left for discovery to report
/// precisely.
pub fn validate_manifest_excludes(
    manifests: &[PathBuf],
    excludes: &[PathBuf],
) -> Result<(), String> {
    for manifest in manifests {
        for attested in manifest_attested_paths(manifest) {
            for exclude in excludes {
                if let Some(reason) = manifest_exclude_conflict(manifest, &attested, exclude) {
                    return Err(reason);
                }
            }
            if let Some(matched) =
                crate::discovery::scan::startup_exclude_conflict(&attested, excludes)
            {
                return Err(format!(
                    "--manifest {} attests {}, matched by --exclude-module {} (opened file); refusing a module that is both included and excluded",
                    manifest.display(),
                    attested.display(),
                    matched.display()
                ));
            }
        }
    }
    Ok(())
}

/// Attested provider paths of one `--manifest` file: `module_path` plus
/// every object path. Best-effort JSON only (no schema check — discovery
/// reports a malformed manifest precisely); unreadable or unparsable
/// input yields no candidates.
pub(crate) fn manifest_attested_paths(manifest: &Path) -> Vec<PathBuf> {
    // Pinned before reading: a FIFO here must not hang startup, and
    // the read consumes the same inode the open verified. No size
    // bound: this is a fail-closed conflict check, so even an
    // oversized (elsewhere unusable) manifest still names its paths.
    let Ok(mut file) = p11scope_manifest::identity::open_regular(manifest) else {
        return Vec::new();
    };
    let mut text = String::new();
    if std::io::Read::read_to_string(&mut file, &mut text).is_err() {
        return Vec::new();
    }
    let Ok(document) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    if let Some(path) = document
        .get("module_path")
        .and_then(serde_json::Value::as_str)
    {
        paths.push(PathBuf::from(path));
    }
    if let Some(objects) = document
        .get("objects")
        .and_then(serde_json::Value::as_array)
    {
        for object in objects {
            if let Some(path) = object.get("path").and_then(serde_json::Value::as_str) {
                paths.push(PathBuf::from(path));
            }
        }
    }
    paths
}

/// The named-error shape for a `--manifest` attesting an excluded provider.
fn manifest_exclude_conflict(manifest: &Path, attested: &Path, exclude: &Path) -> Option<String> {
    match exclude_conflict(attested, exclude)? {
        ExcludeConflict::SameInput => Some(format!(
            "--manifest {} attests {} and --exclude-module {} names the same input; refusing a module that is both included and excluded",
            manifest.display(),
            attested.display(),
            exclude.display()
        )),
        ExcludeConflict::SameFile { dev, ino } => Some(format!(
            "--manifest {} attests {} and --exclude-module {} is the same file (device {dev} inode {ino}); refusing a module that is both included and excluded",
            manifest.display(),
            attested.display(),
            exclude.display()
        )),
        ExcludeConflict::FileName => Some(format!(
            "--manifest {} attests {}, matched by --exclude-module {} (file name); refusing a module that is both included and excluded",
            manifest.display(),
            attested.display(),
            exclude.display()
        )),
    }
}

/// Validate `--module-only` inputs against `--exclude-module` at startup
/// (same exit-2 usage-error shape as [`validate_prearm_excludes`]): a
/// listed provider matching an exclusion is refused, never silently
/// coexisting with it. Module-only pins its listed files exactly like a
/// pre-arm, so the opened-file check (identity, resolved basename,
/// soname) applies too.
pub fn validate_module_only_excludes(
    module_only: &[PathBuf],
    excludes: &[PathBuf],
) -> Result<(), String> {
    for input in module_only {
        for exclude in excludes {
            if let Some(reason) = include_exclude_conflict("--module-only", input, exclude) {
                return Err(reason);
            }
        }
        if let Some(matched) = crate::discovery::scan::startup_exclude_conflict(input, excludes) {
            return Err(format!(
                "--module-only {} is matched by --exclude-module {} (opened file); refusing a module that is both included and excluded",
                input.display(),
                matched.display()
            ));
        }
    }
    Ok(())
}

/// The `--module-only` beside-refusals for profile/trace/run: the exclusive
/// selectors and the scan-bound flags it makes meaningless are refused
/// by name. Scope (`--system`/`--pid`/`--cgroup`), `--exclude-module`
/// and `--forwarding-module` stay allowed; their own checks run beside
/// this one. Returns the exact usage message, if any.
pub fn validate_module_only_capture(
    module_only: &[PathBuf],
    modules: &[PathBuf],
    prearm_modules: &[PathBuf],
    manifests: &[PathBuf],
    max_scan_pids: Option<usize>,
    track_short_lived: bool,
) -> Option<String> {
    if module_only.is_empty() {
        return None;
    }
    if !modules.is_empty() {
        return Some(
            "--module-only cannot be combined with --module (module-only lists the exact provider files to observe; --module only narrows a scan)"
                .into(),
        );
    }
    if !prearm_modules.is_empty() {
        return Some(
            "--module-only cannot be combined with --prearm-module (module-only already pins its listed files before any mapping)"
                .into(),
        );
    }
    if !manifests.is_empty() {
        return Some(
            "--module-only cannot be combined with --manifest (a manifest names its own provider files)"
                .into(),
        );
    }
    if max_scan_pids.is_some() {
        return Some(
            "--module-only cannot be combined with --max-scan-pids (module-only runs no process scan to bound)"
                .into(),
        );
    }
    if track_short_lived {
        return Some(
            "--module-only cannot be combined with --track-short-lived (exit classification without scans is not supported)"
                .into(),
        );
    }
    None
}

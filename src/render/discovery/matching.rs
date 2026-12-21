//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render/discovery.rs

use super::*;

/// Aggregate per-(pid, file) exclusion records into per-file report rows
/// plus the inputs that matched nothing. Files group by (device, inode);
/// processes counts distinct pids; rows sort by path for stable output.
/// Unmatched inputs keep operator order.
pub(crate) fn aggregate_excluded(
    records: &[ExcludedRecord],
    excludes: &[std::path::PathBuf],
) -> (Vec<ExcludedOut>, Vec<String>) {
    use std::collections::{BTreeMap, BTreeSet};
    let mut by_file: BTreeMap<(u64, u64), (String, BTreeSet<u32>)> = BTreeMap::new();
    let mut matched: BTreeSet<&std::path::PathBuf> = BTreeSet::new();
    for record in records {
        matched.insert(&record.via);
        by_file
            .entry((record.dev, record.ino))
            .and_modify(|(_, pids)| {
                pids.insert(record.pid);
            })
            .or_insert_with(|| {
                let mut pids = BTreeSet::new();
                pids.insert(record.pid);
                (record.path.clone(), pids)
            });
    }
    let mut excluded: Vec<ExcludedOut> = by_file
        .into_iter()
        .map(|((dev, ino), (path, pids))| ExcludedOut {
            path,
            dev,
            ino,
            processes: pids.len(),
        })
        .collect();
    excluded.sort_by(|a, b| a.path.cmp(&b.path));
    let unmatched: Vec<String> = excludes
        .iter()
        .filter(|input| !matched.contains(*input))
        .map(|input| input.display().to_string())
        .collect();
    (excluded, unmatched)
}
/// Match `--forwarding-module` inputs against mapped modules at evidence
/// assembly. Each module is `(id, path, dev, ino)` with `dev` as
/// `(major, minor)`; `dev` is carried for shape stability and never
/// compared. A full path (contains `/`) matches the discovered
/// target-view path, corroborated by inode — fail closed, so an input
/// that no longer resolves matches nothing; a bare name matches every
/// file with that basename. Returns matched module ids (deduped, in
/// module order) plus the inputs that matched nothing. Bare names never
/// match by ELF soname here — the scan-time exclusion matcher owns
/// that; an unmatched soname is reported, not guessed. Generic over the
/// module-id type: the render lane keys by [`ModuleId`](crate::plan::ModuleId),
/// inventory by the caller registry's own id.
pub(crate) fn match_forwarding_inputs<Id: Copy + Ord>(
    declared: &[std::path::PathBuf],
    modules: &[(Id, String, (u64, u64), u64)],
) -> (Vec<Id>, Vec<String>) {
    match_forwarding_inputs_counted(declared, modules, || false)
        .expect("a never-abort scan always completes")
}
/// [`match_forwarding_inputs`] with pacing for fold planning: every
/// declaration costs one unit, every filesystem stat one I/O unit
/// and every module comparison one scan unit through `unit`, and a
/// true return aborts with `None` (the caller retries next pass).
/// With no declarations the match is empty without scanning.
pub(crate) fn match_forwarding_inputs_counted<Id: Copy + Ord>(
    declared: &[std::path::PathBuf],
    modules: &[(Id, String, (u64, u64), u64)],
    mut unit: impl FnMut() -> bool,
) -> Option<(Vec<Id>, Vec<String>)> {
    use std::collections::BTreeSet;
    use std::os::unix::ffi::OsStrExt as _;
    if declared.is_empty() {
        return Some((Vec::new(), Vec::new()));
    }
    let mut matched: BTreeSet<Id> = BTreeSet::new();
    let mut unmatched: Vec<String> = Vec::new();
    for input in declared {
        // Every declaration costs a planning unit — even a bare name
        // against an empty module table, whose conversion and
        // bookkeeping would otherwise run without a stop check.
        if unit() {
            return None;
        }
        let text = input.as_os_str().as_bytes();
        let is_path = text.contains(&b'/');
        let mut hit = false;
        // A full path matches the discovered target-view path (mirroring
        // the scan-time --module hint gate, whose verbatim path match is
        // sufficient even for an unopenable hint), corroborated by inode,
        // and fails closed: a deletion or rotation between startup
        // validation and report time breaks the inode link and leaves the
        // declaration unmatched (named, never applied to the new file).
        // Device numbers are never compared: the module side renders a
        // maps/mountinfo device while the input side is an observer
        // fstat, and the two disagree for the same file (btrfs host:
        // st_dev 37 vs mount 0:35).
        let inode = if is_path {
            let stat = std::fs::metadata(input).ok().map(|meta| {
                use std::os::unix::fs::MetadataExt as _;
                meta.ino()
            });
            if unit() {
                return None;
            }
            stat
        } else {
            None
        };
        let input_string = input.display().to_string();
        for (id, path, _dev, ino) in modules {
            let same = if is_path {
                crate::discovery::identity::target_paths_equal(&input_string, path)
                    && inode.is_some_and(|file_ino| *ino == file_ino)
            } else {
                std::path::Path::new(path)
                    .file_name()
                    .is_some_and(|base| base == input.as_os_str())
            };
            if same {
                matched.insert(*id);
                hit = true;
            }
            if unit() {
                return None;
            }
        }
        if !hit {
            unmatched.push(input_string);
        }
    }
    let mut ordered: Vec<Id> = Vec::new();
    for (id, _, _, _) in modules {
        if matched.contains(id) {
            ordered.push(*id);
        }
        if unit() {
            return None;
        }
    }
    ordered.dedup();
    Some((ordered, unmatched))
}
/// Match `--module` inputs against discovered modules at evidence
/// assembly, mirroring the scan-time narrowing: a verbatim target-view
/// path match counts even when the observer cannot open the input (the
/// container case — `--module`, unlike `--forwarding-module`, takes no
/// startup existence check), and an observer-inode match covers aliases
/// (versioned `.so` links resolve to the same file). Either leg alone
/// suffices, exactly as the narrowing admits by path or inode; a rotated
/// same-spelling file still matched (rotation is an identity concern,
/// not a match concern). A module the scan published with the kernel's
/// ` (deleted)` suffix (a replaced file's still-mapped copy, admitted
/// by the narrowing's deleted leg) matches its hint too: the suffix
/// strips on the module side only, like
/// `stripped_deleted_hint_matches`. Returns the inputs that matched
/// nothing, in operator order. Modules share
/// [`match_forwarding_inputs`]'s key shape `(id, path, dev, ino)`; ids
/// and devices are never compared.
pub(crate) fn match_module_inputs<Id>(
    hints: &[std::path::PathBuf],
    modules: &[(Id, String, (u64, u64), u64)],
) -> Vec<String> {
    const DELETED_SUFFIX: &str = " (deleted)";
    let mut unmatched: Vec<String> = Vec::new();
    for input in hints {
        let input_string = input.display().to_string();
        let inode = std::fs::metadata(input).ok().map(|meta| {
            use std::os::unix::fs::MetadataExt as _;
            meta.ino()
        });
        let hit = modules.iter().any(|(_, path, _, ino)| {
            let stripped = path.strip_suffix(DELETED_SUFFIX).unwrap_or(path);
            crate::discovery::identity::target_paths_equal(&input_string, path)
                || crate::discovery::identity::target_paths_equal(&input_string, stripped)
                || inode.is_some_and(|file_ino| *ino == file_ino)
        });
        if !hit {
            unmatched.push(input_string);
        }
    }
    unmatched
}

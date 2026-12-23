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
/// Match `--module` inputs against discovered modules at evidence
/// assembly, mirroring the scan-time narrowing: a verbatim target-view
/// path match counts even when the observer cannot open the input (the
/// container case: `--module` takes no startup existence check), and an observer-inode match covers aliases
/// (versioned `.so` links resolve to the same file). Either leg alone
/// suffices, exactly as the narrowing admits by path or inode; a rotated
/// same-spelling file still matched (rotation is an identity concern,
/// not a match concern). A module the scan published with the kernel's
/// ` (deleted)` suffix (a replaced file's still-mapped copy, admitted
/// by the narrowing's deleted leg) matches its hint too: the suffix
/// strips on the module side only, like
/// `stripped_deleted_hint_matches`. Returns the inputs that matched
/// nothing, in operator order. Each module is `(id, path, dev, ino)`
/// with `dev` as `(major, minor)`; ids and devices are never compared.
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

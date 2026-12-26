//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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

/// The operator's own exclusions, echoed at every verbosity: an
/// exclusion changes what the coverage above means, so it is never
/// silent — not even under `--quiet`. One owner for every text view
/// (pid and system inspect, inventory, capture verdicts); JSON keeps
/// the raw rows. `unmatched_modules` carries inventory's extra
/// `--module` line; other views pass an empty slice.
pub(crate) fn left_out_lines(
    excluded: &[ExcludedOut],
    unmatched_excludes: &[String],
    unmatched_modules: &[String],
) -> String {
    let mut out = String::new();
    if !excluded.is_empty() {
        if excluded.len() == 1 {
            out.push_str("Excluded by you (1 file):\n");
        } else {
            out.push_str(&format!("Excluded by you ({} files):\n", excluded.len()));
        }
        for item in excluded {
            let processes = if item.processes == 1 {
                "1 process mapped it".to_string()
            } else {
                format!("{} processes mapped it", item.processes)
            };
            out.push_str(&format!(
                "  {}: excluded by you (device {} inode {}, {processes}); calls into this file were not observed\n",
                crate::render::escape_controls(&item.path),
                item.dev,
                item.ino,
            ));
        }
    }
    if !unmatched_excludes.is_empty() {
        out.push_str(&format!(
            "Unmatched exclusions ({}): {}\n",
            unmatched_excludes.len(),
            unmatched_excludes
                .iter()
                .map(|input| crate::render::escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !unmatched_modules.is_empty() {
        out.push_str(&format!(
            "Unmatched --module inputs ({}): {}\n",
            unmatched_modules.len(),
            unmatched_modules
                .iter()
                .map(|input| crate::render::escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Whether the process of `--pid` had child programs. Their calls are not in
//! the report, by the choice of the scope, so the report says so. It reads
//! only process numbers and a fault counter from `/proc`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A look costs one file per thread of the process.
const BETWEEN_LOOKS: Duration = Duration::from_millis(100);
const MOST_THREADS: usize = 512;
const MOST_CHILDREN: usize = 4096;

/// What a capture saw of the children of one process. Does nothing for a
/// scope that covers children.
#[derive(Debug, Default)]
pub(crate) struct ChildPrograms(Mutex<Option<Watch>>);

#[derive(Debug)]
struct Watch {
    process: PathBuf,
    seen: BTreeSet<u32>,
    /// Page faults of waited-for children when the watch began. A rise means
    /// that a child ran and ended, also one that no look saw alive.
    waited_faults_at_start: Option<u64>,
    waited: bool,
    looked: Option<Instant>,
}

impl ChildPrograms {
    /// Watches the process of a `--pid` scope from now on.
    pub(crate) fn of_process(pid: u32) -> Self {
        Self::under(Path::new("/proc").join(pid.to_string()))
    }

    fn under(process: PathBuf) -> Self {
        let waited_faults_at_start = waited_faults(&process);
        Self(Mutex::new(Some(Watch {
            process,
            seen: BTreeSet::new(),
            waited_faults_at_start,
            waited: false,
            looked: None,
        })))
    }

    pub(crate) fn look(&self) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(watch) = guard.as_mut() else {
            return;
        };
        let now = crate::clock::now();
        if watch
            .looked
            .is_some_and(|at| now.duration_since(at) < BETWEEN_LOOKS)
        {
            return;
        }
        watch.looked = Some(now);
        watch.read();
    }

    /// `None` when no child was seen; else how many, or `Some(None)` when
    /// children ran that no look saw, so the number is not known.
    pub(crate) fn not_included(&self) -> Option<Option<u64>> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let watch = guard.as_mut()?;
        watch.read();
        if !watch.seen.is_empty() {
            Some(Some(watch.seen.len() as u64))
        } else {
            watch.waited.then_some(None)
        }
    }
}

impl Watch {
    fn read(&mut self) {
        if let (Some(start), Some(now)) =
            (self.waited_faults_at_start, waited_faults(&self.process))
        {
            self.waited |= now > start;
        }
        let Ok(threads) = std::fs::read_dir(self.process.join("task")) else {
            return;
        };
        for thread in threads.flatten().take(MOST_THREADS) {
            let Ok(children) = std::fs::read_to_string(thread.path().join("children")) else {
                continue;
            };
            for child in children.split_ascii_whitespace() {
                if self.seen.len() < MOST_CHILDREN
                    && let Ok(child) = child.parse()
                {
                    self.seen.insert(child);
                }
            }
        }
    }
}

/// `cminflt` of `/proc/PID/stat`. The command name before it may hold spaces
/// and parentheses, so the fields are counted from the last one.
fn waited_faults(process: &Path) -> Option<u64> {
    let stat = std::fs::read(process.join("stat")).ok()?;
    let end = stat.iter().rposition(|byte| *byte == b')')?;
    std::str::from_utf8(&stat[end + 1..])
        .ok()?
        .split_ascii_whitespace()
        .nth(8)?
        .parse()
        .ok()
}

/// The note of a report whose scope left child programs out.
pub(crate) fn note(seen: Option<u64>) -> String {
    let what = match seen {
        Some(1) => "1 child program of the observed process made no part of this report".into(),
        Some(seen) => {
            format!("{seen} child programs of the observed process made no part of this report")
        }
        None => "child programs of the observed process are not included".to_string(),
    };
    format!("note: {what}; `run` or `--cgroup` includes them.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(dir: &Path, cminflt: u64, children: &str) {
        std::fs::create_dir_all(dir.join("task/7")).unwrap();
        std::fs::write(
            dir.join("stat"),
            format!("7 (a) b) S 1 7 7 0 -1 0 5 {cminflt} 0 0"),
        )
        .unwrap();
        std::fs::write(dir.join("task/7/children"), children).unwrap();
    }

    #[test]
    fn only_children_that_were_seen_or_waited_for_are_told() {
        let dir = tempfile::tempdir().unwrap();
        process(dir.path(), 40, "");
        let watch = ChildPrograms::under(dir.path().to_path_buf());
        assert_eq!(watch.not_included(), None);

        process(dir.path(), 90, "");
        assert_eq!(watch.not_included(), Some(None));

        process(dir.path(), 90, "11 12 ");
        assert_eq!(watch.not_included(), Some(Some(2)));
        // A child that ended stays counted.
        process(dir.path(), 90, "12 13 ");
        assert_eq!(watch.not_included(), Some(Some(3)));
    }

    #[test]
    fn a_scope_that_covers_children_tells_nothing() {
        assert_eq!(ChildPrograms::default().not_included(), None);
    }
}

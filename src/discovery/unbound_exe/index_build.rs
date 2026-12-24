//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One walk of the system binary directories, in slices.
//!
//! The walk runs on the thread that also admits callers. A caller that starts
//! and ends while it is held cannot be admitted, so each slice stops at a
//! deadline and the next one goes on where it stopped.

use super::*;
use scopekit_procfs::mountinfo::MountTableBudget;
use std::collections::VecDeque;
use std::time::Instant;

/// Directory entries handled between two looks at the clock.
const STEP_ENTRIES: usize = 64;
/// The mount table is read whole or not at all: this long, this much.
/// The test build allows longer, as for the rebuild slice: here it only
/// guards against a hang, and a stalled read would look like a changed tree.
const MOUNT_READ_TIME: Duration = Duration::from_millis(if cfg!(test) { 10_000 } else { 20 });
pub(super) const MOUNT_READ_BYTES: u64 = 8 << 20;

/// The mounts inside the indexed roots; `None` when the table could not be
/// read within its bounds.
pub(super) type Mounts = Option<Vec<(u64, PathBuf)>>;

struct MountRead {
    until: Instant,
}

impl MountTableBudget for MountRead {
    fn spend(&mut self, _units: u64) -> Result<(), &'static str> {
        self.stopped_reason().map_or(Ok(()), Err)
    }
    fn stopped_reason(&self) -> Option<&'static str> {
        (crate::clock::now() >= self.until).then_some("the mount table took too long to read")
    }
    fn record_io(&mut self, _bytes: usize) {}
    fn remaining_window_io(&self) -> u64 {
        MOUNT_READ_BYTES
    }
    fn per_object_bytes(&self) -> u64 {
        MOUNT_READ_BYTES
    }
    fn note_io_stop(&mut self) {}
}

/// One mount table, within [`MOUNT_READ_TIME`] and [`MOUNT_READ_BYTES`]. A
/// traced process controls how long its table is.
pub(super) fn read_table(table: std::fs::File) -> Option<String> {
    let mut budget = MountRead {
        until: crate::clock::now() + MOUNT_READ_TIME,
    };
    mountinfo::read_mountinfo(table, &mut budget).ok()
}

/// The calling thread's mounts inside `roots`.
pub(super) fn read_mounts(roots: &[PathBuf]) -> Mounts {
    let table = read_table(std::fs::File::open("/proc/thread-self/mountinfo").ok()?)?;
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|dir| dir.canonicalize().ok())
        .collect();
    Some(
        mountinfo::rows(table.as_bytes())
            .filter_map(|row| {
                let id = std::str::from_utf8(row.mount_id).ok()?.parse().ok()?;
                let point = std::str::from_utf8(row.mount_point).ok()?;
                Some((id, mountinfo::unescape_octal(point)))
            })
            .filter(|(_, point)| roots.iter().any(|root| point.starts_with(root)))
            .collect(),
    )
}

/// What a finished walk found.
#[derive(Default)]
pub(super) struct Index {
    /// Candidates by inode number, in walk order per bucket: a lookup
    /// confirms each candidate's mapped `(dev, ino)`, so a host whose stat
    /// and mapped devices differ still resolves.
    pub entries: HashMap<u64, Vec<String>>,
    /// Indexed paths (the unit the cap bounds).
    pub paths: usize,
    /// Files left out at the cap.
    pub shed: u64,
    /// Every directory the walk listed with its change time just before, so
    /// an unchanged tree is not walked again.
    pub walked: Vec<(PathBuf, Option<SystemTime>)>,
    /// The mounts inside the roots when the walk began.
    pub mounts: Mounts,
}

/// The directory being walked.
struct OpenDir {
    /// Its subdirectories are walked too.
    descend: bool,
    /// Its resolved path, when what it lists is what runs.
    real: Option<PathBuf>,
    listing: Option<std::fs::ReadDir>,
    names: Vec<std::fs::DirEntry>,
    at: usize,
}

pub(super) struct IndexBuild {
    index: Index,
    cap: usize,
    pending: VecDeque<(PathBuf, bool)>,
    open: Option<OpenDir>,
}

impl IndexBuild {
    /// Start a walk of `roots`, in order.
    pub(super) fn new(roots: Vec<PathBuf>, cap: usize) -> Self {
        Self {
            index: Index {
                mounts: read_mounts(&roots),
                ..Index::default()
            },
            cap,
            pending: roots
                .into_iter()
                .map(|dir| {
                    let descend = dir == Path::new(LIBEXEC_SUBDIR_ROOT);
                    (dir, descend)
                })
                .collect(),
            open: None,
        }
    }

    /// Go on until `deadline`, or to the end without one. At least one step
    /// is taken. `true` once the walk is complete.
    pub(super) fn advance(&mut self, deadline: Option<Instant>) -> bool {
        while self.step() {
            if deadline.is_some_and(|deadline| crate::clock::now() >= deadline) {
                return false;
            }
        }
        true
    }

    pub(super) fn finish(self) -> Index {
        self.index
    }

    /// One bounded piece of the walk; `false` when nothing is left.
    fn step(&mut self) -> bool {
        let Some(open) = &mut self.open else {
            let Some((path, descend)) = self.pending.pop_front() else {
                return false;
            };
            self.index.walked.push((path.clone(), change_time(&path)));
            self.open = std::fs::read_dir(&path).ok().map(|listing| OpenDir {
                real: path.canonicalize().ok().filter(|dir| !is_overlay(dir)),
                descend,
                listing: Some(listing),
                names: Vec::new(),
                at: 0,
            });
            return true;
        };
        if let Some(listing) = &mut open.listing {
            let mut read = 0;
            for entry in listing.by_ref().take(STEP_ENTRIES) {
                read += 1;
                open.names.extend(entry.ok());
            }
            if read < STEP_ENTRIES {
                open.listing = None;
                // Same-inode candidates keep one order.
                open.names.sort_by_key(std::fs::DirEntry::file_name);
            }
            return true;
        }
        let end = (open.at + STEP_ENTRIES).min(open.names.len());
        for entry in &open.names[open.at..end] {
            index_entry(&mut self.index, self.cap, open.real.as_deref(), entry);
        }
        open.at = end;
        if end == open.names.len() {
            if open.descend {
                // Walked right after their parent.
                for entry in open.names.iter().rev() {
                    let is_dir = entry.file_type().is_ok_and(|kind| {
                        kind.is_dir() || (kind.is_symlink() && entry.path().is_dir())
                    });
                    if is_dir {
                        self.pending.push_front((entry.path(), false));
                    }
                }
            }
            self.open = None;
        }
        true
    }
}

/// The names, inode numbers and types come from the directory itself: a stat
/// per entry would read thousands of inodes. Only where the directory can
/// name another inode than the one that runs is the file itself asked too:
/// under a mount, and on overlayfs with layers on different file systems,
/// where a copied-up file is listed with its upper inode. Kernels disagree
/// there on which of the two a mapping shows, so both are indexed; every hit
/// is confirmed by mapping.
fn index_entry(index: &mut Index, cap: usize, real: Option<&Path>, entry: &std::fs::DirEntry) {
    // Symlinks are never indexed: the confirmation probe opens with
    // O_NOFOLLOW and would refuse them, so indexing them only spends cap and
    // probes on dead candidates.
    if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
        return;
    }
    if index.paths >= cap {
        index.shed = index.shed.saturating_add(1);
        return;
    }
    index.paths += 1;
    let listed_inode_runs = match (real, &index.mounts) {
        (Some(dir), Some(mounts)) => {
            let path = dir.join(entry.file_name());
            !mounts.iter().any(|(_, point)| *point == path)
        }
        _ => false,
    };
    let listed = entry.ino();
    let own = (!listed_inode_runs)
        .then(|| entry.metadata().ok().map(|meta| meta.ino()))
        .flatten()
        .filter(|own| *own != listed);
    let path = entry.path().to_string_lossy().into_owned();
    for ino in own.into_iter().chain([listed]) {
        index.entries.entry(ino).or_default().push(path.clone());
    }
}

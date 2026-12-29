//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The file below an overlay, which hooks are set in.
//!
//! The path on the overlay leads to another file after a change in the container.
//! The path of the file in its layer always leads to the same one, and the kernel
//! has the same hook either way. Two things need that path:
//! - A kernel before 6.12 looks the hooked file up again when the hook is removed,
//!   and can crash when it finds another one (`scopekit_uprobe_multi::closing`).
//! - Whether somebody writes into the hooked file is a question about the file in
//!   the layer. A container that writes into its library gets a copy, and the file
//!   that all others go on using stays as it is, with its hooks.
//!
//! So the layers are read from the table of mounts, and the kernel itself says
//! which of the files there is the one that is held open.

use super::*;
use scopekit_procfs::fdinfo::fdinfo_mnt_id_text;
use scopekit_procfs::mountinfo::{
    MountRow, lower_rooted_candidates_from_mountinfo, rows, unescape_octal,
    upper_rooted_candidate_from_mountinfo,
};
use scopekit_procfs::stat::{read_stat_path, stat_pair_from_stat};
use std::cell::OnceCell;
use std::fs::{File, Metadata};
use std::os::fd::FromRawFd as _;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// An overlay can lie on another one, as with containers in a container.
const MAX_DEPTH: usize = 4;
/// `run` holds its program during a search. An image has up to some hundred
/// layers, and to ask the kernel about one file takes about ten milliseconds.
const MOST_OPENED: usize = 1024;
const MOST_ASKED: usize = 5;
/// After a search without a result: the cause can be gone.
const SEARCH_AGAIN: Duration = Duration::from_secs(5);
/// Layers with a relative name are looked for this far above the known folders.
const FOLDERS_ABOVE: usize = 3;
/// The engine of a container is among the parents of its programs.
const MOST_PARENTS: usize = 8;

/// Shared by the copies of a pin.
#[derive(Debug, Default)]
pub(super) struct BelowOverlay {
    opened: OnceLock<Opened>,
    found: OnceLock<Found>,
    failed_at: Mutex<Option<Instant>>,
}

/// How a file was opened, as far as the search needs it.
#[derive(Debug)]
struct Opened {
    layers: Option<Layers>,
    process: Option<u32>,
}

/// A file whose path always leads to it.
#[derive(Debug)]
struct Found {
    file: Arc<File>,
    /// It is in the layer that takes the changes of the container.
    is_upper: bool,
}

impl BelowOverlay {
    /// `mounts` is the table that the file was opened with, `process` whose it is.
    pub(super) fn note_mounts(&self, file: &File, mounts: &str, process: Option<u32>) {
        self.opened.get_or_init(|| Opened {
            layers: Layers::of(file, mounts),
            process,
        });
    }

    /// The file to hook for `file`: itself, or as it is in its layer. Itself also
    /// where the layer is not known; a link that is not safe there is refused.
    pub(super) fn to_hook<'a>(&'a self, file: &'a Arc<File>) -> &'a Arc<File> {
        self.found(file).map_or(file, |found| &found.file)
    }

    /// The files that nobody may write into while `file` is hooked. In the layer
    /// for the changes that is also the one on the overlay: one that is cut short
    /// by its name there is not opened in the layer.
    pub(super) fn to_guard<'a>(
        &'a self,
        file: &'a Arc<File>,
    ) -> (&'a Arc<File>, Option<&'a Arc<File>>) {
        match self.found(file) {
            Some(found) => (&found.file, found.is_upper.then_some(file)),
            None => (file, None),
        }
    }

    /// The file to link instead of `file`, if a link on `file` itself is not safe.
    pub(super) fn for_link(&self, file: &File) -> Option<&File> {
        let is_unsafe = links_can_be_unsafe()
            && scopekit_uprobe_multi::is_unsafe_to_link(&fd_path(file)).unwrap_or(false);
        let found = is_unsafe.then(|| self.found(file)).flatten()?;
        Some(&found.file)
    }

    fn found(&self, file: &File) -> Option<&Found> {
        if self.found.get().is_none() && is_on(file, OVERLAYFS_SUPER_MAGIC).unwrap_or(false) {
            let failed_at = self.failed_at.lock();
            let mut failed_at = failed_at.unwrap_or_else(PoisonError::into_inner);
            let has_just_failed =
                failed_at.is_some_and(|at| crate::clock::elapsed(&at) < SEARCH_AGAIN);
            if self.found.get().is_none() && !has_just_failed {
                match self.search(file, &mut BTreeSet::new()) {
                    Some(found) => drop(self.found.set(found)),
                    None => *failed_at = Some(crate::clock::now()),
                }
            }
        }
        self.found.get()
    }

    /// `trusted` are the layers in which a file was found before: one that looks the
    /// same there is not asked about.
    fn search(&self, file: &File, trusted: &mut BTreeSet<PathBuf>) -> Option<Found> {
        let opened = self.opened.get();
        let viewpoints = Viewpoint::all(opened.and_then(|it| it.process));
        let own;
        let layers = match opened.and_then(|it| it.layers.as_ref()) {
            Some(layers) => layers,
            None => {
                own = Layers::of(file, viewpoints[0].mounts())?;
                &own
            }
        };
        let is_on_overlay = |file: &File| is_on(file, OVERLAYFS_SUPER_MAGIC).unwrap_or(true);
        let mut search = Search::new(file, &viewpoints, &is_on_overlay)?;
        search.look_below(layers, None, MAX_DEPTH);
        // The hook of the question goes into the file of the layer, which is safe.
        let is_same = |candidate: &File| {
            scopekit_uprobe_multi::first_same_file(&[file, candidate], 1)
                .is_ok_and(|answer| answer == [0, 0])
        };
        // An overlay is never taken for safe because of what its options say. Names of
        // folders are no proof: one can be hidden from here and take changes.
        let found = search.first_same(trusted, is_same)?;
        Some(Found {
            file: Arc::new(found.file),
            is_upper: found.is_upper,
        })
    }
}

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn links_can_be_unsafe() -> bool {
    crate::attach::host_btf::tell_whether_links_keep_their_file();
    !scopekit_uprobe_multi::do_links_keep_their_file()
}

/// Where the names of layers are looked up. Who mounted the overlay named them as
/// seen from there, and that is not told.
struct Viewpoint {
    root: PathBuf,
    table: PathBuf,
    mounts: OnceCell<String>,
}

impl Viewpoint {
    fn new(root: PathBuf, table: PathBuf) -> Self {
        Self {
            root,
            table,
            mounts: OnceCell::new(),
        }
    }

    /// From here, the host, `process` and its parents, each file system once. The
    /// last one is this one as it is without the mounts on top.
    fn all(process: Option<u32>) -> Vec<Self> {
        let own = PathBuf::from("/proc/self/mountinfo");
        let mut all = vec![Self::new("/".into(), own.clone())];
        let mut seen = vec![mount_namespace("self")];
        let parent = |pid: &u32| {
            let stat = read_stat_path(format!("/proc/{pid}/stat")).ok()?;
            stat_pair_from_stat(&stat).1.filter(|parent| *parent > 1)
        };
        let parents = std::iter::successors(process, parent).take(MOST_PARENTS);
        for pid in [1].into_iter().chain(parents) {
            let namespace = mount_namespace(&pid.to_string());
            if namespace.is_some() && !seen.contains(&namespace) {
                seen.push(namespace);
                let process = PathBuf::from(format!("/proc/{pid}"));
                all.push(Self::new(process.join("root"), process.join("mountinfo")));
            }
        }
        all.extend(root_without_mounts().map(|root| Self::new(fd_path(root), own)));
        all
    }

    fn mounts(&self) -> &str {
        self.mounts.get_or_init(|| {
            let table = std::fs::read(&self.table).unwrap_or_default();
            String::from_utf8_lossy(&table).into_owned()
        })
    }

    fn path(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }
}

fn mount_namespace(process: &str) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{process}/ns/mnt")).ok()
}

/// The layers of the overlay that a file is on, as its mount names them.
#[derive(Debug, Default)]
struct Layers {
    /// The folder of each, the topmost first, and whether it takes the changes.
    folders: Vec<(PathBuf, bool)>,
    /// The path of the file in each.
    inside: PathBuf,
    /// Folders that relative names can begin at, or above.
    known: Vec<PathBuf>,
    device: Vec<u8>,
}

impl Layers {
    /// The link of an opened file shows its path in the mounts of the process that
    /// it was opened for.
    fn of(file: &File, mounts: &str) -> Option<Self> {
        let merged = std::fs::read_link(fd_path(file)).ok()?;
        // A program goes on with its library after an update has removed the name.
        let merged = merged.to_string_lossy();
        let merged = Path::new(merged.strip_suffix(" (deleted)").unwrap_or(&merged));
        let upper = upper_rooted_candidate_from_mountinfo(mounts, merged);
        let lower = lower_rooted_candidates_from_mountinfo(mounts, merged);
        let all = upper.into_iter().map(|it| (it, true));
        let all: Vec<_> = all.chain(lower.into_iter().map(|it| (it, false))).collect();
        let inside = all
            .first()
            .and_then(|((folder, path), _)| Some(path.strip_prefix(folder).ok()?.to_path_buf()));
        let mut layers = Self {
            folders: all
                .into_iter()
                .map(|((it, _), upper)| (it, upper))
                .collect(),
            inside: inside.unwrap_or_default(),
            ..Self::default()
        };
        let own = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()));
        let own = own.unwrap_or_default();
        let mount = fdinfo_mnt_id_text(&own).unwrap_or_default().trim();
        let mut table = rows(mounts.as_bytes());
        if let Some(row) = table.find(|row| row.mount_id == mount.as_bytes()) {
            layers.known = absolute_folders(&row);
            layers.device = row.device.to_vec();
        }
        (!layers.folders.is_empty()).then_some(layers)
    }

    /// The folders with a full path. An engine that has many layers gives them short
    /// names, from a folder that is above the ones it names in full, or above the
    /// place where it put the overlay.
    fn full_folders(&self, viewpoints: &[Viewpoint]) -> Vec<(PathBuf, bool)> {
        let relative = self.folders.iter().find(|(it, _)| !it.is_absolute());
        let begin = relative.and_then(|(relative, _)| {
            let points = viewpoints.iter().flat_map(|viewpoint| {
                rows(viewpoint.mounts().as_bytes())
                    .filter(|row| !self.device.is_empty() && row.device == self.device)
                    .map(|row| unescape_octal(&String::from_utf8_lossy(row.mount_point)))
            });
            let known = self.known.iter().cloned().chain(points);
            let mut above = known.flat_map(|folder| {
                let above = folder.ancestors().skip(1).take(FOLDERS_ABOVE);
                above.map(Path::to_path_buf).collect::<Vec<_>>()
            });
            above.find(|above| {
                let folder = above.join(relative);
                viewpoints.iter().any(|it| it.path(&folder).is_dir())
            })
        });
        let full = |folder: &PathBuf| match &begin {
            _ if folder.is_absolute() => Some(folder.clone()),
            begin => Some(begin.as_ref()?.join(folder)),
        };
        let folders = self.folders.iter();
        folders
            .filter_map(|(folder, is_upper)| Some((full(folder)?, *is_upper)))
            .collect()
    }
}

/// The folders that the options of an overlay name in full.
fn absolute_folders(row: &MountRow<'_>) -> Vec<PathBuf> {
    let options = std::str::from_utf8(row.super_options.unwrap_or_default());
    let options = options.unwrap_or_default().split(',');
    let named = options.filter_map(|option| option.split_once('='));
    let folders = named.flat_map(|(name, folders)| match name {
        "lowerdir" => folders.split(':').collect(),
        "upperdir" | "workdir" | "lowerdir+" => vec![folders],
        _ => Vec::new(),
    });
    let folders = folders.filter(|folder| folder.starts_with('/'));
    folders.map(unescape_octal).collect()
}

/// A file in a layer that can be the wanted one.
struct Candidate {
    file: File,
    folder: PathBuf,
    is_upper: bool,
    /// Its size, times and mode are those of the wanted file.
    is_alike: bool,
}

struct Search<'a> {
    wanted: Metadata,
    viewpoints: &'a [Viewpoint],
    is_on_overlay: &'a dyn Fn(&File) -> bool,
    opened: usize,
    /// The files on overlays that were looked below, by device and inode.
    seen: Vec<(u64, u64)>,
    candidates: Vec<Candidate>,
}

impl<'a> Search<'a> {
    fn new(
        wanted: &File,
        viewpoints: &'a [Viewpoint],
        is_on_overlay: &'a dyn Fn(&File) -> bool,
    ) -> Option<Self> {
        let wanted = wanted.metadata().ok()?;
        Some(Self {
            seen: vec![(wanted.dev(), wanted.ino())],
            wanted,
            viewpoints,
            is_on_overlay,
            opened: 0,
            candidates: Vec::new(),
        })
    }

    /// Collects the files that the layers have in the place of the wanted one.
    /// `is_upper` is told for the layers of an overlay that is a layer itself: what
    /// counts is where the programs that use the outermost one write.
    fn look_below(&mut self, layers: &Layers, is_upper: Option<bool>, depth: usize) {
        for (folder, takes_changes) in layers.full_folders(self.viewpoints) {
            let is_upper = is_upper.unwrap_or(takes_changes);
            for viewpoint in self.viewpoints {
                if self.opened >= MOST_OPENED {
                    return;
                }
                self.opened += 1;
                let folder = viewpoint.path(&folder);
                let Ok(file) = open_object(&folder.join(&layers.inside)) else {
                    continue;
                };
                let Ok(facts) = file.metadata() else {
                    continue;
                };
                let id = (facts.dev(), facts.ino());
                if facts.len() != self.wanted.len() || self.seen.contains(&id) {
                    continue;
                }
                self.seen.push(id);
                if !(self.is_on_overlay)(&file) {
                    let is_alike = looks_like(&facts, &self.wanted);
                    self.candidates.push(Candidate {
                        file,
                        folder,
                        is_upper,
                        is_alike,
                    });
                } else if let Some(depth) = depth.checked_sub(1)
                    && let Some(deeper) = Layers::of(&file, viewpoint.mounts())
                {
                    self.look_below(&deeper, Some(is_upper), depth);
                }
            }
        }
    }

    /// The first candidate that the kernel has as the same file as the wanted one.
    fn first_same(
        mut self,
        trusted: &mut BTreeSet<PathBuf>,
        is_same: impl Fn(&File) -> bool,
    ) -> Option<Candidate> {
        self.candidates.sort_by_key(|it| !it.is_alike);
        let candidates = self.candidates.into_iter().take(MOST_ASKED);
        let mut same = candidates
            .filter(|it| it.is_alike && trusted.contains(&it.folder) || is_same(&it.file));
        let found = same.next()?;
        trusted.insert(found.folder.clone());
        Some(found)
    }
}

fn looks_like(one: &Metadata, other: &Metadata) -> bool {
    let facts = |it: &Metadata| {
        let times = (it.mtime(), it.mtime_nsec(), it.ctime(), it.ctime_nsec());
        (it.len(), it.mode(), times)
    };
    facts(one) == facts(other)
}

/// Holds the root file system open as it is without the mounts on top. An overlay
/// can lie on its own layer, as with a system extension for `/usr` or in a test
/// guest, and then no path leads to that layer. It takes a right that a capture
/// gives up once its hooks are set, so whoever chooses the way calls this first.
pub(crate) fn hold_root_without_mounts() {
    if links_can_be_unsafe() {
        root_without_mounts();
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "open_tree has no function in libc"
)]
fn root_without_mounts() -> Option<&'static File> {
    static ROOT: OnceLock<Option<File>> = OnceLock::new();
    let root = ROOT.get_or_init(|| {
        let flags = libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC;
        // SAFETY: a string that ends with NUL and plain numbers.
        let root =
            unsafe { libc::syscall(libc::SYS_open_tree, libc::AT_FDCWD, c"/".as_ptr(), flags) };
        // SAFETY: a fresh descriptor that nobody else owns.
        (root >= 0).then(|| unsafe { File::from_raw_fd(root as i32) })
    });
    root.as_ref()
}

/// Why links are not used: a text for the report, without a path.
pub(super) const OUT_OF_REACH: &str = "a library is on an overlay, its file in the layers below cannot be found from here, and this \
     kernel can crash when a uprobe-multi hook on an overlay is removed";

/// Whether links can be set on the code that is or will be in use. It asks for each
/// file what a hook would ask, and is for a capture that has to choose its way
/// before the libraries are known.
#[derive(Default)]
pub(crate) struct LinkCheck {
    seen: BTreeSet<(u64, u64)>,
    trusted: BTreeSet<PathBuf>,
    namespaces: BTreeMap<PathBuf, usize>,
}

impl LinkCheck {
    /// Programs of one container have much code in common.
    const MOST_OF_ONE_CONTAINER: usize = 8;

    /// The files that a running process has code of.
    pub(crate) fn process(&mut self, pid: u32) -> Result<(), String> {
        if !links_can_be_unsafe() {
            return Ok(());
        }
        let Some(namespace) = mount_namespace(&pid.to_string()) else {
            return Ok(());
        };
        let known = self.namespaces.entry(namespace).or_default();
        *known += 1;
        let maps = std::fs::read(format!("/proc/{pid}/maps")).unwrap_or_default();
        let mounts = std::fs::read(format!("/proc/{pid}/mountinfo")).unwrap_or_default();
        if *known > Self::MOST_OF_ONE_CONTAINER {
            return Ok(());
        }
        let mounts = String::from_utf8_lossy(&mounts);
        let maps = String::from_utf8_lossy(&maps);
        let code: BTreeSet<_> = maps
            .lines()
            .filter(|line| line.split(' ').nth(1).is_some_and(|it| it.contains('x')))
            .filter_map(|line| Some(&line[line.find('/')?..]))
            .collect();
        for path in code {
            let path = Path::new(&format!("/proc/{pid}/root")).join(&path[1..]);
            // One that is gone or has ended says nothing.
            if let Ok(file) = open_object(&path) {
                self.file(&file, Some((&mounts, pid)))?;
            }
        }
        Ok(())
    }

    /// `opened` is the table of mounts that the file was opened with, and whose it is.
    pub(crate) fn file(&mut self, file: &File, opened: Option<(&str, u32)>) -> Result<(), String> {
        let is_unsafe = links_can_be_unsafe()
            && scopekit_uprobe_multi::is_unsafe_to_link(&fd_path(file)).unwrap_or(false);
        let Some(facts) = is_unsafe.then(|| file.metadata().ok()).flatten() else {
            return Ok(());
        };
        if !self.seen.insert((facts.dev(), facts.ino())) {
            return Ok(());
        }
        let below = BelowOverlay::default();
        if let Some((mounts, process)) = opened {
            below.note_mounts(file, mounts, Some(process));
        }
        match below.search(file, &mut self.trusted) {
            Some(_) => Ok(()),
            None => Err(OUT_OF_REACH.into()),
        }
    }
}

#[cfg(test)]
#[path = "below_overlay_tests.rs"]
mod tests;

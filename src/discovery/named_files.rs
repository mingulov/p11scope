//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The files the user names (`--module`, `--exclude-module`,
//! `--prearm-module`, `--manifest`): the one place that says where a named
//! path leads and whether a file is the named one, what the scans saw of
//! it, and what to say when no process uses it.
//!
//! A file is a named one when `fstat` of both, opened here, gives the same
//! numbers. A path is looked at anew each time: an update can put another
//! file there.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{File, Metadata};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::discovery::elf_needed::read_elf_needed;
use crate::render::escape_controls;
use scopekit_procfs::maps::MapEntry;

/// Where a container that shares the host's pid namespace finds the
/// host's files.
const HOST_ROOT: &str = "/proc/1/root";
/// Files of the same name kept for one input.
const KEPT_IN_USE: usize = 16;
/// Files of the same name one line names.
const NAMED_IN_USE: usize = 2;

/// Where one named path leads.
pub(crate) enum Lead {
    /// A regular file, held, and the path its symlinks end at.
    File { file: File, path: PathBuf },
    /// There is no such file, here or on the host.
    Missing,
    /// It is not here, and it cannot be looked up on the host.
    Unfollowed,
}

/// Follows `input` as this process sees it, then as the host does.
pub(crate) fn follow(input: &Path) -> Lead {
    #[cfg(not(test))]
    let host_root = PathBuf::from(HOST_ROOT);
    #[cfg(test)]
    let host_root = host_root::of_this_test().unwrap_or_else(|| PathBuf::from(HOST_ROOT));
    follow_from(input, &host_root)
}

/// A test that runs without privileges cannot open the host's root; it names
/// one here.
#[cfg(test)]
pub(crate) mod host_root {
    use std::{cell::RefCell, path::PathBuf};

    thread_local! {
        static ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    pub(super) fn of_this_test() -> Option<PathBuf> {
        ROOT.with_borrow(Clone::clone)
    }

    pub(crate) fn set(root: impl Into<PathBuf>) {
        ROOT.set(Some(root.into()));
    }
}

/// [`follow`] with the host's root given.
fn follow_from(input: &Path, host_root: &Path) -> Lead {
    let pin = |path: &Path, flags: i32| {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | flags)
            .open(path)
    };
    let here = pin(input, 0);
    let unfound = match here {
        Ok(file) if file.metadata().is_ok_and(|meta| meta.is_file()) => {
            let path = fd_path(&file).unwrap_or_else(|| input.to_path_buf());
            return Lead::File { file, path };
        }
        Ok(_) => true,
        Err(error) => matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ),
    };
    // A relative path means this process's folder; the host has no such.
    if !input.is_absolute() {
        return if unfound {
            Lead::Missing
        } else {
            Lead::Unfollowed
        };
    }
    let Ok(root) = pin(host_root, libc::O_DIRECTORY) else {
        return Lead::Unfollowed;
    };
    // Symlinks, absolute ones too, stay inside the host's root.
    match scopekit_heldfile::rooted::pin_rooted_regular(&root, input) {
        Ok(file) => {
            let path = fd_path(&file)
                .and_then(|path| under_root(&path, &fd_path(&root)?))
                .unwrap_or_else(|| input.to_path_buf());
            Lead::File { file, path }
        }
        Err(error) if unfound && error.resolution_errno() == Some(libc::ENOENT) => Lead::Missing,
        Err(_) => Lead::Unfollowed,
    }
}

fn fd_path(file: &File) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
}

/// `path` as a process whose root is `root` would write it.
fn under_root(path: &Path, root: &Path) -> Option<PathBuf> {
    Some(Path::new("/").join(path.strip_prefix(root).ok()?))
}

/// The numbers of `fstat` of the file that `input` leads to, if they are
/// those in `meta`.
pub(crate) fn same_file(input: &Path, meta: &Metadata) -> Option<(u64, u64)> {
    let (device, inode, _) = identity(input)?;
    ((device, inode) == (meta.dev(), meta.ino())).then_some((device, inode))
}

fn is_path(input: &Path) -> bool {
    input.as_os_str().as_bytes().contains(&b'/')
}

/// The `--exclude-module` inputs, looked at once. A full path is one file,
/// wherever its path is seen: the same path in another container is another
/// file. A bare name is every file with this name or ELF soname.
pub(crate) struct Excludes {
    files: Vec<(PathBuf, (u64, u64))>,
    names: Vec<PathBuf>,
}

impl Excludes {
    pub(crate) fn look(inputs: &[PathBuf]) -> Self {
        let (paths, names): (Vec<&PathBuf>, _) = inputs.iter().partition(|one| is_path(one));
        let files = paths.into_iter().filter_map(|input| {
            let (device, inode, _) = identity(input)?;
            Some((input.clone(), (device, inode)))
        });
        Self {
            files: files.collect(),
            names: names.into_iter().cloned().collect(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty() && self.names.is_empty()
    }

    /// The input that excludes this opened file, seen as `path`. The soname
    /// is compared and dropped, never published.
    pub(crate) fn find(&self, path: &Path, file: &File) -> Option<PathBuf> {
        if let Ok(meta) = file.metadata() {
            let numbers = (meta.dev(), meta.ino());
            if let Some((input, _)) = self.files.iter().find(|(_, one)| *one == numbers) {
                return Some(input.clone());
            }
        }
        if self.names.is_empty() {
            return None;
        }
        let named = |name: &[u8]| {
            let mut names = self.names.iter();
            names.find(|input| input.as_os_str().as_bytes() == name)
        };
        let by_name = path.file_name().and_then(|name| named(name.as_bytes()));
        let found = by_name.or_else(|| {
            let mut charge = 0u64;
            named(&read_elf_needed(file, &mut charge, 0).ok()?.soname?)
        });
        found.cloned()
    }
}

/// `(device, inode, size)` of the file the input leads to.
pub(crate) fn identity(input: &Path) -> Option<(u64, u64, u64)> {
    let Lead::File { file, .. } = follow(input) else {
        return None;
    };
    let meta = file.metadata().ok()?;
    Some((meta.dev(), meta.ino(), meta.len()))
}

/// The file names the input is known by: its own, and that of the file it
/// leads to.
pub(crate) fn names(input: &Path) -> Vec<OsString> {
    let led = match follow(input) {
        Lead::File { path, .. } => path.file_name().map(OsString::from),
        Lead::Missing | Lead::Unfollowed => None,
    };
    let mut names: Vec<OsString> = input.file_name().map(OsString::from).into_iter().collect();
    names.extend(led.filter(|name| !names.contains(name)));
    names
}

/// Which mapped files may be the inputs, by the name or the number that maps
/// show: enough to put a process first, not to say that it has the file.
#[derive(Debug, Default)]
pub(crate) struct Likely {
    names: Vec<OsString>,
    inodes: Vec<u64>,
}

impl Likely {
    pub(crate) fn look(inputs: &[PathBuf]) -> Self {
        Self {
            names: inputs.iter().flat_map(|input| names(input)).collect(),
            inodes: (inputs.iter())
                .filter_map(|input| Some(identity(input)?.1))
                .collect(),
        }
    }

    pub(crate) fn is_mapped_in(&self, entries: &[MapEntry]) -> bool {
        entries
            .iter()
            .filter(|entry| entry.inode != 0)
            .any(|entry| {
                let path = entry.raw_path.as_deref().unwrap_or_default();
                let name = path.rsplit(|byte| *byte == b'/').next();
                self.inodes.contains(&entry.inode)
                    || (self.names.iter()).any(|named| Some(named.as_bytes()) == name)
            })
    }
}

/// The input's file, readable. The error is that of the open made here.
pub(crate) fn open(input: &Path) -> Result<File, String> {
    let error = match scopekit_heldfile::open_object(input) {
        Ok(file) => return Ok(file),
        Err(error) => error.to_string(),
    };
    match follow(input) {
        Lead::File { file, .. } => {
            scopekit_heldfile::rooted::reopen_pinned_regular(&file).map_err(|_| error)
        }
        Lead::Missing | Lead::Unfollowed => Err(error),
    }
}

#[derive(Debug, Default)]
struct Seen {
    /// Inputs that some process was seen to use.
    used: BTreeSet<PathBuf>,
    /// Per input: mapped files of the same name, each with the name of
    /// one process that had it.
    same_name: BTreeMap<PathBuf, BTreeMap<PathBuf, String>>,
}

/// What the scans of one capture saw of its named files. Clones
/// share the record, so a scan on another thread adds to it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sightings(Arc<Mutex<Seen>>);

impl Sightings {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Some process has the input's file: watched or, when excluded, left
    /// alone.
    pub(crate) fn used(&self, input: &Path) {
        self.seen().used.insert(input.to_path_buf());
    }

    /// Whether some process was seen to use the input.
    pub(crate) fn was_used(&self, input: &Path) -> bool {
        self.seen().used.contains(input)
    }

    /// `pid` has `mapped`, a file of the input's name that is not it.
    pub(crate) fn same_name(&self, input: &Path, mapped: &Path, pid: u32) {
        let mut seen = self.seen();
        let files = seen.same_name.entry(input.to_path_buf()).or_default();
        if files.len() >= KEPT_IN_USE || files.contains_key(mapped) {
            return;
        }
        let process = scopekit_procfs::task_text::read_comm(pid);
        files.insert(
            mapped.to_path_buf(),
            process.unwrap_or_else(|| format!("pid {pid}")),
        );
    }

    /// The inputs no process was seen to have mapped, in the order given.
    pub(crate) fn unused(&self, inputs: &[PathBuf]) -> Vec<Unused> {
        let mut unused: Vec<Unused> = {
            let seen = self.seen();
            let unused = inputs.iter().filter(|input| !seen.used.contains(*input));
            unused
                .map(|input| {
                    let in_use = seen.same_name.get(input).into_iter().flatten();
                    Unused {
                        input: input.clone(),
                        lead: Lead::Missing,
                        in_use: in_use.map(|(p, n)| (p.clone(), n.clone())).collect(),
                    }
                })
                .collect()
        };
        // Followed after the record is free: scans on other threads wait for it.
        for one in &mut unused {
            one.lead = follow(&one.input);
        }
        unused
    }
}

/// One input no process uses, and what is known about why.
pub(crate) struct Unused {
    pub(crate) input: PathBuf,
    lead: Lead,
    in_use: Vec<(PathBuf, String)>,
}

/// Some processes may not have been read, and others are outside the scope.
const NOBODY: &str = "no process that p11scope read";

fn shown(path: &Path) -> String {
    escape_controls(&path.display().to_string()).into_owned()
}

impl Unused {
    fn about_path(&self) -> String {
        match &self.lead {
            Lead::File { path, .. } if *path != self.input => {
                format!(" (it leads to {})", shown(path))
            }
            Lead::File { .. } => String::new(),
            Lead::Missing => " (there is no such file)".into(),
            Lead::Unfollowed => " (p11scope cannot follow this path from here)".into(),
        }
    }

    fn in_use_text(&self) -> String {
        if self.in_use.is_empty() {
            return String::new();
        }
        let named: Vec<String> = self
            .in_use
            .iter()
            .take(NAMED_IN_USE)
            .map(|(path, name)| format!("{} ({})", shown(path), escape_controls(name)))
            .collect();
        let more = match self.in_use.len().saturating_sub(NAMED_IN_USE) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        format!("; in use is {}{more}", named.join(" and "))
    }

    /// The stderr line while the capture goes on.
    pub(crate) fn waiting_line(&self) -> String {
        format!(
            "p11scope: --module {}: {NOBODY} uses this file yet{}; waiting{}",
            shown(&self.input),
            self.about_path(),
            self.in_use_text()
        )
    }

    /// The summary's line at the end.
    pub(crate) fn summary_line(&self) -> String {
        format!(
            "--module {}: {NOBODY} used this file{}{}",
            shown(&self.input),
            self.about_path(),
            self.in_use_text()
        )
    }
}

/// The `--module` inputs that no process was seen to use and that lead to
/// none of the listed files, each a path as mapped and an inode number. A
/// path as mapped counts by itself; an inode number counts only with the
/// path the input leads to, because it repeats between file systems.
/// What a listed module offers the inode tiebreak of [`unmatched`]: a
/// recorded inode number, or an identity answering from its pin.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ListedFile {
    Ino(u64),
    Identity(Option<crate::discovery::identity::KernelFileIdentity>),
}

impl ListedFile {
    fn ino_matches(&self, ino: u64) -> bool {
        match self {
            Self::Ino(number) => *number == ino,
            Self::Identity(identity) => identity.is_some_and(|identity| identity.same_pin_ino(ino)),
        }
    }
}

pub(crate) fn unmatched<'a>(
    sightings: &Sightings,
    inputs: &[PathBuf],
    listed: impl Iterator<Item = (&'a str, ListedFile)> + Clone,
) -> Vec<String> {
    let mut unmatched = Vec::new();
    for input in inputs {
        if sightings.was_used(input) {
            continue;
        }
        let spelled = input.display().to_string();
        let leads = match follow(input) {
            Lead::File { file, path } => file.metadata().ok().map(|meta| (path, meta.ino())),
            Lead::Missing | Lead::Unfollowed => None,
        };
        let found = listed.clone().any(|(path, file)| {
            let was = scopekit_procfs::maps::deleted_name_str(path).unwrap_or(path);
            crate::discovery::identity::target_paths_equal(&spelled, path)
                || crate::discovery::identity::target_paths_equal(&spelled, was)
                || leads
                    .as_ref()
                    .is_some_and(|(led, number)| led == Path::new(was) && file.ino_matches(*number))
        });
        if !found {
            unmatched.push(spelled);
        }
    }
    unmatched
}

/// `(input, summary line)` for each input of `unmatched`, the ones no
/// mapped file matched, that no scan saw either.
pub(crate) fn summary_notes(
    sightings: &Sightings,
    inputs: &[PathBuf],
    unmatched: &[String],
) -> Vec<(String, String)> {
    let left: Vec<PathBuf> = inputs
        .iter()
        .filter(|input| unmatched.contains(&input.display().to_string()))
        .cloned()
        .collect();
    let unused = sightings.unused(&left);
    unused
        .iter()
        .map(|one| (one.input.display().to_string(), one.summary_line()))
        .collect()
}

/// The inputs of `unmatched` that no first line of the summary names.
pub(crate) fn not_named(unmatched: &[String], notes: &[(String, String)]) -> Vec<String> {
    let named = |input: &&String| notes.iter().all(|(noted, _)| noted != *input);
    unmatched.iter().filter(named).cloned().collect()
}

/// What to do about key tracking when none of the inputs was used.
pub(crate) fn next_step(unused: &[Unused]) -> String {
    let next = match unused.iter().find_map(|one| one.in_use.first()) {
        Some((path, _)) => format!("run again with --module {}", shown(path)),
        None => "check the path (`p11scope inspect --system` lists the files in use)".into(),
    };
    format!("{NOBODY} used the --module file, next: {next}")
}

#[cfg(test)]
#[path = "named_files_tests.rs"]
mod tests;

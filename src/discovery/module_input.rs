//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `--module` inputs, for every capture command: the file each one
//! leads to, what the scans saw of it, and what to say when no process
//! uses it.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::render::escape_controls;

/// Where a container that shares the host's pid namespace finds the
/// host's files.
const HOST_ROOT: &str = "/proc/1/root";
/// Files of the same name kept for one input.
const KEPT_IN_USE: usize = 16;
/// Files of the same name one line names.
const NAMED_IN_USE: usize = 2;

/// Where one `--module` input leads.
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
    follow_from(input, Path::new(HOST_ROOT))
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
    /// Inputs that some scanned process had mapped.
    used: BTreeSet<PathBuf>,
    /// Per input: mapped files of the same name, each with the name of
    /// one process that had it.
    same_name: BTreeMap<PathBuf, BTreeMap<PathBuf, String>>,
    /// Some process was not looked at.
    partial: bool,
}

/// What the scans of one capture saw of its `--module` inputs. Clones
/// share the record, so a scan on another thread adds to it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sightings(Arc<Mutex<Seen>>);

impl Sightings {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Some process has the input mapped.
    pub(crate) fn used(&self, input: &Path) {
        self.seen().used.insert(input.to_path_buf());
    }

    /// Some process was not looked at, so "no process" is not proven.
    pub(crate) fn partial(&self) {
        self.seen().partial = true;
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
        let unused: Vec<(PathBuf, Vec<(PathBuf, String)>, bool)> = {
            let seen = self.seen();
            inputs
                .iter()
                .filter(|input| !seen.used.contains(*input))
                .map(|input| {
                    let in_use = seen.same_name.get(input).into_iter().flatten();
                    let in_use = in_use.map(|(path, name)| (path.clone(), name.clone()));
                    (input.clone(), in_use.collect(), seen.partial)
                })
                .collect()
        };
        unused
            .into_iter()
            .map(|(input, in_use, partial)| {
                let lead = follow(&input);
                Unused {
                    input,
                    lead,
                    in_use,
                    partial,
                }
            })
            .collect()
    }
}

/// One input no process uses, and what is known about why.
pub(crate) struct Unused {
    pub(crate) input: PathBuf,
    lead: Lead,
    in_use: Vec<(PathBuf, String)>,
    partial: bool,
}

fn shown(path: &Path) -> String {
    escape_controls(&path.display().to_string()).into_owned()
}

impl Unused {
    fn who(&self) -> &'static str {
        if self.partial {
            "no process that p11scope read"
        } else {
            "no process"
        }
    }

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
            "p11scope: --module {}: {} uses this file yet{}; waiting{}",
            shown(&self.input),
            self.who(),
            self.about_path(),
            self.in_use_text()
        )
    }

    /// The summary's line at the end.
    pub(crate) fn summary_line(&self) -> String {
        format!(
            "--module {}: {} used this file{}{}",
            shown(&self.input),
            self.who(),
            self.about_path(),
            self.in_use_text()
        )
    }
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
    match unused.iter().find_map(|one| one.in_use.first()) {
        Some((path, _)) => format!(
            "no process used the --module file, next: run again with --module {}",
            shown(path)
        ),
        None => "no process used the --module file, next: check the path \
                 (`p11scope inspect --system` lists the files in use)"
            .into(),
    }
}

#[cfg(test)]
#[path = "module_input_tests.rs"]
mod tests;

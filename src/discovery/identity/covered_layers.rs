//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The layers that no path leads to, because their own overlay lies on them, as with
//! a system extension for `/usr` or in a test guest.
//!
//! A clone of the mount that holds the layer shows it, where that mount can be named.
//! It cannot where the overlay lies on the root of that mount, as with a `/usr` of its
//! own. Then a thread makes itself a copy of the table of mounts, takes the overlay off
//! in it, opens the layer and ends, and the copy with it. That must never reach the
//! mounts of the system: nothing is taken off before the copy is known to be another
//! one that passes nothing on, and what the overlay lies on is seen to be private as
//! well. In doubt the layer stays out of reach.
//!
//! This looks once: at the start where links are unsafe, when the first library on
//! an overlay is met anywhere else, which can be in the middle of a capture. It takes
//! a right that a capture gives up when its hooks are set. An overlay that is put on
//! its own layer later is out of reach.

use super::*;
use scopekit_procfs::fdinfo::fdinfo_mnt_id_text;
use scopekit_procfs::mountinfo::{MountRow, rows, unescape_octal};
use std::fs::File;
use std::io;
use std::os::fd::FromRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::{Mutex, OnceLock, PoisonError};

/// So many overlays on one place are looked below.
const MOST_COVERS: usize = 4;

/// A layer, opened on the mount below its overlay.
pub(super) struct Layer {
    /// As its overlay names it.
    pub(super) folder: PathBuf,
    pub(super) opened: File,
    /// Where it is on its mount, from the root of that.
    pub(super) place: PathBuf,
    /// The table of mounts with that one alone, at `/`. No other table has it as it is
    /// here, and it can be an overlay with layers of its own.
    pub(super) mount: String,
    /// The mountpoint of the overlay this layer was taken off from.
    pub(super) cover: PathBuf,
}

impl Layer {
    /// `table` has the mount `on` that the folder was `opened` on, `path` is where,
    /// `cover` is the mountpoint of the overlay taken off.
    fn new(
        table: &[u8],
        on: &[u8],
        folder: &Path,
        cover: &Path,
        path: &Path,
        opened: File,
    ) -> Option<Self> {
        let on = rows(table).find(|row| row.mount_id == on)?;
        Some(Self {
            folder: folder.to_owned(),
            opened,
            place: Path::new("/").join(path.strip_prefix(mount_point(&on)).ok()?),
            mount: table_of_one(&on, "/"),
            cover: cover.to_owned(),
        })
    }

    /// The same layer on its own open file, for one search: the shared
    /// layers can be closed under it. `None` when the file cannot be
    /// duplicated; that viewpoint is skipped for this search.
    fn dup(&self) -> Option<Self> {
        Some(Self {
            folder: self.folder.clone(),
            opened: self.opened.try_clone().ok()?,
            place: self.place.clone(),
            mount: self.mount.clone(),
            cover: self.cover.clone(),
        })
    }
}

static LAYERS: OnceLock<Mutex<Vec<Layer>>> = OnceLock::new();

/// The layers, each on its own open file for one search.
pub(super) fn covered_layers() -> Vec<Layer> {
    let layers = LAYERS.get_or_init(|| Mutex::new(open_covered_layers(|| ())));
    layers
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter_map(Layer::dup)
        .collect()
}

/// Close every layer whose overlay is gone: no overlay is mounted where its
/// cover was. Runs once per pass from the capture loops; reads no mount table.
pub(crate) fn prune_covered_layers() {
    let Some(layers) = LAYERS.get() else {
        return;
    };
    let mut layers = layers.lock().unwrap_or_else(PoisonError::into_inner);
    prune_layers(&mut layers, cover_is_mounted);
}

fn prune_layers(layers: &mut Vec<Layer>, is_live: impl Fn(&Path) -> bool) {
    layers.retain(|layer| is_live(&layer.cover));
}

/// Whether an overlay is still mounted at `cover`: its file system answers as
/// one. A path that is gone, or another file system there, says its overlay
/// left; any other error keeps the layer, as before.
fn cover_is_mounted(cover: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(path) = std::ffi::CString::new(cover.as_os_str().as_bytes()) else {
        return true;
    };
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: a NUL-terminated path that lives through the call; statfs only reads.
    if unsafe { libc::statfs(path.as_ptr(), fs.as_mut_ptr()) } != 0 {
        return !matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOENT | libc::ENOTDIR)
        );
    }
    // SAFETY: statfs answered zero, so it filled the structure.
    unsafe { fs.assume_init() }.f_type as u64 == OVERLAYFS_SUPER_MAGIC
}

/// `in_the_copy` runs while a copy without the overlays is there.
fn open_covered_layers(in_the_copy: fn()) -> Vec<Layer> {
    let table = std::fs::read("/proc/self/mountinfo").unwrap_or_default();
    let mut opened = Vec::new();
    let mut rest = Vec::new();
    for row in rows(&table).filter(|row| row.fstype == b"overlay") {
        for folder in absolute_folders(&row) {
            if open_folder(&folder).is_ok_and(|it| is_on_mount(&it, row.mount_id)) {
                match open_in_a_clone(&table, &row, &folder) {
                    Some(layer) => opened.push(layer),
                    None => rest.push(folder),
                }
            }
        }
    }
    if !rest.is_empty() {
        let look = crate::threads::builder().name("p11scope-layers".into());
        let look = look.spawn(move || open_in_a_copy(&rest, in_the_copy));
        let found = look.map(|look| look.join().ok().and_then(Result::ok));
        opened.extend(found.ok().flatten().unwrap_or_default());
    }
    opened
}

/// The folders that the options of an overlay name in full.
pub(super) fn absolute_folders(row: &MountRow<'_>) -> Vec<PathBuf> {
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

/// A table with this mount alone, as if it was mounted `at`, which is escaped.
pub(super) fn table_of_one(row: &MountRow<'_>, at: &str) -> String {
    let text = String::from_utf8_lossy;
    let (device, fstype) = (text(row.device), text(row.fstype));
    let options = text(row.super_options.unwrap_or_default());
    format!("1 1 {device} / {at} rw - {fstype} none {options}\n")
}

fn mount_point(row: &MountRow<'_>) -> PathBuf {
    unescape_octal(&String::from_utf8_lossy(row.mount_point))
}

/// Only a place to begin at: nothing is read, and no device is woken up.
fn open_folder(folder: &Path) -> io::Result<File> {
    let mut how = std::fs::OpenOptions::new();
    let how = how.read(true);
    how.custom_flags(libc::O_DIRECTORY | libc::O_PATH)
        .open(folder)
}

/// By its number, which names one mount and no other.
fn is_on_mount(file: &File, mount: &[u8]) -> bool {
    let own = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()));
    own.is_ok_and(|own| fdinfo_mnt_id_text(&own).is_ok_and(|it| it.trim().as_bytes() == mount))
}

/// The mount below the overlay `cover`, without what is mounted on it. Changes nothing
/// anywhere: the clone lies on no mount, nothing is put on it or taken off it, and only
/// that is what the kernel passes on to other copies.
#[allow(
    clippy::disallowed_methods,
    reason = "open_tree has no function in libc"
)]
fn open_in_a_clone(table: &[u8], cover: &MountRow<'_>, folder: &Path) -> Option<Layer> {
    let below = rows(table).find(|row| row.mount_id == cover.parent_id)?;
    let place = mount_point(&below);
    // An overlay can name its layer by a link, as `/lib`.
    let path = folder.canonicalize().ok()?;
    let inside = path.strip_prefix(&place).ok()?;
    let root = open_folder(&place).ok()?;
    if !is_on_mount(&root, below.mount_id) {
        return None;
    }
    let flags = libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC | libc::AT_EMPTY_PATH as u32;
    // SAFETY: an open descriptor, a string that ends with NUL and a plain number.
    let clone =
        unsafe { libc::syscall(libc::SYS_open_tree, root.as_raw_fd(), c"".as_ptr(), flags) };
    if clone < 0 {
        return None;
    }
    // SAFETY: a fresh descriptor that nobody else owns.
    let clone = unsafe { File::from_raw_fd(clone as i32) };
    let opened = open_folder(&below_overlay::fd_path(&clone).join(inside)).ok()?;
    Layer::new(
        table,
        below.mount_id,
        folder,
        &mount_point(cover),
        &path,
        opened,
    )
}

/// Whether nobody else loses the mount `row` of `table` when it is taken off.
///
/// The kernel takes it off every copy of the mount it lies on, its parent, whatever is
/// told about itself. A process sees no parent above its own root, for example after
/// `chroot`. What is not seen counts as passed on, and the root itself stays.
fn is_ours_alone(table: &[u8], row: &MountRow<'_>) -> bool {
    let parent = rows(table).find(|other| other.mount_id == row.parent_id);
    parent.is_some_and(|parent| !parent.is_shared)
        && mount_point(row) != Path::new("/")
        && !rows(table).any(|row| row.is_shared)
}

/// For a thread of its own, which has the copy until it ends.
fn open_in_a_copy(folders: &[PathBuf], in_the_copy: fn()) -> io::Result<Vec<Layer>> {
    let done = |result: libc::c_int| match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    };
    let refuse = |why: &str| Err(io::Error::other(why.to_owned()));
    // SAFETY: takes a number.
    done(unsafe { libc::unshare(libc::CLONE_NEWNS) })?;
    let namespace = |whose: &str| std::fs::read_link(format!("/proc/{whose}/ns/mnt"));
    if namespace("thread-self")? == namespace("self")? {
        return refuse("not a copy");
    }
    // Until this is done, what is taken off here goes away for everybody.
    let (none, how) = (std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE);
    // SAFETY: a string that ends with NUL; the kernel reads no other one for this.
    done(unsafe { libc::mount(none, c"/".as_ptr(), none, how, none.cast()) })?;
    let read = || std::fs::read("/proc/thread-self/mountinfo");
    if rows(&read()?).any(|row| row.is_shared) {
        return refuse("the copy passes changes on");
    }
    let mut opened = Vec::new();
    for folder in folders {
        // One folder that cannot be opened ends only itself: the layers found
        // for the others are kept. A library below a folder that stays shut
        // keeps its out-of-reach report where it is looked for.
        for _ in 0..MOST_COVERS {
            let Ok(table) = read() else { break };
            let Ok(cover) = open_folder(folder) else {
                break;
            };
            let mut overlays = rows(&table).filter(|row| row.fstype == b"overlay");
            let Some(row) = overlays.find(|row| is_on_mount(&cover, row.mount_id)) else {
                break;
            };
            if !is_ours_alone(&table, &row) || !absolute_folders(&row).contains(folder) {
                break;
            }
            let Ok(place) = open_folder(&mount_point(&row)) else {
                break;
            };
            if !is_on_mount(&place, row.mount_id) {
                break;
            }
            // Through the open folder, so it is the mount with this number.
            let place = format!("/proc/thread-self/fd/{}\0", place.as_raw_fd());
            // SAFETY: a string that ends with NUL, which lives through the call.
            if done(unsafe { libc::umount2(place.as_ptr().cast(), libc::MNT_DETACH) }).is_err() {
                break;
            }
            let Ok(below) = open_folder(folder) else {
                break;
            };
            if !is_on_mount(&below, row.parent_id) {
                break;
            }
            let Ok(path) = folder.canonicalize() else {
                break;
            };
            opened.extend(Layer::new(
                &table,
                row.parent_id,
                folder,
                &mount_point(&row),
                &path,
                below,
            ));
        }
    }
    in_the_copy();
    Ok(opened)
}

#[cfg(test)]
#[path = "covered_layers_tests.rs"]
pub(super) mod tests;

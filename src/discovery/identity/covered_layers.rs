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
//! one that passes nothing on. In doubt the layer stays out of reach.
//!
//! This looks once, at the start: it takes a right that a capture gives up when its
//! hooks are set. An overlay that is put on its own layer later is out of reach.

use super::*;
use scopekit_procfs::fdinfo::fdinfo_mnt_id_text;
use scopekit_procfs::mountinfo::{MountRow, rows, unescape_octal};
use std::fs::File;
use std::io;
use std::os::fd::FromRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::OnceLock;

/// So many overlays on one place are looked below.
const MOST_COVERS: usize = 4;

type Layer = (PathBuf, File);

/// Each with the folder that its overlay names.
pub(super) fn covered_layers() -> &'static [Layer] {
    static LAYERS: OnceLock<Vec<Layer>> = OnceLock::new();
    LAYERS.get_or_init(|| open_covered_layers(|| ()))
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
                    Some(layer) => opened.push((folder, layer)),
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

/// The mount below the overlay `cover`, without what is mounted on it. Changes nothing.
#[allow(
    clippy::disallowed_methods,
    reason = "open_tree has no function in libc"
)]
fn open_in_a_clone(table: &[u8], cover: &MountRow<'_>, folder: &Path) -> Option<File> {
    let below = rows(table).find(|row| row.mount_id == cover.parent_id)?;
    let place = unescape_octal(&String::from_utf8_lossy(below.mount_point));
    let inside = folder.strip_prefix(&place).ok()?;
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
    open_folder(&below_overlay::fd_path(&clone).join(inside)).ok()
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
        for _ in 0..MOST_COVERS {
            let table = read()?;
            let cover = open_folder(folder)?;
            let mut overlays = rows(&table).filter(|row| row.fstype == b"overlay");
            let Some(row) = overlays.find(|row| is_on_mount(&cover, row.mount_id)) else {
                break;
            };
            if row.is_shared || !absolute_folders(&row).contains(folder) {
                break;
            }
            let place = unescape_octal(&String::from_utf8_lossy(row.mount_point));
            let place = open_folder(&place)?;
            if !is_on_mount(&place, row.mount_id) {
                break;
            }
            // Through the open folder, so it is the mount with this number.
            let place = format!("/proc/thread-self/fd/{}\0", place.as_raw_fd());
            // SAFETY: a string that ends with NUL, which lives through the call.
            done(unsafe { libc::umount2(place.as_ptr().cast(), libc::MNT_DETACH) })?;
            let below = open_folder(folder)?;
            if !is_on_mount(&below, row.parent_id) {
                break;
            }
            opened.push((folder.clone(), below));
        }
    }
    in_the_copy();
    Ok(opened)
}

#[cfg(test)]
#[path = "covered_layers_tests.rs"]
pub(super) mod tests;

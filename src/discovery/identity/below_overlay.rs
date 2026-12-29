//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The file below an overlay, for uprobe-multi hooks.
//!
//! A kernel before 6.12 looks the hooked file up again by its path when the hook
//! is removed. On an overlay that is another file after a change in the
//! container, and then the kernel can crash (`scopekit_uprobe_multi::closing`).
//! The kernel has the same hook when it is set through the path of the file in
//! its layer, and that path always leads to the same file. So the layers are
//! read from the table of mounts, and the kernel itself says which of the files
//! there is the one that is held open.

use super::*;
use scopekit_procfs::mountinfo::{
    lower_candidates_from_mountinfo, rows, upper_rooted_candidate_from_mountinfo,
};
use std::fs::File;
use std::os::fd::FromRawFd as _;
use std::sync::OnceLock;

/// An overlay can lie on another one, as with containers in a container.
const MAX_DEPTH: usize = 4;

/// Shared by the copies of a pin.
#[derive(Debug, Default)]
pub(super) struct BelowOverlay {
    /// Where the file can be, the topmost layer first.
    places: OnceLock<Vec<PathBuf>>,
    file: OnceLock<Option<Arc<File>>>,
}

impl BelowOverlay {
    /// `mounts` is the table that the file was opened with.
    pub(super) fn note_places(&self, file: &File, mounts: &str) {
        let _ = self.places.set(places(file, mounts));
    }

    /// The path to set a uprobe-multi hook through, for the file that `path`
    /// leads to: `path` itself where that is safe, or where nothing better is
    /// known. Then the hook is refused with the reason.
    pub(super) fn path_for_link(&self, file: &File, path: PathBuf) -> PathBuf {
        self.for_link(file).map_or(path, fd_path)
    }

    /// `file` as it is in its layer, if a link on `file` itself is not safe.
    pub(super) fn for_link(&self, file: &File) -> Option<&File> {
        crate::attach::host_btf::tell_whether_links_keep_their_file();
        if !scopekit_uprobe_multi::is_unsafe_to_link(&fd_path(file)).unwrap_or(false) {
            return None;
        }
        let below = self.file.get_or_init(|| {
            let known = self.places.get().map_or(&[][..], Vec::as_slice);
            find(file, known, MAX_DEPTH)
                .or_else(|| find(file, &places(file, &own_mounts()), MAX_DEPTH))
                .map(Arc::new)
        });
        below.as_deref()
    }
}

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn own_mounts() -> String {
    std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default()
}

/// Where the layers of the overlay would have `file`. The link of an opened file
/// shows its path in the mounts of the process that it was opened for.
fn places(file: &File, mounts: &str) -> Vec<PathBuf> {
    let Ok(merged) = std::fs::read_link(fd_path(file)) else {
        return Vec::new();
    };
    // A program goes on with its library after an update has removed the name.
    let merged = merged.to_string_lossy();
    let merged = Path::new(merged.strip_suffix(" (deleted)").unwrap_or(&merged));
    upper_rooted_candidate_from_mountinfo(mounts, merged)
        .map(|(_, upper)| upper)
        .into_iter()
        .chain(lower_candidates_from_mountinfo(mounts, merged))
        .collect()
}

/// Holds the root file system open as it is without the mounts on top. An overlay
/// can lie on its own layer, as with a system extension for `/usr` or in a test
/// guest, and then no path leads to that layer. It takes a right that a capture
/// gives up once its hooks are set, so whoever chooses the way calls this first.
pub(crate) fn hold_root_without_mounts() {
    crate::attach::host_btf::tell_whether_links_keep_their_file();
    if !scopekit_uprobe_multi::do_links_keep_their_file() {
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

/// The first of `places` that the kernel has as the same file as `wanted`. Who
/// mounted the overlay named the layers as seen from there, which mostly is the
/// host: so also as its first process sees them, and as they are without the
/// mounts on top.
fn find(wanted: &File, places: &[PathBuf], depth: usize) -> Option<File> {
    let size = wanted.metadata().ok()?.len();
    let seen_by_host = places
        .iter()
        .filter_map(|place| Some(Path::new("/proc/1/root").join(place.strip_prefix("/").ok()?)));
    let covered = places.iter().filter_map(|place| {
        Some(fd_path(root_without_mounts()?).join(place.strip_prefix("/").ok()?))
    });
    let places = places.iter().cloned().chain(seen_by_host).chain(covered);
    // A mount with very many layers names them from a folder that is not told.
    places
        .filter(|place| place.is_absolute())
        .find_map(|place| {
            let layer = open_object(&place).ok()?;
            if layer.metadata().ok()?.len() != size {
                return None;
            }
            if is_on(&layer, OVERLAYFS_SUPER_MAGIC).ok()? {
                let deeper = depth.checked_sub(1)?;
                return find(wanted, &self::places(&layer, &own_mounts()), deeper);
            }
            // The hook goes into the file of the layer, which is safe.
            let answer = scopekit_uprobe_multi::first_same_file(&[wanted, &layer], 1).ok()?;
            (answer == [0, 0]).then_some(layer)
        })
}

/// Why links are not used: a text for the report, without a path.
pub(super) const OVERLAY_OUT_OF_REACH: &str = "a library can be on an overlay whose files below cannot be reached from here, and this kernel \
     can crash when a uprobe-multi hook on an overlay is removed";

/// Whether the files of every overlay that process `pid` sees can be found from
/// here, by the topmost layer of each. For a capture that must choose its way
/// before it knows any file.
pub(crate) fn overlays_are_within_reach(pid: u32) -> Result<(), String> {
    let table = std::fs::read(format!("/proc/{pid}/mountinfo"))
        .map_err(|_| "the mounts of a watched process cannot be read".to_string())?;
    match are_within_reach(&table) {
        true => Ok(()),
        false => Err(OVERLAY_OUT_OF_REACH.into()),
    }
}

fn are_within_reach(table: &[u8]) -> bool {
    let text = String::from_utf8_lossy(table);
    let mut overlays = rows(table).filter(|row| row.fstype == b"overlay");
    overlays.all(|row| {
        let point =
            scopekit_procfs::mountinfo::unescape_octal(&String::from_utf8_lossy(row.mount_point));
        let top = upper_rooted_candidate_from_mountinfo(&text, &point)
            .map(|(root, _)| root)
            .or_else(|| {
                lower_candidates_from_mountinfo(&text, &point)
                    .into_iter()
                    .next()
            });
        top.is_some_and(|top| {
            let by_host = top
                .strip_prefix("/")
                .map(|it| Path::new("/proc/1/root").join(it));
            top.is_absolute() && (top.is_dir() || by_host.is_ok_and(|it| it.is_dir()))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overlay_at(point: &Path, options: &str) -> String {
        let point = point.display();
        format!("36 25 0:66 / {point} rw,relatime - overlay overlay rw,{options}\n")
    }

    #[test]
    fn a_file_is_looked_for_in_every_layer_also_when_its_name_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        let merged = dir.join("merged");
        std::fs::create_dir(&merged).unwrap();
        let library = merged.join("lib.so");
        std::fs::write(&library, b"library").unwrap();
        let file = File::open(&library).unwrap();
        let table = overlay_at(
            &merged,
            "lowerdir=/top:/base,upperdir=/changed,workdir=/work",
        );
        let want = ["/changed/lib.so", "/top/lib.so", "/base/lib.so"].map(PathBuf::from);
        assert_eq!(places(&file, &table), want);
        std::fs::remove_file(&library).unwrap();
        assert_eq!(places(&file, &table), want);
        // Not on an overlay as far as the table says.
        assert!(places(&file, "").is_empty());
    }

    #[test]
    fn layers_are_within_reach_when_their_folder_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let here = dir.path().display();
        let point = Path::new("/merged");
        let is_seen = |options: &str| are_within_reach(overlay_at(point, options).as_bytes());
        assert!(is_seen(&format!(
            "lowerdir=/no/such,upperdir={here},workdir={here}"
        )));
        assert!(is_seen(&format!("lowerdir={here}")));
        assert!(!is_seen("lowerdir=/no/such/layer"));
        assert!(
            !is_seen("lowerdir=l/AB:l/CD"),
            "told from an unknown folder"
        );
        assert!(are_within_reach(b"36 25 8:1 / / rw - ext4 /dev/sda1 rw\n"));
    }
}

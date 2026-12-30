//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The search with folders in the place of layers. What only the kernel can tell,
//! the callers give here; the scenes in guests ask the kernel.

use super::*;
use crate::discovery::identity::covered_layers::tests::Mounts;

/// A folder with a library "on the overlay" and the layers that a test makes.
struct Lab {
    _dir: tempfile::TempDir,
    root: PathBuf,
    library: File,
}

const BYTES: &[u8] = b"library";

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("merged")).unwrap();
        std::fs::write(root.join("merged/lib.so"), BYTES).unwrap();
        let library = File::open(root.join("merged/lib.so")).unwrap();
        Self {
            _dir: dir,
            root,
            library,
        }
    }

    fn layer(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let folder = self.root.join(name);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("lib.so"), bytes).unwrap();
        folder
    }

    /// The overlay row for the library; `@` is the folder of the lab.
    fn table(&self, options: &str) -> String {
        let root = self.root.display().to_string();
        let mount =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", self.library.as_raw_fd()));
        let mount = fdinfo_mnt_id_text(&mount.unwrap())
            .unwrap()
            .trim()
            .to_owned();
        let options = options.replace('@', &root);
        format!("{mount} 25 0:66 / {root}/merged rw - overlay overlay ro,{options}\n")
    }

    fn layers(&self, options: &str) -> Layers {
        Layers::of(&self.library, &self.table(options)).unwrap()
    }

    /// The folders in which files were found, and how many places were opened.
    /// Files in a folder with "overlay" in its name are on another overlay.
    fn found(&self, layers: &Layers, viewpoints: &[Viewpoint]) -> (Vec<(PathBuf, bool)>, usize) {
        let is_on_overlay = |file: &File| {
            let path = std::fs::read_link(fd_path(file)).unwrap();
            path.to_string_lossy().contains("overlay")
        };
        let mut search = Search::new(&self.library, viewpoints, &is_on_overlay).unwrap();
        search.look_below(layers, None, MAX_DEPTH);
        let found = search.candidates.into_iter();
        (
            found.map(|it| (it.folder, it.is_upper)).collect(),
            search.opened,
        )
    }
}

fn viewpoint(table: &str) -> Viewpoint {
    let viewpoint = Viewpoint::new("/".into(), "/no/such/table".into());
    viewpoint.mounts.set(table.into()).unwrap();
    viewpoint
}

#[test]
fn a_file_is_found_in_the_layers_also_when_its_name_is_gone() {
    let lab = Lab::new();
    let upper = lab.layer("changed", BYTES);
    lab.layer("top", b"another length");
    let base = lab.layer("base", BYTES);
    let options = "lowerdir=@/top:@/none:@/base,upperdir=@/changed,workdir=@/work";
    let want = vec![(upper, true), (base, false)];
    assert_eq!(lab.found(&lab.layers(options), &[viewpoint("")]).0, want);
    std::fs::remove_file(lab.root.join("merged/lib.so")).unwrap();
    assert_eq!(lab.found(&lab.layers(options), &[viewpoint("")]).0, want);
    // Not on an overlay as far as the table says.
    assert!(Layers::of(&lab.library, "").is_none());
}

#[test]
fn short_names_of_layers_begin_above_the_folders_that_are_known() {
    let lab = Lab::new();
    let base = lab.layer("engine/l/AB", BYTES);
    lab.layer("engine/7/fs", b"changed");
    // By the folder for the changes.
    let layers = lab.layers("lowerdir=l/XY:l/AB,upperdir=@/engine/7/fs,workdir=@/engine/7/work");
    std::fs::create_dir_all(lab.root.join("engine/l/XY")).unwrap();
    std::fs::remove_file(lab.root.join("engine/7/fs/lib.so")).unwrap();
    let want = vec![(base, false)];
    assert_eq!(lab.found(&layers, &[viewpoint("")]).0, want);
    // By the place where the engine has mounted it.
    let layers = lab.layers("lowerdir=l/XY:l/AB");
    let engine = format!(
        "9 1 0:66 / {}/engine/7/merged ro - overlay overlay ro\n",
        lab.root.display()
    );
    assert_eq!(lab.found(&layers, &[viewpoint(&engine)]).0, want);
    assert!(lab.found(&layers, &[viewpoint("")]).0.is_empty());
}

#[test]
fn an_overlay_that_is_its_own_layer_is_looked_at_once() {
    let lab = Lab::new();
    let base = lab.layer("base", BYTES);
    // The layer is the overlay itself, seen under another name.
    let own = lab.root.join("overlay");
    std::fs::create_dir(&own).unwrap();
    std::fs::hard_link(lab.root.join("merged/lib.so"), own.join("lib.so")).unwrap();
    let layers = lab.layers("lowerdir=@/overlay:@/overlay:@/base");
    let points = [viewpoint(""), viewpoint("")];
    let (found, opened) = lab.found(&layers, &points);
    assert_eq!(found, [(base, false)]);
    assert_eq!(opened, 4, "each name of a folder from both places, once");
}

#[test]
fn a_search_ends_after_so_many_files() {
    let lab = Lab::new();
    let names: Vec<_> = (0..2 * MOST_OPENED).map(|at| format!("/no/{at}")).collect();
    let layers = lab.layers(&format!("lowerdir={}", names.join(":")));
    assert_eq!(lab.found(&layers, &[viewpoint("")]), (vec![], MOST_OPENED));
}

#[test]
fn the_kernel_is_asked_about_few_files_the_likely_ones_first() {
    let candidate = |name: String, is_alike| Candidate {
        file: File::open("/dev/null").unwrap(),
        folder: name.into(),
        is_upper: false,
        is_alike,
    };
    let search = |alike: usize| Search {
        wanted: std::fs::metadata("/dev/null").unwrap(),
        viewpoints: &[],
        is_on_overlay: &|_| false,
        opened: 0,
        seen: Vec::new(),
        candidates: (0..20)
            .map(|at| candidate(format!("/{at}"), at == alike))
            .collect(),
    };
    let asked = std::cell::Cell::new(0);
    let answer = |is_same: bool| {
        asked.set(asked.get() + 1);
        is_same
    };
    let mut trusted = BTreeSet::new();
    assert!(
        search(7)
            .first_same(&mut trusted, |_| answer(false))
            .is_none()
    );
    assert_eq!((asked.take(), trusted.len()), (MOST_ASKED, 0));
    let found = search(7)
        .first_same(&mut trusted, |_| answer(true))
        .unwrap();
    assert_eq!((found.folder, asked.take()), ("/7".into(), 1));
    // The next file in that layer that looks the same is taken as it is.
    let found = search(7)
        .first_same(&mut trusted, |_| answer(false))
        .unwrap();
    assert_eq!((found.folder, asked.take()), ("/7".into(), 0));
}

/// A read-only overlay can lie on one that takes changes, and that one can be hidden
/// from here. So a layer that is not found is never made up for by the options: the
/// file stays the one on the overlay, which the maker of links refuses.
#[test]
fn a_layer_that_is_not_found_is_not_replaced_by_what_the_options_say() {
    let lab = Lab::new();
    let disk = "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    let nested = lab.layer("overlay-below", BYTES);
    let nested = nested.display();
    let below =
        |options: &str| format!("{disk}21 20 0:70 / {nested} rw - overlay overlay rw,{options}\n");
    for (what, options, mounts) in [
        (
            "no table knows the folder",
            "lowerdir=/gone/a:/gone/b",
            String::new(),
        ),
        (
            "it is not there any more",
            "lowerdir=/gone/a:/gone/b",
            disk.into(),
        ),
        (
            "a short name leads nowhere",
            "lowerdir=l/AB:l/CD",
            disk.into(),
        ),
        (
            "the layer is an overlay whose own layers are hidden",
            "lowerdir=@/overlay-below:/gone/b",
            below("lowerdir=/gone/c,upperdir=/gone/d,workdir=/gone/w"),
        ),
        (
            "it is one that the table does not show",
            "lowerdir=@/overlay-below:/gone/b",
            disk.into(),
        ),
    ] {
        let layers = lab.layers(options);
        let found = lab.found(&layers, &[viewpoint(&mounts)]).0;
        assert_eq!(found, [], "{what}");
    }
}

#[test]
fn a_failed_search_is_not_repeated_at_once() {
    let below = BelowOverlay::default();
    let file = Arc::new(File::open("/proc/self/exe").unwrap());
    *below.failed_at.lock().unwrap() = Some(crate::clock::now());
    assert!(Arc::ptr_eq(below.to_hook(&file), &file));
    assert!(below.to_guard(&file).1.is_none());
}

/// The whole search with a real overlay: the kernel says which layer has the file,
/// and nothing is found once the layers cannot be seen, whatever the options say.
#[test]
#[ignore = "privileged: a tmpfs and overlay mounts, asks the kernel with a uprobe which layer has the file"]
fn privileged_the_file_of_a_real_overlay_is_found_in_its_layer_or_not_at_all() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mut mounts = Mounts::new();
    for name in ["disk", "merged", "merged-hidden", "whole"] {
        std::fs::create_dir(root.join(name)).unwrap();
    }
    mounts.add("tmpfs", "mode=755", &root.join("disk"));
    let disk = root.join("disk");
    for name in ["other", "layer", "more"] {
        std::fs::create_dir(disk.join(name)).unwrap();
    }
    // Whole pages, as a library has them. The first layer has only a look-alike.
    std::fs::write(disk.join("layer/lib.so"), [0x90; 8192]).unwrap();
    std::fs::write(disk.join("other/look-alike.so"), [0x90; 8192]).unwrap();
    let place = disk.display();
    let seen = format!("ro,lowerdir={place}/other:{place}/layer");
    let hidden = format!("ro,lowerdir={place}/more:{place}/layer");
    mounts.add("overlay", &seen, &root.join("merged"));
    mounts.add("overlay", &hidden, &root.join("merged-hidden"));
    // Overlays that lie on their own layer: a folder, and a whole file system.
    mounts.add("tmpfs", "mode=755", &root.join("whole"));
    for covered in [disk.join("covered"), root.join("whole")] {
        std::fs::create_dir_all(&covered).unwrap();
        std::fs::write(covered.join("lib.so"), [0x91; 8192]).unwrap();
        let on_itself = format!("ro,lowerdir={place}/more:{}", covered.display());
        mounts.add("overlay", &on_itself, &covered);
    }
    // One more on a folder of such an overlay, with a link to that folder as its layer.
    let system = disk.join("system");
    std::fs::create_dir_all(system.join("lib")).unwrap();
    std::fs::write(system.join("lib/lib.so"), [0x92; 8192]).unwrap();
    std::os::unix::fs::symlink("system/lib", disk.join("lib")).unwrap();
    for (layer, at) in [("system", system.clone()), ("lib", system.join("lib"))] {
        let options = format!("ro,lowerdir={place}/more:{place}/{layer}");
        mounts.add("overlay", &options, &at);
    }
    // The same two the other way round: the one on the folder is hidden below the other.
    let hides = disk.join("hides");
    std::fs::create_dir_all(hides.join("lib")).unwrap();
    std::fs::write(hides.join("lib/lib.so"), [0x93; 8192]).unwrap();
    for (layer, at) in [("hides/lib", hides.join("lib")), ("hides", hides.clone())] {
        let options = format!("ro,lowerdir={place}/more:{place}/{layer}");
        mounts.add("overlay", &options, &at);
    }
    let search = |name: &str| {
        let library = File::open(root.join(name).join("lib.so")).unwrap();
        BelowOverlay::default().search(&library, &mut BTreeSet::new())
    };

    let found = search("merged").expect("the layer can be seen");
    let layer = std::fs::metadata(disk.join("layer/lib.so")).unwrap();
    let is = found.file.metadata().unwrap();
    assert_eq!((is.dev(), is.ino()), (layer.dev(), layer.ino()));
    assert!(!found.is_upper);

    drop(found);
    for covered in ["disk/covered", "whole", "disk/system/lib", "disk/hides/lib"] {
        let found = search(covered).unwrap_or_else(|| panic!("{covered}: not found"));
        assert!(!is_on(&found.file, OVERLAYFS_SUPER_MAGIC).unwrap());
    }

    mounts.hide_first();
    assert!(search("merged-hidden").is_none());
}

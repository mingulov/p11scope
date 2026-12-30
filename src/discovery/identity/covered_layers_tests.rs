//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;
use std::os::unix::process::ExitStatusExt as _;
use std::process::Command;
use std::sync::Mutex;

/// Mounts of a test, taken off again at its end.
pub(in crate::discovery::identity) struct Mounts(Vec<PathBuf>);

impl Mounts {
    pub(in crate::discovery::identity) fn new() -> Self {
        Self(Vec::new())
    }

    pub(in crate::discovery::identity) fn add(&mut self, kind: &str, options: &str, at: &Path) {
        let mut mount = Command::new("mount");
        let mount = mount.args(["-t", kind, "-o", options, "none"]).arg(at);
        assert!(mount.status().unwrap().success(), "{kind} {}", at.display());
        self.0.push(at.to_owned());
    }

    pub(in crate::discovery::identity) fn hide_first(&mut self) {
        let at = self.0.remove(0);
        let done = Command::new("umount").arg("-l").arg(at).status();
        assert!(done.unwrap().success());
    }
}

impl Drop for Mounts {
    fn drop(&mut self) {
        for at in self.0.iter().rev() {
            let _ = Command::new("umount").arg("-l").arg(at).status();
        }
    }
}

const NAME: &str = "discovery::identity::covered_layers::tests::privileged_the_mounts_of_the_system_stay_when_overlays_are_taken_off_in_a_copy";
/// What a process that the test starts does, and a folder for it.
const SCENE: &str = "P11SCOPE_TEST_COVERED_LAYERS";
const PLACE: &str = "P11SCOPE_TEST_COVERED_LAYERS_PLACE";
/// The mounts of the system and those of the copy, while there is one.
static DURING: Mutex<Vec<[Vec<u8>; 2]>> = Mutex::new(Vec::new());

fn table(of: &str) -> Vec<u8> {
    std::fs::read(format!("/proc/{of}/mountinfo")).unwrap()
}

fn note_the_mounts() {
    let both = [table("1"), table("thread-self")];
    DURING.lock().unwrap().push(both);
}

fn die() {
    // SAFETY: takes a number.
    unsafe { libc::raise(libc::SIGKILL) };
}

/// From now on the kernel refuses this thread, and those it starts, a copy.
fn refuse_unshare() {
    let step = |code: u32, jt, jf, k| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    let refusal = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let mut steps = [
        // The number of the call is the first word.
        step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
        step(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            0,
            1,
            libc::SYS_unshare as u32,
        ),
        step(libc::BPF_RET | libc::BPF_K, 0, 0, refusal),
        step(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: steps.len() as u16,
        filter: steps.as_mut_ptr(),
    };
    // SAFETY: the kernel copies the steps, which live through the call.
    let done = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const filter,
        )
    };
    assert_eq!(done, 0, "{}", io::Error::last_os_error());
}

/// A mistake here would take a file system off the user's running system.
#[test]
#[ignore = "privileged: a tmpfs and overlay mounts, a private copy of the mounts, needs / shared"]
fn privileged_the_mounts_of_the_system_stay_when_overlays_are_taken_off_in_a_copy() {
    if let Some(scene) = std::env::var_os(SCENE) {
        return in_a_process_of_its_own(scene.to_str().unwrap());
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mut mounts = Mounts::new();
    let more = root.join("more");
    std::fs::create_dir(&more).unwrap();
    let mut layers = Vec::new();
    // An overlay on a whole file system, and one more on top of that.
    for (name, overlays) in [("once", 1), ("twice", 2)] {
        let place = root.join(name);
        std::fs::create_dir(&place).unwrap();
        mounts.add("tmpfs", "mode=755", &place);
        std::fs::write(place.join("lib.so"), name).unwrap();
        let layer = std::fs::metadata(place.join("lib.so")).unwrap();
        layers.push((place.clone(), (layer.dev(), layer.ino())));
        for _ in 0..overlays {
            let options = format!("ro,lowerdir={}:{}", more.display(), place.display());
            mounts.add("overlay", &options, &place);
        }
    }
    let before = table("1");
    assert_eq!(before, table("self"), "needs the mounts of the system");
    let place = |row: &MountRow<'_>| unescape_octal(&String::from_utf8_lossy(row.mount_point));
    let is_ours = |row: &MountRow<'_>| place(row).starts_with(&root);
    let ours: Vec<_> = rows(&before).filter(is_ours).collect();
    assert_eq!(ours.len(), 5);
    assert!(ours.iter().all(|row| row.is_shared), "needs / shared");
    let is_found = |opened: &[Layer], (place, id): &(PathBuf, (u64, u64))| {
        opened.iter().any(|layer| {
            let file = below_overlay::fd_path(&layer.opened).join("lib.so");
            let is = std::fs::metadata(file).map(|it| (it.dev(), it.ino()));
            layer.folder == *place && is.is_ok_and(|is| is == *id)
        })
    };

    let opened = open_covered_layers(note_the_mounts);
    let during = std::mem::take(&mut *DURING.lock().unwrap());
    for [system, _] in &during {
        assert!(*system == before, "the system lost mounts to the copy");
    }
    assert!(table("1") == before);
    for layer in &layers {
        assert!(is_found(&opened, layer), "{}", layer.0.display());
    }
    let [[_, copy]] = &during[..] else {
        panic!("{} copies", during.len());
    };
    let left = rows(copy).filter(|row| is_ours(row) && row.fstype == b"overlay");
    assert_eq!(left.count(), 0);
    drop(opened);

    let without_a_copy = |refuse: fn()| {
        let look = std::thread::spawn(move || {
            refuse();
            open_covered_layers(note_the_mounts)
        });
        let opened = look.join().unwrap();
        assert!(!layers.iter().any(|layer| is_found(&opened, layer)));
        assert!(DURING.lock().unwrap().is_empty());
        assert!(table("1") == before);
    };
    without_a_copy(refuse_unshare);
    without_a_copy(|| scopekit_hostenv::caps::drop_to_keep(!(1 << 21)).unwrap());

    let run = |scene: &str, place: &Path, through: &[&str]| {
        let this = std::env::current_exe().unwrap();
        let mut command = Command::new(through.first().map_or(this.as_path(), Path::new));
        if !through.is_empty() {
            command.args(&through[1..]).arg(&this);
        }
        let command = command.args(["--exact", NAME, "--ignored", "--nocapture"]);
        // Its line with the result would be taken for one of this test.
        let command = command.stdout(std::process::Stdio::null());
        command.env(SCENE, scene).env(PLACE, place).status()
    };
    let dying = run("dies", &root, &[]);
    assert_eq!(dying.unwrap().signal(), Some(libc::SIGKILL));
    assert!(table("1") == before);

    let own_table = ["unshare", "--mount", "--propagation", "unchanged"];
    assert!(run("sees the layers", &root, &own_table).unwrap().success());
    assert!(table("1") == before);

    // A root that is an overlay on its own layer. In it the name of the layer leads to
    // the overlay, and what the overlay lies on, which is shared, cannot be seen. Only
    // the process has `/proc` there: the system would keep a mount with one more on it.
    let jail = root.join("jail");
    std::fs::create_dir(&jail).unwrap();
    mounts.add("tmpfs", "mode=755", &jail);
    std::fs::create_dir(jail.join("proc")).unwrap();
    std::fs::create_dir_all(jail.join(jail.strip_prefix("/").unwrap())).unwrap();
    let options = format!("ro,lowerdir={}:{}", more.display(), jail.display());
    mounts.add("overlay", &options, &jail);
    let before = table("1");
    let jailed = run("its root is the overlay", &jail, &own_table);
    assert!(table("1") == before, "the system lost its mount");
    assert!(jailed.unwrap().success());
}

fn in_a_process_of_its_own(scene: &str) {
    let place = PathBuf::from(std::env::var_os(PLACE).unwrap());
    if scene == "dies" {
        open_covered_layers(die);
        unreachable!("the copy was not made");
    }
    let has_other_root = scene == "its root is the overlay";
    let before = table("1");
    if has_other_root {
        let mut command = Command::new("mount");
        let private = command.arg("--make-private").arg(&place).status();
        assert!(private.unwrap().success());
        // It goes away with the mounts of this process.
        let mut mounts = Mounts::new();
        mounts.add("proc", "ro", &place.join("proc"));
        std::mem::forget(mounts);
        std::os::unix::fs::chroot(&place).unwrap();
        std::env::set_current_dir("/").unwrap();
        let own = table("self");
        let cover = rows(&own).find(|row| mount_point(row) == Path::new("/"));
        let cover = cover.expect("the root is a mount");
        assert!(absolute_folders(&cover).contains(&place));
        assert!(is_on_mount(&open_folder(&place).unwrap(), cover.mount_id));
        assert!(!rows(&own).any(|row| row.mount_id == cover.parent_id));
    }
    let opened = open_covered_layers(note_the_mounts);
    let during = std::mem::take(&mut *DURING.lock().unwrap());
    assert_eq!(during.len(), 1, "a copy was made");
    assert!(during[0][0] == before, "the system lost mounts to the copy");
    let ours = opened.iter().filter(|it| it.folder.starts_with(&place));
    assert_eq!(ours.count() > 1, !has_other_root);
}

/// One folder that is gone in the copy loses only itself: the second
/// overlay's folder lives only on the first overlay, so taking the first
/// off takes it away too, and the first layer must still be found.
#[test]
#[ignore = "privileged: two overlay mounts, the folder of the second lives only on the first"]
fn privileged_a_folder_that_is_gone_in_the_copy_keeps_the_other_layers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mut mounts = Mounts::new();
    let first = root.join("first");
    std::fs::create_dir(&first).unwrap();
    mounts.add("tmpfs", "mode=755", &first);
    std::fs::write(first.join("lib.so"), "first").unwrap();
    let layer = std::fs::metadata(first.join("lib.so")).unwrap();
    let id = (layer.dev(), layer.ino());
    let base = root.join("base");
    std::fs::create_dir_all(base.join("x")).unwrap();
    let more = root.join("more");
    std::fs::create_dir(&more).unwrap();
    let options = format!("ro,lowerdir={}:{}", base.display(), first.display());
    mounts.add("overlay", &options, &first);
    // The second overlay's folder is only on the first overlay: a mount of
    // its own there, with one more overlay on top of it.
    let second = first.join("x");
    mounts.add("tmpfs", "mode=755", &second);
    let options = format!("ro,lowerdir={}:{}", more.display(), second.display());
    mounts.add("overlay", &options, &second);
    let before = table("1");
    // The folders in this order: the first layer is found before the second
    // folder is gone with the first overlay.
    let folders = vec![first.clone(), second.clone()];
    let look = std::thread::spawn(move || open_in_a_copy(&folders, note_the_mounts));
    let opened = look.join().unwrap();
    assert!(table("1") == before, "the system lost mounts to the copy");
    let opened = opened.unwrap_or_else(|error| panic!("one gone folder lost all layers: {error}"));
    let during = std::mem::take(&mut *DURING.lock().unwrap());
    assert_eq!(during.len(), 1, "a copy was made");
    let first_is_found = opened.iter().any(|layer| {
        let file = below_overlay::fd_path(&layer.opened).join("lib.so");
        let is = std::fs::metadata(file).map(|it| (it.dev(), it.ino()));
        layer.folder == first && is.is_ok_and(|is| is == id)
    });
    assert!(first_is_found, "the first layer is lost");
    assert!(
        opened.iter().all(|layer| layer.folder != second),
        "the gone folder {} was named as opened",
        second.display()
    );
    drop(opened);
}

/// A layer whose overlay is gone is closed; the others stay open on the
/// same file.
#[test]
fn prune_layers_closes_only_the_layers_whose_overlay_is_gone() {
    use std::os::fd::AsRawFd as _;
    let live = tempfile::tempdir().unwrap();
    let gone = tempfile::tempdir().unwrap();
    let mut layers = vec![
        Layer {
            folder: live.path().into(),
            opened: open_folder(live.path()).unwrap(),
            place: live.path().into(),
            mount: String::new(),
            cover: live.path().into(),
        },
        Layer {
            folder: gone.path().into(),
            opened: open_folder(gone.path()).unwrap(),
            place: gone.path().into(),
            mount: String::new(),
            cover: gone.path().into(),
        },
    ];
    let live_fd = layers[0].opened.as_raw_fd();
    let gone_fd = layers[1].opened.as_raw_fd();
    let gone_identity = crate::discovery::identity::test_fixture::record_open_fd(gone_fd);
    prune_layers(&mut layers, |cover| cover == live.path());
    assert_eq!(layers.len(), 1, "only the gone layer is closed");
    assert_eq!(layers[0].folder, live.path());
    assert_eq!(
        layers[0].opened.as_raw_fd(),
        live_fd,
        "the live layer kept its file",
    );
    crate::discovery::identity::test_fixture::assert_fd_closed(gone_fd, gone_identity);
}

/// The kernel shows these only together, so each one is told here.
#[test]
fn an_overlay_is_taken_off_only_where_all_that_it_lies_on_is_seen_to_be_private() {
    let root = "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    let shared_root = "20 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n";
    let other = "22 20 0:9 / /run rw shared:3 - tmpfs none rw\n";
    let overlay = |more: &str| format!("21 20 0:70 / /usr rw {more}- overlay none ro\n");
    let as_root = "21 20 0:70 / / rw - overlay none ro\n".to_owned();
    for (table, may) in [
        (format!("{root}{}", overlay("")), true),
        (format!("{shared_root}{}", overlay("")), false),
        (overlay(""), false),
        (as_root.clone(), false),
        (format!("{root}{as_root}"), false),
        (format!("{root}{}", overlay("shared:2 ")), false),
        (format!("{root}{}{other}", overlay("")), false),
    ] {
        let row = rows(table.as_bytes()).find(|row| row.mount_id == b"21");
        assert_eq!(
            is_ours_alone(table.as_bytes(), &row.unwrap()),
            may,
            "{table}"
        );
    }
}

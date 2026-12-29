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
const DIES: &str = "P11SCOPE_TEST_DIES_IN_THE_COPY";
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
    if std::env::var_os(DIES).is_some() {
        open_covered_layers(die);
        unreachable!("the copy was not made");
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
        opened.iter().any(|(folder, layer)| {
            let file = below_overlay::fd_path(layer).join("lib.so");
            let is = std::fs::metadata(file).map(|it| (it.dev(), it.ino()));
            folder == place && is.is_ok_and(|is| is == *id)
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

    let mut dying = Command::new(std::env::current_exe().unwrap());
    let dying = dying
        .args(["--exact", NAME, "--ignored"])
        .env(DIES, "1")
        .status();
    assert_eq!(dying.unwrap().signal(), Some(libc::SIGKILL));
    assert!(table("1") == before);
}

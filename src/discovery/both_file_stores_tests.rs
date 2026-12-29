//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! One scene through both stores: the one of `profile`, `trace` and `run`, and
//! the one of `inventory`. Both must end with the same files.

use crate::capacity::InventoryBudget;
use crate::discovery::identity::test_fixture::{
    files_named_by_their_own_numbers, mark_pre_copy_up, real_scan_pin, repath_single_pin,
};
use crate::discovery::identity::{
    PinnedObjects, ScriptedAnswer, let_files_be_on_an_overlay_for_test, let_kernel_say_for_test,
};
use crate::discovery::inventory_attach_set::tests::{copyup_module_for, lower, offsets};
use crate::discovery::inventory_attach_set::{AbsorbOutcome, InventoryAttachSet};
use crate::plan::AdmissionPolicy;
use p11scope_providers::FileRefusal;
use scopekit_procfs::maps::{Device, ObjectKey};
use std::path::PathBuf;

const NO_ROWS: [Vec<String>; 2] = [vec![], vec![]];
const KEY: ObjectKey = ObjectKey {
    device: Device {
        major: 0,
        minor: 52,
    },
    inode: 4711,
};

/// A container with one library, and what each command holds of it.
struct Scene {
    dir: tempfile::TempDir,
    engine: PinnedObjects,
    inventory: InventoryAttachSet,
    /// The same with `--cgroup`, which compares the files beforehand.
    cgroup: InventoryAttachSet,
}

impl Scene {
    fn new(kernel: ScriptedAnswer) -> Self {
        let_kernel_say_for_test(kernel);
        let inventory = || InventoryAttachSet::new(InventoryBudget::new(4096, 32768).unwrap());
        Self {
            dir: tempfile::tempdir().unwrap(),
            engine: PinnedObjects::empty(),
            inventory: inventory(),
            cgroup: inventory(),
        }
    }

    fn library(&self) -> PathBuf {
        self.dir.path().join("lib.so")
    }

    /// A program with the file `name` is read. The path in the container and the
    /// number are always the same. Returns what each command says about it.
    fn program_with(&mut self, name: &str, bytes: &str, is_below: bool) -> [Vec<String>; 2] {
        self.programs_with(&[(name, bytes, is_below)])
    }

    /// The same for programs that are read in one pass.
    fn programs_with(&mut self, programs: &[(&str, &str, bool)]) -> [Vec<String>; 2] {
        let files = programs.iter();
        let files = files.map(|(name, bytes, is_below)| (self.open(name, bytes), *is_below));
        let files = files.collect();
        self.read(files)
    }

    fn open(&self, name: &str, bytes: &str) -> PinnedObjects {
        let path = self.dir.path().join(name);
        if !path.exists() {
            std::fs::write(&path, name).unwrap();
        }
        let mut pins = real_scan_pin(&path, Some(KEY), 1, bytes);
        let_files_be_on_an_overlay_for_test(&mut pins);
        pins
    }

    fn read(&mut self, files: Vec<(PinnedObjects, bool)>) -> [Vec<String>; 2] {
        let library = self.library();
        let mut pins = PinnedObjects::empty();
        let mut rows = Vec::new();
        for (mut file, is_below) in files {
            if is_below {
                mark_pre_copy_up(&mut file);
            }
            repath_single_pin(&mut file, library.to_str().unwrap());
            rows.extend(pins.absorb(file));
        }
        rows.extend(self.engine.absorb(pins.clone()));
        let files = pins.pinned();
        let modules: Vec<_> = files
            .map(|it| {
                let below = it.pre_copy_up.then_some(0);
                copyup_module_for(&pins, &library, it.id, &offsets(3), below)
            })
            .collect();
        let policy = AdmissionPolicy::Inventory(self.inventory.budget());
        let plan = lower(&modules, &pins, policy);
        let pass = self.inventory.absorb(&plan, &pins);
        let prepared = self.cgroup.prepare_absorption(&pins, |_| true).unwrap();
        let of_group = prepared.absorb(&plan, &pins, |_| true).unwrap();
        let said = |pass: AbsorbOutcome| pass.gaps.into_iter().map(|gap| gap.reason);
        let inventory: Vec<_> = said(pass).collect();
        assert_eq!(said(of_group).collect::<Vec<_>>(), inventory);
        assert_eq!(self.cgroup.len(), self.inventory.len());
        [rows.into_iter().map(|row| row.reason).collect(), inventory]
    }

    fn files(&self) -> [usize; 2] {
        [self.engine.pinned().count(), self.inventory.len() / 3]
    }
}

fn all_say(rows: &[Vec<String>; 2], refusal: FileRefusal) {
    for rows in rows {
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(rows[0].contains(refusal.text()), "{rows:?}");
    }
}

/// `chmod` in a container while a program uses the library: both files are
/// hooked in the end, whether or not the copy has other bytes.
#[test]
fn both_hook_a_library_and_its_copy() {
    for bytes in ["sha-a", "sha-b"] {
        let _kernel = files_named_by_their_own_numbers();
        let mut scene = Scene::new(ScriptedAnswer::Apart);
        scene.program_with("before", "sha-a", false);
        assert_eq!(scene.files(), [1, 1]);
        let [profile, inventory] = scene.program_with("copy", bytes, false);
        assert_eq!(profile, [FileRefusal::CopyWaits.text()], "{bytes}");
        assert!(inventory.is_empty(), "{inventory:?}");
        // The look that `profile` asks for.
        assert_eq!(scene.engine.take_waiting_copies(), [KEY].into());
        scene.program_with("before", "sha-a", true);
        scene.program_with("copy", bytes, false);
        assert_eq!(scene.files(), [2, 2], "{bytes}");
        assert!(scene.engine.take_waiting_copies().is_empty());
        // Every later reading knows them.
        for (name, bytes, below) in [("before", "sha-a", true), ("copy", bytes, false)] {
            assert_eq!(scene.program_with(name, bytes, below), NO_ROWS);
        }
        assert_eq!(scene.files(), [2, 2], "{bytes}");

        all_say(
            &scene.program_with("third", "sha-c", false),
            FileRefusal::ThirdFile,
        );
        assert_eq!(scene.files(), [2, 2], "{bytes}");
    }
}

/// The proof of a scan is enough without an answer of the kernel.
#[test]
fn both_take_the_proof_of_a_scan() {
    let mut scene = Scene::new(ScriptedAnswer::Unavailable("sha-a"));
    scene.program_with("copy", "sha-a", false);
    scene.program_with("before", "sha-a", true);
    assert_eq!(scene.files(), [2, 2]);
}

/// Nobody can say whether it is another file: what is held stays, and the
/// newcomer is named.
#[test]
fn both_keep_what_they_hold_when_the_kernel_cannot_tell() {
    let mut scene = Scene::new(ScriptedAnswer::Unavailable("sha-a"));
    scene.program_with("before", "sha-a", false);
    all_say(
        &scene.program_with("copy", "sha-a", false),
        FileRefusal::NotProven,
    );
    assert_eq!(scene.files(), [1, 1]);
    assert_eq!(scene.program_with("before", "sha-a", false), NO_ROWS);
}

/// `chmod` and then `chown` in a container: the kernel cannot compare the two
/// files any more. A pass that reads the program with the file from before
/// proves that these are two, in any order; both get hooks.
#[test]
fn both_hook_a_copy_when_the_pass_proves_the_file_from_before() {
    let before = ("before", "sha-a", true);
    let copy = ("copy", "sha-a", false);
    for programs in [[before, copy], [copy, before]] {
        let mut scene = Scene::new(ScriptedAnswer::Unavailable("sha-a"));
        scene.program_with("before", "sha-a", false);
        assert_eq!(scene.programs_with(&programs), NO_ROWS);
        assert_eq!(scene.files(), [2, 2]);
        assert_eq!(scene.programs_with(&programs), NO_ROWS);
        assert_eq!(scene.files(), [2, 2]);
    }
}

/// A pass that reads only the program with the copy proves nothing. Then the
/// programs with this number are read again.
#[test]
fn both_look_again_for_the_proof_of_a_copy() {
    let mut scene = Scene::new(ScriptedAnswer::Unavailable("sha-a"));
    scene.program_with("before", "sha-a", false);
    all_say(
        &scene.program_with("copy", "sha-a", false),
        FileRefusal::NotProven,
    );
    assert_eq!(scene.engine.take_waiting_copies(), [KEY].into());
    let both = [("before", "sha-a", true), ("copy", "sha-a", false)];
    assert_eq!(scene.programs_with(&both), NO_ROWS);
    assert_eq!(scene.files(), [2, 2]);
    assert!(scene.engine.take_waiting_copies().is_empty());
}

/// Somebody has the changed copy open for writing: only the copy gets no hooks.
/// The file from before stays as it is, with its hooks. In a process of its own,
/// because leases are switched on for all of it.
#[test]
fn a_writer_of_the_copy_takes_nothing_from_the_file_before_it() {
    const TEST: &str = "discovery::both_file_stores_tests::a_writer_of_the_copy_takes_nothing_from_the_file_before_it";
    if !crate::test_support::isolation::enter(TEST, "a-writer-of-the-copy") {
        return;
    }
    p11scope_providers::guard::set_up(true, |_| {});
    let _kernel = files_named_by_their_own_numbers();
    let mut scene = Scene::new(ScriptedAnswer::Apart);
    scene.program_with("before", "sha-a", true);
    let held: Vec<_> = scene.engine.pinned().map(|pin| pin.id).collect();
    let copy = scene.open("copy", "sha-b");
    let write = std::fs::OpenOptions::new().write(true).clone();
    let writer = write.open(scene.dir.path().join("copy")).unwrap();
    for _ in 0..2 {
        let [profile, _] = scene.read(vec![(copy.clone(), false)]);
        assert_eq!(profile, [FileRefusal::OpenForWriting.text()]);
        let now: Vec<_> = scene.engine.pinned().map(|pin| pin.id).collect();
        assert_eq!(now, held, "the file from before was given up");
        assert!(!scene.engine.rejects(KEY) && scene.engine.rewritten().is_empty());
        assert_eq!(scene.files(), [1, 1]);
        assert_eq!(scene.program_with("before", "sha-a", true), NO_ROWS);
    }
    drop(writer);
    assert_eq!(scene.program_with("copy", "sha-b", false), NO_ROWS);
    assert_eq!(scene.files(), [2, 2]);

    // The held copy itself is written over: its hooks leave, and then it waits.
    std::fs::write(scene.dir.path().join("copy"), "other bytes").unwrap();
    let copy = scene.open("copy", "sha-c");
    let _writer = write.open(scene.dir.path().join("copy")).unwrap();
    scene.engine.absorb(copy);
    assert!(scene.engine.rewritten().contains_key(&KEY));
    let now: Vec<_> = scene.engine.pinned().map(|pin| pin.id).collect();
    assert_eq!(now, held, "only the copy was given up");
}

/// A library that is written over is one file before and one after.
#[test]
fn both_hook_the_new_bytes_of_a_file() {
    let mut scene = Scene::new(ScriptedAnswer::OneFile);
    let path = scene.dir.path().join("written");
    let read = |scene: &mut Scene, bytes: &str| {
        std::fs::write(&path, bytes).unwrap();
        scene.read(vec![(real_scan_pin(&path, Some(KEY), 1, bytes), false)])
    };
    assert_eq!(read(&mut scene, "sha-a"), NO_ROWS);
    let rows = read(&mut scene, "sha-b-longer");
    assert_eq!(rows[1].len(), 1, "the change is named: {rows:?}");
    // `profile` first takes the hooks off, then it reads the file again.
    assert!(scene.engine.rewritten().contains_key(&KEY));
    scene.engine.admit_rewritten(KEY);
    assert_eq!(read(&mut scene, "sha-b-longer"), NO_ROWS);
    let held: Vec<_> = scene.engine.pinned().map(|pin| pin.sha256).collect();
    assert_eq!(held, ["sha-b-longer"]);
    assert_eq!(scene.files(), [1, 2], "the old one keeps its counts");

    // The first bytes come back. The file that had them has ended.
    read(&mut scene, "sha-a");
    scene.engine.admit_rewritten(KEY);
    assert_eq!(read(&mut scene, "sha-a"), NO_ROWS);
    assert_eq!(scene.files(), [1, 3]);
}

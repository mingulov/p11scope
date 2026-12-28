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
use crate::discovery::inventory_attach_set::InventoryAttachSet;
use crate::discovery::inventory_attach_set::tests::{copyup_module_for, lower, offsets};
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
}

impl Scene {
    fn new(kernel: ScriptedAnswer) -> Self {
        let_kernel_say_for_test(kernel);
        Self {
            dir: tempfile::tempdir().unwrap(),
            engine: PinnedObjects::empty(),
            inventory: InventoryAttachSet::new(InventoryBudget::new(4096, 32768).unwrap()),
        }
    }

    fn library(&self) -> PathBuf {
        self.dir.path().join("lib.so")
    }

    /// A program with the file `name` is read. The path in the container and the
    /// number are always the same. Returns what each command says about it.
    fn program_with(&mut self, name: &str, bytes: &str, is_below: bool) -> [Vec<String>; 2] {
        let path = self.dir.path().join(name);
        if !path.exists() {
            std::fs::write(&path, name).unwrap();
        }
        let mut pins = real_scan_pin(&path, Some(KEY), 1, bytes);
        let_files_be_on_an_overlay_for_test(&mut pins);
        self.read(&mut pins, is_below)
    }

    fn read(&mut self, pins: &mut PinnedObjects, is_below: bool) -> [Vec<String>; 2] {
        if is_below {
            mark_pre_copy_up(pins);
        }
        let library = self.library();
        repath_single_pin(pins, library.to_str().unwrap());
        let rows = self.engine.absorb(pins.clone());
        let id = pins.pinned().next().unwrap().id;
        let below = is_below.then_some(0);
        let module = copyup_module_for(pins, &library, id, &offsets(3), below);
        let policy = AdmissionPolicy::Inventory(self.inventory.budget());
        let pass = self.inventory.absorb(&lower(&[module], pins, policy), pins);
        [
            rows.into_iter().map(|row| row.reason).collect(),
            pass.gaps.into_iter().map(|gap| gap.reason).collect(),
        ]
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

/// A library that is written over is one file before and one after.
#[test]
fn both_hook_the_new_bytes_of_a_file() {
    let mut scene = Scene::new(ScriptedAnswer::OneFile);
    let path = scene.dir.path().join("written");
    let read = |scene: &mut Scene, bytes: &str| {
        std::fs::write(&path, bytes).unwrap();
        let mut pins = real_scan_pin(&path, Some(KEY), 1, bytes);
        scene.read(&mut pins, false)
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
}

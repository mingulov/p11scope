//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A library was touched, and before anybody read it again its program loads
//! another library. The hooks of the first one stay.

use super::*;
use crate::discovery::identity::test_fixture::{module, real_scan_pin};
use crate::discovery::identity::{
    FileAnswer, ScriptedAnswer, join_newly_opened, let_kernel_say_for_test,
};
use scopekit_identity::file::opened::fake::let_folder_be_an_overlay;

/// The file has new times, which a file gets only some milliseconds later.
fn touch(path: &Path) {
    std::thread::sleep(std::time::Duration::from_millis(30));
    let mode = std::fs::metadata(path).unwrap().permissions();
    std::fs::set_permissions(path, mode).unwrap();
}

/// A manifest speaks for the file that a program has, also when the file was
/// touched between the reading of the program and the one of the manifest.
#[test]
fn a_manifest_speaks_for_a_file_that_was_touched_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &library).unwrap();
    let path = library.display().to_string();
    let sha = {
        let own = pin_as_manifest_object(&path);
        own.pinned().next().unwrap().sha256.to_string()
    };
    // The program sees the file through another mount.
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: 0,
            minor: 99,
        },
        inode: 4711,
    };
    let mut scanned = module(key);
    scanned.path = path.clone();
    scanned.tables.clear();
    let mut pins = real_scan_pin(&library, Some(key), 1, &sha);
    own_all_raws(&mut pins);
    touch(&library);
    let own = pin_as_manifest_object(&path);

    let mut manifest = manifest_naming(&path, Some(sha));
    let modules = [scanned];
    let view = scan_view(&manifest, &modules, &pins, &own).unwrap();
    assert!(view.agrees);
    retarget_to_pins(&mut manifest, &[&modules[0]], &pins, &own);
    assert_eq!(manifest.provenance_objects[0].inode, key.inode);
}

/// Hooks that saw other bytes in their file stay ended, also when the first
/// bytes come back: what was hooked in between is not known.
#[test]
fn an_owner_that_saw_other_bytes_does_not_take_the_first_ones_back() {
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &library).unwrap();
    let path = library.display().to_string();
    let first = std::fs::read(&library).unwrap();
    let pins = pin_as_manifest_object(&path);
    let id = pins.pinned().next().unwrap().id;
    let saw_it = pins.retain_inventory_target(id).unwrap();
    let saw_nothing = pins.retain_inventory_target(id).unwrap();

    let mut other = first.clone();
    *other.last_mut().unwrap() ^= 1;
    std::thread::sleep(std::time::Duration::from_millis(30));
    std::fs::write(&library, other).unwrap();
    let answer = saw_it.file_answer_until(crate::clock::now() + std::time::Duration::from_secs(20));
    assert_eq!(answer, Ok(FileAnswer::Changed));
    std::fs::write(&library, first).unwrap();

    let again = pin_as_manifest_object(&path);
    let id = again.pinned().next().unwrap().id;
    assert!(saw_nothing.same_object_as(&again, id));
    assert!(!saw_it.same_object_as(&again, id));
}

fn hooks_stay(is_in_a_container: bool, mode: LoaderScanMode, is_cut: bool) {
    let touched = E07Provider::dlopen();
    if is_in_a_container {
        let_folder_be_an_overlay(touched.path.parent().unwrap());
        let_kernel_say_for_test(ScriptedAnswer::Apart);
    }
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![touched.path.clone()];
    let view = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let mut scan = |engine: &mut Engine, session: &mut ScriptedSession, mode| {
        e07_rescan_with_mode(engine, session, context, &mut additions, &mut pending, mode)
    };
    scan(&mut engine, &mut session, LoaderScanMode::Memory);
    let hooked = e07_active_targets(&engine);
    assert_eq!(hooked.len(), 1);

    touch(&touched.path);
    let other = E07Provider::dlopen();
    engine.inputs.module_hints.push(other.path.clone());
    if is_cut {
        assert!(!engine.budget.charge(u64::MAX), "the scan ends early");
    }
    scan(&mut engine, &mut session, mode);

    let left: Vec<_> = session.detached_slot_indices.iter().flatten().collect();
    assert!(left.is_empty(), "{left:?}");
    let now = e07_active_targets(&engine);
    assert!(hooked.is_subset(&now), "{hooked:?} {now:?}");
}

#[test]
fn a_touched_library_keeps_its_hooks_when_another_one_is_loaded() {
    const TEST: &str = "discovery::engine::tests::touched_while_loading::a_touched_library_keeps_its_hooks_when_another_one_is_loaded";
    if crate::test_support::isolation::enter(TEST, "touched-while-loading") {
        hooks_stay(false, LoaderScanMode::MetadataOnly, false);
    }
}

#[test]
fn a_touched_library_keeps_its_hooks_when_the_memory_is_read() {
    const TEST: &str = "discovery::engine::tests::touched_while_loading::a_touched_library_keeps_its_hooks_when_the_memory_is_read";
    if crate::test_support::isolation::enter(TEST, "touched-while-reading") {
        hooks_stay(false, LoaderScanMode::Memory, false);
    }
}

#[test]
fn a_library_touched_in_a_container_keeps_its_hooks_when_another_one_is_loaded() {
    const TEST: &str = "discovery::engine::tests::touched_while_loading::a_library_touched_in_a_container_keeps_its_hooks_when_another_one_is_loaded";
    if crate::test_support::isolation::enter(TEST, "touched-in-a-container") {
        hooks_stay(true, LoaderScanMode::MetadataOnly, false);
    }
}

#[test]
fn a_touched_library_keeps_its_hooks_when_the_memory_is_read_in_part() {
    const TEST: &str = "discovery::engine::tests::touched_while_loading::a_touched_library_keeps_its_hooks_when_the_memory_is_read_in_part";
    if crate::test_support::isolation::enter(TEST, "touched-while-reading-in-part") {
        hooks_stay(false, LoaderScanMode::Memory, true);
    }
}

#[test]
fn a_library_touched_in_a_container_keeps_its_hooks_when_the_memory_is_read_in_part() {
    const TEST: &str = "discovery::engine::tests::touched_while_loading::a_library_touched_in_a_container_keeps_its_hooks_when_the_memory_is_read_in_part";
    if crate::test_support::isolation::enter(TEST, "touched-in-a-container-in-part") {
        hooks_stay(true, LoaderScanMode::Memory, true);
    }
}

/// The question that every command asks before it takes hooks out of a file: are
/// its bytes others? New times are no reason, also in a container, where a file
/// with new times is not the proven one any more.
#[test]
fn hooks_leave_a_file_for_other_bytes_and_not_for_new_times() {
    const TEST: &str = "discovery::engine::tests::touched_while_loading::hooks_leave_a_file_for_other_bytes_and_not_for_new_times";
    if !crate::test_support::isolation::enter(TEST, "hooks-leave-for-other-bytes") {
        return;
    }
    p11scope_providers::guard::set_up(true, |_| {});
    let time = std::time::Duration::from_secs(20);
    for is_in_a_container in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        if is_in_a_container {
            let_folder_be_an_overlay(dir.path());
        }
        let library = dir.path().join("provider.so");
        std::fs::copy("/bin/sh", &library).unwrap();
        let pins = pin_as_manifest_object(&library.display().to_string());
        let id = pins.pinned().next().unwrap().id;
        let held = pins.retain_inventory_target(id).unwrap();
        let given_up = pins.retain_inventory_target(id).unwrap();
        assert!(held.stands() && !held.hooks_leave(time));

        touch(&library);
        assert!(!held.stands());
        let changed = held.file_answer_until(crate::clock::now() + time) == Ok(FileAnswer::Changed);
        assert_eq!(changed, is_in_a_container);
        assert!(!held.hooks_leave(time) && pins.keeps_its_hooks(id));

        // Somebody opened it for writing, and the hooks made way: they come back
        // only when the file is taken for a changed one, by all who hold it.
        let mut twin = pin_as_manifest_object(&library.display().to_string());
        join_newly_opened(&mut twin);
        let other = twin.retain_inventory_target(twin.pinned().next().unwrap().id);
        let other = other.unwrap();
        let hook = other.hook_file().hook(|_| std::io::Result::Ok(())).unwrap();
        assert!(!other.hooks_leave(time) && hook.ask(|()| ()).is_some());
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&library)
                .unwrap(),
        );
        assert!(
            hook.ask(|()| ()).is_none(),
            "the writer waited for the hook"
        );
        let until = crate::clock::now() + time;
        while !other.hooks_leave(time) && crate::clock::now() < until {}
        assert!(other.hooks_leave(time) && !other.stands());
        assert!(other.hook_file().hook(|_| std::io::Result::Ok(())).is_err());
        // The next look finds the same bytes and times, and hooks the file again.
        let mut next = pin_as_manifest_object(&library.display().to_string());
        join_newly_opened(&mut next);
        let next = next.retain_inventory_target(next.pinned().next().unwrap().id);
        let next = next.unwrap();
        assert!(next.stands() && !next.hooks_leave(time) && other.hooks_leave(time));
        let hook = next.hook_file().hook(|_| std::io::Result::Ok(())).unwrap();
        assert!(hook.ask(|()| ()).is_some());

        given_up.end();
        assert!(given_up.hooks_leave(time), "it has new hooks");

        let mut other = std::fs::read(&library).unwrap();
        *other.last_mut().unwrap() ^= 1;
        std::thread::sleep(std::time::Duration::from_millis(30));
        std::fs::write(&library, other).unwrap();
        let until = crate::clock::now() + time;
        while !held.hooks_leave(time) && crate::clock::now() < until {}
        assert!(held.hooks_leave(time) && !pins.keeps_its_hooks(id));
    }
}

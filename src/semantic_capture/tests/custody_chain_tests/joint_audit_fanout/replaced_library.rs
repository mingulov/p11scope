//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A library is loaded again while calls are being told, as after a package
//! update. The batch looks at the process once more and goes on, however few
//! steps a pass has.

use super::*;
use crate::inventory_semantics::JointServiceProgress;

impl SigningScene {
    /// Library `file` is closed and loaded again: at another place, or at
    /// the same one.
    fn loaded_again(&mut self, file: u32, same_place: bool) {
        let mut held = self.machine.scene.real.h0.0.borrow_mut();
        let (base, epoch, global) = held.io.scan_input(file);
        let base = if same_place { base } else { base + 0x20_000 };
        held.io.scan_inputs.insert(file, (base, epoch + 1, global));
    }

    /// Something other than library `file` changes in the program.
    fn something_else_mapped(&mut self, file: u32) {
        let mut held = self.machine.scene.real.h0.0.borrow_mut();
        let (base, epoch, global) = held.io.scan_input(file);
        held.io.scan_inputs.insert(file, (base, epoch, global + 1));
    }

    /// Library `file` is closed and does not come back.
    fn closed(&mut self, file: u32) {
        self.loaded_again(file, true);
        let mut held = self.machine.scene.real.h0.0.borrow_mut();
        held.io.absent_files.insert(file);
    }

    /// The begin and the end of a call that a second thread makes.
    fn call_of_another_thread(&mut self, pid: u32, file: u32) -> ([u8; 224], [u8; 632]) {
        self.sequence += 1;
        let scene = &self.machine.scene;
        let (mut begin, _) = scene.encoded(pid, file, "C_CreateObject", self.sequence);
        let thread = u64::from(pid) + 1_000;
        begin[8..16].copy_from_slice(&thread.to_le_bytes());
        begin[24..32].copy_from_slice(&((u64::from(pid) << 32) | thread).to_le_bytes());
        let create = p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
        let end = end_bytes(&begin, create, 0, ENTRY_NS + 10);
        (begin, end)
    }

    fn looks(&self) -> u64 {
        let held = self.machine.scene.real.h0.0.borrow();
        held.capture.take_refresh_counts().scans
    }

    /// One signature is about to be told.
    fn with_one_signature() -> Self {
        let mut scene = Self::settled(1);
        let pid = scene.other.id();
        scene.sign_once(pid, 0);
        scene.machine.reach_phase("Audited");
        scene
    }
}

#[test]
fn a_library_loaded_again_does_not_stop_the_reader() {
    for same_place in [false, true] {
        for actions in [1, 2, 8192] {
            let mut scene = SigningScene::with_one_signature();
            scene.loaded_again(0, same_place);
            let published = (0..200).any(|_| {
                let progress = scene.machine.service(actions).unwrap();
                progress == JointServiceProgress::Published
            });
            let what = format!("{same_place} {actions} {:#?}", scene.rows());
            assert!(published, "the reader stands still: {what}");
            assert!(scene.looks() > 0, "{what}");
            // Nothing after the change goes to the key of the library before.
            let pid = scene.other.id();
            scene.sign_with(pid, &[0], 6);
            let keys = scene.keys_by_library(pid);
            assert_eq!(keys, [[5, 6]], "{same_place} {actions} {:#?}", scene.rows());
            let signer = std::process::id();
            assert_eq!(scene.keys_by_library(signer), [[5]], "the other program");
        }
    }
}

/// The library changes after every look at the program, or something else in
/// the program does in every pass.
#[test]
fn a_program_that_changes_all_the_time_holds_the_others_not_for_ever() {
    for library_itself in [true, false] {
        for actions in [1, 2, 8192] {
            let _clock = crate::clock::posed::pose();
            let mut scene = SigningScene::with_one_signature();
            if library_itself {
                scene.loaded_again(0, true);
            }
            let (mut looks, mut passes) = (scene.looks(), 0);
            let result = loop {
                passes += 1;
                crate::clock::sleep(std::time::Duration::from_millis(10));
                match scene.machine.service(actions) {
                    Ok(JointServiceProgress::Published) => break Ok(()),
                    Ok(_) => assert!(passes < 700, "still held after seven seconds"),
                    Err(reason) => break Err(reason),
                }
                if !library_itself {
                    scene.something_else_mapped(0);
                } else if scene.looks() > looks {
                    scene.loaded_again(0, true);
                }
                looks = scene.looks();
            };
            let what = format!(
                "{actions} looks {looks} passes {passes} {:#?}",
                scene.rows()
            );
            assert!(result.is_ok(), "{what}");
            // A look proves that the load of the call is gone, or the try
            // follows it in the same pass. Else no look is new enough for the
            // try behind it: after six seconds that program alone is given up.
            let held = !library_itself && actions < 8192;
            assert_eq!((passes >= 600, looks > 10), (held, held), "{what}");
            let signer = std::process::id();
            scene.sign_with(signer, &[0], 6);
            let keys = scene.keys_by_library(signer);
            assert_eq!(keys[0].iter().sum::<u64>(), 11, "{keys:?} {what}");
            let given_up = |row: &String| row.contains("joint stuck consumer parked");
            let rows = scene.rows();
            assert_eq!(rows.iter().any(given_up), held, "{what} {rows:#?}");
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Replaced { same_place: bool },
    Closed,
}

/// The second library of a program goes away under an open call. Whether the
/// call returns or not, no batch is refused or stands still, and the calls to
/// the first library, and those of another program, are told with their keys.
#[test]
fn a_call_open_at_the_change_holds_nobody() {
    use Change::*;
    let replaced = |same_place| Replaced { same_place };
    for change in [replaced(false), replaced(true), Closed] {
        for returns in [false, true] {
            for (actions, begin_alone) in [(1, false), (8192, false), (8192, true)] {
                let what = format!("{change:?} {returns} {actions} {begin_alone}");
                let mut scene = SigningScene::settled(2);
                let pid = scene.other.id();
                let (begin, end) = scene.call_of_another_thread(pid, 1);
                scene.record(&begin);
                if begin_alone {
                    scene.publish();
                }
                match change {
                    Replaced { same_place } => scene.loaded_again(1, same_place),
                    Closed => scene.closed(1),
                }
                if returns {
                    scene.record(&end);
                }
                let signer = std::process::id();
                for _ in 0..5 {
                    scene.sign_once(signer, 0);
                    scene.sign_once(pid, 0);
                    for _ in 0..200 {
                        let result = scene.machine.service(actions);
                        assert!(result.is_ok(), "{what} {result:?} {:#?}", scene.rows());
                    }
                }
                let phase = scene.machine.machine.diagnostic_snapshot_for_test().0;
                assert_ne!(phase, "Audited", "{what} {:#?}", scene.rows());
                let keys = scene.keys_by_library(signer);
                assert_eq!(keys, [[10], [5]], "{what} {:#?}", scene.rows());
                // While a call runs, later calls of its own program wait.
                let told = if returns { 10 } else { 5 };
                let keys = scene.keys_by_library(pid);
                assert_eq!(keys, [[told], [5]], "{what} {:#?}", scene.rows());
                if returns {
                    // Nothing of the call is kept after it was told.
                    let capture = scene.machine.scene.real.scene.coordinator.joint_capture();
                    let open = capture.adapter().retained_starts_for_test().len();
                    assert_eq!((scene.claims(), open), (0, 0), "{what}");
                }
            }
        }
    }
}

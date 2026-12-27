//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A program ends the use of its library with `C_Finalize` and starts it again:
//! its keys after that have rows of their own, also under an old handle number.

use super::*;

impl SigningScene {
    /// Like `settled`, with the calls that end and start a library hooked too.
    fn settled_for_restarts(modules: u32) -> Self {
        let files: Vec<u32> = (0..modules).collect();
        let functions = [
            "C_CreateObject",
            "C_SignInit",
            "C_SignUpdate",
            "C_SignFinal",
            "C_Finalize",
            "C_Initialize",
        ];
        let machine = MachineScene::with_initial_files_and_functions(
            modules as usize,
            &files,
            &functions,
            false,
        );
        Self::with_machine(machine, modules).settle()
    }

    fn one_call(&mut self, pid: u32, library: u32, function: &str) {
        self.sequence += 1;
        let sequence = self.sequence;
        self.machine.scene.push(pid, library, function, sequence);
    }

    fn restart(&mut self, pid: u32, library: u32) {
        self.one_call(pid, library, "C_Finalize");
        self.one_call(pid, library, "C_Initialize");
    }
}

/// The reader may see the end, the new start and the next signatures in one
/// batch or in several.
#[test]
fn a_restarted_library_has_new_keys() {
    for published_after in ["", "C_Finalize", "C_Initialize", "both"] {
        let mut scene = SigningScene::settled_for_restarts(1);
        let pid = scene.other.id();
        for signed in [3, 4, 2] {
            for function in ["C_Finalize", "C_Initialize"] {
                scene.one_call(pid, 0, function);
                if [function, "both"].contains(&published_after) {
                    scene.publish();
                    scene.drain();
                }
            }
            scene.sign_with(pid, &[0], signed);
        }
        let mut keys = scene.keys_by_library(pid);
        keys[0].sort_unstable();
        let rows = scene.rows();
        assert_eq!(keys, [[2, 3, 4, 5]], "{published_after} {rows:#?}");
        let signer = std::process::id();
        assert_eq!(scene.keys_by_library(signer), [[5]], "the other program");
    }
}

/// One of the two libraries of a program is restarted: the other one keeps
/// its key.
#[test]
fn the_other_library_keeps_its_key_over_a_restart() {
    let mut scene = SigningScene::settled_for_restarts(2);
    let pid = scene.other.id();
    scene.restart(pid, 1);
    scene.sign_with(pid, &[0, 1], 4);
    let mut keys = scene.keys_by_library(pid);
    keys[1].sort_unstable();
    assert_eq!(keys, [vec![9], vec![4, 5]], "{:#?}", scene.rows());
}

/// A call is lost just before or just after the restart. The keys go on with
/// new rows; the old row gets nothing any more.
#[test]
fn a_restart_beside_a_lost_call_has_new_keys() {
    for lost_first in [false, true] {
        let mut scene = SigningScene::settled_for_restarts(1);
        let pid = scene.other.id();
        if lost_first {
            scene.the_other_loses_a_call();
        }
        scene.restart(pid, 0);
        if !lost_first {
            scene.the_other_loses_a_call();
        }
        scene.publish();
        scene.drain();
        scene.sign_with(pid, &[0], 15);
        let keys = scene.keys_by_library(pid);
        let [before, after] = keys[0][..] else {
            panic!("{lost_first} {keys:?} {:#?}", scene.rows());
        };
        assert_eq!((before, after), (5, 15), "{lost_first} {:#?}", scene.rows());
    }
}

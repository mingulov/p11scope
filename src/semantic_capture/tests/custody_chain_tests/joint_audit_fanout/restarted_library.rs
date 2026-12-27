//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A program ends the use of its library with `C_Finalize` and starts it again:
//! its keys after that have rows of their own, also under an old handle number.

use super::*;

#[path = "restarted_by_threads.rs"]
mod restarted_by_threads;

impl SigningScene {
    /// Like `settled`, with the calls that end and start a library hooked too.
    pub(in super::super) fn settled_for_restarts(modules: u32) -> Self {
        Self::settled_for_restarts_with(modules, &[])
    }

    fn settled_for_restarts_with(modules: u32, more: &[&'static str]) -> Self {
        let files: Vec<u32> = (0..modules).collect();
        let mut functions = vec![
            "C_CreateObject",
            "C_SignInit",
            "C_SignUpdate",
            "C_SignFinal",
            "C_Finalize",
            "C_Initialize",
        ];
        functions.extend(more);
        let machine = MachineScene::with_initial_files_and_functions(
            modules as usize,
            &files,
            &functions,
            false,
        );
        Self::with_machine(machine, modules).settle()
    }

    pub(in super::super) fn one_call(&mut self, pid: u32, library: u32, function: &str) {
        self.sequence += 1;
        let sequence = self.sequence;
        self.machine.scene.push(pid, library, function, sequence);
    }

    pub(in super::super) fn restart(&mut self, pid: u32, library: u32) {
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

/// Another thread is inside a call while the library is restarted. The call
/// ends before, while or after the new keys are used.
#[test]
fn a_call_open_across_a_restart_hides_no_key() {
    for (case, publish_often) in [(0, false), (1, false), (0, true), (1, true)] {
        let mut scene = SigningScene::settled_for_restarts(1);
        let pid = scene.other.id();
        scene.sequence += 1;
        let (mut begin, _) = scene
            .machine
            .scene
            .encoded(pid, 0, "C_CreateObject", scene.sequence);
        let thread = u64::from(pid) + 1_000;
        begin[8..16].copy_from_slice(&thread.to_le_bytes());
        begin[24..32].copy_from_slice(&((u64::from(pid) << 32) | thread).to_le_bytes());
        let end = end_bytes(
            &begin,
            p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 10,
        );
        scene.record(&begin);
        for function in ["C_Finalize", "C_Initialize"] {
            if publish_often {
                scene.publish();
                scene.drain();
            }
            scene.one_call(pid, 0, function);
        }
        if case == 0 {
            scene.record(&end);
        }
        scene.sign_once(pid, 0);
        if case == 1 {
            scene.record(&end);
        }
        scene.sign_with(pid, &[0], 3);
        let keys = scene.keys_by_library(pid);
        assert_eq!(keys, [[5, 4]], "{case} {publish_often} {:#?}", scene.rows());
    }
}

/// An end of the library was missed: a call answers "not initialized" out of
/// nowhere. The old key gets nothing any more, and the reader does not stand
/// still over it.
#[test]
fn a_missed_end_does_not_stop_the_reader() {
    let mut scene = SigningScene::settled_for_restarts(1);
    let pid = scene.other.id();
    scene.sequence += 1;
    let (begin, end) = scene.machine.scene.encoded_with_rv(
        pid,
        0,
        "C_SignInit",
        scene.sequence,
        pkcs11_types::CkRv::CRYPTOKI_NOT_INITIALIZED.0,
    );
    scene.record(&begin);
    scene.record(&end);
    scene.one_call(pid, 0, "C_Initialize");
    scene.sign_with(pid, &[0], 6);
    let keys = scene.keys_by_library(pid);
    assert_eq!(keys[0][0], 5, "{keys:?} {:#?}", scene.rows());
    let signer = std::process::id();
    assert_eq!(scene.keys_by_library(signer), [[5]], "the other program");
}

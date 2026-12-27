//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! One thread ends the library and starts it again while a call of another
//! thread has not returned yet.

use super::*;
use pkcs11_types::CkRv;

/// A call of another thread that has not returned.
struct OpenCall {
    begin: [u8; 224],
    function: &'static str,
    sequence: u64,
}

impl SigningScene {
    fn another_thread_begins(&mut self, pid: u32, function: &'static str) -> OpenCall {
        self.sequence += 1;
        let (mut begin, _) = self.machine.scene.encoded(pid, 0, function, self.sequence);
        let thread = u64::from(pid) + 1_000;
        begin[8..16].copy_from_slice(&thread.to_le_bytes());
        begin[24..32].copy_from_slice(&((u64::from(pid) << 32) | thread).to_le_bytes());
        self.record(&begin);
        OpenCall {
            begin,
            function,
            sequence: self.sequence,
        }
    }

    /// The call returns after everything recorded so far.
    fn it_returns(&mut self, call: &OpenCall, rv: u64) {
        let lasted = (self.sequence - call.sequence) * 1_000 + 500;
        let at = ENTRY_NS + lasted;
        let mut end = if call.function == "C_SignInit" {
            use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
            end_bytes(&call.begin, OBJECT_ACTION_ACCESS, rv, at)
        } else {
            crate::semantics_objects::journal::tests::end_bytes_absent(&call.begin, rv, at)
        };
        if matches!(call.function, "C_Finalize" | "C_Initialize") {
            end[56..64].copy_from_slice(&p11scope_ebpf_common::SESSION_NONE.to_le_bytes());
        }
        self.record(&end);
    }

    fn told_not_initialized(&mut self, pid: u32) {
        self.sequence += 1;
        let rv = CkRv::CRYPTOKI_NOT_INITIALIZED.0;
        let scene = &self.machine.scene;
        let (begin, end) = scene.encoded_with_rv(pid, 0, "C_SignInit", self.sequence, rv);
        self.record(&begin);
        self.record(&end);
    }

    /// Both programs sign on. The restarted one has a key for each run, with
    /// `signed` uses, and no signature is without its key.
    fn two_keys_and_nothing_unknown(&mut self, mut signed: [u64; 2]) {
        let pid = self.other.id();
        let signer = std::process::id();
        for _ in 0..8 {
            self.sign_once(pid, 0);
            self.sign_once(signer, 0);
            self.publish();
            self.drain();
            let coordinator = &mut self.machine.scene.real.scene.coordinator;
            coordinator.pass_for_test();
        }
        signed[1] += 8;
        let uses = self.sign_uses(pid);
        let unknown: Vec<_> = uses.iter().filter(|row| row.0.is_none()).collect();
        assert!(unknown.is_empty(), "{uses:?} {:#?}", self.rows());
        assert_eq!(self.keys_by_library(pid), [signed], "{:#?}", self.rows());
        assert_eq!(self.keys_by_library(signer), [[13]], "nobody else notices");
        let told = format!("{:?}", self.rows());
        assert!(!told.contains("nseenFinalize"), "{told}");
    }

    /// The signatures of `pid` for each key, then those without a key:
    /// started, completed, failed, cancelled, unknown.
    fn sign_uses(&self, pid: u32) -> Vec<(Option<u64>, [u64; 5])> {
        let coordinator = &self.machine.scene.real.scene.coordinator;
        let caller = coordinator.adapter().live_id(pid);
        let registry = coordinator.registry();
        let own: Vec<_> = registry
            .instance_semantic_edges()
            .filter(|edge| Some(edge.caller) == caller)
            .map(|edge| edge.id)
            .collect();
        let keyuse = registry.keyuse_for_test();
        let keyed = keyuse
            .aggregates()
            .iter()
            .filter(|(key, _)| own.contains(&key.instance))
            .map(|(key, c)| {
                let counts = [c.started, c.completed, c.failed, c.cancelled, c.unknown];
                (Some(key.object), counts)
            });
        let unknown = keyuse
            .unknown_counters()
            .iter()
            .map(|c| [0, c.completed, c.failed, c.cancelled, c.unknown])
            .filter(|counts| *counts != [0; 5])
            .map(|counts| (None, counts));
        keyed.chain(unknown).collect()
    }
}

/// Two threads end the library, one starts it again, and the other one is told
/// "not initialized" only then.
#[test]
fn a_second_end_answers_after_the_restart() {
    let mut scene = SigningScene::settled_for_restarts(1);
    let pid = scene.other.id();
    let second = scene.another_thread_begins(pid, "C_Finalize");
    scene.restart(pid, 0);
    scene.sign_once(pid, 0);
    scene.it_returns(&second, CkRv::CRYPTOKI_NOT_INITIALIZED.0);
    scene.two_keys_and_nothing_unknown([5, 1]);
}

/// The healthy twin: another thread ends the library, nothing in between.
#[test]
fn another_thread_ends_the_library() {
    let mut scene = SigningScene::settled_for_restarts(1);
    let pid = scene.other.id();
    let end = scene.another_thread_begins(pid, "C_Finalize");
    scene.it_returns(&end, 0);
    scene.one_call(pid, 0, "C_Initialize");
    scene.two_keys_and_nothing_unknown([5, 0]);
}

/// A worker thread is told "not initialized" just before the `C_Finalize` of
/// the main thread returns.
#[test]
fn a_worker_is_told_while_the_end_runs() {
    let mut scene = SigningScene::settled_for_restarts(1);
    let pid = scene.other.id();
    let end = scene.another_thread_begins(pid, "C_Finalize");
    scene.told_not_initialized(pid);
    scene.it_returns(&end, 0);
    scene.one_call(pid, 0, "C_Initialize");
    scene.two_keys_and_nothing_unknown([5, 0]);
}

/// The `C_Initialize` of one thread returns before the `C_Finalize` of the
/// other one that came first, and the new run signs in between.
#[test]
fn a_start_returns_before_the_end_that_preceded_it() {
    let mut scene = SigningScene::settled_for_restarts(1);
    let pid = scene.other.id();
    scene.restart(pid, 0);
    let end = scene.another_thread_begins(pid, "C_Finalize");
    scene.one_call(pid, 0, "C_Initialize");
    scene.one_call(pid, 0, "C_CreateObject");
    for function in ["C_SignInit", "C_SignUpdate"] {
        scene.one_call(pid, 0, function);
    }
    scene.it_returns(&end, 0);
    scene.one_call(pid, 0, "C_SignFinal");
    scene.two_keys_and_nothing_unknown([5, 1]);
}

/// The last part of a signature began before the restart and returns after the
/// new run has begun a signature in a session of the same number. The new one
/// is neither ended nor cancelled by it.
#[test]
fn a_late_part_of_an_old_signature_does_not_end_the_new_one() {
    for rv in [
        CkRv::OK,
        CkRv::CRYPTOKI_NOT_INITIALIZED,
        CkRv::SESSION_HANDLE_INVALID,
        CkRv::OPERATION_NOT_INITIALIZED,
    ] {
        let mut scene = SigningScene::settled_for_restarts(1);
        let pid = scene.other.id();
        scene.one_call(pid, 0, "C_SignInit");
        scene.one_call(pid, 0, "C_SignUpdate");
        let old = scene.another_thread_begins(pid, "C_SignFinal");
        scene.restart(pid, 0);
        for function in ["C_CreateObject", "C_SignInit", "C_SignUpdate"] {
            scene.one_call(pid, 0, function);
        }
        scene.it_returns(&old, rv.0);
        let mut new_key = |last| {
            scene.sign_once(std::process::id(), 0);
            scene.publish();
            scene.drain();
            let uses = scene.sign_uses(pid);
            let [(Some(_), old), (Some(_), new), (None, lost)] = uses[..] else {
                panic!("{rv:?} {uses:?}");
            };
            assert_eq!(new, last, "{rv:?} the new key {uses:?}");
            // The old one was cancelled when its library ended.
            assert_eq!(old, [6, 5, 0, 0, 0], "{rv:?} the old key {uses:?}");
            assert_eq!(lost, [0, 0, 0, 1, 0], "{rv:?} {uses:?}");
            scene.one_call(pid, 0, "C_SignFinal");
        };
        new_key([1, 0, 0, 0, 0]);
        new_key([1, 1, 0, 0, 0]);
    }
}

/// A `C_SignInit` began before the restart and succeeds after it: nobody knows
/// how that signature ends, and it is told so, not hidden and not given to the
/// new key.
#[test]
fn a_late_begin_of_an_old_signature_is_told_as_unknown() {
    let mut scene = SigningScene::settled_for_restarts(1);
    let pid = scene.other.id();
    let old = scene.another_thread_begins(pid, "C_SignInit");
    scene.restart(pid, 0);
    for function in ["C_CreateObject", "C_SignInit", "C_SignUpdate"] {
        scene.one_call(pid, 0, function);
    }
    scene.it_returns(&old, 0);
    scene.one_call(pid, 0, "C_SignFinal");
    scene.sign_once(std::process::id(), 0);
    scene.publish();
    scene.drain();
    let uses = scene.sign_uses(pid);
    let [(Some(_), before), (Some(_), after), (None, lost)] = uses[..] else {
        panic!("{uses:?}");
    };
    assert_eq!(before, [5, 5, 0, 0, 0]);
    assert_eq!(after, [1, 1, 0, 0, 0]);
    assert_eq!(lost, [0, 0, 0, 0, 1]);
}

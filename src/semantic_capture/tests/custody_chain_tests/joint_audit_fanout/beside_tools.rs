//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! How far the loss of one process reaches: the keys of the others stay whole.

use super::*;

impl SigningScene {
    /// Signatures under each key of one process.
    fn keys_of(&self, pid: u32) -> Vec<u64> {
        let coordinator = &self.machine.scene.real.scene.coordinator;
        let caller = coordinator.adapter().live_id(pid);
        let edges = coordinator.registry().instance_semantic_edges();
        let own: Vec<_> = edges
            .filter(|edge| Some(edge.caller) == caller)
            .map(|edge| edge.id)
            .collect();
        let keys = self.keys().into_iter();
        keys.filter(|((instance, _), _)| own.contains(instance))
            .map(|(_, signed)| signed)
            .collect()
    }

    fn signer_keys(&self) -> [Vec<u64>; 2] {
        [std::process::id(), self.other.id()].map(|pid| self.keys_of(pid))
    }

    /// The records of one call of the tool: its begin and its end.
    fn tool_call(&mut self, tool: &OwnedStoppedChild) -> ([u8; 224], [u8; 632]) {
        self.sequence += 1;
        let scene = &self.machine.scene;
        scene.encoded(tool.id(), 0, "C_CreateObject", self.sequence)
    }

    fn record(&mut self, bytes: &[u8]) {
        let source = self.machine.scene.drain.source_mut();
        source.push_record(bytes.to_vec());
    }

    /// The program was killed inside the call.
    fn killed_in(&mut self, begin: &[u8; 224]) {
        let mut abandon = crate::semantics_objects::journal::tests::abandon_bytes(
            u64::from_le_bytes(begin[8..16].try_into().unwrap()),
            u64::from_le_bytes(begin[16..24].try_into().unwrap()),
            p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT,
            (TOOL.task_cookie, TOOL.exec_id),
        );
        abandon[24..32].copy_from_slice(&begin[24..32]);
        abandon[48..52].copy_from_slice(&begin[104..108]);
        abandon[56..64].copy_from_slice(&begin[48..56]);
        self.record(&abandon);
    }

    /// One batch of both signers, all of it under the keys known before.
    #[track_caller]
    fn signers_keep_their_keys(&mut self) {
        let before = self.fate();
        let known = self.signer_keys();
        self.sign(5);
        self.publish();
        self.drain();
        let signed = self.fate().signed - before.signed;
        assert_eq!(signed, self.all_of(5).signed, "{:#?}", self.rows());
        let wanted = known.map(|keys| keys.iter().map(|signed| signed + 5).collect::<Vec<_>>());
        assert_eq!(self.signer_keys(), wanted, "{:#?}", self.rows());
    }

    /// The other signer makes two calls. Of the second only the return is seen,
    /// by a hook that is gone when it is read.
    fn the_other_loses_a_call(&mut self) {
        let pid = self.other.id();
        self.sequence += 2;
        let sequence = self.sequence;
        let scene = &mut self.machine.scene;
        scene.push(pid, 0, "C_SignInit", sequence - 1);
        let (_, end) = scene.encoded(pid, 0, "C_SignFinal", sequence);
        self.record(&end[24..392]);
        let hooks = {
            let mut h0 = self.machine.scene.real.h0.0.borrow_mut();
            let slot = h0.io.slot(0, "C_SignFinal");
            let hooks = h0.io.endpoints.clone();
            h0.io.endpoints.retain(|(index, _, _)| *index != slot);
            hooks
        };
        self.publish();
        self.drain();
        self.machine.scene.real.h0.0.borrow_mut().io.endpoints = hooks;
    }

    fn claims(&self) -> usize {
        let coordinator = &self.machine.scene.real.scene.coordinator;
        let adapter = coordinator.joint_capture().adapter();
        adapter.invocation_claims_for_test().0
    }

    fn records_of_the_tool(&self) -> bool {
        let coordinator = &self.machine.scene.real.scene.coordinator;
        let adapter = coordinator.joint_capture().adapter();
        !adapter.unbound_staging_images_for_test().is_empty()
    }
}

/// A slow first call of a tool runs on while others sign.
#[test]
fn a_running_call_of_a_tool_does_not_hold_the_signers() {
    for known in [true, false] {
        let mut scene = SigningScene::settled(1);
        let tool = scene.tool_starts(known);
        let (begin, _) = scene.tool_call(&tool);
        scene.record(&begin);
        for _ in 0..3 {
            scene.signers_keep_their_keys();
        }
    }
}

/// A tool is killed inside its first call: nobody hands that call over.
#[test]
fn a_call_that_never_returns_does_not_hold_the_signers() {
    for known in [true, false] {
        let mut scene = SigningScene::settled(1);
        let tool = scene.tool_starts(known);
        let (begin, _) = scene.tool_call(&tool);
        scene.record(&begin);
        scene.signers_keep_their_keys();
        scene.killed_in(&begin);
        for _ in 0..3 {
            scene.signers_keep_their_keys();
        }
        assert!(!scene.records_of_the_tool(), "nothing is kept for it");
    }
}

/// The call of a process that never became a caller was read and routed.
#[test]
fn a_routed_call_without_a_caller_does_not_end_the_keys_of_others() {
    let mut scene = SigningScene::settled(1);
    let tool = scene.tool_starts(false);
    let (begin, end) = scene.tool_call(&tool);
    scene.record(&begin);
    scene.record(&end);
    for _ in 0..3 {
        scene.signers_keep_their_keys();
    }
    assert!(!scene.records_of_the_tool(), "nothing is kept for it");
}

/// A process with keys loses a call: its own keys end there, named. It goes
/// on with new ones, each time.
#[test]
fn a_process_that_loses_a_call_ends_only_its_own_keys() {
    let mut scene = SigningScene::settled(1);
    assert_eq!(scene.signer_keys(), [[5], [5]]);
    for lost in 1..=3 {
        scene.the_other_loses_a_call();
        assert_eq!(scene.claims(), 0, "its old claims are gone");
        let fate = scene.batch();
        assert_eq!(fate, scene.all_of(5), "{:#?}", scene.rows());
        let mine = 5 * (lost as u64 + 1);
        assert_eq!(scene.signer_keys(), [vec![mine], vec![5; lost + 1]]);
    }
    let mut ends = scene.rows();
    ends.retain(|row| row.contains("history_loss"));
    assert!(!ends.is_empty(), "its loss is named");
    assert!(ends.iter().all(|row| row.starts_with("Some")), "{ends:?}");
}

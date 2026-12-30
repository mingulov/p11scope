//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! How far the loss of one process reaches: the keys of the others stay whole.

use super::*;

#[path = "many_programs.rs"]
mod many_programs;
#[path = "two_libraries.rs"]
mod two_libraries;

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
    /// by a hook that nobody knows.
    fn the_other_loses_a_call(&mut self) {
        self.a_call_is_lost(true);
    }

    fn a_call_is_lost(&mut self, named: bool) {
        let pid = self.other.id();
        self.sequence += 2;
        let sequence = self.sequence;
        let scene = &mut self.machine.scene;
        scene.push(pid, 0, "C_SignInit", sequence - 1);
        let (_, mut end) = scene.encoded(pid, 0, "C_SignFinal", sequence);
        let slot = 24 + std::mem::offset_of!(p11scope_ebpf_common::Event, slot);
        end[slot..slot + 4].copy_from_slice(&60_000u32.to_le_bytes());
        if !named {
            let image = 24 + std::mem::offset_of!(p11scope_ebpf_common::Event, image);
            end[image..image + size_of::<ImageIdentity>()].fill(0);
        }
        self.record(&end[24..392]);
    }

    /// The next frame is audited, then thrown away before it is told.
    #[track_caller]
    fn throw_away_the_frame(&mut self) {
        self.machine.reach_phase("Audited");
        self.machine.native.fail_native_once = Some(SemanticRefusal::Unavailable);
        let refused = self.machine.service(1024);
        assert_eq!(refused, Err(SemanticRefusal::Unavailable));
        assert!(self.machine.rearm("semantic_unavailable").is_some());
    }

    /// Both sign once between two scan passes, `count` times.
    fn sign_with_passes(&mut self, count: usize) {
        for _ in 0..count {
            self.sign(1);
            self.publish();
            self.drain();
            let coordinator = &mut self.machine.scene.real.scene.coordinator;
            coordinator.pass_for_test();
        }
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
        scene.publish();
        scene.drain();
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

/// The frame that would tell of a lost call is thrown away, with more records
/// waiting than one step of work takes. The keys end all the same, nothing is
/// signed under them again, and the process gets a new one.
#[test]
fn a_thrown_away_frame_does_not_undo_the_end_of_the_keys() {
    for rows in [0, 97] {
        let mut scene = SigningScene::settled(1);
        let tool = scene.tool_starts(true);
        let (begin, _) = scene.tool_call(&tool);
        scene.record(&begin);
        scene.signers_keep_their_keys();
        if rows > 0 {
            let coordinator = &mut scene.machine.scene.real.scene.coordinator;
            let adapter = coordinator.joint_capture_mut().adapter_mut();
            adapter.populate_foreign_open_rows_for_test(rows);
        }
        scene.the_other_loses_a_call();
        scene.throw_away_the_frame();
        scene.sign_with_passes(15);
        let [mine, other] = scene.signer_keys();
        assert_eq!(mine, [25], "{:#?}", scene.rows());
        assert_eq!(other[0], 10, "{other:?}");
        assert!(
            other.len() == 2 && other[1] > 0,
            "{other:?} {:#?}",
            scene.rows()
        );
    }
}

/// A tool is cut off in its first call and goes on: its later calls get a key.
#[test]
fn a_process_cut_off_in_its_first_call_gets_a_key_later() {
    let mut scene = SigningScene::settled(1);
    let tool = scene.tool_starts(true);
    let (begin, _) = scene.tool_call(&tool);
    scene.record(&begin);
    scene.signers_keep_their_keys();
    scene.killed_in(&begin);
    scene.signers_keep_their_keys();
    for _ in 0..10 {
        for function in ["C_SignInit", "C_SignUpdate", "C_SignFinal"] {
            scene.sequence += 1;
            let sequence = scene.sequence;
            scene.machine.scene.push(tool.id(), 0, function, sequence);
        }
        scene.sign(1);
        scene.publish();
        scene.drain();
    }
    assert_eq!(scene.keys_of(tool.id()), [10], "{:#?}", scene.rows());
    assert_eq!(scene.signer_keys(), [[25], [25]]);
}

/// The same with a skipped hook, which ends the keys of all.
#[test]
fn a_thrown_away_frame_keeps_the_end_at_a_skipped_hook() {
    let mut scene = SigningScene::settled(1);
    scene.quiet();
    scene.skip(1);
    scene.check();
    scene.sign(1);
    scene.throw_away_the_frame();
    scene.sign_with_passes(15);
    for keys in scene.signer_keys() {
        assert_eq!(keys[0], 5, "{keys:?} {:#?}", scene.rows());
        assert!(
            keys.len() == 2 && keys[1] > 0,
            "{keys:?} {:#?}",
            scene.rows()
        );
    }
}

/// The same with a lost call that nobody can name, which ends the keys of all.
/// The new ones take longer: the first try fails and waits.
#[test]
fn a_thrown_away_frame_keeps_the_end_at_a_nameless_call() {
    let mut scene = SigningScene::settled(1);
    scene.a_call_is_lost(false);
    scene.throw_away_the_frame();
    scene.sign_with_passes(30);
    for keys in scene.signer_keys() {
        assert_eq!(keys[0], 5, "{keys:?} {:#?}", scene.rows());
        assert!(
            keys.len() == 2 && keys[1] > 0,
            "{keys:?} {:#?}",
            scene.rows()
        );
    }
}

/// A tool that has keys makes a call that is routed and then refused, because
/// its end is not settled. That ends its own history, by name, and nothing of
/// the signers.
#[test]
fn a_refused_call_of_a_tool_ends_only_its_own_keys() {
    let mut scene = SigningScene::settled(1);
    let tool = scene.tool_starts(true);
    for _ in 0..6 {
        for function in ["C_SignInit", "C_SignUpdate", "C_SignFinal"] {
            scene.sequence += 1;
            let sequence = scene.sequence;
            scene.machine.scene.push(tool.id(), 0, function, sequence);
        }
        scene.sign(1);
        scene.publish();
        scene.drain();
    }
    scene.sequence += 1;
    let sequence = scene.sequence;
    let machine = &mut scene.machine.scene;
    machine.push(tool.id(), 0, "C_CreateObject", sequence);
    let coordinator = &mut machine.real.scene.coordinator;
    let caller = coordinator.adapter().live_id(tool.id()).unwrap();
    let adapter = coordinator.adapter_mut();
    adapter.mark_leader_exit_pending(caller, Some(0));
    for _ in 0..3 {
        scene.signers_keep_their_keys();
    }
    let coordinator = &scene.machine.scene.real.scene.coordinator;
    let gaps = coordinator.joint_capture().model().project().gaps;
    assert_eq!(
        gaps,
        [(crate::semantics_objects::ObjectGap::OutcomeLost, 1)]
    );
    let named = format!("Some({caller:?}) semantic input refused: custody");
    assert!(scene.rows().contains(&named), "{:#?}", scene.rows());
}

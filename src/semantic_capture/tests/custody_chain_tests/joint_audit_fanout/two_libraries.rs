//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! One process uses two libraries: each has keys of its own, whenever it is
//! used for the first time and whatever happens to the other.

use super::*;

#[path = "restarted_library.rs"]
mod restarted_library;

impl SigningScene {
    fn sign_once(&mut self, pid: u32, module: u32) {
        for function in ["C_SignInit", "C_SignUpdate", "C_SignFinal"] {
            self.sequence += 1;
            let sequence = self.sequence;
            self.machine.scene.push(pid, module, function, sequence);
        }
    }

    /// Signatures under each key of one process, for each of its libraries.
    fn keys_by_library(&self, pid: u32) -> Vec<Vec<u64>> {
        let real = &self.machine.scene.real;
        let coordinator = &real.scene.coordinator;
        let caller = coordinator.adapter().live_id(pid);
        let registry = coordinator.registry();
        let keys = self.keys();
        let signed_with = |file: usize| {
            let module = registry.module_id_for(&real.modules[file].0);
            let edges = registry.instance_semantic_edges();
            let own: Vec<_> = edges
                .filter(|edge| Some(edge.caller) == caller && Some(edge.module) == module)
                .map(|edge| edge.id)
                .collect();
            let rows = keys.iter();
            rows.filter(|((instance, _), _)| own.contains(instance))
                .map(|(_, signed)| *signed)
                .collect()
        };
        (0..self.modules as usize).map(signed_with).collect()
    }

    /// One signature of `pid` with each of these libraries, `count` times.
    fn sign_with(&mut self, pid: u32, libraries: &[u32], count: usize) {
        for _ in 0..count {
            for library in libraries {
                self.sign_once(pid, *library);
            }
            self.publish();
            self.drain();
            let coordinator = &mut self.machine.scene.real.scene.coordinator;
            coordinator.pass_for_test();
        }
    }
}

/// A program uses its second library only later: no call is lost, and each
/// signature is counted under the one key of its library.
#[test]
fn a_library_used_later_has_a_key_beside_the_first() {
    let mut scene = SigningScene::settled(2);
    let tool = scene.tool_starts(true);
    scene.sign_with(tool.id(), &[0], 3);
    assert_eq!(scene.keys_by_library(tool.id()), [vec![3], vec![]]);
    scene.sign_with(tool.id(), &[0, 1], 5);
    let keys = scene.keys_by_library(tool.id());
    assert_eq!(keys, [[8], [5]], "{:#?}", scene.rows());
    let known = scene.signer_keys();
    assert_eq!(known, [[5, 5], [5, 5]], "the others notice nothing");
}

/// The same while other programs sign too: there are more libraries in use
/// than one pass proves again, so the first call of the second library also
/// comes when it is not its turn. A signature made between two turns counts
/// for its library, but not under a key.
#[test]
fn a_library_used_later_has_a_key_on_a_busy_machine() {
    for before in 3..6 {
        let mut scene = SigningScene::settled(2);
        let tool = scene.tool_starts(true);
        for round in 0..before + 7 {
            scene.sign_once(tool.id(), 0);
            if round >= before {
                scene.sign_once(tool.id(), 1);
            }
            scene.sign(1);
            for _ in 0..500 {
                scene.machine.service(1).unwrap();
            }
        }
        let keys = scene.keys_by_library(tool.id());
        let coordinator = &scene.machine.scene.real.scene.coordinator;
        let caller = coordinator.adapter().live_id(tool.id());
        let edges = coordinator.registry().instance_semantic_edges();
        let own = edges.filter(|edge| Some(edge.caller) == caller);
        let unproven: Vec<_> = own.map(|edge| edge.historical_only_returns / 3).collect();
        for (library, signed) in [before + 7, 7].into_iter().enumerate() {
            let [with_key] = keys[library][..] else {
                panic!("one key for library {library} after {before}: {keys:?}");
            };
            assert!(with_key > signed / 2, "{keys:?}");
            assert_eq!(with_key + unproven[library], signed, "{unproven:?}");
        }
    }
}

/// The same after a lost call: it ends the keys of both libraries, and both go
/// on with new ones, whichever is used first. If the frame that tells of the
/// loss is thrown away, the new keys come one after the other.
#[test]
fn both_libraries_go_on_after_a_lost_call() {
    for thrown_away in [false, true] {
        for first in [0, 1] {
            let mut scene = SigningScene::settled(2);
            let pid = scene.other.id();
            scene.the_other_loses_a_call();
            if thrown_away {
                scene.throw_away_the_frame();
            } else {
                scene.publish();
                scene.drain();
            }
            scene.sign_with(pid, &[first], 4);
            scene.sign_with(pid, &[0, 1], 15);
            let keys = scene.keys_by_library(pid);
            let what = format!("{thrown_away} {first} {keys:?} {:#?}", scene.rows());
            for (library, keys) in keys.iter().enumerate() {
                let [before, after] = keys[..] else {
                    panic!("one key before the loss, one behind it: {what}");
                };
                let alone = if library == first as usize { 4 } else { 0 };
                assert_eq!(before, 5, "{what}");
                assert!((15..=15 + alone).contains(&after), "{what}");
            }
        }
    }
}

/// The second library was seen missing before the calls of the first were
/// told. Its key cannot begin back there: it begins where it is first used.
#[test]
fn a_library_seen_missing_earlier_has_a_key_beside_the_first() {
    use crate::semantics_objects::journal::BirthKind;
    let pid = std::process::id();
    let mut fixture = MachineScene::absence_scene(2);
    fixture.wait_absence(1);
    fixture.scene.push(pid, 0, "C_CreateObject", 2);
    fixture.published();
    assert!(fixture.pending_absence(1).is_some(), "still waiting");
    fixture.appear(1, 2);
    fixture.scene.push(pid, 1, "C_CreateObject", 3);
    fixture.published();
    let births = fixture.native.birth_outcomes.iter();
    let second: Vec<_> = births.filter(|(file, _)| *file == 1).collect();
    assert_eq!(second, [&(1, Ok(BirthKind::AttachObserved))]);
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.registry().joint_feeds(), 2);
    let model = coordinator.joint_capture().model().project();
    let live = model.objects.iter();
    let live = live.filter(|object| object.lifetime == Lifetime::Live);
    assert_eq!(live.count(), 2, "the object of each library");
}

/// The second library was seen missing before a loss that ended all keys. Its
/// first call behind the loss has no key, which is named; the next ones have.
#[test]
fn a_library_seen_missing_before_a_loss_has_a_key() {
    use crate::semantics_objects::journal::BirthKind;
    let pid = std::process::id();
    let mut fixture = MachineScene::absence_scene(2);
    fixture.wait_absence(1);
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let caller = coordinator.adapter().live_id(pid).unwrap();
    coordinator.reference_mark_tail(caller);
    fixture.push_quiet();
    fixture.published();
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.registry().joint_feeds(), 0, "all ended");
    fixture.appear(1, 2);
    fixture.scene.push(pid, 1, "C_CreateObject", 2);
    fixture.published();
    let births = fixture.native.birth_outcomes.iter();
    let second: Vec<_> = births.filter(|(file, _)| *file == 1).collect();
    assert_eq!(second, [&(1, Ok(BirthKind::AttachObserved))]);
    fixture.scene.push(pid, 1, "C_CreateObject", 3);
    fixture.published();
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(registry.joint_feeds(), 1);
    let mut told = registry.gaps().iter();
    assert!(told.any(|gap| gap.reason.contains("fallback_fenced calls=1 ")));
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! More programs start together than one step binds or one tick scans.

use super::*;

const PROGRAMS: usize = 11;
const FIRST_COOKIE: u64 = 100;

impl SigningScene {
    /// These programs are found but not bound yet, and each has already made
    /// a key and signed `count` times with it.
    fn programs_start_together(&mut self, count: usize) -> Vec<OwnedStoppedChild> {
        let programs: Vec<_> = (0..PROGRAMS).map(|_| OwnedStoppedChild::new()).collect();
        for (at, program) in programs.iter().enumerate() {
            let caller = self.tool_is_found(program);
            let real = &mut self.machine.scene.real;
            let adapter = real.scene.coordinator.adapter();
            let pin = adapter.shared_semantic_custody(caller).unwrap();
            let image = ImageIdentity {
                task_cookie: FIRST_COOKIE + at as u64,
                exec_id: 0,
            };
            let mut h0 = real.h0.0.borrow_mut();
            h0.io.targets.insert(program.id(), (pin, image));
        }
        // The records tell the time by their number: a call is not older than
        // its program, to the tick of the clock that dates the program.
        std::thread::sleep(std::time::Duration::from_millis(30));
        self.sequence = self.sequence.max(crate::clock::boot_ns().unwrap() / 1_000);
        for program in &programs {
            self.sequence += 1;
            let scene = &mut self.machine.scene;
            scene.push(program.id(), 0, "C_CreateObject", self.sequence);
        }
        for _ in 0..count {
            self.all_sign_once(&programs);
        }
        programs
    }

    fn all_sign_once(&mut self, programs: &[OwnedStoppedChild]) {
        for program in programs {
            self.sign_once(program.id(), 0);
        }
    }

    fn keys_of_all(&self, programs: &[OwnedStoppedChild]) -> Vec<Vec<u64>> {
        let ids = programs.iter().map(OwnedStoppedChild::id);
        ids.map(|pid| self.keys_of(pid)).collect()
    }
}

#[test]
fn programs_that_start_together_all_have_their_key() {
    let mut scene = SigningScene::settled(1);
    let programs = scene.programs_start_together(3);
    scene.drain();
    scene.all_sign_once(&programs);
    scene.sign(1);
    scene.publish();
    scene.drain();
    let keys = scene.keys_of_all(&programs);
    assert_eq!(keys, vec![vec![4]; PROGRAMS], "{:#?}", scene.rows());
    assert_eq!(scene.signer_keys(), [[6], [6]], "nobody else notices");
}

/// One of them can never be read and one ended before its scan. Each has its
/// turn, and then the others go on without it.
#[test]
fn a_program_that_cannot_be_read_does_not_hold_the_others() {
    let mut scene = SigningScene::settled(1);
    let programs = scene.programs_start_together(3);
    scene.machine.reach_phase("AwaitH0");
    let (unreadable, ended) = (6, 9);
    {
        let mut h0 = scene.machine.scene.real.h0.0.borrow_mut();
        h0.io.script.fail_cookie = Some(FIRST_COOKIE + unreadable as u64);
        h0.io.targets.remove(&programs[ended].id());
    }
    scene.drain();
    scene.sign(1);
    scene.publish();
    scene.drain();
    let keys = scene.keys_of_all(&programs);
    for (at, keys) in keys.iter().enumerate() {
        let wanted: &[u64] = if [unreadable, ended].contains(&at) {
            &[]
        } else {
            &[3]
        };
        assert_eq!(keys, wanted, "{at}: {:#?}", scene.rows());
    }
    assert_eq!(scene.signer_keys(), [[6], [6]], "nobody else notices");
}

/// The capture ends while some still wait for their scan: they have it first.
#[test]
fn programs_that_wait_at_the_end_have_their_key_too() {
    let mut scene = SigningScene::settled(1);
    let programs = scene.programs_start_together(3);
    scene.machine.reach_phase("AwaitH0");
    scene.machine.service(1).unwrap();
    scene.finish();
    let keys = scene.keys_of_all(&programs);
    assert_eq!(keys, vec![vec![3]; PROGRAMS], "{:#?}", scene.rows());
}

/// Some of the programs restart their library while the collection waits for
/// the scans of the others: before, during and after their own scan.
#[test]
fn programs_that_restart_while_others_are_scanned_have_both_keys() {
    let restarting = [1, 6, 10];
    for steps in [0, 1, 2] {
        let mut scene = SigningScene::settled_for_restarts(1);
        let programs = scene.programs_start_together(3);
        if steps > 0 {
            scene.machine.reach_phase("AwaitH0");
            scene.machine.service(steps).unwrap();
        }
        for at in restarting {
            let pid = programs[at].id();
            scene.restart(pid, 0);
            scene.sign_once(pid, 0);
            scene.sign_once(pid, 0);
        }
        scene.sign(1);
        scene.publish();
        scene.drain();
        for (at, mut keys) in scene.keys_of_all(&programs).into_iter().enumerate() {
            keys.sort_unstable();
            let wanted: &[u64] = if restarting.contains(&at) {
                &[2, 3]
            } else {
                &[3]
            };
            assert_eq!(keys, wanted, "{steps} {at}");
        }
    }
}

/// One program cannot be read for a moment. It has no key names from then on,
/// but its signatures stay counted and the reason is told.
#[test]
fn a_program_that_could_not_be_read_once_stays_counted() {
    let mut scene = SigningScene::settled(1);
    let programs = scene.programs_start_together(3);
    scene.machine.reach_phase("AwaitH0");
    let fail = |scene: &mut SigningScene, cookie: Option<u64>| {
        let h0 = &scene.machine.scene.real.h0.0;
        h0.borrow_mut().io.script.fail_cookie = cookie;
    };
    fail(&mut scene, Some(FIRST_COOKIE + 6));
    scene.machine.reach_phase("Preparing");
    fail(&mut scene, None);
    for _ in 0..4 {
        scene.all_sign_once(&programs);
        scene.sign(1);
        scene.publish();
        scene.drain();
        scene.machine.scene.real.scene.coordinator.pass_for_test();
    }
    let registry = scene.machine.scene.real.scene.coordinator.registry();
    let unknown = registry.keyuse_for_test().unknown_counters().iter();
    let unknown: u64 = unknown.map(|c| c.completed).sum();
    let rows = scene.rows();
    assert_eq!(unknown, 7, "its signatures stay counted: {rows:#?}");
    assert!(
        rows.iter().any(|row| row.contains("CallsBeforeStart")),
        "{rows:#?}"
    );
}

/// Programs that use several libraries start together. One step binds four
/// pairs of program and library, so it does not reach every program.
#[test]
fn programs_with_several_libraries_start_together() {
    for libraries in [2, 3] {
        let mut scene = SigningScene::settled(libraries);
        let programs = scene.programs_start_together(0);
        for program in &programs {
            for library in 0..libraries {
                if library != 0 {
                    scene.one_call(program.id(), library, "C_CreateObject");
                }
                scene.sign_once(program.id(), library);
            }
        }
        scene.sign(1);
        scene.publish();
        scene.drain();
        for program in &programs {
            let keys = scene.keys_by_library(program.id());
            let wanted = vec![vec![1]; libraries as usize];
            assert_eq!(keys, wanted, "{:#?}", scene.rows());
        }
    }
}

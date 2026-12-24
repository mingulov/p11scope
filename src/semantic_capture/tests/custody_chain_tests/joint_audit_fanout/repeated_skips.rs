//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// A program start skips several hooks within milliseconds, so the next skip
/// meets the reader at any point of its restart after the first one. Key
/// tracking must come back from each of them.
impl SigningScene {
    /// Up to `steps` single steps; ends early when `done` says so.
    #[track_caller]
    fn steps(&mut self, steps: usize, course: &dyn std::fmt::Debug, done: impl Fn(&Self) -> bool) {
        for _ in 0..steps {
            if done(self) {
                return;
            }
            if let Err(refusal) = self.machine.service(1) {
                let phase = self.machine.machine.diagnostic_snapshot_for_test().0;
                panic!(
                    "{refusal:?} in {phase} after {course:?}: {:#?}",
                    self.rows()
                );
            }
        }
    }

    /// Batches until one is counted completely, with its keys. Each call is
    /// counted or lost: `made` were made since `start`.
    #[track_caller]
    fn batches_until_well(
        &mut self,
        limit: usize,
        (start, mut made): (Fate, u64),
        course: &dyn std::fmt::Debug,
    ) -> usize {
        let judged = |scene: &Self| (scene.fate() - start).joined + (scene.fate() - start).shed;
        self.steps(9000, course, |scene| judged(scene) >= made);
        assert_eq!(judged(self), made, "{course:?}: {:#?}", self.rows());
        for batch in 0..limit {
            let (before, all) = (self.fate(), self.all_of(5));
            self.sign(5);
            made += all.joined;
            self.steps(9000, course, |scene| judged(scene) >= made);
            // The keys follow the calls with the next publication.
            self.steps(200, course, |scene| {
                (scene.fate() - before).signed >= all.signed
            });
            assert_eq!(judged(self), made, "{course:?}: {:#?}", self.rows());
            if self.fate() - before == all {
                return batch;
            }
        }
        panic!("no keys after {course:?}: {:#?}", self.rows());
    }
}

fn skips_at_distances(skips: usize, calls: bool) {
    let mut failed = Vec::new();
    for distance in 0..60 {
        let course = (skips, calls, distance);
        let run = std::panic::catch_unwind(|| {
            let mut scene = SigningScene::settled(1);
            scene.quiet();
            let start = scene.fate();
            scene.skip(1);
            scene.check();
            for _ in 1..skips {
                scene.steps(distance, &course, |_| false);
                if calls {
                    scene.sign(3);
                    scene.check();
                }
                scene.skip(1);
                scene.check();
            }
            let between = if calls { skips as u64 - 1 } else { 0 };
            let made = between * scene.all_of(3).joined;
            scene.batches_until_well(4, (start, made), &course)
        });
        if !matches!(run, Ok(0 | 1)) {
            failed.push((distance, run.ok()));
        }
    }
    assert!(
        failed.is_empty(),
        "{skips} skips, calls {calls}: {failed:?}"
    );
}

#[test]
fn keys_come_back_after_two_skips_at_any_distance() {
    skips_at_distances(2, false);
}

#[test]
fn keys_come_back_after_two_skips_with_calls_between() {
    skips_at_distances(2, true);
}

#[test]
fn keys_come_back_after_three_skips_at_any_distance() {
    skips_at_distances(3, false);
}

#[test]
fn keys_come_back_after_three_skips_with_calls_between() {
    skips_at_distances(3, true);
}

fn random_order(seed: u64) {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % below
    };
    let mut scene = SigningScene::settled(1);
    let start = scene.fate();
    let mut made = 0;
    let mut course = vec![format!("seed {seed}")];
    for _ in 0..4 + next(8) {
        match next(5) {
            0 => {
                let count = 1 + next(4);
                scene.sign(count as usize);
                made += scene.all_of(count).joined;
                course.push(format!("sign {count}"));
            }
            1 => {
                scene.skip(1);
                course.push("skip".into());
            }
            2 => {
                scene.check();
                course.push("check".into());
            }
            _ => {
                let steps = 1 + next(60);
                scene.steps(steps as usize, &course, |_| false);
                course.push(format!("run {steps}"));
            }
        }
    }
    scene.check();
    scene.batches_until_well(8, (start, made), &course);
}

fn random_orders(seeds: std::ops::Range<u64>) {
    let failed: Vec<_> = seeds
        .filter(|seed| std::panic::catch_unwind(|| random_order(*seed)).is_err())
        .collect();
    assert!(failed.is_empty(), "seeds {failed:?}");
}

#[test]
fn keys_come_back_after_skips_in_random_orders_1() {
    random_orders(0..90);
}

#[test]
fn keys_come_back_after_skips_in_random_orders_2() {
    random_orders(90..180);
}

#[test]
fn keys_come_back_after_skips_in_random_orders_3() {
    random_orders(180..270);
}

#[test]
fn keys_come_back_after_skips_in_random_orders_4() {
    random_orders(270..360);
}

/// A lane without key histories has none to end: it waits for calls again,
/// and these count.
#[test]
fn a_skip_in_a_quiet_time_makes_no_empty_rounds_without_a_journal() {
    use crate::inventory_semantics::JointServiceProgress::Published;
    let mut machine = MachineScene::unlinked(1);
    machine.prime_unlinked();
    let rounds = |machine: &mut MachineScene| {
        let services = (0..2000).map(|_| machine.service(1).unwrap());
        services
            .filter(|progress| matches!(progress, Published))
            .count()
    };
    assert_eq!(rounds(&mut machine), 0);
    for skip in 1..4 {
        let h0 = machine.scene.real.h0.clone();
        h0.0.borrow_mut().io.script.hooks.unseen = 1;
        h0.0.borrow_mut()
            .io
            .script
            .check_hooks(&machine.scene.drain);
        assert!(rounds(&mut machine) <= 2);
        let before = machine.api_returns_total();
        machine
            .scene
            .push(std::process::id(), 0, "C_CreateObject", 1 + skip);
        assert_eq!(rounds(&mut machine), 1);
        assert_eq!(machine.api_returns_total(), before + 1);
    }
}

/// The capture ends while the reader begins again after two skips.
#[test]
fn the_final_read_goes_on_behind_two_skips() {
    let mut failed = Vec::new();
    for distance in 0..60 {
        let run = std::panic::catch_unwind(|| {
            let mut scene = SigningScene::settled(1);
            scene.quiet();
            let start = scene.fate();
            scene.skip(1);
            scene.check();
            scene.steps(distance, &distance, |_| false);
            scene.skip(1);
            scene.check();
            scene.sign(3);
            scene.finish();
            assert_eq!(scene.fate() - start, scene.all_of(3), "{:#?}", scene.rows());
        });
        if run.is_err() {
            failed.push(distance);
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

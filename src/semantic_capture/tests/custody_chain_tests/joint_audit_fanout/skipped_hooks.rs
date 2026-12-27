//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;

#[path = "lost_after_skip.rs"]
mod lost_after_skip;
#[path = "repeated_skips.rs"]
mod repeated_skips;

/// Two processes sign without a pause while the kernel skips hook runs.
/// Everything above the substituted reads is the product: the tick, the
/// lane, the commit machine and the registry.
struct SigningScene {
    machine: MachineScene,
    /// The second process.
    other: OwnedStoppedChild,
    /// Both processes load this many modules and use them in turn.
    modules: u32,
    sequence: u64,
    /// Calls of other processes that ended before they could be routed.
    tool_calls: u64,
}

const OTHER: ImageIdentity = ImageIdentity {
    task_cookie: 72,
    exec_id: 0,
};

/// What became of the calls so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fate {
    joined: u64,
    shed: u64,
    /// Signatures that are counted for a key.
    signed: u64,
}

impl std::ops::Sub for Fate {
    type Output = Self;
    fn sub(self, before: Self) -> Self {
        Self {
            joined: self.joined - before.joined,
            shed: self.shed - before.shed,
            signed: self.signed - before.signed,
        }
    }
}

impl SigningScene {
    fn new(modules: u32) -> Self {
        Self::with_machine(MachineScene::new(modules as usize), modules)
    }

    fn with_machine(mut machine: MachineScene, modules: u32) -> Self {
        let other = OwnedStoppedChild::new();
        let caller = super::super::sem1_feed::admit_mapped(&mut machine.scene.real, other.id());
        super::super::sem1_feed::production_bind(
            &mut machine.scene.real,
            caller,
            other.id(),
            OTHER,
        );
        let mut scene = Self {
            machine,
            other,
            modules,
            sequence: 0,
            tool_calls: 0,
        };
        scene.call("C_CreateObject");
        scene
    }

    /// The same call in every module of both processes.
    fn call(&mut self, function: &str) {
        for pid in [std::process::id(), self.other.id()] {
            for module in 0..self.modules {
                self.sequence += 1;
                let scene = &mut self.machine.scene;
                scene.push(pid, module, function, self.sequence);
            }
        }
    }

    /// `count` signatures in each module of each process: three calls each.
    fn sign(&mut self, count: usize) {
        for _ in 0..count {
            for function in ["C_SignInit", "C_SignUpdate", "C_SignFinal"] {
                self.call(function);
            }
        }
    }

    fn publish(&mut self) {
        self.machine.published();
    }

    /// Publish until every call was read.
    #[track_caller]
    fn drain(&mut self) -> usize {
        for passes in 0..32 {
            if self.machine.scene.drain.source().pending_records() == 0 {
                return passes;
            }
            self.publish();
        }
        panic!("the reader stands still: {:#?}", self.rows());
    }

    /// No call comes: the machine waits with an open, empty quantum.
    fn quiet(&mut self) {
        self.machine.reach_phase("Collecting");
        for _ in 0..8 {
            self.machine.service(1).unwrap();
        }
    }

    /// Hooks are skipped from now on; nobody has seen it yet.
    fn skip(&mut self, runs: u64) {
        self.hooks(|hooks| hooks.unseen += runs);
    }

    /// Some reader checks the hooks, as every scan and every seal does.
    fn check(&mut self) {
        let h0 = self.machine.scene.real.h0.clone();
        let script = &mut h0.0.borrow_mut().io.script;
        script.check_hooks(&self.machine.scene.drain);
    }

    fn hooks(&mut self, change: impl FnOnce(&mut HookMisses)) {
        let h0 = self.machine.scene.real.h0.clone();
        change(&mut h0.0.borrow_mut().io.script.hooks);
    }

    fn fate(&self) -> Fate {
        let real = &self.machine.scene.real;
        let (_, _, shed, _) = real.lane.semantic_stop_call_counts();
        let keyuse = real.scene.coordinator.registry().keyuse_for_test();
        Fate {
            joined: self.machine.api_returns_total(),
            shed,
            signed: keyuse.aggregates().values().map(|row| row.completed).sum(),
        }
    }

    /// Signatures for each key, as the report would name it.
    fn keys(&self) -> BTreeMap<(RegistryInstanceId, u64), u64> {
        let registry = self.machine.scene.real.scene.coordinator.registry();
        let mut keys = BTreeMap::new();
        for (key, row) in registry.keyuse_for_test().aggregates() {
            *keys.entry((key.instance, key.object)).or_default() += row.completed;
        }
        keys
    }

    fn rows(&self) -> Vec<String> {
        let registry = self.machine.scene.real.scene.coordinator.registry();
        let rows = registry.gaps().iter();
        rows.map(|gap| format!("{:?} {}: {}", gap.caller, gap.subject, gap.reason))
            .collect()
    }
}

impl SigningScene {
    /// Key tracking runs: the first batch was sealed.
    fn settled(modules: u32) -> Self {
        Self::new(modules).settle()
    }

    fn settle(mut self) -> Self {
        self.publish();
        assert_eq!(self.batch(), self.all_of(5), "{:#?}", self.rows());
        self
    }

    /// What `count` signatures per module and process become when nothing
    /// is lost.
    fn all_of(&self, count: u64) -> Fate {
        let signed = 2 * u64::from(self.modules) * count;
        Fate {
            joined: 3 * signed,
            shed: 0,
            signed,
        }
    }

    fn lost(&self, count: u64) -> Fate {
        Fate {
            joined: 0,
            shed: self.all_of(count).joined,
            signed: 0,
        }
    }

    /// What the course of events makes of the calls it covers.
    fn course(&mut self, events: impl FnOnce(&mut Self)) -> Fate {
        let before = self.fate();
        events(self);
        self.drain();
        let fate = self.fate() - before;
        // Every other call that was lost is counted under the skipped hooks.
        let held = self.machine.scene.real.h0.0.borrow();
        let named = held.capture.router.unknown_counts();
        assert_eq!(
            named.values().sum::<u64>() - self.tool_calls,
            named.get(&UnknownReason::FaultEra).copied().unwrap_or(0),
            "{named:?}"
        );
        fate
    }

    /// The capture ends.
    #[track_caller]
    fn finish(&mut self) {
        use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
        self.machine.enable_finish_fixture(Vec::new());
        self.machine.begin_finish().unwrap();
        let finished = (0..8192).any(|_| {
            let progress = self.machine.poll_finish(1);
            matches!(progress, Ok(JointCommitProgress::Published(_)))
        });
        assert!(finished, "{:#?}", self.rows());
        assert_eq!(self.machine.scene.drain.source().pending_records(), 0);
    }

    /// One more batch, some time later.
    fn batch(&mut self) -> Fate {
        self.course(|scene| {
            scene.sign(5);
            scene.publish();
        })
    }

    #[track_caller]
    fn assert_recovered(&mut self) {
        let fate = self.batch();
        assert_eq!(fate, self.all_of(5), "{:#?}", self.rows());
    }
}

#[test]
fn a_skip_costs_only_the_calls_since_the_last_check() {
    for modules in [1, 2] {
        let mut scene = SigningScene::settled(modules);
        let fate = scene.course(|scene| {
            scene.sign(8);
            scene.check();
            scene.skip(35);
            scene.sign(1);
        });
        let kept = scene.all_of(8);
        let shed = scene.lost(1).shed;
        assert_eq!(fate, Fate { shed, ..kept }, "{:#?}", scene.rows());
        scene.assert_recovered();
    }
}

#[test]
fn calls_nobody_checked_are_lost_and_the_next_ones_count() {
    for modules in [1, 2] {
        let mut scene = SigningScene::settled(modules);
        let fate = scene.course(|scene| {
            scene.sign(8);
            scene.skip(35);
        });
        assert_eq!(fate, scene.lost(8), "{:#?}", scene.rows());
        scene.assert_recovered();
    }
}

#[test]
fn skips_in_every_pass_cost_the_calls_between_them() {
    let mut scene = SigningScene::settled(2);
    let fate = scene.course(|scene| {
        for _ in 0..5 {
            scene.sign(4);
            scene.check();
            scene.skip(1);
            scene.publish();
        }
    });
    // No scan ran between two skips, so nothing proves the later calls.
    let kept = scene.all_of(4);
    let shed = scene.lost(16).shed;
    assert_eq!(fate, Fate { shed, ..kept }, "{:#?}", scene.rows());
    scene.assert_recovered();
}

#[test]
fn a_skip_during_the_scan_after_a_skip_costs_no_later_call() {
    // The scan that follows the skip at once, or a later one: then the calls
    // of that batch have a scan before them and a clean check behind them.
    for at_once in [true, false] {
        let mut scene = SigningScene::settled(2);
        let fate = scene.course(|scene| {
            scene.sign(4);
            scene.skip(1);
            scene.hooks(|hooks| hooks.in_next_scan = u64::from(at_once));
        });
        assert_eq!(fate, scene.lost(4), "{at_once}: {:#?}", scene.rows());
        scene.hooks(|hooks| hooks.in_next_scan += u64::from(!at_once));
        scene.assert_recovered();
        scene.assert_recovered();
    }
}

#[test]
fn a_skip_after_the_calls_are_staged_costs_nothing() {
    let mut scene = SigningScene::settled(2);
    let fate = scene.course(|scene| {
        scene.sign(8);
        scene.machine.reach_phase("Staging");
        scene.sign(8);
        scene.check();
        scene.skip(1);
        scene.publish();
    });
    assert_eq!(fate, scene.all_of(16), "{:#?}", scene.rows());
    scene.assert_recovered();
}

#[test]
fn a_skip_before_the_first_seal_keeps_the_first_segment() {
    let mut scene = SigningScene::new(2);
    let fate = scene.course(|scene| {
        scene.sign(8);
        scene.machine.reach_phase("Staging");
        scene.skip(1);
        scene.publish();
    });
    assert_eq!(fate.signed, scene.all_of(8).signed, "{:#?}", scene.rows());
    assert_eq!(fate.shed, 0);
    scene.assert_recovered();
}

#[test]
fn a_skip_before_the_first_scan_does_not_end_key_tracking() {
    let mut scene = SigningScene::new(2);
    let fate = scene.course(|scene| {
        scene.sign(4);
        scene.skip(2);
    });
    assert_eq!((fate.joined, fate.signed), (0, 0));
    // No history had begun, so none ends: the first ones begin behind the loss.
    scene.assert_recovered();
    scene.assert_recovered();
    let registry = scene.machine.scene.real.scene.coordinator.registry_mut();
    registry.stage_settled_aggregates();
    registry.publish();
    // 4 keys made and 16 signatures of three calls each.
    let named = |row: &String| row.contains("semantic calls unrouted: 52 calls");
    let rows = scene.rows();
    assert!(rows.iter().any(named), "{rows:#?}");
}

/// The program replaced its key before its history began, and those calls were
/// lost. The later signatures go to a key nothing is known about, never to
/// the first one, whose creation was read.
#[test]
fn signatures_after_an_early_loss_do_not_go_to_a_key_created_before() {
    let mut scene = SigningScene::new(2);
    let fate = scene.course(|scene| {
        scene.sign(4);
        scene.call("C_CreateObject");
        scene.skip(2);
    });
    assert_eq!((fate.joined, fate.signed), (0, 0));
    scene.assert_recovered();
    let registry = scene.machine.scene.real.scene.coordinator.registry();
    let report = registry.joint_observations(1);
    let origins: Vec<&str> = report.objects.iter().map(|key| key.origin).collect();
    assert_eq!(origins, ["first_observed"; 4], "{:#?}", scene.rows());
}

/// A program starts, or a browser wakes up: hooks are skipped while nobody
/// calls, and the calls begin after a check has found it.
#[test]
fn a_skip_in_a_quiet_time_costs_no_later_call() {
    // How often hooks were skipped, and whether the reader ran in between.
    for (skips, runs) in [(1, false), (1, true), (2, false), (2, true)] {
        let mut scene = SigningScene::settled(2);
        scene.quiet();
        for _ in 0..skips {
            scene.skip(1);
            scene.check();
            if runs {
                scene.quiet();
            }
        }
        scene.assert_recovered();
        scene.assert_recovered();
    }
}

/// Nothing can be proved meanwhile, but the ring must not fill up.
#[test]
fn skips_in_every_check_do_not_stop_the_reader() {
    let mut scene = SigningScene::settled(2);
    let fate = scene.course(|scene| {
        scene.hooks(|hooks| hooks.in_every_check = 1);
        scene.sign(10);
        assert!(scene.drain() <= 4);
        scene.hooks(|hooks| hooks.in_every_check = 0);
    });
    assert_eq!(fate, scene.lost(10), "{:#?}", scene.rows());
    // The last skips still end the histories that the next calls begin:
    // these count without a key, and the report names it.
    let first = scene.batch();
    let all = scene.all_of(5);
    assert_eq!((first.joined, first.shed), (all.joined, 0));
    let rows = scene.rows();
    assert!(
        rows.iter().any(|row| row.contains("history_loss")),
        "{rows:#?}"
    );
    scene.assert_recovered();
}

/// The program replaced its key while hooks were skipped, and the new key has
/// the handle of the old one. Later signatures must not go to the old key.
#[test]
fn signatures_after_a_skip_do_not_go_to_the_key_known_before() {
    // The call that made the new key was read and lost, or never recorded.
    for recorded in [true, false] {
        let mut scene = SigningScene::settled(2);
        let known = scene.keys();
        let fate = scene.course(|scene| {
            scene.sign(3);
            scene.check();
            if recorded {
                scene.call("C_CreateObject");
            }
            scene.skip(2);
        });
        let shed = if recorded { 4 } else { 0 };
        assert_eq!(
            fate,
            Fate {
                shed,
                ..scene.all_of(3)
            },
            "{:#?}",
            scene.rows()
        );
        // Calls checked before the skip belong to the key known then.
        let before_skip = scene.keys();
        assert!(before_skip.keys().eq(known.keys()));

        // The later ones are counted, for a key nothing is known about.
        scene.assert_recovered();
        let after = scene.keys();
        for (key, signed) in &before_skip {
            assert_eq!(after[key], *signed, "{recorded}: {:#?}", scene.rows());
        }
        assert_eq!(after.len(), 2 * known.len(), "{recorded}: {after:?}");
        let rows = scene.rows();
        assert!(
            rows.iter().any(|row| row.contains("history_loss")),
            "{rows:#?}"
        );
    }
}

#[test]
fn signatures_go_to_the_known_key_when_nothing_was_skipped() {
    let mut scene = SigningScene::settled(2);
    let known = scene.keys();
    scene.check();
    scene.assert_recovered();
    let after = scene.keys();
    assert_eq!(after.len(), known.len());
    for (key, signed) in &known {
        assert_eq!(after[key], signed + 5);
    }
}

/// The final read stops at a skip more than once, and still ends only when
/// every call was read.
#[test]
fn the_final_read_goes_on_behind_a_skip() {
    for (before, after) in [(0, 3), (3, 0), (3, 3)] {
        let mut scene = SigningScene::settled(2);
        let start = scene.fate();
        scene.sign(before);
        scene.check();
        scene.skip(1);
        scene.check();
        scene.sign(after);
        scene.finish();
        let fate = scene.fate() - start;
        assert_eq!(
            fate.joined + fate.shed,
            scene.all_of((before + after) as u64).joined,
            "{before} {after}: {fate:?} {:#?}",
            scene.rows()
        );
        assert_eq!(
            fate,
            scene.all_of((before + after) as u64),
            "{before} {after}"
        );
    }
}

#[test]
fn skips_in_every_check_do_not_stop_the_final_read() {
    let mut scene = SigningScene::settled(2);
    let start = scene.fate();
    scene.hooks(|hooks| hooks.in_every_check = 1);
    scene.sign(3);
    scene.finish();
    assert_eq!(scene.fate() - start, scene.lost(3), "{:#?}", scene.rows());
}

/// The hook at a program change is the one that is skipped. Both forms of it:
/// Linux up to 7.2, and later.
const AT_PROGRAM_CHANGE: [&str; 2] = ["p11_image_exec_release", "p11_image_mmap_release"];

impl SigningScene {
    fn settled_before_program_change(hook: &'static str) -> Self {
        let mut scene = Self::settled(2);
        scene.hooks(|hooks| hooks.program = hook);
        scene
    }

    /// The second process runs another program from now on, under its old
    /// process number. No hook of ours saw it.
    fn other_changes_program(&mut self) {
        let mut h0 = self.machine.scene.real.h0.0.borrow_mut();
        h0.io.targets.get_mut(&self.other.id()).unwrap().1.exec_id += 1;
        h0.io.script.hooks.program_changed = true;
    }

    /// Discovery reports the new program, and it is bound for its calls.
    fn other_is_found(&mut self) -> CallerId {
        let pid = self.other.id();
        let real = &mut self.machine.scene.real;
        let image = real.h0.0.borrow().io.targets[&pid].1;
        let found = &mut real.scene;
        let old = found.coordinator.adapter().live_id(pid).unwrap();
        let domain = found.detailed;
        found.answer(pid, domain, image.task_cookie);
        found.coordinator.note_extend_receipt(
            &crate::attach::capture::ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(crate::attach::capture::ExecCoverage::scripted(domain, 0)),
                ..Default::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        for (exec_id, at) in [(image.exec_id - 1, 1_000), (image.exec_id, 2_000)] {
            SIGHT_NS.with(|clock| clock.set(at + 5));
            let row = (image.task_cookie, exec_id, pid, at);
            found.bind_image(domain, vec![row], at);
        }
        let new = found.coordinator.adapter().live_id(pid).unwrap();
        assert_ne!(new, old, "the new program is another caller");
        assert_eq!(super::super::sem1_feed::admit_mapped(real, pid), new);
        super::super::sem1_feed::production_bind(real, new, pid, image);
        new
    }

    /// Counted calls of each caller.
    fn callers(&self) -> BTreeMap<CallerId, u64> {
        let registry = self.machine.scene.real.scene.coordinator.registry();
        let mut callers = BTreeMap::new();
        for row in registry.instance_semantic_edges() {
            *callers.entry(row.caller).or_default() += row.api_returns.unwrap_or(0);
        }
        callers
    }

    fn other_caller(&self) -> CallerId {
        let coordinator = &self.machine.scene.real.scene.coordinator;
        coordinator.adapter().live_id(self.other.id()).unwrap()
    }
}

#[test]
fn no_call_of_a_new_program_goes_to_the_old_one() {
    for hook in AT_PROGRAM_CHANGE {
        let mut scene = SigningScene::settled_before_program_change(hook);
        let old = scene.other_caller();
        let fate = scene.course(|scene| {
            scene.sign(3);
            scene.check();
            scene.skip(1);
            scene.other_changes_program();
            scene.sign(2);
        });
        // The old program was gone before its last calls were sealed: these
        // count, but without a key, as after any program change.
        let wanted = (scene.all_of(3).joined, scene.lost(2).shed);
        assert_eq!(
            (fate.joined, fate.shed),
            wanted,
            "{hook}: {:#?}",
            scene.rows()
        );

        let before = scene.callers();
        let new = scene.other_is_found();
        for _ in 0..2 {
            let fate = scene.batch();
            let all = scene.all_of(5);
            assert_eq!(
                (fate.joined, fate.shed),
                (all.joined, 0),
                "{hook}: {:#?}",
                scene.rows()
            );
        }
        let after = scene.callers();
        assert_eq!(after[&old], before[&old], "{hook}");
        assert_eq!(after[&new], scene.all_of(10).joined / 2, "{hook}");
    }
}

#[test]
fn a_skip_without_a_program_change_costs_only_the_calls_around_it() {
    for hook in AT_PROGRAM_CHANGE {
        let mut scene = SigningScene::settled_before_program_change(hook);
        let known = scene.keys();
        let fate = scene.course(|scene| {
            scene.sign(3);
            scene.check();
            scene.skip(1);
            scene.sign(2);
        });
        let kept = scene.all_of(3);
        let shed = scene.lost(2).shed;
        assert_eq!(fate, Fate { shed, ..kept }, "{hook}: {:#?}", scene.rows());
        scene.assert_recovered();
        scene.assert_recovered();
        assert_eq!(scene.callers().len(), 2);
        assert!(scene.keys().len() >= known.len());
    }
}

#[test]
fn two_skips_at_program_changes_in_a_row_are_two_losses() {
    for hook in AT_PROGRAM_CHANGE {
        let mut scene = SigningScene::settled_before_program_change(hook);
        let old = scene.other_caller();
        for _ in 0..2 {
            let fate = scene.course(|scene| {
                scene.skip(1);
                scene.sign(2);
            });
            assert_eq!(fate, scene.lost(2), "{hook}: {:#?}", scene.rows());
        }
        scene.other_changes_program();
        let before = scene.callers();
        let new = scene.other_is_found();
        let fate = scene.batch();
        assert_eq!((fate.joined, fate.shed), (scene.all_of(5).joined, 0));
        assert_eq!(scene.callers()[&old], before[&old], "{hook}");
        assert_eq!(scene.callers()[&new], scene.all_of(5).joined / 2, "{hook}");
    }
}

/// The scan that is to prove the processes again runs into the next skip.
#[test]
fn a_program_change_during_the_new_proof_starts_it_again() {
    for hook in AT_PROGRAM_CHANGE {
        let mut scene = SigningScene::settled_before_program_change(hook);
        let old = scene.other_caller();
        let fate = scene.course(|scene| {
            scene.sign(2);
            scene.skip(1);
        });
        assert_eq!(fate, scene.lost(2), "{hook}: {:#?}", scene.rows());
        let before = scene.callers();
        scene.other_changes_program();
        let new = scene.other_is_found();
        scene.hooks(|hooks| hooks.in_next_scan = 1);
        let first = scene.batch();
        assert_eq!(first.joined + first.shed, scene.all_of(5).joined);
        scene.hooks(|hooks| assert_eq!(hooks.in_next_scan, 0, "a scan ran"));
        let second = scene.batch();
        assert_eq!((second.joined, second.shed), (scene.all_of(5).joined, 0));
        assert_eq!(scene.callers()[&old], before[&old], "{hook}");
        assert!(
            scene.callers()[&new] >= scene.all_of(5).joined / 2,
            "{hook}"
        );
    }
}

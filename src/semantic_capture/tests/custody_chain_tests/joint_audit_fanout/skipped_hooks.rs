// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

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
        let mut machine = MachineScene::new(modules as usize);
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
    fn drain(&mut self) -> usize {
        let mut passes = 0;
        while self.machine.scene.drain.source().pending_records() != 0 {
            self.publish();
            passes += 1;
        }
        passes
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
        let mut scene = Self::new(modules);
        scene.publish();
        assert_eq!(scene.batch(), scene.all_of(5), "{:#?}", scene.rows());
        scene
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
        // Every call that was lost is counted under the skipped hooks.
        let held = self.machine.scene.real.h0.0.borrow();
        let named = held.capture.router.unknown_counts();
        assert_eq!(
            named.values().sum::<u64>(),
            named.get(&UnknownReason::FaultEra).copied().unwrap_or(0),
            "{named:?}"
        );
        fate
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

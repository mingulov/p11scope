//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

const TOOL: ImageIdentity = ImageIdentity {
    task_cookie: 73,
    exec_id: 0,
};

impl SigningScene {
    /// A short tool starts. A `known` one is bound, but has no key history.
    fn tool_starts(&mut self, known: bool) -> OwnedStoppedChild {
        let tool = OwnedStoppedChild::new();
        if known {
            self.bind(&tool);
        } else {
            let mut h0 = self.machine.scene.real.h0.0.borrow_mut();
            let pin = h0.io.targets[&std::process::id()].0.clone();
            h0.io.targets.insert(tool.id(), (pin, TOOL));
        }
        tool
    }

    fn bind(&mut self, tool: &OwnedStoppedChild) {
        let real = &mut self.machine.scene.real;
        let caller = super::super::super::sem1_feed::admit_mapped(real, tool.id());
        super::super::super::sem1_feed::production_bind(real, caller, tool.id(), TOOL);
    }

    /// The tool makes one call that cannot be routed any more.
    fn tool_call_is_lost(&mut self, tool: &OwnedStoppedChild) {
        self.sequence += 1;
        self.tool_calls += 1;
        let scene = &mut self.machine.scene;
        scene.push(tool.id(), 0, "C_CreateObject", self.sequence);
        scene.real.h0.0.borrow_mut().io.targets.remove(&tool.id());
    }
}

/// The start of a tool skips a hook, which ends every history, and the next
/// batch brings the tool's lost calls. They must not stand in the way of the
/// signers' new histories.
fn signers_go_on_beside_a_tool_right_after_a_skip(known: bool) {
    let mut scene = SigningScene::settled(1);
    let tool = scene.tool_starts(known);
    scene.quiet();
    scene.skip(1);
    scene.check();
    scene.quiet();
    let before = scene.fate();
    scene.tool_call_is_lost(&tool);
    scene.sign(5);
    scene.publish();
    scene.drain();
    let wanted = Fate {
        shed: 1,
        ..scene.all_of(5)
    };
    assert_eq!(scene.fate() - before, wanted, "{:#?}", scene.rows());
    scene.assert_recovered();
    let rows = scene.rows();
    assert!(
        !rows.iter().any(|row| row.contains("made no progress")),
        "{rows:#?}"
    );
}

#[test]
fn a_known_tool_right_after_a_skip_does_not_hold_the_signers() {
    signers_go_on_beside_a_tool_right_after_a_skip(true);
}

#[test]
fn an_unbound_tool_right_after_a_skip_does_not_hold_the_signers() {
    signers_go_on_beside_a_tool_right_after_a_skip(false);
}

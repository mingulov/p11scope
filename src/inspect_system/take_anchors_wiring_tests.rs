//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system.rs

use super::{
    CaptureWorkBudget, EXAMINED_ANCHOR_CAP, HookRegistry, StageTimings, collect_members_identity,
};

#[test]
fn collect_members_identity_forwards_take_anchors_to_custody_capacity() {
    // The census of our own open files has a few milliseconds.
    let _posed = crate::clock::posed::pose();
    for take_anchors in [false, true] {
        let mut timings = StageTimings::new();
        let mut table = crate::discovery::handle_table::HandleTable::new(1000);
        let (collection, custody) = collect_members_identity(
            &[],
            &HookRegistry::builtin(),
            Some(0),
            &mut timings,
            true,
            CaptureWorkBudget::default(),
            take_anchors,
            // Cap 0 selects nothing; tiers are moot.
            &crate::discovery::scan_pass::MemberTiers::default(),
            &super::ScanPriors::empty(),
            &mut table,
            false,
        );
        assert!(
            collection.selected.is_empty(),
            "cap 0 must select nothing (take_anchors={take_anchors})"
        );
        let held = custody.expect("identity scan owns custody");
        assert!(
            !held.failed(),
            "creation census must succeed unprivileged (take_anchors={take_anchors})"
        );
        let expected = if take_anchors { EXAMINED_ANCHOR_CAP } else { 0 };
        assert_eq!(
            held.owner.examined_capacity(),
            expected,
            "take_anchors={take_anchors} must build capacity {expected}"
        );
    }
}

#[test]
fn zombie_member_not_scanned_reports_exited_not_unreadable() {
    use crate::discovery::noise::DiscoveryNoiseAggregator;
    use crate::fixture_guard::DieWithParent as _;
    use crate::process::{ProcessViewId, look, main_thread_finished};

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = ChildGuard(
        std::process::Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id();
    child.0.kill().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !main_thread_finished(pid) {
        assert!(
            std::time::Instant::now() < deadline,
            "SIGKILLed child did not become an unreaped zombie"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(
        !look(pid).is_free(),
        "the unreaped zombie still has /proc stat"
    );
    let mut noise = DiscoveryNoiseAggregator::default();
    let result = super::member_not_scanned(
        pid,
        ProcessViewId::for_test(0),
        "zombie fixture",
        &mut noise,
        Vec::new(),
    );
    assert!(
        matches!(result.status, super::MemberStatus::Exited),
        "a zombie member reports Exited, not an unreadable gap"
    );
}

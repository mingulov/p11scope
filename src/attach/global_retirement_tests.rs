//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;
use crate::attach::pid_continuity::{NativeAttempt, PairBook, tests::fixture};
use crate::attach::{
    CapturePolicy, attach_targets_observed_with, current_static_sides_from, extract_selected_links,
    prune_linkless_retained, retain_from_successful,
};
use std::collections::VecDeque;
use std::fs::File;

/// The production static-attachment reducer, extraction boundary and held
/// file proof are real. Only native attachment handles and clocks are scripted.
#[derive(Default)]
struct GlobalSession {
    retirements: Retirements,
    pairs: PairBook,
    links: Vec<RegisteredLink>,
    retained: BTreeMap<u32, RetainedStaticTarget>,
}

impl GlobalSession {
    fn attach(&mut self, targets: &[RetainedStaticTarget], clocks: &[u64], fail_entry: bool) {
        let slots: Vec<_> = targets.iter().map(|target| target.slot.clone()).collect();
        let paths = targets
            .iter()
            .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
            .collect();
        let reported_completion = clocks.last().copied();
        let mut clocks: VecDeque<_> = clocks.iter().copied().collect();
        let outcome = attach_targets_observed_with(
            &slots,
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(p11scope_manifest::elf::ElfAbi::Lp64),
            |program, slot, _point| {
                NativeAttempt::run(
                    || clocks.pop_front(),
                    || {
                        if fail_entry && program != "p11_return" {
                            anyhow::bail!("scripted native entry attach failure");
                        }
                        self.links.push(RegisteredLink::MultiUProbe {
                            program,
                            slots: vec![slot.index],
                            fds: vec![File::open("/dev/null").unwrap().into()],
                            registration: self.pairs.register(),
                        });
                        Ok(())
                    },
                )
            },
            |_| reported_completion,
        )
        .unwrap();
        retain_from_successful(&mut self.retained, &slots, &paths, &outcome.successful);
        for target in targets {
            if let Some(actual) = self.retained.get_mut(&target.slot.index) {
                actual.held = target.held.as_ref().map(|held| held.share());
            }
        }
        self.retirements.seal(
            &outcome.continuity_rounds,
            &self.links,
            &current_static_sides_from(&self.links),
            &self.retained,
            || clocks.pop_front(),
        );
    }

    fn retire(&mut self, scope: UProbeScope, stopped: bool, excluded: BTreeSet<u32>) {
        let choices = vec![true; self.links.len()];
        self.retirements.retire_selected(
            scope,
            stopped,
            &self.links,
            &choices,
            &excluded,
            &self.retained,
            || Some(40),
        );
        drop(extract_selected_links(
            &mut self.links,
            &mut self.pairs,
            |_| true,
        ));
        prune_linkless_retained(&mut self.retained, &self.links);
    }
}

#[test]
fn global_retirement_session_detach_reselect_records_actual_interval_without_pid_baseline() {
    let (_dir, pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    assert_eq!(session.retirements.summary(), PhysicalGapSummary::default());
    let mut replacement = target;
    replacement.slot.index = 7;
    replacement.slot.descriptor_index = 9;
    session
        .retirements
        .select(std::slice::from_ref(&replacement.slot), &pins);
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    session.attach(&[replacement], &[60, 70, 100], false);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: Some(60),
            open: false,
            unknown: false,
        }
    );
}

#[test]
fn global_retirement_session_failed_pair_stays_open() {
    let (_dir, pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    session
        .retirements
        .select(std::slice::from_ref(&target.slot), &pins);
    session.attach(&[target], &[60, 70, 100], true);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.summary().max_gap_ns, None);
    assert_eq!(session.retirements.summary().episodes, 1);
}

#[test]
fn global_retirement_session_stop_failed_slot_and_pid_are_excluded() {
    for (scope, stopped, excluded) in [
        (UProbeScope::AllProcesses, true, BTreeSet::new()),
        (UProbeScope::AllProcesses, false, BTreeSet::from([0])),
        (
            UProbeScope::OneProcess(std::num::NonZeroU32::new(123).unwrap()),
            false,
            BTreeSet::new(),
        ),
    ] {
        let (_dir, pins, target) = fixture();
        let mut session = GlobalSession::default();
        session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
        session.retire(scope, stopped, excluded);
        session.retirements.select(&[target.slot], &pins);
        assert_eq!(session.retirements.summary(), PhysicalGapSummary::default());
    }
}

#[test]
fn global_retirement_session_cross_store_uses_held_file_not_ids_keys_or_cookie() {
    use crate::discovery::identity::test_fixture;
    use p11scope_manifest::maps::{Device, ObjectKey};
    let (dir, _pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let later = test_fixture::real_scan_pin(
        &dir.path().join("provider"),
        Some(ObjectKey {
            device: Device {
                major: 90,
                minor: 91,
            },
            inode: 4242,
        }),
        77,
        test_fixture::SHA,
    );
    let mut replacement = target;
    replacement.slot.index = 9;
    replacement.slot.descriptor_index = 23;
    replacement.slot.names = vec!["C_GetInfo".into()];
    replacement.slot.object = later.pinned().next().unwrap().id;
    replacement.path = later.attach_path_for(replacement.slot.object).unwrap();
    replacement.held = Some(
        later
            .retain_inventory_target(replacement.slot.object)
            .unwrap(),
    );
    session
        .retirements
        .select(std::slice::from_ref(&replacement.slot), &later);
    drop(later);
    session.attach(&[replacement], &[60, 70, 100], false);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: Some(60),
            open: false,
            unknown: false,
        }
    );
}

#[test]
fn global_retirement_session_reused_local_id_raw_key_path_and_offset_are_not_identity() {
    use crate::discovery::identity::test_fixture;
    let (dir, _pins, target) = fixture();
    let key = target.held.as_ref().unwrap().object_key();
    let other_path = dir.path().join("other-provider");
    std::fs::write(&other_path, b"held provider bytes").unwrap();
    let other = test_fixture::real_scan_pin(&other_path, Some(key), 1, test_fixture::SHA);
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    // Identical capture-local object ID, descriptor, slot and path spellings;
    // the new pin actually holds another kernel file.
    let mut candidate = target.slot;
    candidate.object = other.pinned().next().unwrap().id;
    session.retirements.select(&[candidate], &other);
    assert_eq!(session.retirements.summary(), PhysicalGapSummary::default());
}

#[test]
fn global_retirement_session_new_inode_at_same_path_never_closes_retired_point() {
    use crate::discovery::identity::test_fixture;
    let (dir, _pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let path = dir.path().join("provider");
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"held provider bytes").unwrap();
    let later = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
    let mut candidate = target.slot;
    candidate.object = later.pinned().next().unwrap().id;
    session.retirements.select(&[candidate], &later);
    assert_eq!(session.retirements.summary().episodes, 0);
    assert_eq!(session.retirements.summary().max_gap_ns, None);
}

#[test]
fn global_retirement_session_changed_held_file_cannot_publish_recovery() {
    use crate::discovery::identity::test_fixture;
    let (dir, _pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let path = dir.path().join("provider");
    std::fs::write(&path, b"rewritten provider bytes of another size").unwrap();
    let later = test_fixture::real_scan_pin(
        &path,
        None,
        1,
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    session.retirements.select(&[target.slot], &later);
    assert!(session.retirements.summary().unknown);
    assert_eq!(session.retirements.summary().max_gap_ns, None);
}

#[test]
fn global_retirement_session_other_offset_is_new_admission() {
    let (_dir, pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let mut candidate = target.slot;
    candidate.index = 7;
    candidate.file_offset += 8;
    session.retirements.select(&[candidate], &pins);
    assert_eq!(session.retirements.summary(), PhysicalGapSummary::default());
}

#[test]
fn global_retirement_session_clock_and_abi_refusals_are_unknown() {
    for (retirement_clock, wrong_abi) in [(None, false), (Some(0), false), (Some(40), true)] {
        let (_dir, pins, target) = fixture();
        let mut session = GlobalSession::default();
        session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
        if wrong_abi {
            session.retained.get_mut(&0).unwrap().abi = p11scope_manifest::elf::ElfAbi::Ilp32;
        }
        session.retirements.retire_selected(
            UProbeScope::AllProcesses,
            false,
            &session.links,
            &vec![true; session.links.len()],
            &BTreeSet::new(),
            &session.retained,
            || retirement_clock,
        );
        session.retirements.select(&[target.slot], &pins);
        assert!(session.retirements.summary().unknown);
        assert_eq!(session.retirements.summary().max_gap_ns, None);
    }
}

#[test]
fn global_retirement_session_stale_pair_and_invalid_attempt_clock_stay_open() {
    for rounds in [
        vec![],
        vec![AttachRound {
            slots: vec![0],
            started_ns: Some(60),
            last_call_ns: Some(70),
        }],
        vec![AttachRound {
            slots: vec![0],
            started_ns: None,
            last_call_ns: Some(70),
        }],
        vec![AttachRound {
            slots: vec![0],
            started_ns: Some(39),
            last_call_ns: Some(70),
        }],
        vec![AttachRound {
            slots: vec![0],
            started_ns: Some(70),
            last_call_ns: Some(60),
        }],
    ] {
        let (_dir, pins, target) = fixture();
        let mut session = GlobalSession::default();
        session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
        // Keep old handles for a deliberate replay at the sealing boundary:
        // neither current sides nor an invented attach round makes them fresh.
        session.retirements.retire_selected(
            UProbeScope::AllProcesses,
            false,
            &session.links,
            &vec![true; session.links.len()],
            &BTreeSet::new(),
            &session.retained,
            || Some(40),
        );
        session.retirements.select(&[target.slot], &pins);
        session.retirements.seal(
            &rounds,
            &session.links,
            &current_static_sides_from(&session.links),
            &session.retained,
            || Some(100),
        );
        assert!(session.retirements.summary().open);
        assert_eq!(session.retirements.summary().max_gap_ns, None);
    }
}

#[test]
fn global_retirement_session_fresh_pair_invalid_completion_clock_stays_unknown_open() {
    for clocks in [vec![60, 70], vec![60, 70, 50], vec![70, 60, 100]] {
        let (_dir, pins, target) = fixture();
        let mut session = GlobalSession::default();
        session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
        session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
        session
            .retirements
            .select(std::slice::from_ref(&target.slot), &pins);
        session.attach(&[target], &clocks, false);
        assert!(session.retirements.summary().unknown);
        assert!(session.retirements.summary().open);
        assert_eq!(session.retirements.summary().max_gap_ns, None);
    }
}

#[test]
fn global_retirement_session_bound_and_episode_overflow_are_explicitly_unknown() {
    let (_dir, pins, target) = fixture();
    let targets: Vec<_> = (0..=p11scope_ebpf_common::MAX_SLOTS)
        .map(|index| {
            let mut target = target.clone();
            target.slot.index = index;
            target.slot.file_offset += u64::from(index) * 8;
            target
        })
        .collect();
    let mut session = GlobalSession::default();
    let clocks: Vec<_> = (1..=targets.len() as u64 * 2 + 1).collect();
    session.attach(&targets, &clocks, false);
    session.retirements.retire_selected(
        UProbeScope::AllProcesses,
        false,
        &session.links,
        &vec![true; session.links.len()],
        &BTreeSet::new(),
        &session.retained,
        || Some(10_000),
    );
    assert!(session.retirements.summary().unknown);
    assert_eq!(session.retirements.summary().episodes, 0);
    assert!(session.retirements.points.len() <= p11scope_ebpf_common::MAX_SLOTS as usize);

    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    session.retirements.summary.episodes = u64::MAX;
    session.retirements.select(&[target.slot], &pins);
    assert!(session.retirements.summary().unknown);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.summary().episodes, u64::MAX);
}

#[test]
fn global_retirement_summary_merge_preserves_unknown_open_and_checked_counts() {
    let pid = PhysicalGapSummary {
        episodes: 2,
        max_gap_ns: Some(40),
        open: true,
        unknown: false,
    };
    let global = PhysicalGapSummary {
        episodes: 3,
        max_gap_ns: Some(60),
        open: false,
        unknown: true,
    };
    assert_eq!(
        merge_summaries(pid, global),
        PhysicalGapSummary {
            episodes: 5,
            max_gap_ns: Some(60),
            open: true,
            unknown: true,
        }
    );
    assert!(
        merge_summaries(
            PhysicalGapSummary {
                episodes: u64::MAX,
                ..pid
            },
            global
        )
        .unknown
    );
}

#[test]
fn global_retirement_session_partial_multi_rebuild_accounts_healthy_survivor_in_cleanup() {
    use crate::attach::{
        group_static_slots, publish_kept_multi_bundles, reattach_rebuilt_groups_observed_with,
    };
    let (_dir, _pins, target) = fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let mut session = GlobalSession::default();
    session.attach(
        &[target.clone(), sibling.clone()],
        &[10, 20, 21, 22, 30],
        false,
    );
    // Represent the actual old full Multi group's two owned sides.
    session.links.clear();
    for program in ["p11_return", "p11_entry"] {
        session.links.push(RegisteredLink::MultiUProbe {
            program,
            slots: vec![0, 1],
            fds: vec![File::open("/dev/null").unwrap().into()],
            registration: session.pairs.register(),
        });
    }
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::from([0]));
    session
        .retirements
        .select_retained(std::slice::from_ref(&sibling));
    assert!(session.retirements.summary().open);
    let groups = group_static_slots(
        std::slice::from_ref(&sibling.slot),
        CapturePolicy::Allowlisted,
        false,
        &BTreeMap::from([(1, (sibling.path.clone(), sibling.abi))]),
    );
    let mut times = VecDeque::from([60, 70]);
    let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
        &groups,
        |_| Some(90),
        |_, _, _, _| {
            NativeAttempt::run(
                || times.pop_front(),
                || Ok(File::open("/dev/null").unwrap().into()),
            )
        },
        drop,
    );
    publish_kept_multi_bundles(
        &mut session.links,
        &mut session.retained,
        bundles,
        &[sibling],
        &mut session.pairs,
    );
    session.retirements.seal(
        &outcome.continuity_rounds,
        &session.links,
        &current_static_sides_from(&session.links),
        &session.retained,
        || Some(100),
    );
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: Some(60),
            open: false,
            unknown: false,
        }
    );
    assert_eq!(
        session.retirements.points.len(),
        0,
        "failed requested point must not be ledgered"
    );
}

#[test]
fn global_retirement_session_aggregate_close_revalidates_earlier_completed_pair() {
    let (_dir, pins, target) = fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let mut session = GlobalSession::default();
    session.attach(
        &[target.clone(), sibling.clone()],
        &[10, 20, 21, 22, 30],
        false,
    );
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    session
        .retirements
        .select(&[target.slot.clone(), sibling.slot.clone()], &pins);
    session.attach(&[target], &[60, 70, 100], false);
    assert!(session.retirements.summary().open);
    // Actual failed-manifest prefix cleanup can withdraw an earlier completed
    // pair while another required point is pending. Cached completion timing
    // must not become a final exact endpoint after that pair disappears.
    session.retirements.retire_selected(
        UProbeScope::AllProcesses,
        false,
        &session.links,
        &vec![true; session.links.len()],
        &BTreeSet::from([0]),
        &session.retained,
        || Some(105),
    );
    drop(extract_selected_links(
        &mut session.links,
        &mut session.pairs,
        |link| link.slots().contains(&0),
    ));
    prune_linkless_retained(&mut session.retained, &session.links);
    session.attach(&[sibling], &[110, 120, 130], false);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.summary().max_gap_ns, None);
}

#[test]
fn global_retirement_session_reretire_under_new_index_merges_and_closes_exact_gap() {
    let (_dir, pins, target) = fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let mut session = GlobalSession::default();
    session.attach(
        &[target.clone(), sibling.clone()],
        &[10, 20, 21, 22, 30],
        false,
    );
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    assert_eq!(session.retirements.summary(), PhysicalGapSummary::default());
    // Provider A revives under a fresh slot index while B keeps its own.
    let mut revival_a = target.clone();
    revival_a.slot.index = 7;
    revival_a.slot.descriptor_index = 9;
    session
        .retirements
        .select(&[revival_a.slot.clone(), sibling.slot.clone()], &pins);
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    // A attaches cleanly; B fails. The episode stays open with A completed.
    session.attach(&[revival_a], &[60, 70, 80], false);
    session.attach(&[sibling.clone()], &[90, 95, 99], true);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.summary().episodes, 1);
    assert_eq!(session.retirements.summary().max_gap_ns, None);
    // Failed-unit cleanup detaches B's partial links before any retry,
    // mirroring the production detach cycle; the ledger point stays pending.
    drop(extract_selected_links(
        &mut session.links,
        &mut session.pairs,
        |link| link.slots().contains(&1),
    ));
    prune_linkless_retained(&mut session.retained, &session.links);
    // A exits again before B recovers: the re-retire under index 7 must
    // merge into the existing point for the same file+offset, not ledger
    // a twin that wedges every later reselect.
    session.retirements.retire_selected(
        UProbeScope::AllProcesses,
        false,
        &session.links,
        &vec![true; session.links.len()],
        &BTreeSet::from([1]),
        &session.retained,
        || Some(45),
    );
    drop(extract_selected_links(
        &mut session.links,
        &mut session.pairs,
        |link| link.slots().contains(&7),
    ));
    prune_linkless_retained(&mut session.retained, &session.links);
    assert_eq!(session.retirements.points.len(), 2);
    assert!(!session.retirements.points.contains_key(&7));
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    // Both providers return; A under yet another index. Reselect must publish.
    let mut comeback_a = target.clone();
    comeback_a.slot.index = 9;
    comeback_a.slot.descriptor_index = 11;
    session
        .retirements
        .select(&[comeback_a.slot.clone(), sibling.slot.clone()], &pins);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: None,
            open: true,
            unknown: false,
        }
    );
    session.attach(&[comeback_a], &[110, 120, 130], false);
    session.attach(&[sibling], &[140, 150, 180], false);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: Some(140),
            open: false,
            unknown: false,
        }
    );
    assert_eq!(session.retirements.points.len(), 0);
}

#[test]
fn global_retirement_session_select_merges_twin_points_and_keeps_earliest_start() {
    let (_dir, pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    // A twin ledgered for the same file+offset under another key: reselect
    // must merge it into one selection instead of bailing forever.
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_target = target0.clone();
    twin_target.slot.index = 7;
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_target,
            pair,
            started_ns: Some(50),
            selected: None,
        },
    );
    let mut comeback = target;
    comeback.slot.index = 9;
    comeback.slot.descriptor_index = 11;
    session
        .retirements
        .select(std::slice::from_ref(&comeback.slot), &pins);
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.points.len(), 1);
    assert!(session.retirements.points.contains_key(&0));
    session.attach(&[comeback], &[60, 70, 100], false);
    // The gap starts at the earliest retirement (40), not the twin's (50);
    // the merge itself is noted as unknown, but the episode still closes.
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: Some(60),
            open: false,
            unknown: true,
        }
    );
    assert_eq!(session.retirements.points.len(), 0);
}

#[test]
fn global_retirement_session_select_retained_merges_twin_points_and_closes() {
    let (_dir, _pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    // The twin retired earlier under a higher key: the keeper is the
    // earliest start, not the lowest key.
    session
        .retirements
        .points
        .get_mut(&0)
        .expect("point")
        .started_ns = Some(50);
    let mut twin_target = target0.clone();
    twin_target.slot.index = 7;
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_target,
            pair,
            started_ns: Some(40),
            selected: None,
        },
    );
    // One surviving target proves both twin ledger entries: select once.
    let mut survivor = target0.clone();
    survivor.slot.index = 7;
    session
        .retirements
        .select_retained(std::slice::from_ref(&survivor));
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.points.len(), 1);
    assert!(session.retirements.points.contains_key(&7));
    session.attach(&[survivor], &[60, 70, 100], false);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: Some(60),
            open: false,
            unknown: true,
        }
    );
    assert_eq!(session.retirements.points.len(), 0);
}

#[test]
fn global_retirement_publish_refuses_twin_group_for_different_files() {
    use crate::discovery::identity::test_fixture;
    let (dir, _pins, target) = fixture();
    let key = target.held.as_ref().unwrap().object_key();
    // Same bytes, another kernel file: never one retirement point.
    let other_path = dir.path().join("other-provider");
    std::fs::write(&other_path, b"held provider bytes").unwrap();
    let other = test_fixture::real_scan_pin(&other_path, Some(key), 1, test_fixture::SHA);
    let other_object = other.pinned().next().unwrap().id;
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut foreign_target = target.clone();
    foreign_target.slot.index = 1;
    foreign_target.slot.object = other_object;
    foreign_target.path = other.attach_path_for(other_object).unwrap();
    foreign_target.held = Some(other.retain_inventory_target(other_object).unwrap());
    session.retirements.points.insert(
        1,
        RetiredPoint {
            target: foreign_target,
            pair,
            started_ns: Some(40),
            selected: None,
        },
    );
    // Force both ledger entries onto one slot: the merge must refuse.
    let mut first = target0.clone();
    first.slot.index = 5;
    let mut second = session
        .retirements
        .points
        .get(&1)
        .expect("foreign point")
        .target
        .clone();
    second.slot.index = 5;
    session
        .retirements
        .publish_selection(vec![(0, first), (1, second)]);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 0,
            max_gap_ns: None,
            open: false,
            unknown: true,
        }
    );
    assert!(
        session
            .retirements
            .points
            .get(&0)
            .expect("point")
            .selected
            .is_none()
    );
    assert!(
        session
            .retirements
            .points
            .get(&1)
            .expect("point")
            .selected
            .is_none()
    );
}

#[test]
fn global_retirement_publish_refuses_twin_group_for_different_offsets() {
    let (_dir, _pins, target) = fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let mut session = GlobalSession::default();
    session.attach(
        &[target.clone(), sibling.clone()],
        &[10, 20, 21, 22, 30],
        false,
    );
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    // Force both ledger entries onto one slot: the merge must refuse.
    let mut first = session
        .retirements
        .points
        .get(&0)
        .expect("point")
        .target
        .clone();
    first.slot.index = 5;
    let mut second = session
        .retirements
        .points
        .get(&1)
        .expect("point")
        .target
        .clone();
    second.slot.index = 5;
    session
        .retirements
        .publish_selection(vec![(0, first), (1, second)]);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 0,
            max_gap_ns: None,
            open: false,
            unknown: true,
        }
    );
    assert!(
        session
            .retirements
            .points
            .get(&0)
            .expect("point")
            .selected
            .is_none()
    );
    assert!(
        session
            .retirements
            .points
            .get(&1)
            .expect("point")
            .selected
            .is_none()
    );
}

#[test]
fn global_retirement_publish_refuses_crafted_twins_for_different_offsets() {
    let (_dir, _pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    // Craft a same-file, different-offset ledger entry without retiring, so
    // the publish-time identity proof is the only guard under test.
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut other_offset = target0.clone();
    other_offset.slot.index = 1;
    other_offset.slot.file_offset += 8;
    session.retirements.points.insert(
        1,
        RetiredPoint {
            target: other_offset,
            pair,
            started_ns: Some(40),
            selected: None,
        },
    );
    let mut first = target0.clone();
    first.slot.index = 5;
    let mut second = session
        .retirements
        .points
        .get(&1)
        .expect("point")
        .target
        .clone();
    second.slot.index = 5;
    session
        .retirements
        .publish_selection(vec![(0, first), (1, second)]);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 0,
            max_gap_ns: None,
            open: false,
            unknown: true,
        }
    );
    assert!(
        session
            .retirements
            .points
            .get(&0)
            .expect("point")
            .selected
            .is_none()
    );
    assert!(
        session
            .retirements
            .points
            .get(&1)
            .expect("point")
            .selected
            .is_none()
    );
}

#[test]
fn global_retirement_session_twin_merge_keeps_unknown_start_honest() {
    let (_dir, pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    // The first retirement lost its clock; a twin kept one. Merging must
    // keep the unknown start rather than fabricate a gap from the later one.
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_target = target0.clone();
    twin_target.slot.index = 7;
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_target,
            pair,
            started_ns: Some(50),
            selected: None,
        },
    );
    session
        .retirements
        .points
        .get_mut(&0)
        .expect("point")
        .started_ns = None;
    let mut comeback = target;
    comeback.slot.index = 9;
    comeback.slot.descriptor_index = 11;
    session
        .retirements
        .select(std::slice::from_ref(&comeback.slot), &pins);
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.points.len(), 1);
    assert!(session.retirements.points.contains_key(&0));
    session.attach(&[comeback], &[60, 70, 100], false);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: None,
            open: true,
            unknown: true,
        }
    );
}

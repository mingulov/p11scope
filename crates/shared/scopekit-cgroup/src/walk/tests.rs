//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;
use std::collections::BTreeMap;
use std::fs;
use std::fs::File;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn tree() -> (tempfile::TempDir, Arc<File>) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("cgroup.procs"), "").unwrap();
    let root = Arc::new(File::open(dir.path()).unwrap());
    (dir, root)
}
fn child(dir: &std::path::Path, name: &str, pids: &str) {
    fs::create_dir_all(dir.join(name)).unwrap();
    fs::write(dir.join(name).join("cgroup.procs"), pids).unwrap();
}
#[test]
fn charged_work_advances_progress_sink() {
    let progress = CollectionProgress::new();
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
    let control = CollectionControl::new(None);
    budget.charge_work(&control, 1).unwrap();
    assert_eq!(progress.get(), 0, "no sink installed: nothing published");
    budget.set_progress(progress.clone());
    budget.charge_work(&control, 1).unwrap();
    assert_eq!(progress.get(), 1, "a successful charge publishes progress");
    budget.charge_work(&control, 4).unwrap();
    assert_eq!(
        progress.get(),
        2,
        "one heartbeat per charge call, not per charged unit"
    );
}

fn run(root: &Arc<File>, state: &mut CgroupWalkState, limits: CgroupWalkLimits) -> CandidateBatch {
    next_candidates_unlimited(
        root,
        state,
        &mut CgroupWalkBudget::new(limits),
        &CollectionControl::new(None),
    )
}
fn next_candidates_unlimited(
    root: &Arc<File>,
    state: &mut CgroupWalkState,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
) -> CandidateBatch {
    next_candidates(
        root,
        state,
        budget,
        control,
        CandidateQuota {
            candidates: usize::MAX,
            work_units: usize::MAX,
        },
    )
}
fn sample_one(
    root: &Arc<File>,
    locator: &MemberLocator,
    pid: u32,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
) -> MembershipOutcome {
    let samples = sample_members(
        root,
        &BTreeMap::from([(pid, locator.clone())]),
        budget,
        control,
    );
    samples.answer(pid)
}
fn pids(result: &CandidateBatch) -> Vec<u32> {
    result.candidates.keys().copied().collect()
}

#[test]
fn nested_members_are_sorted_and_deduplicated_without_siblings() {
    let (dir, _) = tree();
    child(dir.path(), "selected", "13\n11\n11\n");
    child(dir.path(), "selected/leaf", "12\n13\n");
    child(dir.path(), "sibling", "99\n");
    let root = Arc::new(File::open(dir.path().join("selected")).unwrap());
    let result = run(
        &root,
        &mut CgroupWalkState::default(),
        CgroupWalkLimits::default(),
    );
    assert_eq!(pids(&result), [11, 12, 13]);
    assert_eq!(result.outcome, CollectionOutcome::Complete);
}
#[test]
fn retained_root_survives_operator_path_replacement() {
    let (dir, _) = tree();
    child(dir.path(), "selected", "11\n");
    let root = Arc::new(File::open(dir.path().join("selected")).unwrap());
    fs::rename(dir.path().join("selected"), dir.path().join("old")).unwrap();
    child(dir.path(), "selected", "99\n");
    assert_eq!(
        pids(&run(
            &root,
            &mut CgroupWalkState::default(),
            CgroupWalkLimits::default()
        )),
        [11]
    );
}
#[test]
fn directory_and_membership_symlinks_never_escape() {
    let (dir, root) = tree();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("cgroup.procs"), "99\n").unwrap();
    symlink(outside.path(), dir.path().join("escape")).unwrap();
    child(dir.path(), "bad", "");
    fs::remove_file(dir.path().join("bad/cgroup.procs")).unwrap();
    symlink(
        outside.path().join("cgroup.procs"),
        dir.path().join("bad/cgroup.procs"),
    )
    .unwrap();
    let result = run(
        &root,
        &mut CgroupWalkState::default(),
        CgroupWalkLimits::default(),
    );
    assert!(result.candidates.is_empty());
    assert!(matches!(result.outcome, CollectionOutcome::Incomplete(_)));
}
#[test]
fn malformed_member_lines_withhold_completeness_and_keep_valid_pids() {
    let (dir, root) = tree();
    fs::write(
        dir.path().join("cgroup.procs"),
        "23\n0\n-1\nx\n4294967296\n23\n24",
    )
    .unwrap();
    let result = run(
        &root,
        &mut CgroupWalkState::default(),
        CgroupWalkLimits::default(),
    );
    assert_eq!(pids(&result), [23, 24]);
    assert_eq!(
        result.outcome,
        CollectionOutcome::Incomplete(CgroupIncomplete::MalformedMembership)
    );
}
#[test]
fn stable_member_list_above_cap_eventually_reaches_later_pids() {
    let (dir, root) = tree();
    fs::write(dir.path().join("cgroup.procs"), "11\n12\n13\n14\n15\n").unwrap();
    let mut state = CgroupWalkState::default();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..4 {
        let result = run(
            &root,
            &mut state,
            CgroupWalkLimits {
                members: 2,
                ..CgroupWalkLimits::default()
            },
        );
        assert!(matches!(result.outcome, CollectionOutcome::Incomplete(_)));
        assert!(result.candidates.len() <= 2);
        seen.extend(pids(&result));
    }
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), [11, 12, 13, 14, 15]);
}
#[test]
fn changing_prefix_cannot_turn_continuation_into_a_partial_pid() {
    let (dir, root) = tree();
    fs::write(dir.path().join("cgroup.procs"), "11\n12\n").unwrap();
    let mut state = CgroupWalkState::default();
    let first = run(
        &root,
        &mut state,
        CgroupWalkLimits {
            members: 1,
            ..CgroupWalkLimits::default()
        },
    );
    assert_eq!(pids(&first), [11]);
    fs::write(dir.path().join("cgroup.procs"), "1234\n12\n").unwrap();
    let next = run(&root, &mut state, CgroupWalkLimits::default());
    assert!(
        !next.candidates.contains_key(&4),
        "offset 3 must not fabricate PID 4 from PID 1234"
    );
    assert!(matches!(next.outcome, CollectionOutcome::Incomplete(_)));
}
#[test]
fn continuation_keeps_a_sequential_membership_description_instead_of_replaying_a_reopened_prefix() {
    let (dir, root) = tree();
    fs::write(
        dir.path().join("cgroup.procs"),
        (11..5000).map(|pid| format!("{pid}\n")).collect::<String>(),
    )
    .unwrap();
    let position = || {
        let entry = fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .find(|entry| {
                fs::read_link(entry.path()).ok().as_deref()
                    == Some(dir.path().join("cgroup.procs").as_path())
            })?;
        let info =
            fs::read_to_string(Path::new("/proc/self/fdinfo").join(entry.file_name())).ok()?;
        let pos = info
            .lines()
            .find_map(|line| line.strip_prefix("pos:\t"))?
            .parse::<u64>()
            .ok()?;
        Some((entry.file_name(), pos))
    };
    let mut state = CgroupWalkState::default();
    let limits = CgroupWalkLimits {
        members: 1,
        ..CgroupWalkLimits::default()
    };
    let first = run(&root, &mut state, limits.clone());
    assert_eq!(pids(&first), [11]);
    let retained =
        position().expect("a paused sequence must retain its open membership description");
    assert!(
        retained.1 > 0,
        "sequential reads must advance the retained description"
    );
    let next = run(&root, &mut state, limits);
    assert_eq!(pids(&next), [12]);
    let resumed = position().expect("the sequence remains paused");
    assert_eq!(resumed.0, retained.0);
    assert!(resumed.1 >= retained.1);
}
#[test]
fn permanent_overdepth_branch_does_not_block_later_shallow_sibling() {
    let (dir, root) = tree();
    child(dir.path(), "a", "");
    child(dir.path(), "b", "");
    let branches = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    child(&branches[0], "blocked", "11\n");
    fs::write(branches[1].join("cgroup.procs"), "99\n").unwrap();
    let mut state = CgroupWalkState::default();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..5 {
        let result = run(
            &root,
            &mut state,
            CgroupWalkLimits {
                depth: 1,
                directories: 2,
                ..CgroupWalkLimits::default()
            },
        );
        assert!(matches!(result.outcome, CollectionOutcome::Incomplete(_)));
        assert!(!result.candidates.contains_key(&11));
        seen.extend(pids(&result));
    }
    assert!(
        seen.contains(&99),
        "the rejected deep child must not pin traversal before a valid sibling"
    );
}
#[test]
fn stable_tree_above_directory_cap_eventually_reaches_later_branches() {
    let (dir, root) = tree();
    child(dir.path(), "a", "11\n");
    child(dir.path(), "b", "12\n");
    child(dir.path(), "c", "13\n");
    let mut state = CgroupWalkState::default();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..6 {
        let result = run(
            &root,
            &mut state,
            CgroupWalkLimits {
                directories: 1,
                ..CgroupWalkLimits::default()
            },
        );
        assert!(matches!(result.outcome, CollectionOutcome::Incomplete(_)));
        seen.extend(pids(&result));
        assert!(result.work.directories <= 1);
    }
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), [11, 12, 13]);
}
#[test]
fn replaced_resumed_directory_does_not_supply_stale_members() {
    let (dir, root) = tree();
    child(dir.path(), "leaf", "11\n12\n13\n");
    let mut state = CgroupWalkState::default();
    let first = run(
        &root,
        &mut state,
        CgroupWalkLimits {
            members: 1,
            ..CgroupWalkLimits::default()
        },
    );
    assert_eq!(pids(&first), [11]);
    let outside = tempfile::tempdir().unwrap();
    fs::rename(dir.path().join("leaf"), outside.path().join("old")).unwrap();
    child(dir.path(), "leaf", "99\n");
    let next = run(&root, &mut state, CgroupWalkLimits::default());
    assert!(!next.candidates.contains_key(&12));
    assert!(!next.candidates.contains_key(&13));
    assert!(matches!(next.outcome, CollectionOutcome::Incomplete(_)));
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
    assert_eq!(
        sample_one(
            &root,
            &first.candidates[&11],
            11,
            &mut budget,
            &CollectionControl::new(None)
        ),
        MembershipOutcome::Unknown(CgroupIncomplete::RemovedDirectory)
    );
}
#[test]
fn deadline_fork_ignores_the_deadline_but_shares_operator_stop() {
    let start = Instant::now();
    let source = Arc::new(AtomicBool::new(false));
    let run = CollectionControl::new(Some(start)).with_operator_stop_source(Arc::clone(&source));
    let worker = run.without_deadline();
    assert_eq!(run.check(), Err(CollectionStop::Deadline));
    assert_eq!(
        worker.check(),
        Ok(()),
        "the forked worker control carries no deadline"
    );
    run.cancel();
    assert_eq!(
        worker.check(),
        Ok(()),
        "the run latch does not reach the forked atomic"
    );
    source.store(true, Ordering::SeqCst);
    assert_eq!(
        worker.check(),
        Err(CollectionStop::OperatorStop),
        "the shared stop source still cancels the worker"
    );
}
#[test]
fn already_cancelled_control_performs_no_work_and_cancel_is_shared() {
    let (_, root) = tree();
    let control = CollectionControl::new(None);
    control.clone().cancel();
    let result = next_candidates_unlimited(
        &root,
        &mut CgroupWalkState::default(),
        &mut CgroupWalkBudget::new(CgroupWalkLimits::default()),
        &control,
    );
    assert_eq!(
        result.outcome,
        CollectionOutcome::Cancelled(CollectionStop::OperatorStop)
    );
    assert_eq!(result.work, CgroupWork::default());
}
#[test]
fn injected_deadline_interrupts_during_traversal_and_stays_latched() {
    let (dir, root) = tree();
    child(dir.path(), "leaf", "11\n");
    let start = Instant::now();
    let calls = Arc::new(AtomicUsize::new(0));
    let clock_calls = Arc::clone(&calls);
    let control = CollectionControl::with_clock(Some(start + Duration::from_secs(1)), move || {
        if clock_calls.fetch_add(1, Ordering::Relaxed) < 8 {
            start
        } else {
            start + Duration::from_secs(2)
        }
    });
    let result = next_candidates_unlimited(
        &root,
        &mut CgroupWalkState::default(),
        &mut CgroupWalkBudget::new(CgroupWalkLimits::default()),
        &control,
    );
    assert_eq!(
        result.outcome,
        CollectionOutcome::Cancelled(CollectionStop::Deadline)
    );
    assert_eq!(control.check(), Err(CollectionStop::Deadline));
    assert!(calls.load(Ordering::Relaxed) < 20);
}
#[test]
fn deadline_after_last_directory_close_cannot_mint_complete_receipt() {
    let (dir, root) = tree();
    let path = dir.path().to_path_buf();
    let started = std::sync::atomic::AtomicBool::new(false);
    let start = Instant::now();
    let control = CollectionControl::with_clock(Some(start + Duration::from_secs(1)), move || {
        let owned = fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
            .filter(|fd_path| fd_path.starts_with(&path))
            .count();
        if owned > 1 {
            started.store(true, Ordering::Relaxed);
        }
        if owned == 1 && started.load(Ordering::Relaxed) {
            start + Duration::from_secs(2)
        } else {
            start
        }
    });
    let result = next_candidates_unlimited(
        &root,
        &mut CgroupWalkState::default(),
        &mut CgroupWalkBudget::new(CgroupWalkLimits::default()),
        &control,
    );
    assert_eq!(
        result.outcome,
        CollectionOutcome::Cancelled(CollectionStop::Deadline)
    );
}
#[test]
fn deadline_during_member_parse_keeps_only_completed_observations() {
    let (dir, root) = tree();
    fs::write(
        dir.path().join("cgroup.procs"),
        (11..100).map(|pid| format!("{pid}\n")).collect::<String>(),
    )
    .unwrap();
    let calls = AtomicUsize::new(0);
    let start = Instant::now();
    let control = CollectionControl::with_clock(Some(start + Duration::from_secs(1)), move || {
        if calls.fetch_add(1, Ordering::Relaxed) < 40 {
            start
        } else {
            start + Duration::from_secs(2)
        }
    });
    let result = next_candidates_unlimited(
        &root,
        &mut CgroupWalkState::default(),
        &mut CgroupWalkBudget::new(CgroupWalkLimits::default()),
        &control,
    );
    assert_eq!(
        result.outcome,
        CollectionOutcome::Cancelled(CollectionStop::Deadline)
    );
    assert!(!result.candidates.is_empty());
    assert!(result.candidates.len() < 89);
}
#[test]
fn begin_end_and_leaf_revalidation_consume_one_budget() {
    let (dir, root) = tree();
    fs::write(dir.path().join("cgroup.procs"), "11\n").unwrap();
    let control = CollectionControl::new(None);
    let mut state = CgroupWalkState::default();
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits {
        total_bytes: 6,
        ..CgroupWalkLimits::default()
    });
    let begin = next_candidates_unlimited(&root, &mut state, &mut budget, &control);
    assert_eq!(begin.outcome, CollectionOutcome::Complete);
    assert_eq!(
        sample_one(&root, &begin.candidates[&11], 11, &mut budget, &control),
        MembershipOutcome::Present
    );
    let end = next_candidates_unlimited(&root, &mut state, &mut budget, &control);
    assert_eq!(
        end.outcome,
        CollectionOutcome::Incomplete(CgroupIncomplete::TotalBytesLimit)
    );
    assert!(budget.used.membership_bytes <= 6);
}
#[test]
fn unsupported_or_missing_membership_is_not_complete_empty() {
    let (dir, root) = tree();
    fs::remove_file(dir.path().join("cgroup.procs")).unwrap();
    let result = run(
        &root,
        &mut CgroupWalkState::default(),
        CgroupWalkLimits::default(),
    );
    assert_eq!(
        result.outcome,
        CollectionOutcome::Incomplete(CgroupIncomplete::UnreadableMembership)
    );
    fs::create_dir(dir.path().join("cgroup.procs")).unwrap();
    let result = run(
        &root,
        &mut CgroupWalkState::default(),
        CgroupWalkLimits::default(),
    );
    assert_eq!(
        result.outcome,
        CollectionOutcome::Incomplete(CgroupIncomplete::UnsupportedMembership)
    );
}
#[test]
fn valid_empty_scope_and_no_deadline_produce_one_complete_snapshot() {
    let (_dir, root) = tree();
    let result = run(
        &root,
        &mut CgroupWalkState::default(),
        CgroupWalkLimits::default(),
    );
    assert!(result.candidates.is_empty());
    assert_eq!(result.outcome, CollectionOutcome::Complete);
    assert_eq!(result.work.directories, 1);
}
#[test]
fn leaf_revalidation_is_a_current_sample_after_migration() {
    let (dir, root) = tree();
    child(dir.path(), "leaf", "11\n");
    let first = run(
        &root,
        &mut CgroupWalkState::default(),
        CgroupWalkLimits::default(),
    );
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
    let control = CollectionControl::new(None);
    assert_eq!(
        sample_one(&root, &first.candidates[&11], 11, &mut budget, &control),
        MembershipOutcome::Present
    );
    fs::write(dir.path().join("leaf/cgroup.procs"), "12\n").unwrap();
    assert_eq!(
        sample_one(&root, &first.candidates[&11], 11, &mut budget, &control),
        MembershipOutcome::AbsentAtLeaf
    );
    control.cancel();
    assert_eq!(
        sample_one(&root, &first.candidates[&11], 11, &mut budget, &control),
        MembershipOutcome::Cancelled(CollectionStop::OperatorStop)
    );
}
#[test]
fn many_absent_requests_charge_work_during_eof_materialization() {
    let (_dir, root) = tree();
    let member = MemberLocator::for_test(
        PathBuf::new(),
        root.metadata().unwrap().dev(),
        root.metadata().unwrap().ino(),
    );
    let requests = (1..=256).map(|pid| (pid, member.clone())).collect();
    // Grouping and the tiny empty-file sample fit. Finalizing all 256
    // absent answers must spend additional work from the same allowance.
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits {
        work_units: 3 * 256 + 64,
        ..CgroupWalkLimits::default()
    });
    let samples = sample_members(&root, &requests, &mut budget, &CollectionControl::new(None));
    assert_eq!(
        samples.outcome,
        CollectionOutcome::Incomplete(CgroupIncomplete::WorkLimit)
    );
    let absent = (1..=256)
        .filter(|pid| samples.answer(*pid) == MembershipOutcome::AbsentAtLeaf)
        .count();
    assert!(absent > 0 && absent < 256);
    assert!(budget.used.units <= 3 * 256 + 64);
}
#[test]
fn many_absent_requests_poll_deadline_during_eof_materialization() {
    let (dir, root) = tree();
    let member = MemberLocator::for_test(
        PathBuf::new(),
        root.metadata().unwrap().dev(),
        root.metadata().unwrap().ino(),
    );
    let requests = (1..=256).map(|pid| (pid, member.clone())).collect();
    let fixture = dir.path().to_path_buf();
    let post_open_checks = AtomicUsize::new(0);
    let now = Instant::now();
    let control = CollectionControl::with_clock(Some(now + Duration::from_secs(1)), move || {
        let has_membership_stream = fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
            .any(|path| path == fixture.join("cgroup.procs"));
        if has_membership_stream && post_open_checks.fetch_add(1, Ordering::Relaxed) >= 64 {
            now + Duration::from_secs(2)
        } else {
            now
        }
    });
    let samples = sample_members(
        &root,
        &requests,
        &mut CgroupWalkBudget::new(CgroupWalkLimits::default()),
        &control,
    );
    assert_eq!(
        samples.outcome,
        CollectionOutcome::Cancelled(CollectionStop::Deadline)
    );
    let absent = (1..=256)
        .filter(|pid| samples.answer(*pid) == MembershipOutcome::AbsentAtLeaf)
        .count();
    assert!(absent > 0 && absent < 256);
}
#[test]
fn deep_continuation_retains_only_depth_bounded_directory_fds() {
    let (dir, root) = tree();
    child(dir.path(), "a/b/c/d", "11\n12\n13\n");
    let owned_fds = || {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
            .filter(|path| path.starts_with(dir.path()))
            .count()
    };
    let baseline = owned_fds();
    let mut state = CgroupWalkState::default();
    for _ in 0..4 {
        let result = run(
            &root,
            &mut state,
            CgroupWalkLimits {
                members: 1,
                depth: 4,
                open_fds: 8,
                ..CgroupWalkLimits::default()
            },
        );
        assert!(matches!(result.outcome, CollectionOutcome::Incomplete(_)));
        assert!(result.work.peak_open_fds <= 8);
        assert!(owned_fds() <= baseline + 6);
    }
    drop(state);
    assert_eq!(owned_fds(), baseline);
}
#[test]
fn leaf_fd_allowance_includes_retained_traversal_continuation() {
    let (dir, root) = tree();
    fs::write(dir.path().join("cgroup.procs"), "11\n12\n").unwrap();
    let control = CollectionControl::new(None);
    let mut state = CgroupWalkState::default();
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits {
        members: 1,
        open_fds: 4,
        ..CgroupWalkLimits::default()
    });
    let first = next_candidates_unlimited(&root, &mut state, &mut budget, &control);
    assert_eq!(pids(&first), [11]);
    assert_eq!(
        first.outcome,
        CollectionOutcome::Incomplete(CgroupIncomplete::MemberLimit)
    );
    assert_eq!(
        sample_one(&root, &first.candidates[&11], 11, &mut budget, &control),
        MembershipOutcome::Unknown(CgroupIncomplete::FdLimit)
    );
    assert!(budget.used.peak_open_fds <= 4);
}
#[test]
fn depth64_sampling_counts_temporary_fds_at_the_actual_seventy_fd_boundary() {
    let (dir, root) = tree();
    let mut leaf = dir.path().to_path_buf();
    for _ in 0..64 {
        child(&leaf, "d", "");
        leaf = leaf.join("d");
    }
    fs::write(leaf.join("cgroup.procs"), "11\n12\n").unwrap();
    let control_for_peak = |peak: Arc<AtomicUsize>| {
        let fixture = dir.path().to_path_buf();
        let now = Instant::now();
        CollectionControl::with_clock(Some(now + Duration::from_secs(60)), move || {
            let owned = fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
                .filter(|path| path.starts_with(&fixture))
                .count();
            peak.fetch_max(owned, Ordering::Relaxed);
            now
        })
    };
    let mut state = CgroupWalkState::default();
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
    let peak = Arc::new(AtomicUsize::new(0));
    let control = control_for_peak(Arc::clone(&peak));
    let candidates = next_candidates(
        &root,
        &mut state,
        &mut budget,
        &control,
        CandidateQuota {
            candidates: 1,
            work_units: 10000,
        },
    );
    assert_eq!(pids(&candidates), [11]);
    let sampled = sample_members(&root, &candidates.candidates, &mut budget, &control);
    assert_eq!(sampled.answer(11), MembershipOutcome::Present);
    assert_eq!(peak.load(Ordering::Relaxed), 70);
    assert_eq!(budget.used.peak_open_fds, 70);

    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits {
        open_fds: 69,
        ..CgroupWalkLimits::default()
    });
    let peak = Arc::new(AtomicUsize::new(0));
    let control = control_for_peak(Arc::clone(&peak));
    let candidates = next_candidates(
        &root,
        &mut state,
        &mut budget,
        &control,
        CandidateQuota {
            candidates: 1,
            work_units: 10000,
        },
    );
    assert_eq!(pids(&candidates), [12]);
    let sampled = sample_members(&root, &candidates.candidates, &mut budget, &control);
    assert_eq!(
        sampled.answer(12),
        MembershipOutcome::Unknown(CgroupIncomplete::FdLimit)
    );
    assert!(peak.load(Ordering::Relaxed) <= 69);
    assert!(budget.used.peak_open_fds <= 69);
}
#[test]
fn continuation_candidates_need_a_fresh_sample_after_leaving() {
    let (dir, root) = tree();
    fs::write(dir.path().join("cgroup.procs"), "11\n12\n").unwrap();
    let mut state = CgroupWalkState::default();
    run(
        &root,
        &mut state,
        CgroupWalkLimits {
            members: 1,
            ..CgroupWalkLimits::default()
        },
    );
    fs::write(dir.path().join("cgroup.procs"), "11\n99\n").unwrap();
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
    let control = CollectionControl::new(None);
    let next = next_candidates(
        &root,
        &mut state,
        &mut budget,
        &control,
        CandidateQuota {
            candidates: 1,
            work_units: 1000,
        },
    );
    assert_eq!(pids(&next), [12]);
    let samples = sample_members(&root, &next.candidates, &mut budget, &control);
    assert_eq!(samples.answer(12), MembershipOutcome::AbsentAtLeaf);
}
#[test]
fn grouped_begin_end_sampling_reaches_later_candidates_without_spending_discovery_budget_again() {
    let (dir, root) = tree();
    fs::write(dir.path().join("cgroup.procs"), "11\n12\n13\n14\n").unwrap();
    let mut state = CgroupWalkState::default();
    let control = CollectionControl::new(None);
    for expected in [vec![11, 12], vec![13, 14]] {
        let mut budget = CgroupWalkBudget::new(CgroupWalkLimits {
            members: 2,
            total_bytes: 40,
            ..CgroupWalkLimits::default()
        });
        let candidates = next_candidates(
            &root,
            &mut state,
            &mut budget,
            &control,
            CandidateQuota {
                candidates: 2,
                work_units: 1000,
            },
        );
        assert_eq!(pids(&candidates), expected);
        for _ in 0..2 {
            let samples = sample_members(&root, &candidates.candidates, &mut budget, &control);
            assert_eq!(samples.outcome, CollectionOutcome::Complete);
            assert!(
                candidates
                    .candidates
                    .keys()
                    .all(|pid| samples.answer(*pid) == MembershipOutcome::Present)
            );
        }
        assert_eq!(budget.used.members, 2);
        assert!(budget.used.membership_bytes <= 40);
    }
}
#[test]
fn unreachable_suffix_is_unknown_but_prior_matched_sample_is_preserved() {
    let (dir, root) = tree();
    fs::write(dir.path().join("cgroup.procs"), "11\n12\n13\n14\n").unwrap();
    let candidates = run(
        &root,
        &mut CgroupWalkState::default(),
        CgroupWalkLimits::default(),
    );
    let requests = BTreeMap::from([
        (11, candidates.candidates[&11].clone()),
        (14, candidates.candidates[&14].clone()),
    ]);
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits {
        total_bytes: 6,
        ..CgroupWalkLimits::default()
    });
    let samples = sample_members(&root, &requests, &mut budget, &CollectionControl::new(None));
    assert_eq!(samples.answer(11), MembershipOutcome::Present);
    assert_eq!(
        samples.answer(14),
        MembershipOutcome::Unknown(CgroupIncomplete::TotalBytesLimit)
    );
    assert_eq!(
        samples.outcome,
        CollectionOutcome::Incomplete(CgroupIncomplete::TotalBytesLimit)
    );
}
#[test]
fn discovery_work_slice_leaves_shared_work_for_fresh_validation() {
    let (dir, root) = tree();
    fs::write(dir.path().join("cgroup.procs"), "11\n12\n13\n").unwrap();
    let mut budget = CgroupWalkBudget::new(CgroupWalkLimits {
        work_units: 200,
        ..CgroupWalkLimits::default()
    });
    let control = CollectionControl::new(None);
    let candidates = next_candidates(
        &root,
        &mut CgroupWalkState::default(),
        &mut budget,
        &control,
        CandidateQuota {
            candidates: 1,
            work_units: 60,
        },
    );
    assert_eq!(pids(&candidates), [11]);
    assert!(candidates.work.units <= 60);
    let samples = sample_members(&root, &candidates.candidates, &mut budget, &control);
    assert_eq!(samples.answer(11), MembershipOutcome::Present);
    assert!(budget.used.units <= 200);
}
#[test]
fn each_injected_cap_is_explicit_and_fd_peak_is_bounded() {
    let (dir, root) = tree();
    fs::write(dir.path().join("cgroup.procs"), "11\n12\n").unwrap();
    child(dir.path(), "leaf", "13\n");
    let cases = [
        (
            CgroupWalkLimits {
                directories: 0,
                ..CgroupWalkLimits::default()
            },
            CgroupIncomplete::DirectoryLimit,
        ),
        (
            CgroupWalkLimits {
                depth: 0,
                ..CgroupWalkLimits::default()
            },
            CgroupIncomplete::DepthLimit,
        ),
        (
            CgroupWalkLimits {
                members: 0,
                ..CgroupWalkLimits::default()
            },
            CgroupIncomplete::MemberLimit,
        ),
        (
            CgroupWalkLimits {
                file_bytes: 2,
                ..CgroupWalkLimits::default()
            },
            CgroupIncomplete::FileBytesLimit,
        ),
        (
            CgroupWalkLimits {
                total_bytes: 2,
                ..CgroupWalkLimits::default()
            },
            CgroupIncomplete::TotalBytesLimit,
        ),
        (
            CgroupWalkLimits {
                path_bytes: 0,
                ..CgroupWalkLimits::default()
            },
            CgroupIncomplete::PathBytesLimit,
        ),
        (
            CgroupWalkLimits {
                work_units: 0,
                ..CgroupWalkLimits::default()
            },
            CgroupIncomplete::WorkLimit,
        ),
        (
            CgroupWalkLimits {
                open_fds: 1,
                ..CgroupWalkLimits::default()
            },
            CgroupIncomplete::FdLimit,
        ),
    ];
    for (limits, reason) in cases {
        let fd_cap = limits.open_fds;
        let result = run(&root, &mut CgroupWalkState::default(), limits);
        assert_eq!(result.outcome, CollectionOutcome::Incomplete(reason));
        assert!(result.work.peak_open_fds <= fd_cap);
    }
}

mod removed;

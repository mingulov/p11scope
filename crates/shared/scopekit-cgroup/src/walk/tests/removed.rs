//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Groups that are removed while a pass reads them.

use super::*;

/// A group that is removed at any step of a walk, and one that has its name
/// right after, cost the walk nothing of the others.
#[test]
fn a_group_removed_at_any_step_of_the_walk_costs_only_itself() {
    for successor in [false, true] {
        let (mut seen_removed, mut walked_successor, mut steps) = (0, 0, 0);
        for step in 0.. {
            let (dir, root) = tree();
            child(dir.path(), "a", "11\n");
            child(dir.path(), "goes", "21\n22\n");
            child(dir.path(), "goes/inner", "23\n");
            child(dir.path(), "z", "31\n");
            // Kept elsewhere, so that no other group gets its number.
            let outside = tempfile::tempdir().unwrap();
            let old = outside.path().join("old");
            let (path, checks) = (dir.path().to_path_buf(), Arc::new(AtomicUsize::new(0)));
            let count = Arc::clone(&checks);
            let start = Instant::now();
            let control = CollectionControl::with_clock(Some(start), move || {
                if count.fetch_add(1, Ordering::Relaxed) == step {
                    fs::rename(path.join("goes"), &old).unwrap();
                    if successor {
                        child(&path, "goes", "24\n");
                    }
                }
                start.checked_sub(Duration::from_secs(1)).unwrap()
            });
            let result = next_candidates_unlimited(
                &root,
                &mut CgroupWalkState::default(),
                &mut CgroupWalkBudget::new(CgroupWalkLimits::default()),
                &control,
            );
            let at = format!("removed at check {step}, successor {successor}");
            assert_eq!(result.outcome, CollectionOutcome::Complete, "{at}");
            let found = pids(&result);
            assert!(
                found.contains(&11) && found.contains(&31),
                "{at}: {found:?}"
            );
            assert!(result.removed <= 2, "{at}: {}", result.removed);
            // Before the walk has listed it, it is simply not there.
            let whole = [21, 22, 23].iter().all(|pid| found.contains(pid));
            let told = whole || found.contains(&24) || result.removed > 0;
            assert!(told || seen_removed == 0, "{at}: {found:?}");
            seen_removed += usize::from(result.removed > 0);
            walked_successor += usize::from(result.removed > 0 && found.contains(&24));
            steps = step;
            if checks.load(Ordering::Relaxed) <= step {
                break;
            }
        }
        assert!(
            steps > 40 && seen_removed > 10,
            "{steps} steps, {seen_removed} removed"
        );
        // It came between the listing of its name and the opening of it.
        assert_eq!(walked_successor > 0, successor);
    }
}

/// Only the answer that it is not there says that a group is gone.
#[test]
fn a_group_that_cannot_be_opened_is_not_a_removed_one() {
    let (dir, root) = tree();
    child(dir.path(), "leaf", "11\n");
    let mut state = CgroupWalkState::default();
    let first = run(&root, &mut state, CgroupWalkLimits::default());
    assert_eq!((pids(&first), first.removed), (vec![11], 0));
    let answer = || {
        let mut budget = CgroupWalkBudget::new(CgroupWalkLimits::default());
        let control = CollectionControl::new(None);
        sample_one(&root, &first.candidates[&11], 11, &mut budget, &control)
    };
    let leaf = dir.path().join("leaf");
    fs::rename(&leaf, dir.path().join("kept")).unwrap();
    // The name is there, but it may not be followed.
    symlink("kept", &leaf).unwrap();
    assert_eq!(
        answer(),
        MembershipOutcome::Unknown(CgroupIncomplete::ReplacedDirectory)
    );
    fs::remove_file(&leaf).unwrap();
    assert_eq!(
        answer(),
        MembershipOutcome::Unknown(CgroupIncomplete::RemovedDirectory)
    );
}

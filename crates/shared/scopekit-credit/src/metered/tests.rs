//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-credit/src/metered.rs
use super::*;

fn btree(entries: &[(u32, u32)]) -> Metered<BTreeMap<u32, u32>> {
    Metered::new(entries.iter().copied().collect())
}

#[test]
fn scan_visits_in_order_and_charges_one_per_entry() {
    let table = btree(&[(1, 10), (2, 20), (3, 30)]);
    let mut credit = Credit::units(10);
    let mut seen = Vec::new();
    let walk = table.scan(&mut credit, |(key, value)| {
        seen.push((*key, *value));
        Step::Continue
    });
    assert_eq!(walk, Walk::Completed);
    assert_eq!(seen, vec![(1, 10), (2, 20), (3, 30)]);
    assert_eq!((credit.remaining(), credit.spent()), (7, 3));
}

#[test]
fn scan_yields_without_visiting_past_the_spent_unit() {
    let table = btree(&[(1, 10), (2, 20), (3, 30)]);
    let mut credit = Credit::units(2);
    let mut seen = Vec::new();
    let walk = table.scan(&mut credit, |(key, _)| {
        seen.push(*key);
        Step::Continue
    });
    assert_eq!(walk, Walk::Yielded);
    assert_eq!(seen, vec![1, 2], "the third entry is never visited");
    assert_eq!((credit.remaining(), credit.spent()), (0, 2));
    assert_eq!(
        table.scan(&mut credit, |_| Step::Continue),
        Walk::Yielded,
        "a spent credit visits nothing on retry"
    );
}

#[test]
fn scan_reports_an_early_stop() {
    let table = btree(&[(1, 10), (2, 20), (3, 30)]);
    let mut credit = Credit::units(10);
    let mut seen = Vec::new();
    let walk = table.scan(&mut credit, |(key, _)| {
        seen.push(*key);
        if *key == 2 {
            Step::Stop
        } else {
            Step::Continue
        }
    });
    assert_eq!(walk, Walk::Stopped);
    assert_eq!(seen, vec![1, 2]);
    assert_eq!(credit.spent(), 2, "the stopping entry paid too");
}

#[test]
fn scan_mut_changes_entries_and_keeps_container_order() {
    let mut table = Metered::new(vec![1u32, 2, 3, 4]);
    let mut credit = Credit::units(10);
    let walk = table.scan_mut(&mut credit, |element| {
        *element *= 10;
        Step::Continue
    });
    assert_eq!(walk, Walk::Completed);
    assert_eq!(credit.spent(), 4);
    let mut credit = Credit::units(10);
    let mut seen = Vec::new();
    assert_eq!(
        table.scan(&mut credit, |element| {
            seen.push(*element);
            Step::Continue
        }),
        Walk::Completed
    );
    assert_eq!(seen, vec![10, 20, 30, 40]);
}

#[test]
fn scan_mut_yield_keeps_its_prefix_and_revisits_it() {
    let mut table = Metered::new(vec![0u32, 0, 0]);
    let mut credit = Credit::units(2);
    assert_eq!(
        table.scan_mut(&mut credit, |element| {
            *element += 1;
            Step::Continue
        }),
        Walk::Yielded
    );
    // Prefix mutated, tail untouched; only idempotent visits suit
    // scan_mut over a table that outgrows one credit.
    let mut credit = Credit::units(10);
    let mut seen = Vec::new();
    table.scan(&mut credit, |element| {
        seen.push(*element);
        Step::Continue
    });
    assert_eq!(seen, vec![1, 1, 0]);
}

#[test]
fn walk_resumes_in_key_order_across_credits() {
    let table = btree(&[(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]);
    let mut from = Cursor::new();
    assert_eq!(from.position(), None);
    let mut seen = Vec::new();
    let mut credit = Credit::units(2);
    assert_eq!(
        table.walk(&mut from, &mut credit, |key, _| {
            seen.push(*key);
            Step::Continue
        }),
        Walk::Yielded
    );
    assert_eq!(from.position(), Some(&2));
    let mut credit = Credit::units(2);
    assert_eq!(
        table.walk(&mut from, &mut credit, |key, _| {
            seen.push(*key);
            Step::Continue
        }),
        Walk::Yielded
    );
    assert_eq!(from.position(), Some(&4));
    let mut credit = Credit::units(2);
    assert_eq!(
        table.walk(&mut from, &mut credit, |key, _| {
            seen.push(*key);
            Step::Continue
        }),
        Walk::Completed
    );
    assert_eq!(seen, vec![1, 2, 3, 4, 5], "every key exactly once");
    assert_eq!(from.position(), Some(&5));
    // A completed walk leaves the cursor past the last key.
    let mut credit = Credit::units(10);
    assert_eq!(
        table.walk(&mut from, &mut credit, |_, _| Step::Continue),
        Walk::Completed
    );
    assert_eq!(credit.spent(), 0, "nothing left to visit charges nothing");
}

#[test]
fn walk_stop_resumes_after_the_stopping_entry() {
    let table = btree(&[(1, 1), (2, 2), (3, 3)]);
    let mut from = Cursor::new();
    let mut credit = Credit::units(10);
    assert_eq!(
        table.walk(&mut from, &mut credit, |key, _| {
            if *key == 2 {
                Step::Stop
            } else {
                Step::Continue
            }
        }),
        Walk::Stopped
    );
    assert_eq!(from.position(), Some(&2));
    let mut seen = Vec::new();
    assert_eq!(
        table.walk(&mut from, &mut credit, |key, _| {
            seen.push(*key);
            Step::Continue
        }),
        Walk::Completed
    );
    assert_eq!(seen, vec![3]);
}

#[test]
fn retain_btree_twin_table_larger_than_allowance_finishes_over_passes() {
    use std::cell::RefCell;
    use std::collections::HashMap;
    // Twin: 200 entries against a 64-unit step. Every entry is
    // decided exactly once, debited exactly once, and the sweep
    // completes over bounded passes without raising any constant.
    let mut table = Metered::new(BTreeMap::new());
    for key in 0..200u32 {
        table.insert(key, key * 10);
    }
    let decisions = RefCell::new(HashMap::new());
    let mut from = Cursor::new();
    let mut passes = 0;
    let mut debited = 0u64;
    loop {
        let mut credit = Credit::units(64);
        let walk = table.retain(&mut from, &mut credit, |key, value| {
            *decisions.borrow_mut().entry(*key).or_insert(0u32) += 1;
            assert_eq!(*value, *key * 10, "values arrive intact");
            *value += 1;
            *key % 2 == 1
        });
        debited += credit.spent();
        assert!(
            credit.spent() <= 64,
            "no pass spends more than its allowance"
        );
        passes += 1;
        assert!(passes <= 5, "200 entries drain in four passes");
        if walk == Walk::Completed {
            break;
        }
        assert_eq!(walk, Walk::Yielded);
    }
    assert_eq!(passes, 4, "64 + 64 + 64 + 8 units of progress");
    assert_eq!(debited, 200, "one unit per entry, none double-charged");
    let decisions = decisions.borrow();
    assert_eq!(decisions.len(), 200, "every entry decided");
    assert!(
        decisions.values().all(|count| *count == 1),
        "every entry decided exactly once"
    );
    assert_eq!(table.len(), 100, "the evens are gone");
    // A completed sweep leaves the cursor past the last key.
    let mut credit = Credit::units(64);
    assert_eq!(
        table.retain(&mut from, &mut credit, |_, _| true),
        Walk::Completed
    );
    assert_eq!(credit.spent(), 0, "nothing left charges nothing");
    assert_eq!(table.len(), 100, "a no-op sweep drops nothing");
}

#[test]
fn retain_btree_yields_without_progress_when_broke() {
    let mut table = btree(&[(1, 1), (2, 2), (3, 3)]);
    let mut from = Cursor::new();
    let mut broke = Credit::units(0);
    assert_eq!(
        table.retain(&mut from, &mut broke, |_, _| false),
        Walk::Yielded
    );
    assert_eq!(from.position(), None, "no paid work, no advance");
    assert_eq!(table.len(), 3, "nothing decided, nothing dropped");
    // The same sweep resumes once paid.
    let mut credit = Credit::units(3);
    assert_eq!(
        table.retain(&mut from, &mut credit, |_, _| false),
        Walk::Completed
    );
    assert!(table.is_empty());
}

#[test]
fn retain_btree_empty_and_exact_fit() {
    let mut table = Metered::new(BTreeMap::<u32, u32>::new());
    let mut from = Cursor::new();
    let mut credit = Credit::units(0);
    assert_eq!(
        table.retain(&mut from, &mut credit, |_, _| false),
        Walk::Completed
    );
    assert_eq!(credit.spent(), 0, "an empty table charges nothing");
    let mut table = btree(&[(1, 1), (2, 2)]);
    let mut from = Cursor::new();
    let mut credit = Credit::units(2);
    assert_eq!(
        table.retain(&mut from, &mut credit, |_, _| true),
        Walk::Completed,
        "an exact-fit allowance completes"
    );
    assert_eq!(table.len(), 2);
}

#[test]
fn retain_vec_twin_order_kept_over_passes() {
    // Twin: 130 elements against a 64-unit step. Kept elements hold
    // their order, every element is decided exactly once, every swap
    // is charged, and the sweep completes over bounded passes: 130
    // visits + 86 swaps x 2 units (every kept element moves past the
    // leading drop) = 302 units over exactly five passes.
    let mut table = Metered::new((0..130u32).collect::<Vec<_>>());
    let mut decisions = vec![0u32; 130];
    let mut index = IndexCursor::new();
    assert_eq!(index.position(), 0);
    let mut passes = 0;
    let mut debited = 0u64;
    loop {
        let mut credit = Credit::units(64);
        let walk = table.retain(&mut index, &mut credit, |element| {
            decisions[*element as usize] += 1;
            *element % 3 != 0
        });
        debited += credit.spent();
        passes += 1;
        assert!(passes <= 6, "bounded passes");
        if walk == Walk::Completed {
            break;
        }
        assert_eq!(walk, Walk::Yielded);
    }
    assert_eq!(passes, 5, "302 units over five 64-unit passes");
    assert_eq!(debited, 302, "130 visits + 86 swaps x 2 units");
    assert!(
        decisions.iter().all(|count| *count == 1),
        "every element decided exactly once (no re-decision after a move yield)"
    );
    let mut kept = Vec::new();
    let mut probe = Credit::units(200);
    table.scan(&mut probe, |element| {
        kept.push(*element);
        Step::Continue
    });
    let expected: Vec<u32> = (0..130).filter(|n| *n % 3 != 0).collect();
    assert_eq!(kept, expected, "kept order is exactly preserved");
}

#[test]
fn retain_vec_long_tail_twin_moves_are_charged_per_stride() {
    // Twin with a long tail: dropping 3 front elements of 5000 swaps
    // 4997 kept elements into place. Every swap costs two units (both
    // entries relocate) and the sweep resumes across passes: 5000
    // visits + 4997 swaps x 2 = 14994 units. No pass hides a
    // whole-tail shift; passes stay within the principled bounds
    // (at most 64 spent per pass, at least 63 per non-final pass).
    const LEN: u32 = 5000;
    const TOTAL: u64 = 5000 + 4997 * 2;
    let mut table = Metered::new((0..LEN).collect::<Vec<_>>());
    let mut decisions = vec![0u32; LEN as usize];
    let mut index = IndexCursor::new();
    let mut passes = 0u64;
    let mut debited = 0u64;
    loop {
        let mut credit = Credit::units(64);
        let walk = table.retain(&mut index, &mut credit, |element| {
            decisions[*element as usize] += 1;
            *element >= 3
        });
        assert!(
            credit.spent() <= 64,
            "no pass spends more than its allowance"
        );
        debited += credit.spent();
        passes += 1;
        assert!(passes <= TOTAL.div_ceil(63) + 1, "bounded passes");
        if walk == Walk::Completed {
            break;
        }
    }
    assert!(passes >= TOTAL.div_ceil(64), "no pass overspends");
    assert_eq!(debited, TOTAL, "5000 visits + 4997 swaps x 2 units");
    assert!(
        decisions.iter().all(|count| *count == 1),
        "every element decided exactly once"
    );
    assert_eq!(table.len(), (LEN - 3) as usize);
    let mut kept = Vec::new();
    let mut probe = Credit::unpaced(crate::UnpacedReason::Test);
    table.scan(&mut probe, |element| {
        kept.push(*element);
        Step::Continue
    });
    assert_eq!(kept, (3..LEN).collect::<Vec<_>>());
}

#[test]
fn retain_vec_append_between_passes_is_visited() {
    let mut table = Metered::new(vec![1u32, 2]);
    let mut index = IndexCursor::new();
    let mut credit = Credit::units(1);
    assert_eq!(
        table.retain(&mut index, &mut credit, |_| true),
        Walk::Yielded
    );
    table.push(3);
    let mut credit = Credit::units(10);
    assert_eq!(
        table.retain(&mut index, &mut credit, |_| true),
        Walk::Completed
    );
    assert_eq!(table.len(), 3, "the appended element was visited");
}

#[test]
fn retain_set_and_deque_complete_over_passes() {
    let mut set = Metered::new((0..70u32).collect::<BTreeSet<_>>());
    let mut from = Cursor::new();
    let mut passes = 0;
    let mut debited = 0u64;
    loop {
        let mut credit = Credit::units(64);
        let walk = set.retain(&mut from, &mut credit, |element| *element % 2 == 0);
        debited += credit.spent();
        passes += 1;
        assert!(passes <= 3);
        if walk == Walk::Completed {
            break;
        }
    }
    assert_eq!(passes, 2);
    assert_eq!(debited, 70, "one unit per decided element");
    assert_eq!(set.len(), 35);
    // Deque: 70 visits + 34 swaps × 2 units (each swap relocates
    // two entries) = 138 units. A pass ends on the first refused
    // debit having spent at least 63, so three passes suffice.
    let mut deque = Metered::new((0..70u32).collect::<VecDeque<_>>());
    let mut index = IndexCursor::new();
    let mut passes = 0;
    let mut debited = 0u64;
    loop {
        let mut credit = Credit::units(64);
        let walk = deque.retain(&mut index, &mut credit, |element| *element % 2 == 0);
        debited += credit.spent();
        passes += 1;
        assert!(passes <= 3, "bounded passes");
        if walk == Walk::Completed {
            break;
        }
    }
    assert_eq!(debited, 138, "70 visits + 68 units of charged swaps");
    assert_eq!(passes, 3, "138 units over three passes");
    assert_eq!(deque.len(), 35);
    let mut seen = Vec::new();
    let mut probe = Credit::units(70);
    deque.scan(&mut probe, |element| {
        seen.push(*element);
        Step::Continue
    });
    assert_eq!(seen, (0..70).filter(|n| *n % 2 == 0).collect::<Vec<_>>());
}

#[test]
fn debug_is_bounded_and_never_formats_entries() {
    struct PanicDebug;
    impl std::fmt::Debug for PanicDebug {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("metered Debug must never format entries")
        }
    }
    let table = Metered::new(HashMap::from([(1u32, PanicDebug)]));
    let text = format!("{table:?}");
    assert!(
        text.contains("len: 1"),
        "bounded metadata only, got: {text}"
    );
    let empty = Metered::new(BTreeMap::<u32, u32>::new());
    assert!(format!("{empty:?}").contains("len: 0"));
}

#[test]
fn clear_memory_only_drops_plain_memory_tables() {
    let mut table = Metered::new(HashMap::from([(1u32, "one".to_string())]));
    table.clear_memory_only();
    assert!(table.is_empty());
    let mut sets = Metered::new(BTreeSet::from([1u32, 2, 3]));
    sets.clear_memory_only();
    assert!(sets.is_empty());
}

#[test]
fn point_operations_are_free_and_forward_unchanged() {
    let mut table = Metered::new(HashMap::new());
    assert!(table.is_empty());
    assert_eq!(table.insert(1u32, 10u32), None);
    assert_eq!(table.insert(1, 11), Some(10));
    assert!(table.contains_key(&1) && !table.contains_key(&2));
    assert_eq!(table.get(&1), Some(&11));
    *table.get_mut(&1).unwrap() += 1;
    assert_eq!(table.get(&1), Some(&12));
    table.entry(2).or_insert(20);
    assert_eq!(table.remove(&1), Some(12));
    assert_eq!(table.len(), 1);

    let mut ordered = Metered::new(BTreeMap::new());
    ordered.insert(2u32, 2u32);
    ordered.insert(1, 1);
    assert_eq!(ordered.first(), Some((&1, &1)));
    assert_eq!(ordered.pop_first(), Some((1, 1)));
    assert_eq!(ordered.first(), Some((&2, &2)));

    let mut vec = Metered::new(Vec::new());
    vec.push(1u32);
    vec.push(2);
    assert_eq!(
        (vec.first(), vec.last(), vec.len()),
        (Some(&1), Some(&2), 2)
    );
    assert_eq!(vec.pop(), Some(2));
    assert_eq!(vec.get(0), Some(&1));
    *vec.get_mut(0).unwrap() = 9;
    assert_eq!(vec.get(0), Some(&9));
}

#[test]
fn deque_point_operations_cover_both_ends() {
    let mut deque = Metered::new(VecDeque::new());
    deque.push_back(2u32);
    deque.push_front(1);
    assert_eq!((deque.first(), deque.last()), (Some(&1), Some(&2)));
    assert_eq!(deque.pop_front(), Some(1));
    assert_eq!(deque.pop_back(), Some(2));
    assert!(deque.is_empty());
}

#[test]
fn set_scans_visit_every_element_once() {
    let set = Metered::new(HashSet::from([1u32, 2, 3]));
    let mut credit = Credit::units(3);
    let mut seen = Vec::new();
    assert_eq!(
        set.scan(&mut credit, |element| {
            seen.push(*element);
            Step::Continue
        }),
        Walk::Completed
    );
    seen.sort_unstable();
    assert_eq!(seen, vec![1, 2, 3]);
    assert_eq!(credit.spent(), 3);
}

#[test]
fn default_tables_start_empty() {
    let table = Metered::<BTreeMap<u32, u32>>::default();
    assert!(table.is_empty());
    let cursor = Cursor::<u32>::new();
    assert_eq!(cursor.position(), None);
}

#[cfg(feature = "test-hook")]
fn held_hook() -> (
    crate::test_hook::VisitHookGuard,
    std::rc::Rc<std::cell::RefCell<Vec<u64>>>,
) {
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let probe = std::rc::Rc::clone(&seen);
    (
        crate::test_hook::hold(move |units| probe.borrow_mut().push(units)),
        seen,
    )
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_counts_scan_visits_on_each_container() {
    // Every whole-table scan fires the visit hook once per debited
    // visit with the pass's one-based visit number, so a twin that
    // holds the hook sees every scan: a scan added without a debit
    // would show visits the credit never charged.
    let table = btree(&[(1, 10), (2, 20), (3, 30)]);
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(table.scan(&mut credit, |_| Step::Continue), Walk::Completed);
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 3, "hook visits equal debited visits");
    drop(_guard);

    let table = Metered::new(HashMap::from([(1, 10), (2, 20), (3, 30)]));
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(table.scan(&mut credit, |_| Step::Continue), Walk::Completed);
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 3);
    drop(_guard);

    let table = Metered::new(vec![1u32, 2, 3]);
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(table.scan(&mut credit, |_| Step::Continue), Walk::Completed);
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 3);
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_counts_scan_mut_visits() {
    let mut table = Metered::new(vec![1u32, 2, 3]);
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(
        table.scan_mut(&mut credit, |element| {
            *element *= 2;
            Step::Continue
        }),
        Walk::Completed
    );
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 3);
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_counts_walk_visits_per_pass() {
    // Each pass numbers its own visits from one, so a resumable
    // twin attributes every visit to the pass that paid for it.
    let table = btree(&[(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]);
    let mut from = Cursor::new();
    let mut credit = Credit::units(2);
    let (_guard, seen) = held_hook();
    assert_eq!(
        table.walk(&mut from, &mut credit, |_, _| Step::Continue),
        Walk::Yielded
    );
    assert_eq!(*seen.borrow(), vec![1, 2]);
    drop(_guard);

    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(
        table.walk(&mut from, &mut credit, |_, _| Step::Continue),
        Walk::Completed
    );
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(from.position(), Some(&5));
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_counts_btree_retain_decisions() {
    let mut table = btree(&[(1, 1), (2, 2), (3, 3)]);
    let mut from = Cursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(
        table.retain(&mut from, &mut credit, |_, _| true),
        Walk::Completed
    );
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 3);
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_counts_set_retain_decisions() {
    let mut table = Metered::new(BTreeSet::from([1u32, 2, 3]));
    let mut from = Cursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(
        table.retain(&mut from, &mut credit, |_| true),
        Walk::Completed
    );
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 3);
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_counts_vec_retain_visits() {
    let mut table = Metered::new(vec![1u32, 2, 3]);
    let mut index = IndexCursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(
        table.retain(&mut index, &mut credit, |_| true),
        Walk::Completed
    );
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 3, "kept in place: visits only, no moves");
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_counts_deque_retain_visits() {
    let mut table = Metered::new(VecDeque::from([1u32, 2, 3]));
    let mut index = IndexCursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(
        table.retain(&mut index, &mut credit, |_| true),
        Walk::Completed
    );
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 3, "kept in place: visits only, no moves");
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_fires_only_for_visited_entries_when_yielded() {
    // The fire sits after the debit: entries past the spent unit
    // never fire, so the hook count always equals the debited
    // visits.
    let table = btree(&[(1, 10), (2, 20), (3, 30)]);
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(2);
    assert_eq!(table.scan(&mut credit, |_| Step::Continue), Walk::Yielded);
    assert_eq!(*seen.borrow(), vec![1, 2]);
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_yielded_scan_mut_fires_only_the_paid_prefix() {
    let mut table = Metered::new(vec![1u32, 2, 3]);
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(2);
    assert_eq!(
        table.scan_mut(&mut credit, |_| Step::Continue),
        Walk::Yielded
    );
    assert_eq!(*seen.borrow(), vec![1, 2]);
    assert_eq!(credit.spent(), 2);
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_yielded_btree_retain_fires_only_the_paid_prefix() {
    let mut table = btree(&[(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]);
    let mut from = Cursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(2);
    assert_eq!(
        table.retain(&mut from, &mut credit, |_, _| true),
        Walk::Yielded
    );
    assert_eq!(*seen.borrow(), vec![1, 2]);
    assert_eq!(credit.spent(), 2);
    assert_eq!(from.position(), Some(&2));
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_yielded_set_retain_fires_only_the_paid_prefix() {
    let mut table = Metered::new(BTreeSet::from([1u32, 2, 3, 4, 5]));
    let mut from = Cursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(2);
    assert_eq!(
        table.retain(&mut from, &mut credit, |_| true),
        Walk::Yielded
    );
    assert_eq!(*seen.borrow(), vec![1, 2]);
    assert_eq!(credit.spent(), 2);
    assert_eq!(from.position(), Some(&2));
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_yielded_vec_retain_fires_only_the_paid_prefix() {
    let mut table = Metered::new(vec![1u32, 2, 3, 4, 5]);
    let mut index = IndexCursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(2);
    assert_eq!(
        table.retain(&mut index, &mut credit, |_| true),
        Walk::Yielded
    );
    assert_eq!(*seen.borrow(), vec![1, 2]);
    assert_eq!(credit.spent(), 2);
    assert_eq!(index.position(), 2);
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_yielded_deque_retain_fires_only_the_paid_prefix() {
    let mut table = Metered::new(VecDeque::from([1u32, 2, 3, 4, 5]));
    let mut index = IndexCursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(2);
    assert_eq!(
        table.retain(&mut index, &mut credit, |_| true),
        Walk::Yielded
    );
    assert_eq!(*seen.borrow(), vec![1, 2]);
    assert_eq!(credit.spent(), 2);
    assert_eq!(index.position(), 2);
}

#[test]
fn vec_retain_finishes_on_one_unit_credits() {
    // The minimum-credit shape: fresh one-unit credits over many
    // passes must finish the retain, since every pass with a
    // positive credit either decides an element or pays toward the
    // owed move. Table [0, 1, 2, 3] keeping odds: 4 visits plus 2
    // moves at 2 units each is 8 units over exactly 8 passes.
    let mut table = Metered::new(vec![0u32, 1, 2, 3]);
    let mut index = IndexCursor::new();
    let mut total_spent = 0u64;
    let mut passes = 0u32;
    let mut trace = Vec::new();
    loop {
        passes += 1;
        assert!(passes <= 64, "one-unit passes must not starve: {trace:?}");
        let mut credit = Credit::units(1);
        let walk = table.retain(&mut index, &mut credit, |element| *element % 2 == 1);
        trace.push((walk, credit.spent()));
        total_spent += credit.spent();
        if walk == Walk::Completed {
            break;
        }
    }
    assert_eq!(passes, 8, "every pass spends its unit: {trace:?}");
    assert_eq!(total_spent, 8, "4 visits plus 2 moves at 2 units");
    let mut credit = Credit::units(8);
    let mut kept = Vec::new();
    assert_eq!(
        table.scan(&mut credit, |element| {
            kept.push(*element);
            Step::Continue
        }),
        Walk::Completed
    );
    assert_eq!(kept, vec![1, 3]);
}

#[test]
fn deque_retain_finishes_on_one_unit_credits() {
    // The Vec twin over a deque: same shape, same exact totals.
    let mut table = Metered::new(VecDeque::from([0u32, 1, 2, 3]));
    let mut index = IndexCursor::new();
    let mut total_spent = 0u64;
    let mut passes = 0u32;
    let mut trace = Vec::new();
    loop {
        passes += 1;
        assert!(passes <= 64, "one-unit passes must not starve: {trace:?}");
        let mut credit = Credit::units(1);
        let walk = table.retain(&mut index, &mut credit, |element| *element % 2 == 1);
        trace.push((walk, credit.spent()));
        total_spent += credit.spent();
        if walk == Walk::Completed {
            break;
        }
    }
    assert_eq!(passes, 8, "every pass spends its unit: {trace:?}");
    assert_eq!(total_spent, 8, "4 visits plus 2 moves at 2 units");
    let mut credit = Credit::units(8);
    let mut kept = Vec::new();
    assert_eq!(
        table.scan(&mut credit, |element| {
            kept.push(*element);
            Step::Continue
        }),
        Walk::Completed
    );
    assert_eq!(kept, vec![1, 3]);
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_counts_vec_visits_not_moves() {
    // Moves are charged, not visited: [0, 1, 2] keeping nonzero
    // decides 3 elements and pays 2 moves at 2 units each, so the
    // debit counts all 7 units while the hook fires exactly the 3
    // visits.
    let mut table = Metered::new(vec![0u32, 1, 2]);
    let mut index = IndexCursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(
        table.retain(&mut index, &mut credit, |element| *element != 0),
        Walk::Completed
    );
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 7);
    drop(_guard);
    let mut credit = Credit::units(10);
    let mut kept = Vec::new();
    assert_eq!(
        table.scan(&mut credit, |element| {
            kept.push(*element);
            Step::Continue
        }),
        Walk::Completed
    );
    assert_eq!(kept, vec![1, 2]);
}

#[cfg(feature = "test-hook")]
#[test]
fn hook_counts_deque_visits_not_moves() {
    // The Vec twin over a deque: same shape, same exact split.
    let mut table = Metered::new(VecDeque::from([0u32, 1, 2]));
    let mut index = IndexCursor::new();
    let (_guard, seen) = held_hook();
    let mut credit = Credit::units(10);
    assert_eq!(
        table.retain(&mut index, &mut credit, |element| *element != 0),
        Walk::Completed
    );
    assert_eq!(*seen.borrow(), vec![1, 2, 3]);
    assert_eq!(credit.spent(), 7);
    drop(_guard);
    let mut credit = Credit::units(10);
    let mut kept = Vec::new();
    assert_eq!(
        table.scan(&mut credit, |element| {
            kept.push(*element);
            Step::Continue
        }),
        Walk::Completed
    );
    assert_eq!(kept, vec![1, 2]);
}

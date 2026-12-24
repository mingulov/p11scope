//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The kernel's own count of a process is told whole: the calls in its rows
//! and the numbers in its refused-count gaps add up to it.
use super::tests::NativeScene;
use super::*;
use crate::discovery::caller_registry::REFUSED_COUNT_SUBJECTS;

/// What one read brings.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// The scan finds the provider in the process.
    Mapped,
    /// The kernel's row, with the count at that time.
    Row(u64),
    /// The same, read like a later count: nothing is published with it.
    RowOnly(u64),
    /// A second provider with the same place comes and is mapped too.
    Shared,
    /// The second provider comes, only it is mapped.
    OnlyB,
    /// The endpoint leaves the first provider for the second one.
    Swap,
    /// The process ends.
    Ends,
    /// A scan sees both providers.
    Both,
    /// A later count of the same row.
    Count(u64),
    /// The process stays without news until its refused pair is put away.
    Quiet,
}

/// The calls of pid 8 in rows and in gaps when the capture has ended, with a
/// publication after every group of steps.
fn told(groups: &[&[Step]]) -> (u64, u64) {
    let (mut native, _) = NativeScene::new();
    native.answer(8, 500, 42);
    native.scene.source.spawn(8, 500);
    let caller = native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 50)
        .unwrap();
    for group in groups {
        for step in *group {
            match *step {
                Step::Mapped => {
                    let at = native.stamps.tick();
                    native.scene.project(8, at);
                }
                Step::Row(count) => {
                    let mut row = native.row(42, 1, 8, 100, 0);
                    row.entry_count = count;
                    native.witness(vec![row]);
                }
                Step::RowOnly(count) => {
                    let mut row = native.row(42, 1, 8, 100, 0);
                    row.entry_count = count;
                    native.read(vec![row]);
                    native.drain();
                }
                Step::Shared => {
                    use crate::discovery::inventory_attach_set::tests as fx;
                    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
                    let a = native.scene.path.clone();
                    native.scene.pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
                    let policy = crate::plan::AdmissionPolicy::Inventory(
                        native.scene.coordinator.attach_set.budget(),
                    );
                    let absorbed = native.scene.coordinator.attach_set.absorb(
                        &fx::lower_named(
                            std::slice::from_ref(&fx::module_with_targets(
                                &native.scene.pins,
                                &b,
                                &[(&a, 0x1000)],
                            )),
                            &native.scene.pins,
                            policy,
                        ),
                        &native.scene.pins,
                    );
                    native.scene.verdicts.extend(absorbed.verdicts);
                    let at = native.stamps.tick();
                    native.scene.project_paths(8, &[&a, &b], at);
                }
                Step::OnlyB => {
                    use crate::discovery::inventory_attach_set::tests as fx;
                    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
                    let a = native.scene.path.clone();
                    native.scene.pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
                    let policy = crate::plan::AdmissionPolicy::Inventory(
                        native.scene.coordinator.attach_set.budget(),
                    );
                    let absorbed = native.scene.coordinator.attach_set.absorb(
                        &fx::lower_named(
                            std::slice::from_ref(&fx::module_with_targets(
                                &native.scene.pins,
                                &b,
                                &[(&a, 0x1000)],
                            )),
                            &native.scene.pins,
                            policy,
                        ),
                        &native.scene.pins,
                    );
                    native.scene.verdicts.extend(absorbed.verdicts);
                    let at = native.stamps.tick();
                    native.scene.project_paths(8, &[&b], at);
                }
                Step::Swap => {
                    use crate::discovery::inventory_attach_set::tests as fx;
                    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
                    let a = native.scene.path.clone();
                    native.scene.pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
                    let policy = crate::plan::AdmissionPolicy::Inventory(
                        native.scene.coordinator.attach_set.budget(),
                    );
                    let absorbed = native.scene.coordinator.attach_set.absorb(
                        &fx::lower_named(
                            std::slice::from_ref(&fx::module_with_targets(
                                &native.scene.pins,
                                &b,
                                &[(&a, 0x1000)],
                            )),
                            &native.scene.pins,
                            policy,
                        ),
                        &native.scene.pins,
                    );
                    native.scene.verdicts.extend(absorbed.verdicts);
                    let policy = crate::plan::AdmissionPolicy::Inventory(
                        native.scene.coordinator.attach_set.budget(),
                    );
                    let absorbed = native.scene.coordinator.attach_set.absorb(
                        &fx::lower_named(
                            std::slice::from_ref(&fx::module(&native.scene.pins, &a, &[])),
                            &native.scene.pins,
                            policy,
                        ),
                        &native.scene.pins,
                    );
                    native.scene.verdicts.extend(absorbed.verdicts);
                    let at = native.stamps.tick();
                    native.scene.project_paths(8, &[&a, &b], at);
                }
                Step::Ends => {
                    native.scene.source.kill(8);
                    let at = native.stamps.tick();
                    native.scene.coordinator.prune_departed_native_state(at);
                }
                Step::Both => {
                    let a = native.scene.path.clone();
                    let b = native.scene._dir.path().join("b.so");
                    let at = native.stamps.tick();
                    native.scene.project_paths(8, &[&a, &b], at);
                }
                Step::Count(count) => {
                    native.counts_read(Vec::new(), vec![(42, 1, 0, count)]);
                    native.drain();
                }
                Step::Quiet => {
                    let at = native.stamps.tick();
                    native
                        .scene
                        .coordinator
                        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
                }
            }
        }
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    let coordinator = &mut native.scene.coordinator;
    // Twice, as two ends of a capture may both do it.
    for _ in 0..2 {
        coordinator.disclose_settled_aggregates_for_final();
        coordinator.commit_batch(false).unwrap();
    }
    let registry = &coordinator.registry;
    let rows = registry.edges().filter(|edge| edge.caller == caller);
    let gaps = registry.gaps().iter().zip(registry.gap_repeats());
    let gaps = gaps.filter(|(gap, _)| {
        gap.caller == Some(caller) && REFUSED_COUNT_SUBJECTS.contains(&gap.subject.as_str())
    });
    (
        rows.map(|edge| edge.entry_count).sum(),
        gaps.map(|(gap, repeats)| {
            assert_eq!(gap.pid, Some(8), "the gap names the process");
            gap.units.expect("a refused count has its number") * repeats
        })
        .sum(),
    )
}

#[test]
fn rows_and_gaps_add_up_to_the_kernels_count() {
    use Step::*;
    let cases: [(&[Step], (u64, u64)); 7] = [
        // A full row.
        (&[Mapped, Row(3), Count(10), Count(25)], (25, 0)),
        // No row: the scan never found the provider in the process.
        (&[Row(25)], (0, 25)),
        (&[Row(3), Count(10), Count(25)], (0, 25)),
        // The provider is found late and the kernel's row does not come again.
        (&[Row(3), Mapped, Count(10), Count(25)], (0, 25)),
        // It comes again: the row starts late and has what was not told yet.
        (&[Row(3), Mapped, Count(10), Row(10), Count(25)], (22, 3)),
        (&[Row(3), Count(10), Mapped, Row(3)], (7, 3)),
        (&[Row(3), Count(10), Quiet, Count(25)], (0, 25)),
    ];
    for (steps, want) in cases {
        let each: Vec<_> = steps.iter().map(std::slice::from_ref).collect();
        assert_eq!(told(&each), want, "{steps:?}");
    }
}

/// Several readings may wait for one publication. They start at the same
/// calls, so when it refuses them only the last one names them.
#[test]
fn calls_refused_together_are_named_once() {
    use Step::*;
    let cases: [(&[&[Step]], u64); 12] = [
        (&[&[RowOnly(3), Count(10)]], 10),
        (&[&[RowOnly(3), Count(10), Count(25)]], 25),
        (&[&[RowOnly(3), Count(10), Count(25)], &[Count(30)]], 30),
        (&[&[RowOnly(3), Mapped, Count(10)]], 10),
        (&[&[RowOnly(3), Mapped, Count(10)], &[Count(30)]], 30),
        (&[&[Mapped], &[RowOnly(3), Count(10)]], 10),
        (
            &[&[Mapped], &[RowOnly(3), Count(10), Count(25)], &[Count(30)]],
            30,
        ),
        (&[&[Row(3)], &[Count(10), RowOnly(10), Count(25)]], 25),
        (
            &[
                &[Row(3)],
                &[Count(10), RowOnly(10), Count(25)],
                &[Count(30)],
            ],
            30,
        ),
        (
            &[
                &[Row(3)],
                &[Count(10), RowOnly(10), Count(25), Mapped],
                &[Count(30)],
            ],
            30,
        ),
        (
            &[
                &[Row(3)],
                &[RowOnly(3), Count(10)],
                &[RowOnly(10)],
                &[Mapped, Count(25)],
            ],
            25,
        ),
        // Two equal gaps are one with a repeat.
        (&[&[Row(5)], &[Row(10)], &[Row(15)]], 15),
    ];
    for (groups, kernel) in cases {
        let (rows, gaps) = told(groups);
        assert_eq!(
            rows + gaps,
            kernel,
            "{groups:?}: {rows} in rows, {gaps} in gaps"
        );
    }
}

/// The scan may find the provider, or a second provider with the same place,
/// between two readings that wait for one publication: one of them goes into a
/// row and the other is refused.
#[test]
fn calls_placed_and_refused_together_are_told_once() {
    use Step::*;
    let cases: [(&[&[Step]], u64); 13] = [
        (&[&[RowOnly(3), Count(10), Mapped, Count(25)]], 25),
        (
            &[&[RowOnly(3), Count(10), Mapped, Count(25)], &[Count(40)]],
            40,
        ),
        (
            &[
                &[RowOnly(3), Count(10), Mapped, Count(25)],
                &[RowOnly(30), Count(40)],
            ],
            40,
        ),
        (
            &[
                &[RowOnly(3), Count(10), Count(12), Mapped, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[Row(3)],
                &[RowOnly(3), Count(10), Mapped, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (&[&[RowOnly(3), Count(10), Mapped], &[Count(40)]], 40),
        (
            &[&[Mapped], &[RowOnly(3), Count(10), Shared, Count(25)]],
            25,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Shared, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Shared, RowOnly(12), Count(25)],
            ],
            25,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Count(12), Shared, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10)],
                &[Count(12), Shared, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[RowOnly(3), Count(10), Mapped, Count(12), Shared, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[Mapped, Shared],
                &[RowOnly(3), Count(10), Count(25)],
                &[Count(40)],
            ],
            40,
        ),
    ];
    for (groups, kernel) in cases {
        let (rows, gaps) = told(groups);
        assert_eq!(
            rows + gaps,
            kernel,
            "{groups:?}: {rows} in rows, {gaps} in gaps"
        );
    }
}

/// Whether the steps can follow each other in a capture: the kernel's row
/// comes once and before its later counts, each provider change once, and
/// the last step brings calls.
fn possible(word: &[char]) -> bool {
    let count = |step: char| word.iter().filter(|w| **w == step).count();
    let first = |step: char| word.iter().position(|w| *w == step);
    let before = |one: char, other: char| match (first(one), first(other)) {
        (Some(one), Some(other)) => one < other,
        _ => true,
    };
    let changes = ['S', 'B', 'W'];
    count('R') == 1
        && count('C') > 0
        && word.last().is_some_and(|last| matches!(last, 'R' | 'C'))
        && before('R', 'C')
        && count('M') <= 1
        && changes.iter().map(|change| count(*change)).sum::<usize>() <= 1
        && changes.iter().all(|change| before('M', *change))
        && count('A') <= 1
        && (count('A') == 0 || count('B') == 1 && before('B', 'A'))
        && count('E') <= 1
        && ['M', 'S', 'B', 'A', 'W']
            .iter()
            .all(|scan| count('E') == 0 || first(*scan).is_none_or(|at| Some(at) < first('E')))
}

/// Every order of up to five steps, with every way to publish between them.
#[test]
fn every_short_order_tells_each_call_once() {
    // R: the kernel's row. C: a later count. M: the provider is mapped.
    // S: a second provider shares the place. B: only the second is mapped.
    // A: a scan sees both. W: the place goes to the second. E: the process
    // ends. A bar in the message is a publication.
    let steps = ['R', 'C', 'M', 'S', 'B', 'A', 'W', 'E'];
    let mut ran = 0;
    for len in 2..=5u32 {
        for code in 0..steps.len().pow(len) {
            let word: Vec<char> = (0..len)
                .map(|at| steps[code / steps.len().pow(at) % steps.len()])
                .collect();
            if !possible(&word) {
                continue;
            }
            for cuts in 0..1usize << (len - 1) {
                let mut groups = vec![Vec::new()];
                let mut text = String::new();
                let mut kernel = 0;
                for (at, step) in word.iter().enumerate() {
                    if at > 0 && cuts >> (at - 1) & 1 == 1 {
                        groups.push(Vec::new());
                        text.push('|');
                    }
                    text.push(*step);
                    if matches!(step, 'R' | 'C') {
                        kernel = kernel * 2 + 3;
                    }
                    groups.last_mut().unwrap().push(match step {
                        'R' => Step::RowOnly(kernel),
                        'C' => Step::Count(kernel),
                        'M' => Step::Mapped,
                        'S' => Step::Shared,
                        'B' => Step::OnlyB,
                        'A' => Step::Both,
                        'W' => Step::Swap,
                        _ => Step::Ends,
                    });
                }
                let groups: Vec<&[Step]> = groups.iter().map(Vec::as_slice).collect();
                let (rows, gaps) = told(&groups);
                assert_eq!(
                    rows + gaps,
                    kernel,
                    "{text}: {rows} in rows, {gaps} in gaps"
                );
                ran += 1;
            }
        }
    }
    assert_eq!(ran, 1790, "the orders that are possible");
}

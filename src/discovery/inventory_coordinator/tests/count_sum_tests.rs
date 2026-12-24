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

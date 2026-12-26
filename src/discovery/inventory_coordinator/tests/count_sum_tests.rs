//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The kernel's own count of a process is told whole: the calls in its rows
//! and the numbers in its refused-count gaps add up to it.
use super::tests::NativeScene;
use super::*;
use crate::discovery::caller_registry::REFUSED_COUNT_SUBJECTS;

/// What one read brings.
#[derive(Debug, Clone, Copy)]
pub(super) enum Step {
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
    /// So much later that the base of an ended process is forgotten too.
    LongQuiet,
    /// The process is seen to be gone.
    Gone,
    /// Its row has been shown and may go into the sum of the ended processes.
    Fold,
    /// The same when the grace is over.
    FoldLate,
    /// Two processes fill half of the places for callers.
    HalfFull,
    /// A later count, from a reading that did not get to all counters.
    CutCount(u64),
    /// The counting ends.
    End,
    /// The process is seen again as a new caller, with the kernel's same row.
    Again(u64),
    /// There is no room to put refused pairs away.
    NoRoom,
    /// No further count may wait before the next publication.
    Full,
    /// The provider is not admitted: no row takes calls for it.
    Barred,
}

/// Groups of steps and what is told after them.
type Case<Told> = (&'static [&'static [Step]], Told);

/// What the report says about the calls of pid 8 when the capture has ended.
pub(super) struct Told {
    pub(super) rows: u64,
    pub(super) gaps: u64,
    /// Its row went into the sum of the ended processes.
    folded: bool,
    /// The only row with calls: how many, and through when it is complete.
    pub(super) row: Option<(u64, Option<u64>)>,
    /// The readings that brought new calls: when each began, and the count.
    pub(super) readings: Vec<(u64, u64)>,
}

impl Told {
    /// Whether the row is complete through the instant it names: not before
    /// the last reading whose calls it has, and before the next one, whose
    /// calls a gap names. Each reading must bring more calls than all earlier
    /// ones together, so the number in the row tells which ones it has.
    pub(super) fn until_is_right(&self) -> bool {
        let Some((mut left, until)) = self.row else {
            return true;
        };
        let mut next = None;
        let mut last = None;
        for (at, (began, count)) in self.readings.iter().enumerate().rev() {
            let earlier = at.checked_sub(1).map_or(0, |at| self.readings[at].1);
            let calls = count - earlier;
            if left >= calls {
                left -= calls;
                last = last.or(Some(*began));
            } else if last.is_none() {
                next = Some(*began);
            }
        }
        assert_eq!(left, 0, "the row has whole readings");
        until >= last && until.is_some_and(|until| next.is_none_or(|next| until < next))
    }
}

/// When the counting ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
    /// After the publication of the last steps.
    Published,
    /// While their counts still wait for it.
    Waiting,
}

/// The calls of pid 8 in rows and in gaps when the capture has ended, with a
/// publication after every group of steps.
fn told(groups: &[&[Step]]) -> (u64, u64) {
    let (rows, gaps, _) = told_and_folded(groups);
    (rows, gaps)
}

/// The stop of a running capture.
fn end_the_counting(native: &mut NativeScene) {
    native.scene.coordinator.stop();
    while native
        .scene
        .coordinator
        .place_last_counts(&mut native.cookies)
    {}
    let at = native.stamps.tick();
    native.scene.coordinator.end_capture_coverage(at);
}

/// The same, and whether the row went into the sum of the ended processes.
fn told_and_folded(groups: &[&[Step]]) -> (u64, u64, bool) {
    // As in a running capture: a fold looks at its readings, and its counting
    // has an end.
    let folds = |step: &Step| matches!(step, Step::Gone | Step::End);
    let captured = groups.iter().any(|group| group.iter().any(folds));
    let told = report(groups, captured.then_some(Stop::Published));
    (told.rows, told.gaps, told.folded)
}

/// A second provider with the same place as the first. Gives both paths.
fn add_second_provider(native: &mut NativeScene) -> (std::path::PathBuf, std::path::PathBuf) {
    use crate::discovery::inventory_attach_set::tests as fx;
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let a = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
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
    (a, b)
}

/// Plays the steps. Without an `end` no capture runs around them.
pub(super) fn report(groups: &[&[Step]], end: Option<Stop>) -> Told {
    let (mut native, _) = NativeScene::new();
    let mut readings: Vec<(u64, u64)> = Vec::new();
    native.answer(8, 500, 42);
    native.scene.source.spawn(8, 500);
    if end.is_some() {
        let coordinator = &mut native.scene.coordinator;
        coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
        native.scene.attach_all(70, ScopeCustody::System);
    }
    let caller = native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 50)
        .unwrap();
    for (at, group) in groups.iter().enumerate() {
        for step in *group {
            if let Step::Row(count) | Step::RowOnly(count) | Step::Count(count) = *step
                && readings.last().is_none_or(|(_, last)| count > *last)
            {
                readings.push((native.stamps.tick(), count));
            }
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
                    let (a, b) = add_second_provider(&mut native);
                    let at = native.stamps.tick();
                    native.scene.project_paths(8, &[&a, &b], at);
                }
                Step::OnlyB => {
                    let (_, b) = add_second_provider(&mut native);
                    let at = native.stamps.tick();
                    native.scene.project_paths(8, &[&b], at);
                }
                Step::Swap => {
                    use crate::discovery::inventory_attach_set::tests as fx;
                    let (a, b) = add_second_provider(&mut native);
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
                Step::Gone => {
                    native.scene.source.kill(8);
                    let at = native.stamps.tick();
                    native.scene.coordinator.observe_empty_pass(
                        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
                        &mut native.cookies,
                        "cannot inventory pid 8: the process could not be read",
                        at,
                    );
                    let ended = native.scene.coordinator.adapter.record(caller).unwrap();
                    assert_eq!(ended.lifecycle, CallerLifecycle::Exited);
                }
                Step::Fold | Step::FoldLate => {
                    let late = matches!(step, Step::FoldLate);
                    let grace = if late { EXEC_STATE_GRACE_NS } else { 0 };
                    let at = native.stamps.tick() + grace;
                    let coordinator = &mut native.scene.coordinator;
                    coordinator.note_rendered_callers(&[caller]);
                    coordinator.retire_rendered_callers(at, None);
                }
                Step::HalfFull => native.scene.coordinator.adapter.set_max_callers(4),
                Step::CutCount(count) => {
                    let batch = native.stamps.read(native.domain, Vec::new());
                    let NativeBatch::Witness(mut batch) = batch else {
                        unreachable!("a reading");
                    };
                    let endpoint = native.scene.delta.endpoints[0];
                    batch.refresh_sweep_completed = false;
                    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
                        image: p11scope_ebpf_common::ImageIdentity {
                            task_cookie: 42,
                            exec_id: 1,
                        },
                        object: endpoint.object,
                        count,
                    }];
                    native.stage(NativeBatch::Witness(batch));
                    native.drain();
                }
                Step::Again(count) => {
                    native.scene.source.spawn(8, 500);
                    let at = native.stamps.tick();
                    let adapter = &mut native.scene.coordinator.adapter;
                    adapter.admit(8, ImageAuthority::ScanPinned, at).unwrap();
                    native.scene.project(8, at);
                    let at = native.stamps.tick();
                    let mut row = native.row(42, 1, 8, at, 0);
                    row.entry_count = count;
                    native.witness(vec![row]);
                }
                Step::NoRoom => native.scene.coordinator.set_pair_prune_cap_for_test(0),
                Step::Barred => {
                    let registry = &mut native.scene.coordinator.registry;
                    let id = registry.edges_of(caller).next().unwrap().module;
                    let info = ModuleInfo {
                        path: native.scene.path.display().to_string(),
                        key: registry.module(id).unwrap().key.clone(),
                        double_loaded: false,
                        build_id: None,
                        identity_source: None,
                        admission: AdmissionState::Refused,
                        admission_class: None,
                        admission_endpoints: None,
                        admission_reasons: Vec::new(),
                    };
                    let at = native.stamps.tick();
                    registry.note_mapping(caller, 8, info, at);
                }
                Step::Full => native.scene.coordinator.placement.fill_for_test(),
                Step::End => end_the_counting(&mut native),
                Step::Quiet | Step::LongQuiet => {
                    let long = matches!(step, Step::LongQuiet);
                    let more = if long { PAIR_TOMBSTONE_KEEP_NS } else { 0 };
                    let at = native.stamps.tick() + EXEC_STATE_GRACE_NS + more;
                    native.scene.coordinator.prune_departed_native_state(at);
                }
            }
        }
        if end == Some(Stop::Waiting) && at + 1 == groups.len() {
            break;
        }
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.placement.empty_for_test();
    }
    if native
        .scene
        .coordinator
        .coverage
        .capture()
        .is_some_and(|capture| !capture.stopped)
    {
        end_the_counting(&mut native);
    }
    // Both ends of a capture finish the domain before they name what is open.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    let coordinator = &mut native.scene.coordinator;
    coordinator.commit_batch(false).unwrap();
    // Twice, as two ends of a capture may both do it.
    for _ in 0..2 {
        coordinator.disclose_settled_aggregates_for_final();
        coordinator.commit_batch(false).unwrap();
    }
    let registry = &coordinator.registry;
    let rows = registry.edges();
    let with_calls: Vec<_> = registry
        .edges()
        .filter(|edge| edge.entry_count > 0)
        .map(|edge| (edge.entry_count, registry.counted_until_ns(edge)))
        .collect();
    let gaps = registry.gaps().iter().zip(registry.gap_repeats());
    let gaps = gaps.filter(|(gap, _)| REFUSED_COUNT_SUBJECTS.contains(&gap.subject.as_str()));
    Told {
        rows: rows.map(|edge| edge.entry_count).sum::<u64>() + registry.departed_totals().entries,
        gaps: gaps
            .map(|(gap, repeats)| {
                assert_eq!(gap.pid, Some(8), "the gap names the process");
                gap.units.expect("a refused count has its number") * repeats
            })
            .sum(),
        folded: coordinator.retired_callers() > 0,
        row: match with_calls[..] {
            [row] => Some(row),
            _ => None,
        },
        readings,
    }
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

/// Without room for a refused pair its later calls are named when it is put
/// away. When the living process comes back they are not named again.
#[test]
fn calls_of_a_refused_pair_without_room_are_told_once() {
    use Step::*;
    let cases: [(&[Step], u64); 6] = [
        (&[NoRoom, Row(3), Quiet, Count(9)], 9),
        (&[NoRoom, Row(3), Count(10), Quiet, Count(12)], 12),
        (&[NoRoom, Row(3), Count(10), Quiet], 10),
        (&[NoRoom, Row(3), Count(10), Quiet, Mapped, Row(10)], 10),
        (
            &[NoRoom, Row(3), Count(10), Quiet, Mapped, Row(10), Count(25)],
            25,
        ),
        (&[NoRoom, Row(3), Count(10), Quiet, Mapped, Row(12)], 12),
    ];
    for (steps, kernel) in cases {
        let each: Vec<_> = steps.iter().map(std::slice::from_ref).collect();
        let (rows, gaps) = told(&each);
        assert_eq!(
            rows + gaps,
            kernel,
            "{steps:?}: {rows} in rows, {gaps} in gaps"
        );
    }
}

/// A refused pair is put away, its process ends, and its base is forgotten.
/// The counter still brings the calls that were made before that.
#[test]
fn calls_of_a_forgotten_refused_pair_are_told_once() {
    use Step::*;
    let cases: [(&[Step], u64); 6] = [
        (&[Row(3), Quiet, Ends, LongQuiet, Count(5)], 5),
        (&[Row(3), Quiet, Ends, LongQuiet, Count(5), Count(9)], 9),
        (&[Row(3), Count(4), Quiet, Ends, LongQuiet, Count(9)], 9),
        (&[Row(3), Quiet, Ends, LongQuiet, LongQuiet, Count(5)], 5),
        // The kernel's row comes again for the same process.
        (&[Row(3), Quiet, Gone, LongQuiet, Again(6), Count(9)], 9),
        (
            &[NoRoom, Row(3), Quiet, Mapped, Row(3), Count(9), Count(12)],
            12,
        ),
    ];
    for (steps, kernel) in cases {
        let each: Vec<_> = steps.iter().map(std::slice::from_ref).collect();
        let (rows, gaps) = told(&each);
        assert_eq!(
            rows + gaps,
            kernel,
            "{steps:?}: {rows} in rows, {gaps} in gaps"
        );
    }
}

/// What is kept for refused pairs is one entry for each row of the kernel, and
/// the kernel's table has room for so many rows and gives none up. Neither
/// time nor further readings add entries, and the end of the domain drops all.
#[test]
fn refused_pairs_keep_one_entry_for_each_row_of_the_kernel() {
    const PIDS: std::ops::Range<u32> = 100..140;
    let (mut native, _) = NativeScene::new();
    let mut rows = Vec::new();
    for pid in PIDS {
        native.answer(pid, 500, u64::from(pid));
        native.scene.source.spawn(pid, 500);
        let adapter = &mut native.scene.coordinator.adapter;
        adapter.admit(pid, ImageAuthority::ScanPinned, 50).unwrap();
        let mut row = native.row(u64::from(pid), 1, pid, 100, 0);
        row.entry_count = 3;
        rows.push(row);
    }
    native.witness(rows);
    let kept = |native: &NativeScene| native.scene.coordinator.pairs.refused_pairs.len();
    assert_eq!(kept(&native), PIDS.len(), "every pair is refused");
    for pid in PIDS {
        native.scene.source.kill(pid);
    }
    for round in 1..=4u64 {
        let at = native.stamps.tick() + round * (EXEC_STATE_GRACE_NS + PAIR_TOMBSTONE_KEEP_NS);
        native.scene.coordinator.prune_departed_native_state(at);
        let counts = PIDS.map(|pid| (u64::from(pid), 1, 0, 3 + round)).collect();
        native.counts_read(Vec::new(), counts);
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(kept(&native), PIDS.len(), "round {round}");
        let pairs = &native.scene.coordinator.pairs;
        assert_eq!(pairs.pair_counts.len(), 0, "no second entry, round {round}");
    }
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    assert_eq!(kept(&native), 0, "the domain has ended");
}

/// The counting ends before the first count of a pair that got its row late.
/// What was told of it before is not told again.
#[test]
fn calls_after_the_end_start_where_the_pair_was_told() {
    use Step::*;
    let cases: [Case<(u64, u64)>; 3] = [
        (&[&[Row(3)], &[Mapped, Row(3)], &[End], &[Count(8)]], (0, 8)),
        (
            &[
                &[Row(3)],
                &[Mapped, Row(3)],
                &[End],
                &[Count(8)],
                &[Count(9)],
            ],
            (0, 9),
        ),
        (&[&[Mapped, Row(3)], &[End], &[Count(8)]], (3, 5)),
    ];
    for (groups, want) in cases {
        assert_eq!(told(groups), want, "{groups:?}");
    }
}

/// The row of an ended process is folded, and its last calls are read after
/// the counting ended. Their gap still names the process: [`told`] asks that.
#[test]
fn calls_after_the_end_name_the_process_of_a_folded_row() {
    use Step::*;
    let groups: &[&[Step]] = &[&[Mapped, Row(3)], &[Gone], &[FoldLate], &[End], &[Count(5)]];
    assert_eq!(told_and_folded(groups), (3, 2, true));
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

/// A process makes its last calls after the last reading and ends. Its row
/// waits for a reading that began after the first attempt to fold it, and then
/// has all calls.
#[test]
fn the_last_calls_of_an_ended_process_are_in_its_row() {
    use Step::*;
    let cases: [Case<(u64, u64)>; 6] = [
        // The reading after the end comes before the first attempt to fold.
        (&[&[Mapped, Row(3)], &[Gone, Count(4)], &[Fold]], (4, 0)),
        // It comes after the first try to fold.
        (&[&[Mapped, Row(3)], &[Gone], &[Fold], &[Count(4)]], (4, 0)),
        (
            &[&[Mapped, Row(3)], &[Gone], &[Fold], &[Count(4)], &[Fold]],
            (4, 0),
        ),
        // Two late readings.
        (
            &[
                &[Mapped, Row(3), Count(10)],
                &[Gone],
                &[Fold],
                &[Count(12)],
                &[Fold],
                &[Count(12)],
            ],
            (12, 0),
        ),
        // The first attempt to fold always waits for one more reading.
        (
            &[&[Mapped, Row(3)], &[Gone, Count(4)], &[Fold], &[Count(6)]],
            (6, 0),
        ),
        // The row is folded, and a later reading is higher.
        (
            &[
                &[Mapped, Row(3)],
                &[Gone, Count(4)],
                &[Fold],
                &[Count(4)],
                &[Fold],
                &[Count(6)],
            ],
            (4, 2),
        ),
    ];
    for (groups, want) in cases {
        assert_eq!(told(groups), want, "{groups:?}");
    }
}

/// How long a row waits for the reading, and what is said when none came.
#[test]
fn a_row_waits_for_the_last_calls_only_so_long() {
    use Step::*;
    let cases: [Case<(u64, u64, bool)>; 10] = [
        // It waits, and the counting ends meanwhile: the row stays.
        (
            &[&[Mapped, Row(3)], &[Gone], &[Fold], &[End]],
            (3, 0, false),
        ),
        (
            &[&[Mapped, Row(3)], &[Gone], &[Fold], &[Count(4)], &[End]],
            (4, 0, false),
        ),
        // The readings do not get to all counters: it waits on.
        (
            &[&[Mapped, Row(3)], &[Gone], &[CutCount(4)], &[Fold]],
            (4, 0, false),
        ),
        // The grace is over, and the calls come after that.
        (
            &[
                &[Mapped, Row(3)],
                &[Gone],
                &[Fold],
                &[FoldLate],
                &[Count(4)],
            ],
            (3, 1, true),
        ),
        (
            &[
                &[Mapped, Row(3)],
                &[Gone],
                &[CutCount(4)],
                &[Fold],
                &[FoldLate],
                &[Count(6)],
                &[Count(7)],
            ],
            (4, 3, true),
        ),
        // It does not take the place of new processes.
        (
            &[&[Mapped, Row(3)], &[Gone, HalfFull], &[Fold], &[Count(4)]],
            (3, 1, true),
        ),
        // A full reading that began after the first attempt: it waits no longer.
        (
            &[&[Mapped, Row(3)], &[Gone], &[Fold], &[Count(4)], &[Fold]],
            (4, 0, true),
        ),
        // The key of the pair comes back with a new caller: what was read
        // since goes to its row and is not named for the old one as well.
        (
            &[
                &[Mapped, Row(3)],
                &[Gone],
                &[FoldLate],
                &[Again(6)],
                &[Count(9)],
            ],
            (9, 0, true),
        ),
        (
            &[
                &[Mapped, Row(3)],
                &[Gone],
                &[FoldLate],
                &[Count(4)],
                &[Again(6)],
                &[Count(9)],
            ],
            (9, 0, true),
        ),
        // Without calls in question it does not wait.
        (&[&[Gone], &[Fold]], (0, 0, true)),
    ];
    for (groups, want) in cases {
        assert_eq!(told_and_folded(groups), want, "{groups:?}");
    }
}

/// Every order of up to six steps with an ended process whose row is folded:
/// no call is lost, whenever the readings come.
#[test]
fn every_short_order_with_a_fold_tells_each_call_once() {
    // R: the kernel's row. C: a later count. M: the provider is mapped. S: a
    // second provider shares the place. G: the process is gone. F: a fold.
    let steps = ['R', 'C', 'M', 'S', 'G', 'F'];
    let mut ran = 0;
    let mut wrong = Vec::new();
    for len in 4..=6u32 {
        for code in 0..steps.len().pow(len) {
            let word: Vec<char> = (0..len)
                .map(|at| steps[code / steps.len().pow(at) % steps.len()])
                .collect();
            let count = |step: char| word.iter().filter(|w| **w == step).count();
            let first = |step: char| word.iter().position(|w| *w == step);
            if count('R') != 1
                || count('M') > 1
                || count('S') > 1
                || count('G') != 1
                || count('F') == 0
                || first('F') < first('G')
                || first('R') > first('G')
                || first('C').is_some_and(|at| Some(at) < first('R'))
                || first('M').is_some_and(|at| Some(at) > first('G'))
                || first('S').is_some_and(|at| count('M') == 0 || Some(at) < first('M'))
                || first('S') > first('G')
            {
                continue;
            }
            let mut kernel = 0;
            let groups: Vec<Vec<Step>> = word
                .iter()
                .map(|step| {
                    if matches!(step, 'R' | 'C') {
                        kernel = kernel * 2 + 3;
                    }
                    vec![match step {
                        'R' => Step::Row(kernel),
                        'C' => Step::Count(kernel),
                        'M' => Step::Mapped,
                        'S' => Step::Shared,
                        'G' => Step::Gone,
                        _ => Step::Fold,
                    }]
                })
                .collect();
            let groups: Vec<&[Step]> = groups.iter().map(Vec::as_slice).collect();
            let (rows, gaps) = told(&groups);
            if rows + gaps != kernel {
                let word: String = word.iter().collect();
                wrong.push(format!(
                    "{word}: {rows} in rows, {gaps} in gaps of {kernel}"
                ));
            }
            ran += 1;
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {ran} orders:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(ran > 0);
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
        && count('F') <= 1
        && before('R', 'F')
        && before('R', 'r')
        && ['M', 'S', 'B', 'A', 'W']
            .iter()
            .all(|scan| count('E') == 0 || first(*scan).is_none_or(|at| Some(at) < first('E')))
}

/// Plays every order of `len` of the steps, with every way to publish between
/// them. Gives how many there are, and those that do not tell each call once
/// or, in a capture with an `end`, name a wrong instant for the row.
pub(super) fn wrong_orders(
    steps: &[char],
    len: std::ops::RangeInclusive<u32>,
    end: Option<Stop>,
) -> (usize, Vec<String>) {
    // R: the kernel's row. C: a later count. M: the provider is mapped.
    // S: a second provider shares the place. B: only the second is mapped.
    // A: a scan sees both. W: the place goes to the second. E: the process
    // ends. F: no further count may wait. r: the same row again. A bar in the
    // message is a publication.
    let mut ran = 0;
    let mut wrong = Vec::new();
    for len in len {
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
                        'R' | 'r' => Step::RowOnly(kernel),
                        'C' => Step::Count(kernel),
                        'M' => Step::Mapped,
                        'S' => Step::Shared,
                        'B' => Step::OnlyB,
                        'A' => Step::Both,
                        'W' => Step::Swap,
                        'F' => Step::Full,
                        _ => Step::Ends,
                    });
                }
                let groups: Vec<&[Step]> = groups.iter().map(Vec::as_slice).collect();
                let told = report(&groups, end);
                ran += 1;
                if told.rows + told.gaps != kernel || end.is_some() && !told.until_is_right() {
                    wrong.push(format!(
                        "{text}: {} in rows, {} in gaps of {kernel}; the row {:?} of {:?}",
                        told.rows, told.gaps, told.row, told.readings
                    ));
                }
            }
        }
    }
    (ran, wrong)
}

/// Every order of up to five steps, with every way to publish between them.
#[test]
fn every_short_order_tells_each_call_once() {
    let steps = ['R', 'C', 'M', 'S', 'B', 'A', 'W', 'E'];
    let (ran, wrong) = wrong_orders(&steps, 2..=5, None);
    assert!(
        wrong.is_empty(),
        "{} orders:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(ran, 1790, "the orders that are possible");
}

/// The kernel's row comes again before the first count of its pair is decided:
/// the decision is stale for the pair, but the row has the calls. The end of
/// the counting does not name them again.
#[test]
fn calls_of_a_stale_decision_are_told_once() {
    use Step::*;
    let cases: [Case<(u64, u64)>; 6] = [
        (&[&[Mapped], &[RowOnly(3), RowOnly(3)]], (3, 0)),
        (&[&[Mapped], &[RowOnly(3), Count(10), RowOnly(10)]], (10, 0)),
        (&[&[Mapped], &[RowOnly(3), RowOnly(10)]], (10, 0)),
        (
            &[&[Mapped], &[RowOnly(3), RowOnly(3)], &[Count(10)]],
            (10, 0),
        ),
        (&[&[RowOnly(3), RowOnly(3)]], (0, 3)),
        (&[&[RowOnly(3), RowOnly(3)], &[Count(10)]], (0, 10)),
    ];
    for (groups, want) in cases {
        assert_eq!(told(groups), want, "{groups:?}");
    }
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Plays what a capture reads about one process, in any order, and gives what
//! the report then says about its calls.
use super::tests::NativeScene;
use super::*;
use crate::discovery::caller_registry::REFUSED_COUNT_SUBJECTS;
use crate::discovery::inventory_attach_set::AttachEndpoint;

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
    /// The provider has functions in a second file, with a counter of its own.
    TwoFiles,
    /// The kernel's row of the second file, read as `RowOnly`.
    Row2(u64),
    /// A later count of the second file.
    Count2(u64),
    /// As `Swap`, but it is not known yet that the second one is admitted.
    SwapUnresolved,
    /// An empty reading: the rows that were read before it are decided.
    Look,
}

/// Groups of steps and what is told after them.
pub(super) type Case<Told> = (&'static [&'static [Step]], Told);

#[derive(Debug)]
/// What the report says about the calls of pid 8 when the capture has ended.
pub(super) struct Told {
    pub(super) rows: u64,
    pub(super) gaps: u64,
    /// Its row went into the sum of the ended processes.
    pub(super) folded: bool,
    /// The only row with calls: how many, and through when it is complete.
    pub(super) row: Option<(u64, Option<u64>)>,
    /// The readings that brought new calls: when each began, and the count.
    pub(super) readings: Vec<(u64, u64)>,
    /// The same of the second file.
    pub(super) readings2: Vec<(u64, u64)>,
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
pub(super) fn told(groups: &[&[Step]]) -> (u64, u64) {
    let (rows, gaps, _) = told_and_folded(groups);
    (rows, gaps)
}

/// The stop of a running capture.
pub(super) fn end_the_counting(native: &mut NativeScene) {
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
pub(super) fn told_and_folded(groups: &[&[Step]]) -> (u64, u64, bool) {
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

fn module_info(path: &std::path::Path, key: ModuleKey, admission: AdmissionState) -> ModuleInfo {
    ModuleInfo {
        path: path.display().to_string(),
        key,
        double_loaded: false,
        build_id: None,
        identity_source: None,
        admission,
        admission_class: None,
        admission_endpoints: None,
        admission_reasons: Vec::new(),
    }
}

/// The first provider has functions in a second file too.
fn add_second_file(native: &mut NativeScene) -> AttachEndpoint {
    use crate::discovery::inventory_attach_set::tests as fx;
    let h = fx::provider(&native.scene._dir, "h.so", "helper-h");
    let a = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a, "sha-a"), (&h, "sha-h")]);
    let targets = [(&*a, 0x1000), (&*a, 0x1010), (&*h, 0x1000)];
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module_with_targets(&native.scene.pins, &a, &targets)),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(absorbed.verdicts);
    let [endpoint] = absorbed.delta.endpoints[..] else {
        panic!("one second file");
    };
    endpoint
}

/// Plays the steps. Without an `end` no capture runs around them.
pub(super) fn report(groups: &[&[Step]], end: Option<Stop>) -> Told {
    let (mut native, _) = NativeScene::new();
    let mut readings: Vec<(u64, u64)> = Vec::new();
    let mut readings2: Vec<(u64, u64)> = Vec::new();
    let mut second = None;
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
            if let Step::Row2(count) | Step::Count2(count) = *step
                && readings2.last().is_none_or(|(_, last)| count > *last)
            {
                readings2.push((native.stamps.tick(), count));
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
                Step::RowOnly(count) | Step::Row2(count) => {
                    let mut row = native.row(42, 1, 8, 100, 0);
                    if matches!(step, Step::Row2(_)) {
                        let endpoint: AttachEndpoint = second.expect("two files");
                        (row.object, row.endpoint) = (endpoint.object, endpoint.id);
                    }
                    row.entry_count = count;
                    native.read(vec![row]);
                    native.drain();
                }
                Step::Look => {
                    native.read(Vec::new());
                }
                Step::TwoFiles => second = Some(add_second_file(&mut native)),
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
                Step::Swap | Step::SwapUnresolved => {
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
                    let at = native.stamps.tick();
                    if matches!(step, Step::Swap) {
                        native.scene.verdicts.extend(absorbed.verdicts);
                        native.scene.project_paths(8, &[&a, &b], at);
                    } else {
                        let row = native.row(42, 1, 8, 100, 0);
                        let keys = native.scene.coordinator.witness_modules(&row).unwrap();
                        assert_eq!(keys.len(), 1, "only the second one: {keys:?}");
                        let info = module_info(&b, keys[0].clone(), AdmissionState::Unresolved);
                        let registry = &mut native.scene.coordinator.registry;
                        registry.note_mapping(caller, 8, info, at);
                    }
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
                Step::CutCount(count) | Step::Count2(count) => {
                    let batch = native.stamps.read(native.domain, Vec::new());
                    let NativeBatch::Witness(mut batch) = batch else {
                        unreachable!("a reading");
                    };
                    let mut endpoint = native.scene.delta.endpoints[0];
                    if matches!(step, Step::Count2(_)) {
                        endpoint = second.expect("two files");
                    } else {
                        batch.refresh_sweep_completed = false;
                    }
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
                    let key = registry.module(id).unwrap().key.clone();
                    let info = module_info(&native.scene.path, key, AdmissionState::Refused);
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
        readings2,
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
        && count('C') + count('D') > 0
        && word
            .last()
            .is_some_and(|last| matches!(last, 'R' | 'C' | 'Q' | 'D'))
        && count('Q') <= 1
        && (count('D') == 0 || count('Q') == 1 && before('Q', 'D'))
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
    // ends. F: no further count may wait. r: the same row again. Q and D: the
    // row and a later count of the provider's second file. A bar in the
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
                let (mut one, mut two) = (0, 0);
                if word.contains(&'Q') {
                    groups.insert(0, vec![Step::TwoFiles]);
                }
                for (at, step) in word.iter().enumerate() {
                    if at > 0 && cuts >> (at - 1) & 1 == 1 {
                        groups.push(Vec::new());
                        text.push('|');
                    }
                    text.push(*step);
                    match step {
                        'R' | 'C' => one = one * 2 + 3,
                        'Q' | 'D' => two = two * 2 + 5,
                        _ => {}
                    }
                    groups.last_mut().unwrap().push(match step {
                        'R' | 'r' => Step::RowOnly(one),
                        'C' => Step::Count(one),
                        'Q' => Step::Row2(two),
                        'D' => Step::Count2(two),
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
                let kernel = one + two;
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

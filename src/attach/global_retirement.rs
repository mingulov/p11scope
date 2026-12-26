//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Physical retirement and reselection of global static points.

use super::pid_continuity::{AttachRound, PhysicalGapSummary, RegistrationId, current_pair};
use super::{RegisteredLink, RetainedStaticTarget, StaticEndpoint, current_static_sides_from};
use crate::discovery::identity::{Names, PinnedContentKey, PinnedObjects};
use crate::plan::Slot;
use aya::programs::uprobe::UProbeScope;
use scopekit_identity::file::{OpenedFile, Sameness};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Default)]
pub(super) struct Retirements {
    summary: PhysicalGapSummary,
    // The index is bounded storage custody, never cross-store identity.
    points: BTreeMap<u32, RetiredPoint>,
    last_completed_ns: Option<u64>,
    exhausted: bool,
}

struct RetiredPoint {
    target: RetainedStaticTarget,
    pair: Option<(RegistrationId, RegistrationId)>,
    started_ns: Option<u64>,
    selected: Option<Selection>,
    /// Sticky: this point absorbed a twin whose identity was unprovable
    /// (not proven different). Its episode counts without an exact gap.
    unproven_merge: bool,
}

struct Selection {
    target: RetainedStaticTarget,
    completed_ns: Option<u64>,
    completed_pair: Option<(RegistrationId, RegistrationId)>,
}

fn held_target_valid(target: &RetainedStaticTarget) -> bool {
    target.held.as_ref().is_some_and(|held| {
        held.abi() == target.abi
            && held.attach_path() == target.path
            && held.check_unchanged() == Ok(true)
    })
}

fn same_retained_point(left: &RetainedStaticTarget, right: &RetainedStaticTarget) -> bool {
    left.slot.file_offset == right.slot.file_offset
        && left.abi == right.abi
        && held_target_valid(left)
        && held_target_valid(right)
        && left
            .held
            .as_ref()
            .zip(right.held.as_ref())
            .is_some_and(|(left, right)| {
                Arc::ptr_eq(&left.retirement_lease(), &right.retirement_lease())
            })
}

/// One target's match evidence, read once per pass (its file system when it is
/// first needed), so a pass over the ledger costs native reads linear in the
/// ledger size, never per pair.
#[derive(Clone)]
struct PointEvidence {
    file_offset: u64,
    abi: scopekit_elf::ElfAbi,
    /// The names, the content and the opened file, if the target is valid.
    held: Option<(Names, PinnedContentKey, OpenedFile<Arc<std::fs::File>>)>,
}

fn point_evidence(target: &RetainedStaticTarget) -> PointEvidence {
    let valid = held_target_valid(target);
    PointEvidence {
        file_offset: target.slot.file_offset,
        abi: target.abi,
        held: target.held.as_ref().filter(|_| valid).map(|held| {
            (
                held.names().clone(),
                held.content_key(),
                OpenedFile::of(held.retirement_lease()),
            )
        }),
    }
}

/// Whether two retirement targets are one probe offset in one kernel file. Slot
/// indices, descriptor cookies, map keys and path spellings do not count. Where
/// it cannot be told, selection counts the gap instead of wedging on it.
fn same_point(left: &PointEvidence, right: &PointEvidence) -> Sameness {
    let (Some((names, content, file)), Some((others, other_content, other_file))) =
        (&left.held, &right.held)
    else {
        return Sameness::Different;
    };
    if left.file_offset != right.file_offset || left.abi != right.abi {
        Sameness::Different
    } else if names.are_of_one_file(others) {
        // Two paths to a file that the kernel says is one.
        Sameness::Same
    } else if content != other_content {
        Sameness::Different
    } else {
        file.sameness(other_file)
    }
}

pub(super) fn merge_summaries(
    pid: PhysicalGapSummary,
    global: PhysicalGapSummary,
) -> PhysicalGapSummary {
    let episodes = pid.episodes.checked_add(global.episodes);
    PhysicalGapSummary {
        episodes: episodes.unwrap_or(u64::MAX),
        max_gap_ns: pid.max_gap_ns.into_iter().chain(global.max_gap_ns).max(),
        open: pid.open || global.open,
        unknown: pid.unknown || global.unknown || episodes.is_none(),
    }
}

impl Retirements {
    pub(super) fn summary(&self) -> PhysicalGapSummary {
        self.summary
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn retire_selected(
        &mut self,
        scope: UProbeScope,
        stopped: bool,
        links: &[RegisteredLink],
        choices: &[bool],
        excluded: &BTreeSet<u32>,
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        clock: impl FnOnce() -> Option<u64>,
    ) {
        if !matches!(scope, UProbeScope::AllProcesses) || stopped || self.exhausted {
            return;
        }
        if choices.len() != links.len() {
            self.summary.unknown = true;
            return;
        }
        let affected: BTreeSet<_> = links
            .iter()
            .zip(choices)
            .filter(|(link, chosen)| {
                **chosen
                    && matches!(
                        link,
                        RegisteredLink::UProbe { .. } | RegisteredLink::MultiUProbe { .. }
                    )
            })
            .flat_map(|(link, _)| link.slots().iter().copied())
            .filter(|slot| !excluded.contains(slot))
            .collect();
        if affected.is_empty() {
            return;
        }
        let started_ns = clock().filter(|time| {
            *time != 0
                && self
                    .last_completed_ns
                    .is_none_or(|previous| *time > previous)
        });
        self.summary.unknown |= started_ns.is_none();
        let sides = current_static_sides_from(links);
        // Match evidence is read once per ledgered point and once per
        // affected slot: the per-pair scan below reads nothing again, so one
        // pass costs native reads linear in the existing caps. Teardown
        // cannot defer (the links detach now), so the bound is
        // structural; points this pass cannot merge stay ledgered and
        // resume on the next pass.
        let mut ledger: Vec<(u32, Option<u64>, PointEvidence)> = self
            .points
            .iter()
            .map(|(&key, point)| (key, point.started_ns, point_evidence(&point.target)))
            .collect();
        for index in affected {
            let Some(target) = retained
                .get(&index)
                .filter(|target| target.slot.index == index)
            else {
                self.summary.unknown = true;
                continue;
            };
            let evidence = point_evidence(target);
            let pair = current_pair(index, links, &sides);
            self.summary.unknown |= pair.is_none() || evidence.held.is_none();
            if let Some(previous) = self.points.get_mut(&index) {
                // A pending point may be touched again, but must keep its
                // earliest retirement time and the original physical authority.
                if !same_retained_point(&previous.target, target) {
                    self.summary.unknown = true;
                }
                if let Some(selected) = &mut previous.selected {
                    selected.completed_ns = None;
                    selected.completed_pair = None;
                }
                continue;
            }
            // A re-retire may arrive under a new slot index while the point
            // for the same file+offset is still ledgered: merge into the
            // earliest proven-same point instead of inserting a twin that
            // wedges every later reselect. Unprovable pairs stay twins;
            // selection resolves them to a counted gap.
            if let Some(keeper) = ledger
                .iter()
                .filter(|(_, _, candidate)| same_point(candidate, &evidence) == Sameness::Same)
                .map(|(key, started, _)| (*started, *key))
                .min()
                .map(|(_, key)| key)
            {
                let previous = self.points.get_mut(&keeper).expect("merged retained point");
                if let Some(selected) = &mut previous.selected {
                    selected.completed_ns = None;
                    selected.completed_pair = None;
                }
                continue;
            }
            if self.points.len() >= p11scope_ebpf_common::MAX_SLOTS as usize {
                self.summary.unknown = true;
                self.exhausted = true;
                return;
            }
            self.points.insert(
                index,
                RetiredPoint {
                    target: target.clone(),
                    pair,
                    started_ns,
                    selected: None,
                    unproven_merge: false,
                },
            );
            // Same-loop inserts stay visible to later slots, reusing the
            // evidence already read for this slot: no second native pass.
            ledger.push((index, started_ns, evidence));
        }
    }

    /// Reselection across pin stores requires opened-file identity. Slot IDs,
    /// descriptor cookies, raw maps keys and path spellings do not participate.
    pub(super) fn select(&mut self, slots: &[Slot], objects: &PinnedObjects) {
        if self.exhausted || self.points.is_empty() {
            return;
        }
        let mut selected = Vec::new();
        for (&index, retired) in &self.points {
            let Some(held) = &retired.target.held else {
                self.summary.unknown = true;
                continue;
            };
            if held.check_unchanged() != Ok(true) {
                self.summary.unknown = true;
                continue;
            }
            let matches: Vec<_> = slots
                .iter()
                .filter(|slot| {
                    slot.file_offset == retired.target.slot.file_offset
                        && objects.abi_for(slot.object) == Some(retired.target.abi)
                })
                .filter(|slot| {
                    if held.sameness_in(objects, slot.object) == Sameness::Same
                        && (held.check_unchanged() != Ok(true)
                            || !held.same_object_as(objects, slot.object))
                    {
                        self.summary.unknown = true;
                    }
                    held.check_unchanged() == Ok(true) && held.same_object_as(objects, slot.object)
                })
                .collect();
            if matches.len() > 1 {
                self.summary.unknown = true;
                continue;
            }
            let Some(slot) = matches.first() else {
                continue;
            };
            let Ok(held) = objects.retain_inventory_target(slot.object) else {
                self.summary.unknown = true;
                continue;
            };
            let target = RetainedStaticTarget {
                slot: (*slot).clone(),
                path: held.attach_path(),
                abi: held.abi(),
                held: Some(held),
            };
            if !held_target_valid(&target) {
                self.summary.unknown = true;
                continue;
            }
            selected.push((index, target));
        }
        self.publish_selection(selected);
    }

    /// A Multi rebuild has no new pin store: its surviving targets share the
    /// exact retained opened file. Arc custody plus unchanged metadata proves
    /// this special case; a proc-fd path comparison alone would not. A twin
    /// ledgered under different custody matches no survivor by lease, so
    /// unmatched points are also fed to publish when their physical evidence
    /// against a custody-matched survivor is Same or Unprovable (never
    /// Different): publish then merges the group from the earliest start
    /// instead of closing from the survivor twin alone and leaking the
    /// unmatched point unselected.
    pub(super) fn select_retained(&mut self, targets: &[RetainedStaticTarget]) {
        if self.exhausted {
            return;
        }
        let mut selected = Vec::new();
        let mut unmatched = Vec::new();
        for (&index, retired) in &self.points {
            let matches: Vec<_> = targets
                .iter()
                .filter(|target| same_retained_point(&retired.target, target))
                .collect();
            if matches.len() > 1 {
                self.summary.unknown = true;
            } else if let Some(target) = matches.first() {
                selected.push((index, (*target).clone()));
            } else {
                unmatched.push(index);
            }
        }
        // Evidence is read once per matched survivor and once per
        // unmatched point; the comparisons read nothing again.
        let mut unfed = Vec::new();
        if !unmatched.is_empty() {
            let survivors: Vec<PointEvidence> = selected
                .iter()
                .map(|(_, target)| point_evidence(target))
                .collect();
            for index in unmatched {
                let evidence = point_evidence(
                    &self
                        .points
                        .get(&index)
                        .expect("unmatched retained point")
                        .target,
                );
                let nearest = survivors
                    .iter()
                    .map(|survivor| same_point(&evidence, survivor))
                    .enumerate()
                    .filter(|(_, sameness)| *sameness != Sameness::Different)
                    .min_by_key(|(_, sameness)| *sameness);
                match nearest {
                    Some((position, _)) => selected.push((index, selected[position].1.clone())),
                    None => unfed.push(index),
                }
            }
        }
        for index in unfed {
            if targets.iter().any(|target| target.slot.index == index) {
                // An affected survivor whose held authority cannot be proved
                // must not disappear from the rebuild's coverage accounting.
                self.summary.unknown = true;
            }
        }
        self.publish_selection(selected);
    }

    fn publish_selection(&mut self, selected: Vec<(u32, RetainedStaticTarget)>) {
        if selected.is_empty() {
            return;
        }
        // One physical point may be ledgered twice (a re-retire under a new
        // slot index, or two custody paths to one file). Twins selecting the
        // same slot merge into the earliest point; bailing here wedges every
        // later reselect, sticking `open` and freezing `max_gap_ns`. Groups
        // with a proven-different member are refused, never merged; groups
        // the evidence cannot decide merge marked, so their episode counts
        // without an exact gap.
        let mut by_slot: BTreeMap<u32, Vec<(u32, RetainedStaticTarget)>> = BTreeMap::new();
        for (index, target) in selected {
            by_slot
                .entry(target.slot.index)
                .or_default()
                .push((index, target));
        }
        let mut merged = Vec::with_capacity(by_slot.len());
        for group in by_slot.into_values() {
            if group.len() == 1 {
                merged.push(group.into_iter().next().expect("singleton group"));
                continue;
            }
            self.summary.unknown = true;
            let keeper = group
                .iter()
                .map(|(key, _)| {
                    (
                        self.points.get(key).and_then(|point| point.started_ns),
                        *key,
                    )
                })
                .min()
                .map(|(_, key)| key)
                .expect("nonempty twin group");
            let reference = point_evidence(
                &self
                    .points
                    .get(&keeper)
                    .expect("selected retained point")
                    .target,
            );
            let mut verdict = Sameness::Same;
            for (key, _) in &group {
                // The keeper's own evidence is already read as the
                // reference above; comparing it to itself is a re-read,
                // not a check (a singleton group never reaches here).
                if *key == keeper {
                    continue;
                }
                let member = point_evidence(
                    &self
                        .points
                        .get(key)
                        .expect("selected retained point")
                        .target,
                );
                verdict = verdict.max(same_point(&reference, &member));
            }
            if verdict == Sameness::Different {
                continue;
            }
            if verdict == Sameness::CannotTell {
                self.points
                    .get_mut(&keeper)
                    .expect("selected retained point")
                    .unproven_merge = true;
            }
            for (key, _) in &group {
                if *key != keeper {
                    self.points.remove(key);
                }
            }
            let (_, target) = group
                .into_iter()
                .find(|(key, _)| *key == keeper)
                .expect("keeper selection");
            merged.push((keeper, target));
        }
        if merged.is_empty() {
            return;
        }
        if !self.summary.open {
            let Some(episodes) = self.summary.episodes.checked_add(1) else {
                self.summary.unknown = true;
                self.summary.open = true;
                self.exhausted = true;
                return;
            };
            self.summary.episodes = episodes;
            self.summary.open = true;
        }
        for (index, target) in merged {
            self.points
                .get_mut(&index)
                .expect("selected retained point")
                .selected = Some(Selection {
                target,
                completed_ns: None,
                completed_pair: None,
            });
        }
    }

    pub(super) fn seal(
        &mut self,
        rounds: &[AttachRound],
        links: &[RegisteredLink],
        sides: &BTreeSet<StaticEndpoint>,
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        mut clock: impl FnMut() -> Option<u64>,
    ) {
        if !self.summary.open || self.exhausted {
            return;
        }
        for round in rounds {
            let round_slots: BTreeSet<_> = round.slots.iter().copied().collect();
            let affected: Vec<_> = self
                .points
                .iter()
                .filter_map(|(&index, point)| {
                    point
                        .selected
                        .as_ref()
                        .filter(|selected| round_slots.contains(&selected.target.slot.index))
                        .map(|_| index)
                })
                .collect();
            if affected.is_empty() {
                continue;
            }
            let completed = clock();
            let timing = round
                .started_ns
                .zip(round.last_call_ns)
                .zip(completed)
                .filter(|((start, last), end)| {
                    *start > 0 && *last >= *start && *end > *start && *end >= *last
                });
            if timing.is_none() || round_slots.len() != round.slots.len() {
                self.summary.unknown = true;
                continue;
            }
            let ((start, _last), completed) = timing.expect("validated native attempt clocks");
            for index in affected {
                let point = self
                    .points
                    .get_mut(&index)
                    .expect("affected retained point");
                let selected = point.selected.as_mut().expect("affected selected point");
                let Some(retired_ns) = point.started_ns.filter(|retired| start > *retired) else {
                    self.summary.unknown = true;
                    continue;
                };
                let Some(actual) = retained.get(&selected.target.slot.index) else {
                    continue;
                };
                if actual.slot != selected.target.slot
                    || !same_retained_point(&selected.target, actual)
                    || !held_target_valid(&point.target)
                {
                    self.summary.unknown = true;
                    continue;
                }
                let Some((entry, return_)) = current_pair(actual.slot.index, links, sides) else {
                    continue;
                };
                let Some((old_entry, old_return)) = point.pair else {
                    self.summary.unknown = true;
                    continue;
                };
                if [entry, return_]
                    .iter()
                    .any(|id| *id == old_entry || *id == old_return)
                {
                    self.summary.unknown = true;
                    continue;
                }
                if completed.checked_sub(retired_ns).is_none() {
                    self.summary.unknown = true;
                    continue;
                }
                selected.completed_ns = Some(completed);
                selected.completed_pair = Some((entry, return_));
            }
        }
        // A completed point may have been withdrawn while another point was
        // pending. Only the same concrete current pair can retain its endpoint.
        for point in self.points.values_mut() {
            let Some(selected) = point.selected.as_mut() else {
                continue;
            };
            if selected.completed_ns.is_none() {
                continue;
            }
            let actual = retained.get(&selected.target.slot.index);
            let valid_target = actual.is_some_and(|actual| {
                actual.slot == selected.target.slot
                    && same_retained_point(&selected.target, actual)
                    && held_target_valid(&point.target)
            });
            if !valid_target
                || current_pair(selected.target.slot.index, links, sides) != selected.completed_pair
            {
                self.summary.unknown |= actual.is_some() && !valid_target;
                selected.completed_ns = None;
                selected.completed_pair = None;
            }
        }
        let selected: Vec<_> = self
            .points
            .values()
            .filter(|point| point.selected.is_some())
            .collect();
        if selected.is_empty()
            || selected
                .iter()
                .any(|point| point.selected.as_ref().unwrap().completed_ns.is_none())
        {
            return;
        }
        let started = selected.iter().filter_map(|point| point.started_ns).min();
        let completed = selected
            .iter()
            .filter_map(|point| point.selected.as_ref().unwrap().completed_ns)
            .max();
        let Some((completed, gap)) = started.zip(completed).and_then(|(start, end)| {
            end.checked_sub(start)
                .filter(|gap| *gap > 0)
                .map(|gap| (end, gap))
        }) else {
            self.summary.unknown = true;
            return;
        };
        // An unproven merge counts its episode without an exact gap: the
        // return was observed, but the file attribution is not proven, so
        // no measured interval may join the maximum. The completion
        // timestamp itself is real and still advances the watermark.
        let unproven = selected.iter().any(|point| point.unproven_merge);
        if !unproven {
            self.summary.max_gap_ns = Some(
                self.summary
                    .max_gap_ns
                    .map_or(gap, |previous| previous.max(gap)),
            );
        }
        self.last_completed_ns = Some(completed);
        self.summary.open = false;
        self.points.retain(|_, point| point.selected.is_none());
    }
}

#[cfg(test)]
#[path = "global_retirement_fixture.rs"]
pub(crate) mod fixture;

#[cfg(test)]
#[path = "global_retirement_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "global_retirement_merge_tests.rs"]
mod merge_tests;

#[cfg(test)]
#[path = "global_retirement_retained_tests.rs"]
mod retained_tests;

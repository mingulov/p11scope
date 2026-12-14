//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Physical retirement and reselection of global static points.

use super::pid_continuity::{AttachRound, PhysicalGapSummary, RegistrationId, current_pair};
use super::{RegisteredLink, RetainedStaticTarget, StaticEndpoint, current_static_sides_from};
use crate::discovery::identity::{PinnedObjects, RetainedInventoryTarget, file_inodes_are_unique};
use crate::plan::Slot;
use aya::programs::uprobe::UProbeScope;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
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

/// Cross-store physical identity for one retirement point: the same probe
/// offset in the same kernel file. Slot indices, descriptor cookies, map
/// keys and path spellings do not participate; two openings of one file
/// share content but never an `Arc`, so `same_retained_point` cannot
/// prove this case.
fn same_physical_point(left: &RetainedStaticTarget, right: &RetainedStaticTarget) -> bool {
    left.slot.file_offset == right.slot.file_offset
        && left.abi == right.abi
        && held_target_valid(left)
        && held_target_valid(right)
        && left
            .held
            .as_ref()
            .zip(right.held.as_ref())
            .is_some_and(|(left, right)| {
                left.content_key() == right.content_key() && same_held_kernel_file(left, right)
            })
}

/// Whether two retained targets hold one kernel file: equal device and
/// inode on filesystems with unique inode numbers. Digest and pin
/// agreement is checked by the caller; neither proves the file alone.
fn same_held_kernel_file(left: &RetainedInventoryTarget, right: &RetainedInventoryTarget) -> bool {
    let (left_file, _) = left.borrowed_file_and_digest();
    let (right_file, _) = right.borrowed_file_and_digest();
    match (left_file.metadata(), right_file.metadata()) {
        (Ok(left_meta), Ok(right_meta)) => {
            left_meta.dev() == right_meta.dev()
                && left_meta.ino() == right_meta.ino()
                && held_inodes_unique(left_file)
                && held_inodes_unique(right_file)
        }
        _ => false,
    }
}

/// Whether identity decisions may treat one held fd's `(st_dev, st_ino)`
/// as naming one file: the live classifier verdict in production. Tests
/// fake the verdict (every non-unique class reaches this consumer as one
/// verdict) through [`uniqueness_override`].
fn held_inodes_unique(file: &std::fs::File) -> bool {
    #[cfg(test)]
    if let Some(verdict) = uniqueness_override::get() {
        return verdict;
    }
    file_inodes_are_unique(file)
}

#[cfg(test)]
mod uniqueness_override {
    use std::cell::Cell;

    thread_local! {
        static OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
    }

    pub(super) struct OverrideGuard(Option<bool>);

    impl Drop for OverrideGuard {
        fn drop(&mut self) {
            OVERRIDE.with(|slot| slot.set(self.0));
        }
    }

    /// Fake the classifier verdict until the guard drops, restoring the
    /// previous verdict, so parallel tests on reused threads never leak it.
    pub(super) fn set(verdict: Option<bool>) -> OverrideGuard {
        OverrideGuard(OVERRIDE.with(|slot| slot.replace(verdict)))
    }

    pub(super) fn get() -> Option<bool> {
        OVERRIDE.with(|slot| slot.get())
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
        for index in affected {
            let Some(target) = retained
                .get(&index)
                .filter(|target| target.slot.index == index)
            else {
                self.summary.unknown = true;
                continue;
            };
            let pair = current_pair(index, links, &sides);
            self.summary.unknown |= pair.is_none() || !held_target_valid(target);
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
            // earliest such point instead of inserting a twin that wedges
            // every later reselect.
            if let Some(keeper) = self
                .points
                .iter()
                .filter(|(_, point)| same_physical_point(&point.target, target))
                .map(|(&key, point)| (point.started_ns, key))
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
                    if held.same_kernel_file_as(objects, slot.object)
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
    /// this special case; a proc-fd path comparison alone would not.
    pub(super) fn select_retained(&mut self, targets: &[RetainedStaticTarget]) {
        if self.exhausted {
            return;
        }
        let mut selected = Vec::new();
        for (&index, retired) in &self.points {
            let matches: Vec<_> = targets
                .iter()
                .filter(|target| same_retained_point(&retired.target, target))
                .collect();
            if matches.len() > 1 {
                self.summary.unknown = true;
            } else if let Some(target) = matches.first() {
                selected.push((index, (*target).clone()));
            } else if targets.iter().any(|target| target.slot.index == index) {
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
        // that fail the identity proof are refused, never merged.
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
            let reference = self
                .points
                .get(&keeper)
                .expect("selected retained point")
                .target
                .clone();
            let verified = group.iter().all(|(key, _)| {
                self.points
                    .get(key)
                    .is_some_and(|point| same_physical_point(&reference, &point.target))
            });
            if !verified {
                continue;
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
        self.summary.max_gap_ns = Some(
            self.summary
                .max_gap_ns
                .map_or(gap, |previous| previous.max(gap)),
        );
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

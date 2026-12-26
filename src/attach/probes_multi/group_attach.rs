//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/probes_multi.rs

use super::*;

pub(in crate::attach) fn attach_target_groups_observed_with<T>(
    groups: &[StaticGroup],
    completed_at: impl FnMut(&Slot) -> Option<u64>,
    attach_link: impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
) -> Result<(Vec<MultiLinkBundle<T>>, AttachOutcome), BackendFallbackRequired> {
    let (bundles, mut outcome) = attach_target_groups_unsettled(groups, completed_at, attach_link)?;
    if outcome.exhausted {
        // As for singles: after the summary, every member without a completed
        // pair fails explicitly. Groups attach whole, so each kept bundle then
        // belongs entirely to completed or entirely to failed members.
        let mut settled: BTreeSet<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
        settled.extend(outcome.completed.iter().map(|(slot, _)| *slot));
        let enfile = outcome.exhausted_enfile;
        for member in groups.iter().flat_map(|group| &group.members) {
            if settled.insert(member.slot.index) {
                outcome
                    .failures
                    .push(unfinished_after_exhaustion(member.slot.index, enfile));
                outcome.exhausted_slots.insert(member.slot.index);
            }
        }
    }
    Ok((bundles, outcome))
}

/// [`attach_target_groups_with`] without settling unfinished members after
/// exhaustion: the rebuild path records its own `was not reattached` remainder.
pub(in crate::attach) fn attach_target_groups_unsettled<T>(
    groups: &[StaticGroup],
    mut completed_at: impl FnMut(&Slot) -> Option<u64>,
    mut attach_link: impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
) -> Result<(Vec<MultiLinkBundle<T>>, AttachOutcome), BackendFallbackRequired> {
    let mut successful = BTreeSet::new();
    let mut failures = Vec::new();
    let mut completed = Vec::new();
    let mut continuity_rounds = Vec::new();
    let mut bundles = Vec::new();
    let mut links_attached = 0usize;
    let mut halted = None;
    for group in groups {
        let mut timing = pid_continuity::RoundClock::default();
        let members: Vec<&StaticGroupMember> = group.members.iter().collect();
        // Returns attach before entries, so no call is counted that cannot
        // complete.
        let return_side = attach_side(
            &group.path,
            group.return_program,
            true,
            &members,
            &mut attach_link,
            &mut timing,
            &mut failures,
        );
        let (return_links, refused) = match return_side {
            Ok(side) => side,
            Err(halt) => {
                let first = members.first().expect("groups are never empty");
                halted = Some((halt, first.slot.index));
                break;
            }
        };
        links_attached += return_links.len();
        let paired: Vec<&StaticGroupMember> = members
            .into_iter()
            .enumerate()
            .filter(|(index, _)| !refused.contains(index))
            .map(|(_, member)| member)
            .collect();
        for member in &paired {
            successful.insert(
                static_endpoint(group.return_program, member.slot.index)
                    .expect("selected return program is a static endpoint"),
            );
        }
        if !return_links.is_empty() {
            bundles.push(MultiLinkBundle {
                program: group.return_program,
                slots: paired.iter().map(|member| member.slot.index).collect(),
                links: return_links,
            });
        }
        if paired.is_empty() {
            continue;
        }
        let entry_side = attach_side(
            &group.path,
            group.entry_program,
            false,
            &paired,
            &mut attach_link,
            &mut timing,
            &mut failures,
        );
        let (entry_links, refused) = match entry_side {
            Ok(side) => side,
            Err(halt) => {
                halted = Some((halt, paired[0].slot.index));
                break;
            }
        };
        links_attached += entry_links.len();
        let mut entry_slots = Vec::new();
        for (index, member) in paired.iter().enumerate() {
            if refused.contains(&index) {
                continue;
            }
            successful.insert(
                static_endpoint(group.entry_program, member.slot.index)
                    .expect("selected entry program is a static endpoint"),
            );
            completed.push((member.slot.index, completed_at(&member.slot)));
            entry_slots.push(member.slot.index);
        }
        if !entry_links.is_empty() {
            continuity_rounds.push(timing.finish(entry_slots.clone()));
            bundles.push(MultiLinkBundle {
                program: group.entry_program,
                slots: entry_slots,
                links: entry_links,
            });
        }
    }
    let mut outcome = AttachOutcome {
        successful,
        failures,
        completed,
        continuity_rounds,
        exhausted: false,
        exhausted_slots: BTreeSet::new(),
        exhausted_enfile: false,
    };
    match halted {
        None => {}
        Some((GroupHalt::Unsupported(error), _)) => {
            return Err(BackendFallbackRequired::unsupported(error));
        }
        Some((GroupHalt::Exhausted(error), slot)) => {
            let enfile = error.raw_os_error() == Some(libc::ENFILE);
            outcome.failures.push(exhausted_multi(
                slot,
                outcome.successful.len(),
                links_attached,
                enfile,
            ));
            outcome.exhausted = true;
            outcome.exhausted_slots.insert(slot);
            outcome.exhausted_enfile = enfile;
        }
    }
    Ok((bundles, outcome))
}

/// One side of a group: links for every site the kernel takes, a failure row
/// for each it refuses, and the positions in `members` of those refused.
fn attach_side<T>(
    path: &Path,
    program: &'static str,
    is_return: bool,
    members: &[&StaticGroupMember],
    attach_link: &mut impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
    timing: &mut pid_continuity::RoundClock,
    failures: &mut Vec<(u32, String)>,
) -> Result<(Vec<T>, BTreeSet<usize>), GroupHalt> {
    let sites: Vec<(u64, u64)> = members
        .iter()
        .map(|member| (member.offset, member.cookie))
        .collect();
    let (links, refused) = bisect_attach(
        &mut |slice| {
            let attempt = attach_link(program, path, slice, is_return);
            timing.observe_call(attempt.started_ns);
            attempt.result
        },
        &sites,
    )?;
    for site in &refused {
        let member = members[site.index];
        failures.push((
            member.slot.index,
            group_site_failure(program, path, member.offset, &site.error),
        ));
    }
    Ok((links, refused.iter().map(|site| site.index).collect()))
}

/// Records every survivor a halted rebuild never attempted. A silent
/// link-less survivor would violate the rebuild's exact-evidence rule,
/// so each one carries the halt reason explicitly.
pub(in crate::attach) fn fail_unreattached(
    failures: &mut Vec<(u32, String)>,
    slots: impl IntoIterator<Item = u32>,
    reason: &str,
) {
    for slot in slots {
        failures.push((slot, format!("slot {slot} was not reattached: {reason}")));
    }
}

/// Drops one dirty round's bundles entries-first, mirroring the detach
/// order [`detach_selected_with`] applies to live links: no return outlives
/// the entry it pairs with.
pub(in crate::attach) fn detach_rebuild_round<T>(
    detach_bundles: &mut impl FnMut(Vec<MultiLinkBundle<T>>),
    mut bundles: Vec<MultiLinkBundle<T>>,
) {
    bundles.sort_by_key(|bundle| match static_probe_side(bundle.program) {
        Some(ProbeSide::Entry) => 0,
        Some(ProbeSide::Return) => 1,
        None => 2,
    });
    detach_bundles(bundles);
}

pub(in crate::attach) fn reattach_rebuilt_groups_observed_with<T>(
    groups: &[StaticGroup],
    mut completed_at: impl FnMut(&Slot) -> Option<u64>,
    mut attach_link: impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
    mut detach_bundles: impl FnMut(Vec<MultiLinkBundle<T>>),
) -> (Vec<MultiLinkBundle<T>>, AttachOutcome) {
    let mut kept = Vec::new();
    let mut successful = BTreeSet::new();
    let mut failures = Vec::new();
    let mut completed = Vec::new();
    let mut continuity_rounds = Vec::new();
    let mut exhausted = false;
    let mut exhausted_slots = BTreeSet::new();
    let mut exhausted_enfile = false;
    for (position, group) in groups.iter().enumerate() {
        let later = || {
            groups[position + 1..]
                .iter()
                .flat_map(|later| later.members.iter().map(|member| member.slot.index))
        };
        let mut remaining: Vec<StaticGroupMember> = group.members.clone();
        while !remaining.is_empty() {
            let round = StaticGroup {
                path: group.path.clone(),
                entry_program: group.entry_program,
                return_program: group.return_program,
                members: std::mem::take(&mut remaining),
            };
            let (bundles, outcome) = match attach_target_groups_unsettled(
                std::slice::from_ref(&round),
                &mut completed_at,
                &mut attach_link,
            ) {
                Ok(ok) => ok,
                Err(sentinel) => {
                    fail_unreattached(
                        &mut failures,
                        round
                            .members
                            .iter()
                            .map(|member| member.slot.index)
                            .chain(later()),
                        &format!("{sentinel:#}"),
                    );
                    return (
                        kept,
                        AttachOutcome {
                            successful,
                            failures,
                            completed,
                            continuity_rounds,
                            exhausted,
                            exhausted_slots,
                            exhausted_enfile,
                        },
                    );
                }
            };
            if outcome.exhausted {
                // The fd table is full: nothing more can attach. The round's
                // bundles drop — a kept return without its entry would strand
                // a partial link — and every member without an entry is
                // recorded explicitly instead of staying silently link-less.
                exhausted = true;
                exhausted_enfile = outcome.exhausted_enfile;
                let failed: BTreeSet<u32> =
                    outcome.failures.iter().map(|(slot, _)| *slot).collect();
                failures.extend(outcome.failures);
                exhausted_slots.extend(outcome.exhausted_slots);
                detach_rebuild_round(&mut detach_bundles, bundles);
                let unattached: Vec<u32> = round
                    .members
                    .iter()
                    .map(|member| member.slot.index)
                    .filter(|slot| !failed.contains(slot))
                    .chain(later())
                    .collect();
                let reason = if exhausted_enfile {
                    "fd table exhausted; the system file table is full (ENFILE)"
                } else {
                    "fd table exhausted; raise RLIMIT_NOFILE (ulimit -n) and retry"
                };
                fail_unreattached(&mut failures, unattached.iter().copied(), reason);
                exhausted_slots.extend(unattached);
                return (
                    kept,
                    AttachOutcome {
                        successful,
                        failures,
                        completed,
                        continuity_rounds,
                        exhausted,
                        exhausted_slots,
                        exhausted_enfile,
                    },
                );
            }
            let partials: BTreeSet<u32> = round
                .members
                .iter()
                .map(|member| member.slot.index)
                .filter(|slot| {
                    outcome.successful.contains(&(*slot, ProbeSide::Return))
                        && !outcome.successful.contains(&(*slot, ProbeSide::Entry))
                })
                .collect();
            // A member refused this round (its return, or its entry beside
            // a partial) already carries its failure: it is not re-rounded,
            // so the refusal is recorded once (F-45).
            let refused: BTreeSet<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
            failures.extend(outcome.failures);
            if partials.is_empty() {
                successful.extend(outcome.successful);
                completed.extend(outcome.completed);
                continuity_rounds.extend(outcome.continuity_rounds);
                kept.extend(bundles);
            } else {
                // The round's links all drop, so none of its successes or
                // completions describe a kept link; the remainder re-rounds
                // and re-completes with its final reactivation time.
                detach_rebuild_round(&mut detach_bundles, bundles);
                remaining = round
                    .members
                    .into_iter()
                    .filter(|member| {
                        !partials.contains(&member.slot.index)
                            && !refused.contains(&member.slot.index)
                    })
                    .collect();
            }
        }
    }
    (
        kept,
        AttachOutcome {
            successful,
            failures,
            completed,
            continuity_rounds,
            exhausted,
            exhausted_slots,
            exhausted_enfile,
        },
    )
}

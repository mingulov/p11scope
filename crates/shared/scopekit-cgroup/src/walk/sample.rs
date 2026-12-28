//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Fresh grouped leaf sampling.
//!
//! Port of the sampling section of `src/scope/inventory_cgroup.rs`.

use super::control::CollectionControl;
use super::limits::CgroupWalkBudget;
use super::outcome::{
    CgroupIncomplete, CollectionOutcome, MemberLocator, MembershipOutcome, MembershipSamples,
    SampleGroup, checkpoint, incomplete,
};
use super::stream::{MemberStream, ReadContext, Record, open_members, open_relative, validate};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

/// Fresh grouped samples from newly opened zero-origin sequential streams. Every
/// leaf is read once per call, including nonmatching records. Requested positives
/// survive later read exhaustion; only valid EOF can answer AbsentAtLeaf.
pub fn sample_members(
    root: &Arc<File>,
    requests: &BTreeMap<u32, MemberLocator>,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
) -> MembershipSamples {
    let mut samples =
        MembershipSamples::empty(incomplete(CgroupIncomplete::Continuation), budget.used);
    samples.outcome = sample_inner(root, requests, budget, control, &mut samples)
        .unwrap_or_else(|outcome| outcome);
    samples.work = budget.used;
    samples
}

/// Whether a group that ends its reading so also takes back whom it has listed
/// until then: when it is not there any more, nobody is in it.
fn withdraws_answers(outcome: CollectionOutcome) -> bool {
    matches!(
        outcome,
        CollectionOutcome::Incomplete(
            CgroupIncomplete::ReplacedDirectory | CgroupIncomplete::RemovedDirectory
        )
    )
}

fn sample_inner(
    root: &File,
    requests: &BTreeMap<u32, MemberLocator>,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    samples: &mut MembershipSamples,
) -> Result<CollectionOutcome, CollectionOutcome> {
    checkpoint(control)?;
    let mut groups: BTreeMap<&MemberLocator, (usize, BTreeSet<u32>)> = BTreeMap::new();
    for (pid, member) in requests {
        budget.candidate(*pid, control)?;
        // Charge before growing the request index, group/set and fallback
        // storage. Locators are borrowed; the result retains no path copies.
        budget.charge_work(control, 2)?;
        let (index, requested) = groups.entry(member).or_insert_with(|| {
            let index = samples.groups.len();
            samples.groups.push(SampleGroup::default());
            (index, BTreeSet::new())
        });
        samples.request_groups.insert(*pid, *index);
        requested.insert(*pid);
    }
    let mut first_issue = None;
    for (member, (index, requested)) in groups {
        budget.charge_work(control, 1)?;
        let retained = budget.retained_fds;
        let result = (|| {
            budget.directory()?;
            let directory = open_relative(root, member.relative(), budget, control, retained + 1)
                .map_err(|outcome| {
                if outcome == incomplete(CgroupIncomplete::UnreadableDirectory) {
                    incomplete(CgroupIncomplete::ReplacedDirectory)
                } else {
                    outcome
                }
            })?;
            budget.charge_work(control, 1)?;
            let metadata = directory
                .metadata()
                .map_err(|_| incomplete(CgroupIncomplete::ReplacedDirectory))?;
            if (metadata.dev(), metadata.ino()) != member.key() {
                return Err(incomplete(CgroupIncomplete::RemovedDirectory));
            }
            let (file, stamp) = open_members(&directory, budget, control, retained + 2)?;
            let mut stream = MemberStream::new(file, stamp);
            let mut context = ReadContext {
                root,
                locator: member,
                budget,
                control,
                live_fds: retained + 3,
            };
            let mut remaining = requested.len();
            let mut malformed = false;
            loop {
                match stream.peek(&mut context)? {
                    Record::Pid(pid) => {
                        if requested.contains(&pid)
                            && samples.observations.get(&pid) != Some(&MembershipOutcome::Present)
                        {
                            context.budget.charge_work(control, 1)?;
                            samples.observations.insert(pid, MembershipOutcome::Present);
                            remaining -= 1;
                        }
                        stream.accept();
                        if remaining == 0 {
                            validate(root, member, context.budget, control, context.live_fds)?;
                            checkpoint(control)?;
                            return Ok(());
                        }
                    }
                    Record::Malformed => {
                        malformed = true;
                        stream.accept();
                    }
                    Record::Eof => {
                        validate(root, member, context.budget, control, context.live_fds)?;
                        checkpoint(control)?;
                        if malformed {
                            return Err(incomplete(CgroupIncomplete::MalformedMembership));
                        }
                        for pid in &requested {
                            context.budget.charge_work(control, 1)?;
                            if samples.observations.get(pid) != Some(&MembershipOutcome::Present) {
                                samples
                                    .observations
                                    .insert(*pid, MembershipOutcome::AbsentAtLeaf);
                            }
                        }
                        return Ok(());
                    }
                }
            }
        })();
        if let Err(outcome) = result {
            let group = &mut samples.groups[index];
            group.invalidated = withdraws_answers(outcome);
            group.fallback = Some(match outcome {
                CollectionOutcome::Incomplete(reason) => MembershipOutcome::Unknown(reason),
                CollectionOutcome::Cancelled(reason) => MembershipOutcome::Cancelled(reason),
                CollectionOutcome::Complete => unreachable!("errors only"),
            });
            match outcome {
                CollectionOutcome::Cancelled(_) => return Err(outcome),
                CollectionOutcome::Incomplete(
                    CgroupIncomplete::WorkLimit
                    | CgroupIncomplete::TotalBytesLimit
                    | CgroupIncomplete::DirectoryLimit
                    | CgroupIncomplete::FdLimit,
                ) => return Err(outcome),
                CollectionOutcome::Incomplete(issue) => {
                    first_issue.get_or_insert(issue);
                }
                CollectionOutcome::Complete => unreachable!("errors only"),
            }
        }
    }
    checkpoint(control)?;
    Ok(first_issue.map_or(CollectionOutcome::Complete, incomplete))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_group_that_is_gone_takes_back_whom_it_listed() {
        for (issue, withdraws) in [
            (CgroupIncomplete::RemovedDirectory, true),
            (CgroupIncomplete::ReplacedDirectory, true),
            (CgroupIncomplete::ChangedMembership, false),
            (CgroupIncomplete::MalformedMembership, false),
            (CgroupIncomplete::WorkLimit, false),
        ] {
            assert_eq!(withdraws_answers(incomplete(issue)), withdraws, "{issue:?}");
        }
    }
}

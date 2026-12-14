//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;
use crate::attach::pid_continuity::{NativeAttempt, PairBook};
use crate::attach::{
    CapturePolicy, attach_targets_observed_with, current_static_sides_from, extract_selected_links,
    prune_linkless_retained, retain_from_successful,
};
use std::collections::VecDeque;
use std::fs::File;

/// The production static-attachment reducer, extraction boundary and held
/// file proof are real. Only native attachment handles and clocks are scripted.
#[derive(Default)]
pub(crate) struct GlobalSession {
    pub(crate) retirements: Retirements,
    pub(crate) pairs: PairBook,
    pub(crate) links: Vec<RegisteredLink>,
    pub(crate) retained: BTreeMap<u32, RetainedStaticTarget>,
}

impl GlobalSession {
    pub(crate) fn attach(
        &mut self,
        targets: &[RetainedStaticTarget],
        clocks: &[u64],
        fail_entry: bool,
    ) {
        let slots: Vec<_> = targets.iter().map(|target| target.slot.clone()).collect();
        let paths = targets
            .iter()
            .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
            .collect();
        let reported_completion = clocks.last().copied();
        let mut clocks: VecDeque<_> = clocks.iter().copied().collect();
        let outcome = attach_targets_observed_with(
            &slots,
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(p11scope_manifest::elf::ElfAbi::Lp64),
            |program, slot, _point| {
                NativeAttempt::run(
                    || clocks.pop_front(),
                    || {
                        if fail_entry && program != "p11_return" {
                            anyhow::bail!("scripted native entry attach failure");
                        }
                        self.links.push(RegisteredLink::MultiUProbe {
                            program,
                            slots: vec![slot.index],
                            fds: vec![File::open("/dev/null").unwrap().into()],
                            registration: self.pairs.register(),
                        });
                        Ok(())
                    },
                )
            },
            |_| reported_completion,
        )
        .unwrap();
        retain_from_successful(&mut self.retained, &slots, &paths, &outcome.successful);
        for target in targets {
            if let Some(actual) = self.retained.get_mut(&target.slot.index) {
                actual.held = target.held.as_ref().map(|held| held.share());
            }
        }
        self.retirements.seal(
            &outcome.continuity_rounds,
            &self.links,
            &current_static_sides_from(&self.links),
            &self.retained,
            || clocks.pop_front(),
        );
    }

    pub(crate) fn retire(&mut self, scope: UProbeScope, stopped: bool, excluded: BTreeSet<u32>) {
        let choices = vec![true; self.links.len()];
        self.retirements.retire_selected(
            scope,
            stopped,
            &self.links,
            &choices,
            &excluded,
            &self.retained,
            || Some(40),
        );
        drop(extract_selected_links(
            &mut self.links,
            &mut self.pairs,
            |_| true,
        ));
        prune_linkless_retained(&mut self.retained, &self.links);
    }
}

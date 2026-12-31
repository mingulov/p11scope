//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

impl Engine {
    /// Loader-arm attempts driven by inventory.
    pub fn loader_arms(&self) -> u64 {
        self.loader.loader_arms
    }

    /// A bounded snapshot of committed hooks backed by this Session's exact
    /// link and the current retained loader. It proves no loader-hit timing.
    pub(crate) fn active_loader_hook_count(&mut self, session: &dyn EngineSession) -> usize {
        let contexts: Vec<_> = self
            .loader_registry
            .attached_contexts()
            .map(|(id, _)| id)
            .collect();
        let mut count = 0;
        for id in contexts {
            let context = self
                .loader_registry
                .context(id)
                .expect("a retained attached context");
            let spec = context.spec.clone();
            let cookie = context.cookie;
            let Some(position) = self.view_table.position(spec.view) else {
                continue;
            };
            if self.retire.intents().contains_key(&spec.view)
                || !self.view_table.views()[position].still_the_same()
                || !self
                    .publish
                    .pinned()
                    .view_claims(spec.view)
                    .is_some_and(|claims| claims.pins.contains(&spec.loader))
                || !self
                    .publish
                    .pinned()
                    .object_unchanged(spec.loader)
                    .unwrap_or(false)
                || !session.has_dynamic_loader(id, spec.loader, spec.hook.file_offset, cookie)
            {
                continue;
            }
            let Ok(Some(locator)) =
                Self::loader_locator(&self.view_table.views()[position], &mut self.budget)
            else {
                continue;
            };
            #[expect(
                clippy::disallowed_fields,
                reason = "a file is found by what a program has mapped"
            )]
            let pin_key = self
                .publish
                .pinned()
                .summary(spec.loader)
                .map(|loader| loader.key);
            let loader_file = self.publish.pinned().file_for(spec.loader);
            let keys_agree = match (pin_key, &loader_file) {
                (Some(pin_key), Some(file)) => loader_pin_matches_locator(
                    pin_key,
                    locator.authority.loader_key,
                    file,
                    &mut self.budget,
                    &KernelSelfMappingProbe,
                ),
                _ => false,
            };
            let valid = keys_agree
                && loader_file.is_some_and(|file| {
                    FileSnapshot::read(&file).ok().as_ref()
                        == Some(&locator.authority.interpreter_file)
                })
                && unique_mapping_for_offset(&locator.authority.loader_maps, spec.hook.file_offset)
                    .is_ok_and(|current| {
                        spec.mapping
                            .as_ref()
                            .is_none_or(|expected| current == *expected)
                    });
            // Agreeing current snapshots cannot replace the original retained pin.
            if valid
                && self.view_table.views()[position].still_the_same()
                && self
                    .publish
                    .pinned()
                    .object_unchanged(spec.loader)
                    .unwrap_or(false)
            {
                count += 1;
            }
        }
        count
    }

    /// Private-loader transport failures as finite aggregate counters only.
    pub fn loader_failures(&self) -> (u64, u64) {
        (
            self.loader_registry.discovery_truncated(),
            self.loader_registry.context_failures(),
        )
    }

    /// Places one loader batch's count-only seeds, folding the cycle's
    /// required-complete: terminal and placed seeds keep it, a partial
    /// seed clears it and marks its named gap. The pause-completeness
    /// twin pins both arms: an unpublished closure alone never poisons
    /// the cycle, and a solver-selected loss always does.
    pub(in crate::discovery::engine) fn place_count_only_seeds(
        &mut self,
        candidate: &mut LiveCandidate,
        seeds: &[CountOnlySeedWork],
        mut required_complete: bool,
    ) -> bool {
        for seed in seeds {
            match place_count_only_seed(candidate, seed) {
                SeedPlacement::Terminal | SeedPlacement::Placed => {}
                SeedPlacement::Partial(why) => {
                    required_complete = false;
                    self.mark_partial("live export hook", why);
                }
            }
        }
        required_complete
    }
}

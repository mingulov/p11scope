//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

impl Engine {
    /// A catch-up is a scheduling hint, so re-prove the actual armed loader
    /// against the current original process, held file and exact mapping.
    pub(in crate::discovery::engine) fn loader_arm_scan_authority(
        &mut self,
        position: usize,
        key: PendingLoaderScanKey,
    ) -> AuthorityOutcome<LoaderAuthority> {
        // Entry side effect for tests that must flip engine state
        // during the proof itself (e.g. spend the frame inside the
        // re-proof window). Production observations run after it,
        // never instead of it.
        #[cfg(test)]
        if let Some(effect) = self.loader.authority_entered_for_test.take() {
            effect(self);
        }
        #[cfg(test)]
        if std::mem::take(&mut self.loader.fail_next_loader_arm_authority) {
            let reason = self
                .loader
                .fail_next_loader_arm_authority_reason_for_test
                .take()
                .unwrap_or("test-forced loader arm authority failure");
            return AuthorityOutcome::Failed(classify_loader_step_error(
                LoaderStep::Pin,
                LoaderHelper::PinRevalidate,
                reason.to_string(),
            ));
        }
        let Some(context) = self.loader_registry.context(key.context) else {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::NoContext);
        };
        if context.spec.view != key.view || self.view_table.views()[position].id() != key.view {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::ViewChanged);
        }
        if !context.was_attached {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::NotAttached);
        }
        if self.loader_registry.is_tombstoned(key.context) {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::Tombstoned);
        }
        // Tri-state generation: a proven change mismatches (the binding
        // moved on); an UNPROVEN generation fails per-process (a poll or
        // /proc read error is not evidence the loader moved).
        match self.view_table.views()[position].life() {
            Life::Runs => {}
            Life::Ended(_) => {
                return AuthorityOutcome::Mismatch(AuthorityMismatch::GenerationChanged);
            }
            Life::Unknown(_) => {
                return AuthorityOutcome::Failed(classify_loader_step_error(
                    LoaderStep::Pin,
                    LoaderHelper::PinRevalidate,
                    format!(
                        "generation proof unavailable for pid {} during authority re-proof",
                        self.view_table.views()[position].pid()
                    ),
                ));
            }
        }
        let spec = context.spec.clone();
        // A loader pin the set no longer holds fails per-process: pins
        // legitimately prune and retire between arm and proof, so absence
        // proves no mismatch and names no observer bug.
        #[expect(
            clippy::disallowed_fields,
            reason = "a file is found by what a program has mapped"
        )]
        let (Some(pin_key), Some(loader_file)) = (
            self.publish
                .pinned()
                .summary(spec.loader)
                .map(|loader| loader.key),
            self.publish.pinned().file_for(spec.loader),
        ) else {
            return AuthorityOutcome::Failed(classify_loader_step_error(
                LoaderStep::Pin,
                LoaderHelper::PinRevalidate,
                format!(
                    "loader object {:?} is not pinned during authority re-proof",
                    spec.loader
                ),
            ));
        };
        // Loader-scoped pin check (this process's loader only): a provider
        // rewrite in a sibling process must not cancel this process's
        // catch-up. Latching is per-entry, so the scope change keeps it.
        #[cfg(test)]
        let pins_unchanged = if std::mem::take(&mut self.loader.fail_authority_pins_for_test) {
            Err("injected fstat failure on held pin".to_string())
        } else {
            self.publish.pinned.check_object_unchanged(spec.loader)
        };
        #[cfg(not(test))]
        let pins_unchanged = self.publish.pinned().check_object_unchanged(spec.loader);
        match pins_unchanged {
            Ok(true) => {}
            Ok(false) => {
                return AuthorityOutcome::Mismatch(AuthorityMismatch::PinsChanged);
            }
            Err(error) => {
                // Single-threaded: the entry existed above, so only an
                // fstat failure on the HELD descriptor explains this (the
                // descriptor is open, so the target cannot fail it).
                // Explicit operational observer-fatal, never a mismatch.
                return AuthorityOutcome::Failed(LoaderStepError::Fatal(ObserverFatal::new(
                    FatalSite::LoaderArmScanAuthority,
                    anyhow!("fstat failed on held pin: {error}"),
                )));
            }
        }
        let Some(mapping) = spec.mapping.as_ref() else {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::NoMapping);
        };
        let locator =
            match Self::loader_locator(&self.view_table.views()[position], &mut self.budget) {
                Ok(Some(locator)) => locator,
                Ok(None) => {
                    return AuthorityOutcome::Mismatch(AuthorityMismatch::NoInterpreter);
                }
                Err(error) => {
                    return AuthorityOutcome::Failed(classify_loader_step_error(
                        LoaderStep::Pin,
                        LoaderHelper::PinRevalidate,
                        format!("{error:#}"),
                    ));
                }
            };
        if pin_key != ObjectKey::of(mapping) {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::PinMismatch);
        }
        // Equal keys accept without consulting the probe (no budget
        // spent): the retained pin still names the current loader. A
        // split accepts only when the kernel renders this exact held fd
        // at the pin key; an inconclusive probe (failed reads or spent
        // budget) fails per-process — it proves no mismatch.
        if pin_key != locator.authority.loader_key {
            match resolve_probe_split(
                pin_key,
                self_mapped_fallback_detailed(
                    &loader_file,
                    locator.authority.loader_key,
                    &mut self.budget,
                    &KernelSelfMappingProbe,
                ),
            ) {
                ProbeSplit::Match => {}
                ProbeSplit::Mismatch => {
                    return AuthorityOutcome::Mismatch(AuthorityMismatch::PinMismatch);
                }
                ProbeSplit::Unknown => {
                    return AuthorityOutcome::Failed(classify_loader_step_error(
                        LoaderStep::Pin,
                        LoaderHelper::PinRevalidate,
                        format!(
                            "self-mapping probe inconclusive for loader object {:?} during authority re-proof",
                            spec.loader
                        ),
                    ));
                }
            }
        }
        #[cfg(test)]
        let snapshot = if std::mem::take(&mut self.loader.fail_authority_snapshot_for_test) {
            Err("injected snapshot read failure on held file".to_string())
        } else {
            FileSnapshot::read(&loader_file)
        };
        #[cfg(not(test))]
        let snapshot = FileSnapshot::read(&loader_file);
        match snapshot {
            Ok(snapshot) if snapshot == locator.authority.interpreter_file => {}
            Ok(_) => {
                return AuthorityOutcome::Mismatch(AuthorityMismatch::SnapshotMismatch);
            }
            Err(error) => {
                // Same held-descriptor rule as the pin check above: only
                // observer-side failure explains it. Explicit operational
                // observer-fatal, never a mismatch.
                return AuthorityOutcome::Failed(LoaderStepError::Fatal(ObserverFatal::new(
                    FatalSite::LoaderArmScanAuthority,
                    anyhow!("snapshot read failed on held file: {error}"),
                )));
            }
        }
        match unique_mapping_for_offset(&locator.authority.loader_maps, spec.hook.file_offset) {
            Ok(current) if current == *mapping => {}
            _ => {
                return AuthorityOutcome::Mismatch(AuthorityMismatch::MappingAmbiguous);
            }
        }
        AuthorityOutcome::Proven(locator.authority)
    }
}

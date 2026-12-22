//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial.rs
//! Test-only engine seeding and blank-engine constructors, split from
//! `src/discovery/engine/initial.rs`.
use super::*;

impl Engine {
    /// Seed one retained scan input holding several scanned
    /// modules under real scan-style pins (multi-view fixtures).
    pub(crate) fn seed_scan_input_for_test_multi(
        &mut self,
        modules: Vec<crate::discovery::scan::ScannedModule>,
    ) {
        let (pins, skipped) = crate::discovery::identity::pin_scanned_objects(
            std::process::id(),
            &modules,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .expect("scan pinning succeeds");
        assert!(skipped.is_empty(), "{skipped:?}");
        self.seed_scan_input_for_test(modules, pins);
    }

    /// Seed one retained scan input (the per-view scan state passes
    /// maintain), for tests of consumers that must read current
    /// scan state rather than the creation-time module snapshot.
    pub(crate) fn seed_scan_input_for_test(
        &mut self,
        modules: Vec<crate::discovery::scan::ScannedModule>,
        pins: PinnedObjects,
    ) {
        let view = modules
            .first()
            .map(|module| module.view)
            .expect("seeded scan input names its view");
        self.view_table.scan_inputs.insert(
            view,
            ScanInput {
                modules,
                pins,
                counters: DiscoveryCounters::default(),
            },
        );
    }

    /// A blank engine for cross-module tests that cannot name the private
    /// constructor: pid scope on the test process, no views, no requests.
    pub(crate) fn empty_for_test() -> Self {
        Self::empty()
    }

    /// Puts a blank engine into module-only mode for cross-module tests
    /// that cannot name the private field.
    pub(crate) fn set_module_only_for_test(&mut self, files: Vec<PathBuf>) {
        self.inputs.module_only = files;
    }
}

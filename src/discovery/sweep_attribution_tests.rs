//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C1b pure-core tests: more processes than the deep-scan cap, many
//! identical callers, and every confirmation and identity hazard.

use super::*;
use crate::discovery::engine::{ScanPreference, select_scan_candidates};
use crate::discovery::proof_stats::{MAX_PROOF_STAT_THREADS, MIN_PARALLEL_BATCH};
use crate::fixture_guard::{DieWithParent as _, RetainCoverageProfile as _};
use scopekit_procfs::maps::Device;
use std::cell::RefCell;
use std::collections::HashMap;
include!("sweep_attribution_tests/part_001.rs");
include!("sweep_attribution_tests/part_002.rs");
include!("sweep_attribution_tests/part_003.rs");
include!("sweep_attribution_tests/part_004.rs");
include!("sweep_attribution_tests/part_005.rs");
include!("sweep_attribution_tests/part_006.rs");
include!("sweep_attribution_tests/part_007.rs");
include!("sweep_attribution_tests/part_008.rs");
include!("sweep_attribution_tests/part_009.rs");
include!("sweep_attribution_tests/part_010.rs");
include!("sweep_attribution_tests/part_011.rs");
include!("sweep_attribution_tests/part_012.rs");

#[test]
fn attribute_pinned_member_matches_direct_attribute_one() {
    // Stage 2b: the demand entry selects candidate keys from the pid's
    // own maps (path or retained-key equality), builds the
    // single-object index, and runs `attribute_one` with empty sets
    // and prove exactly those keys. The entry's outcome must equal a
    // direct `attribute_one` call with the same hand-built index.
    let phase_one = provider_caller();
    let checks = Checks::default();
    let sweep = [(42u32, phase_one.clone())];
    let mut out_entry = SweepAttribution::default();
    let mut probe_entry = Probe::over(&sweep);
    let outcome = attribute_pinned_member(
        &mut out_entry,
        42,
        &phase_one,
        OBJECT,
        "/usr/lib/softhsm/libsofthsm2.so",
        &[key(PROVIDER)],
        &checks,
        &mut probe_entry,
        &mut CaptureWorkBudget::default(),
    );
    assert_eq!(outcome, PinnedMemberOutcome::Attributed);
    let index = KnownKeyIndex::single_object([key(PROVIDER)], OBJECT, &checks);
    let mut out_direct = SweepAttribution::default();
    let mut probe_direct = Probe::over(&sweep);
    attribute_one(
        &mut out_direct,
        42,
        &phase_one,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index,
        &BTreeSet::from([key(PROVIDER)]),
        &mut probe_direct,
        &mut CaptureWorkBudget::default(),
        AttributeGate::PreWork,
    );
    assert_eq!(out_entry.members, out_direct.members);
    assert_eq!(out_entry.losses, out_direct.losses);
    assert_eq!(out_entry.member_losses, out_direct.member_losses);
    assert_eq!(probe_entry.calls, probe_direct.calls);
}

#[test]
fn attribute_pinned_member_reports_path_absent() {
    // Stage 2b: no executable range names the pin (neither by path
    // nor by retained key): nothing probes, nothing files, and the
    // caller maps `PathAbsent` to its unloaded vocabulary.
    let phase_one = idle(None);
    let checks = Checks::default();
    let sweep = [(42u32, phase_one.clone())];
    let mut out = SweepAttribution::default();
    let mut probe = Probe::over(&sweep);
    let outcome = attribute_pinned_member(
        &mut out,
        42,
        &phase_one,
        OBJECT,
        "/usr/lib/softhsm/libsofthsm2.so",
        &[key(PROVIDER)],
        &checks,
        &mut probe,
        &mut CaptureWorkBudget::default(),
    );
    assert_eq!(outcome, PinnedMemberOutcome::PathAbsent);
    assert!(probe.calls.is_empty(), "the probe never runs");
    assert!(out.members.is_empty());
    assert!(!out.member_losses.contains_key(&42));
}

#[test]
fn attribute_pinned_member_files_ineligible_losses() {
    // Stage 2b: the single-object index runs the same per-key
    // checks as the pass build. A non-unique-inode filesystem files
    // `InodeNotUnique`; an unreadable map_files identity files
    // `MapFilesUnavailable`. Either way the range never matches.
    // Mutation: skip either check and the range proves.
    for (checks, loss) in [
        (
            Checks {
                nonunique: BTreeMap::from([(OBJECT, "nfs")]),
                ..Checks::default()
            },
            AttributionLoss::InodeNotUnique,
        ),
        (
            Checks {
                identities: BTreeMap::from([(OBJECT, Err("eacces".to_string()))]),
                ..Checks::default()
            },
            AttributionLoss::MapFilesUnavailable,
        ),
    ] {
        let phase_one = provider_caller();
        let sweep = [(42u32, phase_one.clone())];
        let mut out = SweepAttribution::default();
        let mut probe = Probe::over(&sweep);
        let outcome = attribute_pinned_member(
            &mut out,
            42,
            &phase_one,
            OBJECT,
            "/usr/lib/softhsm/libsofthsm2.so",
            &[key(PROVIDER)],
            &checks,
            &mut probe,
            &mut CaptureWorkBudget::default(),
        );
        assert_eq!(outcome, PinnedMemberOutcome::Attributed);
        assert!(out.members.is_empty(), "nothing matches with {loss:?}");
        assert_eq!(
            out.member_losses.get(&42).map(|(loss, _)| *loss),
            Some(loss),
            "the {loss:?} loss is filed"
        );
    }
}

#[test]
fn attribute_pinned_member_matches_by_key_when_path_differs() {
    // The symlink shape: the same kernel file mapped under a
    // lexically different path still confirms by retained key, and
    // the per-range proof (not the selection) decides the match.
    let mut phase_one = object(0x1000_0000, PROVIDER, "/run/host/provider.so");
    phase_one.extend(object(0x2000_0000, LIBC, "/usr/lib/libc.so.6"));
    let checks = Checks::default();
    let sweep = [(42u32, phase_one.clone())];
    let mut out = SweepAttribution::default();
    let mut probe = Probe::over(&sweep);
    let outcome = attribute_pinned_member(
        &mut out,
        42,
        &phase_one,
        OBJECT,
        "/usr/lib/softhsm/libsofthsm2.so",
        &[key(PROVIDER)],
        &checks,
        &mut probe,
        &mut CaptureWorkBudget::default(),
    );
    assert_eq!(outcome, PinnedMemberOutcome::Attributed);
    assert_eq!(out.members.len(), 1);
    assert_eq!(out.members[0].pid, 42);
    assert!(
        out.members[0]
            .objects
            .iter()
            .any(|matched| matched.object == OBJECT && matched.key == key(PROVIDER)),
        "the key-selected range proves to the required object"
    );
}

#[path = "d4_ext4_cells.rs"]
mod d4_ext4_cells;
#[path = "d4_overlay_cells.rs"]
mod d4_overlay_cells;
#[path = "d4_population_cells.rs"]
mod d4_population_cells;
#[path = "d4_zombie_cells.rs"]
mod d4_zombie_cells;

/// A program of another container shows the file under a key and a path of its
/// own, and it is found by them all the same.
#[test]
fn a_program_is_found_under_any_key_of_the_file() {
    let phase_one = provider_caller();
    let checks = Checks::default();
    let sweep = [(42u32, phase_one.clone())];
    for (keys, found) in [
        (vec![key(7_999), key(PROVIDER)], true),
        (vec![key(7_999)], false),
    ] {
        let outcome = attribute_pinned_member(
            &mut SweepAttribution::default(),
            42,
            &phase_one,
            OBJECT,
            "/another/container/libsofthsm2.so",
            &keys,
            &checks,
            &mut Probe::over(&sweep),
            &mut CaptureWorkBudget::default(),
        );
        assert_eq!(outcome == PinnedMemberOutcome::Attributed, found);
        assert_eq!(outcome == PinnedMemberOutcome::PathAbsent, !found);
    }
}

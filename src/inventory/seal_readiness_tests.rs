//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

//! The seal-readiness line (T6): the startup notes one stderr
//! line when the semantic lane seals, so users and scripts know
//! from when newly started programs are covered. The scripted
//! startups drive the real match arms without manifests or BPF.
use super::promotion_driver_tests::{WindDownIo, joint_lane, wind_down_lane};
use super::*;
use crate::discovery::engine::inventory_coordinator::semantics::{
    AttestedSubset, SubsetPreparation,
};
use crate::inventory_semantics::SemanticRefusal;

/// The exact seal line, pinned as a literal: the wording is the
/// contract with users and scripts, independent of the builder.
const SEAL_LINE: &str = "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: recorded only with --key-operations)";
/// The sealed-journal-lane variant: key operations are recorded.
const SEAL_LINE_KEY_OPERATIONS: &str = "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: recorded)";
/// The refused-request variant: the flag was passed but the journal
/// start refused, so the sealed ordinary lane records no key ops.
const SEAL_LINE_KEY_OPERATIONS_REFUSED: &str = "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: unavailable)";

/// Scripts for one deferred scan-seal attempt whose live starts
/// all refuse: the journal start and the ordinary retry each mint
/// the subset pair and refuse, then the fallback shell mints once.
fn refused_attempt_preparations() -> Vec<SubsetPreparation> {
    (0..5).map(|_| some_preparation()).collect()
}

/// DEMO-4 regression (fedora cr-late-3/cr-first-1, 2026-11-05),
/// driven through the real `ClassicDriver` attempt: the scan
/// subset minted but the live start refused (a transient
/// multi-provider moment on a busy host). The startup-failed
/// shell must not seat and must keep the pending flag, so the
/// next pass retries; that retry seals, seats the lane, clears
/// the flag and discloses the scan-derived provenance once.
#[test]
fn deferred_scan_seal_refused_start_keeps_pending_then_seats_on_retry() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    seal_startup_test::with_start_queue(
        refused_attempt_preparations(),
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
        ],
        || driver.attempt_deferred_scan_seal(Scope::from(scope)),
    );
    assert!(
        driver.semantic.is_none(),
        "a startup-failed shell never seats"
    );
    assert!(
        driver.scan_seal_pending,
        "a refused start keeps the seal pending for the next pass"
    );
    assert!(take_sealed_for_test().is_empty(), "no seal line yet");

    seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || driver.attempt_deferred_scan_seal(Scope::from(scope)),
    );
    assert!(
        driver.semantic.as_ref().is_some_and(|lane| lane.is_live()),
        "the retry seats the sealed live lane"
    );
    assert!(!driver.scan_seal_pending, "a seated lane clears the flag");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the retry notes the seal line once"
    );
    assert_eq!(
        gaps_for_subject(&mut *driver.coordinator, "semantic subset scan-derived").len(),
        1,
        "the seated scan-derived lane discloses its provenance once"
    );
}

/// A persistently refused start retries every pass; its refusal
/// lines reach the operator through the display (never raw stderr
/// beside the dashboard), each distinct text once per run, and past
/// the distinct-line cap one notice replaces the rest. The settle's
/// waiting line goes through the display too.
#[test]
fn deferred_scan_seal_prints_each_refusal_once_through_the_display() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let _ = take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    seal_startup_test::with_peek(
        vec![Some(BTreeSet::from([PinnedObjectId(0)]))],
        vec![],
        None,
        || driver.attempt_deferred_scan_seal(Scope::from(scope)),
    );
    let waiting = take_warned_for_test();
    assert_eq!(
        waiting.len(),
        1,
        "one held pass, one waiting line: {waiting:?}"
    );
    assert!(
        waiting[0].starts_with("p11scope: key tracking: waiting for stable scans 1/8"),
        "{waiting:?}"
    );
    for texts in [
        ["refused A", "refused B"],
        ["refused A", "refused B"],
        ["refused A", "refused C"],
    ] {
        seal_startup_test::with_start_queue(
            refused_attempt_preparations(),
            vec![
                Err(SemanticRefusal::Unavailable),
                Err(SemanticRefusal::Unavailable),
            ],
            || {
                for text in texts {
                    seal_startup_test::queue_start_hook(Box::new(move || {
                        crate::inventory_semantics::emit_start_refused_line(text.into());
                    }));
                }
                driver.attempt_deferred_scan_seal(Scope::from(scope));
            },
        );
        assert!(
            driver.semantic.is_none() && driver.scan_seal_pending,
            "still refused"
        );
    }
    let refused: Vec<String> = take_warned_for_test()
        .into_iter()
        .filter(|line| line.starts_with("refused "))
        .collect();
    assert_eq!(refused, ["refused A", "refused B", "refused C"]);
    // Past the cap: one notice, then nothing for further new texts.
    while driver.scan_seal_settle.refused_lines.len() < super::SCAN_SEAL_REFUSED_LINES_MAX {
        let n = driver.scan_seal_settle.refused_lines.len();
        driver
            .scan_seal_settle
            .refused_lines
            .insert(format!("filler {n}"));
    }
    driver.warn_start_refused_once("refused D".into());
    driver.warn_start_refused_once("refused E".into());
    driver.warn_start_refused_once("refused A".into());
    assert_eq!(
        take_warned_for_test(),
        vec![
            "p11scope: further distinct start refusals are not printed; each refusal is \
                 still recorded as a gap"
                .to_string()
        ]
    );
}

/// DEMO-4 regression (v0.6.0 F1): a pre-existing provider lets the
/// first scan mint succeed while the browser's provider is still
/// arriving. Seating at once excludes the browser forever
/// (`bootstrap_unavailable`, zero rows). The seal settles: it
/// seats only after the minted provider set holds still, over
/// the grown set, and discloses the wait.
#[test]
fn deferred_scan_seal_settles_over_newcomer_provider_before_seating() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let two: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0), PinnedObjectId(1)]);
    // Per provider (owner 2026-12-05): provider 0 stays for the 8
    // peeks while the newcomer, present when the seal opens, is
    // waited for one more peek; then the whole set has held for 8
    // and the seat takes both (the floor admits exactly that set).
    let mut peeks = vec![Some(one)];
    peeks.extend(std::iter::repeat_n(
        Some(two),
        super::SCAN_SEAL_STABLE_PEEKS as usize,
    ));
    let attempts = peeks.len();
    seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for n in 1..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.semantic.is_none(), "attempt {n} still settles");
                assert!(driver.scan_seal_pending, "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.semantic.as_ref().is_some_and(|lane| lane.is_live()),
        "the stayed provider seats over the grown set"
    );
    assert!(!driver.scan_seal_pending, "a seated lane clears the flag");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the seating notes the seal line once"
    );
    assert_eq!(
        gaps_for_subject(&mut *driver.coordinator, "semantic subset scan-derived").len(),
        1,
        "the seated scan-derived lane discloses its provenance once"
    );
    let settled = gaps_for_subject(&mut *driver.coordinator, "scan seal settled");
    assert_eq!(
        settled.len(),
        1,
        "the grown set discloses its settle: {settled:?}"
    );
    assert_eq!(
        settled[0].1, "the scan seal waited 8 passes for the provider set to settle",
        "the settle names its wait"
    );
    assert_eq!(
        driver.scan_seal_settle.admitted,
        Some(
            [PinnedObjectId(0), PinnedObjectId(1)]
                .into_iter()
                .map(super::ScanSealProvider::Scripted)
                .collect()
        ),
        "the floor admits exactly the settled set, the newcomer included"
    );
    assert!(
        gaps_for_subject(&mut *driver.coordinator, super::SCAN_SEAL_PENDING_SUBJECT).is_empty(),
        "nothing is pending"
    );
}

/// Per provider (owner 2026-12-05): a newcomer does not restart the
/// run of a provider that stayed. Seven peeks of provider 0, then a
/// short-lived newcomer beside it: the seal opens on the eighth peek
/// and waits for the newcomer, which leaves on the ninth, so the
/// ninth attempt seats over provider 0 alone. Before, any newcomer
/// restarted one whole-set run and a churning desktop never seated.
#[test]
fn deferred_scan_seal_newcomer_does_not_restart_a_stayed_provider() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let two: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0), PinnedObjectId(1)]);
    let mut peeks = vec![Some(one.clone()); super::SCAN_SEAL_STABLE_PEEKS as usize - 1];
    peeks.push(Some(two));
    peeks.push(Some(one));
    let attempts = peeks.len();
    seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for n in 1..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.semantic.is_none(), "attempt {n} still settles");
                assert!(driver.scan_seal_pending, "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.semantic.as_ref().is_some_and(|lane| lane.is_live()),
        "the stayed provider seats once the newcomer left"
    );
    assert!(!driver.scan_seal_pending, "a seated lane clears the flag");
    let settled = gaps_for_subject(&mut *driver.coordinator, "scan seal settled");
    assert_eq!(
        settled.len(),
        1,
        "the changed set discloses its settle: {settled:?}"
    );
    assert_eq!(
        driver.scan_seal_settle.admitted,
        Some(BTreeSet::from([super::ScanSealProvider::Scripted(
            PinnedObjectId(0)
        )])),
        "only the stayed provider is admitted"
    );
}

/// The owner's busy desktop (2026-12-05): Firefox's provider stays
/// while unrelated providers (test fixtures, short tools) arrive and
/// leave on every scan. The seal opens on the eighth peek, waits one
/// peek for the copy present then, and seats on the ninth over the
/// stayed provider ALONE: no churn copy is admitted (so none is
/// pinned), and the copy present at the seat is named pending.
#[test]
fn deferred_scan_seal_stayed_provider_seats_through_unrelated_churn() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let peeks: Vec<_> = (0..=super::SCAN_SEAL_STABLE_PEEKS)
        .map(|n| Some(BTreeSet::from([PinnedObjectId(0), PinnedObjectId(100 + n)])))
        .collect();
    let attempts = peeks.len();
    seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok({
            let mut lane = joint_lane(WindDownIo::completing(), false);
            lane.set_test_joint_linked(true);
            lane
        })),
        || {
            for n in 1..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.semantic.is_none(), "attempt {n} still settles");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.semantic.as_ref().is_some_and(|lane| lane.is_live()),
        "the stayed provider seats through unrelated churn"
    );
    assert!(!driver.scan_seal_pending, "a seated lane clears the flag");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the seating notes the seal line once"
    );
    assert_eq!(
        driver.scan_seal_settle.admitted,
        Some(BTreeSet::from([super::ScanSealProvider::Scripted(
            PinnedObjectId(0)
        )])),
        "no churn copy is admitted"
    );
    let pending = gaps_for_subject(&mut *driver.coordinator, super::SCAN_SEAL_PENDING_SUBJECT);
    assert_eq!(
        pending,
        vec![(
            super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
            super::scan_seal_pending_reason("/scripted/108.so")
        )],
        "the copy present at the seat is named pending, exactly once"
    );
}

/// The settle-to-mint handoff and post-seat pending coverage: the
/// stayed provider seats through churn; both start mints read the
/// coordinator admission of exactly the stayed provider's key; a
/// provider that arrives after the seat and leaves before the end is
/// still named pending (once), and a provider seen at the seat is not
/// named twice.
#[test]
fn deferred_scan_seal_hands_admission_to_the_mint_and_names_late_providers() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::{PinnedContentKey, PinnedObjectId};
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let mut peeks: Vec<_> = (0..=super::SCAN_SEAL_STABLE_PEEKS)
        .map(|n| Some(BTreeSet::from([PinnedObjectId(0), PinnedObjectId(100 + n)])))
        .collect();
    let settle_attempts = peeks.len();
    // After the seat: a late provider arrives, then leaves again;
    // the terminal peek sees only the stayed provider.
    peeks.push(Some(BTreeSet::from([
        PinnedObjectId(0),
        PinnedObjectId(200),
    ])));
    peeks.push(Some(BTreeSet::from([PinnedObjectId(0)])));
    peeks.push(Some(BTreeSet::from([PinnedObjectId(0)])));
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    let admissions = seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(lane)),
        || {
            for _ in 0..settle_attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
            }
            let admissions = seal_startup_test::take_prepare_admissions();
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            // The visitor came and went between passes: named by the
            // passes themselves, before any terminal snapshot.
            assert!(
                gaps_for_subject(&mut *driver.coordinator, super::SCAN_SEAL_PENDING_SUBJECT)
                    .contains(&(
                        super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
                        super::scan_seal_pending_reason("/scripted/200.so")
                    )),
                "the post-seat pass names the visitor"
            );
            // Sightings past the named cap surface once, at the end.
            driver.scan_seal_settle.pending_unnamed = 2;
            assert!(driver.disclose_terminal_scan_seal_pending());
            admissions
        },
    );
    assert!(driver.semantic.is_some(), "the stayed provider seats");
    let stayed = BTreeSet::from([PinnedContentKey::for_test(0, "scripted")]);
    assert_eq!(
        admissions,
        vec![Some(stayed.clone()), Some(stayed)],
        "both start mints read exactly the stayed provider's admission"
    );
    assert_eq!(
        driver.coordinator.scan_mint_admission_for_test(),
        None,
        "the restriction lifts after the start"
    );
    let pending = gaps_for_subject(&mut *driver.coordinator, super::SCAN_SEAL_PENDING_SUBJECT);
    assert_eq!(
        pending,
        vec![
            (
                super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
                super::scan_seal_pending_reason("/scripted/108.so")
            ),
            (
                super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
                super::scan_seal_pending_reason("/scripted/200.so")
            ),
            (
                super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
                super::scan_seal_pending_unnamed_reason(2)
            ),
        ],
        "the seat-time copy and the post-seat visitor are each named once, then the count"
    );
}

/// Real scan sources for the seal twins below: each fixture's module
/// over the union pins.
fn real_scan_modules(
    fixtures: &[&crate::attach::inventory_semantics_tests::ProviderFixture],
) -> (
    Vec<crate::discovery::identity::ReconciledModule>,
    crate::discovery::identity::PinnedObjects,
) {
    let mut pins = fixtures[0].pins.clone();
    for fixture in &fixtures[1..] {
        assert!(pins.absorb(fixture.pins.clone()).is_empty());
    }
    let modules = fixtures
        .iter()
        .map(|fixture| {
            let mut module =
                crate::attach::inventory_semantics_tests::sole_complete_source(fixture);
            let object = pins
                .id_for_path(&fixture.manifest.module_path)
                .expect("pinned in the union");
            module.object = object;
            module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
            module
        })
        .collect();
    (modules, pins)
}

/// The whole admission chain over real providers, no scripted peek or
/// mint: settle peeks read the coordinator's real scan mint
/// (production content keys), the driver hands the stayed provider's
/// key to both start mints and lifts it after, and the start's attach
/// subset pins only that provider, so deleting the unadmitted copy
/// that was in the scan at the start leaves the start's pins
/// unchanged (a whole-set start would see the deletion and refuse).
/// After the seat, a copy that comes and goes and one present only at
/// the end are each named pending, the latter by the real terminal
/// disclosures.
#[test]
fn deferred_scan_seal_real_mint_pins_only_the_stayed_provider() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::attach::inventory_semantics_tests::ProviderFixture;
    use std::collections::BTreeSet;
    let stayed = ProviderFixture::new();
    let early = ProviderFixture::new();
    let late = ProviderFixture::new();
    let visitor = ProviderFixture::new();
    let last = ProviderFixture::new();
    let (modules, pins) = real_scan_modules(&[&stayed, &early, &late, &visitor, &last]);
    let only = |indices: &[usize]| {
        (
            indices
                .iter()
                .map(|&i| modules[i].clone())
                .collect::<Vec<_>>(),
            pins.clone(),
        )
    };
    let stayed_key = pins.content_key(modules[0].object).expect("a digest");
    let path_of = |i: usize| {
        pins.summary(modules[i].object)
            .expect("pinned")
            .path
            .to_string()
    };
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    let (admissions, start_pins) =
        seal_startup_test::with_peek(Vec::new(), Vec::new(), Some(Ok(lane)), || {
            for pass in 1..super::SCAN_SEAL_STABLE_PEEKS {
                driver
                    .coordinator
                    .set_scan_mint_sources_for_test(only(&[0]));
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.semantic.is_none(), "pass {pass} settles");
            }
            // The stayed provider reaches the window beside a younger
            // copy: the seal waits for it.
            driver
                .coordinator
                .set_scan_mint_sources_for_test(only(&[0, 1]));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.semantic.is_none(), "the younger copy is waited for");
            // It left; a later copy arrived and is in this pass's scan.
            driver
                .coordinator
                .set_scan_mint_sources_for_test(only(&[0, 2]));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.semantic.is_some(), "the stayed provider seats");
            (
                seal_startup_test::take_prepare_admissions(),
                seal_startup_test::take_start_pins(),
            )
        });
    let stayed_only = BTreeSet::from([stayed_key]);
    assert_eq!(
        admissions,
        vec![Some(stayed_only.clone()), Some(stayed_only)],
        "both real start mints read exactly the stayed provider's content key"
    );
    assert_eq!(
        driver.coordinator.scan_mint_admission_for_test(),
        None,
        "the restriction lifts after the start"
    );
    let [start] = start_pins.as_slice() else {
        panic!("one start: {}", start_pins.len());
    };
    assert_eq!(
        start.pinned().map(|summary| summary.id).collect::<Vec<_>>(),
        vec![modules[0].object],
        "the start pins only the stayed provider"
    );
    std::fs::remove_file(&late.manifest.module_path).unwrap();
    assert_eq!(
        start.check_unchanged(),
        Ok(true),
        "deleting the unadmitted copy leaves the start's pins unchanged"
    );
    assert_eq!(
        pins.check_unchanged(),
        Ok(false),
        "the whole scan set sees the deletion"
    );
    // The start mint's split-off pins own opened files: they reach
    // the reclaim worker as one handoff, never dropped inline.
    let handoffs = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        let counts = coordinator.reclaim_counts();
        counts.handed + counts.held as u64
    };
    driver
        .coordinator
        .set_scan_mint_sources_for_test(only(&[0]));
    let before = handoffs(&*driver.coordinator);
    let preparation = driver.coordinator.prepare_scan_semantic_subset();
    assert_eq!(
        preparation
            .subset
            .as_ref()
            .map(|subset| subset.pins().pinned().count()),
        Some(1),
        "the unrestricted start keeps only its provider's pin"
    );
    assert_eq!(
        handoffs(&*driver.coordinator),
        before + 1,
        "the split-off pins are handed to the reclaim"
    );
    drop(preparation);
    // After the seat: a copy comes and goes; one is there only at
    // the end, named by the real terminal disclosures.
    driver
        .coordinator
        .set_scan_mint_sources_for_test(only(&[0, 3]));
    driver.attempt_deferred_scan_seal(Scope::from(scope));
    driver
        .coordinator
        .set_scan_mint_sources_for_test(only(&[0]));
    driver.attempt_deferred_scan_seal(Scope::from(scope));
    driver
        .coordinator
        .set_scan_mint_sources_for_test(only(&[0, 4]));
    driver.commit_scan_terminal_disclosures(false);
    let mut pending = gaps_for_subject(&mut *driver.coordinator, super::SCAN_SEAL_PENDING_SUBJECT);
    pending.sort();
    let mut want = [2, 3, 4]
        .into_iter()
        .map(|i| {
            (
                super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
                super::scan_seal_pending_reason(&path_of(i)),
            )
        })
        .collect::<Vec<_>>();
    want.sort();
    assert_eq!(
        pending, want,
        "the copy at the seat, the post-seat visitor and the end-only copy, once each"
    );
}

/// A completed scan that finds no provider is an empty settle peek
/// through the production absorb path: the provider that left
/// restarts its streak and never seats on the scan it was absent
/// from (a stale stash would count it as still present), and it
/// seats only after eight fresh scans once it is back.
#[test]
fn deferred_scan_seal_empty_scan_restarts_the_streak() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::attach::inventory_semantics_tests::ProviderFixture;
    let provider = ProviderFixture::new();
    let (modules, pins) = real_scan_modules(&[&provider]);
    let sources = || (modules.clone(), pins.clone());
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    driver.coordinator.note_scan_mint_requested();
    let scope = InspectScope::Pid(std::process::id());
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    seal_startup_test::with_peek(Vec::new(), Vec::new(), Some(Ok(lane)), || {
        for pass in 1..super::SCAN_SEAL_STABLE_PEEKS {
            driver.coordinator.set_scan_mint_sources_for_test(sources());
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.semantic.is_none(), "pass {pass} settles");
        }
        assert!(!driver.coordinator.scan_mint_scan_is_empty());
        // The provider left: this pass's completed scan found none.
        driver.coordinator.absorb_empty_scan_for_test();
        assert!(driver.coordinator.scan_mint_scan_is_empty());
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert!(
            driver.semantic.is_none(),
            "the empty scan never seats the provider that left"
        );
        // It is back: its streak restarts at one.
        for pass in 1..super::SCAN_SEAL_STABLE_PEEKS {
            driver.coordinator.set_scan_mint_sources_for_test(sources());
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.semantic.is_none(), "return pass {pass} settles");
        }
        driver.coordinator.set_scan_mint_sources_for_test(sources());
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert!(driver.semantic.is_some(), "eight fresh scans seat it");
    });
}

/// The settle peek's three outcomes from the production stash: a
/// fresh scan with the provider mints it; the same stash again (no
/// new scan: the pass's scan failed or never reached the absorb) is
/// `NoNewScan`, never a second sighting; a fresh scan that reconciled
/// no provider mints no subset (a failed peek), never an empty set
/// and never the older scan.
#[test]
fn scan_seal_peek_counts_each_stashed_scan_once_and_an_empty_scan_as_failed() {
    use crate::attach::inventory_semantics_tests::ProviderFixture;
    let provider = ProviderFixture::new();
    let (modules, pins) = real_scan_modules(&[&provider]);
    let mut coordinator = coordinator();
    coordinator.note_scan_mint_requested();
    assert!(
        matches!(
            super::scan_seal_peek_sets(&mut coordinator),
            super::ScanSealPeek::NoNewScan
        ),
        "nothing stashed yet"
    );
    coordinator.set_scan_mint_sources_for_test((modules, pins));
    match super::scan_seal_peek_sets(&mut coordinator) {
        super::ScanSealPeek::Scan(Some(paths)) => assert_eq!(paths.len(), 1, "{paths:?}"),
        other => panic!("a fresh scan with the provider mints it: {other:?}"),
    }
    assert!(
        matches!(
            super::scan_seal_peek_sets(&mut coordinator),
            super::ScanSealPeek::NoNewScan
        ),
        "the same stash never counts twice"
    );
    coordinator.absorb_empty_scan_for_test();
    assert!(
        matches!(
            super::scan_seal_peek_sets(&mut coordinator),
            super::ScanSealPeek::Scan(None)
        ),
        "an empty scan is a failed peek"
    );
}

/// Passes whose scans failed leave the older stash in place: the
/// settle holds on them, so a provider that left while every later
/// scan failed never reaches the seat on the older scan's evidence.
/// A fresh scan counts again.
#[test]
fn deferred_scan_seal_pass_without_a_new_scan_never_recounts_the_older_scan() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::attach::inventory_semantics_tests::ProviderFixture;
    let provider = ProviderFixture::new();
    let (modules, pins) = real_scan_modules(&[&provider]);
    let sources = || (modules.clone(), pins.clone());
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    driver.coordinator.note_scan_mint_requested();
    let scope = InspectScope::Pid(std::process::id());
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    seal_startup_test::with_peek(Vec::new(), Vec::new(), Some(Ok(lane)), || {
        for pass in 1..super::SCAN_SEAL_STABLE_PEEKS {
            driver.coordinator.set_scan_mint_sources_for_test(sources());
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.semantic.is_none(), "pass {pass} settles");
        }
        for pass in 0..super::SCAN_SEAL_STABLE_PEEKS {
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(
                driver.semantic.is_none(),
                "failed-scan pass {pass} never seats on the older scan"
            );
        }
        assert_eq!(
            driver.scan_seal_settle.longest(),
            super::SCAN_SEAL_STABLE_PEEKS - 1,
            "passes without a new scan neither count nor break a streak"
        );
        driver.coordinator.set_scan_mint_sources_for_test(sources());
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert!(
            driver.semantic.is_some(),
            "the eighth scanned sighting seats"
        );
    });
}

/// Post-seat twin: past the named cap every scanned sighting of an
/// unadmitted provider counts once, and a seated pass without a new
/// scan never re-counts the older scan into the aggregate.
#[test]
fn post_seat_pass_without_a_new_scan_never_recounts_a_sighting_past_the_cap() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::attach::inventory_semantics_tests::ProviderFixture;
    use crate::discovery::identity::PinnedObjectId;
    let admitted = ProviderFixture::new();
    let newcomer = ProviderFixture::new();
    let (modules, pins) = real_scan_modules(&[&admitted, &newcomer]);
    let sources = |indices: &[usize]| {
        (
            indices
                .iter()
                .map(|&i| modules[i].clone())
                .collect::<Vec<_>>(),
            pins.clone(),
        )
    };
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    driver.coordinator.note_scan_mint_requested();
    let scope = InspectScope::Pid(std::process::id());
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    seal_startup_test::with_peek(Vec::new(), Vec::new(), Some(Ok(lane)), || {
        for _ in 0..super::SCAN_SEAL_STABLE_PEEKS {
            driver
                .coordinator
                .set_scan_mint_sources_for_test(sources(&[0]));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        }
        assert!(driver.semantic.is_some(), "the admitted provider seats");
        assert!(driver.scan_seal_pending_applies());
        // Fill the named cap with providers already disclosed.
        driver.scan_seal_settle.pending_noted = (0..super::SCAN_SEAL_PENDING_NAMED_MAX as u32)
            .map(|id| super::ScanSealProvider::Scripted(PinnedObjectId(u32::MAX - id)))
            .collect();
        driver
            .coordinator
            .set_scan_mint_sources_for_test(sources(&[0, 1]));
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert_eq!(
            driver.scan_seal_settle.pending_unnamed, 1,
            "a scanned sighting past the cap counts"
        );
        for pass in 0..3 {
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(
                !driver.disclose_post_seat_scan_seal_pending(),
                "pass {pass} without a new scan discloses nothing"
            );
            assert_eq!(
                driver.scan_seal_settle.pending_unnamed, 1,
                "pass {pass} without a new scan never re-counts the older scan"
            );
        }
        driver
            .coordinator
            .set_scan_mint_sources_for_test(sources(&[0, 1]));
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert_eq!(
            driver.scan_seal_settle.pending_unnamed, 2,
            "the next scanned sighting counts once"
        );
        assert_eq!(
            driver.scan_seal_settle.pending_noted.len(),
            super::SCAN_SEAL_PENDING_NAMED_MAX,
            "past the cap nothing more is named"
        );
    });
}

/// Plumbing twin for the defensive missing-provider disclosure: an
/// admitted provider absent from the start mint is named at the
/// seat ("changed before per-key tracking started"), never narrowed
/// out silently; the other admitted provider seats. Production
/// peeks and mints read one stashed scan, so the test swaps the
/// stash through a mint hook; it is not the in-place file-change
/// race, which refuses the start through the pin check instead.
#[test]
fn deferred_scan_seal_names_an_admitted_provider_changed_before_the_mint() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::attach::inventory_semantics_tests::ProviderFixture;
    let first = ProviderFixture::new();
    let second = ProviderFixture::new();
    let replaced = ProviderFixture::new();
    let (modules, pins) = real_scan_modules(&[&first, &second, &replaced]);
    let sources = |indices: &[usize]| {
        (
            indices
                .iter()
                .map(|&i| modules[i].clone())
                .collect::<Vec<_>>(),
            pins.clone(),
        )
    };
    let second_path = pins
        .summary(modules[1].object)
        .expect("pinned")
        .path
        .to_string();
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    let start_pins = seal_startup_test::with_peek(Vec::new(), Vec::new(), Some(Ok(lane)), || {
        // The second provider's file is replaced just before the
        // start mint reads the scan.
        let replaced_scan = sources(&[0, 2]);
        seal_startup_test::queue_mint_hook(Box::new(move |coordinator| {
            coordinator.set_scan_mint_sources_for_test(replaced_scan);
        }));
        for _ in 0..super::SCAN_SEAL_STABLE_PEEKS {
            driver
                .coordinator
                .set_scan_mint_sources_for_test(sources(&[0, 1]));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        }
        seal_startup_test::take_start_pins()
    });
    assert!(
        driver.semantic.is_some(),
        "the unchanged admitted provider seats"
    );
    let [start] = start_pins.as_slice() else {
        panic!("one start: {}", start_pins.len());
    };
    assert_eq!(
        start.pinned().map(|summary| summary.id).collect::<Vec<_>>(),
        vec![modules[0].object]
    );
    assert_eq!(
        gaps_for_subject(&mut *driver.coordinator, super::SCAN_SEAL_PENDING_SUBJECT),
        vec![(
            super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
            super::scan_seal_changed_before_start_reason(&second_path)
        )],
        "the changed admitted provider is named at the seat, once"
    );
    // A later sighting under its old identity is not named again.
    driver
        .coordinator
        .set_scan_mint_sources_for_test(sources(&[0, 1]));
    driver.attempt_deferred_scan_seal(Scope::from(scope));
    assert_eq!(
        gaps_for_subject(&mut *driver.coordinator, super::SCAN_SEAL_PENDING_SUBJECT).len(),
        1,
        "nothing is named twice"
    );
}

/// Twin: when only the ordinary lane seats (its journal start was
/// refused, so no key is tracked for any provider), no pending row
/// claims per-key tracking started; the providers its stayed-only
/// start left out are still named, in the ordinary lane's wording,
/// at the seat, on later passes and at the end.
#[test]
fn deferred_scan_seal_ordinary_lane_names_left_out_providers_in_its_own_wording() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let mut peeks: Vec<_> = (0..=super::SCAN_SEAL_STABLE_PEEKS)
        .map(|n| Some(BTreeSet::from([PinnedObjectId(0), PinnedObjectId(100 + n)])))
        .collect();
    peeks.push(Some(BTreeSet::from([
        PinnedObjectId(0),
        PinnedObjectId(200),
    ])));
    let attempts = peeks.len();
    peeks.push(Some(BTreeSet::from([
        PinnedObjectId(0),
        PinnedObjectId(300),
    ])));
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(false);
    seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(lane)),
        || {
            for _ in 0..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
            }
            assert!(driver.disclose_terminal_scan_seal_pending());
        },
    );
    assert!(driver.semantic.is_some(), "the ordinary lane seats");
    assert_eq!(
        driver.scan_seal_settle.seated,
        super::SeatedLane::Ordinary,
        "no key is tracked"
    );
    assert!(
        gaps_for_subject(&mut *driver.coordinator, super::SCAN_SEAL_PENDING_SUBJECT).is_empty(),
        "no pending row claims per-key tracking started"
    );
    // Twin: the ordinary lane still names, in its own wording, every
    // provider it left out (the start covered only the stayed set).
    let named = gaps_for_subject(
        &mut *driver.coordinator,
        super::SCAN_SEAL_ORDINARY_PENDING_SUBJECT,
    );
    let expected: Vec<(String, String)> = [108, 200, 300]
        .iter()
        .map(|id| {
            (
                super::SCAN_SEAL_ORDINARY_PENDING_SUBJECT.to_string(),
                super::scan_seal_ordinary_pending_reason(&format!("/scripted/{id}.so")),
            )
        })
        .collect();
    assert_eq!(
        named, expected,
        "at the seat, on a later pass and at the end"
    );
}

/// Pending state is bounded: past the named cap, sightings are
/// counted, never named, and the count is taken once.
#[test]
fn scan_seal_pending_names_are_capped_and_counted() {
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    let mut settle = ScanSealSettle {
        admitted: Some(BTreeSet::from([super::ScanSealProvider::Scripted(
            PinnedObjectId(0),
        )])),
        ..ScanSealSettle::default()
    };
    let total = super::SCAN_SEAL_PENDING_NAMED_MAX as u32 + 3;
    let present: BTreeSet<_> = (0..=total)
        .map(|id| super::ScanSealProvider::Scripted(PinnedObjectId(id)))
        .collect();
    settle.note_paths(
        &present
            .iter()
            .map(|id| (id.clone(), format!("{id:?}")))
            .collect(),
    );
    let named = settle.take_pending(&present);
    assert_eq!(named.len(), super::SCAN_SEAL_PENDING_NAMED_MAX);
    assert_eq!(
        settle.pending_noted.len(),
        super::SCAN_SEAL_PENDING_NAMED_MAX
    );
    assert_eq!(settle.take_pending_unnamed(), 3);
    assert_eq!(settle.take_pending_unnamed(), 0, "taken once");
    assert!(settle.take_pending(&present).is_empty());
    assert_eq!(
        settle.take_pending_unnamed(),
        3,
        "a later pass counts its sightings"
    );
    assert_eq!(
        super::scan_seal_pending_unnamed_reason(3),
        "3 further scan sightings of providers that arrived after the seal (only the first \
             256 providers are named); broad inventory still records their calls, mechanisms and \
             API results where it covers them"
    );
    assert_eq!(
        super::SeatedLane::KeyTracking.pending_subject(),
        "key tracking pending"
    );
    assert_eq!(
        super::SeatedLane::Ordinary.pending_subject(),
        "semantic lane pending"
    );
    assert_eq!(
        super::SeatedLane::Ordinary.unnamed_reason(3),
        "3 further scan sightings of providers that arrived after the semantic lane started \
             (only the first 256 providers are named); broad inventory still records their \
             calls, mechanisms and API results where it covers them"
    );
    assert_eq!(
        super::SeatedLane::Ordinary.pending_reason("/p.so"),
        "/p.so: arrived after the semantic lane started (no instance semantics for it in this \
             run); broad inventory still records its calls, mechanisms and API results where it \
             covers them"
    );
    assert_eq!(
        super::SeatedLane::Ordinary.changed_reason("/p.so"),
        "/p.so: changed before the semantic lane started (no instance semantics for it in \
             this run); broad inventory still records its calls, mechanisms and API results \
             where it covers them"
    );
    assert_eq!(
        super::SeatedLane::KeyTracking.changed_reason("/p.so"),
        "/p.so: changed before per-key tracking started (not tracked in this run); broad \
             inventory still records its calls, mechanisms and API results where it covers them"
    );
}

/// Twin: churn alone (no provider stays for eight peeks) keeps the
/// seal held, and the terminal reason names the longest stay.
#[test]
fn deferred_scan_seal_churn_without_a_stayed_provider_holds() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    // Each provider stays two peeks, then leaves.
    let peeks: Vec<_> = (0..super::SCAN_SEAL_STABLE_PEEKS * 2)
        .map(|n| {
            Some(BTreeSet::from([
                PinnedObjectId(n / 2),
                PinnedObjectId(1000 + n.div_ceil(2)),
            ]))
        })
        .collect();
    let attempts = peeks.len();
    seal_startup_test::with_peek(peeks, Vec::new(), None, || {
        for _ in 0..attempts {
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        }
    });
    assert!(
        driver.semantic.is_none(),
        "no provider stayed, nothing seats"
    );
    assert!(driver.scan_seal_pending, "the seal stays pending");
    let passes = driver.coordinator.passes();
    assert!(driver.disclose_unseated_scan_seal());
    let gaps = gaps_for_subject(&mut *driver.coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "exactly one terminal gap: {gaps:?}");
    assert_eq!(gaps[0].1, super::unseated_scan_seal_reason(passes, 2));
}

/// The settle's failed-peek arm (a failed mint or a scan that
/// reconciled no provider) restarts every streak and admits nothing
/// it remembered: the provider seen before it needs eight fresh
/// sightings again, and the start it asks for mints only the current
/// scan. The success arm drops a provider absent from one scan.
#[test]
fn scan_seal_settle_failed_peek_never_keeps_a_stale_provider() {
    use super::{ScanSealAdmission, ScanSealSettle, SettleStep};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    let set = |ids: &[u32]| {
        Some(
            ids.iter()
                .map(|id| super::ScanSealProvider::Scripted(PinnedObjectId(*id)))
                .collect::<BTreeSet<_>>(),
        )
    };
    let mut settle = ScanSealSettle::default();
    for _ in 1..super::SCAN_SEAL_STABLE_PEEKS {
        assert!(matches!(settle.observe(set(&[0])), SettleStep::Wait(_)));
    }
    // Provider 0 stays; the newcomer 1 is waited for.
    assert!(matches!(settle.observe(set(&[0, 1])), SettleStep::Wait(_)));
    assert_eq!(settle.settling, set(&[1]));
    assert_eq!(
        settle.observe(None),
        SettleStep::Start(ScanSealAdmission::All),
        "a failed peek asks for the ordinary start over the current scan"
    );
    assert_eq!(settle.longest(), 0, "every streak restarts");
    assert_eq!(settle.admitted, None, "nothing remembered is admitted");
    assert!(
        settle.settling.is_none(),
        "no settling set survives the failure"
    );
    for _ in 1..super::SCAN_SEAL_STABLE_PEEKS {
        assert!(
            matches!(settle.observe(set(&[0])), SettleStep::Wait(_)),
            "the provider seen before the failure starts over"
        );
    }
    assert_eq!(
        settle.observe(set(&[0])),
        SettleStep::Start(ScanSealAdmission::Stayed(set(&[0]).unwrap()))
    );
    // Success arm: one scan without the provider drops its streak.
    let mut settle = ScanSealSettle::default();
    for _ in 1..super::SCAN_SEAL_STABLE_PEEKS {
        assert!(matches!(settle.observe(set(&[0])), SettleStep::Wait(_)));
    }
    assert!(matches!(settle.observe(set(&[5])), SettleStep::Wait(_)));
    assert!(
        matches!(settle.observe(set(&[0])), SettleStep::Wait(_)),
        "the provider absent from one scan starts over"
    );
    assert_eq!(settle.longest(), 1);
}

/// The pure per-provider settle, step by step, with exact typed
/// progress: arrivals and departures of other providers never reset
/// a stayed provider; a departure of the stayed provider does.
#[test]
fn scan_seal_settle_steps_are_exact_per_provider() {
    use super::{ScanSealAdmission, ScanSealSettle, SettleProgress, SettleStep};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    let set = |ids: &[u32]| {
        Some(
            ids.iter()
                .map(|id| super::ScanSealProvider::Scripted(PinnedObjectId(*id)))
                .collect::<BTreeSet<_>>(),
        )
    };
    let wait = |longest, arrived, departed| {
        SettleStep::Wait(SettleProgress {
            longest,
            arrived,
            departed,
        })
    };
    let mut settle = ScanSealSettle::default();
    assert_eq!(settle.observe(set(&[0])), wait(1, 0, 0));
    assert_eq!(settle.observe(set(&[0, 7])), wait(2, 1, 0));
    assert_eq!(settle.observe(set(&[0, 8])), wait(3, 1, 1));
    assert_eq!(settle.observe(set(&[0])), wait(4, 0, 1));
    // The stayed provider leaves: the run restarts from the newcomer.
    assert_eq!(settle.observe(set(&[9])), wait(1, 1, 1));
    for longest in 2..super::SCAN_SEAL_STABLE_PEEKS {
        assert_eq!(settle.observe(set(&[9, 100 + longest])), {
            let departed = usize::from(longest > 2);
            wait(longest, 1, departed)
        });
    }
    let only = |ids: &[u32]| SettleStep::Start(ScanSealAdmission::Stayed(set(ids).expect("some")));
    assert_eq!(settle.observe(set(&[9])), only(&[9]));
    assert_eq!(settle.longest(), super::SCAN_SEAL_STABLE_PEEKS);

    // Admission: a provider present but younger when the seal opens
    // is waited for; one that arrives later is never admitted, and
    // the start admits only the stayed provider once the settling
    // one left.
    let mut opening = ScanSealSettle::primed(
        BTreeSet::from([PinnedObjectId(0)]),
        super::SCAN_SEAL_STABLE_PEEKS - 1,
    );
    assert_eq!(opening.observe(set(&[0, 1])), wait(8, 1, 0));
    assert_eq!(opening.observe(set(&[0, 1, 2])), wait(9, 1, 0));
    assert_eq!(opening.observe(set(&[0, 2])), only(&[0]));
    opening.note_paths(
        &[(0, "/p/zero.so"), (2, "/p/two.so")]
            .into_iter()
            .map(|(id, path)| {
                (
                    super::ScanSealProvider::Scripted(PinnedObjectId(id)),
                    path.to_string(),
                )
            })
            .collect(),
    );
    let present = set(&[0, 2]).expect("some");
    assert_eq!(
        opening.take_pending(&present),
        vec!["/p/two.so".to_string()]
    );
    assert!(opening.take_pending(&present).is_empty(), "named once");

    // The DEMO-4 shape: the newcomer present at the opening stays,
    // the whole set holds for eight, and the floor admits exactly
    // both (never a provider minted after the last peek).
    let mut demo = ScanSealSettle::default();
    assert_eq!(demo.observe(set(&[0])), wait(1, 0, 0));
    for runs in 1..super::SCAN_SEAL_STABLE_PEEKS {
        assert_eq!(
            demo.observe(set(&[0, 1])),
            wait(runs + 1, usize::from(runs == 1), 0)
        );
    }
    assert_eq!(demo.observe(set(&[0, 1])), only(&[0, 1]));
    assert!(demo.take_pending(&set(&[0, 1]).expect("some")).is_empty());
    // A provider arriving after a floor seat is named as pending.
    demo.note_paths(
        &[(0, "/p/zero.so"), (1, "/p/one.so"), (3, "/p/three.so")]
            .into_iter()
            .map(|(id, path)| {
                (
                    super::ScanSealProvider::Scripted(PinnedObjectId(id)),
                    path.to_string(),
                )
            })
            .collect(),
    );
    assert_eq!(
        demo.take_pending(&set(&[0, 1, 3]).expect("some")),
        vec!["/p/three.so".to_string()]
    );

    // Floor: an unchanged empty set still seats exactly as before.
    let mut empty = ScanSealSettle::default();
    for _ in 1..super::SCAN_SEAL_STABLE_PEEKS {
        assert_eq!(empty.observe(set(&[])), wait(0, 0, 0));
    }
    assert_eq!(
        empty.observe(set(&[])),
        SettleStep::Start(ScanSealAdmission::All)
    );
    // An unrestricted start admitted the set it minted over (here
    // none): a provider that arrives later is named pending too.
    assert_eq!(empty.admitted, set(&[]));
    empty.note_paths(
        &[(4, "/p/four.so")]
            .into_iter()
            .map(|(id, path)| {
                (
                    super::ScanSealProvider::Scripted(PinnedObjectId(id)),
                    path.to_string(),
                )
            })
            .collect(),
    );
    assert_eq!(
        empty.take_pending(&set(&[4]).expect("some")),
        vec!["/p/four.so".to_string()]
    );

    // The horizon with no stayed provider admits every provider.
    let mut horizon = ScanSealSettle::default();
    for n in 1..super::SCAN_SEAL_MAX_SETTLE_PASSES {
        assert!(matches!(
            horizon.observe(set(&[n % 2])),
            SettleStep::Wait(_)
        ));
    }
    assert_eq!(
        horizon.observe(set(&[7])),
        SettleStep::Start(ScanSealAdmission::All)
    );
    assert_eq!(horizon.admitted, set(&[7]), "the minted set is admitted");

    // A failed peek falls through and resets every run.
    let mut failed = ScanSealSettle::primed(BTreeSet::from([PinnedObjectId(0)]), 5);
    assert_eq!(
        failed.observe(None),
        SettleStep::Start(ScanSealAdmission::All)
    );
    assert_eq!(
        failed.admitted, None,
        "after a failed peek the minted set is unknown: nothing is named pending"
    );
    failed.note_paths(
        &[(5, "/p/five.so")]
            .into_iter()
            .map(|(id, path)| {
                (
                    super::ScanSealProvider::Scripted(PinnedObjectId(id)),
                    path.to_string(),
                )
            })
            .collect(),
    );
    assert!(failed.take_pending(&set(&[5]).expect("some")).is_empty());
    assert_eq!(failed.longest(), 0);
    assert_eq!(failed.observe(set(&[0])), wait(1, 0, 0));
    assert!(failed.peeked());

    // A collapsed opening does not poison the next one: provider 0
    // opens the seal beside younger 1, then both leave; provider 2
    // later opens beside younger 3, which is waited for.
    let mut reopen = ScanSealSettle::primed(
        BTreeSet::from([PinnedObjectId(0)]),
        super::SCAN_SEAL_STABLE_PEEKS - 1,
    );
    assert!(matches!(reopen.observe(set(&[0, 1])), SettleStep::Wait(_)));
    assert!(reopen.settling.is_some(), "the first opening waits for 1");
    assert!(matches!(reopen.observe(set(&[2])), SettleStep::Wait(_)));
    assert_eq!(reopen.settling, None, "the collapsed opening is cleared");
    for _ in 2..super::SCAN_SEAL_STABLE_PEEKS {
        assert!(matches!(reopen.observe(set(&[2])), SettleStep::Wait(_)));
    }
    assert!(
        matches!(reopen.observe(set(&[2, 3])), SettleStep::Wait(_)),
        "the new opening waits for the younger provider 3"
    );
    assert_eq!(reopen.observe(set(&[2])), only(&[2]));
}

/// The live lu26 shape: the same three providers re-minted under
/// shifting mint-local ids must read as one unchanged set; an id
/// without a stable identity is left out.
#[test]
fn stable_peek_identities_ignore_shifting_mint_ids() {
    use crate::discovery::identity::PinnedObjectId;
    let scans: [&[(u32, &str)]; 3] = [
        &[(2, "softokn"), (4, "opensc"), (5, "softhsm")],
        &[(0, "softokn"), (5, "opensc"), (6, "softhsm")],
        &[(2, "softokn"), (7, "opensc"), (8, "softhsm"), (9, "")],
    ];
    let peeks: Vec<_> = scans
        .iter()
        .map(|scan| {
            super::stable_peek_identities(scan.iter().map(|(id, _)| PinnedObjectId(*id)), |id| {
                scan.iter()
                    .find(|(at, _)| PinnedObjectId(*at) == id)
                    .and_then(|(_, name)| (!name.is_empty()).then(|| ((*name).to_string(), id)))
            })
            .into_keys()
            .collect::<std::collections::BTreeSet<_>>()
        })
        .collect();
    let want: std::collections::BTreeSet<String> = ["opensc", "softhsm", "softokn"]
        .into_iter()
        .map(String::from)
        .collect();
    assert!(peeks.iter().all(|peek| *peek == want), "{peeks:?}");
}

#[test]
fn scan_seal_waiting_and_unseated_texts_are_exact() {
    assert_eq!(
        super::scan_seal_waiting_line(super::SettleProgress {
            longest: 3,
            arrived: 2,
            departed: 1,
        }),
        "p11scope: key tracking: waiting for stable scans 3/8 (providers changing: +2 -1)"
    );
    // A stayed provider waiting for a younger one never reads past
    // the window.
    assert_eq!(
        super::scan_seal_waiting_line(super::SettleProgress {
            longest: 11,
            arrived: 0,
            departed: 0,
        }),
        "p11scope: key tracking: waiting for stable scans 8/8 (providers changing: +0 -0)"
    );
    assert_eq!(
        super::unseated_scan_seal_reason(16, 5),
        "no provider stayed loaded for 8 consecutive scans (16 scans ran, longest 5), next: \
             rerun with a longer --duration or pass --manifest <manifest.json> for per-key \
             rows; broad inventory continues with S1 mechanisms and API results"
    );
}

/// A perpetually-changing set still seats: after the bounded
/// horizon the seal takes the current set instead of waiting
/// forever.
#[test]
fn deferred_scan_seal_caps_perpetual_settle() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let peeks: Vec<_> = (0..super::SCAN_SEAL_MAX_SETTLE_PASSES)
        .map(|id| Some(BTreeSet::from([PinnedObjectId(id)])))
        .collect();
    let attempts = peeks.len();
    seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for n in 1..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.semantic.is_none(), "attempt {n} still settles");
                assert!(driver.scan_seal_pending, "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.semantic.as_ref().is_some_and(|lane| lane.is_live()),
        "the capped set seats"
    );
    assert!(!driver.scan_seal_pending, "a seated lane clears the flag");
    let settled = gaps_for_subject(&mut *driver.coordinator, "scan seal settled");
    assert_eq!(
        settled.len(),
        1,
        "the capped set discloses its settle: {settled:?}"
    );
}

/// A set complete from the first peek seats after confirmation
/// without a settle gap: confirming an unchanged set is not news.
#[test]
fn deferred_scan_seal_stable_set_seats_without_settle_gap() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for n in 1..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.semantic.is_none(), "attempt {n} still settles");
                assert!(driver.scan_seal_pending, "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.semantic.as_ref().is_some_and(|lane| lane.is_live()),
        "the confirmed set seats"
    );
    assert!(!driver.scan_seal_pending, "a seated lane clears the flag");
    assert!(
        gaps_for_subject(&mut *driver.coordinator, "scan seal settled").is_empty(),
        "an unchanged set discloses no settle"
    );
}

/// A failed peek falls through to the ordinary start and keeps
/// change memory: A, a mint failure whose start refuses, then B
/// seats over B and still discloses the settle the seal outlasted.
#[test]
fn deferred_scan_seal_failed_peek_falls_through_and_keeps_change_memory() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let two: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0), PinnedObjectId(1)]);
    let mut peeks = vec![Some(one), None];
    peeks.extend(std::iter::repeat_n(
        Some(two),
        super::SCAN_SEAL_STABLE_PEEKS as usize,
    ));
    let attempts = peeks.len();
    let mut prepares = refused_attempt_preparations();
    prepares.extend([some_preparation(), some_preparation()]);
    seal_startup_test::with_peek_queue(
        peeks,
        prepares,
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
            Ok(joint_lane(WindDownIo::completing(), false)),
        ],
        || {
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.semantic.is_none(), "attempt 1 still settles");
            assert!(driver.scan_seal_pending, "attempt 1 keeps pending");
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(
                driver.semantic.is_none(),
                "a refused fall-through never seats"
            );
            assert!(
                driver.scan_seal_pending,
                "a refused fall-through keeps pending"
            );
            assert!(
                take_sealed_for_test().is_empty(),
                "a refused fall-through notes no seal line"
            );
            for n in 3..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.semantic.is_none(), "attempt {n} still settles");
                assert!(driver.scan_seal_pending, "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.semantic.as_ref().is_some_and(|lane| lane.is_live()),
        "the post-failure set seats"
    );
    assert!(!driver.scan_seal_pending, "a seated lane clears the flag");
    let settled = gaps_for_subject(&mut *driver.coordinator, "scan seal settled");
    assert_eq!(
        settled.len(),
        1,
        "the outlasted change discloses its settle: {settled:?}"
    );
}

/// The attempt keys on the pending flag alone (no pass-report
/// input, so the engine-changed flag cannot gate it: a
/// `--system` scan-lane pass with zero native callers must still
/// attempt, fedora diag1): without the flag nothing is minted
/// or started, and with it the very first attempt runs.
#[test]
fn deferred_scan_seal_attempts_only_while_pending() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let scope = InspectScope::Pid(std::process::id());
    let untouched = seal_startup_test::with(
        vec![some_preparation()],
        Some(Err(SemanticRefusal::Unavailable)),
        || {
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            seal_startup_test::take_prepared().is_some()
                && seal_startup_test::take_start_verdict().is_some()
        },
    );
    assert!(untouched, "no pending flag: no mint and no start");
    assert!(driver.semantic.is_none());

    driver.scan_seal_pending = true;
    seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || driver.attempt_deferred_scan_seal(Scope::from(scope)),
    );
    assert!(driver.semantic.is_some(), "the pending attempt seals");
    assert!(!driver.scan_seal_pending);
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()]
    );
}

/// The `--system` short-run shape (v0.7.0 item 4): a stable set
/// seen for fewer than `SCAN_SEAL_STABLE_PEEKS` passes never seats,
/// so no start is ever attempted and no gap exists — the summary
/// then misreads "needs --manifest". The terminal disclosure names
/// the settle the run missed instead of the missing flag.
#[test]
fn unseated_scan_seal_settle_held_discloses_pass_count() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    // One short of seating: the 20s `--system` run that reported
    // "needs --manifest" with zero key endpoints.
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize - 1];
    seal_startup_test::with_peek(peeks, Vec::new(), None, || {
        for _ in 0..super::SCAN_SEAL_STABLE_PEEKS - 1 {
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        }
    });
    assert!(driver.semantic.is_none(), "short of stable, nothing seats");
    assert!(driver.scan_seal_pending, "the seal stays pending");
    let passes = driver.coordinator.passes();
    assert!(
        driver.disclose_unseated_scan_seal(),
        "the terminal run discloses the unseated seal"
    );
    assert!(
        !driver.disclose_unseated_scan_seal(),
        "the disclosure clears pending: a second terminal hook stays silent"
    );
    let gaps = gaps_for_subject(&mut *driver.coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "exactly one terminal gap: {gaps:?}");
    assert_eq!(
        gaps[0].1,
        super::unseated_scan_seal_reason(passes, super::SCAN_SEAL_STABLE_PEEKS - 1),
        "the gap names the longest stay the run reached"
    );
}

/// Every mint silent (nothing discovered yet, the retry-by-design
/// shape): starts are attempted but no table ever qualifies, so no
/// gap exists either. The terminal disclosure names the empty
/// discovery instead of the missing flag.
#[test]
fn unseated_scan_seal_silent_mints_disclose_empty_discovery() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    // No scripted peeks: the fixture's production mint is silent
    // (nothing discovered), so every attempt falls through to a
    // start that mints silently again and seats nothing.
    seal_startup_test::with_start_queue(
        vec![
            silent_preparation(),
            silent_preparation(),
            silent_preparation(),
        ],
        Vec::new(),
        || {
            for _ in 0..3 {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
            }
        },
    );
    assert!(driver.semantic.is_none(), "silent mints seat nothing");
    assert!(driver.scan_seal_pending, "the seal stays pending");
    assert!(
        driver.disclose_unseated_scan_seal(),
        "the terminal run discloses the unseated seal"
    );
    let gaps = gaps_for_subject(&mut *driver.coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "exactly one terminal gap: {gaps:?}");
    assert!(
        gaps[0].1.contains("no provider table"),
        "the gap names the empty discovery: {:?}",
        gaps[0].1
    );
}

/// `--cgroup` attempts the deferred seal after each pass's commit
/// (the commit absorbed this pass's lowering, the mint's sources,
/// so the legacy apply hook is too early there): eight stable
/// peeks seat over the run's cgroup scope, with the seal line and
/// the scan-derived provenance, exactly like the legacy path. The
/// recorded start scope proves the lane carries the cgroup's BPF
/// membership gate, never a widened system scope.
#[test]
fn cgroup_finish_pass_attempts_seal_and_seats_over_stable_set() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scope = InventoryRunScope::Cgroup;
    driver.cgroup = Some(CgroupDriverState::new(None, None).expect("cgroup driver state builds"));
    let root = tempfile::tempdir().expect("cgroup root");
    driver.seal_scope = Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    };
    driver.scan_seal_pending = true;
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    // Drained inside the guard: its drop clears recordings so a
    // twin that returns early cannot leak into the next test.
    let start_scopes = seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for n in 1..attempts {
                driver.coordinator.pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                );
                driver.finish_pass(&mut report).expect("finish consumes");
                assert!(driver.semantic.is_none(), "attempt {n} still settles");
                assert!(driver.scan_seal_pending, "attempt {n} keeps pending");
            }
            driver.coordinator.pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert!(
        driver.semantic.as_ref().is_some_and(|lane| lane.is_live()),
        "the stable cgroup set seats"
    );
    assert!(!driver.scan_seal_pending, "a seated lane clears the flag");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the seating notes the seal line once"
    );
    assert_eq!(
        gaps_for_subject(&mut *driver.coordinator, "semantic subset scan-derived").len(),
        1,
        "the seated scan-derived lane discloses its provenance once"
    );
    assert!(
        matches!(start_scopes.as_slice(), [Scope::Cgroup { id: 7, .. }]),
        "the lane started over the run's cgroup scope: {start_scopes:?}"
    );
}

/// The post-commit hook is cgroup-only: a legacy pass attempts in
/// `apply`, so its `finish_pass` must not attempt again (a second
/// attempt would consume the scripted start behind the test).
#[test]
fn legacy_finish_pass_attempts_no_seal() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let untouched = seal_startup_test::with(
        vec![some_preparation()],
        Some(Err(SemanticRefusal::Unavailable)),
        || {
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_prepared().is_some()
                && seal_startup_test::take_start_verdict().is_some()
        },
    );
    assert!(untouched, "legacy finish_pass mints and starts nothing");
    assert!(driver.semantic.is_none());
    assert!(driver.scan_seal_pending, "legacy finish keeps pending");
}

/// Stop-boundary twin: a cancelled cgroup completion with a
/// latched operator stop must still be consumed, but the eighth
/// stable peek must not start a new seal — starting a capture
/// during teardown violates the coordinator's no-new-start stop
/// contract.
#[test]
fn cgroup_finish_pass_operator_stop_must_not_start_new_seal() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scope = InventoryRunScope::Cgroup;
    let source = Arc::new(AtomicUsize::new(0));
    driver.cgroup = Some(
        CgroupDriverState::new(None, Some(Arc::clone(&source)))
            .expect("cgroup driver state builds"),
    );
    let root = tempfile::tempdir().expect("cgroup root");
    driver.seal_scope = Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    };
    driver.scan_seal_pending = true;
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let start_scopes = seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for _ in 1..attempts {
                driver.coordinator.pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Cancelled(
                        crate::scope::inventory_cgroup::CollectionStop::OperatorStop,
                    ),
                );
                driver.finish_pass(&mut report).expect("finish consumes");
            }
            // Ctrl-C lands after the seventh stable peek: the run
            // control latches the stop before the eighth finish.
            source.store(1, Ordering::SeqCst);
            driver.coordinator.pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Cancelled(
                    crate::scope::inventory_cgroup::CollectionStop::OperatorStop,
                ),
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert!(
        driver.semantic.is_none(),
        "a stopped cgroup must not start a new lane"
    );
    assert!(
        driver.scan_seal_pending,
        "the unattempted seal stays pending for the terminal disclosure"
    );
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line without a start"
    );
    assert!(
        start_scopes.is_empty(),
        "a stopped cgroup must not start a new lane: {start_scopes:?}"
    );
    assert!(
        driver.coordinator.take_cgroup_completion().is_none(),
        "the owned completion is still consumed"
    );
}

/// Stop-boundary twins: a frozen Completed outcome does not prove
/// the run is still active — publication suspension, a stop
/// request, and a reached collection deadline each forbid the new
/// seal attempt on their own, while the owned completion still
/// publishes.
#[test]
fn cgroup_finish_pass_stopped_completed_must_not_start_new_seal() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    for variant in ["suspended", "stop_requested", "deadline"] {
        take_sealed_for_test();
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.scope = InventoryRunScope::Cgroup;
        if variant == "deadline" {
            let past = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(60))
                .expect("a past collection deadline");
            driver.cgroup =
                Some(CgroupDriverState::new(Some(past), None).expect("cgroup driver state builds"));
        } else {
            driver.cgroup =
                Some(CgroupDriverState::new(None, None).expect("cgroup driver state builds"));
        }
        let root = tempfile::tempdir().expect("cgroup root");
        driver.seal_scope = Scope::Cgroup {
            id: 7,
            path: root.path().to_path_buf(),
            dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
        };
        driver.scan_seal_pending = true;
        if variant == "suspended" {
            driver.on_publication_suspended();
        }
        if variant == "stop_requested" {
            driver.stop_requested = true;
        }
        let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
        let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
        let attempts = peeks.len();
        let mut report = PassReport {
            pass: 0,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        };
        let start_scopes = seal_startup_test::with_peek(
            peeks,
            vec![some_preparation(), some_preparation()],
            Some(Ok(joint_lane(WindDownIo::completing(), false))),
            || {
                for _ in 0..attempts {
                    driver.coordinator.pose_cgroup_completion_for_test(
                        crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                    );
                    driver.finish_pass(&mut report).expect("finish consumes");
                }
                seal_startup_test::take_start_scopes()
            },
        );
        assert!(
            driver.semantic.is_none(),
            "{variant}: a stopped cgroup must not start a new lane"
        );
        assert!(
            driver.scan_seal_pending,
            "{variant}: the unattempted seal stays pending for the terminal disclosure"
        );
        assert!(
            take_sealed_for_test().is_empty(),
            "{variant}: no seal line without a start"
        );
        assert!(
            start_scopes.is_empty(),
            "{variant}: a stopped cgroup must not start a new lane: {start_scopes:?}"
        );
        assert!(
            driver.coordinator.take_cgroup_completion().is_none(),
            "{variant}: the owned completion is still consumed"
        );
    }
}

/// F1 late-stop twin (settle/operator stop): the run control is
/// still active when the eighth finish starts, but Ctrl-C lands
/// while the eighth peek returns — after the hook-entry sample
/// and before the first start. No new seal may start; the owned
/// Complete completion still publishes.
#[test]
fn review_stop_during_settle_must_not_start() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use crate::scope::inventory_cgroup::CollectionStop;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scope = InventoryRunScope::Cgroup;
    let source = Arc::new(AtomicUsize::new(0));
    driver.cgroup = Some(
        CgroupDriverState::new(None, Some(Arc::clone(&source)))
            .expect("cgroup driver state builds"),
    );
    let root = tempfile::tempdir().expect("cgroup root");
    driver.seal_scope = Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    };
    driver.scan_seal_pending = true;
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let start_scopes = seal_startup_test::with_peek_queue(
        peeks,
        refused_attempt_preparations(),
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
        ],
        || {
            for _ in 1..attempts {
                driver.coordinator.pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                );
                driver.finish_pass(&mut report).expect("finish consumes");
            }
            // The run control is still active here: the stop
            // latches only while the eighth peek returns.
            assert_eq!(
                driver
                    .cgroup
                    .as_ref()
                    .expect("cgroup state")
                    .control
                    .check(),
                Ok(()),
                "the run control is active before the eighth peek"
            );
            let hook_source = Arc::clone(&source);
            let hook_control = driver
                .cgroup
                .as_ref()
                .expect("cgroup state")
                .control
                .clone();
            seal_startup_test::queue_peek_hook(Box::new(move || {
                hook_source.store(1, Ordering::SeqCst);
                assert_eq!(
                    hook_control.check(),
                    Err(CollectionStop::OperatorStop),
                    "the eighth peek latches the operator stop"
                );
            }));
            driver.coordinator.pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert!(
        start_scopes.is_empty(),
        "a stop during settle must not start a new seal: {start_scopes:?}"
    );
    assert!(
        driver.semantic.is_none(),
        "a stop during settle seats no lane"
    );
    assert!(
        driver.scan_seal_pending,
        "the unattempted seal stays pending for the terminal disclosure"
    );
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line without a start"
    );
    assert!(
        driver.coordinator.take_cgroup_completion().is_none(),
        "the owned completion is still consumed"
    );
}

/// F1 late-stop twin (settle/deadline): like the operator-stop
/// twin, but the collection deadline lapses while the eighth
/// peek returns. An already-expired deadline at entry would not
/// exercise this path; the injected clock crosses it mid-seal.
#[test]
fn review_deadline_during_settle_must_not_start() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use crate::scope::inventory_cgroup::{
        CgroupWalkLimits, CgroupWalkState, CollectionControl, CollectionStop,
    };
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scope = InventoryRunScope::Cgroup;
    let tick = Arc::new(Mutex::new(Instant::now()));
    let deadline = tick
        .lock()
        .expect("test clock")
        .checked_add(Duration::from_secs(60))
        .expect("a future collection deadline");
    let clock_tick = Arc::clone(&tick);
    let control = CollectionControl::with_clock(Some(deadline), move || {
        *clock_tick.lock().expect("test clock")
    });
    driver.cgroup = Some(CgroupDriverState {
        continuation: Some(CgroupWalkState::default()),
        limits: CgroupWalkLimits::default(),
        control: control.clone(),
        deadline: Some(deadline),
        observer: None,
        last_outcome: None,
        resume: SnapshotResumeLedger::default(),
    });
    let root = tempfile::tempdir().expect("cgroup root");
    driver.seal_scope = Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    };
    driver.scan_seal_pending = true;
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let start_scopes = seal_startup_test::with_peek_queue(
        peeks,
        refused_attempt_preparations(),
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
        ],
        || {
            for _ in 1..attempts {
                driver.coordinator.pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                );
                driver.finish_pass(&mut report).expect("finish consumes");
            }
            assert_eq!(
                control.check(),
                Ok(()),
                "the run control is active before the eighth peek"
            );
            let hook_tick = Arc::clone(&tick);
            let hook_control = control.clone();
            seal_startup_test::queue_peek_hook(Box::new(move || {
                let past = deadline
                    .checked_add(Duration::from_secs(1))
                    .expect("past the deadline");
                *hook_tick.lock().expect("test clock") = past;
                assert_eq!(
                    hook_control.check(),
                    Err(CollectionStop::Deadline),
                    "the eighth peek latches the collection deadline"
                );
            }));
            driver.coordinator.pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert!(
        start_scopes.is_empty(),
        "a deadline during settle must not start a new seal: {start_scopes:?}"
    );
    assert!(
        driver.semantic.is_none(),
        "a deadline during settle seats no lane"
    );
    assert!(
        driver.scan_seal_pending,
        "the unattempted seal stays pending for the terminal disclosure"
    );
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line without a start"
    );
    assert!(
        driver.coordinator.take_cgroup_completion().is_none(),
        "the owned completion is still consumed"
    );
}

/// F1 late-stop twin (journal start/ordinary retry): the stop
/// latches while the first scripted journal attempt returns its
/// refusal. That already-started attempt finishes its
/// disposition, but the ordinary fallback is a later attempt and
/// must not begin.
#[test]
fn review_stop_during_journal_start_must_not_retry() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use crate::scope::inventory_cgroup::CollectionStop;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scope = InventoryRunScope::Cgroup;
    let source = Arc::new(AtomicUsize::new(0));
    driver.cgroup = Some(
        CgroupDriverState::new(None, Some(Arc::clone(&source)))
            .expect("cgroup driver state builds"),
    );
    let root = tempfile::tempdir().expect("cgroup root");
    driver.seal_scope = Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    };
    driver.scan_seal_pending = true;
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let start_scopes = seal_startup_test::with_peek_queue(
        peeks,
        refused_attempt_preparations(),
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
        ],
        || {
            for _ in 1..attempts {
                driver.coordinator.pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                );
                driver.finish_pass(&mut report).expect("finish consumes");
            }
            assert_eq!(
                driver
                    .cgroup
                    .as_ref()
                    .expect("cgroup state")
                    .control
                    .check(),
                Ok(()),
                "the run control is active before the eighth peek"
            );
            let hook_source = Arc::clone(&source);
            let hook_control = driver
                .cgroup
                .as_ref()
                .expect("cgroup state")
                .control
                .clone();
            seal_startup_test::queue_start_hook(Box::new(move || {
                hook_source.store(1, Ordering::SeqCst);
                assert_eq!(
                    hook_control.check(),
                    Err(CollectionStop::OperatorStop),
                    "the journal start latches the operator stop"
                );
            }));
            driver.coordinator.pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert_eq!(
        start_scopes.len(),
        1,
        "a stop during the journal start must not retry ordinary: {start_scopes:?}"
    );
    assert!(
        driver.semantic.is_none(),
        "a refused journal start seats no lane"
    );
    assert!(
        driver.scan_seal_pending,
        "the unseated seal stays pending for the terminal disclosure"
    );
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line without a sealed start"
    );
    assert!(
        driver.coordinator.take_cgroup_completion().is_none(),
        "the owned completion is still consumed"
    );
}

/// `--cgroup` attempts the seal like every scope now: a pending
/// seal with peeks discloses the settle it missed, never a
/// scope-specific "did not run".
#[test]
fn unseated_scan_seal_cgroup_attempts_like_system() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    driver.scope = InventoryRunScope::Cgroup;
    driver.scan_seal_settle = super::ScanSealSettle::primed(BTreeSet::from([PinnedObjectId(0)]), 1);
    let passes = driver.coordinator.passes();
    assert!(
        driver.disclose_unseated_scan_seal(),
        "the terminal run discloses the unseated seal"
    );
    let gaps = gaps_for_subject(&mut *driver.coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "exactly one terminal gap: {gaps:?}");
    assert_eq!(gaps[0].1, super::unseated_scan_seal_reason(passes, 1));
}

/// A seated lane discloses nothing: the seal seated, so no terminal
/// gap may second-guess it.
#[test]
fn seated_scan_seal_discloses_nothing() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for _ in 0..super::SCAN_SEAL_STABLE_PEEKS {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
            }
        },
    );
    assert!(
        driver.semantic.as_ref().is_some_and(|lane| lane.is_live()),
        "the confirmed set seats"
    );
    assert!(
        !driver.disclose_unseated_scan_seal(),
        "a seated seal discloses nothing"
    );
    assert!(
        gaps_for_subject(&mut *driver.coordinator, "key operations unavailable").is_empty(),
        "a seated seal leaves no terminal gap"
    );
}

/// A refused mint already disclosed its own remedy; the terminal
/// pass must not stack a second "key operations unavailable" gap
/// beside it.
#[test]
fn refused_scan_seal_keeps_its_own_gap() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    driver.coordinator.note_scope_gap(
        "key operations unavailable".into(),
        "subset refused (incomplete_provider); rerun with --manifest <manifest.json>".into(),
    );
    // The refusal published with its pass commit, as in production.
    assert_eq!(
        gaps_for_subject(&mut *driver.coordinator, "key operations unavailable").len(),
        1,
        "the refused mint disclosed its remedy"
    );
    assert!(
        !driver.disclose_unseated_scan_seal(),
        "an already-disclosed seal discloses nothing new"
    );
    assert_eq!(
        gaps_for_subject(&mut *driver.coordinator, "key operations unavailable").len(),
        1,
        "no second gap stacks beside the refusal"
    );
}

/// A mint that refused silently (nothing discovered yet): no subset,
/// no codes, no gap — the scan mint retries per pass by design.
fn silent_preparation() -> SubsetPreparation {
    SubsetPreparation {
        subset: None,
        refusals: Vec::new(),
    }
}

fn coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        crate::discovery::hooks::HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        crate::discovery::caller_registry::RegistryLimits::default_limits(),
    )
    .expect("test coordinator builds")
}

/// A scripted subset, like the wind-down lane's: the preparations
/// carry real subset values without attesting manifests.
fn scripted_subset() -> AttestedSubset {
    use crate::discovery::identity::PinnedObjectId;
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: PinnedObjectId(0),
        object_path: "/stub-provider.so".into(),
        file_offset: 0x1200,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    AttestedSubset::scripted(
        crate::plan::AttachPlan::from_slots(vec![slot]),
        crate::discovery::identity::PinnedObjects::empty(),
        std::collections::BTreeMap::from([(
            PinnedObjectId(0),
            std::collections::BTreeSet::from([0]),
        )]),
    )
}

fn some_preparation() -> SubsetPreparation {
    SubsetPreparation {
        subset: Some(scripted_subset()),
        refusals: Vec::new(),
    }
}

fn gaps_for_subject(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> Vec<(String, String)> {
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .filter(|(candidate, _)| candidate == subject)
        .collect()
}

/// One subject's gap reasons with their repeat counts, in order.
/// The registry aggregates identical emissions as repeats, so a
/// distinct-row count alone cannot tell one emission from many.
fn gaps_with_repeats_for_subject(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> Vec<(String, u64)> {
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .gaps()
        .iter()
        .zip(coordinator.registry().gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == subject)
        .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
        .collect()
}

#[test]
fn seal_line_present_once_on_sealed_path() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // A live start that seals notes exactly one line with the
    // exact wording.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    assert!(lane.is_some(), "the scripted seal seats a lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE.to_string()],
        "exactly one seal line with the exact wording"
    );
}

/// O1: a refused journal start falls through to an ordinary lane
/// whose seal line says key operations are unavailable — never the
/// recorded-only-with-the-flag hint when the flag was passed.
#[test]
fn seal_line_says_unavailable_when_the_journal_refused() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Unavailable),
            Ok(wind_down_lane(WindDownIo::completing())),
        ],
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        },
    );
    assert!(lane.is_some(), "the ordinary retry seats a lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS_REFUSED.to_string()],
        "the refused request says unavailable, not flag-missing"
    );
}

/// A refused `--key-sizes` journal start retries the journal once
/// with sizes off: key rows keep flowing behind their own named
/// "key sizes unavailable" gap, never a voided key-operations view.
#[test]
fn key_sizes_journal_refusal_retries_journal_without_sizes() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let (lane, journals) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Unavailable),
            Ok(wind_down_lane(WindDownIo::completing())),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_start_journals())
        },
    );
    assert!(lane.is_some(), "the sizes-off journal retry seats a lane");
    assert_eq!(
        journals,
        vec![Some(true), Some(false)],
        "the retry re-seals the journal without sizes, never ordinary"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "key sizes unavailable").len(),
        1,
        "the failed sizes start discloses its own named gap"
    );
    assert!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
        "key rows survive a sizes-only failure"
    );
    assert!(
        coordinator
            .registry()
            .keyuse_for_test()
            .key_sizes_unavailable(),
        "the retry latches sizes-unavailable on the reducer"
    );
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the retried journal records key operations"
    );
}

/// D2 (lifecycle audit 11-25): which stop channel the startup
/// sees. `Coordinator` is the manifest and scan path (no run
/// control; the operator counter is wired on the coordinator, as
/// the run setup does); `RunControl` is the cgroup path (the
/// collection control carries the same counter).
#[derive(Clone, Copy, Debug)]
enum StopChannel {
    Coordinator,
    RunControl,
}

/// Where the twin latches the operator counter: before the
/// startup, while the k-th scripted live start returns, or while
/// the k-th scripted preparation (two per mint) returns.
#[derive(Clone, Copy, Debug)]
enum StopAt {
    Never,
    Before,
    Start(usize),
    Prepare(usize),
}

/// The typed outcome of one scripted startup: whether a lane
/// seated, the journal request of every live start in order,
/// the scripted preparations no mint consumed, and the
/// startup's lane gaps (subject, reason) in staging order.
#[derive(Debug, PartialEq, Eq)]
struct StopRun {
    seated: bool,
    journals: Vec<Option<bool>>,
    prepared_left: usize,
    gaps: Vec<(String, String)>,
}

const STARTUP_GAP_SUBJECTS: [&str; 6] = [
    "key sizes retry skipped",
    "key operations retry skipped",
    "key sizes unavailable",
    "key operations unavailable",
    "semantic lane unavailable",
    "semantic subset refused",
];

fn startup_with_stop(
    channel: StopChannel,
    key_operations: bool,
    key_sizes: bool,
    starts: Vec<Result<crate::inventory_semantics::AttestedSemanticLane, SemanticRefusal>>,
    at: StopAt,
) -> StopRun {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(key_sizes);
    let source = Arc::new(AtomicUsize::new(0));
    // The run setup wires the counter on the coordinator for
    // every scope; the cgroup path additionally hands the
    // collection control (which reads the same counter).
    coordinator.set_stop_source(Arc::clone(&source));
    let control = match channel {
        StopChannel::Coordinator => None,
        StopChannel::RunControl => Some(
            crate::scope::inventory_cgroup::CollectionControl::new(None)
                .with_operator_stop_source(Arc::clone(&source)),
        ),
    };
    if matches!(channel, StopChannel::RunControl) {
        // Isolate the channel: the cgroup twin must stop through
        // the run control alone.
        coordinator.set_stop_source(Arc::new(AtomicUsize::new(0)));
    }
    let prepares = 8;
    let scope = Scope::Pid(std::process::id());
    let (seated, journals, prepared_left) = seal_startup_test::with_start_queue(
        (0..prepares).map(|_| some_preparation()).collect(),
        starts,
        || {
            let latch = {
                let source = Arc::clone(&source);
                move || source.store(1, Ordering::SeqCst)
            };
            match at {
                StopAt::Never => {}
                StopAt::Before => latch(),
                StopAt::Start(k) => {
                    for _ in 0..k {
                        seal_startup_test::queue_start_hook(Box::new(|| {}));
                    }
                    seal_startup_test::queue_start_hook(Box::new(latch));
                }
                StopAt::Prepare(k) => {
                    for _ in 0..k {
                        seal_startup_test::queue_prepare_hook(Box::new(|| {}));
                    }
                    seal_startup_test::queue_prepare_hook(Box::new(latch));
                }
            }
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                key_operations,
                false,
                control.as_ref(),
            );
            (
                lane.is_some(),
                seal_startup_test::take_start_journals(),
                seal_startup_test::prepared_left(),
            )
        },
    );
    coordinator.registry_mut().publish();
    let gaps = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| STARTUP_GAP_SUBJECTS.contains(&gap.subject.as_str()))
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    StopRun {
        seated,
        journals,
        prepared_left,
        gaps,
    }
}

fn refused_reason() -> String {
    super::key_operations_refusal_reason(&SemanticRefusal::Unavailable)
}

fn sizes_retry_skipped() -> (String, String) {
    (
        "key sizes retry skipped".into(),
        format!(
            "stop requested; the key-sizes journal start was refused ({}), so neither \
                 the sizes-off nor the ordinary retry runs",
            refused_reason()
        ),
    )
}

fn ordinary_retry_skipped() -> (String, String) {
    (
        "key operations retry skipped".into(),
        format!(
            "stop requested; the key-operations journal start was refused ({}), so the \
                 ordinary retry does not run",
            refused_reason()
        ),
    )
}

fn key_operations_unavailable() -> (String, String) {
    (
        "key operations unavailable".into(),
        format!(
            "{}; broad inventory continues with S1 mechanisms and API results",
            refused_reason()
        ),
    )
}

/// B1: the refused sizes start still discloses its own gap when a
/// stop skips the sizes-off retry (the retry never ran, so there is
/// no second refusal to quote).
fn sizes_unavailable_skipped() -> (String, String) {
    (
        "key sizes unavailable".into(),
        format!(
            "{}; sizes-off retry skipped: stop requested",
            refused_reason()
        ),
    )
}

fn sizes_double_refused() -> (String, String) {
    (
        "key sizes unavailable".into(),
        format!(
            "{}; sizes-off retry also refused ({})",
            refused_reason(),
            refused_reason()
        ),
    )
}

/// D2 site table, driven per stop channel: every new-start
/// boundary of the startup (the entry, the post-mint journal
/// gate, the sizes-off retry gate and its post-mint gate, the
/// ordinary retry gate and its post-mint gate, the fallback-shell
/// gate) sees the operator counter, and a stop after a refused
/// journal start discloses the unavailability first, then names
/// the skipped retry (B1). Exact typed outcomes.
#[test]
fn d2_operator_stop_reaches_every_startup_boundary() {
    let refused = || Err(SemanticRefusal::Unavailable);
    for channel in [StopChannel::Coordinator, StopChannel::RunControl] {
        let cases: Vec<(&str, bool, bool, Vec<_>, StopAt, StopRun)> = vec![
            (
                "stop before the startup: nothing mints or starts",
                true,
                true,
                vec![refused()],
                StopAt::Before,
                StopRun {
                    seated: false,
                    journals: vec![],
                    prepared_left: 8,
                    gaps: vec![],
                },
            ),
            (
                "stop during the journal mint: the journal never starts",
                true,
                true,
                vec![refused()],
                StopAt::Prepare(1),
                StopRun {
                    seated: false,
                    journals: vec![],
                    prepared_left: 6,
                    gaps: vec![],
                },
            ),
            (
                "stop during the sizes-on journal start: no sizes-off or ordinary retry",
                true,
                true,
                vec![refused(), refused(), refused()],
                StopAt::Start(0),
                StopRun {
                    seated: false,
                    journals: vec![Some(true)],
                    prepared_left: 6,
                    gaps: vec![
                        sizes_unavailable_skipped(),
                        key_operations_unavailable(),
                        sizes_retry_skipped(),
                    ],
                },
            ),
            (
                "stop during the sizes-off re-mint: that retry never starts",
                true,
                true,
                vec![refused(), refused(), refused()],
                StopAt::Prepare(3),
                StopRun {
                    seated: false,
                    journals: vec![Some(true)],
                    prepared_left: 4,
                    gaps: vec![
                        sizes_unavailable_skipped(),
                        key_operations_unavailable(),
                        sizes_retry_skipped(),
                    ],
                },
            ),
            (
                "stop during the sizes-off retry start: no ordinary retry",
                true,
                true,
                vec![refused(), refused(), refused()],
                StopAt::Start(1),
                StopRun {
                    seated: false,
                    journals: vec![Some(true), Some(false)],
                    prepared_left: 4,
                    gaps: vec![
                        sizes_double_refused(),
                        key_operations_unavailable(),
                        ordinary_retry_skipped(),
                    ],
                },
            ),
            (
                "stop during the sizes-off journal start (no --key-sizes): no ordinary retry",
                true,
                false,
                vec![refused(), refused()],
                StopAt::Start(0),
                StopRun {
                    seated: false,
                    journals: vec![Some(false)],
                    prepared_left: 6,
                    gaps: vec![key_operations_unavailable(), ordinary_retry_skipped()],
                },
            ),
            (
                "stop during the ordinary re-mint: the ordinary retry never starts",
                true,
                false,
                // The trailing verdict is never consumed: it turns
                // a deleted post-mint gate into a visible extra
                // start (N3) instead of a production BPF attempt.
                vec![refused(), refused(), refused()],
                StopAt::Prepare(3),
                StopRun {
                    seated: false,
                    journals: vec![Some(false)],
                    prepared_left: 4,
                    gaps: vec![key_operations_unavailable(), ordinary_retry_skipped()],
                },
            ),
            (
                "stop during the ordinary start: no fallback shell",
                false,
                false,
                vec![refused()],
                StopAt::Start(0),
                StopRun {
                    seated: false,
                    journals: vec![None],
                    prepared_left: 6,
                    gaps: vec![],
                },
            ),
        ];
        for (label, key_operations, key_sizes, starts, at, expected) in cases {
            let run = startup_with_stop(channel, key_operations, key_sizes, starts, at);
            assert_eq!(run, expected, "{channel:?}: {label}");
        }
    }
}

/// D2 healthy twins: the counter is wired but never set, so
/// every retry still runs and seats (sizes-off retry; ordinary
/// retry; the fallback shell after an ordinary refusal).
#[test]
fn d2_without_a_stop_every_retry_still_runs() {
    use super::promotion_driver_tests::WindDownIo;
    for channel in [StopChannel::Coordinator, StopChannel::RunControl] {
        let run = startup_with_stop(
            channel,
            true,
            true,
            vec![
                Err(SemanticRefusal::Unavailable),
                Ok(wind_down_lane(WindDownIo::completing())),
            ],
            StopAt::Never,
        );
        assert!(run.seated, "{channel:?}: the sizes-off retry seats");
        assert_eq!(run.journals, vec![Some(true), Some(false)], "{channel:?}");
        assert_eq!(run.prepared_left, 4, "{channel:?}");
        let run = startup_with_stop(
            channel,
            true,
            false,
            vec![
                Err(SemanticRefusal::Unavailable),
                Ok(wind_down_lane(WindDownIo::completing())),
            ],
            StopAt::Never,
        );
        assert!(run.seated, "{channel:?}: the ordinary retry seats");
        assert_eq!(run.journals, vec![Some(false), None], "{channel:?}");
        assert_eq!(run.gaps, vec![key_operations_unavailable()], "{channel:?}");
        let run = startup_with_stop(
            channel,
            false,
            false,
            vec![Err(SemanticRefusal::Unavailable)],
            StopAt::Never,
        );
        assert_eq!(
            run.prepared_left, 5,
            "{channel:?}: the fallback shell mints"
        );
        assert_eq!(run.journals, vec![None], "{channel:?}");
        assert_eq!(
            run.gaps,
            vec![(
                "semantic lane unavailable".to_string(),
                format!(
                    "{}; broad inventory continues without instance semantics",
                    SemanticRefusal::Unavailable
                )
            )],
            "{channel:?}"
        );
    }
}

/// B1 scan-path twin: a stop landing during the deferred seal's
/// journal start still discloses "key operations unavailable" with
/// the refusal reason, so the terminal hook finds it and reports no
/// false "scan seal never seated" gap.
#[test]
fn b1_scan_path_stop_discloses_unavailability_without_false_never_seated() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    // The run setup wires the operator counter on the coordinator
    // for every scope; the scan path hands no run control.
    let source = Arc::new(AtomicUsize::new(0));
    coordinator.set_stop_source(Arc::clone(&source));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    let scope = InspectScope::Pid(std::process::id());
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    seal_startup_test::with_peek_queue(
        peeks,
        vec![some_preparation(), some_preparation()],
        vec![Err(SemanticRefusal::Unavailable)],
        || {
            for n in 1..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.semantic.is_none(), "attempt {n} still settles");
            }
            // Latch the stop while the journal start returns its
            // refusal: the retries must not run, but the refused
            // start still discloses.
            seal_startup_test::queue_start_hook(Box::new({
                let source = Arc::clone(&source);
                move || source.store(1, Ordering::SeqCst)
            }));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(driver.semantic.is_none(), "a refused start seats nothing");
    assert!(driver.scan_seal_pending, "a refused start keeps pending");
    // Pass commits publish staged gaps during a real run; the twin
    // has no passes, so it publishes before the terminal hook.
    driver.coordinator.registry_mut().publish();
    assert!(
        !driver.disclose_unseated_scan_seal(),
        "the refused start disclosed unavailability: no never-seated gap"
    );
    assert_eq!(
        gaps_for_subject(&mut *driver.coordinator, "key operations unavailable"),
        vec![key_operations_unavailable()],
        "the stop arm records the refusal, not the never-seated text"
    );
    assert_eq!(
        gaps_for_subject(&mut *driver.coordinator, "key operations retry skipped").len(),
        1,
        "the skipped retry is still named"
    );
}

/// N4: one scripted startup whose run control carries a scripted
/// clock, so the `--duration` deadline passes exactly when the
/// twin flips it (no wall clock). The coordinator counter stays
/// unset and the control has no operator source, isolating the
/// Deadline cause. Returns the startup's lane gaps in order.
fn deadline_gaps(
    key_sizes: bool,
    starts: Vec<Result<crate::inventory_semantics::AttestedSemanticLane, SemanticRefusal>>,
    at: StopAt,
) -> Vec<(String, String)> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(key_sizes);
    coordinator.set_stop_source(Arc::new(AtomicUsize::new(0)));
    let base = Instant::now();
    let now_ns = Arc::new(AtomicU64::new(0));
    let control = crate::scope::inventory_cgroup::CollectionControl::with_clock(
        Some(base + Duration::from_secs(60)),
        {
            let now_ns = Arc::clone(&now_ns);
            move || base + Duration::from_nanos(now_ns.load(Ordering::SeqCst))
        },
    );
    let scope = Scope::Pid(std::process::id());
    seal_startup_test::with_start_queue(
        (0..8).map(|_| some_preparation()).collect(),
        starts,
        || {
            let flip = {
                let now_ns = Arc::clone(&now_ns);
                move || now_ns.store(61_000_000_000, Ordering::SeqCst)
            };
            match at {
                StopAt::Start(k) => {
                    for _ in 0..k {
                        seal_startup_test::queue_start_hook(Box::new(|| {}));
                    }
                    seal_startup_test::queue_start_hook(Box::new(flip));
                }
                StopAt::Prepare(k) => {
                    for _ in 0..k {
                        seal_startup_test::queue_prepare_hook(Box::new(|| {}));
                    }
                    seal_startup_test::queue_prepare_hook(Box::new(flip));
                }
                _ => panic!("the deadline twin flips mid-startup only"),
            }
            let _ = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                Some(&control),
            );
        },
    );
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| STARTUP_GAP_SUBJECTS.contains(&gap.subject.as_str()))
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect()
}

/// N4: when the stop cause is the run deadline rather than an
/// operator signal, the skipped-retry reasons say "run duration
/// ended", on every arm that names a skipped retry.
#[test]
fn n4_deadline_words_the_skipped_retry_reason() {
    let refused = || Err(SemanticRefusal::Unavailable);
    let ended_sizes = (
        "key sizes retry skipped".to_string(),
        format!(
            "run duration ended; the key-sizes journal start was refused ({}), so neither \
                 the sizes-off nor the ordinary retry runs",
            refused_reason()
        ),
    );
    let ended_ordinary = (
        "key operations retry skipped".to_string(),
        format!(
            "run duration ended; the key-operations journal start was refused ({}), so the \
                 ordinary retry does not run",
            refused_reason()
        ),
    );
    let ended_sizes_gap = (
        "key sizes unavailable".to_string(),
        format!(
            "{}; sizes-off retry skipped: run duration ended",
            refused_reason()
        ),
    );
    // Deadline during the sizes-on journal start: sizes gap, the
    // operations gap, then the skipped-retries gap.
    assert_eq!(
        deadline_gaps(
            true,
            vec![refused(), refused(), refused()],
            StopAt::Start(0)
        ),
        vec![ended_sizes_gap, key_operations_unavailable(), ended_sizes,],
        "sizes-on arm"
    );
    // Deadline during the sizes-off journal start (no sizes): the
    // operations gap, then the skipped ordinary retry.
    assert_eq!(
        deadline_gaps(false, vec![refused(), refused()], StopAt::Start(0)),
        vec![key_operations_unavailable(), ended_ordinary.clone()],
        "sizes-off arm"
    );
    // Deadline during the ordinary re-mint: the fall-through
    // operations gap, then the skipped ordinary retry.
    assert_eq!(
        deadline_gaps(false, vec![refused(), refused()], StopAt::Prepare(3)),
        vec![key_operations_unavailable(), ended_ordinary],
        "ordinary re-mint gate"
    );
}

/// N1 classic tail: a seated lane through the real run ends
/// with the drains before the semantic cleanup, in that exact
/// order. Deleting the tail's explicit `finish()` reorders the
/// sequence (the guard's drop runs the drains after the cleanup).
#[test]
fn n1_classic_tail_drains_before_semantic_cleanup() {
    use super::terminal_drains_test::{TerminalStep, take_steps};
    let dir = tempfile::tempdir().expect("private tempdir");
    let out = dir.path().join("out.json");
    let mut stdout = Vec::new();
    take_steps();
    let code = seal_startup_test::with_start_queue(
        vec![some_preparation(), some_preparation()],
        vec![Ok(wind_down_lane(WindDownIo::completing()))],
        || {
            super::native_preparation_test::with(
                |_, _, _, _| Err(anyhow::anyhow!("native unavailable for test")),
                || {
                    super::run_with_terminal_budget(
                        InspectScope::Pid(std::process::id()),
                        &[],
                        &[],
                        &[PathBuf::from("/missing/p11scope-manifest.json")],
                        &[],
                        &[],
                        &HookRegistry::builtin(),
                        true,
                        Some(1),
                        None,
                        inventory_endpoint_budget(None).unwrap(),
                        None,
                        Some(&out),
                        false,
                        None,
                        None,
                        None,
                        None,
                        CaptureMode::Auto,
                        crate::attach::BackendSelection::Singles,
                        None,
                        false,
                        &|| false,
                        &|| false,
                        false,
                        &mut WriterStdout(&mut stdout),
                        &DashboardIo::stdio(),
                        DiagnosticRequest::disabled(),
                        None,
                        &|| Ok(crate::attach::MultiCapableHost::for_test()),
                        None,
                        None,
                        true,
                        false,
                        false,
                        None,
                    )
                },
            )
        },
    )
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        take_steps(),
        vec![
            TerminalStep::MetadataJoin,
            TerminalStep::CloseDrain,
            TerminalStep::SemanticCleanup,
        ]
    );
}

/// D6: an error return (a mid-run commit failure, a `?`) runs the
/// terminal drains exactly once from the guard, before the
/// coordinator's drop: under a further signal the queued pin moves
/// to the exit retention (still open after the drop), and a quiet
/// drain closes it. The success tail's explicit finish runs them
/// once, never again from the drop.
#[test]
fn d6_every_exit_path_runs_the_terminal_drains_once() {
    use std::sync::Arc;
    for (further_signal, retained) in [(false, false), (true, true)] {
        let pin = Arc::new(crate::process::PidPin::test_pidfd_only(std::process::id()));
        let weak = Arc::downgrade(&pin);
        let signal = move || further_signal;
        super::terminal_drains_test::take_runs();
        let result: anyhow::Result<()> = (|| {
            let mut drains = super::TerminalDrains::new(coordinator(), &signal);
            drains.queue_close_for_test(pin);
            anyhow::bail!("mid-run commit error");
        })();
        assert!(result.is_err());
        assert_eq!(
            (
                super::terminal_drains_test::take_runs(),
                weak.upgrade().is_some()
            ),
            (1, retained),
            "further signal {further_signal}: one drain run, pin retained {retained}"
        );
    }
    let pin = Arc::new(crate::process::PidPin::test_pidfd_only(std::process::id()));
    let weak = Arc::downgrade(&pin);
    super::terminal_drains_test::take_runs();
    {
        let mut drains = super::TerminalDrains::new(coordinator(), &|| false);
        drains.queue_close_for_test(pin);
        drains.finish();
        assert!(
            weak.upgrade().is_none(),
            "the explicit finish closes the pin"
        );
    }
    assert_eq!(
        super::terminal_drains_test::take_runs(),
        1,
        "the success tail runs the drains once, not again from the drop"
    );
}

/// N5: a panic unwinding past the guard keeps the pre-guard
/// teardown — the drains do not run, so a second panic in the
/// metadata lane cannot abort the unwind.
#[test]
fn n5_panicking_drop_skips_the_terminal_drains() {
    super::terminal_drains_test::take_runs();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _drains = super::TerminalDrains::new(coordinator(), &|| false);
        panic!("scripted unwind with a live guard");
    }));
    assert!(result.is_err(), "the scripted panic unwinds");
    assert_eq!(
        super::terminal_drains_test::take_runs(),
        0,
        "no drain runs while panicking"
    );
}

/// Both journal starts refuse with `--key-sizes`: the sizes
/// failure keeps its own named gap beside the key-operations gap,
/// and the ordinary lane still seats behind them.
#[test]
fn key_sizes_double_refusal_keeps_both_gaps_behind_ordinary() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let (lane, journals) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
            Ok(wind_down_lane(WindDownIo::completing())),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_start_journals())
        },
    );
    assert!(lane.is_some(), "the ordinary retry seats a lane");
    assert_eq!(
        journals,
        vec![Some(true), Some(false), None],
        "sizes, then sizes-off, then ordinary"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "key sizes unavailable").len(),
        1,
        "the sizes failure keeps its own named gap"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").len(),
        1,
        "the journal failures void key operations exactly once"
    );
    let sizes_gaps = gaps_for_subject(&mut coordinator, "key sizes unavailable");
    assert_eq!(sizes_gaps.len(), 1, "the sizes gap is present");
    assert!(
        sizes_gaps[0].1.contains("sizes-off retry also refused"),
        "the double-refusal names the retry refusal: {}",
        sizes_gaps[0].1
    );
    assert!(
        !sizes_gaps[0].1.contains("key operations continue without"),
        "the double-refusal must not promise continued key operations: {}",
        sizes_gaps[0].1
    );
    assert!(
        !coordinator
            .registry()
            .keyuse_for_test()
            .key_sizes_unavailable(),
        "no journal seated, so nothing latches unavailable"
    );
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS_REFUSED.to_string()],
        "the refused request says unavailable, not flag-missing"
    );
}

#[test]
fn seal_line_absent_without_manifest_subset() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // No manifests: the real mint yields no subset, no lane seats,
    // and no seal line prints. (The run also short-circuits empty
    // manifests before the startup; this pins the function arm a
    // line at the top would break.)
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = start_semantic_lane(
        &mut coordinator,
        &scope,
        crate::attach::BackendSelection::Auto,
        false,
        false,
        None,
    );
    assert!(lane.is_none(), "no subset seats no lane");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal without a subset"
    );
}

#[test]
fn seal_line_absent_when_attach_subset_refused() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // The attach mint refuses: no lane seats, the refusal's own
    // gap stays, and no seal line prints.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![SemanticRefusal::Unattested],
        }],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused mint seats no lane");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused mint"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
        1,
        "the refusal's own disclosure stays"
    );
}

#[test]
fn key_operations_gap_present_only_for_flag_on_subset_refusal() {
    // A refused subset mint with `--key-operations` discloses the
    // refused request beside the subset gap, so the summary never
    // reads tracking-off for a wanted-but-refused capture. Without
    // the flag the subset gap stands alone.
    for key_operations in [false, true] {
        let mut coordinator = coordinator();
        let scope = Scope::Pid(std::process::id());
        let lane = seal_startup_test::with(
            vec![SubsetPreparation {
                subset: None,
                refusals: vec![SemanticRefusal::Unattested],
            }],
            None,
            || {
                start_semantic_lane(
                    &mut coordinator,
                    &scope,
                    crate::attach::BackendSelection::Auto,
                    key_operations,
                    false,
                    None,
                )
            },
        );
        assert!(lane.is_none(), "a refused mint seats no lane");
        assert_eq!(
            gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
            1,
            "key_operations={key_operations}: the subset gap stays"
        );
        assert_eq!(
            gaps_for_subject(&mut coordinator, "key operations unavailable").len(),
            usize::from(key_operations),
            "key_operations={key_operations}: the request gap follows the flag"
        );
    }
}

#[test]
fn seal_line_absent_when_conversion_subset_refused() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // The attach mint succeeds but the conversion envelope
    // refuses: no lane seats and no seal line prints.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![
            some_preparation(),
            SubsetPreparation {
                subset: None,
                refusals: vec![SemanticRefusal::Unattested],
            },
        ],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused envelope seats no lane");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused envelope"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
        1,
        "the refusal's own disclosure stays"
    );
}

#[test]
fn key_operations_subset_refusal_names_manifest_remedy() {
    // Flag on, subset refused with codes (the SoftHSM shape:
    // export-only scan tables refuse `incomplete_provider`):
    // no lane seats, and beside the subset gap a key-operations
    // gap names the refusal with the manifest remedy.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![SemanticRefusal::IncompleteProvider],
        }],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                true,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused mint seats no lane");
    let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "the remedy gap is noted once");
    assert!(
        gaps[0]
            .1
            .starts_with("subset refused (incomplete_provider)"),
        "the gap names the refusal: {}",
        gaps[0].1
    );
    assert!(
        gaps[0].1.contains("rerun with --manifest"),
        "the gap names the remedy: {}",
        gaps[0].1
    );
}

#[test]
fn key_operations_manifest_path_refusal_names_check_remedy() {
    // Flag on, manifest-path subset refused with codes (manifests
    // were supplied but the mint still refused): no lane seats,
    // and the key-operations gap names the refusal with the
    // check-the-manifest remedy, never the rerun clause.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![SemanticRefusal::IncompleteProvider],
        }],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused mint seats no lane");
    let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "the remedy gap is noted once");
    assert!(
        gaps[0]
            .1
            .starts_with("subset refused (incomplete_provider)"),
        "the gap names the refusal: {}",
        gaps[0].1
    );
    assert!(
        gaps[0].1.contains("check the manifest"),
        "the gap names the check remedy: {}",
        gaps[0].1
    );
    assert!(
        !gaps[0].1.contains("rerun with --manifest"),
        "the manifest path never reruns: {}",
        gaps[0].1
    );
}

#[test]
fn key_operations_silent_mint_stays_quiet() {
    // Flag on, subset refused with no codes (nothing discovered
    // yet — the scan mint retries per pass by design): no lane
    // seats and no remedy gap is noted; there is nothing to
    // verify yet, so no manifest advice either.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![],
        }],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                true,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused mint seats no lane");
    assert!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
        "a silent mint notes no remedy gap"
    );
}

#[test]
fn seal_line_absent_when_start_refuses() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // The live start is attempted and refused: the shell fallback
    // seats with the refusal's own disclosure, and no seal line
    // prints. (A line before the seal would fail this twin.)
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![some_preparation(), some_preparation(), some_preparation()],
        Some(Err(SemanticRefusal::Unavailable)),
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    let lane = lane.expect("the shell fallback seats");
    assert!(!lane.is_live(), "the fallback owns no session");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused start"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "semantic lane unavailable").len(),
        1,
        "the refusal's own disclosure stays"
    );
}

/// F-08: a missing journal build must not blank the whole
/// inventory at the `run` gate. The refusal belongs to
/// `start_semantic_lane`, which keeps broad S1 inventory with a
/// named key-operations gap. Proof without BPF: on every build
/// the run gets past any journal gate and refuses later on the
/// colliding destination pair (pre-lane), never with the build
/// reason.
#[test]
fn key_operations_run_gates_build_before_any_load() {
    use crate::cli::{CallerMetadataMode, IdentityBackendSelection, ScopeArg};
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let shared = dir.path().join("result.json");
    std::fs::write(&shared, b"existing event log\n").unwrap();
    let error = super::run(
        ScopeArg::Pid(std::process::id()),
        &[],
        &[],
        &[],
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        Some(&shared),
        false,
        Some(&shared),
        None,
        None,
        None,
        CaptureMode::Auto,
        crate::attach::BackendSelection::Auto,
        None,
        None,
        IdentityBackendSelection::Auto,
        false,
        CallerMetadataMode::None,
        true,
        false,
        false,
        false,
    )
    .expect_err("colliding destinations refuse");
    let text = format!("{error:#}");
    assert!(
        text.contains("aliases"),
        "past the gate, the later check fires: {text}"
    );
    assert!(
        !text.contains("journal-pair-unavailable-in-build"),
        "past the gate, the build reason never fires: {text}"
    );
}

/// The run refuses the flag under `--capture scan` for
/// programmatic callers too, mirroring the parse refusal.
#[test]
fn key_operations_run_refuses_scan() {
    use crate::cli::{CallerMetadataMode, IdentityBackendSelection, ScopeArg};
    let error = super::run(
        ScopeArg::Pid(std::process::id()),
        &[],
        &[],
        &[],
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        None,
        None,
        IdentityBackendSelection::Auto,
        false,
        CallerMetadataMode::None,
        true,
        false,
        false,
        false,
    )
    .expect_err("a flag-on scan run refuses");
    assert!(
        format!("{error:#}").contains("--key-operations requires --capture auto or native"),
        "the refusal names the pairing: {error:#}"
    );
}

/// A refused journal start keeps S1: the lane retries ordinary
/// with fresh mints, seats the live lane, and the output names
/// the finite journal reason. (The scripted refusal stands in for
/// a pair/load/domain failure; the classifier re-derives the
/// static reason from the real build and bytes.)
#[test]
fn key_operations_journal_refusal_keeps_s1_with_reason() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Ok(joint_lane(WindDownIo::completing(), false)),
        ],
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        },
    );
    let lane = lane.expect("the ordinary retry seats");
    assert!(lane.is_live(), "the retry seats a live lane");
    assert_eq!(
        take_sealed_for_test().len(),
        1,
        "the reseated lane seals once"
    );
    let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "the journal reason is named");
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert!(
            gaps[0].1.contains("journal-pair-unavailable-in-build"),
            "the build reason is named: {}",
            gaps[0].1
        );
    } else {
        assert!(
            gaps[0].1.contains("semantic_attachment_refused"),
            "the refusal class is named: {}",
            gaps[0].1
        );
    }
}

/// A journal refusal followed by an ordinary refusal keeps
/// today's shell fallback: no live lane, no seal line, and the
/// ordinary refusal's own disclosure.
#[test]
fn key_operations_double_refusal_keeps_shell_fallback() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Err(SemanticRefusal::Unavailable),
        ],
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        },
    );
    let lane = lane.expect("the shell fallback seats");
    assert!(!lane.is_live(), "the fallback owns no session");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused start"
    );
    let gaps = gaps_for_subject(&mut coordinator, "semantic lane unavailable");
    assert_eq!(gaps.len(), 1, "the ordinary refusal's own disclosure stays");
    assert!(
        gaps[0].1.contains("semantic_unavailable"),
        "the disclosure names the ordinary (second) refusal: {}",
        gaps[0].1
    );
}

/// A refused `--key-sizes` journal start retries the base journal
/// before giving up key operations: the base lane seats, one `key
/// sizes unavailable` gap names the sizes refusal, and no `key
/// operations unavailable` gap is recorded. The recorded start
/// modes prove the retry ran the base journal, not a second
/// sizes start.
#[test]
fn key_sizes_journal_refusal_retries_base_journal_with_named_gap() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let (lane, starts) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Ok(joint_lane(WindDownIo::completing(), false)),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_starts())
        },
    );
    let lane = lane.expect("the base journal retry seats");
    assert!(lane.is_live(), "the retry seats a live lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the reseated lane seals once, still recording key operations"
    );
    assert_eq!(
        starts.len(),
        2,
        "the sizes start and its base retry both ran"
    );
    assert_eq!(
        starts
            .iter()
            .map(|start| start.key_sizes)
            .collect::<Vec<_>>(),
        [Some(true), Some(false)],
        "the retry runs the base journal, not a second sizes start"
    );
    let pid = std::process::id();
    assert!(
        starts
            .iter()
            .all(|start| matches!(start.scope, Scope::Pid(candidate) if candidate == pid)),
        "both starts run over the run's scope: {starts:?}"
    );
    let gaps = gaps_for_subject(&mut coordinator, "key sizes unavailable");
    assert_eq!(gaps.len(), 1, "the sizes refusal is named once");
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert!(
            gaps[0].1.contains("journal-pair-unavailable-in-build"),
            "the build reason is named: {}",
            gaps[0].1
        );
    } else {
        assert!(
            gaps[0].1.contains("semantic_attachment_refused"),
            "the refusal class is named: {}",
            gaps[0].1
        );
    }
    assert!(
        gaps[0].1.contains("without operation-length sizes"),
        "the degraded mode is named: {}",
        gaps[0].1
    );
    assert_eq!(
        gaps_with_repeats_for_subject(&mut coordinator, "key sizes unavailable")
            .iter()
            .map(|(_, repeats)| *repeats)
            .collect::<Vec<_>>(),
        [1],
        "the sizes gap is one emission, not an aggregated repeat"
    );
    assert!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
        "key operations stay available"
    );
    assert!(
        coordinator.key_sizes_requested(),
        "the sizes request stays posed for the reducer"
    );
}

/// Sizes and base journal refusals fall through to the ordinary
/// retry: the ordinary lane seats behind both named gaps (the
/// sizes failure keeps its own gap naming the retry refusal, and
/// the key-operations gap carries the retry refusal). The
/// recorded start modes prove the sizes start, its base retry,
/// and the ordinary fallback each ran in its own journal mode.
#[test]
fn key_sizes_double_journal_refusal_falls_back_to_ordinary() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let (lane, starts) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Ok(joint_lane(WindDownIo::completing(), false)),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_starts())
        },
    );
    let lane = lane.expect("the ordinary retry seats");
    assert!(lane.is_live(), "the retry seats a live lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS_REFUSED.to_string()],
        "the reseated lane seals once, naming key operations unavailable"
    );
    assert_eq!(
        starts.len(),
        3,
        "the sizes start, its base retry, and the ordinary fallback all ran"
    );
    assert_eq!(
        starts
            .iter()
            .map(|start| start.key_sizes)
            .collect::<Vec<_>>(),
        [Some(true), Some(false), None],
        "the fallback runs an ordinary start, not a third journal start"
    );
    let pid = std::process::id();
    assert!(
        starts
            .iter()
            .all(|start| matches!(start.scope, Scope::Pid(candidate) if candidate == pid)),
        "all starts run over the run's scope: {starts:?}"
    );
    let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
    assert_eq!(gaps.len(), 1, "the journal reason is named once");
    assert_eq!(
        gaps_with_repeats_for_subject(&mut coordinator, "key operations unavailable")
            .iter()
            .map(|(_, repeats)| *repeats)
            .collect::<Vec<_>>(),
        [1],
        "the operations gap is one emission, not an aggregated repeat"
    );
    let sizes_gaps = gaps_for_subject(&mut coordinator, "key sizes unavailable");
    assert_eq!(sizes_gaps.len(), 1, "the sizes failure keeps its own gap");
    assert!(
        sizes_gaps[0].1.contains("sizes-off retry also refused"),
        "the double-refusal names the retry refusal: {}",
        sizes_gaps[0].1
    );
    assert!(
        !sizes_gaps[0].1.contains("key operations continue without"),
        "the double-refusal must not promise continued key operations: {}",
        sizes_gaps[0].1
    );
}

/// A refused provisional sizes-arm mint followed by a seated
/// ordinary lane discloses no subset refusal: the arm's mint is
/// provisional (the ordinary path re-mints authoritatively), so a
/// `semantic subset refused ... without instance semantics` gap
/// beside a seated lane would lie about the seated lane. The
/// failed sizes attempt still keeps its own `key sizes
/// unavailable` gap naming the retry refusal.
#[test]
fn key_sizes_provisional_mint_refusal_seats_without_subset_gap() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let refused = || SubsetPreparation {
        subset: None,
        refusals: vec![SemanticRefusal::Unattested],
    };
    let (lane, starts) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            refused(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionFactory,
            )),
            Ok(joint_lane(WindDownIo::completing(), false)),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_starts())
        },
    );
    let lane = lane.expect("the ordinary retry seats");
    assert!(lane.is_live(), "the retry seats a live lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS_REFUSED.to_string()],
        "the ordinary lane seals once, naming key operations unavailable"
    );
    assert_eq!(
        starts
            .iter()
            .map(|start| start.key_sizes)
            .collect::<Vec<_>>(),
        [Some(true), None],
        "the failed provisional mint skips the base attempt"
    );
    assert!(
        gaps_for_subject(&mut coordinator, "semantic subset refused").is_empty(),
        "no subset gap beside a seated lane"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").len(),
        1,
        "the sizes-start refusal is still named"
    );
    let sizes_gaps = gaps_for_subject(&mut coordinator, "key sizes unavailable");
    assert_eq!(
        sizes_gaps.len(),
        1,
        "the failed sizes attempt keeps its own gap"
    );
    assert!(
        sizes_gaps[0].1.contains("sizes-off retry also refused"),
        "the mint refusal names the retry refusal: {}",
        sizes_gaps[0].1
    );
    assert!(
        !sizes_gaps[0].1.contains("key operations continue without"),
        "the mint refusal must not promise continued key operations: {}",
        sizes_gaps[0].1
    );
}

/// Provisional and ordinary mint refusals disclose once: the
/// authoritative ordinary mint names its subset refusal, and the
/// superseded provisional attempt adds no second entry.
#[test]
fn key_sizes_double_mint_refusal_discloses_once() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let refused = || SubsetPreparation {
        subset: None,
        refusals: vec![SemanticRefusal::Unattested],
    };
    let (lane, starts) = seal_startup_test::with_start_queue(
        vec![some_preparation(), some_preparation(), refused(), refused()],
        vec![Err(SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::SessionFactory,
        ))],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_starts())
        },
    );
    assert!(lane.is_none(), "refused subsets seat no lane");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line on a refused start"
    );
    assert_eq!(
        starts
            .iter()
            .map(|start| start.key_sizes)
            .collect::<Vec<_>>(),
        [Some(true)],
        "only the sizes start ran before the mints refused"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
        1,
        "the authoritative mint discloses its refusal once"
    );
    assert_eq!(
        gaps_with_repeats_for_subject(&mut coordinator, "semantic subset refused")
            .iter()
            .map(|(_, repeats)| *repeats)
            .collect::<Vec<_>>(),
        [1],
        "the superseded provisional attempt adds no repeat"
    );
}

/// Semantic guards refuse identically under the flag: subset
/// refusals (multi/PID/target/safety) at either mint keep their
/// disclosures with no bypass and no journal attempt.
#[test]
fn key_operations_guard_refusals_keep_disclosures_without_bypass() {
    take_sealed_for_test();
    // Subset-level refusals never reach the start verdicts: no
    // verdict is queued, so any start attempt would run the real
    // factory (and fail the twin on BPF access). Both mints are
    // covered: the attach mint and the conversion envelope.
    for preparations in [
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![
                SemanticRefusal::Unattested,
                SemanticRefusal::IncompleteProvider,
            ],
        }],
        vec![
            some_preparation(),
            SubsetPreparation {
                subset: None,
                refusals: vec![SemanticRefusal::Unattested],
            },
        ],
    ] {
        let expected = preparations
            .iter()
            .map(|preparation| preparation.refusals.len())
            .sum::<usize>();
        let mut coordinator = coordinator();
        let scope = Scope::Pid(std::process::id());
        let lane = seal_startup_test::with_start_queue(preparations, vec![], || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        });
        assert!(lane.is_none(), "refused subsets seat no lane");
        assert!(
            take_sealed_for_test().is_empty(),
            "no seal line on a refused subset"
        );
        assert_eq!(
            gaps_for_subject(&mut coordinator, "semantic subset refused").len(),
            expected,
            "the guard disclosures stay"
        );
    }
}

/// Flag off adds nothing: an ordinary sealed start seats its lane
/// with exactly one seal line and no key-operations gap.
#[test]
fn key_operations_absent_flag_off_seals_plain() {
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    assert!(lane.is_some(), "the scripted seal seats a lane");
    assert_eq!(
        take_sealed_for_test().len(),
        1,
        "exactly one seal line with the exact wording"
    );
    assert!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
        "flag off names no key-operations gap"
    );
}

/// Every parsed pair shape maps to its finite reason: a present
/// pair names the live refusal's own code with its site, and each
/// corrupt shape names its static cause.
#[test]
fn key_operations_refusal_reason_names_every_pair_shape() {
    use crate::attach::JournalPairPreflight;
    for (preflight, expected) in [
        (
            JournalPairPreflight::Available,
            "semantic_attachment_refused:session_factory",
        ),
        (
            JournalPairPreflight::PairMissing("p11_entry_journal".into()),
            "journal-pair-missing: p11_entry_journal",
        ),
        (
            JournalPairPreflight::LoadError("journal object unparseable".into()),
            "journal-pair-load-error: journal object unparseable",
        ),
        (
            JournalPairPreflight::WrongDomain("ordinary roots present".into()),
            "journal-pair-wrong-domain: ordinary roots present",
        ),
    ] {
        assert_eq!(
            super::key_operations_refusal_reason_from(
                preflight,
                &SemanticRefusal::Attachment(
                    crate::inventory_semantics::AttachmentSite::SessionFactory
                )
            ),
            expected,
        );
    }
}

/// The attach-after-start Firefox class at the lane decision seam (no
/// BPF): every scope shape the owner ran (`--system`, `--pid`, each on
/// the scan path without a manifest and on the manifest path) gets the
/// typed instance-tracking refusal, and the recorded gap names the
/// plain cause and the next step exactly. The healthy twin (a seated
/// start) records no key-operations gap.
#[test]
fn key_operations_instance_tracking_refusal_names_cause_per_scope() {
    use crate::attach::InstanceHooksCause;
    let refusal = SemanticRefusal::InstanceTracking(InstanceHooksCause::KernelConfigUnreadable);
    for scope in [Scope::System, Scope::Pid(std::process::id())] {
        for scan_subset in [true, false] {
            take_sealed_for_test();
            let mut coordinator = coordinator();
            let lane = seal_startup_test::with_start_queue(
                vec![
                    some_preparation(),
                    some_preparation(),
                    some_preparation(),
                    some_preparation(),
                    some_preparation(),
                ],
                vec![Err(refusal), Err(refusal)],
                || {
                    start_semantic_lane(
                        &mut coordinator,
                        &scope,
                        crate::attach::BackendSelection::Auto,
                        true,
                        scan_subset,
                        None,
                    )
                },
            );
            assert!(
                lane.is_none_or(|lane| !lane.is_live()),
                "{scope:?}/{scan_subset}: a refused start never seats a live lane"
            );
            assert!(take_sealed_for_test().is_empty());
            let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
            // A journal build names the instance cause; a journal-off
            // build names its own build reason first (the hooks never
            // load there, so the instance cause cannot be the reason).
            let prepare = (crate::attach::journal::JournalSpec { key_sizes: false }).prepare();
            let cause = if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
                assert!(prepare.is_ok(), "a journal build prepares");
                refusal.plain_reason()
            } else {
                let build = format!("{:#}", prepare.expect_err("a journal-off build refuses"));
                assert!(!build.is_empty());
                assert_ne!(build, refusal.plain_reason());
                build
            };
            let expected =
                format!("{cause}; broad inventory continues with S1 mechanisms and API results");
            assert_eq!(
                gaps.iter().map(|gap| gap.1.clone()).collect::<Vec<_>>(),
                vec![expected],
                "{scope:?}/{scan_subset}: one exact typed reason"
            );
        }
    }
    // Healthy twin: the observer-first shape seats on the first start
    // and records no key-operations gap.
    for scope in [Scope::System, Scope::Pid(std::process::id())] {
        take_sealed_for_test();
        let mut coordinator = coordinator();
        let lane = seal_startup_test::with_start_queue(
            vec![some_preparation(), some_preparation()],
            vec![Ok(joint_lane(WindDownIo::completing(), false))],
            || {
                start_semantic_lane(
                    &mut coordinator,
                    &scope,
                    crate::attach::BackendSelection::Auto,
                    true,
                    true,
                    None,
                )
            },
        );
        assert!(lane.expect("seats").is_live(), "{scope:?}");
        assert!(
            gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
            "{scope:?}: a seated start records no key-operations gap"
        );
    }
}

/// The typed instance cause's operator text, exactly, per cause: the
/// two actionable causes name their next step; the rest name the
/// typed code. No `;` (the key-operations line shows one segment).
#[test]
fn instance_tracking_plain_reason_is_exact_per_cause() {
    use crate::attach::InstanceHooksCause as Cause;
    let table = [
        (
            Cause::KernelConfigUnreadable,
            "no readable kernel build config proves the kernel was built without LTO, \
                 so provider instances cannot be tracked \
                 (instance_tracking_unavailable:kernel_config_unreadable), next: make \
                 /boot/config-$(uname -r) readable to p11scope (in a container add \
                 -v /boot:/boot:ro)",
        ),
        (
            Cause::LtoKernel,
            "this kernel is built with LTO, so provider instances cannot be tracked \
                 (instance_tracking_unavailable:lto_kernel), next: use a kernel built \
                 without LTO for per-key rows",
        ),
        (
            Cause::DisabledByEnv,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:disabled_by_env)",
        ),
        (
            Cause::AggregateOnly,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:aggregate_only)",
        ),
        (
            Cause::ImageQueryUnavailable,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:image_query_unavailable)",
        ),
        (
            Cause::ReleaseUnreadable,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:kernel_release_unreadable)",
        ),
        (
            Cause::HookLoad,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:hook_load_failed)",
        ),
        (
            Cause::HookActivation,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:hook_activation_failed)",
        ),
        (
            Cause::SlotPublication,
            "provider instance tracking is unavailable \
                 (instance_tracking_unavailable:slot_publication_failed)",
        ),
    ];
    for (cause, expected) in table {
        let refusal = SemanticRefusal::InstanceTracking(cause);
        assert_eq!(refusal.plain_reason(), expected, "{cause:?}");
        assert!(!expected.contains(';'), "{cause:?}");
        assert_eq!(
            super::key_operations_refusal_reason_from(
                crate::attach::JournalPairPreflight::Available,
                &refusal
            ),
            expected,
            "the available pair names the plain typed reason"
        );
    }
    // Every other refusal keeps its finite code unchanged.
    let site =
        SemanticRefusal::Attachment(crate::inventory_semantics::AttachmentSite::SessionFactory);
    assert_eq!(site.plain_reason(), site.to_string());
    assert_eq!(
        SemanticRefusal::ProviderInstanceUnproven(
            crate::inventory_semantics::UnprovenSite::SealPinsChanged
        )
        .plain_reason(),
        "provider_instance_unproven:seal_pins_changed"
    );
}

#[test]
fn semantic_seal_latch_set_on_scripted_seal() {
    // The sealed arm latches the run's seal on the registry, so
    // the init roll-up knows evidence exists only past it.
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    assert!(lane.is_some(), "the scripted seal seats a lane");
    assert!(
        coordinator.registry().semantic_sealed(),
        "the sealed arm latches the seal"
    );
}

#[test]
fn semantic_seal_latch_absent_when_attach_subset_refused() {
    // No subset, no seal: init verdicts read unknown, never the
    // absence wording.
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![SubsetPreparation {
            subset: None,
            refusals: vec![SemanticRefusal::Unattested],
        }],
        None,
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    assert!(lane.is_none(), "a refused subset seats no lane");
    assert!(
        !coordinator.registry().semantic_sealed(),
        "an unsealed run latches nothing"
    );
}

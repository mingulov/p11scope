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
    driver.scan_seal_mut().set_pending(true);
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
        driver.seat().is_empty(),
        "a startup-failed shell never seats"
    );
    assert!(
        driver.scan_seal().pending(),
        "a refused start keeps the seal pending for the next pass"
    );
    assert!(take_sealed_for_test().is_empty(), "no seal line yet");

    seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || driver.attempt_deferred_scan_seal(Scope::from(scope)),
    );
    assert!(
        driver.seat().lane().is_some_and(|lane| lane.is_live()),
        "the retry seats the sealed live lane"
    );
    assert!(!driver.scan_seal().pending(), "a seated lane clears the flag");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the retry notes the seal line once"
    );
    assert_eq!(
        gaps_for_subject(driver.coordinator_mut(), "semantic subset scan-derived").len(),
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
    driver.scan_seal_mut().set_pending(true);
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
            driver.seat().is_empty() && driver.scan_seal().pending(),
            "still refused"
        );
    }
    let refused: Vec<String> = take_warned_for_test()
        .into_iter()
        .filter(|line| line.starts_with("refused "))
        .collect();
    assert_eq!(refused, ["refused A", "refused B", "refused C"]);
    // Past the cap: one notice, then nothing for further new texts.
    while driver.scan_seal().settle().refused_lines.len() < super::SCAN_SEAL_REFUSED_LINES_MAX {
        let n = driver.scan_seal().settle().refused_lines.len();
        driver.scan_seal_mut().settle_mut()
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
    driver.scan_seal_mut().set_pending(true);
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
                assert!(driver.seat().is_empty(), "attempt {n} still settles");
                assert!(driver.scan_seal().pending(), "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.seat().lane().is_some_and(|lane| lane.is_live()),
        "the stayed provider seats over the grown set"
    );
    assert!(!driver.scan_seal().pending(), "a seated lane clears the flag");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the seating notes the seal line once"
    );
    assert_eq!(
        gaps_for_subject(driver.coordinator_mut(), "semantic subset scan-derived").len(),
        1,
        "the seated scan-derived lane discloses its provenance once"
    );
    let settled = gaps_for_subject(driver.coordinator_mut(), "scan seal settled");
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
        driver.scan_seal().settle().admitted,
        Some(
            [PinnedObjectId(0), PinnedObjectId(1)]
                .into_iter()
                .map(super::ScanSealProvider::Scripted)
                .collect()
        ),
        "the floor admits exactly the settled set, the newcomer included"
    );
    assert!(
        gaps_for_subject(driver.coordinator_mut(), super::SCAN_SEAL_PENDING_SUBJECT).is_empty(),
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
    driver.scan_seal_mut().set_pending(true);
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
                assert!(driver.seat().is_empty(), "attempt {n} still settles");
                assert!(driver.scan_seal().pending(), "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.seat().lane().is_some_and(|lane| lane.is_live()),
        "the stayed provider seats once the newcomer left"
    );
    assert!(!driver.scan_seal().pending(), "a seated lane clears the flag");
    let settled = gaps_for_subject(driver.coordinator_mut(), "scan seal settled");
    assert_eq!(
        settled.len(),
        1,
        "the changed set discloses its settle: {settled:?}"
    );
    assert_eq!(
        driver.scan_seal().settle().admitted,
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
    driver.scan_seal_mut().set_pending(true);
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
                assert!(driver.seat().is_empty(), "attempt {n} still settles");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.seat().lane().is_some_and(|lane| lane.is_live()),
        "the stayed provider seats through unrelated churn"
    );
    assert!(!driver.scan_seal().pending(), "a seated lane clears the flag");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the seating notes the seal line once"
    );
    assert_eq!(
        driver.scan_seal().settle().admitted,
        Some(BTreeSet::from([super::ScanSealProvider::Scripted(
            PinnedObjectId(0)
        )])),
        "no churn copy is admitted"
    );
    let pending = gaps_for_subject(driver.coordinator_mut(), super::SCAN_SEAL_PENDING_SUBJECT);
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
    driver.scan_seal_mut().set_pending(true);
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
                gaps_for_subject(driver.coordinator_mut(), super::SCAN_SEAL_PENDING_SUBJECT)
                    .contains(&(
                        super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
                        super::scan_seal_pending_reason("/scripted/200.so")
                    )),
                "the post-seat pass names the visitor"
            );
            // Sightings past the named cap surface once, at the end.
            driver.scan_seal_mut().settle_mut().pending_unnamed = 2;
            assert!(driver.disclose_terminal_scan_seal_pending());
            admissions
        },
    );
    assert!(driver.seat().is_taken(), "the stayed provider seats");
    let stayed = BTreeSet::from([PinnedContentKey::for_test(0, "scripted")]);
    assert_eq!(
        admissions,
        vec![Some(stayed.clone()), Some(stayed)],
        "both start mints read exactly the stayed provider's admission"
    );
    assert_eq!(
        driver.coordinator().scan_mint_admission_for_test(),
        None,
        "the restriction lifts after the start"
    );
    let pending = gaps_for_subject(driver.coordinator_mut(), super::SCAN_SEAL_PENDING_SUBJECT);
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
    driver.scan_seal_mut().set_pending(true);
    let scope = InspectScope::Pid(std::process::id());
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    let (admissions, start_pins) =
        seal_startup_test::with_peek(Vec::new(), Vec::new(), Some(Ok(lane)), || {
            for pass in 1..super::SCAN_SEAL_STABLE_PEEKS {
                driver
                    .coordinator_mut()
                    .set_scan_mint_sources_for_test(only(&[0]));
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.seat().is_empty(), "pass {pass} settles");
            }
            // The stayed provider reaches the window beside a younger
            // copy: the seal waits for it.
            driver
                .coordinator_mut()
                .set_scan_mint_sources_for_test(only(&[0, 1]));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.seat().is_empty(), "the younger copy is waited for");
            // It left; a later copy arrived and is in this pass's scan.
            driver
                .coordinator_mut()
                .set_scan_mint_sources_for_test(only(&[0, 2]));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.seat().is_taken(), "the stayed provider seats");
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
        driver.coordinator().scan_mint_admission_for_test(),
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
        .coordinator_mut()
        .set_scan_mint_sources_for_test(only(&[0]));
    let before = handoffs(driver.coordinator());
    let preparation = driver.coordinator_mut().prepare_scan_semantic_subset();
    assert_eq!(
        preparation
            .subset
            .as_ref()
            .map(|subset| subset.pins().pinned().count()),
        Some(1),
        "the unrestricted start keeps only its provider's pin"
    );
    assert_eq!(
        handoffs(driver.coordinator()),
        before + 1,
        "the split-off pins are handed to the reclaim"
    );
    drop(preparation);
    // After the seat: a copy comes and goes; one is there only at
    // the end, named by the real terminal disclosures.
    driver
        .coordinator_mut()
        .set_scan_mint_sources_for_test(only(&[0, 3]));
    driver.attempt_deferred_scan_seal(Scope::from(scope));
    driver
        .coordinator_mut()
        .set_scan_mint_sources_for_test(only(&[0]));
    driver.attempt_deferred_scan_seal(Scope::from(scope));
    driver
        .coordinator_mut()
        .set_scan_mint_sources_for_test(only(&[0, 4]));
    driver.commit_scan_terminal_disclosures(false);
    let mut pending = gaps_for_subject(driver.coordinator_mut(), super::SCAN_SEAL_PENDING_SUBJECT);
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
    driver.scan_seal_mut().set_pending(true);
    driver.coordinator_mut().note_scan_mint_requested();
    let scope = InspectScope::Pid(std::process::id());
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    seal_startup_test::with_peek(Vec::new(), Vec::new(), Some(Ok(lane)), || {
        for pass in 1..super::SCAN_SEAL_STABLE_PEEKS {
            driver.coordinator_mut().set_scan_mint_sources_for_test(sources());
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.seat().is_empty(), "pass {pass} settles");
        }
        assert!(!driver.coordinator().scan_mint_scan_is_empty());
        // The provider left: this pass's completed scan found none.
        driver.coordinator_mut().absorb_empty_scan_for_test();
        assert!(driver.coordinator().scan_mint_scan_is_empty());
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert!(
            driver.seat().is_empty(),
            "the empty scan never seats the provider that left"
        );
        // It is back: its streak restarts at one.
        for pass in 1..super::SCAN_SEAL_STABLE_PEEKS {
            driver.coordinator_mut().set_scan_mint_sources_for_test(sources());
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.seat().is_empty(), "return pass {pass} settles");
        }
        driver.coordinator_mut().set_scan_mint_sources_for_test(sources());
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert!(driver.seat().is_taken(), "eight fresh scans seat it");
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
    driver.scan_seal_mut().set_pending(true);
    driver.coordinator_mut().note_scan_mint_requested();
    let scope = InspectScope::Pid(std::process::id());
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    seal_startup_test::with_peek(Vec::new(), Vec::new(), Some(Ok(lane)), || {
        for pass in 1..super::SCAN_SEAL_STABLE_PEEKS {
            driver.coordinator_mut().set_scan_mint_sources_for_test(sources());
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(driver.seat().is_empty(), "pass {pass} settles");
        }
        for pass in 0..super::SCAN_SEAL_STABLE_PEEKS {
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(
                driver.seat().is_empty(),
                "failed-scan pass {pass} never seats on the older scan"
            );
        }
        assert_eq!(
            driver.scan_seal().settle().longest(),
            super::SCAN_SEAL_STABLE_PEEKS - 1,
            "passes without a new scan neither count nor break a streak"
        );
        driver.coordinator_mut().set_scan_mint_sources_for_test(sources());
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert!(
            driver.seat().is_taken(),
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
    driver.scan_seal_mut().set_pending(true);
    driver.coordinator_mut().note_scan_mint_requested();
    let scope = InspectScope::Pid(std::process::id());
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    seal_startup_test::with_peek(Vec::new(), Vec::new(), Some(Ok(lane)), || {
        for _ in 0..super::SCAN_SEAL_STABLE_PEEKS {
            driver
                .coordinator_mut()
                .set_scan_mint_sources_for_test(sources(&[0]));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        }
        assert!(driver.seat().is_taken(), "the admitted provider seats");
        assert!(driver.scan_seal_pending_applies());
        // Fill the named cap with providers already disclosed.
        driver.scan_seal_mut().settle_mut().pending_noted = (0..super::SCAN_SEAL_PENDING_NAMED_MAX as u32)
            .map(|id| super::ScanSealProvider::Scripted(PinnedObjectId(u32::MAX - id)))
            .collect();
        driver
            .coordinator_mut()
            .set_scan_mint_sources_for_test(sources(&[0, 1]));
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert_eq!(
            driver.scan_seal().settle().pending_unnamed, 1,
            "a scanned sighting past the cap counts"
        );
        for pass in 0..3 {
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(
                !driver.disclose_post_seat_scan_seal_pending(),
                "pass {pass} without a new scan discloses nothing"
            );
            assert_eq!(
                driver.scan_seal().settle().pending_unnamed, 1,
                "pass {pass} without a new scan never re-counts the older scan"
            );
        }
        driver
            .coordinator_mut()
            .set_scan_mint_sources_for_test(sources(&[0, 1]));
        driver.attempt_deferred_scan_seal(Scope::from(scope));
        assert_eq!(
            driver.scan_seal().settle().pending_unnamed, 2,
            "the next scanned sighting counts once"
        );
        assert_eq!(
            driver.scan_seal().settle().pending_noted.len(),
            super::SCAN_SEAL_PENDING_NAMED_MAX,
            "past the cap nothing more is named"
        );
    });
}

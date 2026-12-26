/// Plumbing twin for the defensive missing-provider disclosure: an
/// admitted provider absent from the start mint is named at the
/// seat ("could not be used when per-key tracking started"), never narrowed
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
    driver.scan_seal_mut().set_pending(true);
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
                .coordinator_mut()
                .set_scan_mint_sources_for_test(sources(&[0, 1]));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        }
        seal_startup_test::take_start_pins()
    });
    assert!(
        driver.seat().is_taken(),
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
        gaps_for_subject(driver.coordinator_mut(), super::SCAN_SEAL_PENDING_SUBJECT),
        vec![(
            super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
            super::scan_seal_left_out_reason(&second_path, NotTracked::Unusable)
        )],
        "the admitted provider that is not in the lane is named at the seat, once"
    );
    // A later sighting under its old identity is not named again.
    driver
        .coordinator_mut()
        .set_scan_mint_sources_for_test(sources(&[0, 1]));
    driver.attempt_deferred_scan_seal(Scope::from(scope));
    assert_eq!(
        gaps_for_subject(driver.coordinator_mut(), super::SCAN_SEAL_PENDING_SUBJECT).len(),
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
    driver.scan_seal_mut().set_pending(true);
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
    assert!(driver.seat().is_taken(), "the ordinary lane seats");
    assert_eq!(
        driver.scan_seal().settle().seated,
        super::SeatedLane::Ordinary,
        "no key is tracked"
    );
    assert!(
        gaps_for_subject(driver.coordinator_mut(), super::SCAN_SEAL_PENDING_SUBJECT).is_empty(),
        "no pending row claims per-key tracking started"
    );
    // Twin: the ordinary lane still names, in its own wording, every
    // provider it left out (the start covered only the stayed set).
    let named = gaps_for_subject(
        driver.coordinator_mut(),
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
        super::SeatedLane::Ordinary.left_out_reason("/p.so", NotTracked::Changed),
        "/p.so: changed before the semantic lane started (no instance semantics for it in \
             this run); broad inventory still records its calls, mechanisms and API results \
             where it covers them"
    );
    assert_eq!(
        super::SeatedLane::KeyTracking.left_out_reason("/p.so", NotTracked::Changed),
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
    driver.scan_seal_mut().set_pending(true);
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
        driver.seat().is_empty(),
        "no provider stayed, nothing seats"
    );
    assert!(driver.scan_seal().pending(), "the seal stays pending");
    let passes = driver.coordinator().passes();
    assert!(driver.disclose_unseated_scan_seal());
    let gaps = gaps_for_subject(driver.coordinator_mut(), "key operations unavailable");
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
            time_left: std::time::Duration::ZERO,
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
    // Once only the time is missing, the line says so.
    assert_eq!(
        super::scan_seal_waiting_line(super::SettleProgress {
            longest: 9,
            arrived: 0,
            departed: 0,
            time_left: std::time::Duration::from_millis(3_200),
        }),
        "p11scope: key tracking: waiting for stable scans 8/8, 4 s more for late providers \
         (providers changing: +0 -0)"
    );
    assert_eq!(
        super::unseated_scan_seal_reason(12, 9),
        "the run ended while key tracking still waited for late providers (12 scans ran), next: \
         rerun with a longer --duration or pass --manifest <manifest.json> for per-key rows; \
         broad inventory continues with S1 mechanisms and API results"
    );
    assert_eq!(
        super::scan_seal_waiting_line(super::SettleProgress {
            longest: 3,
            arrived: 2,
            departed: 1,
            time_left: std::time::Duration::ZERO,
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
            time_left: std::time::Duration::ZERO,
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
    driver.scan_seal_mut().set_pending(true);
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
                assert!(driver.seat().is_empty(), "attempt {n} still settles");
                assert!(driver.scan_seal().pending(), "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.seat().lane().is_some_and(|lane| lane.is_live()),
        "the capped set seats"
    );
    assert!(!driver.scan_seal().pending(), "a seated lane clears the flag");
    let settled = gaps_for_subject(driver.coordinator_mut(), "scan seal settled");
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
    driver.scan_seal_mut().set_pending(true);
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
                assert!(driver.seat().is_empty(), "attempt {n} still settles");
                assert!(driver.scan_seal().pending(), "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.seat().lane().is_some_and(|lane| lane.is_live()),
        "the confirmed set seats"
    );
    assert!(!driver.scan_seal().pending(), "a seated lane clears the flag");
    assert!(
        gaps_for_subject(driver.coordinator_mut(), "scan seal settled").is_empty(),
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
    driver.scan_seal_mut().set_pending(true);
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
            assert!(driver.seat().is_empty(), "attempt 1 still settles");
            assert!(driver.scan_seal().pending(), "attempt 1 keeps pending");
            driver.attempt_deferred_scan_seal(Scope::from(scope));
            assert!(
                driver.seat().is_empty(),
                "a refused fall-through never seats"
            );
            assert!(
                driver.scan_seal().pending(),
                "a refused fall-through keeps pending"
            );
            assert!(
                take_sealed_for_test().is_empty(),
                "a refused fall-through notes no seal line"
            );
            for n in 3..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.seat().is_empty(), "attempt {n} still settles");
                assert!(driver.scan_seal().pending(), "attempt {n} keeps pending");
            }
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(
        driver.seat().lane().is_some_and(|lane| lane.is_live()),
        "the post-failure set seats"
    );
    assert!(!driver.scan_seal().pending(), "a seated lane clears the flag");
    let settled = gaps_for_subject(driver.coordinator_mut(), "scan seal settled");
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
    assert!(driver.seat().is_empty());

    driver.scan_seal_mut().set_pending(true);
    seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || driver.attempt_deferred_scan_seal(Scope::from(scope)),
    );
    assert!(driver.seat().is_taken(), "the pending attempt seals");
    assert!(!driver.scan_seal().pending());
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
    driver.scan_seal_mut().set_pending(true);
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
    assert!(driver.seat().is_empty(), "short of stable, nothing seats");
    assert!(driver.scan_seal().pending(), "the seal stays pending");
    let passes = driver.coordinator().passes();
    assert!(
        driver.disclose_unseated_scan_seal(),
        "the terminal run discloses the unseated seal"
    );
    assert!(
        !driver.disclose_unseated_scan_seal(),
        "the disclosure clears pending: a second terminal hook stays silent"
    );
    let gaps = gaps_for_subject(driver.coordinator_mut(), "key operations unavailable");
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
    driver.scan_seal_mut().set_pending(true);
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
    assert!(driver.seat().is_empty(), "silent mints seat nothing");
    assert!(driver.scan_seal().pending(), "the seal stays pending");
    assert!(
        driver.disclose_unseated_scan_seal(),
        "the terminal run discloses the unseated seal"
    );
    let gaps = gaps_for_subject(driver.coordinator_mut(), "key operations unavailable");
    assert_eq!(gaps.len(), 1, "exactly one terminal gap: {gaps:?}");
    assert!(
        gaps[0].1.contains("no provider table"),
        "the gap names the empty discovery: {:?}",
        gaps[0].1
    );
}

/// The watch of a run is timed from its first scan: the settle gets the age
/// of that scan at the first look, and a later scan does not change it.
#[test]
fn the_first_scan_of_a_run_times_the_watch() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    let mut coordinator = coordinator();
    let began = crate::attach::monotonic_ns().expect("a monotonic clock") - 3_000_000_000;
    for started in [began, began + 2_000_000_000] {
        let mut catalog = crate::inspect_system::wrongdata_b196_scope_tests::empty_catalog();
        catalog.collection_start_ns = Some(started);
        coordinator.apply_catalog(
            catalog,
            &mut UnavailableImageGuard,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            u64::MAX,
            started,
        );
    }
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    *driver.scan_seal_mut().settle_mut() = ScanSealSettle::for_run();
    driver.settle_scan_seal();
    // 7 x (3 s of scan + 1 s of pause).
    let watch = driver.scan_seal().settle().watch;
    assert!(
        (Duration::from_secs(28)..Duration::from_secs(35)).contains(&watch),
        "{watch:?}"
    );
}
